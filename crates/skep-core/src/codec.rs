//! The one concrete [`Codec`]: JSON frames ↔ M10's typed `Request`/`Response`.
//!
//! The wire conventions are a cross-client contract, specified for client
//! authors in `skep/docs/wire.md` and pinned by the tests in skepd's
//! `tests/it/wire_doc.rs` (the doc's examples are asserted, not decorative).
//! The rules the whole file hangs on:
//!
//! * Requests are internally tagged objects (`{"op": "insert", ...}`) with
//!   snake_case op names mirroring `OpKind`; unknown ops and unknown fields
//!   are parse failures, never ignored (the never-silent contract applied to
//!   client typos).
//! * `make_link`'s three endset slots are three-form (wire v5, widened by the
//!   I-span form, W6 (a)): a V-spec array (content-resolved, byte-identical
//!   to v4 — a v4 frame means under v5 exactly what it means under v4),
//!   `{"addrs": [addresses…]}` — the names recorded verbatim, no resolution;
//!   the addrs-object encoding is identical to `edit_link`'s successor `ty`
//!   addrs form — or `{"spans": [{"start": …, "width": …}, …]}`, content
//!   I-spans in `retrieve_i`'s I-span shape, recorded verbatim; `edit_link`'s
//!   successor `from` and `to` take the first and the third, its `ty` all
//!   three (the first as `{"resolve": […]}`).
//! * Tumblers and addresses are dotted-decimal strings (`"1.1.0.1.0.2"`);
//!   spans are `{"start": …, "width": …}` objects; unbounded ℕ values ride
//!   as decimal strings (T0 admits magnitudes no JSON number can carry),
//!   with non-negative JSON integers accepted leniently on parse;
//!   machine-bounded values (`Seq`, slots, counts, principal ids) are JSON
//!   numbers.
//! * Content values carry granularity explicitly (wire v2): the per-byte
//!   write forms (`"str"`, `{"hex"}`) mint one single-byte value per byte —
//!   the substrate's text discipline, under which V-span widths measure
//!   exact bytes — while `{"atom"}`/`{"atom_hex"}` mint *one* composite value
//!   whose interior is permanently unaddressable. A `delivery` renders
//!   maximal per-byte runs as one `content`/`hex` item and every composite
//!   value as its own `atom`/`atom_hex` item, so the marshal is injective
//!   across granularity: two distinct position-value sequences never render
//!   alike.
//! * Marshaling is deterministic: every object is built through [`obj`],
//!   which sorts keys, so two marshals of one response are byte-equal and
//!   the canonical form never depends on serde_json's map backend.
//! * Every `Response` variant — every `Rejected` shape included — has a
//!   defined encoding: a client that cannot decode a rejection has been
//!   silently failed.
//!
//! What `marshal.rs` renders is the operation channel: M10's `Response`s, the
//! canonical request encoding [`JsonCodec::marshal_request`] writes, the
//! daemon-originated rejections ([`credential_refused_reply`],
//! [`registry_refused_reply`]), the `key_set` row, and the `doc_metadata`
//! list the daemon answers itself at a past position
//! ([`doc_metadata_reply`]). A landing's request and the board's word on it
//! are [`land`]'s. The transport's own
//! shapes — `/health`, `/session`, `/challenge`, `/changes` and its entries,
//! the `{"error": …}` bodies, the commit stream's payload — are built where
//! their state lives, and reach determinism by going through [`obj`] and
//! [`to_bytes`] rather than by living here.
//!
//! Parsing strings into `skep-address` values goes through M1's validating
//! front doors (`Tumbler::new`, `validate`, `Span::new`), so no malformed
//! address or zero-width span survives the trust boundary.

pub mod land;
mod marshal;

use std::str::FromStr;

use serde_json::{Map, Value};
use skep_address::{validate, Address, Nat, Span, Tumbler};
use skep_arrangement::{
    trunk_of, Base, Change, Edit, Placed, Ispan, SetMerge, Shot, ShotIspan, ShotStretch, StretchFault,
    VPos, VSpec, MAX_PLACED_ISPANS,
};
use skep_content::Val;
use skep_engine::landing::Landing;
use skep_discovery::{FourSet, GoOn, SlotSpec};
use skep_febe::{
    Codec, Deposit, FaultSite, AskedIspan, Op, OpKind, ParseError, Rejection, ReqId, Request, Response,
    SlotArg, SuccessorSpec, MAX_REQ_ID_BYTES,
};
use skep_identity::SigAlgRow;
use skep_kernel::{Attestation, Seq};
use skep_links::{
    request_image, AlsoPlaces, EndArg, Endset, LinkEntry, MemberSpan, NamedAddress,
    OriginalEntry, PositionImage, PublishDeposits, PublishTarget, View, MAX_SLOT_SPANS,
};
use skep_namespace::{PrincipalId, WellKnownSlot};
use skep_retrieval::{CompareGoOn, CompareRegion, OperandGoOn, RegionSpec, Spec};
use skep_util::json::{hex_nibble, obj};

pub use marshal::{credential_refused_reply, doc_metadata_reply, key_set_reply, op_name, registry_refused_reply, EntryReply};
pub(crate) use marshal::j_attest;
use marshal::{req_pairs, response_bytes};

/// The most elements one wire array may carry, applied at [`p_list`].
///
/// Every attacker-sized list on the request surface (span regions, spec and
/// region lists, address lists, v-spec lists, `rearrange` cuts, the ispans of
/// `reinstate`, a `publish`'s stretch list, `retrieve_i`'s spans,
/// `line_numbers`' positions and lines, `emit`'s type endset, and the query
/// endsets of the ftt family) meets it there, at one door — save two:
/// `insert`'s `values`, whose minted values [`MAX_INSERT_VALUES`] bounds
/// instead, and the ispans one frame places — a `publish`'s `ispans` and the
/// ispans of a `set_arrangement`'s changes — which [`MAX_WIRE_ISPANS`] bounds.
///
/// Not a round number: it is M7's published per-slot budget
/// ([`MAX_SLOT_SPANS`]), whose argument transfers verbatim. That argument
/// is that a span's live cost is not bounded by the wire bytes that carry
/// it — an address is ~19 wire bytes and the span it becomes is two
/// multi-component `BigUint` tumblers, order half a kilobyte — so a list
/// bounded only by the request body names hundreds of thousands of spans.
/// A query endset is built the same way and then costs more, not less: M7
/// answers a descriptor's first constraint from its coverage index at one
/// probe per query span, and tests every later constraint's spans against
/// every link the first finds, so a query's span count multiplies the links
/// it reaches rather than one stored value.
///
/// Reading the two budgets as one number is the point: a query slot larger
/// than the largest slot that can be *stored* cannot discriminate anything a
/// smaller one does not, so the cap costs no expressible question. The
/// refusal rides the ordinary parse channel — an over-cap frame is
/// `unparseable`/`malformed` with the count named, exactly as any other
/// malformed frame is, rather than a new wire vocabulary.
///
/// Applied at [`p_list`], so the cap is per array. Two ops nest —
/// `compare`'s two operands and `find_docs_containing`'s `regions` are
/// lists of regions, each carrying its own span list — so a frame's total
/// span count is the product of two caps and is bounded by
/// [`crate::limits`]'s request-body cap alone. The budget argument above
/// transfers to one query slot; it does not price a region set, whose cost
/// model is M6's rather than M8's. Anyone raising the body cap for a route
/// that carries these ops owes that number.
///
/// The transferred argument likewise prices a list of spans, which become
/// spans one for one. It does not price a list of V-specs — `copy`'s
/// `specs`, `make_link`'s three slots and `edit_link`'s successor — whose
/// elements resolve against stored arrangement state: one spec becomes as
/// many spans as the source document has ispans under it, so a list at this
/// cap expands by a factor this door cannot see and that grows with the
/// source's edit history. M7's own
/// [`RejectCode::SlotTooLarge`](skep_febe::RejectCode::SlotTooLarge) is the
/// evidence that a resolution can exceed its budget; whether that budget
/// is measured before the resolution is built, and what this cap should be
/// if it is not, are M7's and M5's.
const MAX_WIRE_LIST: usize = MAX_SLOT_SPANS;

/// The most ispans one frame may place.
///
/// It bounds a `publish`'s `ispans` — the whole arrangement of a birth or of
/// a shot that sends one, and the ispans of a change — and the ispans of all a
/// `set_arrangement`'s changes together, applied at [`p_ispans`] and at the
/// edit's sum. A `publish`'s `places` and each `also_places` list ride it
/// too, each no longer than `ispans`.
///
/// It is the store's own number for what one request places,
/// [`MAX_PLACED_ISPANS`], and that constant's card is this one's argument:
/// what a placed ispan costs is an ispan held live and about ten bytes of the
/// transaction, which the store's budget already prices at this count, two
/// orders inside M2's ceiling. [`MAX_WIRE_LIST`] argues another cost —
/// a span of a slot or of a query, which multiplies the links it meets —
/// and its own card says that reading it onto a list of ispans is a use that
/// argument does not cover. Held to the list cap, a frame could place a
/// sixteenth of what the store admits, and a document past 4,096 ispans could
/// not be born, landed whole, undone or restored at all.
///
/// The door's one exception beside `insert`'s `values`. The store still
/// refuses `too_many_ispans` past its own count of the ispans as placed, which
/// this bound cannot see — a draft-native ispan re-inserted in pieces is more
/// than one — so the two are the same number judged at two places: here on
/// the request, before an ispan is parsed; there on the placement, as it
/// accumulates. The elements are counted before any is parsed, as at
/// [`p_list`], and the request body's cap bounds the frame whatever it
/// lists.
const MAX_WIRE_ISPANS: usize = MAX_PLACED_ISPANS;

/// The most values one `insert` frame may mint.
///
/// It is denominated in values and not in wire bytes, because the per-byte
/// write discipline mints one [`Val`] per input byte: each is its own
/// `Arc<[u8]>` allocation — order 32 live bytes after allocator rounding,
/// plus 16 for the fat pointer the vector holds — so the daemon's 8 MiB body
/// cap bounds the request at roughly one part in forty of the allocation it
/// commands. That ratio, not the body size, is what this cap exists to
/// bound.
///
/// The number is held against M2's transaction budget and what one value
/// costs inside it, at the worst case that holds. An `insert` of N atoms
/// commits 2N + 1 records (a mint and a content write per atom, plus one
/// placement), each content record carrying a multi-component address, so
/// an atom's encoded share of the transaction is about a hundred and
/// twenty bytes and the atom's own; a run of N single-byte values commits
/// two records however long (one range mint and one stretch, about N + 120
/// bytes), so the per-byte case the cap is cut for stages a quarter of a
/// megabyte under it. Small atoms stay inside M2's ceiling too: 2¹⁸
/// two-byte atoms are about 3.7 MB of request, inside the daemon's body
/// cap, and stage about 33 MB, half of [`skep_kernel::MAX_TXN_BYTES`]
/// (64 MiB), and the body cap holds the atoms' own bytes to 8 MiB beside
/// them. So at the shallowest content address a frame under the cap stages
/// inside M2's budget whatever it holds; a deeper document's addresses
/// lengthen every record, and there M2's refusal can still arrive after
/// the staging, lifting with a smaller request. The cap stays denominated
/// in values at this number — the point being *when* it is enforced for
/// the request shapes it bounds: it is judged on the frame, before the
/// codec has allocated and before M5 has staged a record. Whether the
/// number moves is the configuration register's question.
const MAX_INSERT_VALUES: usize = 1 << 18;

/// The most values one `edit` frame may mint, over all its changes.
///
/// It is [`MAX_INSERT_VALUES`]' number, for that card's reasons, summed over
/// the frame: an edit mints as an insert mints, by the same walk, and what
/// its changes add to the mint is small beside it.
///
/// **The allocation.** Each value is its own [`Val`], whatever change holds
/// it, so the frame's values command the heap an insert of as many would;
/// the count is taken off the request, each element's contribution asked
/// before it is minted ([`room`]), across the changes, so a frame past the
/// cap is refused at the change that crosses it with nothing of that
/// element allocated.
///
/// **M2's transaction budget.** The values of every change are minted in one
/// walk in the frame's order, a run of single-byte values running on across
/// the changes: text of N bytes over any number of changes stages one range
/// mint and one stretch, about N + 120 bytes, and one record of the
/// changes, which carries each change's position, its width and the one ispan
/// its bytes were minted as — about 25 bytes a change at the shallowest
/// content address, so about a tenth of a megabyte at the list cap
/// ([`MAX_WIRE_LIST`] changes). At the cap a frame of text therefore stages
/// under half a megabyte, as an insert's does. A frame of atoms stages a
/// mint and a write an atom, about a hundred and twenty bytes and the
/// atom's own: 2¹⁸ two-byte atoms stage about 33 MB, half of
/// [`skep_kernel::MAX_TXN_BYTES`] (64 MiB) — exactly the insert's case,
/// which this cap leaves where that one leaves it, M2's refusal arriving
/// only where a deeper document's addresses lengthen every record.
///
/// So the cap prices the mint, and the list cap prices the changes: neither
/// multiplies the other past M2's budget, and a frame under both whose
/// values are text commits.
const MAX_EDIT_VALUES: usize = MAX_INSERT_VALUES;

/// The most decimal digits one decimal natural may carry on the wire.
///
/// That is a tumbler component, and every natural field alike (a `width`, a
/// V-position's `subspace` and `ordinal`, a shot ispan's `width`, a
/// `base_extent`): both doors, [`wire_tumbler`] and [`p_nat`], parse a
/// decimal through [`p_nat_str`], which spends this.
///
/// M1 leaves component magnitude unbounded (T0(a)) and this does not narrow
/// that: the carrier stays a `BigUint`, and M3 — which owns the one door by
/// which caller-chosen component values enter the permanent name space —
/// records that a magnitude bound, should a deployment want one, "belongs
/// where the codec parses a tumbler". This is that place.
///
/// The budget is the read path's, not storage's. A stored magnitude costs
/// once; a magnitude in a query span is cloned on every comparison an M8
/// query makes against it — `classify_spans` derives both operands'
/// endpoints, which copies the start tumbler and computes its reach — so one
/// span carrying a D-digit component costs order D bytes of allocator traffic
/// per stored span it is tested against, per query span. That is the
/// amplification a digit cap closes.
/// A natural *field* meets the same cap through [`p_nat`]: the per-comparison
/// argument above is a tumbler's, and what bounds every decimal alike is the
/// radix conversion, which [`p_nat_str`] refuses before it runs.
///
/// 4096 digits is far above anything the substrate can mint: every ordinal
/// M3 allocates is bounded by the commit count, and every address under a
/// node inherits that node's magnitudes, so a component naming a real
/// entity is a handful of digits. It is chosen to leave the T0(a) carrier
/// visibly unbounded in kind while removing the per-comparison multiplier —
/// a component that would take 10^4000 commits to reach cannot be one a
/// caller needs to name.
///
/// Private, and that is the point: it is spent at [`p_nat_str`] and nowhere
/// else — the one decimal parse [`wire_tumbler`] and [`p_nat`] both call —
/// so a route that admits a tumbler or a natural goes through those doors
/// rather than reassembling this budget beside another module's grammar.
const MAX_NAT_DIGITS: usize = 4096;

/// The most components one tumbler may carry on the wire.
///
/// It is the same budget as [`MAX_NAT_DIGITS`] on the other axis: a
/// tumbler's components are cloned together on every comparison, so depth
/// multiplies exactly as magnitude does. M3 caps a registered node at 32
/// components and every other address is a registered parent extended by
/// separators, a subspace identifier and an ordinal — four fields at most —
/// so an element of a document minted in a deep node's account is under forty
/// components, each sub-account and each version step adding its own fields
/// to that. 256 leaves that room over several times without admitting a
/// tumbler whose depth is the request's only real content. Private for
/// [`MAX_NAT_DIGITS`]'s reason, and spent at the same door.
const MAX_TUMBLER_COMPONENTS: usize = 256;

/// The largest principal id `delegate` will register: `2^53 − 1`.
///
/// It is the top of the range a JSON number carries exactly (AUTH-6.36's
/// clause; AUTH-5.20). Principal ids ride the wire as plain JSON numbers and
/// are `u64` server-side, and a JavaScript-backed client reads every number
/// as a double: past this value it rounds, so such a client would hold a
/// different id from the one the board registered.
///
/// A client that only ever meets ids it minted itself avoids that mistake on
/// its own (AUTH-5.20's "must" binds the minting hand). It is the board's to
/// refuse because the setup act adopts whatever principal sits at
/// `inc(X, 1)` (AUTH-5.87 op (1); the owner-of-address read, AUTH-6.37): a
/// squatter's `delegate` of that address under an id `≥ 2^53` would seat a
/// principal no JavaScript-backed frontend can name — its
/// `GET /challenge?principal=N` and its `POST /session` body would carry the
/// rounded number, a different principal — and the holder's agent space
/// would be unopenable from that client on every device, at a cell an
/// adversary chooses at zero cost. Refused here, no `delegate` off this wire
/// registers an id a client cannot say back.
///
/// **A parse fault and no new token.** It is spent at [`p_minted_id`], on
/// `delegate`'s `new_id` alone — the one field that mints an id — and
/// answered as the ordinary `unparseable` rejection. The fold, M3 and M10
/// carry no such bound: `PrincipalId` is a `u64`, and an `Op` assembled by
/// hand past this bound is this codec's caller's to answer for
/// ([`JsonCodec::marshal_request`]).
const MAX_MINTED_PRINCIPAL_ID: u64 = (1 << 53) - 1;

// The most bytes one frame's idempotency `id` may carry is
// [`MAX_REQ_ID_BYTES`], imported above. This daemon never interprets the id;
// the bound is M10's, because the retention is M10's — the memo keeps the key
// for the life of its entry — and its budget is written where the number is.
// Refusing at parse is this codec's part: the client is told, and told which
// cap it passed.

/// The daemon's JSON codec — stateless; one instance serves every client.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct JsonCodec;

impl Codec for JsonCodec {
    /// Parses a frame as presented: M10's seam, and not the daemon's.
    ///
    /// It is the door the round-trip oracle and tests parse through: a
    /// frame's `attest` member (admitted on the checked set alone — the eleven
    /// publish-class kinds `in_checked_set` states — under a `SIG_ALGS` row's
    /// token) rides in [`Request::attest`] parsed and unverified. M10's card
    /// makes that field the signature the daemon's write-path check
    /// *admitted*, which `execute` hands the store and the kernel writes into
    /// the commit marker as it stands, so a request from this door is one to
    /// judge, not to execute. The daemon's own routes never execute one: they
    /// parse through `parse_daemon`, which takes the member out for the check
    /// and hands `execute` a request whose `attest` that check alone fills. A
    /// caller that executes what this returns owes the check itself, or
    /// clears the field.
    ///
    /// # Errors
    ///
    /// A [`ParseError`] whose detail names the fault: a frame that is not
    /// JSON, or one the frame grammar refuses.
    fn parse(&self, frame: &[u8]) -> Result<Request, ParseError> {
        parse_request(frame).map_err(ParseError::from)
    }

    /// Marshals a response, canonical: every object's keys in order, nothing
    /// between two tokens (DAEMON-1121).
    ///
    /// The two deliveries are written an item at a time, each into the
    /// answer's bytes as it is rendered, so what stands beside the response
    /// is its bytes and never a tree of it: an answer of many small items
    /// would cost a tree fifty times its length.
    fn marshal(&self, resp: &Response) -> Vec<u8> {
        response_bytes(resp)
    }
}

impl JsonCodec {
    /// Returns the canonical request encoding.
    ///
    /// It is the inverse seam `Codec` itself does not name (M10 fixes parse
    /// only). skepd's fuzz oracle and the round-trip tests use it.
    ///
    /// **Precondition.** `req` is within the wire caps this codec enforces on
    /// parse — `MAX_WIRE_LIST` elements per array but `insert`'s `values`,
    /// `MAX_INSERT_VALUES` minted values per `insert`, `MAX_NAT_DIGITS` per
    /// decimal natural (a tumbler component or a natural field),
    /// `MAX_TUMBLER_COMPONENTS` per tumbler, [`MAX_REQ_ID_BYTES`] per
    /// idempotency id, `MAX_MINTED_PRINCIPAL_ID` for a `delegate`'s `new_id`
    /// — carries no zero-byte `Val`, which `marshal::j_atom` renders as
    /// `{"atom": ""}` and `p_val_form` refuses by design (coarse granularity
    /// must be said, and a zero-byte atom says nothing), carries a
    /// `publish`'s `places` either empty or `ispans`' length with a place in
    /// it, each place a content position beside a draft-native ispan (the
    /// form [`Fields::places`] hands on), carries an `id`, if
    /// any, that is UTF-8, which a `ReqId` this codec parsed always is, and
    /// carries an `attest`, if any, only on an op of the checked set (the eleven
    /// publish-class kinds `in_checked_set` states and the parse side admits
    /// the member on), under a marker tag a `SIG_ALGS` row names, which an
    /// `Attestation` this codec parsed always is. Under all of that,
    /// `parse(marshal_request(r))` reproduces `r` and re-marshaling the parse
    /// is byte-identical.
    ///
    /// Outside it, marshaling succeeds and yields a frame `parse` refuses:
    /// this is the parse side's trust-boundary obligation and this direction
    /// does not re-check it (one check, one owner). The upstream value types
    /// admit every violation — `Endset::from_spans` takes any span count,
    /// T0(a) leaves a component's magnitude unbounded by design and a `Nat`
    /// field is unbounded by its type, `Val::new` takes any bytes,
    /// `PrincipalId` is any `u64`, `ReqId`'s field is public, and
    /// `Request::attest` rides any op under any tag `Attestation::new` admits
    /// — so a caller assembling a `Request` by hand owes the whole
    /// precondition. A `Request` this codec produced satisfies it by
    /// construction, which is what makes the round-trip oracle sound.
    ///
    /// One normalization survives the precondition rather than being
    /// excluded by it: `SlotSpec::Spans` over an empty endset marshals as
    /// `[]`, which `p_slotspec` deliberately reads back as
    /// `SlotSpec::Empty` — M8's same constraint under its canonical name. So
    /// for such an `r` the round trip is the same query and not an equal
    /// `Request` (`FourSet`'s `Eq` is representational), and re-marshaling
    /// gives `"empty"`. `parse` cannot mint that value, so a `Request` this
    /// codec produced is again unaffected.
    ///
    /// A non-UTF-8 `id` is the one violation of this precondition that
    /// neither round-trips nor is refused: it is rendered lossily rather
    /// than panicking, and the frame parses — to a *different* `ReqId`. That
    /// matters because `id` is an idempotency key M10 matches exactly: two
    /// distinct non-UTF-8 ids collapse onto one replacement string, so a
    /// retry can hit a memo entry it did not write, or miss the one it did.
    /// A `ReqId` this codec parsed is the UTF-8 bytes of the frame's `id`
    /// string and cannot be one.
    pub fn marshal_request(&self, req: &Request) -> Vec<u8> {
        let (name, mut pairs) = req_pairs(&req.op);
        if let Some(ReqId(bytes)) = &req.id {
            pairs.push(("id", Value::String(String::from_utf8_lossy(bytes).into_owned())));
        }
        // The `attest` member, where the request carries one (signed ops):
        // the tag lifted back to its `alg` token, the blob as hex. A tag no
        // row names, or an op outside the checked set, is outside the
        // precondition: the one renders a token `parse` refuses, the other a
        // member `parse` refuses as an unknown field.
        if let Some(a) = &req.attest {
            pairs.push(("attest", j_attest(a)));
        }
        pairs.push(("op", Value::String(name.into())));
        to_bytes(&obj(pairs))
    }

    /// Parses a daemon-level frame: `key_set`, `land_preview`, `land` or an
    /// ordinary one.
    ///
    /// The first three are served by the daemon's own dispatcher because M10
    /// carries no row for them (AUTH-6.18–6.20); the other is the ordinary
    /// M10 frame. One grammar discipline for all: internally
    /// tagged, unknown fields refused.
    ///
    /// # Errors
    ///
    /// A [`ParseError`] whose detail names the fault: `invalid JSON: …` for a
    /// frame that is not JSON, or the grammar's refusal of the frame.
    pub fn parse_daemon(&self, frame: &[u8]) -> Result<DaemonOp, ParseError> {
        let v: Value = match serde_json::from_slice(frame) {
            Ok(v) => v,
            Err(e) => {
                return Err(ParseError { detail: Some(format!("invalid JSON: {e}")), site: None })
            }
        };
        self.parse_daemon_value(v)
    }

    /// Parses an already-decoded value as [`JsonCodec::parse_daemon`] does.
    ///
    /// The value is the `/op-at` envelope's frame.
    ///
    /// # Errors
    ///
    /// A [`ParseError`] whose detail names the grammar's refusal of the
    /// `key_set` frame or of the ordinary frame.
    pub fn parse_daemon_value(&self, v: Value) -> Result<DaemonOp, ParseError> {
        match v.as_object().and_then(|m| m.get("op")).and_then(Value::as_str) {
            Some("key_set") => return parse_key_set(v).map_err(|e| ParseError::from(Refusal::from(e))),
            Some(land::LAND_PREVIEW) => {
                let landing = land::parse_land_preview(v).map_err(ParseError::from)?;
                return Ok(DaemonOp::LandPreview { landing: Box::new(landing) });
            }
            Some(land::LAND) => return land::parse_land(v).map_err(ParseError::from),
            _ => {}
        }
        parse_value(v)
            .map(|mut request| {
                let presented = request.attest.take();
                DaemonOp::Febe { request: Box::new(request), presented }
            })
            .map_err(ParseError::from)
    }

    /// Returns the rejection that answers a frame which failed to parse.
    ///
    /// It is the transport's one never-silent obligation outside M10's
    /// dispatch (M10 §Codec): a frame that failed to parse still gets exactly
    /// one response. M10 classifies it — the code and its disposition come
    /// from the same table every other rejection goes through — and this
    /// crate marshals it like any other.
    pub fn unparseable(&self, e: ParseError) -> Response {
        Response::Rejected(Rejection::unparseable(e))
    }
}

/// One parsed daemon-level frame: an M10 request, or one of the three that the
/// daemon serves itself.
///
/// Those are `key_set` (AUTH-6.18–6.20), and `land_preview` and `land`, whose
/// steps are the daemon's own ahead of any store's.
///
/// No `Debug`: both consumers match rather than print. The request rides
/// boxed — it is an order of magnitude wider than the other arm, and this
/// enum sits on every dispatch path.
pub enum DaemonOp {
    /// An M10 request, its `attest` empty, beside the one the frame presented.
    ///
    /// The request's `attest` is empty whatever the frame carried, and the
    /// member the frame *presented* rides beside it — unverified, the
    /// write-path check's to judge (signed ops). Split here, at the door, so
    /// that on the daemon's dispatch path `Request::attest` only ever holds
    /// what M10's own card says it holds: the signature the daemon's check
    /// *admitted*, set by the write sequence that ran the check and by
    /// nothing else. A route that never judges `presented` then commits with
    /// the marker slot empty — never with a blob nobody verified, which the
    /// kernel writes opaquely and a reader of the journal takes for an
    /// author's attestation this board admitted.
    Febe {
        /// The request, its `attest` emptied.
        request: Box<Request>,
        /// The `attest` the frame presented, unverified.
        presented: Option<Attestation>,
    },
    /// The `key_set` read the daemon serves itself (AUTH-6.18).
    KeySet {
        /// The account whose key set is asked.
        account: Address,
    },
    /// The question what a landing would make, which the daemon answers and
    /// writes nothing (CHANGE-SETS-1299).
    LandPreview {
        /// The landing asked about.
        landing: Box<Landing>,
    },
    /// A landing to be written, which the daemon commits itself
    /// (CHANGE-SETS-1414).
    Land {
        /// The landing.
        landing: Box<Landing>,
        /// The request's idempotency id.
        id: Option<ReqId>,
        /// The `attest` that the frame presented, unverified.
        presented: Option<Attestation>,
    },
}

/// Parses the `key_set` frame, `{"op":"key_set","account":"<address>"}`.
///
/// It takes the optional idempotency `id` too, accepted and dropped — reads
/// are never memoized — and holds the frame to the same field discipline as
/// every other frame.
///
/// # Errors
///
/// A [`PErr`] where the frame is not an object, its `id` is refused
/// ([`Fields::req_id`]), its `account` is missing or no wire address, or a
/// field is left unknown.
fn parse_key_set(v: Value) -> PResult<DaemonOp> {
    let Value::Object(m) = v else {
        return Err(PErr("request frame must be a JSON object".into()));
    };
    let mut fields = Fields(m);
    let _ = fields.string("op")?;
    let _ = fields.req_id()?;
    let account = fields.addr("account")?;
    fields.finish()?;
    Ok(DaemonOp::KeySet { account })
}

/// Returns a finished `Value` tree's bytes, compact JSON.
///
/// It is the one place this crate turns a `Value` into bytes, with
/// `append_bytes` its form into a buffer the caller holds, so the proof
/// that it cannot fail is written once and holds everywhere it is used:
/// wire responses, transport-error bodies, the change feed's pages, the
/// commit stream's event payloads and the sidecar's own file lines are all
/// trees built out of [`obj`] and the leaf marshalers, which means string
/// keys only and no foreign `Serialize` impl to fault. The tree is borrowed:
/// serializing reads it, so a caller that still needs the value keeps it
/// without a copy.
pub fn to_bytes(v: &Value) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    append_bytes(&mut out, v);
    out
}

/// Appends a `Value` tree's bytes to `out`, as [`to_bytes`] writes them.
///
/// It is that marshal into a buffer the caller holds, for a document marshaled
/// a part at a time — the change feed's page, a row at a time, and a
/// delivery, an item at a time — under the same proof.
pub(crate) fn append_bytes(out: &mut Vec<u8>, v: &Value) {
    serde_json::to_writer(out, v)
        .expect("serializing a serde_json::Value with string keys cannot fail");
}

// ── parse (wire → Request) ──────────────────────────────────────────────

/// Internal parse fault; becomes `ParseError::detail`.
#[derive(Debug)]
struct PErr(String);

impl std::fmt::Display for PErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

type PResult<T> = Result<T, PErr>;

/// A parse fault as the door answers it: the detail, and the entry of the
/// request's own list it is localized to, where it is one — the site the
/// `Unparseable` rejection carries (`site.index`).
///
/// Every leaf parser answers a bare [`PErr`], which lifts into this naming
/// no entry; the parsers that localize their refusal — the publish shot's
/// `places` and `also_places`, refused entry by entry ([`Fields::places`],
/// [`Fields::also_places`]), and its deposits' four lists — answer this
/// directly. The request's own faults ride it to [`ParseError`]. A tuple as
/// [`PErr`] is, its detail first, so a reader of either names the text the
/// same way.
#[derive(Debug)]
struct Refusal(String, Option<usize>);

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<PErr> for Refusal {
    fn from(e: PErr) -> Refusal {
        Refusal(e.0, None)
    }
}

impl From<Refusal> for ParseError {
    fn from(r: Refusal) -> ParseError {
        ParseError {
            detail: Some(r.0),
            site: r.1.map(|index| FaultSite { index: Some(index), ..FaultSite::default() }),
        }
    }
}

fn parse_request(frame: &[u8]) -> Result<Request, Refusal> {
    let v: Value = serde_json::from_slice(frame).map_err(|e| PErr(format!("invalid JSON: {e}")))?;
    parse_value(v)
}

/// Parses a decoded value by the frame grammar: everything past `from_slice`.
///
/// So a frame that arrives already decoded meets the identical rules.
///
/// # Errors
///
/// A [`Refusal`], in this order: the value is not an object; its `op` is
/// missing or no string; its `id` is refused ([`Fields::req_id`]); the op is
/// unknown or its own fields are refused ([`parse_op`]); its `attest` member
/// is refused ([`Fields::attest`]); a field is left unknown.
fn parse_value(v: Value) -> Result<Request, Refusal> {
    let Value::Object(m) = v else {
        return Err(PErr("request frame must be a JSON object".into()).into());
    };
    let mut fields = Fields(m);
    let name = fields.string("op")?;
    // The id is capped where it is minted, and before it is copied: M10
    // retains it for the life of a memoized write, so its length is the
    // second factor in a retention bill — one the memo bounds again by
    // declining a longer key (see [`MAX_REQ_ID_BYTES`]).
    let id = fields.req_id()?;
    let op = parse_op(&name, &mut fields)?;
    // The optional `attest` member, admitted on the checked set
    // [`in_checked_set`] states and on no other op — left in the map
    // elsewhere, so `finish` refuses it by the unknown-field rule, as a
    // daemon that predates the member does (the design record §7.3 (ii)).
    let attest = fields.attest(op.kind())?;
    fields.finish()?;
    Ok(Request { id, op, attest })
}

/// Lifts the wire's `attest` object to the kernel's `Attestation`.
///
/// The object is `{"alg": <an ALGS token>, "sig": <hex>}` (the design record
/// §7.3 (ii)): the token goes to the marker tag its `SIG_ALGS` row names (a
/// token no row carries is a grammar failure — the token set is an I2
/// frozen constant, so an unknown one is refused as an unknown op is), the
/// hex to the blob (empty is refused: absence is the member's own —
/// missing, or `null`, which [`Fields::attest`] reads alike — never an empty
/// blob). The blob's *width* under the tag is the check's to judge, not the
/// grammar's — save the one width no tag admits: past
/// [`skep_kernel::MAX_SIG_BYTES`] the kernel's own constructor refuses the
/// blob, and that refusal is the grammar's.
///
/// # Errors
///
/// A [`PErr`] where the value is no object or carries a key beside `alg`
/// and `sig`, where `alg` is missing, no string or a token no row carries,
/// where `sig` is missing or no even-length hex, or where the kernel's
/// constructor refuses the blob.
fn p_attest(v: &Value) -> PResult<Attestation> {
    let m = p_obj(v, &["alg", "sig"])?;
    let alg = field(m, "alg", p_string)?;
    let row = SigAlgRow::of_token(&alg)
        .ok_or_else(|| PErr(format!("field 'alg': unknown algorithm token '{}'", bounded(&alg))))?;
    let sig = field(m, "sig", |v| p_hex(p_str(v)?))?;
    Attestation::new(row.tag, sig).map_err(|e| PErr(format!("field 'sig': {e}")))
}

/// Parses the op `name` names, one request-envelope arm per `Op` variant.
///
/// Field names are the wire contract (wire.md §Operations); the Rust-name
/// departures are `principal_prefix`, whose argument rides as `"principal"`
/// because the envelope key `"id"` is the idempotency slot, and `publish`,
/// whose `shot` rides flattened into the envelope — its base's member as
/// `"base"` and its extent as `"base_extent"`, beside `"draft"` and
/// `"ispans"` — with its kept places beside them as `"places"`.
///
/// # Errors
///
/// A [`Refusal`] naming an unknown op, or a field of the op's own that is
/// missing or refused — the entry named where the field is a `publish`'s
/// `places` ([`Fields::places`]).
fn parse_op(name: &str, fields: &mut Fields) -> Result<Op, Refusal> {
    Ok(match name {
        "create_new_document" => Op::CreateNewDocument {
            account: fields.addr("account")?,
            published: fields.published()?,
        },
        "delegate" => Op::Delegate {
            new_prefix: fields.tum("new_prefix")?,
            new_id: PrincipalId(fields.minted_id("new_id")?),
        },
        "register_node" => Op::RegisterNode { addr: fields.tum("addr")? },
        "fork" => Op::Fork { published: fields.published()? },
        // The well-known creation (wire.md §Namespace,
        // `create_well_known_document`): two arguments, both required — the
        // account, and the slot of the well-known document it creates there,
        // by number. A frame without `slot` is a missing field, and one
        // whose `slot` names no well-known slot is refused at the field
        // ([`Fields::well_known_slot`]), so no request reaches the store
        // naming a number no slot has. No `published`: the slot fixes the
        // state, and the member is an unknown field `finish` refuses. The
        // op is of the checked set, so `attest` is admitted on it, at every
        // slot.
        "create_well_known_document" => Op::CreateWellKnownDocument {
            account: fields.addr("account")?,
            slot: fields.well_known_slot("slot")?,
        },
        "next_account_prefix" => Op::NextAccountPrefix { parent: fields.addr("parent")? },
        "principal_prefix" => Op::PrincipalPrefix { id: PrincipalId(fields.u64("principal")?) },
        "effective_owner" => Op::EffectiveOwner { addr: fields.addr("addr")? },
        // The metadata read (wire.md §Namespace, `doc_metadata`), list-only:
        // `docs`, one wire list of addresses under the list cap, a single
        // document a list of one — a frame naming one `doc` names an unknown
        // field `finish` refuses.
        "doc_metadata" => Op::DocMetadata { docs: fields.addrs("docs")? },
        // The five in-place edits, and `set_arrangement` and `edit` below
        // them, each carry `as_of`, the document state the edit was typed
        // against (wire.md §Arrangement; skep #442): a REQUIRED position,
        // read as the response envelope writes one, so a frame without it is
        // "missing field" — `malformed` by the envelope's rule — and, taken
        // here on the seven alone, the member on any other op is left for
        // `finish` to refuse as unknown.
        "insert" => Op::Insert {
            doc: fields.addr("doc")?,
            at: fields.vpos("at")?,
            values: fields.vals("values")?,
            deposit: fields.deposit()?,
            as_of: fields.seq("as_of")?,
        },
        "delete" => Op::Delete {
            doc: fields.addr("doc")?,
            p: fields.vpos("p")?,
            width: fields.nat("width")?,
            as_of: fields.seq("as_of")?,
        },
        "copy" => Op::Copy {
            doc: fields.addr("doc")?,
            at: fields.vpos("at")?,
            specs: fields.vspecs("specs")?,
            as_of: fields.seq("as_of")?,
        },
        // The write by identity (wire.md §Arrangement, `reinstate`): the ispans
        // in the shot's own form, through the one ispan parser, so no
        // zero-width ispan and no start that is not a full element position
        // survives the trust boundary here either.
        "reinstate" => Op::Reinstate {
            doc: fields.addr("doc")?,
            at: fields.vpos("at")?,
            ispans: fields.shot_ispans("ispans")?,
            as_of: fields.seq("as_of")?,
        },
        "rearrange" => Op::Rearrange {
            doc: fields.addr("doc")?,
            cuts: fields.vposes("cuts")?,
            as_of: fields.seq("as_of")?,
        },
        // The edit under its two names (wire.md §Arrangement, `edit` and
        // `set_arrangement`): one frame, a list of positional changes to
        // one draft, the typed state REQUIRED as on the five, and the
        // optional head pair. What the name decides here is what a change
        // carries — `set_arrangement`'s place ispans in `reinstate`'s form
        // (the landing lane), `edit`'s mint values in `insert`'s; the other
        // name's member is an unknown field of the change, and so is the
        // retired top-level `ispans` of the frame — and whether the frame
        // carries a landing's terms: the base pair and the merge's sides,
        // read against the head, are `set_arrangement`'s alone, and under
        // `edit` each is an unknown field `finish` refuses, so no `edit`
        // row carries a landing. Outside the checked set under both:
        // `attest` is an unknown field `finish` refuses.
        "set_arrangement" => Op::SetArrangement {
            doc: fields.addr("doc")?,
            arrangement: fields.edit(Placing::Ispans)?,
            as_of: fields.seq("as_of")?,
        },
        "edit" => Op::Edit {
            doc: fields.addr("doc")?,
            edit: fields.edit(Placing::Values)?,
            as_of: fields.seq("as_of")?,
        },
        "version" => Op::Version { d_src: fields.addr("d_src")?, published: fields.published()? },
        // The staging act (wire.md §Namespace, `stage`): one argument, the
        // source staged from, and no `published` — the draft is always
        // private, so the flag on this op is an unknown field `finish`
        // refuses, as `attest` is: a stage is outside the checked set.
        "stage" => Op::Stage { from: fields.addr("from")? },
        // The target, the claim's flag, the shot, then its kept places and
        // its deposits beside it ([`Fields::publication`]).
        "publish" => {
            let (target, shot, places, also_places, deposits) = fields.publication()?;
            Op::Publish { target, shot, places, also_places, deposits }
        }
        // The price read (wire.md §Arrangement, `publish_cost`): a
        // `publish`'s members under another name, parsed by the one parser,
        // so a frame is priced exactly where it would be admitted — and no
        // `attest`: the read is outside the checked set, so `finish` refuses
        // the member as it refuses any unknown field.
        "publish_cost" => {
            let (target, shot, places, also_places, deposits) = fields.publication()?;
            Op::PublishCost { target, shot, places, also_places, deposits }
        }
        "make_link" => Op::MakeLink {
            home: fields.addr("home")?,
            from: fields.slotarg("from")?,
            to: fields.slotarg("to")?,
            ty: fields.slotarg("ty")?,
            replaces: fields.replaces()?,
        },
        "emit" => Op::Emit {
            home: fields.addr("home")?,
            ty: fields.endset("ty")?,
            from: fields.addr("from")?,
            to: fields.addrs("to")?,
        },
        "nullify" => Op::Nullify { home: fields.addr("home")?, target: fields.addr("target")? },
        "assert_sup" => Op::AssertSup {
            home: fields.addr("home")?,
            old: fields.addr("old")?,
            new: fields.addr("new")?,
        },
        "edit_link" => Op::EditLink {
            original: fields.addr("original")?,
            successor: fields.successor("successor")?,
            d_s: fields.addr("d_s")?,
            d_a: fields.addr("d_a")?,
        },
        // The raw link read (wire.md §Links (raw reads), `read_link`),
        // list-only as `doc_metadata` is: `links`, one wire list of link
        // addresses under the list cap, a single link a list of one — a frame
        // naming one `a` names an unknown field `finish` refuses.
        "read_link" => Op::ReadLink { links: fields.addrs("links")? },
        "follow_link" => Op::FollowLink { a: fields.addr("a")?, slot: fields.usize("slot")? },
        // The two content reads each may name the longest composite value
        // whose bytes they want (wire.md §Content values).
        "retrieve_v" => Op::RetrieveV { specs: fields.specs("specs")?, longest_value: fields.u64_opt("longest_value")? },
        // The read by identity and the content-frontier read (AUTH-6.38–6.40;
        // wire.md §Content & provenance reads) — an interim grammar: a span
        // is `{"start": <address>, "width": <nat>}`, its document derived,
        // never named; the frontier read names its `doc`.
        "retrieve_i" => Op::RetrieveI { spans: fields.asked_ispans("spans")?, longest_value: fields.u64_opt("longest_value")? },
        "content_frontier" => Op::ContentFrontier { doc: fields.addr("doc")? },
        "retrieve_doc_v_span" => Op::RetrieveDocVSpan { doc: fields.addr("doc")? },
        "retrieve_doc_v_span_set" => Op::RetrieveDocVSpanSet { doc: fields.addr("doc")? },
        // The line read (wire.md §Content & provenance reads): `doc`, and two
        // wire lists under the list cap, each optional as `count_v_by_home`'s
        // `except` is — the positions asked, each in `insert`'s `at` form,
        // and the lines asked, each a natural.
        "line_numbers" => Op::LineNumbers {
            doc: fields.addr("doc")?,
            positions: fields.list_opt("positions", p_vpos)?,
            lines: fields.list_opt("lines", p_nat)?,
        },
        "show_origin" => Op::ShowOrigin { doc: fields.addr("doc")?, span: fields.span("span")? },
        "show_deletions" => {
            Op::ShowDeletions { d_a: fields.addr("d_a")?, d_b: fields.addr("d_b")? }
        }
        // Each `compare` region may carry `own`, read as named where set
        // (wire.md §Content & provenance reads); `find_docs_containing`'s
        // regions take no such member. `cur` is the continuation of a paged
        // compare: the go-on the page before handed back, whole — one go-on
        // an operand — beside both operands as first sent; absent and `null`
        // alike a first page.
        "compare" => Op::Compare {
            rho1: fields.compare_regions("rho1")?,
            rho2: fields.compare_regions("rho2")?,
            cur: fields.compare_go_on("cur")?,
        },
        "find_docs_containing" => Op::FindDocsContaining { regions: fields.regions("regions")? },
        // `image`'s `own` reads `d`'s own arrangement where set (wire.md §Link
        // discovery reads); absent, `null` and `false` alike float. `cur` is
        // the continuation of a paged image: the go-on the page before
        // handed back, whole; absent and `null` alike a first page.
        "image" => Op::Image {
            d: fields.addr("d")?,
            region: fields.spans("region")?,
            own: fields.flag("own")?,
            cur: fields.go_on("cur")?,
        },
        "find_links_v" => Op::FindLinksV { d: fields.addr("d")?, region: fields.spans("region")? },
        "find_links_ftt" => Op::FindLinksFtt { q: fields.fourset("q")? },
        "count_v" => Op::CountV { d: fields.addr("d")?, region: fields.spans("region")? },
        "count_ftt" => Op::CountFtt { q: fields.fourset("q")? },
        // `values` is the one member a window takes beside its own: a flag,
        // unset where absent, `null` or `false`, which answers `page` as the
        // frame without it does, and set, which answers the links' values
        // (`link_value_page`).
        "window_v" => Op::WindowV {
            d: fields.addr("d")?,
            region: fields.spans("region")?,
            cur: fields.cursor("cur")?,
            n: fields.usize("n")?,
            values: fields.flag("values")?,
        },
        "window_ftt" => Op::WindowFtt {
            q: fields.fourset("q")?,
            cur: fields.cursor("cur")?,
            n: fields.usize("n")?,
            values: fields.flag("values")?,
        },
        // The count by home (wire.md §Link discovery reads): `d` and `region`
        // as `count_v`'s, the budget `n` as `window_v`'s, and `except` one
        // wire list of home addresses under the list cap, absent and `null`
        // alike the empty list.
        "count_v_by_home" => Op::CountVByHome {
            d: fields.addr("d")?,
            region: fields.spans("region")?,
            n: fields.usize("n")?,
            except: fields.addrs_opt("except")?,
        },
        // The retracted-links read (wire.md §Link discovery reads): `d`,
        // `region`, `cur` and `n` as `window_v`'s, the view the read's own.
        "find_links_v_history" => Op::FindLinksVHistory {
            d: fields.addr("d")?,
            region: fields.spans("region")?,
            cur: fields.cursor("cur")?,
            n: fields.usize("n")?,
        },
        "retrieve_endsets" => {
            Op::RetrieveEndsets { d: fields.addr("d")?, region: fields.spans("region")? }
        }
        // The pointwise pair reads a stretch of `d`, in pages, as `image`
        // does (wire.md §Link discovery reads): `region`, the spans asked —
        // content V-spans, and for `discoverable_from` link V-spans after
        // them, which the read's own gate judges — and `cur`, the
        // continuation, the go-on the page before handed back, whole;
        // absent and `null` alike a first page.
        "project" => Op::Project {
            a: fields.addr("a")?,
            slot: fields.usize("slot")?,
            d: fields.addr("d")?,
            region: fields.spans("region")?,
            cur: fields.go_on("cur")?,
        },
        "discoverable_from" => Op::DiscoverableFrom {
            a: fields.addr("a")?,
            d: fields.addr("d")?,
            region: fields.spans("region")?,
            cur: fields.go_on("cur")?,
        },
        "delete_orphans" => Op::DeleteOrphans {
            d: fields.addr("d")?,
            p: fields.vpos("p")?,
            width: fields.nat("width")?,
        },
        "in_claims" => Op::InClaims { y: fields.addr("y")?, view: fields.view("view")? },
        "out_claims" => Op::OutClaims { x: fields.addr("x")?, view: fields.view("view")? },
        "edition_claims" => Op::EditionClaims { target: fields.addr("target")? },
        // What is shared with every account (wire.md §Grants): `cur` and `n` as
        // a window's are, but `n` may be left out, which asks for no page and
        // is not read as any number (PUB-8.47).
        "universal_grants" => Op::UniversalGrants { cur: fields.cursor("cur")?, n: fields.usize_opt("n")? },
        // What an account has shared (wire.md §Grants): `cur` and `n` as a
        // window's are.
        "issued_grants" => Op::IssuedGrants { account: fields.addr("account")?, cur: fields.cursor("cur")?, n: fields.usize("n")? },
        other => return Err(PErr(format!("unknown op '{}'", bounded(other))).into()),
    })
}

/// Returns whether `kind` is of the checked set.
///
/// The checked set is the op kinds the write-path check reaches, and so the
/// ops an entry frame is composed for: the eleven publish-class kinds (the
/// ten cells signed-ops D24 pins, and the well-known creation's) —
/// `create_new_document`, `fork`, `version`, `create_well_known_document`,
/// `insert`, `publish`, `make_link`, `emit`, `nullify`, `assert_sup`,
/// `edit_link`. The set is per kind: a `create_well_known_document` is of it
/// at every slot, so the codec admits its `attest` at the mailbox's slot
/// too, where the creation is private, the publish-class gate answers no,
/// and the member is dropped unverified, as it is on a draft's `fork`. The
/// four other publish-class-capable kinds — `delete`,
/// `copy`, `reinstate`, `rearrange` — have no cell: the store refuses every
/// one of them into a published document (`published_target`) and no
/// publish-class write of their kind commits above the claim, so the gate's
/// fifteen inputs are the check's eleven. This is the daemon's one statement
/// of it: the codec admits a request's `attest` member exactly on these, the
/// check demands and verifies one exactly on these, and `auth::entry::compose`
/// has an arm exactly for these. The acting hand *attests*; the check admits
/// or refuses, and signs nothing. The three must agree in both directions — a
/// member the codec admits and the check never demands is a signature
/// parsed and silently dropped, the commit landing with its marker slot
/// empty; one the check demands and the codec refuses is a write no signed
/// session can make on a claimed board — so a widening is one edit here and
/// one arm in `auth::entry::compose`, whose wildcard stops loudly in every
/// build: a widening that forgets the arm answers `500 internal_panic` on
/// each such write, and never commits one with its marker slot empty.
pub(crate) fn in_checked_set(kind: OpKind) -> bool {
    matches!(
        kind,
        OpKind::CreateNewDocument
            | OpKind::Fork
            | OpKind::Version
            | OpKind::CreateWellKnownDocument
            | OpKind::Insert
            | OpKind::Publish
            | OpKind::MakeLink
            | OpKind::Emit
            | OpKind::Nullify
            | OpKind::AssertSup
            | OpKind::EditLink
    )
}

/// The request object being consumed, its known fields taken out.
///
/// Anything left at [`Fields::finish`] is an unknown field and fails the
/// parse.
#[derive(Debug)]
struct Fields(Map<String, Value>);

impl Fields {
    fn take(&mut self, k: &'static str) -> PResult<Value> {
        self.0.remove(k).ok_or_else(|| PErr(format!("missing field '{k}'")))
    }

    /// Takes field `k`, absent and explicit `null` being the same absence.
    fn take_opt(&mut self, k: &'static str) -> Option<Value> {
        match self.0.remove(k) {
            None | Some(Value::Null) => None,
            Some(v) => Some(v),
        }
    }

    fn finish(self) -> PResult<()> {
        match self.0.keys().next() {
            Some(k) => Err(PErr(format!("unknown field '{}'", bounded(k)))),
            None => Ok(()),
        }
    }

    fn field<T>(&mut self, k: &'static str, f: impl FnOnce(&Value) -> PResult<T>) -> PResult<T> {
        let v = self.take(k)?;
        f(&v).map_err(|e| PErr(format!("field '{k}': {e}")))
    }

    fn string(&mut self, k: &'static str) -> PResult<String> {
        self.field(k, p_string)
    }

    /// Takes the frame's idempotency id, capped *before* the copy.
    ///
    /// That is the discipline [`room`] states and [`hex_values`] follows. A
    /// [`MAX_REQ_ID_BYTES`] cap enforced after the string has been copied out
    /// of the tree copies up to a whole request body to refuse 257 bytes.
    ///
    /// # Errors
    ///
    /// A [`PErr`] where the `id` is no string, or is longer than
    /// [`MAX_REQ_ID_BYTES`] bytes.
    fn req_id(&mut self) -> PResult<Option<ReqId>> {
        let Some(v) = self.take_opt("id") else { return Ok(None) };
        let s = v.as_str().ok_or_else(|| PErr("field 'id': expected a JSON string".into()))?;
        if s.len() > MAX_REQ_ID_BYTES {
            return Err(PErr(format!(
                "id is {} bytes, past the {MAX_REQ_ID_BYTES}-byte wire cap",
                s.len()
            )));
        }
        Ok(Some(ReqId(s.as_bytes().to_vec())))
    }

    fn u64(&mut self, k: &'static str) -> PResult<u64> {
        self.field(k, p_u64)
    }

    /// Takes a required position: a non-negative JSON integer, as every
    /// position the response envelope writes (`at`, `as_of`) is read back.
    ///
    /// # Errors
    ///
    /// A [`PErr`] where the field is missing or is no such integer.
    fn seq(&mut self, k: &'static str) -> PResult<Seq> {
        self.u64(k).map(Seq)
    }

    /// Takes the optional top-level `attest` member on a checked-set op.
    ///
    /// On an op of the checked set ([`in_checked_set`]) absent and explicit
    /// `null` alike read `None`; on any other op it is not taken at all, so
    /// `finish` refuses it as the unknown field it is there. The checked set
    /// is one statement and it is the codec's — the wire grammar's — because
    /// what it states is which ops carry `attest` on the wire (M10's interface
    /// calls it skepd's `JsonCodec`'s); the composer (`auth/entry`) and the
    /// policy *read* it from here.
    ///
    /// # Errors
    ///
    /// A [`PErr`] where the member, on an op of the checked set, is refused
    /// ([`p_attest`]).
    fn attest(&mut self, kind: OpKind) -> PResult<Option<Attestation>> {
        if !in_checked_set(kind) {
            return Ok(None);
        }
        self.presented()
    }

    /// Takes the `attest` member as the frame presents it, where it has one.
    ///
    /// # Errors
    ///
    /// A [`PErr`] where the member is refused ([`p_attest`]).
    fn presented(&mut self) -> PResult<Option<Attestation>> {
        match self.take_opt("attest") {
            None => Ok(None),
            Some(v) => p_attest(&v).map(Some).map_err(|e| PErr(format!("field 'attest': {e}"))),
        }
    }

    /// Takes `delegate`'s `new_id`, the wire's one principal id that *mints*.
    ///
    /// So it is the one held to [`MAX_MINTED_PRINCIPAL_ID`] at this door.
    /// Every other id field only *names* a principal: one some `delegate`
    /// registered is inside the range by this bound, and one nobody
    /// registered answers absent.
    ///
    /// # Errors
    ///
    /// A [`PErr`] where the field is missing or refused ([`p_minted_id`]).
    fn minted_id(&mut self, k: &'static str) -> PResult<u64> {
        self.field(k, p_minted_id)
    }

    fn usize(&mut self, k: &'static str) -> PResult<usize> {
        self.field(k, p_usize)
    }

    /// Takes an optional count.
    ///
    /// Absent and explicit `null` alike read `None`.
    ///
    /// # Errors
    ///
    /// A [`PErr`] naming the field where it is present and no count.
    fn usize_opt(&mut self, k: &'static str) -> PResult<Option<usize>> {
        match self.take_opt(k) {
            None => Ok(None),
            Some(v) => p_usize(&v).map(Some).map_err(|e| PErr(format!("field '{k}': {e}"))),
        }
    }

    /// Takes a required well-known slot, by its document number.
    ///
    /// # Errors
    ///
    /// A [`PErr`] where the field is missing or names no well-known slot
    /// ([`p_well_known_slot`]).
    fn well_known_slot(&mut self, k: &'static str) -> PResult<WellKnownSlot> {
        self.field(k, p_well_known_slot)
    }

    fn nat(&mut self, k: &'static str) -> PResult<Nat> {
        self.field(k, p_nat)
    }

    fn tum(&mut self, k: &'static str) -> PResult<Tumbler> {
        self.field(k, p_tum)
    }

    fn addr(&mut self, k: &'static str) -> PResult<Address> {
        self.field(k, p_addr)
    }

    fn addrs(&mut self, k: &'static str) -> PResult<Vec<Address>> {
        self.field(k, |v| p_list(v, p_addr))
    }

    /// Takes an optional list of addresses: absent and explicit `null`
    /// alike are the empty list (`take_opt`'s rule), and a present one is a
    /// wire list under [`MAX_WIRE_LIST`] — `count_v_by_home`'s `except`.
    ///
    /// # Errors
    ///
    /// A [`PErr`] where a present value is no array, is past the cap, or
    /// holds an element that is no address ([`p_list`], [`p_addr`]).
    fn addrs_opt(&mut self, k: &'static str) -> PResult<Vec<Address>> {
        self.list_opt(k, p_addr)
    }

    /// Takes an optional wire list, each element parsed by `f`.
    ///
    /// Absent and explicit `null` alike are the empty list (`take_opt`'s
    /// rule), and a present one is a wire list under [`MAX_WIRE_LIST`] —
    /// `count_v_by_home`'s `except`, and `line_numbers`' `positions` and
    /// `lines`.
    ///
    /// # Errors
    ///
    /// A [`PErr`] where a present value is no array, is past the cap, or
    /// holds an element `f` refuses ([`p_list`]).
    fn list_opt<T>(
        &mut self,
        k: &'static str,
        f: impl Fn(&Value) -> PResult<T>,
    ) -> PResult<Vec<T>> {
        match self.take_opt(k) {
            None => Ok(Vec::new()),
            Some(v) => p_list(&v, f).map_err(|e| PErr(format!("field '{k}': {e}"))),
        }
    }

    fn span(&mut self, k: &'static str) -> PResult<Span> {
        self.field(k, p_span)
    }

    fn spans(&mut self, k: &'static str) -> PResult<Vec<Span>> {
        self.field(k, |v| p_list(v, p_span))
    }

    fn vpos(&mut self, k: &'static str) -> PResult<VPos> {
        self.field(k, p_vpos)
    }

    fn vposes(&mut self, k: &'static str) -> PResult<Vec<VPos>> {
        self.field(k, |v| p_list(v, p_vpos))
    }

    fn vspecs(&mut self, k: &'static str) -> PResult<Vec<VSpec>> {
        self.field(k, |v| p_list(v, p_vspec))
    }

    /// Takes a `reinstate`'s ispans, in the shot's ispan form.
    ///
    /// They are one list under the wire's list cap.
    ///
    /// # Errors
    ///
    /// A [`PErr`] where the field is missing, or its list or an ispan in it is
    /// refused ([`p_list`], [`p_shot_ispan`]).
    fn shot_ispans(&mut self, k: &'static str) -> PResult<Vec<ShotIspan>> {
        self.field(k, |v| p_list(v, p_shot_ispan))
    }

    /// Takes an edit's members beside `doc` and `as_of` (wire.md
    /// §Arrangement, `edit` and `set_arrangement`): `changes`, then the
    /// optional `head` pair ([`p_extent_pair`]) and, where the changes
    /// place ispans — `set_arrangement`'s — the optional `base` pair and the
    /// optional `merge` object, whose member `sides` is a list of addresses
    /// under the cap and whose optional member `at` is the position of a
    /// marker put back (skep #870); absent and explicit `null` read alike as
    /// absent on the three and on `at`. A `merge` carried without a `head`
    /// is refused, the marker's head being the frame's, and a `merge.at`
    /// without a `base`, the marker being recorded only beside a base.
    ///
    /// A landing is `set_arrangement`'s alone. Where the changes mint
    /// values — `edit`'s — `base` and `merge` are not taken, so a frame
    /// carrying either is refused by `finish` as an unknown field, nothing
    /// written, and no `edit` row carries a landing's terms.
    ///
    /// `changes` is one wire list under [`MAX_WIRE_LIST`], each element an
    /// object of `at`, `width` and the one member `placing` names — `values`
    /// in `insert`'s write forms, or `ispans` in the shot's ispan form — and
    /// nothing else: `at` a V-position as `insert`'s is, `width` a natural.
    /// Three things are held here by arithmetic on the request, each ahead
    /// of the store: the values the frame mints over all its changes, to
    /// [`MAX_EDIT_VALUES`], each element's share asked before it is minted;
    /// the ispans it places over all its changes, to [`MAX_WIRE_ISPANS`] — the
    /// store's number for what one call places, so a draft's whole
    /// arrangement rides one frame up to it — the
    /// lists counted before any ispan is parsed; and the changes' order —
    /// each `at.ordinal` at or past `at.ordinal + width` of the change
    /// before it, so they are ascending and apart in the one state they are
    /// typed against. Whether a position is arranged is the store's to say.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] where `changes` is missing, is no array or is past the
    /// cap; naming the change — its index in `changes` — where one is no
    /// object of its three members, where a member of it is refused, where
    /// its values pass the frame's cap, or where it begins below the reach
    /// of the change before it; naming no entry where the frame's ispans pass
    /// the cap, where a present `head` is refused, and under
    /// [`Placing::Ispans`] where a present `base` or `merge` is refused, where
    /// `merge` stands without `head`, or where `merge.at` stands without
    /// `base`.
    fn edit(&mut self, placing: Placing) -> Result<Edit, Refusal> {
        let listed = self.take("changes")?;
        let entries = listed
            .as_array()
            .ok_or_else(|| PErr("field 'changes': expected a JSON array".into()))?;
        if entries.len() > MAX_WIRE_LIST {
            return Err(PErr(format!(
                "field 'changes': array has {} elements, past the {MAX_WIRE_LIST}-element wire cap",
                entries.len()
            ))
            .into());
        }
        // The ispans the frame places, counted off the lists before one is
        // parsed: each list rides the placed-ispans cap, and so does their
        // sum.
        if placing == Placing::Ispans {
            let ispans: usize = entries
                .iter()
                .filter_map(|change| change.get("ispans").and_then(Value::as_array))
                .map(Vec::len)
                .fold(0, usize::saturating_add);
            if ispans > MAX_WIRE_ISPANS {
                return Err(PErr(format!(
                    "field 'changes': the changes place {ispans} ispans, past the {MAX_WIRE_ISPANS}-ispan cap on one frame"
                ))
                .into());
            }
        }
        let mut changes: Vec<Change> = Vec::with_capacity(entries.len());
        let (mut minted, mut reach) = (0usize, Nat::from(0u8));
        for (k, entry) in entries.iter().enumerate() {
            let at_change = |e: PErr| Refusal(format!("field 'changes': [{k}]: {e}"), Some(k));
            let change = p_change(entry, placing, minted).map_err(at_change)?;
            if change.at.ordinal < reach {
                return Err(at_change(PErr(
                    "begins below the reach of the change before it; the changes are in one \
                     state's coordinates, ascending and apart"
                        .into(),
                )));
            }
            reach = &change.at.ordinal + &change.width;
            if let Placed::Values(values) = &change.placed {
                minted += values.len();
            }
            changes.push(change);
        }
        let head = self.extent_pair_opt("head")?;
        // A landing's terms ride `set_arrangement` alone: under `edit`
        // neither member is taken, and `finish` refuses the one a frame
        // carries.
        let (base, merge) = match placing {
            Placing::Values => (None, None),
            Placing::Ispans => {
                let base = self.extent_pair_opt("base")?;
                let merge = match self.take_opt("merge") {
                    None => None,
                    Some(v) => {
                        Some(p_set_merge(&v).map_err(|e| PErr(format!("field 'merge': {e}")))?)
                    }
                };
                (base, merge)
            }
        };
        if merge.is_some() && head.is_none() {
            return Err(PErr("field 'merge': carried without 'head', which is the marker's own".into()).into());
        }
        if merge.as_ref().is_some_and(|m| m.at.is_some()) && base.is_none() {
            return Err(PErr("field 'merge': 'at' carried without 'base', beside which alone a marker is recorded".into()).into());
        }
        Ok(Edit { changes, head, base, merge })
    }

    /// Takes an optional `{at, extent}` pair — a member and the extent read
    /// of it — absent and explicit `null` alike absent.
    ///
    /// # Errors
    ///
    /// A [`PErr`] where a present value is refused ([`p_extent_pair`]).
    fn extent_pair_opt(&mut self, k: &'static str) -> PResult<Option<Base>> {
        match self.take_opt(k) {
            None => Ok(None),
            Some(v) => p_extent_pair(&v).map(Some).map_err(|e| PErr(format!("field '{k}': {e}"))),
        }
    }

    fn slotarg(&mut self, k: &'static str) -> PResult<SlotArg> {
        self.field(k, p_slotarg)
    }

    fn specs(&mut self, k: &'static str) -> PResult<Vec<Spec>> {
        self.field(k, |v| p_list(v, p_spec))
    }

    fn asked_ispans(&mut self, k: &'static str) -> PResult<Vec<AskedIspan>> {
        self.field(k, |v| p_list(v, p_asked_ispan))
    }

    fn regions(&mut self, k: &'static str) -> PResult<Vec<RegionSpec>> {
        self.field(k, |v| p_list(v, p_region))
    }

    /// Takes a `compare` operand: one wire list of regions, each of which
    /// may carry `own` ([`p_compare_region`]).
    ///
    /// # Errors
    ///
    /// A [`PErr`] where the field is missing, or its list or a region in it
    /// is refused ([`p_list`], [`p_compare_region`]).
    fn compare_regions(&mut self, k: &'static str) -> PResult<Vec<CompareRegion>> {
        self.field(k, |v| p_list(v, p_compare_region))
    }

    fn vals(&mut self, k: &'static str) -> PResult<Vec<Val>> {
        self.field(k, p_values)
    }

    fn endset(&mut self, k: &'static str) -> PResult<Endset> {
        self.field(k, p_endset)
    }

    fn view(&mut self, k: &'static str) -> PResult<View> {
        self.field(k, p_view)
    }

    fn fourset(&mut self, k: &'static str) -> PResult<FourSet> {
        self.field(k, p_fourset)
    }

    /// Takes the three-valued publication flag on the minting ops (PUB-8.16).
    ///
    /// It is `absent | true | false`, with absent and explicit `null` reading
    /// the same absence (`take_opt`'s rule) → `None`.
    ///
    /// # Errors
    ///
    /// A [`PErr`] for any non-boolean value: a parse fault, never silently
    /// coerced.
    fn published(&mut self) -> PResult<Option<bool>> {
        match self.take_opt("published") {
            None => Ok(None),
            Some(v) => v
                .as_bool()
                .map(Some)
                .ok_or_else(|| PErr("field 'published': expected true or false".into())),
        }
    }

    /// Takes `insert`'s deposit declaration.
    ///
    /// It is PUB-9.13's declared horn (PUB-2.63): the field's value is the
    /// record class's type (PUB-2.64; RES-249), an address string, and absent
    /// — the field not sent — is the one spelling of `Undeclared`, an ordinary
    /// edit. So this field does not go through [`take_opt`](Self::take_opt):
    /// an explicit `null` is a declaration with nothing in it. Which types the
    /// deposit class holds is not this parse's to know: any T4-valid address
    /// declares, and M5's door tests it (`published_target` for a type the
    /// class does not hold). Both arms are written out, which is where M5 asks
    /// a reader to see which one is declared.
    ///
    /// # Errors
    ///
    /// A [`PErr`] for that explicit `null` and, like it, for `true` / `false`
    /// and any other non-address: a parse fault, never coerced to either arm.
    fn deposit(&mut self) -> PResult<Deposit> {
        match self.0.remove("deposit") {
            None => Ok(Deposit::Undeclared),
            Some(v) => {
                p_addr(&v).map(Deposit::Declared).map_err(|e| PErr(format!("field 'deposit': {e}")))
            }
        }
    }

    /// Takes `make_link`'s `replaces` member (PUB-5.15 (iii), (iv); RES-308).
    ///
    /// It is the state the record *replaces*, an address string — at the
    /// grant, the revocation a re-share follows — and absent, the field not
    /// sent, is the one spelling of the empty state, a first share's. So, as
    /// `deposit`, this does not go through [`take_opt`](Self::take_opt): an
    /// explicit `null` would be a member *present* with nothing in it, the one
    /// shape the entry frame's `replaces` row keeps apart from absent. Which
    /// address names the key's current state is not this parse's to know: any
    /// T4-valid address is a member, and the grant fold decides what it
    /// honors.
    ///
    /// # Errors
    ///
    /// A [`PErr`] for that explicit `null` — a parse fault, never coerced to
    /// either — and for any other value that is no wire address.
    fn replaces(&mut self) -> PResult<Option<Address>> {
        match self.0.remove("replaces") {
            None => Ok(None),
            Some(v) => p_addr(&v).map(Some).map_err(|e| PErr(format!("field 'replaces': {e}"))),
        }
    }

    /// Takes a paged read's continuation `k`: the go-on of the page before.
    ///
    /// Absent and explicit `null` alike read `None`, a first page.
    ///
    /// # Errors
    ///
    /// A [`PErr`] where the member is present and no go-on ([`p_go_on`]).
    fn go_on(&mut self, k: &'static str) -> PResult<Option<GoOn>> {
        match self.take_opt(k) {
            None => Ok(None),
            Some(v) => p_go_on(&v).map(Some).map_err(|e| PErr(format!("field '{k}': {e}"))),
        }
    }

    /// Takes a paged compare's continuation `k`: one go-on an operand.
    ///
    /// Absent and explicit `null` alike read `None`, a first page.
    ///
    /// # Errors
    ///
    /// A [`PErr`] where the member is present and no pair of go-ons
    /// ([`p_compare_go_on`]).
    fn compare_go_on(&mut self, k: &'static str) -> PResult<Option<CompareGoOn>> {
        match self.take_opt(k) {
            None => Ok(None),
            Some(v) => p_compare_go_on(&v).map(Some).map_err(|e| PErr(format!("field '{k}': {e}"))),
        }
    }

    /// Takes an optional machine-bounded number.
    ///
    /// Absent and explicit `null` alike read `None`.
    ///
    /// # Errors
    ///
    /// A [`PErr`] naming the field where it is present and no non-negative
    /// JSON integer.
    fn u64_opt(&mut self, k: &'static str) -> PResult<Option<u64>> {
        match self.take_opt(k) {
            None => Ok(None),
            Some(v) => p_u64(&v).map(Some).map_err(|e| PErr(format!("field '{k}': {e}"))),
        }
    }

    /// Takes the cursor `k`: absent ≡ null ≡ ⊥ (start of the enumeration).
    ///
    /// # Errors
    ///
    /// A [`PErr`] where the cursor is present and no wire address
    /// ([`Fields::opt_addr`]).
    fn cursor(&mut self, k: &'static str) -> PResult<Option<Address>> {
        self.opt_addr(k)
    }

    /// Takes an optional address field.
    ///
    /// Absent and explicit `null` alike read `None`.
    ///
    /// # Errors
    ///
    /// A [`PErr`] where the field is present and does not parse as an
    /// address.
    fn opt_addr(&mut self, k: &'static str) -> PResult<Option<Address>> {
        match self.take_opt(k) {
            None => Ok(None),
            Some(v) => p_addr(&v).map(Some).map_err(|e| PErr(format!("field '{k}': {e}"))),
        }
    }

    /// Takes the publish shot's own fields (wire v7.3, PUB-8.1; the link-sets
    /// design §5.7, THE REQUEST).
    ///
    /// `base` and `base_extent` travel together — a base without the extent
    /// its copy took is a base the composite cannot compose against
    /// (PUB-2.42), and an extent without a base measures nothing — so either
    /// both are present or neither is (the birth version, PUB-2.34); `draft`
    /// is optional, the rendering draft; `also` is optional, the family's
    /// other drafts whose identity the shot re-mints beside it (the Nelson
    /// way, B3-S10) — a wire list of addresses under [`MAX_WIRE_LIST`],
    /// distinct, none the `draft` itself, and carried only beside a `draft`,
    /// since a shot naming no rendering draft re-mints nothing; absent and
    /// the empty list alike are the one-draft shot, the form the marshal
    /// writes back; `keep_base` is a flag, the rendering draft's recorded
    /// base kept (skep #944), carried only beside a `draft` — absent, `null`
    /// and `false` alike are the draft's own publication, the form the
    /// marshal writes back; `ispans` is the client-rendered ispans, each
    /// ispan its origin, its start and its width, one list under
    /// [`MAX_WIRE_ISPANS`] — the whole arrangement, or with `stretches` the
    /// ispans of the change; `stretches` is optional, the stretches of the
    /// base those ispans replace: one wire list under [`MAX_WIRE_LIST`], each
    /// entry `{start, width, count}`, three naturals — `width` positions of
    /// the base from `start` on replaced by the next `count` entries of
    /// `ispans`. Absent and `null` alike are the whole form, the form the
    /// marshal writes back for it; a list is held to the shot by request
    /// arithmetic before any read, the store's own rule
    /// (`Shot::stretch_fault`): it rides a base, its entries are ascending
    /// and apart, none starts past `base_extent + 1` or reaches past
    /// `base_extent`, and their counts sum to `ispans`' length. The empty
    /// list is refused: it names no stretch, and the whole form is spelled
    /// by leaving the member out.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] where `base`, `base_extent`, `draft`, `also` or
    /// `keep_base` is present and refused, where one of `base` and
    /// `base_extent` comes without the other, where `also` or a set
    /// `keep_base` is carried without `draft`, where
    /// `ispans` is missing or refused, or where `stretches` is no array, is
    /// empty, is past the cap or rides no `base`; the two shapes of `also`
    /// judged entry by
    /// entry — an entry that is the `draft` itself, an entry repeating an
    /// earlier one — name the entry at fault in the `malformed` rejection's
    /// `site.index`, as [`Fields::places`] names its, and so does a
    /// `stretches` entry that is no object of its three members or that the
    /// arithmetic refuses.
    fn shot(&mut self) -> Result<Shot, Refusal> {
        let member = self.opt_addr("base")?;
        let extent = match self.take_opt("base_extent") {
            None => None,
            Some(v) => Some(p_nat(&v).map_err(|e| PErr(format!("field 'base_extent': {e}")))?),
        };
        let base = match (member, extent) {
            (Some(member), Some(extent)) => Some(Base { member, extent }),
            (None, None) => None,
            (Some(_), None) => {
                return Err(PErr("field 'base_extent': required beside 'base'".into()).into())
            }
            (None, Some(_)) => {
                return Err(PErr("field 'base_extent': carried without 'base'".into()).into())
            }
        };
        let draft = self.opt_addr("draft")?;
        // The family's other drafts, entry by entry, so an entry that is no
        // address names itself in `site.index` as the two shapes below do.
        let also: Vec<Address> = match self.take_opt("also") {
            None => Vec::new(),
            Some(v) => {
                let arr = v.as_array().ok_or_else(|| PErr("field 'also': expected a JSON array".into()))?;
                if arr.len() > MAX_WIRE_LIST {
                    return Err(PErr(format!(
                        "field 'also': array has {} elements, past the {MAX_WIRE_LIST}-element wire cap",
                        arr.len()
                    ))
                    .into());
                }
                arr.iter()
                    .enumerate()
                    .map(|(index, entry)| {
                        p_addr(entry).map_err(|e| Refusal(format!("field 'also': [{index}]: {e}"), Some(index)))
                    })
                    .collect::<Result<Vec<Address>, Refusal>>()?
            }
        };
        if !also.is_empty() && draft.is_none() {
            return Err(PErr(
                "field 'also': the family's other drafts are named beside the rendering draft, so 'draft' is required beside it"
                    .into(),
            )
            .into());
        }
        for (index, entry) in also.iter().enumerate() {
            if draft.as_ref() == Some(entry) {
                return Err(Refusal(
                    format!("field 'also': [{index}]: names the 'draft' itself; 'also' names the family's OTHER drafts"),
                    Some(index),
                ));
            }
            if also[..index].contains(entry) {
                return Err(Refusal(
                    format!("field 'also': [{index}]: repeats an earlier entry; each draft is named once"),
                    Some(index),
                ));
            }
        }
        // The rendering draft's base kept (skep #944): a flag, read only
        // beside the draft whose base it keeps.
        let keep_base = self.flag("keep_base")?;
        if keep_base && draft.is_none() {
            return Err(PErr(
                "field 'keep_base': the flag keeps the rendering draft's base, so 'draft' is required beside it".into(),
            )
            .into());
        }
        let ispans = self.field("ispans", p_ispans)?;
        // The stretch list, where the shot names its change: one wire list,
        // each entry at its index, then the request's own arithmetic — the
        // store's rule, asked of the shot as parsed, so the door and the
        // store cannot part on what a list of stretches is.
        let stretches = match self.take_opt("stretches") {
            None => Vec::new(),
            Some(v) => {
                let list = indexed_list(&v, "stretches", p_stretch)?;
                if list.is_empty() {
                    return Err(PErr(
                        "field 'stretches': names no stretch; a shot that sends its whole arrangement carries no 'stretches'"
                            .into(),
                    )
                    .into());
                }
                list
            }
        };
        let shot = Shot { base, draft, also, keep_base, ispans, stretches };
        if let Some(fault) = shot.stretch_fault() {
            let at = |index: usize, why: &str| Refusal(format!("field 'stretches': [{index}]: {why}"), Some(index));
            return Err(match fault {
                StretchFault::NoBase => PErr(
                    "field 'stretches': carried without 'base'; a stretch is a stretch of the base's positions".into(),
                )
                .into(),
                StretchFault::NotApart { index } => at(
                    index,
                    "starts at position 0 or below the reach of the entry before it; the stretches are in the base's coordinates, ascending and apart",
                ),
                StretchFault::StartPastExtent { index } => {
                    at(index, "starts past 'base_extent' + 1, the last boundary of the positions the copy took")
                }
                StretchFault::ReachPastExtent { index } => {
                    at(index, "replaces positions past 'base_extent'")
                }
                StretchFault::CountMismatch { index } => at(
                    index,
                    &format!(
                        "the entries' counts do not sum to the {} ispans the request carries; each stretch takes the next 'count' entries of 'ispans', and together every one",
                        shot.ispans.len()
                    ),
                ),
            });
        }
        Ok(shot)
    }

    /// Takes the publish shot's kept places (the link-sets design §5.7).
    ///
    /// `places` is a list parallel to `ispans` by index — each entry a
    /// V-position as `reinstate`'s `at` is spelled, the place the ispan held
    /// in the staging draft when the client composed the request, or `null`
    /// for an ispan with none. Absent, or every entry `null`, is today's shot
    /// and reads as the empty list; a shorter list is padded with `null` to
    /// `ispans`' length — so the value handed on is either empty or exactly as
    /// long as `ispans`, with a place in it, the form the marshal writes back.
    /// Outside the signed preimage, as `draft` is: the composer reads the
    /// shot alone, and this is read after it, against the ispans it took.
    ///
    /// A place stands beside ANY ispan, in a request naming a `draft` — the
    /// rendering draft's own position of that ispan: an ispan of THE RENDERING
    /// DRAFT's own identity, whose stated `origin` projects to the request's
    /// `draft`; an ispan of a draft `also` names, which the rendering draft
    /// holds by identity and is re-windowed at as at any ispan of its own (the
    /// `also` draft's own place for it rides `also_places`, §5.7 (viii));
    /// and an ispan of any published document's identity — a STRAY ispan of the
    /// document's own, its `origin` projecting to the trunk of `doc`, or an
    /// ispan of another document's words — which the client re-composed by
    /// reference to a correspondence record's published words where the
    /// draft still arranges the record's draft words (the design's "AND THE
    /// STRAY PLACES WITH THEM"; §5.5's counterpart first): whether such an
    /// ispan re-windows is the commit's to decide, through the records the
    /// caller may read, wherever homed, refusing `stray_place_unrecorded`
    /// where none covers it. One rule at both forms. A request naming no
    /// draft carries none, the re-window having no draft to window.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] where the member is no array; and, naming the entry in
    /// its `index` — the `malformed` rejection's `site.index` — where the
    /// list is longer than `ispans` (the first entry past them), where a
    /// non-null entry is no V-position, lies outside the content subspace
    /// (a kept place is a content position), or stands in a request naming
    /// no draft.
    fn places(&mut self, shot: &Shot) -> Result<Vec<Option<VPos>>, Refusal> {
        let Some(v) = self.take_opt("places") else { return Ok(Vec::new()) };
        let arr =
            v.as_array().ok_or_else(|| PErr("field 'places': expected a JSON array".into()))?;
        if arr.len() > shot.ispans.len() {
            return Err(Refusal(
                format!("field 'places': {} entries beside {} ispans", arr.len(), shot.ispans.len()),
                Some(shot.ispans.len()),
            ));
        }
        let drafted = shot.draft.is_some();
        let at = |index: usize, fault: &str| {
            Refusal(format!("field 'places': [{index}]: {fault}"), Some(index))
        };
        let mut out: Vec<Option<VPos>> = Vec::with_capacity(shot.ispans.len());
        for (index, entry) in arr.iter().enumerate() {
            if entry.is_null() {
                out.push(None);
                continue;
            }
            let place = p_vpos(entry).map_err(|e| at(index, &e.0))?;
            if !place.is_content() {
                return Err(at(index, "a kept place is a content position"));
            }
            if !drafted {
                return Err(at(index, "a kept place is a place in the rendering draft, which the request does not name"));
            }
            out.push(Some(place));
        }
        if out.iter().all(Option::is_none) {
            return Ok(Vec::new());
        }
        out.resize(shot.ispans.len(), None);
        Ok(out)
    }

    /// Takes each `also` draft's own kept places (the link-sets design §5.7
    /// (viii), every named draft re-windowed at its own kept places; skep
    /// #739).
    ///
    /// `also_places` is a list of entries, each `{"draft": ⟨address⟩,
    /// "places": [⟨V-position⟩ | null, …]}`: at most one entry per draft, its
    /// `draft` one the request's `also` names, its `places` parallel to
    /// `ispans` by index as the rendering draft's `places` is and no longer
    /// than it, so it rides `ispans`' own cap — a non-null entry the content V-position the ispan held IN
    /// THAT DRAFT when the client composed the request, read off that
    /// draft's image, or `null` for an ispan that draft is not re-windowed at.
    /// A place in draft A's list stands beside an ispan of A's own identity
    /// (whose stated `origin` projects to A) or beside an ispan of no named
    /// draft's identity — a stray, re-composed by reference to a record's
    /// published words, read through the records the caller may read; a
    /// place beside an ispan of THE RENDERING DRAFT's or of ANOTHER `also`
    /// draft's identity is refused, that draft alone being re-windowed at
    /// its own ispan, by its own list. An entry whose list is all `null` is
    /// dropped and a shorter list padded with `null` to `ispans`' length, so
    /// what is handed on holds one entry per draft that is re-windowed, each
    /// list exactly `ispans`' length with a place in it, in the order given —
    /// which the marshal writes back in `also`'s order. Absent, or every
    /// entry dropped, is a shot that re-windows no `also` draft and reads as
    /// the empty list. Outside the signed preimage, as `places` is. The
    /// outer list is bounded by `also` and each inner list by `ispans`, both
    /// under the wire cap already, so no cap of its own.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] where the member is no array, naming no entry; where
    /// the list holds more entries than `also` names drafts, naming the
    /// first entry past them; and, naming the entry's position in
    /// `also_places` — the `malformed` rejection's `site.index` — where an
    /// entry is no object of `draft` and `places`, where its `draft` is no
    /// address or not among `also`, or where it repeats an earlier entry's
    /// draft; and, naming the PLACE's position within the entry's list as
    /// [`Fields::places`] names its — where an entry's `places` is longer
    /// than `ispans` (the first place past them), or a place is no
    /// V-position, lies outside the content subspace, or stands beside an ispan
    /// of the rendering draft's or another `also` draft's identity.
    fn also_places(&mut self, shot: &Shot) -> Result<Vec<AlsoPlaces>, Refusal> {
        let Some(v) = self.take_opt("also_places") else { return Ok(Vec::new()) };
        let arr = v
            .as_array()
            .ok_or_else(|| PErr("field 'also_places': expected a JSON array".into()))?;
        if arr.len() > shot.also.len() {
            return Err(Refusal(
                format!(
                    "field 'also_places': {} entries beside {} drafts 'also' names; each draft's places are named at most once",
                    arr.len(),
                    shot.also.len()
                ),
                Some(shot.also.len()),
            ));
        }
        // Every named draft as the document it projects to: a place in one
        // draft's list beside an ispan of another named draft's identity is
        // that other draft's to carry, in its own list.
        let named: Vec<Address> = shot.named_drafts().collect();
        let at = |k: usize, fault: &str| Refusal(format!("field 'also_places': [{k}]: {fault}"), Some(k));
        let mut out: Vec<AlsoPlaces> = Vec::with_capacity(arr.len());
        for (k, entry) in arr.iter().enumerate() {
            let m = p_obj(entry, &["draft", "places"]).map_err(|e| at(k, &e.0))?;
            let draft = field(m, "draft", p_addr).map_err(|e| at(k, &e.0))?;
            if !shot.also.contains(&draft) {
                return Err(at(k, "names a draft 'also' does not name; an entry's draft is one of the family's other drafts the request names"));
            }
            if out.iter().any(|earlier| earlier.draft == draft) {
                return Err(at(k, "repeats an earlier entry's draft; each draft's places are named once"));
            }
            let list = need(m, "places").map_err(|e| at(k, &e.0))?;
            let list = list.as_array().ok_or_else(|| at(k, "places: expected a JSON array"))?;
            if list.len() > shot.ispans.len() {
                return Err(Refusal(
                    format!("field 'also_places': [{k}]: places: {} entries beside {} ispans", list.len(), shot.ispans.len()),
                    Some(shot.ispans.len()),
                ));
            }
            let this = trunk_of(&draft);
            let within = |index: usize, fault: &str| {
                Refusal(format!("field 'also_places': [{k}]: places: [{index}]: {fault}"), Some(index))
            };
            let mut places: Vec<Option<VPos>> = Vec::with_capacity(shot.ispans.len());
            for (index, (place, ispan)) in list.iter().zip(&shot.ispans).enumerate() {
                if place.is_null() {
                    places.push(None);
                    continue;
                }
                let place = p_vpos(place).map_err(|e| within(index, &e.0))?;
                if !place.is_content() {
                    return Err(within(index, "a kept place is a content position"));
                }
                let origin = trunk_of(&ispan.origin);
                if origin != this && named.contains(&origin) {
                    return Err(within(
                        index,
                        "a kept place in a draft's own list belongs to an ispan of that draft's identity or to an ispan of a published document's words; an ispan of the rendering draft's or of another 'also' draft's identity is re-windowed in that draft alone, at the place its own list carries",
                    ));
                }
                places.push(Some(place));
            }
            if places.iter().all(Option::is_none) {
                continue;
            }
            places.resize(shot.ispans.len(), None);
            out.push(AlsoPlaces { draft, places });
        }
        Ok(out)
    }

    fn successor(&mut self, k: &'static str) -> PResult<SuccessorSpec> {
        self.field(k, p_successor)
    }

    /// Takes a publication's members: the target, the shot, its kept places
    /// — the rendering draft's, and each `also` draft's own — and its
    /// deposits (the link-sets design §5.7).
    ///
    /// They are what a `publish` carries and what a `publish_cost` prices,
    /// read by this one parser in one order: the places parallel to the
    /// ispans the shot just took, so they are read against them, and each
    /// `also_places` entry's draft against the `also` list the shot took;
    /// the deposits' member positions read against the same ispans. The claim
    /// rides either form (skep #692) and names the rendering draft, so
    /// `draft` is required beside it at both. `require_head` is no deposit
    /// and is carried with them: it asks that the shot's base be the trunk's
    /// head, so `base` is required beside it at both forms.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] where a member is refused — the entry named where it is
    /// a place's or a deposit's — where `claim` is set and no `draft` is
    /// named, or where `require_head` is set and no `base` is.
    #[allow(clippy::type_complexity)]
    fn publication(
        &mut self,
    ) -> Result<(PublishTarget, Shot, Vec<Option<VPos>>, Vec<AlsoPlaces>, PublishDeposits), Refusal> {
        let target = self.publish_target()?;
        let claim = self.flag("claim")?;
        let require_head = self.flag("require_head")?;
        let shot = self.shot()?;
        if claim && shot.draft.is_none() {
            return Err(PErr("field 'claim': the edition claim names the rendering draft, so 'draft' is required beside it".into()).into());
        }
        if require_head && shot.base.is_none() {
            return Err(PErr("field 'require_head': the flag asks that the base be the trunk's head, so 'base' is required beside it".into()).into());
        }
        let places = self.places(&shot)?;
        let also_places = self.also_places(&shot)?;
        let deposits = self.deposits(&shot, &target, claim, require_head)?;
        Ok((target, shot, places, also_places, deposits))
    }

    /// Takes a `publish`'s target (the link-sets design §5.7, THE REQUEST):
    /// the document form or the mint form.
    ///
    /// The document form is `doc`, the published document the shot appends;
    /// the mint form is `mint: true` with `account`, the parent account the
    /// commit mints the edition under, `doc` ABSENT. `mint` is a flag:
    /// absent, `null` and `false` alike are the flag unset, which is the one
    /// spelling the marshal writes back for it. The edition claim's flag,
    /// `claim`, is no part of the target: it rides either form (skep #692)
    /// and the `publish` arm reads it into the deposits.
    ///
    /// # Errors
    ///
    /// A [`PErr`] where `mint` is no boolean, where `doc` or `account` is no
    /// address, and for the shapes that name no one form: `doc` beside
    /// `mint`, `account` without `mint`, `mint` without `account`, neither
    /// `doc` nor `account`.
    fn publish_target(&mut self) -> PResult<PublishTarget> {
        let mint = self.flag("mint")?;
        let doc = self.opt_addr("doc")?;
        let account = self.opt_addr("account")?;
        match (mint, doc, account) {
            (false, Some(doc), None) => Ok(PublishTarget::Document(doc)),
            (true, None, Some(account)) => Ok(PublishTarget::Mint { account }),
            (false, None, Some(_)) => Err(PErr("field 'account': carried without 'mint': true".into())),
            (false, None, None) => Err(PErr("missing field 'doc'".into())),
            (false, Some(_), Some(_)) => {
                Err(PErr("field 'account': carried beside 'doc'; the mint form names 'account' alone".into()))
            }
            (true, Some(_), _) => {
                Err(PErr("field 'doc': carried beside 'mint': true; the mint form names 'account' alone".into()))
            }
            (true, None, None) => Err(PErr("field 'account': required beside 'mint': true".into())),
        }
    }

    /// Takes a boolean flag: absent, `null` and `false` alike are unset.
    ///
    /// # Errors
    ///
    /// A [`PErr`] for any other non-boolean value.
    fn flag(&mut self, k: &'static str) -> PResult<bool> {
        match self.take_opt(k) {
            None => Ok(false),
            Some(v) => v.as_bool().ok_or_else(|| PErr(format!("field '{k}': expected true or false"))),
        }
    }

    /// Takes a `publish`'s four deposit lists (the link-sets design §5.7;
    /// the merge bridge lane, brief A) — `links`, `retract`, `read_with` and
    /// `supersede` — and the private rider beside `retract`, `originals`
    /// (§5.7 (vi′)), each optional and read as the empty list where absent
    /// — and carries, beside them, the two flags the caller read ahead of
    /// the shot: `claim`, the edition claim's, and `require_head`, which is
    /// no deposit.
    ///
    /// Each list is one wire list under [`MAX_WIRE_LIST`]. A `links` entry
    /// is `{home, ty, from, to, old?}` ([`p_link_entry`]); a `retract` entry
    /// a link address; a `read_with` entry a document address; a `supersede`
    /// entry a version member's address — the daughter the member takes
    /// in, whose membership of `doc`'s chain is the plan's question, not
    /// the codec's; an `originals` entry `{old, rest?}`
    /// ([`p_original_entry`]). The tags
    /// `member` and `edition` are admitted where an address is expected
    /// inside an entry — a home, an element of an address-form end —
    /// `edition` at the mint form alone; the member-position end form is
    /// read against the shot's ispans ([`p_end`]) — over ONE image of them
    /// for the whole frame, prepared at the first such end and read by
    /// every one after it, so the ispans are paid once a frame and never
    /// once an end. The board's own member, the
    /// base's ispans, is never read off the wire: it is left empty here, and a
    /// frame naming it meets the closed member set as any unknown field does.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] where a list is no array or is past the cap (no
    /// index), and naming the entry in its `index` — the `malformed`
    /// rejection's `site.index` — where an entry is refused.
    fn deposits(&mut self, shot: &Shot, target: &PublishTarget, claim: bool, require_head: bool) -> Result<PublishDeposits, Refusal> {
        let image = PositionImage::of(request_image(shot));
        let mints = target.mints();
        let links = match self.take_opt("links") {
            None => Vec::new(),
            Some(v) => indexed_list(&v, "links", |entry| p_link_entry(entry, mints, &image))?,
        };
        let retract = match self.take_opt("retract") {
            None => Vec::new(),
            Some(v) => indexed_list(&v, "retract", p_addr)?,
        };
        let originals = match self.take_opt("originals") {
            None => Vec::new(),
            Some(v) => indexed_list(&v, "originals", p_original_entry)?,
        };
        let read_with = match self.take_opt("read_with") {
            None => Vec::new(),
            Some(v) => indexed_list(&v, "read_with", p_addr)?,
        };
        let supersede = match self.take_opt("supersede") {
            None => Vec::new(),
            Some(v) => indexed_list(&v, "supersede", p_addr)?,
        };
        Ok(PublishDeposits { claim, links, retract, read_with, supersede, originals, require_head, base_ispans: Vec::new() })
    }
}

/// Parses one entry of a `publish`'s `originals` rider (the link-sets design
/// §5.7 (vi′)): `{"old": …, "rest"?: [i-spans…]}`.
///
/// `old` is the original's address; `rest` its words no copy of it ever
/// covered, in the I-span form ([`p_ispan_slot`]), absent and `null` alike
/// the empty rest. Whether `old` is the caller's, private, active and
/// claimed onto a mark the request retracts is the plan's question
/// (`original_refused`, by entry), not the codec's.
///
/// # Errors
///
/// A [`PErr`] where the entry is no object of those keys, `old` is missing
/// or no address, or `rest` is refused.
fn p_original_entry(v: &Value) -> PResult<OriginalEntry> {
    let m = p_obj(v, &["old", "rest"])?;
    let old = field(m, "old", p_addr)?;
    let rest = match m.get("rest") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => p_ispan_slot(v).map_err(|e| PErr(format!("rest: {e}")))?,
    };
    Ok(OriginalEntry { old, rest })
}

/// Parses one wire list whose entries' refusals name their index.
///
/// It is [`p_list`] — the one cap, counted before any element is parsed —
/// for the lists of a request that answer a refused entry by its position:
/// the fault carries the entry's index as the [`Refusal`]'s site, which
/// reaches the `malformed` rejection's `site.index`.
///
/// # Errors
///
/// A [`Refusal`] with no index where `v` is no array or is past
/// [`MAX_WIRE_LIST`], and with the entry's index where `f` refuses an
/// element.
fn indexed_list<T>(v: &Value, k: &str, f: impl Fn(&Value) -> PResult<T>) -> Result<Vec<T>, Refusal> {
    if let Some(n) = v.as_array().map(Vec::len).filter(|n| *n > MAX_WIRE_LIST) {
        return Err(PErr(format!(
            "field '{k}': array has {n} elements, past the {MAX_WIRE_LIST}-element wire cap"
        ))
        .into());
    }
    indexed(v, k, f)
}

/// Parses a list whose entries' refusals name their index, whatever its
/// length: [`indexed_list`] past its cap, and a landing's parts, which the
/// request's own bytes bound.
///
/// # Errors
///
/// A [`Refusal`] with no index where `v` is no array, and with the entry's
/// index where `f` refuses one.
fn indexed<T>(v: &Value, k: &str, f: impl Fn(&Value) -> PResult<T>) -> Result<Vec<T>, Refusal> {
    let arr = v.as_array().ok_or_else(|| PErr(format!("field '{k}': expected a JSON array")))?;
    arr.iter()
        .enumerate()
        .map(|(i, x)| f(x).map_err(|e| Refusal(format!("field '{k}': [{i}]: {e}"), Some(i))))
        .collect()
}

/// Parses one `links` entry of a `publish` (the link-sets design §5.7):
/// `{"home": …, "ty": …, "from": …, "to": …, "old"?: …}`.
///
/// `home` is the tag `member` or an address; `ty` an end in the address form
/// over addresses alone or the I-span form — a type names no address the
/// commit mints and no member position; `from` and `to` ends in any of the
/// three forms ([`p_end`]); `old` the original's address, absent for an
/// entry with none (an explicit `null` is refused, as `make_link`'s
/// `replaces` refuses one).
///
/// # Errors
///
/// A [`PErr`] where the entry is no object of those keys, a member is
/// missing or refused, `home` is the tag `edition` at the document form,
/// or `ty` carries a tag or the member-position form.
fn p_link_entry(v: &Value, mints: bool, image: &PositionImage) -> PResult<LinkEntry> {
    let m = p_obj(v, &["home", "ty", "from", "to", "old"])?;
    let home = field(m, "home", |v| p_named(v, mints))?;
    let ty = field(m, "ty", |v| p_end(v, mints, image))?;
    match &ty {
        EndArg::Addrs(named) if named.iter().any(|n| !matches!(n, NamedAddress::Address(_))) => {
            return Err(PErr("ty: a type slot names no address the commit mints (no tag)".into()));
        }
        EndArg::Member(_) => {
            return Err(PErr("ty: a type slot takes no member-position form".into()));
        }
        EndArg::Addrs(_) | EndArg::Spans(_) => {}
    }
    let from = field(m, "from", |v| p_end(v, mints, image))?;
    let to = field(m, "to", |v| p_end(v, mints, image))?;
    let old = match m.get("old") {
        None => None,
        Some(v) => Some(p_addr(v).map_err(|e| PErr(format!("old: {e}")))?),
    };
    Ok(LinkEntry { home, from, to, ty, old })
}

/// Parses an address or a tag standing for one the commit mints: the string
/// `member`, the string `edition` (at the mint form alone), else a wire
/// address.
///
/// # Errors
///
/// A [`PErr`] where `v` is the tag `edition` and the request mints no
/// edition, or is neither tag nor a wire address.
fn p_named(v: &Value, mints: bool) -> PResult<NamedAddress> {
    match v.as_str() {
        Some("member") => Ok(NamedAddress::Member),
        Some("edition") if mints => Ok(NamedAddress::Edition),
        Some("edition") => {
            Err(PErr("the tag 'edition' names the edition the request mints; this request mints none".into()))
        }
        _ => p_addr(v).map(NamedAddress::Address),
    }
}

/// Parses one end of a `links` entry (the link-sets design §5.7): the
/// address form `{"addrs": [addresses or tags…]}`, the I-span form
/// `{"spans": [i-spans…]}` ([`p_ispan_slot`]), or THE MEMBER-POSITION FORM
/// `{"member": [{"ordinal": n, "width": w}, …]}` — spans of the member's
/// positions inside `[1, placed]`, 1-based, each a natural as `reinstate`'s
/// `at` spells one — which must be CANONICAL: the lowest member positions
/// holding each value, consecutive positions merged, as M7's own
/// `member_end` spells them over the request's ispans, so one signed row
/// stands against one request.
///
/// `image` is the request's ispans as M7 prepared them for the frame
/// ([`PositionImage`]), and the form is JUDGED, never built: whether the
/// spans are their own canonical row is a search a span
/// ([`PositionImage::is_canonical`]), with no piece cut and no row spelled,
/// so an end costs its own spans whatever they resolve to. This parse
/// stands ahead of every budget, and the spans of one end can resolve to
/// pieces, and to a row, far past anything a budget would admit. Only the
/// one end a frame is refused for has its row spelled, and that to the
/// spans one list carries ([`PositionImage::canonical_row`]).
///
/// A V-spec array is admitted in no entry (the survey's ruling 7): the
/// ceremony sends I-spans or addresses, and the form is refused here.
///
/// # Errors
///
/// A [`PErr`] where `v` is a V-spec array or no object of exactly one of
/// the three keys, where the list under it is refused, where a member span
/// has a zero ordinal or width, lies outside the ispans' positions, or
/// passes `u64`, and where the member-position row is not its canonical
/// spelling — the refusal naming the spelling the request owes, whole
/// where one list could carry it and its first [`MAX_WIRE_LIST`] spans
/// where it runs on past them, which the refusal then says: such an end has
/// no member-position spelling a request can send.
fn p_end(v: &Value, mints: bool, image: &PositionImage) -> PResult<EndArg> {
    if v.is_array() {
        return Err(PErr(
            "a V-spec array is admitted in no publication entry: send {\"addrs\": […]}, {\"spans\": […]} or {\"member\": […]}".into(),
        ));
    }
    let m = p_obj(v, &["addrs", "spans", "member"])?;
    match (m.get("addrs"), m.get("spans"), m.get("member")) {
        (Some(a), None, None) => {
            Ok(EndArg::Addrs(p_list(a, |v| p_named(v, mints)).map_err(|e| PErr(format!("addrs: {e}")))?))
        }
        (None, Some(s), None) => {
            Ok(EndArg::Spans(p_ispan_slot(s).map_err(|e| PErr(format!("spans: {e}")))?))
        }
        (None, None, Some(p)) => {
            let spans = p_list(p, p_member_span).map_err(|e| PErr(format!("member: {e}")))?;
            let no_span = || {
                PErr("member: a span of the member's positions has a zero ordinal or width, or reaches past the positions the ispans place".into())
            };
            if image.is_canonical(&spans).ok_or_else(no_span)? {
                return Ok(EndArg::Member(spans));
            }
            // The one end the frame is refused for: its row, to the spans
            // one list carries.
            let (row, runs_on) = image.canonical_row(&spans, MAX_WIRE_LIST).ok_or_else(no_span)?;
            let owed = row
                .iter()
                .map(|s| format!("{{\"ordinal\":\"{}\",\"width\":\"{}\"}}", s.ordinal, s.width))
                .collect::<Vec<_>>()
                .join(",");
            let past = if runs_on {
                format!(", the first {MAX_WIRE_LIST} spans of a row that runs on past what one list carries")
            } else {
                String::new()
            };
            Err(PErr(format!(
                "member: not the canonical spelling — the lowest member positions holding each value, consecutive positions merged: [{owed}]{past}"
            )))
        }
        _ => Err(PErr("expected exactly one of 'addrs', 'spans' or 'member'".into())),
    }
}

/// Parses one span of the member-position form: `{"ordinal": n, "width": w}`,
/// each a natural spelled as `reinstate`'s `at` spells one, within `u64`.
///
/// # Errors
///
/// A [`PErr`] where `v` is no object of the two keys, a key is missing or
/// refused, or a value passes `u64`.
fn p_member_span(v: &Value) -> PResult<MemberSpan> {
    let m = p_obj(v, &["ordinal", "width"])?;
    let bounded = |n: Nat| u64::try_from(&n).map_err(|_| PErr("past 2^64 − 1".into()));
    let ordinal = field(m, "ordinal", |v| p_nat(v).and_then(bounded))?;
    let width = field(m, "width", |v| p_nat(v).and_then(bounded))?;
    Ok(MemberSpan { ordinal, width })
}

// ── leaf parsers, M1's values each through its validating constructors ──

/// Returns the offending text, bounded.
///
/// A refusal must not be a copy of the input it refuses. The wire-supplied
/// strings echoed below are bounded only by the request body, and a parse
/// fault is wrapped by each enclosing field, element and region on the way
/// out, so an unbounded echo is copied once per level and then again into
/// the response.
///
/// The cut is on a *character* boundary: the argument is arbitrary UTF-8 from
/// the wire, and a byte-index slice would panic on one. Applied where the
/// echoed value is wire-supplied and unbounded, and to every key
/// [`check_keys`] refuses, whatever its source; the transport's own echoes (a
/// path, a query parameter, a header line) are already bounded by the
/// request-head cap and are left as they are.
fn bounded(s: &str) -> String {
    const MAX: usize = 64;
    match s.char_indices().nth(MAX) {
        None => s.to_string(),
        Some((i, _)) => format!("{}… ({} bytes)", &s[..i], s.len()),
    }
}

/// Borrows a JSON string from the tree, for a caller that only reads the text.
///
/// So the hex forms decode off the frame's own bytes rather than off a copy
/// of them. [`p_string`] is this plus the copy, for the callers that keep
/// the text past `field`'s closure.
///
/// # Errors
///
/// A [`PErr`] where `v` is no string.
fn p_str(v: &Value) -> PResult<&str> {
    v.as_str().ok_or_else(|| PErr("expected a JSON string".into()))
}

fn p_string(v: &Value) -> PResult<String> {
    p_str(v).map(str::to_owned)
}

fn p_u64(v: &Value) -> PResult<u64> {
    v.as_u64().ok_or_else(|| PErr("expected a non-negative JSON integer".into()))
}

fn p_usize(v: &Value) -> PResult<usize> {
    usize::try_from(p_u64(v)?).map_err(|_| PErr("integer exceeds this platform's usize".into()))
}

/// Parses a well-known slot off its document number.
///
/// The number is a JSON integer, as the wire writes every count that is no
/// natural of unbounded width, and it names one of the slots M3 names
/// ([`WellKnownSlot`]): 2, the mailbox; 3, the bio; 4, the link page; 5,
/// the account's policy document. The type is M3's, so the numbers a frame
/// may carry are the numbers the store's fold admits a record at, by one
/// table.
///
/// # Errors
///
/// A [`PErr`] where `v` is no non-negative JSON integer — a string, a
/// fraction, a negative — or is a number no well-known slot has: doc 1's, a
/// number of the reserved block no slot is named at, an ordinary
/// document's.
fn p_well_known_slot(v: &Value) -> PResult<WellKnownSlot> {
    let number = p_u64(v)?;
    u32::try_from(number).ok().and_then(WellKnownSlot::named).ok_or_else(|| {
        PErr(format!(
            "{number} is no well-known slot (2 the mailbox, 3 the bio, 4 the link page, 5 the policy document)"
        ))
    })
}

/// Parses a principal id about to be *registered*.
///
/// It is held to the wire's exactly-representable range
/// ([`MAX_MINTED_PRINCIPAL_ID`]).
///
/// # Errors
///
/// A [`PErr`] where `v` is no non-negative integer or is past
/// [`MAX_MINTED_PRINCIPAL_ID`]: a parse fault like every other malformed
/// field — the ordinary `unparseable` rejection, no new code and no new
/// token — so the frame reaches no session gate, no lock and no store, and
/// nothing commits.
fn p_minted_id(v: &Value) -> PResult<u64> {
    let id = p_u64(v)?;
    if id > MAX_MINTED_PRINCIPAL_ID {
        return Err(PErr(format!(
            "{id} is past {MAX_MINTED_PRINCIPAL_ID} (2^53 - 1), the largest principal id a \
             JSON number carries exactly"
        )));
    }
    Ok(id)
}

/// Parses an ℕ value: canonically a decimal string.
///
/// A non-negative JSON integer is accepted leniently (canonical output is
/// always the string form).
///
/// # Errors
///
/// A [`PErr`] where `v` is neither a string nor a non-negative integer, or
/// is a string [`p_nat_str`] refuses.
fn p_nat(v: &Value) -> PResult<Nat> {
    match v {
        Value::Number(_) => p_u64(v).map(Nat::from),
        Value::String(s) => p_nat_str(s),
        _ => Err(PErr("expected a decimal string or non-negative integer".into())),
    }
}

/// Parses one decimal natural: a tumbler component or a natural field.
///
/// The [`MAX_NAT_DIGITS`] refusal comes *before* the radix conversion, so a
/// hostile digit run is never converted — the conversion is the expensive
/// half, and refusing after it would pay exactly the cost the cap exists to
/// avoid.
///
/// # Errors
///
/// A [`PErr`] where `s` is empty or holds a non-digit, then where it has
/// more than [`MAX_NAT_DIGITS`] digits, then where the conversion refuses
/// it.
fn p_nat_str(s: &str) -> PResult<Nat> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PErr(format!("'{}' is not a decimal natural", bounded(s))));
    }
    if s.len() > MAX_NAT_DIGITS {
        return Err(PErr(format!(
            "natural has {} digits, past the {MAX_NAT_DIGITS}-digit wire cap",
            s.len()
        )));
    }
    Nat::from_str(s).map_err(|e| PErr(format!("'{}': {e}", bounded(s))))
}

/// Parses a dotted-decimal tumbler under both of this codec's tumbler caps.
///
/// It is *the* bounded parse off the wire, and what makes
/// `MAX_NAT_DIGITS`'s "this is that place" true of every wire tumbler rather
/// than of frames alone. A route that takes one from a query string meets
/// the door a frame's tumbler meets, instead of reassembling it from this
/// module's two constants and another module's uncapped grammar. Both caps
/// are applied before the component they bound is converted (see
/// `p_nat_str`).
///
/// # Errors
///
/// `Err` carries the detail text; a caller wraps it in its own field name.
/// It names more than `MAX_TUMBLER_COMPONENTS` components, then a component
/// that is no decimal natural or has more than `MAX_NAT_DIGITS` digits, then
/// a component sequence the tumbler's own constructor refuses.
pub fn wire_tumbler(s: &str) -> Result<Tumbler, String> {
    let depth = s.split('.').count();
    if depth > MAX_TUMBLER_COMPONENTS {
        return Err(format!(
            "tumbler has {depth} components, past the \
             {MAX_TUMBLER_COMPONENTS}-component wire cap"
        ));
    }
    let comps = s.split('.').map(p_nat_str).collect::<PResult<Vec<Nat>>>().map_err(|e| e.0)?;
    Tumbler::new(comps).map_err(|e| format!("'{}': {e}", bounded(s)))
}

/// Parses a dotted-decimal address off the wire.
///
/// It is [`wire_tumbler`]'s capped parse refined by M1's `validate` — *the*
/// address door, as that function is the tumbler's, so the two steps that
/// make a wire address are composed once and a caller adds only the field
/// name its own grammar gives it.
///
/// The uncapped twin is `commits::classify::parse_dotted`, which refines its
/// own grammar the same way and states why a name that reached a *file* is
/// already past the budgets a client meets.
///
/// # Errors
///
/// `Err` carries the detail text: [`wire_tumbler`]'s refusals, then
/// `not a T4-valid address: …` for a tumbler `validate` refuses.
pub fn wire_address(s: &str) -> Result<Address, String> {
    validate(wire_tumbler(s)?).map_err(|e| format!("not a T4-valid address: {e}"))
}

/// Parses a tumbler from a JSON string, through [`wire_tumbler`].
///
/// It is the frame side's face of the one bounded parse.
///
/// # Errors
///
/// A [`PErr`] where `v` is no string, or [`wire_tumbler`] refuses it.
fn p_tum(v: &Value) -> PResult<Tumbler> {
    let s = v.as_str().ok_or_else(|| PErr("expected a dotted-decimal string".into()))?;
    wire_tumbler(s).map_err(PErr)
}

/// Parses an address from a JSON string, through [`wire_address`].
///
/// It is the frame side's face, as [`p_tum`] is [`wire_tumbler`]'s. The
/// non-string fault is `p_tum`'s verbatim: the two faces refuse the same
/// shape for the same reason.
///
/// # Errors
///
/// A [`PErr`] where `v` is no string, or [`wire_address`] refuses it.
fn p_addr(v: &Value) -> PResult<Address> {
    let s = v.as_str().ok_or_else(|| PErr("expected a dotted-decimal string".into()))?;
    wire_address(s).map_err(PErr)
}

/// What the changes of an edit's frame carry, by the name it came under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Placing {
    /// `edit`: each change mints `values`.
    Values,
    /// `set_arrangement`: each change places `ispans` by identity.
    Ispans,
}

/// Parses one change of an edit's frame (wire.md §Arrangement, `edit`).
///
/// It is an object of `at`, `width` and the member `placing` names, each
/// required: `at` a V-position in `insert`'s form, `width` a natural, then
/// `values` in `insert`'s write forms — held, with the `minted` values of
/// the changes before it, to [`MAX_EDIT_VALUES`] — or `ispans` in the shot's
/// ispan form, one wire list. The other name's member is an unknown key here.
///
/// # Errors
///
/// A [`PErr`] where `v` is no object of those three members alone, or one
/// of them is missing or refused.
fn p_change(v: &Value, placing: Placing, minted: usize) -> PResult<Change> {
    let member = match placing {
        Placing::Values => "values",
        Placing::Ispans => "ispans",
    };
    let m = p_obj(v, &["at", "width", member])?;
    let at = field(m, "at", p_vpos)?;
    let width = field(m, "width", p_nat)?;
    let placed = match placing {
        Placing::Values => Placed::Values(field(m, "values", |v| p_values_within(v, minted, &EDIT_VALUES))?),
        Placing::Ispans => Placed::Ispans(field(m, "ispans", p_ispans)?),
    };
    Ok(Change { at, width, placed })
}

/// Parses an edit's `merge` object (skep #870).
///
/// It holds `sides` and the optional `at`.
///
/// `sides` is a list of addresses under the wire's cap; `at`, absent or
/// `null` for a landing, is the position of the marker a take-back's undo
/// puts back, a non-negative integer as every position is.
///
/// # Errors
///
/// A [`PErr`] where `v` is no object, carries another key, or where `sides`
/// is missing or refused or a present `at` is no non-negative integer.
fn p_set_merge(v: &Value) -> PResult<SetMerge> {
    let m = p_obj(v, &["sides", "at"])?;
    let sides = field(m, "sides", |v| p_list(v, p_addr))?;
    let at = match m.get("at") {
        None | Some(Value::Null) => None,
        Some(v) => Some(Seq(p_u64(v).map_err(|e| PErr(format!("at: {e}")))?)),
    };
    Ok(SetMerge { sides, at })
}

/// Parses a go-on (wire.md §Value encodings, **Go-ons**): M8's [`GoOn`].
///
/// It is the object a short page hands back as `next` and a continuation
/// sends whole as `cur`: `at`, the next page's first content ordinal, a
/// natural; `surface`, the address of the arrangement the page was read
/// from; and `arranged_at`, that arrangement's position as the page read
/// it, a non-negative integer as every position is, absent and `null`
/// alike none.
///
/// # Errors
///
/// A [`PErr`] where `v` is no object of the three members alone, where
/// `at` or `surface` is missing or refused, or where a present
/// `arranged_at` is no non-negative integer.
fn p_go_on(v: &Value) -> PResult<GoOn> {
    let m = p_obj(v, &["arranged_at", "at", "surface"])?;
    let arranged_at = match m.get("arranged_at") {
        None | Some(Value::Null) => None,
        Some(v) => Some(Seq(p_u64(v).map_err(|e| PErr(format!("arranged_at: {e}")))?)),
    };
    Ok(GoOn { at: field(m, "at", p_nat)?, surface: field(m, "surface", p_addr)?, arranged_at })
}

/// Parses a paged compare's go-on (wire.md §Value encodings, **Go-ons**):
/// M6's [`CompareGoOn`].
///
/// It is the object a `compare_page` hands back as `next` and a
/// continuation sends whole as `cur`: `rho1` and `rho2`, each a go-on in
/// the one shape ([`p_go_on`]) — `at` the place in that operand its next
/// page begins at, `surface` the arrangement read there, `arranged_at` the
/// operand's position.
///
/// # Errors
///
/// A [`PErr`] where `v` is no object of the two members alone, or either
/// is missing or no go-on.
fn p_compare_go_on(v: &Value) -> PResult<CompareGoOn> {
    let m = p_obj(v, &["rho1", "rho2"])?;
    let operand = |k: &'static str| -> PResult<OperandGoOn> {
        let GoOn { at, surface, arranged_at } = field(m, k, p_go_on)?;
        Ok(OperandGoOn { at, surface, arranged_at })
    };
    Ok(CompareGoOn { rho1: operand("rho1")?, rho2: operand("rho2")? })
}

/// Guards which keys a sub-object may carry.
///
/// # Errors
///
/// A [`PErr`] where `v` is no object, or carries a key outside `allowed`:
/// unknown keys fail like unknown envelope fields do.
fn p_obj<'a>(v: &'a Value, allowed: &[&str]) -> PResult<&'a Map<String, Value>> {
    let m = v.as_object().ok_or_else(|| PErr("expected a JSON object".into()))?;
    check_keys(m, allowed).map_err(PErr)?;
    Ok(m)
}

/// Refuses any key outside `allowed`: *the* never-silent device.
///
/// It is applied wherever this crate accepts a JSON object it did not write
/// itself, the request envelope aside, whose leftover fields
/// `Fields::finish` refuses alike: a client's typo is a named failure, never
/// a field quietly ignored.
///
/// # Errors
///
/// `unknown field '…'`, naming a key outside `allowed`. It errors as a bare
/// `String` so the transport envelopes (whose faults are not `ParseError`s)
/// share it.
pub fn check_keys(m: &Map<String, Value>, allowed: &[&str]) -> Result<(), String> {
    match m.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) => Err(format!("unknown field '{}'", bounded(k))),
        None => Ok(()),
    }
}

fn need<'a>(m: &'a Map<String, Value>, k: &'static str) -> PResult<&'a Value> {
    m.get(k).ok_or_else(|| PErr(format!("missing field '{k}'")))
}

fn field<T>(
    m: &Map<String, Value>,
    k: &'static str,
    f: impl FnOnce(&Value) -> PResult<T>,
) -> PResult<T> {
    f(need(m, k)?).map_err(|e| PErr(format!("{k}: {e}")))
}

/// Parses one wire list, *the* place [`MAX_WIRE_LIST`] is enforced.
///
/// Every list on the request surface but `insert`'s `values` ([`p_values`])
/// passes here. The elements are counted before any is parsed, so an
/// over-length array is refused without building what it asked for.
///
/// # Errors
///
/// A [`PErr`] where `v` is no array, where it holds more than
/// [`MAX_WIRE_LIST`] elements, or where `f` refuses an element, the fault
/// prefixed with the element's index.
fn p_list<T>(v: &Value, f: impl Fn(&Value) -> PResult<T>) -> PResult<Vec<T>> {
    if let Some(n) = v.as_array().map(Vec::len).filter(|n| *n > MAX_WIRE_LIST) {
        return Err(PErr(format!("array has {n} elements, past the {MAX_WIRE_LIST}-element wire cap")));
    }
    p_each(v, f)
}

/// Parses each element of a list, whatever its length: [`p_list`] past its
/// cap, and a list inside a landing's part, whose limit is told by name
/// ([`land`]).
///
/// # Errors
///
/// A [`PErr`] where `v` is no array, or where `f` refuses an element, the
/// fault prefixed with its index.
fn p_each<T>(v: &Value, f: impl Fn(&Value) -> PResult<T>) -> PResult<Vec<T>> {
    let arr = v.as_array().ok_or_else(|| PErr("expected a JSON array".into()))?;
    arr.iter().enumerate().map(|(i, x)| f(x).map_err(|e| PErr(format!("[{i}]: {e}")))).collect()
}

fn p_span(v: &Value) -> PResult<Span> {
    let m = p_obj(v, &["start", "width"])?;
    let start = field(m, "start", p_tum)?;
    let width = field(m, "width", p_tum)?;
    Span::new(start, width).map_err(|e| PErr(format!("ill-formed span: {e}")))
}

fn p_vpos(v: &Value) -> PResult<VPos> {
    let m = p_obj(v, &["ordinal", "subspace"])?;
    Ok(VPos { subspace: field(m, "subspace", p_nat)?, ordinal: field(m, "ordinal", p_nat)? })
}

fn p_vspec(v: &Value) -> PResult<VSpec> {
    let m = p_obj(v, &["source", "span"])?;
    Ok(VSpec { source: field(m, "source", p_addr)?, span: field(m, "span", p_span)? })
}

/// Parses the ispans one frame places: *the* place [`MAX_WIRE_ISPANS`] is
/// enforced on a list.
///
/// A `publish`'s `ispans` and each change's `ispans` of a `set_arrangement`
/// pass here, each ispan through [`p_shot_ispan`]. The elements are counted
/// before any is parsed, as [`p_list`] counts its own.
///
/// # Errors
///
/// A [`PErr`] where `v` is no array, where it holds more than
/// [`MAX_WIRE_ISPANS`] ispans, or where an ispan is refused, the fault prefixed
/// with the ispan's index.
fn p_ispans(v: &Value) -> PResult<Vec<ShotIspan>> {
    let arr = v.as_array().ok_or_else(|| PErr("expected a JSON array".into()))?;
    if arr.len() > MAX_WIRE_ISPANS {
        return Err(PErr(format!(
            "array has {} ispans, past the {MAX_WIRE_ISPANS}-ispan cap on what one frame places",
            arr.len()
        )));
    }
    arr.iter().enumerate().map(|(i, x)| p_shot_ispan(x).map_err(|e| PErr(format!("[{i}]: {e}")))).collect()
}

/// Parses one entry of a `publish`'s `stretches` (wire.md §Arrangement,
/// `publish`): `{start, width, count}`, three naturals.
///
/// `start` is the first position of the base the stretch replaces, `width`
/// how many it replaces, `count` how many entries of `ispans` replace them.
/// A count no machine word holds is read as the largest one, which no list
/// of ispans reaches, so the request's arithmetic refuses it by name.
///
/// # Errors
///
/// A [`PErr`] where `v` is no object of the three members alone, or one of
/// them is missing or no natural.
fn p_stretch(v: &Value) -> PResult<ShotStretch> {
    let m = p_obj(v, &["count", "start", "width"])?;
    let count = field(m, "count", p_nat)?;
    Ok(ShotStretch {
        start: field(m, "start", p_nat)?,
        width: field(m, "width", p_nat)?,
        count: usize::try_from(&count).unwrap_or(usize::MAX),
    })
}

/// Parses a `{at, extent}` pair: a member and the content count read of it
/// (wire.md §Arrangement, `set_arrangement`'s `head` and `base`).
///
/// It is the shot's `base`/`base_extent` pair as one object: `at` an
/// address, `extent` a natural — M5's own [`Base`], the member and the
/// extent.
///
/// # Errors
///
/// A [`PErr`] where `v` is no object of `at` and `extent` alone, or either
/// is missing or refused.
fn p_extent_pair(v: &Value) -> PResult<Base> {
    let m = p_obj(v, &["at", "extent"])?;
    Ok(Base { member: field(m, "at", p_addr)?, extent: field(m, "extent", p_nat)? })
}

/// Parses one ispan of a publish shot (wire.md §Arrangement, `publish`).
///
/// The ispan is the origin document, the ispan's start, and its width — through
/// M5's own `Ispan::new`, so no zero-width ispan and no start that is not a full
/// element position survives the trust boundary.
///
/// # Errors
///
/// A [`PErr`] where `v` is no object of `i_start`, `origin` and `width`
/// alone, where one of the three is missing or refused, or where `Ispan::new`
/// refuses the ispan, its message passed on whole.
fn p_shot_ispan(v: &Value) -> PResult<ShotIspan> {
    let m = p_obj(v, &["i_start", "origin", "width"])?;
    let origin = field(m, "origin", p_addr)?;
    let i_start = field(m, "i_start", p_addr)?;
    let width = field(m, "width", p_nat)?;
    // M5's verdict is a whole message already — the clause broken, under the
    // ispan's own prefix ("ispan: …") — so the codec adds no frame of its own.
    let ispan = Ispan::new(i_start, width).map_err(|e| PErr(e.to_string()))?;
    Ok(ShotIspan { origin, ispan })
}

/// Parses a `make_link` endset slot (wire v5; the I-span form, W6 (a)).
///
/// It is a V-spec array (content-resolved, byte-identical to v4),
/// `{"addrs": [addresses…]}` — the names recorded verbatim, the same
/// addrs-object encoding as `edit_link`'s successor `ty` — or
/// `{"spans": [i-spans…]}`, content I-spans recorded verbatim
/// ([`p_ispan_slot`]).
///
/// # Errors
///
/// A [`PErr`] where `v` is neither an array nor an object, where the object
/// holds other than exactly one of `addrs` and `spans`, or where the array,
/// the `addrs` list or the `spans` list is refused.
fn p_slotarg(v: &Value) -> PResult<SlotArg> {
    match v {
        Value::Array(_) => Ok(SlotArg::Resolve(p_list(v, p_vspec)?)),
        Value::Object(_) => {
            let m = p_obj(v, &["addrs", "spans"])?;
            match (m.get("addrs"), m.get("spans")) {
                (Some(a), None) => {
                    Ok(SlotArg::Addrs(p_list(a, p_addr).map_err(|e| PErr(format!("addrs: {e}")))?))
                }
                (None, Some(s)) => {
                    Ok(SlotArg::Spans(p_ispan_slot(s).map_err(|e| PErr(format!("spans: {e}")))?))
                }
                _ => Err(PErr("expected exactly one of 'addrs' or 'spans'".into())),
            }
        }
        _ => Err(PErr(
            "expected a v-spec array, {\"addrs\": [addresses…]} or {\"spans\": [i-spans…]}".into(),
        )),
    }
}

/// Parses an I-span slot's list: `retrieve_i`'s I-spans, each as the span
/// the store holds (wire.md §Links (writes), the I-span form).
///
/// The list is one wire list ([`p_list`], the cap M7's slot budget); each
/// element is [`p_asked_ispan`]'s `{start, width}` turned into its span by
/// [`asked_ispan_extent`]. The shape the store demands of the span — a
/// content-subspace element start, the content clause — is M7's refusal
/// (`not_content_subspace`, by slot and index), not this parse's, as the
/// read by identity's shape is M10's: a span is well-formed here whatever
/// document it names.
///
/// # Errors
///
/// A [`PErr`] where `v` is no array, past the cap, or an element is refused
/// — its index prefixed.
fn p_ispan_slot(v: &Value) -> PResult<Vec<Span>> {
    p_list(v, |v| asked_ispan_extent(&p_asked_ispan(v)?))
}

/// Returns the span an I-span names: `width` positions from `start`.
///
/// It is the extent `Ispan::iextent` yields for the ispan of that start and
/// width — the start's tumbler, and the ordinal displacement at the start's
/// own length with `width` as its last component — built by arithmetic on
/// the two fields and no address check: a start that is no content element
/// position makes a span the store refuses by index, never a parse failure,
/// so a malformed slot answers the same classified bytes whatever its
/// document holds.
///
/// # Errors
///
/// A [`PErr`] where `width` is zero: a span over no position, which no
/// stored slot holds — M1's span constructor refuses the zero displacement
/// — so the form refuses it where a zero-width V-span is refused, at the
/// parse.
fn asked_ispan_extent(s: &AskedIspan) -> PResult<Span> {
    let start = s.start.tumbler().clone();
    let zeros = (1..start.len()).map(|_| Nat::from(0u32));
    let width = Tumbler::new(zeros.chain([s.width.clone()]))
        .expect("a width as long as its start is nonempty");
    Span::new(start, width).map_err(|_| PErr("width must be at least 1".into()))
}

fn p_spec(v: &Value) -> PResult<Spec> {
    let m = p_obj(v, &["doc", "span"])?;
    Ok(Spec { doc: field(m, "doc", p_addr)?, span: field(m, "span", p_span)? })
}

/// Parses one I-span of `retrieve_i` (wire.md §Content & provenance reads).
///
/// It is an I-address and a width — through M1's address door and the
/// natural's, so no malformed address survives the trust boundary. Its
/// shape — an element position at the start, a width of at least one — is
/// M10's own refusal (`not_content_subspace`, `empty_width`, by the span's
/// index), not this parse's: a span is well-formed here whatever document
/// it derives, and what it derives is M10's to judge.
///
/// # Errors
///
/// A [`PErr`] where `v` is no object of `start` and `width` alone, or where
/// either is missing or refused.
fn p_asked_ispan(v: &Value) -> PResult<AskedIspan> {
    let m = p_obj(v, &["start", "width"])?;
    Ok(AskedIspan { start: field(m, "start", p_addr)?, width: field(m, "width", p_nat)? })
}

fn p_region(v: &Value) -> PResult<RegionSpec> {
    region_of(p_obj(v, &["doc", "spans"])?)
}

/// Parses one region of a `compare` operand (wire.md §Content & provenance
/// reads, `compare`).
///
/// It is [`p_region`]'s `doc` and `spans` beside an optional `own` — absent,
/// `null` and `false` alike unset, as every flag on the wire reads — so a
/// region is read as named only where it says so. The member is `compare`'s
/// alone: `find_docs_containing`'s regions never float, and [`p_region`]
/// refuses `own` there as an unknown field.
///
/// # Errors
///
/// A [`PErr`] where `v` is no object of `doc`, `own` and `spans` alone,
/// where `doc` or `spans` is missing or refused, or where `own` is present
/// and no boolean.
fn p_compare_region(v: &Value) -> PResult<CompareRegion> {
    let m = p_obj(v, &["doc", "own", "spans"])?;
    let region = region_of(m)?;
    let own = match m.get("own") {
        None | Some(Value::Null) => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| PErr("own: expected true or false".into()))?,
    };
    Ok(CompareRegion { region, own })
}

/// Reads a region's `doc` and `spans` off an object whose keys are checked.
///
/// # Errors
///
/// A [`PErr`] where either member is missing or refused.
fn region_of(m: &Map<String, Value>) -> PResult<RegionSpec> {
    Ok(RegionSpec {
        doc: field(m, "doc", p_addr)?,
        spans: field(m, "spans", |v| p_list(v, p_span))?,
    })
}

/// Parses the `values` array of `insert`.
///
/// Each element is one of the four write forms (wire.md §Content values),
/// contributing zero or more values that concatenate in order.
///
/// What bounds the values the whole array mints is [`MAX_INSERT_VALUES`],
/// which [`p_val_form`] enforces against this accumulator before each element
/// mints into it — the array's element count bounds nothing on its own, since
/// one per-byte string mints one value per byte.
///
/// # Errors
///
/// A [`PErr`] where `v` is no array, or where [`p_val_form`] refuses an
/// element, the fault prefixed with the element's index.
fn p_values(v: &Value) -> PResult<Vec<Val>> {
    p_values_within(v, 0, &INSERT_VALUES)
}

/// A cap on the values one frame mints, and how its refusal names the frame.
struct ValueCap {
    /// The most values the frame may mint.
    most: usize,
    /// The frame, as the refusal says it: `one insert`.
    of: &'static str,
}

/// [`MAX_INSERT_VALUES`], an `insert`'s.
const INSERT_VALUES: ValueCap = ValueCap { most: MAX_INSERT_VALUES, of: "one insert" };

/// [`MAX_EDIT_VALUES`], an `edit`'s, over all its changes.
const EDIT_VALUES: ValueCap = ValueCap { most: MAX_EDIT_VALUES, of: "one edit" };

/// Parses a `values` array whose frame has minted `minted` values already.
///
/// It is [`p_values`]' body: an `insert`'s array is the frame's whole mint,
/// and an `edit`'s is one change's, counted with the changes' before it
/// against the frame's one cap.
///
/// # Errors
///
/// A [`PErr`] where `v` is no array, or where [`p_val_form`] refuses
/// an element, the fault prefixed with the element's index.
fn p_values_within(v: &Value, minted: usize, cap: &ValueCap) -> PResult<Vec<Val>> {
    let arr = v.as_array().ok_or_else(|| PErr("expected a JSON array".into()))?;
    let mut out = Vec::new();
    for (i, x) in arr.iter().enumerate() {
        p_val_form(x, &mut out, minted, cap).map_err(|e| PErr(format!("[{i}]: {e}")))?;
    }
    Ok(out)
}

/// Checks there is room for what an element is *about* to mint.
///
/// It is *the* place [`MAX_INSERT_VALUES`] is enforced, and
/// [`MAX_EDIT_VALUES`] beside it — `cap` the frame's, `minted` what the
/// frame has minted so far, the changes before this one's among it — and
/// enforced ahead of the mint rather than behind it. An element's whole contribution is
/// added in one call — one `extend`, or one `push` for an atom — so a check
/// that runs once the element has returned has already paid the peak the
/// cap exists to prevent: an 8 MiB per-byte string mints 8.4M [`Val`]s, each
/// its own `Arc` allocation, order 400 MB of live heap, for a frame that is
/// then refused. Asked in values — the unit the cap counts — and measured
/// against the accumulator, so an element's own length is never mistaken
/// for the budget it consumes.
///
/// # Errors
///
/// A [`PErr`] where `minted` with `adding` more would pass `cap`.
fn room(minted: usize, adding: usize, cap: &ValueCap) -> PResult<()> {
    if minted.saturating_add(adding) > cap.most {
        return Err(PErr(format!(
            "values mint more than the {}-value cap on {}",
            cap.most, cap.of
        )));
    }
    Ok(())
}

/// Returns the values one hex field will mint, read from its encoded text.
///
/// It reads the text without copying or decoding it, so [`room`] can refuse
/// before either. A non-string field needs no room; `field` below reports
/// its own fault.
///
/// # Errors
///
/// A [`PErr`] where the field `k` is missing.
fn hex_values(m: &Map<String, Value>, k: &'static str) -> PResult<usize> {
    Ok(need(m, k)?.as_str().map_or(0, |s| s.len() / 2))
}

/// Parses one element of a `values` array into `out` under `cap`, the frame
/// having minted `minted` values in its arrays before this one.
///
/// The per-byte forms (`"str"`, `{"hex"}`) mint one single-byte value per
/// byte — the substrate's text discipline, under which every interior byte
/// stays addressable — and admit the vacuous `""`. The atom forms
/// (`{"atom"}`, `{"atom_hex"}`) mint *one* composite value of all the bytes:
/// coarse granularity must be said, never fallen into; a zero-byte atom is
/// not expressible.
///
/// Every arm asks [`room`] for what it is about to add before it adds it,
/// `minted` and what `out` holds counted in, so an over-budget element mints
/// nothing — and on the hex path is never even decoded. An atom asks for
/// *one* value whatever its byte count, which is what a composite value is.
///
/// # Errors
///
/// A [`PErr`] where `v` is neither a string nor an object of exactly one of
/// `hex`, `atom` and `atom_hex`, where [`room`] refuses what it would mint,
/// where the form's text is no string or no even-length hex, or where an
/// atom has zero bytes.
fn p_val_form(v: &Value, out: &mut Vec<Val>, minted: usize, cap: &ValueCap) -> PResult<()> {
    let room = |out: &[Val], adding: usize| room(minted.saturating_add(out.len()), adding, cap);
    let m = match v {
        Value::String(s) => {
            room(out, s.len())?;
            out.extend(s.bytes().map(|b| Val::new(vec![b])));
            return Ok(());
        }
        Value::Object(_) => p_obj(v, &["atom", "atom_hex", "hex"])?,
        _ => {
            return Err(PErr(
                "expected a string or an object with one of 'hex', 'atom', 'atom_hex'".into(),
            ))
        }
    };
    if m.len() != 1 {
        return Err(PErr("expected exactly one of 'hex', 'atom', or 'atom_hex'".into()));
    }
    if m.contains_key("hex") {
        room(out, hex_values(m, "hex")?)?;
        let bytes = field(m, "hex", |v| p_hex(p_str(v)?))?;
        out.extend(bytes.into_iter().map(|b| Val::new(vec![b])));
    } else if m.contains_key("atom") {
        room(out, 1)?;
        let s = field(m, "atom", p_string)?;
        if s.is_empty() {
            return Err(PErr("atom: a zero-byte atom is not expressible".into()));
        }
        out.push(Val::new(s.into_bytes()));
    } else {
        room(out, 1)?;
        let bytes = field(m, "atom_hex", |v| p_hex(p_str(v)?))?;
        if bytes.is_empty() {
            return Err(PErr("atom_hex: a zero-byte atom is not expressible".into()));
        }
        out.push(Val::new(bytes));
    }
    Ok(())
}

fn p_hex(s: &str) -> PResult<Vec<u8>> {
    // The odd-length refusal comes first, because the pairing below drops
    // a trailing half-byte in silence — exactly the reading this check
    // exists to refuse.
    if !s.len().is_multiple_of(2) {
        return Err(PErr("hex string has odd length".into()));
    }
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Ok(hex_digit(pair[0])? * 16 + hex_digit(pair[1])?))
        .collect()
}

/// Parses any whole number of bytes of lowercase hex, or answers `None`.
///
/// It is [`parse_lower_hex`](skep_util::json::parse_lower_hex)'s
/// variable-width twin under the same case policy: the parse of the attest
/// store's `sig` (`feed-attest.log`), which this crate reads back only as
/// [`hex_string`](skep_util::json::hex_string) wrote it. An odd length is
/// refused ahead of the pairing, so no trailing half-byte is dropped in
/// silence.
pub(crate) fn parse_lower_hex_bytes(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Some((hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?))
        .collect()
}

/// Parses one hex character, case *folded*: the frame's hex policy.
///
/// `{"hex"}`, `{"atom_hex"}` and the `attest` member's `sig` are decoded to
/// bytes and never framed, so an uppercase digit means what a lowercase one
/// means.
///
/// # Errors
///
/// A [`PErr`] naming a character that is no hex digit in either case.
fn hex_digit(c: u8) -> PResult<u8> {
    hex_nibble(c.to_ascii_lowercase())
        .ok_or_else(|| PErr(format!("invalid hex digit '{}'", c as char)))
}

fn p_endset(v: &Value) -> PResult<Endset> {
    Ok(Endset::from_spans(p_list(v, p_span)?))
}

fn p_view(v: &Value) -> PResult<View> {
    match v.as_str() {
        Some("audit") => Ok(View::Audit),
        Some("active") => Ok(View::Active),
        Some("default") => Ok(View::Default),
        _ => Err(PErr("expected \"audit\", \"active\", or \"default\"".into())),
    }
}

/// Parses a slot constraint: `"any"`, `"empty"`, or a span array.
///
/// `"any"` drops out and `"empty"` annihilates. An empty array *is* the
/// empty constraint and normalizes onto `"empty"` — M8 documents the empty
/// endset as exactly that zero.
///
/// # Errors
///
/// A [`PErr`] where `v` is none of the three, or where the span array is
/// refused ([`p_list`]).
fn p_slotspec(v: &Value) -> PResult<SlotSpec> {
    match v {
        Value::String(s) if s == "any" => Ok(SlotSpec::Any),
        Value::String(s) if s == "empty" => Ok(SlotSpec::Empty),
        Value::Array(_) => {
            let spans = p_list(v, p_span)?;
            if spans.is_empty() {
                Ok(SlotSpec::Empty)
            } else {
                Ok(SlotSpec::Spans(Endset::from_spans(spans)))
            }
        }
        _ => Err(PErr("expected \"any\", \"empty\", or a span array".into())),
    }
}

fn p_fourset(v: &Value) -> PResult<FourSet> {
    let m = p_obj(v, &["from", "home", "to", "ty"])?;
    Ok(FourSet {
        home: field(m, "home", p_slotspec)?,
        from: field(m, "from", p_slotspec)?,
        to: field(m, "to", p_slotspec)?,
        ty: field(m, "ty", p_slotspec)?,
    })
}

/// Parses EditLink's successor: its two ends, and the type slot.
///
/// `from` and `to` are each a V-spec array (content-resolved) or
/// `{"spans": […]}` (content I-spans, recorded verbatim — W6 (a)); the type
/// slot is exactly one of `{"addrs": […]}` (address-denoting — the
/// identical encoding of `make_link`'s addrs form), `{"resolve": […]}`
/// (content-resolved) or `{"spans": […]}`, mirroring M10's `SlotArg`. An
/// `addrs` object on `from` or `to` is refused here: the narrowing M10's
/// successor keeps — an address-denoting successor end is not sent.
///
/// # Errors
///
/// A [`PErr`] where `v` is no object of `from`, `to` and `ty` alone, where
/// one of the three is missing or refused, where `from` or `to` is neither
/// an array nor a `spans` object, or where `ty` holds other than exactly one
/// of `addrs`, `resolve` and `spans`.
fn p_successor(v: &Value) -> PResult<SuccessorSpec> {
    let m = p_obj(v, &["from", "to", "ty"])?;
    Ok(SuccessorSpec {
        from: field(m, "from", p_successor_end)?,
        to: field(m, "to", p_successor_end)?,
        ty: field(m, "ty", p_successor_ty)?,
    })
}

/// Parses a successor's `from` or `to`: V-specs, or I-spans.
///
/// # Errors
///
/// A [`PErr`] where `v` is neither an array nor an object of `spans` alone,
/// or where the list is refused.
fn p_successor_end(v: &Value) -> PResult<SlotArg> {
    match v {
        Value::Array(_) => Ok(SlotArg::Resolve(p_list(v, p_vspec)?)),
        Value::Object(_) => {
            let m = p_obj(v, &["spans"])?;
            Ok(SlotArg::Spans(field(m, "spans", p_ispan_slot)?))
        }
        _ => Err(PErr("expected a v-spec array or {\"spans\": [i-spans…]}".into())),
    }
}

fn p_successor_ty(v: &Value) -> PResult<SlotArg> {
    let m = p_obj(v, &["addrs", "resolve", "spans"])?;
    match (m.get("addrs"), m.get("resolve"), m.get("spans")) {
        (Some(a), None, None) => {
            Ok(SlotArg::Addrs(p_list(a, p_addr).map_err(|e| PErr(format!("addrs: {e}")))?))
        }
        (None, Some(r), None) => {
            Ok(SlotArg::Resolve(p_list(r, p_vspec).map_err(|e| PErr(format!("resolve: {e}")))?))
        }
        (None, None, Some(s)) => {
            Ok(SlotArg::Spans(p_ispan_slot(s).map_err(|e| PErr(format!("spans: {e}")))?))
        }
        _ => Err(PErr("expected exactly one of 'addrs', 'resolve' or 'spans'".into())),
    }
}

#[cfg(test)]
mod tests;
