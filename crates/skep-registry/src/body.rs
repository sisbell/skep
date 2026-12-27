//! THE TWO BODIES THIS MODULE PINS — the BINDING's and the ENDPOINT's
//! (REG-1.86's table, its first two rows) — under THE CANONICAL RULE: the
//! credential records' admission sentence applied to a flat one-object body,
//! `parse(b)` answering a record only where `b == encode(parse(b))`. So each
//! body has ONE form: the sig-less projection a record-grade signature
//! ranges over is the one every reader re-derives, byte for byte, from the
//! bytes it parses, and a body spelled any other way — a space, a member out
//! of order, a non-shortest escape, a member twice — is no record at every
//! parser alike.
//!
//! THE ENCODING is the credential records' rule applied to a flat object:
//! `{"type":"<the row's string>"`, then the row's own members in the order
//! REG-1.86's table lists them (`prefix` for the binding, `origins` for the
//! endpoint), then `replaces` where present, then `sig` where present, `}` —
//! no whitespace outside strings, strings escaped by the shortest JSON
//! escapes and no others (`"`, `\`, the five named C0 controls, `\u00xx`
//! lowercase for the rest; nothing else escaped), no byte after the brace.
//!
//! WHAT THE PARSE CHECKS — every member's FORM, never its admissibility —
//! and what it leaves the record's reader are [`parse`]'s contract, stated
//! on it beside its stages. What it checks, THE TYPES CARRY: an address
//! member — `prefix` or `replaces` — is the [`Address`] it spells and the
//! origins are [`Origins`], never empty. So a reader takes each member as
//! the value it is and converts or checks nothing again, and every [`Body`]
//! a caller can build encodes to bytes [`parse`] admits, the cap aside — a
//! signer never signs a body the daemon then refuses for its form.
//!
//! THE CAP, [`MAX_REGISTRY_RECORD_BYTES`], counts every byte, `sig`
//! included: a body past it is refused before any tree is built, since a
//! JSON parser builds its whole tree before the first schema check. What it
//! is priced against — a signed body's size, and what a hostile body costs a
//! reader — the constant's own doc states. The cap is per kind (REG-1.86
//! (h)): this one is every body's but a registration request's, whose own
//! is `registration.rs`'s.
//!
//! THE CANONICAL MACHINERY IS ONE, AND SHARED: the stages every body of the
//! crate passes ahead of its own members — the cap, the text, the value,
//! the object (`object_under`), the number scan
//! (`holds_a_refused_number`), the member set (`names_only`) — the member
//! readers (`string_member`, `address_member`, `strings_member`), the one
//! spelling of an address (`address_of`) and the encoder's two writers
//! (`push_member_opening`, `escape_json_string`), with the refusals
//! [`ParseRefusal`] and the members' one table of names [`Member`]. The
//! registration kind's six bodies (`registration.rs`), the door's policy
//! document (`policy.rs`) and the owner's line past the check for secrets
//! (`allow_line.rs`) are parsed and encoded through them, each a type of its
//! own, so one rule admits every body and no second parser spells it.
//!
//! The other five body-bearing rows — the takedown record's base reading,
//! the disavowal, the two ground records, the org-chosen succession policy,
//! subtype rows all and none a kind — stand in the table ([`crate::rows()`])
//! with their `type` strings and have no parser here: their schemas are
//! pinned where their own rules land (REG-1.86 (h)).

use std::fmt::Write as _;

use serde_json::Value;
use skep_address::{validate, Address, Nat, Tumbler};

use crate::rows::Kind;

/// The most bytes a registry record body may carry, `sig` included, a body
/// past it refused ([`ParseRefusal::PastCap`]) before any parse — 16 KiB, a
/// term of the format, a wire constant (REG-1.86 (h)), and the cap of every
/// body but a registration REQUEST's, whose own is
/// [`crate::MAX_REGISTRATION_REQUEST_BYTES`]: the binding's, the endpoint's,
/// the registration's three answers' and its vouch's. A `sig` under
/// `mldsa65-ed25519` is 6,746 bytes of hex on its own, so a signed binding
/// is near seven kilobytes and a signed endpoint with a long list of
/// origins stays under this with room. The cap counts every byte, `sig`
/// included: a body of exactly 16 KiB is a record where it is canonical,
/// and one byte more is no record of either kind.
///
/// WHAT IT BOUNDS UNDER ATTACK, measured on a release build (Apple M1 Max):
/// the tree `serde_json` builds before the first schema check — at worst
/// some 125 times the body, a chain of one-member objects holding a
/// 632-byte B-tree leaf per five bytes, 2 MB at this cap — and the decimal
/// conversions of an address member, superlinear in one component's
/// digits: [`parse`] reads a component once and renders it twice, and a
/// verifier's [`Record::canonical_sigless`] renders it a third time, each
/// doubling of the digits multiplying a read by four (num-bigint's decimal
/// read is QUADRATIC) and a rendering by under three. One component filling
/// this cap, 16,352 digits, costs [`parse`] 1.1 ms and the verifier 0.45 ms
/// more, where a `sig` filling it costs [`parse`] 0.04 ms. A reader that
/// parses under a lock holds it that long per body, so the cap prices every
/// such lock: at the credential records' 128 KiB the same three conversions
/// cost 34 ms, some thirty times this cap's.
pub const MAX_REGISTRY_RECORD_BYTES: usize = 16 * 1024;

/// The two kinds whose bodies this module parses — the kind the caller names
/// for a parse, read off the link's type slot (REG-1.86 (a)) and never off
/// the body: the body's own `type` member is what [`parse`] holds AGAINST
/// the kind named, so nothing here maps a `type` string to a kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BodyKind {
    Binding,
    Endpoint,
}

impl BodyKind {
    /// The `type` member's string (REG-1.86 (a)), read off the kind's own
    /// row in the table ([`crate::Row::type_value`]) — what [`encode`]
    /// writes and [`parse`] holds the member to, so the table's column is
    /// the one spelling and the vector set, pinning the bytes, pins it.
    fn type_value(self) -> &'static str {
        let kind = match self {
            BodyKind::Binding => Kind::Binding,
            BodyKind::Endpoint => Kind::Endpoint,
        };
        kind.row().type_value.expect("the binding's and the endpoint's rows carry a body")
    }
}

/// THE BINDING's body (REG-1.86's table; REG-2.19): the prefix, written in
/// address form, and `replaces`, the link's address of the binding this one
/// replaces at that prefix, absent on an allocation — each the [`Address`]
/// its member spells. The prefix is what REG-2.19 calls the binding's "one
/// non-address term": the one term no slot of the link carries, written in
/// address form all the same; the account the binding binds it to rides the
/// link's target and is no member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub prefix: Address,
    pub replaces: Option<Address>,
}

/// THE ENDPOINT's body (REG-1.86's table; REG-1.9, REG-1.10): the org's
/// [`Origins`], and `replaces`, the link's address of the endpoint deposit
/// this one replaces in the org's doc 1, absent on the org's first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub origins: Origins,
    pub replaces: Option<Address>,
}

/// AN ENDPOINT's ORIGINS (REG-1.9): the org's ordered list, AT LEAST ONE
/// entry, the order load-bearing at the resolver's walk. Never empty: a list
/// of no origin is no value of this type, so `[]` — which no reader holds
/// ([`ParseRefusal::EmptyOrigins`]) — is a body no caller can build. Each
/// entry is the string the org wrote — any string, the empty one included —
/// and its admissibility, https or a self-authenticating origin with the
/// host term (REG-3.34, REG-3.35), is its reader's question, the
/// resolver's at its walk, never [`parse`]'s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origins(Vec<String>);

impl Origins {
    /// The origins `origins` in their order — `None` where there are none.
    pub fn new(origins: Vec<String>) -> Option<Origins> {
        (!origins.is_empty()).then_some(Origins(origins))
    }

    /// The origins in the org's order.
    pub fn as_slice(&self) -> &[String] {
        &self.0
    }

    /// The origins in the org's order, as the list they are.
    pub fn into_vec(self) -> Vec<String> {
        self.0
    }

    /// Borrowed origins in the org's order — the iterator `&Origins` walks.
    pub fn iter(&self) -> std::slice::Iter<'_, String> {
        self.0.iter()
    }
}

impl IntoIterator for Origins {
    type Item = String;
    type IntoIter = std::vec::IntoIter<String>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a> IntoIterator for &'a Origins {
    type Item = &'a String;
    type IntoIter = std::slice::Iter<'a, String>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

/// A body of one of the two kinds, its `sig` aside: the `type` its variant
/// names and the members REG-1.86's table lists for its row, `replaces`
/// among them — every member but the one REG-1.86 (e) reserves, `sig`,
/// which the registry's reads take no input from. [`Record`] holds the
/// `sig` beside it — [`parse`] holding it to its form alone, a string where
/// present, and a verifying reader trying its value for a verdict that
/// stands beside the read — and [`encode`] writes the two as the one body
/// they spell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Binding(Binding),
    Endpoint(Endpoint),
}

impl Body {
    /// The body's kind — the `type` member it is encoded under.
    pub fn kind(&self) -> BodyKind {
        match self {
            Body::Binding(_) => BodyKind::Binding,
            Body::Endpoint(_) => BodyKind::Endpoint,
        }
    }

    /// The `replaces` member, where the body carries one.
    pub fn replaces(&self) -> Option<&Address> {
        match self {
            Body::Binding(b) => b.replaces.as_ref(),
            Body::Endpoint(e) => e.replaces.as_ref(),
        }
    }
}

/// A parsed record: its [`Body`] and the `sig` member's string as it stands
/// — present or absent, the empty string included, which is a `sig` and
/// never `None`. What a verifier reads off a committed atom: `sig` the
/// signature under trial, and [`Record::canonical_sigless`] the sig-less
/// projection, which its `record` frame carries as row (5) — the frame, not
/// these bytes alone, being what the signature was made over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub body: Body,
    pub sig: Option<String>,
}

impl Record {
    /// The sig-less canonical projection (REG-1.86 (e)) — [`encode`] of the
    /// body with no `sig` — the bytes a record-grade signature ranges over,
    /// framed as the `record` grammar's row (5), skep-identity's
    /// `RecordRows::sigless_canonical_record`.
    pub fn canonical_sigless(&self) -> String {
        encode(&self.body, None)
    }
}

/// A body member beside `type` (REG-1.86's table), by the one name a body
/// spells it under: the name a parse reads the member by, an encoder writes
/// it under, and a refusal names — `type` aside, which opens every body and
/// whose every fault is [`ParseRefusal::WrongType`]. One table for every
/// body of the crate: the binding's and the endpoint's, the registration
/// kind's six, the door's policy document's and the owner's line's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Member {
    /// `prefix` — the binding's own member, and the approved answer's.
    Prefix,
    /// `origins` — the endpoint's own member.
    Origins,
    /// `replaces` — the link's address of the record this one replaces.
    Replaces,
    /// `sig` — the signature, where the record is signed.
    Sig,
    /// `door` — a request's door identifier.
    Door,
    /// `fresh` — a request's freshness value.
    Fresh,
    /// `shape` — a request's own row, by its ordinal path.
    Shape,
    /// `node` — a request's node account enrolment.
    Node,
    /// `board` — a fresh request's board root enrolment.
    Board,
    /// `signer` — the fingerprint of the key that signed a request's frame.
    Signer,
    /// `signature` — the applicant's signature over a request's frame.
    Signature,
    /// `node_address` — the approved answer's node account address.
    NodeAddress,
    /// `node_principal` — the approved answer's node account principal id.
    NodePrincipal,
    /// `board_address` — the approved answer's board root address.
    BoardAddress,
    /// `board_principal` — the approved answer's board root principal id.
    BoardPrincipal,
    /// `board_origin` — the approved answer's provisioned board's origin.
    BoardOrigin,
    /// `door_origin` — the approved answer's delegating board's origin.
    DoorOrigin,
    /// `collection_interval` — the approved answer's, and the policy's.
    CollectionInterval,
    /// `disposition` — the approved answer's disposition.
    Disposition,
    /// `policy` — the policy version an approved or a denied answer cites.
    Policy,
    /// `fault` — the refused answer's fault.
    Fault,
    /// `clause` — the denied answer's clause, by position.
    Clause,
    /// `fingerprints` — the vouch's thread key.
    Fingerprints,
    /// `admission` — the policy's admission mode.
    Admission,
    /// `vouches` — the policy's N, under n-vouches.
    Vouches,
    /// `approval` — the policy's approval hand.
    Approval,
    /// `intake` — the policy's intake homes.
    Intake,
    /// `intake_rate` — the policy's requests per window.
    IntakeRate,
    /// `intake_window` — the policy's window, in whole seconds.
    IntakeWindow,
    /// `intake_per_device` — the policy's requests per window for one key.
    IntakePerDevice,
    /// `stale_request_interval` — the policy's stale-request interval.
    StaleRequestInterval,
    /// `transcription_interval` — the policy's transcription interval.
    TranscriptionInterval,
    /// `contact` — the policy's out-of-band contact.
    Contact,
    /// `sponsors` — the policy's sponsoring class, at depth.
    Sponsors,
    /// `grounds` — the policy's citable clauses.
    Grounds,
    /// `fingerprint` — the owner's line's keyed fingerprint of a value.
    Fingerprint,
    /// `key` — the address that fingerprint's key was written at.
    Key,
    /// `dead_since` — the day since which a value let pass is dead.
    DeadSince,
}

impl Member {
    /// The member's name as a body spells it: what a parse reads the member
    /// by, what an encoder writes it under, and the tail of its refusal's
    /// token ([`ParseRefusal::token`]).
    pub(crate) fn name(self) -> &'static str {
        match self {
            Member::Prefix => "prefix",
            Member::Origins => "origins",
            Member::Replaces => "replaces",
            Member::Sig => "sig",
            Member::Door => "door",
            Member::Fresh => "fresh",
            Member::Shape => "shape",
            Member::Node => "node",
            Member::Board => "board",
            Member::Signer => "signer",
            Member::Signature => "signature",
            Member::NodeAddress => "node_address",
            Member::NodePrincipal => "node_principal",
            Member::BoardAddress => "board_address",
            Member::BoardPrincipal => "board_principal",
            Member::BoardOrigin => "board_origin",
            Member::DoorOrigin => "door_origin",
            Member::CollectionInterval => "collection_interval",
            Member::Disposition => "disposition",
            Member::Policy => "policy",
            Member::Fault => "fault",
            Member::Clause => "clause",
            Member::Fingerprints => "fingerprints",
            Member::Admission => "admission",
            Member::Vouches => "vouches",
            Member::Approval => "approval",
            Member::Intake => "intake",
            Member::IntakeRate => "intake_rate",
            Member::IntakeWindow => "intake_window",
            Member::IntakePerDevice => "intake_per_device",
            Member::StaleRequestInterval => "stale_request_interval",
            Member::TranscriptionInterval => "transcription_interval",
            Member::Contact => "contact",
            Member::Sponsors => "sponsors",
            Member::Grounds => "grounds",
            Member::Fingerprint => "fingerprint",
            Member::Key => "key",
            Member::DeadSince => "dead_since",
        }
    }
}

/// Why bytes are no record of the kind named — each its own cause, joined to
/// the daemon's refusal token by [`ParseRefusal::token`] — listed in the order of
/// a parse's stages, the members' causes answered member by member in the
/// order each parse states. One vocabulary for every body of the crate:
/// [`parse`]'s, [`crate::parse_registration`]'s, [`crate::parse_policy`]'s and
/// [`crate::parse_allow_line`]'s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseRefusal {
    /// Past the kind's cap ([`MAX_REGISTRY_RECORD_BYTES`], or a registration
    /// request's own): parsed by no reader at all.
    PastCap,
    /// The bytes are no UTF-8 text.
    NotUtf8,
    /// The text is no JSON value — a trailing non-whitespace byte included —
    /// or one a parse's value stage declines to read: a value nested deeper
    /// than it reads, a number too large for a 64-bit float, an escaped
    /// unpaired surrogate, a byte-order mark ahead of the value.
    NotJson,
    /// A JSON value that is no object.
    NotAnObject,
    /// A JSON number the body's form does not admit (REG-1.86 (d)), read
    /// over the whole value before any member is read: any number at all
    /// but a PRINCIPAL's — the approved answer's `node_principal` and
    /// `board_principal`, each standing directly at its member — and a
    /// principal that is no non-negative integer inside the
    /// exactly-representable range (AUTH-5.20). A number only in an
    /// occurrence the value stage did not keep — the earlier of a member
    /// spelled twice — is no `number`: the body answers the first stage its
    /// kept members fault at, [`ParseRefusal::NotCanonical`] where they
    /// fault at none. One too large for a 64-bit float, which the value
    /// stage reads as no value at all, is [`ParseRefusal::NotJson`] wherever
    /// it stands.
    Number,
    /// The `type` member is absent, no string, or not the string of the
    /// kind the caller named: a record of that kind it is not (REG-1.86 (a))
    /// — another row's name, and a parent row's (`"request"`, `"reply"`),
    /// which is the `type` of no body, among them.
    WrongType,
    /// A member beside the row's own, `replaces` where the row carries one,
    /// and `sig` ("NOTHING ELSE").
    UnknownMember,
    /// A member the row requires is absent.
    MissingMember(Member),
    /// A member that must be a string is not.
    NotAString(Member),
    /// A member that must parse as an address in dotted decimal does not —
    /// an entry of an array of addresses among them — the one spelling of
    /// that address included (no zero-padded component, no sign, every
    /// component a decimal natural, the whole T4-valid).
    NotAnAddress(Member),
    /// `origins` is no array of strings.
    OriginsNotStrings,
    /// `origins` is empty: "AT LEAST ONE entry", and `[]` is a body no
    /// reader holds.
    EmptyOrigins,
    /// A member that must be a JSON number — a principal — is another type.
    NotANumber(Member),
    /// A member that must be hex is not: sixty-four lowercase hex characters
    /// for a freshness value or a fingerprint — `fresh`, `signer`, an entry
    /// of `fingerprints`, `fingerprint` — and hex digits of either case, any count, for
    /// `signature`.
    NotHex(Member),
    /// A member that must be a string of decimal digits, at least one, is
    /// not: a count, an interval, a clause's position.
    NotDigits(Member),
    /// A member that must be a day of the calendar, `YYYY-MM-DD`, is not.
    NotADay(Member),
    /// A member that takes one of its row's stated values holds another:
    /// `disposition`, `fault`, `admission`.
    UnknownValue(Member),
    /// A member that must be an array of strings is not: `fingerprints`,
    /// `intake`, `grounds`.
    NotStrings(Member),
    /// The members each pass and the bytes are still not the canonical
    /// re-encoding of what they spell: whitespace outside strings, between
    /// the tokens or around the object; another member order; a member twice
    /// (the occurrence the value stage kept passing); a non-shortest escape;
    /// a principal in another spelling of its number. Whitespace is the one
    /// thing outside the object the value stage reads past: any other byte
    /// after the closing brace is [`ParseRefusal::NotJson`].
    NotCanonical,
}

impl ParseRefusal {
    /// The machine token: the cause's own name, a member name joined after
    /// a colon where the cause names one.
    pub fn token(&self) -> String {
        match self {
            ParseRefusal::PastCap => "past_cap".into(),
            ParseRefusal::NotUtf8 => "not_utf8".into(),
            ParseRefusal::NotJson => "not_json".into(),
            ParseRefusal::NotAnObject => "not_an_object".into(),
            ParseRefusal::Number => "number".into(),
            ParseRefusal::WrongType => "wrong_type".into(),
            ParseRefusal::UnknownMember => "unknown_member".into(),
            ParseRefusal::MissingMember(m) => format!("missing_member:{}", m.name()),
            ParseRefusal::NotAString(m) => format!("not_a_string:{}", m.name()),
            ParseRefusal::NotAnAddress(m) => format!("not_an_address:{}", m.name()),
            ParseRefusal::OriginsNotStrings => "origins_not_strings".into(),
            ParseRefusal::EmptyOrigins => "empty_origins".into(),
            ParseRefusal::NotANumber(m) => format!("not_a_number:{}", m.name()),
            ParseRefusal::NotHex(m) => format!("not_hex:{}", m.name()),
            ParseRefusal::NotDigits(m) => format!("not_digits:{}", m.name()),
            ParseRefusal::NotADay(m) => format!("not_a_day:{}", m.name()),
            ParseRefusal::UnknownValue(m) => format!("unknown_value:{}", m.name()),
            ParseRefusal::NotStrings(m) => format!("not_strings:{}", m.name()),
            ParseRefusal::NotCanonical => "not_canonical".into(),
        }
    }
}

impl std::fmt::Display for ParseRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.token())
    }
}

impl std::error::Error for ParseRefusal {}

/// THE ONE PARSER: the record `bytes` spell under the kind the caller names,
/// under the canonical rule — a record is answered only where `bytes ==
/// encode(parse(bytes))` — or why they are none. Total over any bytes: no
/// panic, and no tree past the cap.
///
/// WHAT A RECORD PROMISES, so its reader checks none of it again: it is of
/// THE KIND NAMED — `record.body.kind() == kind`, a [`Body::Binding`] under
/// [`BodyKind::Binding`] and a [`Body::Endpoint`] under
/// [`BodyKind::Endpoint`], so a caller that named the kind meets no other
/// variant; `encode(&record.body, record.sig.as_deref())` is `bytes`, byte
/// for byte; and `bytes` are at most [`MAX_REGISTRY_RECORD_BYTES`]. So bytes
/// that are a record under one kind are `wrong_type` under the other: a
/// record under one kind at most.
///
/// WHAT THE PARSE CHECKS IS THE FORM, NEVER THE ADMISSIBILITY (REG-1.86
/// (c), (d), (g)): `type` is the string of the kind THE CALLER NAMES — the
/// link's slot — and any other `type` is refused (`wrong_type`); NO MEMBER IS
/// A JSON NUMBER, anywhere in the body; no member stands beside the row's
/// own, `replaces` and `sig`; the ADDRESS MEMBERS — `prefix` and `replaces`,
/// the members written in address form — each spell an address in its one
/// dotted-decimal spelling; `origins` is a non-empty array of strings; and
/// `sig`, where present, is a string (REG-1.86 (e): "a STRING where signed
/// ops comes to write one"), the one form [`encode`] writes it in.
/// Whether an entry of `origins` is admissible — https or a
/// self-authenticating origin, the host term with it (REG-3.34, REG-3.35) —
/// is its reader's question, the resolver's at its walk, an entry being any
/// string the org wrote ([`Origins`]); whether an address member is
/// written in the LOCAL FORM of the board the record is homed on (REG-1.86
/// (c), (g)) is its writer's — a global-form address is spelled alike, and
/// no parse tells the two apart — and qualifying it by that board's node
/// prefix is its reader's, the two forms being one at the root (REG-1.64;
/// REG-1.86 (c)); whether `replaces` names the deposit current at the
/// record's position is the reader's currency rule (REG-1.10, REG-2.24);
/// and whether `sig` is a signature at all — the hybrid blob in hex, at a
/// width some row of skep-identity's `SIG_ALGS` takes — and whether it
/// verifies are a verifying reader's, its verdict beside the read (REG-1.86
/// (e)), every string being a `sig` here ([`Record`]). None is asked here.
///
/// THE STAGES, the first to fault naming the refusal ([`ParseRefusal`]): the cap;
/// the text; the value; the object; the number scan; `type`; the member set;
/// then each member's form, one member at a time — `replaces`, then `sig`,
/// then the row's own (`prefix` or `origins`), a required member's absence
/// answered at its own turn; then the canonical compare. So a body with two
/// faults answers the earlier stage's: `{"type":"binding","tier":"root"}`
/// is `unknown_member`, and `{"type":"binding","replaces":"x"}`
/// `not_an_address:replaces`.
///
/// THE VALUE STAGE is `serde_json`'s, and where RFC 8259 leaves a parser a
/// choice (§4, §6, §8.1, §8.2, §9) this parser adopts serde_json's as its
/// own. A member spelled twice is kept at its LAST occurrence, and every
/// stage after the value reads the kept one alone: a fault only an earlier
/// occurrence holds — a number, a wrong `type` — is named by none of them,
/// and the body answers the first stage its kept members fault at,
/// `not_canonical` where they fault at none. And serde_json reads no value —
/// `not_json` — from four texts RFC 8259 lets a parser refuse: a value
/// nested more than 127 objects and arrays deep, the body's own object
/// counted; a number too large for a 64-bit float (`1e400` — one that rounds
/// to zero, `1e-400`, is read, and is `number`); an escaped unpaired
/// surrogate (`"\ud800"`); and a byte-order mark ahead of the value, the one
/// of the four the vector set pins for every parser: a reader whose decoder
/// drops the mark before its compare would admit a body this parse refuses.
/// Past those choices `not_json` is RFC 8259's grammar, and every other
/// refusal is this schema's.
pub fn parse(kind: BodyKind, bytes: &[u8]) -> Result<Record, ParseRefusal> {
    let (text, mut object) = object_under(MAX_REGISTRY_RECORD_BYTES, bytes)?;
    if holds_a_refused_number(&object, &[]) {
        return Err(ParseRefusal::Number);
    }
    if object.get("type").and_then(Value::as_str) != Some(kind.type_value()) {
        return Err(ParseRefusal::WrongType);
    }
    let own = match kind {
        BodyKind::Binding => Member::Prefix,
        BodyKind::Endpoint => Member::Origins,
    };
    if !names_only(&object, &[own, Member::Replaces, Member::Sig]) {
        return Err(ParseRefusal::UnknownMember);
    }
    // The strings the record keeps — `sig` and the origins — are moved out of
    // the tree the parse owns; an address member is read where it stands.
    let replaces = address_member(&object, Member::Replaces)?;
    let sig = string_member(&mut object, Member::Sig)?;
    let body = match kind {
        BodyKind::Binding => {
            let prefix = address_member(&object, Member::Prefix)?
                .ok_or(ParseRefusal::MissingMember(Member::Prefix))?;
            Body::Binding(Binding { prefix, replaces })
        }
        BodyKind::Endpoint => {
            let origins = object
                .remove(Member::Origins.name())
                .ok_or(ParseRefusal::MissingMember(Member::Origins))?;
            let Value::Array(origins) = origins else {
                return Err(ParseRefusal::OriginsNotStrings);
            };
            let origins = origins
                .into_iter()
                .map(|o| match o {
                    Value::String(s) => Ok(s),
                    _ => Err(ParseRefusal::OriginsNotStrings),
                })
                .collect::<Result<_, _>>()?;
            let origins = Origins::new(origins).ok_or(ParseRefusal::EmptyOrigins)?;
            Body::Endpoint(Endpoint { origins, replaces })
        }
    };
    // THE ADMISSION SENTENCE: admit only where the input is the canonical
    // re-encoding of what it spells — by the public encoder itself, the
    // function a signer composes with, `sig` included.
    if encode(&body, sig.as_deref()) != text {
        return Err(ParseRefusal::NotCanonical);
    }
    Ok(Record { body, sig })
}

/// The largest JSON number a body may carry: `2^53 − 1`, the top of the
/// exactly-representable range the wire's numbers take (AUTH-5.20; REG-1.86
/// (d)). A principal id — the one number any body carries — is drawn inside
/// it, and one past it is no number of the form ([`ParseRefusal::Number`]).
pub const MAX_EXACT_NUMBER: u64 = (1 << 53) - 1;

/// Whether `n` lies inside the exactly-representable range — the one test
/// of it: the number scan's of a principal, and `Principal::new`'s.
pub(crate) fn exactly_representable(n: u64) -> bool {
    n <= MAX_EXACT_NUMBER
}

/// The stages every body passes ahead of its own members, under `cap`: the
/// cap, the text, the value, the object — the bytes as their text, and the
/// object's members as the value stage kept them.
///
/// `cap` is the most bytes the body may be, every byte counted; a parse
/// with no cap hands in `usize::MAX`.
///
/// # Errors
///
/// In order: [`ParseRefusal::PastCap`] past the cap, before any tree is
/// built; [`ParseRefusal::NotUtf8`]; [`ParseRefusal::NotJson`], the value
/// stage's own choices among them ([`parse`]'s doc); and
/// [`ParseRefusal::NotAnObject`].
pub(crate) fn object_under(
    cap: usize,
    bytes: &[u8],
) -> Result<(&str, serde_json::Map<String, Value>), ParseRefusal> {
    if bytes.len() > cap {
        return Err(ParseRefusal::PastCap);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ParseRefusal::NotUtf8)?;
    let value: Value = serde_json::from_str(text).map_err(|_| ParseRefusal::NotJson)?;
    let Value::Object(object) = value else { return Err(ParseRefusal::NotAnObject) };
    Ok((text, object))
}

/// Whether the object holds a JSON number its form does not admit (REG-1.86
/// (d)) — the number scan, over the whole value and ahead of every member.
///
/// A number is admitted at one place alone: standing directly at a member
/// of `principals`, a non-negative integer no greater than
/// [`MAX_EXACT_NUMBER`]. Every other number refuses: one at any other
/// member, one nested in an array or an object wherever it stands, and a
/// principal that is negative, a fraction, in exponent form or past the
/// range. A body whose row carries no principal hands in no member.
pub(crate) fn holds_a_refused_number(
    object: &serde_json::Map<String, Value>,
    principals: &[Member],
) -> bool {
    object.iter().any(|(name, value)| match value {
        Value::Number(n) if principals.iter().any(|m| m.name() == name) => {
            !n.as_u64().is_some_and(exactly_representable)
        }
        other => holds_a_number(other),
    })
}

/// Whether any value in the tree is a JSON number (REG-1.86 (d)).
fn holds_a_number(v: &Value) -> bool {
    match v {
        Value::Number(_) => true,
        Value::Array(items) => items.iter().any(holds_a_number),
        Value::Object(members) => members.values().any(holds_a_number),
        Value::Null | Value::Bool(_) | Value::String(_) => false,
    }
}

/// Whether the object names `type` and members of `known` alone — the
/// member set's test ("NOTHING ELSE", REG-1.86).
pub(crate) fn names_only(object: &serde_json::Map<String, Value>, known: &[Member]) -> bool {
    object.keys().all(|k| k == "type" || known.iter().any(|m| m.name() == k))
}

/// A string member, moved out of the tree: the string it holds, `None`
/// where the body carries no such member. Whether that absence is a fault
/// is the caller's.
///
/// # Errors
///
/// [`ParseRefusal::NotAString`] where the member is another JSON type.
pub(crate) fn string_member(
    object: &mut serde_json::Map<String, Value>,
    member: Member,
) -> Result<Option<String>, ParseRefusal> {
    match object.remove(member.name()) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(ParseRefusal::NotAString(member)),
    }
}

/// An array-of-strings member, moved out of the tree: its strings in their
/// order, `None` where the body carries no such member. Whether that
/// absence, or an empty array, is a fault is the caller's.
///
/// # Errors
///
/// [`ParseRefusal::NotStrings`] where the member is no array, or an entry
/// of it is no string.
pub(crate) fn strings_member(
    object: &mut serde_json::Map<String, Value>,
    member: Member,
) -> Result<Option<Vec<String>>, ParseRefusal> {
    let Some(value) = object.remove(member.name()) else { return Ok(None) };
    let Value::Array(items) = value else { return Err(ParseRefusal::NotStrings(member)) };
    items
        .into_iter()
        .map(|item| match item {
            Value::String(s) => Ok(s),
            _ => Err(ParseRefusal::NotStrings(member)),
        })
        .collect::<Result<Vec<String>, ParseRefusal>>()
        .map(Some)
}

/// An address member: the [`Address`] its string spells in its one
/// spelling ([`address_of`]), `None` where the body carries no such member.
/// Whether that absence is a fault is the caller's, as REG-1.86's table
/// makes it: `prefix` is required, `replaces` is not.
pub(crate) fn address_member(
    object: &serde_json::Map<String, Value>,
    member: Member,
) -> Result<Option<Address>, ParseRefusal> {
    match object.get(member.name()) {
        None => Ok(None),
        Some(Value::String(s)) => address_of(s).map(Some).ok_or(ParseRefusal::NotAnAddress(member)),
        Some(_) => Err(ParseRefusal::NotAString(member)),
    }
}

/// The address `s` spells in dotted decimal, where `s` is that address's
/// ONE spelling — its own rendering, the one an encoder writes an address
/// member as — else `None`. The rendering compare is the whole test: a
/// component is read by `Nat`'s parse, which admits a sign, `_` separators
/// and zero padding, and a rendering writes none of them; T4 validity is
/// `validate`'s.
pub(crate) fn address_of(s: &str) -> Option<Address> {
    let comps: Option<Vec<Nat>> = s.split('.').map(|c| c.parse::<Nat>().ok()).collect();
    let tumbler = Tumbler::new(comps?).ok()?;
    validate(tumbler).ok().filter(|address| address.to_string() == s)
}

/// THE CANONICAL FORM — the one byte string a body has, with its `sig` where
/// one is given: what a signer composes (with `None`, then with the `sig` it
/// made), what a verifier re-spells, and what [`parse`] holds its input to.
///
/// TOTAL, AND IT MEASURES NOTHING: every body encodes, with any `sig`, and
/// the result is a record at [`parse`] — under `body.kind()`, of that body
/// and that `sig` — exactly where it is at most [`MAX_REGISTRY_RECORD_BYTES`];
/// one byte past, it is `past_cap`. The measure is the composer's, taken on
/// the SIGNED bytes before they are deposited: the `sig` counts inside the
/// cap (the cap's doc prices a signed body), so a body whose sig-less form
/// is far under the cap can be past it signed.
pub fn encode(body: &Body, sig: Option<&str>) -> String {
    let mut out = String::with_capacity(256);
    out.push_str("{\"type\":\"");
    out.push_str(body.kind().type_value());
    out.push('"');
    match body {
        Body::Binding(b) => {
            push_member_opening(Member::Prefix, &mut out);
            escape_json_string(&b.prefix.to_string(), &mut out);
        }
        Body::Endpoint(e) => {
            push_member_opening(Member::Origins, &mut out);
            out.push('[');
            for (i, origin) in e.origins.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                escape_json_string(origin, &mut out);
            }
            out.push(']');
        }
    }
    if let Some(replaces) = body.replaces() {
        push_member_opening(Member::Replaces, &mut out);
        escape_json_string(&replaces.to_string(), &mut out);
    }
    if let Some(sig) = sig {
        push_member_opening(Member::Sig, &mut out);
        escape_json_string(sig, &mut out);
    }
    out.push('}');
    out
}

/// A member's opening in the canonical form (REG-1.86 (h)), `,"<name>":` —
/// the comma ahead of it and its name as [`Member::name`] spells it, the
/// name a parse reads the member by — so the two sides of the canonical
/// rule spell every member alike.
pub(crate) fn push_member_opening(member: Member, out: &mut String) {
    out.push_str(",\"");
    out.push_str(member.name());
    out.push_str("\":");
}

/// A JSON string in the canonical escaping — the credential records' rule:
/// `"` and `\` escaped, the five named C0 controls by their short escapes,
/// the remaining C0 controls as `\u00xx` in lowercase hex, and nothing else
/// escaped.
pub(crate) fn escape_json_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{09}' => out.push_str("\\t"),
            '\u{0a}' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\u{0d}' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

// What only this module's privates can show: the one-spelling reader
// `address_of`, and the codec's cases built through it. The bodies' public
// face is tested from outside, in `tests/it/body.rs` and its child `laws`.
#[cfg(test)]
mod tests {
    use super::*;

    fn address(s: &str) -> Address {
        address_of(s).expect("an address in its one spelling")
    }

    fn binding(prefix: &str, replaces: Option<&str>) -> Body {
        Body::Binding(Binding { prefix: address(prefix), replaces: replaces.map(address) })
    }

    fn origins(list: &[&str]) -> Origins {
        Origins::new(list.iter().map(|o| o.to_string()).collect()).expect("at least one origin")
    }

    /// The canonical rule read from both sides: a body's encoding parses to
    /// itself, with and without a `sig`, and the parse's sig-less projection
    /// is the encoding with none.
    #[test]
    fn encode_then_parse_is_a_fixpoint() {
        let body = Body::Endpoint(Endpoint {
            origins: origins(&["https://acme.example", "http://x.onion"]),
            replaces: Some(address("1.0.2.0.1.0.2.1")),
        });
        for sig in [None, Some("ab"), Some("")] {
            let text = encode(&body, sig);
            let record = parse(BodyKind::Endpoint, text.as_bytes()).expect("canonical");
            assert_eq!(record.body, body);
            assert_eq!(record.sig.as_deref(), sig);
            assert_eq!(record.canonical_sigless(), encode(&body, None));
            assert_eq!(encode(&record.body, record.sig.as_deref()), text);
        }
        assert_eq!(
            encode(&binding("1.5", None), None),
            r#"{"type":"binding","prefix":"1.5"}"#
        );
    }

    /// The address form is one spelling: a sign, a separator, a zero-padded
    /// component, an empty component and a T4-invalid tumbler are each
    /// refused.
    #[test]
    fn the_address_form_is_one_spelling() {
        for ok in ["1", "1.5", "1.0.1.0.1.0.2.3", "1.1.0.1"] {
            assert!(address_of(ok).is_some(), "{ok}");
        }
        for bad in ["", "+1.5", "1_0.5", "01.5", "1..5", "1.5.", "1.5.0", "a", "1.5 ", "1.-5"] {
            assert!(address_of(bad).is_none(), "{bad}");
        }
    }

    /// THE PARSE READS A SPELLING, NEVER WHICH FORM — LOCAL OR GLOBAL — IT IS
    /// WRITTEN IN (REG-1.86 (c), (f)): Legal's prefix in its board's local
    /// form, `1.3`, and in the global form, `1.5.3`, are each a binding of the
    /// address it spells — which form a member takes is its writer's to hold,
    /// and no parse can see it.
    #[test]
    fn the_parse_cannot_tell_a_local_form_from_a_global_one() {
        for prefix in ["1.3", "1.5.3"] {
            let text = format!(r#"{{"type":"binding","prefix":"{prefix}"}}"#);
            let record = parse(BodyKind::Binding, text.as_bytes()).expect("a binding");
            assert_eq!(record.body, binding(prefix, None), "{prefix}");
        }
    }

    /// EVERY BODY A CALLER CAN BUILD IS A RECORD, at bodies a hand chose:
    /// what the parse checks, the types carry — an address member an
    /// `Address`, the origins one or more — so these bodies, their strings
    /// holding every C0 control, a quote, a backslash and text past ASCII,
    /// each with each of three `sig`s, encode to bytes the parse admits as
    /// that body; and no `Origins` is empty. The law over bodies no hand
    /// chose is the integration suite's (`tests/it/body/laws.rs`).
    #[test]
    fn every_body_a_caller_builds_encodes_to_a_record() {
        assert_eq!(Origins::new(Vec::new()), None);
        let controls: String = (0u8..0x20).map(char::from).collect();
        let bodies = [
            binding("1", None),
            binding("1.18446744073709551616", Some("1.0.1.0.1.0.2.18446744073709551616")),
            Body::Endpoint(Endpoint {
                origins: origins(&[&controls, "\"\\/é\u{7f}\u{2028}", ""]),
                replaces: Some(address("1.0.2.0.1.0.2.1")),
            }),
        ];
        for body in bodies {
            for sig in [None, Some(""), Some("\u{0}\"ab")] {
                let record = parse(body.kind(), encode(&body, sig).as_bytes()).expect("a record");
                assert_eq!((&record.body, record.sig.as_deref()), (&body, sig));
            }
        }
    }

    /// The cap bounds the parse, never a record: a body one byte past it is
    /// refused before any tree is built, a binding signed under
    /// `mldsa65-ed25519` — its `sig` 6,746 hex characters — is well under
    /// it, and the `sig` counts inside it: a binding signed up to exactly the
    /// cap is a record, and one `sig` byte more — which `encode`, measuring
    /// nothing, writes whole — is past it.
    #[test]
    fn the_cap_bounds_the_parse() {
        assert_eq!(MAX_REGISTRY_RECORD_BYTES, 16_384);
        let signed = encode(&binding("1.5", None), Some(&"ab".repeat(3373)));
        assert!(signed.len() < MAX_REGISTRY_RECORD_BYTES / 2, "{}", signed.len());
        assert!(parse(BodyKind::Binding, signed.as_bytes()).is_ok());
        let mut padded = b"{".to_vec();
        padded.resize(MAX_REGISTRY_RECORD_BYTES + 1, b' ');
        assert_eq!(parse(BodyKind::Binding, &padded), Err(ParseRefusal::PastCap));
        padded.truncate(MAX_REGISTRY_RECORD_BYTES);
        assert_eq!(parse(BodyKind::Binding, &padded), Err(ParseRefusal::NotJson), "at the cap: parsed, and no JSON");
        let around_the_sig = encode(&binding("1.5", None), Some("")).len();
        let sig = "a".repeat(MAX_REGISTRY_RECORD_BYTES - around_the_sig);
        let at_cap = encode(&binding("1.5", None), Some(&sig));
        assert_eq!(at_cap.len(), MAX_REGISTRY_RECORD_BYTES);
        let record = parse(BodyKind::Binding, at_cap.as_bytes()).expect("a record at the cap");
        assert_eq!(record.sig.as_deref(), Some(sig.as_str()));
        let one_past = encode(&binding("1.5", None), Some(&format!("{sig}a")));
        assert_eq!(one_past.len(), MAX_REGISTRY_RECORD_BYTES + 1, "encode measures nothing");
        assert_eq!(parse(BodyKind::Binding, one_past.as_bytes()), Err(ParseRefusal::PastCap));
    }
}
