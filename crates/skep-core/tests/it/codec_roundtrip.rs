//! Codec contract tests, transport-only: every `Op` variant round-trips
//! through the canonical encoding, every `Response` shape marshals
//! deterministically, and the wire name tables (op names, rejection codes)
//! are pinned so a rename upstream cannot silently change the protocol.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::Value;
use skep_address::{validate, Address, Nat, Span, SpanSet, Tumbler};
use skep_arrangement::{
    Base, Change, Edit, Marker, Placed, Ispan, IspanError, SetMerge, Shot, ShotIspan, ShotStretch, Stretch,
    VPos, VSpec, MAX_PLACED_ISPANS,
};
use skep_content::Val;
use skep_discovery::{FourSet, GoOn, LinkRow, LinkValueRow, OrphanReport, SlotSpec, SupClaim, Window};
use skep_febe::{
    AlsoPlaces, BirthVersion, Codec, Deposit, Disposition, DocumentMetadata, EditionClaim, FaultSite, AskedIspan,
    IItem, IValue, LinkRead, MintTime, Op, OpKind, ParseError, RejectCode, Rejection, ReqId, Request, Response, ShotTerms,
    IssuedGrant, IssuedState, SlotArg, SuccessorSpec, TimeSource, UniversalGrant,
};
use skep_kernel::Seq;
use skep_links::{
    EndArg, Endset, Invalid, Link, LinkEntry, MemberSpan, NamedAddress, PublishDeposits,
    PublishTarget, ReadPrice, View, MAX_SLOT_SPANS,
};
use skep_namespace::{PrincipalId, WellKnownSlot};
use skep_retrieval::{
    CompareGoOn, CompareRegion, CompareReport, CorrPair, Deletions, Delivery, DeliveryItem, Flagged,
    LineNumbers, OperandGoOn, RegionSpec, SpanFault, Spec,
};
use skep_core::codec::{to_bytes, JsonCodec};

// ── fixture vocabulary ──

fn t(comps: &[u64]) -> Tumbler {
    Tumbler::new(comps.iter().map(|&c| Nat::from(c))).expect("nonempty component list")
}

fn a(comps: &[u64]) -> Address {
    validate(t(comps)).expect("T4-valid test address")
}

fn n(x: u64) -> Nat {
    Nat::from(x)
}

fn sp(start: &[u64], width: &[u64]) -> Span {
    Span::new(t(start), t(width)).expect("well-formed test span")
}

fn vp(s: u64, o: u64) -> VPos {
    VPos { subspace: n(s), ordinal: n(o) }
}

fn d1() -> Address {
    a(&[1, 0, 1, 0, 1])
}

fn d2() -> Address {
    a(&[1, 0, 1, 0, 64])
}

fn d3() -> Address {
    a(&[1, 0, 1, 0, 65])
}

fn link1() -> Address {
    a(&[1, 0, 1, 0, 1, 0, 2, 1])
}

fn link2() -> Address {
    a(&[1, 0, 1, 0, 1, 0, 2, 2])
}

fn cspan(ord: u64, w: u64) -> Span {
    sp(&[1, ord], &[0, w])
}

/// A link V-span: `w` positions from ordinal `ord` of the link subspace.
fn lspan(ord: u64, w: u64) -> Span {
    sp(&[2, ord], &[0, w])
}

fn vs(source: Address, ord: u64, w: u64) -> VSpec {
    VSpec { source, span: cspan(ord, w) }
}

fn iextent() -> Span {
    sp(&[1, 0, 1, 0, 1, 0, 1, 1], &[0, 0, 0, 0, 0, 0, 0, 5])
}

/// One ispan of a publish shot: `width` positions from the content element
/// `i_start`, windowing `origin`.
fn shot_ispan(origin: Address, i_start: Address, width: u64) -> ShotIspan {
    ShotIspan { origin, ispan: Ispan::new(i_start, n(width)).expect("a content ispan") }
}

fn q_all() -> FourSet {
    FourSet { home: SlotSpec::Any, from: SlotSpec::Any, to: SlotSpec::Any, ty: SlotSpec::Any }
}

/// One change of an edit that places `ispans` by identity at content ordinal
/// `at`, removing `width` positions there.
fn placing(at: u64, width: u64, ispans: Vec<ShotIspan>) -> Change {
    Change { at: vp(1, at), width: n(width), placed: Placed::Ispans(ispans) }
}

/// One change of an edit that mints `values` at content ordinal `at`,
/// removing `width` positions there.
fn minting(at: u64, width: u64, values: Vec<Val>) -> Change {
    Change { at: vp(1, at), width: n(width), placed: Placed::Values(values) }
}

fn rq(id: Option<&str>, op: Op) -> Request {
    Request { id: id.map(|s| ReqId(s.as_bytes().to_vec())), ..Request::from(op) }
}

/// Unwrap a parse, naming the frame as well as the fault — which
/// `Result::expect` cannot do, since it sees only the error.
fn parse_ok(codec: &JsonCodec, frame: &[u8]) -> Request {
    codec.parse(frame).unwrap_or_else(|e| {
        panic!("frame failed to parse ({e}): {}", String::from_utf8_lossy(frame))
    })
}

/// Every `Op` variant at least once; both `SlotArg` forms on make_link's
/// slots (wire v5) and on the successor type slot, both cursor states, all
/// three slot-constraint forms, and all four value write forms (per-byte
/// runs, a UTF-8 atom, a non-UTF-8 run, a non-UTF-8 atom).
fn all_requests() -> Vec<Request> {
    let mut all = vec![
        rq(Some("idem-1"), Op::CreateNewDocument { account: a(&[1, 0, 1]), published: None }),
        // The three-valued flag on the minting ops (PUB-8.16): absent, and
        // both explicit values, so parse ∘ marshal covers every arm.
        rq(None, Op::CreateNewDocument { account: a(&[1, 0, 1]), published: Some(false) }),
        rq(None, Op::CreateNewDocument { account: a(&[1, 0, 1]), published: Some(true) }),
        rq(None, Op::Delegate { new_prefix: t(&[1, 0, 2]), new_id: PrincipalId(2) }),
        rq(None, Op::RegisterNode { addr: t(&[1, 1]) }),
        rq(None, Op::Fork { published: None }),
        rq(None, Op::Fork { published: Some(true) }),
        // The well-known creation (wire.md §Namespace): its two arguments,
        // at each of the four slots, with and without the idempotency id.
        rq(None, Op::CreateWellKnownDocument { account: a(&[1, 0, 1]), slot: WellKnownSlot::Mailbox }),
        rq(Some("mailbox-1"), Op::CreateWellKnownDocument { account: a(&[1, 0, 1]), slot: WellKnownSlot::Mailbox }),
        rq(None, Op::CreateWellKnownDocument { account: a(&[1, 0, 1]), slot: WellKnownSlot::Bio }),
        rq(None, Op::CreateWellKnownDocument { account: a(&[1, 0, 1]), slot: WellKnownSlot::LinkPage }),
        rq(Some("policy-1"), Op::CreateWellKnownDocument { account: a(&[1, 0, 1]), slot: WellKnownSlot::Policy }),
        rq(None, Op::NextAccountPrefix { parent: a(&[1]) }),
        rq(None, Op::PrincipalPrefix { id: PrincipalId(2) }),
        // The owner-of-address read (AUTH-6.37): an ACCOUNT-tier address, and
        // a DOCUMENT-tier one — `addr` is any address, a registry probe.
        rq(None, Op::EffectiveOwner { addr: a(&[1, 0, 1, 1]) }),
        rq(Some("probe-1"), Op::EffectiveOwner { addr: d1() }),
        rq(
            None,
            Op::Insert {
                doc: d1(),
                at: vp(1, 1),
                // Canonical: ["hi",{"atom":"atom!"},{"hex":"ff"},{"atom_hex":"00ff"}]
                values: vec![
                    Val::new(vec![b'h']),
                    Val::new(vec![b'i']),
                    Val::new(b"atom!".to_vec()),
                    Val::new(vec![0xffu8]),
                    Val::new(vec![0u8, 255]),
                ],
                deposit: Deposit::Undeclared,
                as_of: Seq(7),
            },
        ),
        // The deposit declaration (PUB-9.13, DECLARED): rides only when made,
        // as the class TYPE it names (PUB-2.64) — ENROLL's here.
        rq(
            None,
            Op::Insert {
                doc: d1(),
                at: vp(1, 2),
                values: vec![Val::new(b"record".to_vec())],
                deposit: Deposit::Declared(a(&[1, 1, 0, 1, 0, 1, 0, 3, 1])),
                as_of: Seq(7),
            },
        ),
        rq(None, Op::Delete { doc: d1(), p: vp(1, 3), width: n(2), as_of: Seq(7) }),
        rq(None, Op::Copy { doc: d1(), at: vp(1, 6), specs: vec![vs(d2(), 1, 5)], as_of: Seq(7) }),
        // The write by identity: the shot's ispan form under `ispans` — the
        // document's own ispan and a window onto another document's I-space.
        rq(
            None,
            Op::Reinstate {
                doc: d1(),
                at: vp(1, 3),
                ispans: vec![
                    shot_ispan(d1(), a(&[1, 0, 1, 0, 1, 0, 1, 4]), 5),
                    shot_ispan(d2(), a(&[1, 0, 1, 0, 64, 0, 1, 1]), 1),
                ],
                as_of: Seq(7),
            },
        ),
        rq(None, Op::Rearrange { doc: d1(), cuts: vec![vp(1, 1), vp(1, 3), vp(1, 6)], as_of: Seq(7) }),
        // The edit under its landing name (the landing lane; skep #764):
        // every optional member present — the head pair, the base pair and
        // the merge's sides — on one request of two changes placing ispans;
        // none on the plain re-arrangement; the head alone, with its merge,
        // on a landing into a free-standing draft; and no change at all,
        // beside a head and a merge.
        rq(
            None,
            Op::SetArrangement {
                doc: d3(),
                arrangement: Edit {
                    changes: vec![
                        placing(1, 2, vec![shot_ispan(d1(), a(&[1, 0, 1, 0, 1, 0, 1, 1]), 4)]),
                        placing(7, 0, vec![shot_ispan(d2(), a(&[1, 0, 1, 0, 64, 0, 1, 1]), 1)]),
                    ],
                    head: Some(Base { member: a(&[1, 0, 1, 0, 1, 2]), extent: n(4) }),
                    base: Some(Base { member: a(&[1, 0, 1, 0, 1, 2]), extent: n(4) }),
                    merge: Some(SetMerge { sides: vec![a(&[1, 0, 1, 0, 1, 1, 1])], at: None }),
                },
                as_of: Seq(7),
            },
        ),
        // A merge put back (skep #870): its position beside its sides.
        rq(
            None,
            Op::SetArrangement {
                doc: d3(),
                arrangement: Edit {
                    changes: vec![placing(1, 9, vec![shot_ispan(d1(), a(&[1, 0, 1, 0, 1, 0, 1, 1]), 4)])],
                    head: Some(Base { member: a(&[1, 0, 1, 0, 1, 2]), extent: n(4) }),
                    base: Some(Base { member: a(&[1, 0, 1, 0, 1, 2]), extent: n(4) }),
                    merge: Some(SetMerge { sides: vec![a(&[1, 0, 1, 0, 1, 1, 1])], at: Some(Seq(5)) }),
                },
                as_of: Seq(8),
            },
        ),
        rq(
            Some("land-2"),
            Op::SetArrangement {
                doc: d3(),
                arrangement: Edit {
                    changes: vec![placing(1, 0, vec![shot_ispan(d1(), a(&[1, 0, 1, 0, 1, 0, 1, 1]), 4)])],
                    head: None,
                    base: None,
                    merge: None,
                },
                as_of: Seq(9),
            },
        ),
        rq(
            None,
            Op::SetArrangement {
                doc: d3(),
                arrangement: Edit {
                    changes: vec![],
                    head: Some(Base { member: a(&[1, 0, 1, 0, 1, 2]), extent: n(4) }),
                    base: None,
                    merge: Some(SetMerge { sides: vec![], at: None }),
                },
                as_of: Seq(9),
            },
        ),
        // The edit under its own name: changes that mint — a placement, a
        // replacement by text and an atom, a removal alone, touching the
        // one before it — with no optional member, and with the head pair,
        // the one an `edit` frame carries.
        rq(
            Some("edit-1"),
            Op::Edit {
                doc: d3(),
                edit: Edit {
                    changes: vec![
                        minting(1, 0, vec![Val::new(vec![b'h']), Val::new(vec![b'i'])]),
                        minting(4, 2, vec![Val::new(vec![b'x']), Val::new(b"an atom".to_vec())]),
                        minting(6, 3, vec![]),
                    ],
                    head: None,
                    base: None,
                    merge: None,
                },
                as_of: Seq(9),
            },
        ),
        rq(
            None,
            Op::Edit {
                doc: d3(),
                edit: Edit {
                    changes: vec![minting(2, 1, vec![Val::new(vec![0xff])])],
                    head: Some(Base { member: a(&[1, 0, 1, 0, 1, 2]), extent: n(4) }),
                    base: None,
                    merge: None,
                },
                as_of: Seq(9),
            },
        ),
        rq(None, Op::Version { d_src: d1(), published: None }),
        rq(None, Op::Version { d_src: d1(), published: Some(false) }),
        // The staging act (B3-S10): one argument, the source staged from —
        // a member, the bare document, or a draft — and no flag.
        rq(None, Op::Stage { from: a(&[1, 0, 1, 0, 1, 1]) }),
        rq(Some("req-stage"), Op::Stage { from: d2() }),
        // The publish shot (wire v7.3): the ordinary shot off a member with
        // a draft-native ispan and a window, carrying the draft-native ispan's
        // kept place beside the ispans (the link-sets design §5.7) — `null` at
        // the other two — and the birth version — base, draft and places all
        // absent — so every optional form rides the round trip.
        rq(
            None,
            Op::Publish {
                target: PublishTarget::Document(d1()),
                shot: Shot {
                    base: Some(Base { member: a(&[1, 0, 1, 0, 1, 2]), extent: n(3) }),
                    draft: Some(d3()),
                    also: vec![],
                    keep_base: false,
                    ispans: vec![
                        shot_ispan(d1(), a(&[1, 0, 1, 0, 1, 0, 1, 1]), 3),
                        shot_ispan(d3(), a(&[1, 0, 1, 0, 65, 0, 1, 1]), 2),
                        shot_ispan(d2(), a(&[1, 0, 1, 0, 64, 0, 1, 4]), 1),
                    ],
                    stretches: Vec::new(),
                },
                places: vec![None, Some(vp(1, 4)), None],
                also_places: vec![],
                deposits: PublishDeposits::default(),
            },
        ),
        rq(
            None,
            Op::Publish {
                target: PublishTarget::Document(d2()),
                shot: Shot {
                    base: None,
                    draft: None,
                    also: vec![],
                    keep_base: false,
                    ispans: vec![shot_ispan(d2(), a(&[1, 0, 1, 0, 64, 0, 1, 1]), 5)],
                    stretches: Vec::new(),
                },
                places: vec![],
                also_places: vec![],
                deposits: PublishDeposits::default(),
            },
        ),
        // The family shot (the Nelson way; skep #739): the rendering draft
        // d3 with d2 named `also`, the edition's own ispan, d3's and d2's —
        // `places` carrying the rendering draft's place beside its own ispan
        // AND beside d2's, which it holds by identity, and `also_places`
        // carrying d2's own place beside its ispan, so every list of places
        // rides the round trip.
        rq(
            None,
            Op::Publish {
                target: PublishTarget::Document(d1()),
                shot: Shot {
                    base: Some(Base { member: a(&[1, 0, 1, 0, 1, 2]), extent: n(3) }),
                    draft: Some(d3()),
                    also: vec![d2()],
                    keep_base: false,
                    ispans: vec![
                        shot_ispan(d1(), a(&[1, 0, 1, 0, 1, 0, 1, 1]), 3),
                        shot_ispan(d3(), a(&[1, 0, 1, 0, 65, 0, 1, 1]), 2),
                        shot_ispan(d2(), a(&[1, 0, 1, 0, 64, 0, 1, 4]), 1),
                    ],
                    stretches: Vec::new(),
                },
                places: vec![None, Some(vp(1, 4)), Some(vp(1, 6))],
                also_places: vec![AlsoPlaces { draft: d2(), places: vec![None, None, Some(vp(1, 4))] }],
                deposits: PublishDeposits::default(),
            },
        ),
        // The publication's deposits (the link-sets design §5.7; lane S3):
        // every member and every end form on one shot — a `links` entry
        // homed in the member by tag with an address-form `from` naming the
        // member, a member-position `to` and an `old`; one homed by address
        // with I-span ends and no `old`; a `retract` and a `read_with` — and
        // the flag that asks for the trunk's head, its base named.
        rq(
            None,
            Op::Publish {
                target: PublishTarget::Document(d1()),
                shot: Shot {
                    base: Some(Base { member: a(&[1, 0, 1, 0, 1, 2]), extent: n(3) }),
                    draft: Some(d3()),
                    also: vec![],
                    keep_base: false,
                    ispans: vec![
                        shot_ispan(d1(), a(&[1, 0, 1, 0, 1, 0, 1, 1]), 3),
                        shot_ispan(d3(), a(&[1, 0, 1, 0, 65, 0, 1, 1]), 2),
                    ],
                    stretches: Vec::new(),
                },
                places: vec![],
                also_places: vec![],
                deposits: PublishDeposits {
                    claim: false,
                    links: vec![
                        LinkEntry {
                            home: NamedAddress::Member,
                            from: EndArg::Addrs(vec![NamedAddress::Member, NamedAddress::Address(d2())]),
                            to: EndArg::Member(vec![MemberSpan { ordinal: 4, width: 2 }]),
                            ty: EndArg::Addrs(vec![NamedAddress::Address(a(&[1, 1, 0, 1, 0, 1, 0, 3, 13]))]),
                            old: Some(a(&[1, 0, 1, 0, 65, 0, 2, 1])),
                        },
                        LinkEntry {
                            home: NamedAddress::Address(d2()),
                            from: EndArg::Spans(vec![sp(&[1, 0, 1, 0, 64, 0, 1, 1], &[0, 0, 0, 0, 0, 0, 0, 2])]),
                            to: EndArg::Spans(vec![]),
                            ty: EndArg::Spans(vec![sp(&[1, 0, 1, 0, 64, 0, 1, 7], &[0, 0, 0, 0, 0, 0, 0, 1])]),
                            old: None,
                        },
                    ],
                    retract: vec![link1(), link2()],
                    read_with: vec![d2()],
                    supersede: vec![],
                    originals: vec![],
                    require_head: true,
                    base_ispans: vec![],
                },
            },
        ),
        // The merge bridge lane (brief A): the fourth list, `supersede` —
        // two daughters of `d1`'s chain beside the shot off its head, so the
        // member rides the round trip; the empty list is no member.
        rq(
            None,
            Op::Publish {
                target: PublishTarget::Document(d1()),
                shot: Shot {
                    base: Some(Base { member: a(&[1, 0, 1, 0, 1, 2]), extent: n(3) }),
                    draft: None,
                    also: vec![],
                    keep_base: false,
                    ispans: vec![shot_ispan(d1(), a(&[1, 0, 1, 0, 1, 0, 1, 1]), 3)],
                    stretches: Vec::new(),
                },
                places: vec![],
                also_places: vec![],
                deposits: PublishDeposits {
                    supersede: vec![a(&[1, 0, 1, 0, 1, 1, 1]), a(&[1, 0, 1, 0, 1, 1, 2])],
                    ..PublishDeposits::default()
                },
            },
        ),
        // The mint form: `account` with `mint` and `claim`, the edition and
        // the member both named by tag.
        rq(
            None,
            Op::Publish {
                target: PublishTarget::Mint { account: a(&[1, 0, 1]) },
                shot: Shot {
                    base: None,
                    draft: Some(d3()),
                    also: vec![],
                    keep_base: false,
                    ispans: vec![shot_ispan(d3(), a(&[1, 0, 1, 0, 65, 0, 1, 1]), 4)],
                    stretches: Vec::new(),
                },
                places: vec![],
                also_places: vec![],
                deposits: PublishDeposits {
                    claim: true,
                    links: vec![LinkEntry {
                        home: NamedAddress::Member,
                        from: EndArg::Addrs(vec![NamedAddress::Edition]),
                        to: EndArg::Member(vec![MemberSpan { ordinal: 1, width: 4 }]),
                        ty: EndArg::Addrs(vec![NamedAddress::Address(a(&[1, 1, 0, 1, 0, 1, 0, 3, 13]))]),
                        old: None,
                    }],
                    retract: vec![],
                    read_with: vec![d2()],
                    supersede: vec![],
                    originals: vec![],
                    require_head: false,
                    base_ispans: vec![],
                },
            },
        ),
        rq(
            None,
            Op::Publish {
                target: PublishTarget::Mint { account: a(&[1, 0, 1]) },
                shot: Shot { base: None, draft: None, also: vec![], keep_base: false, ispans: vec![shot_ispan(d2(), a(&[1, 0, 1, 0, 64, 0, 1, 1]), 1)], stretches: Vec::new() },
                places: vec![],
                also_places: vec![],
                deposits: PublishDeposits::default(),
            },
        ),
        // The document form with the claim (skep #692): `doc` an edition
        // holding no member yet, `claim: true` beside `draft`, no mint.
        rq(
            None,
            Op::Publish {
                target: PublishTarget::Document(d1()),
                shot: Shot { base: None, draft: Some(d3()), also: vec![], keep_base: false, ispans: vec![shot_ispan(d3(), a(&[1, 0, 1, 0, 65, 0, 1, 1]), 2)], stretches: Vec::new() },
                places: vec![],
                also_places: vec![],
                deposits: PublishDeposits { claim: true, ..PublishDeposits::default() },
            },
        ),
        rq(
            None,
            Op::MakeLink {
                home: d1(),
                from: SlotArg::Resolve(vec![vs(d1(), 1, 5)]),
                to: SlotArg::Resolve(vec![vs(d2(), 1, 6)]),
                ty: SlotArg::Resolve(vec![vs(d3(), 1, 1)]),
                replaces: None,
            },
        ),
        // The `replaces` member (PUB-5.15): present, it rides as the address
        // it names; absent — every other `make_link` here — it rides as no
        // field at all.
        rq(
            None,
            Op::MakeLink {
                home: d1(),
                from: SlotArg::Addrs(vec![d2()]),
                to: SlotArg::Addrs(vec![]),
                ty: SlotArg::Addrs(vec![a(&[1, 1, 0, 1, 0, 1, 0, 3, 90])]),
                replaces: Some(link1()),
            },
        ),
        // Wire v5: mixed slots — a link-to-link addrs TO and a ghost
        // subspace-3 name typing the link.
        rq(
            None,
            Op::MakeLink {
                home: d1(),
                from: SlotArg::Resolve(vec![vs(d1(), 1, 5)]),
                to: SlotArg::Addrs(vec![link1()]),
                ty: SlotArg::Addrs(vec![a(&[1, 0, 1, 0, 65, 0, 3, 6, 1])]),
                replaces: None,
            },
        ),
        // Wire v5: empty addrs FROM/TO are expressible (the store's type
        // floor, not the codec, rejects an empty ty).
        rq(
            None,
            Op::MakeLink {
                home: d1(),
                from: SlotArg::Addrs(vec![]),
                to: SlotArg::Addrs(vec![]),
                ty: SlotArg::Addrs(vec![a(&[1, 0, 1, 0, 65, 0, 3, 6, 2])]),
                replaces: None,
            },
        ),
        rq(
            None,
            Op::Emit {
                home: d1(),
                ty: Endset::from_spans([sp(&[1, 1, 0, 1, 0, 1, 0, 1, 4], &[0, 0, 0, 0, 0, 0, 0, 0, 1])]),
                from: d1(),
                to: vec![d2()],
            },
        ),
        rq(None, Op::Nullify { home: d1(), target: link1() }),
        rq(None, Op::AssertSup { home: d1(), old: link1(), new: link2() }),
        rq(
            None,
            Op::EditLink {
                original: link1(),
                successor: SuccessorSpec {
                    from: vec![vs(d2(), 1, 5)].into(),
                    to: vec![vs(d2(), 6, 2)].into(),
                    ty: SlotArg::Addrs(vec![a(&[1, 0, 1, 0, 65, 0, 2, 1])]),
                },
                d_s: d2(),
                d_a: d1(),
            },
        ),
        rq(
            None,
            Op::EditLink {
                original: link1(),
                successor: SuccessorSpec {
                    from: vec![vs(d2(), 1, 5)].into(),
                    to: vec![].into(),
                    ty: SlotArg::Resolve(vec![vs(d3(), 1, 1)]),
                },
                d_s: d2(),
                d_a: d1(),
            },
        ),
        // The I-span form (W6 (a)): `{"spans": [{"start", "width"}, …]}` on
        // make_link's three slots, and on the successor's two ends and its
        // type slot — `retrieve_i`'s I-span shape, each stored verbatim as
        // the span of `width` positions from `start`.
        rq(
            None,
            Op::MakeLink {
                home: d1(),
                from: SlotArg::Spans(vec![
                    iextent(),
                    sp(&[1, 0, 1, 0, 64, 0, 1, 9], &[0, 0, 0, 0, 0, 0, 0, 2]),
                ]),
                to: SlotArg::Spans(vec![]),
                ty: SlotArg::Spans(vec![sp(&[1, 0, 1, 0, 65, 0, 1, 7], &[0, 0, 0, 0, 0, 0, 0, 1])]),
                replaces: None,
            },
        ),
        rq(
            None,
            Op::EditLink {
                original: link1(),
                successor: SuccessorSpec {
                    from: SlotArg::Spans(vec![iextent()]),
                    to: SlotArg::Spans(vec![]),
                    ty: SlotArg::Spans(vec![sp(&[1, 0, 1, 0, 65, 0, 1, 7], &[0, 0, 0, 0, 0, 0, 0, 1])]),
                },
                d_s: d2(),
                d_a: d1(),
            },
        ),
        rq(None, Op::ReadLink { links: vec![link1()] }),
        // A list of two, an address named twice, and the empty list.
        rq(None, Op::ReadLink { links: vec![link1(), link2(), link1()] }),
        rq(None, Op::ReadLink { links: Vec::new() }),
        rq(None, Op::FollowLink { a: link1(), slot: 2 }),
        rq(None, Op::RetrieveV { specs: vec![Spec { doc: d1(), span: cspan(1, 11) }], longest_value: None }),
        // The I-space retrieve over one element span, and the content frontier.
        rq(None, Op::RetrieveI { spans: vec![AskedIspan { start: a(&[1, 0, 1, 0, 1, 0, 1, 1]), width: n(3) }], longest_value: None }),
        // The two content reads, each naming the longest value it wants.
        rq(None, Op::RetrieveV { specs: vec![Spec { doc: d1(), span: cspan(1, 11) }], longest_value: Some(0) }),
        rq(None, Op::RetrieveI { spans: vec![AskedIspan { start: a(&[1, 0, 1, 0, 1, 0, 1, 1]), width: n(3) }], longest_value: Some(u64::MAX) }),
        rq(None, Op::ContentFrontier { doc: d1() }),
        rq(None, Op::RetrieveDocVSpan { doc: d1() }),
        rq(None, Op::RetrieveDocVSpanSet { doc: d1() }),
        // The line read: with both lists, and with neither — the canonical
        // form carries the empty lists.
        rq(None, Op::LineNumbers { doc: d1(), positions: vec![vp(1, 3)], lines: vec![n(2), n(9)] }),
        rq(None, Op::LineNumbers { doc: d1(), positions: vec![], lines: vec![] }),
        rq(None, Op::ShowOrigin { doc: d1(), span: cspan(1, 5) }),
        rq(None, Op::ShowDeletions { d_a: d1(), d_b: d2() }),
        rq(
            None,
            Op::Compare {
                rho1: vec![RegionSpec { doc: d1(), spans: vec![cspan(1, 5)] }.into()],
                rho2: vec![RegionSpec { doc: d2(), spans: vec![cspan(1, 5)] }.into()],
                cur: None,
            },
        ),
        // A paged compare's continuation: both operands as first sent, and
        // the go-on of the page before, one an operand — a draft's, and an
        // arrangement the board keeps no position for.
        rq(
            None,
            Op::Compare {
                rho1: vec![RegionSpec { doc: d1(), spans: vec![cspan(1, 9000)] }.into()],
                rho2: vec![RegionSpec { doc: d2(), spans: vec![cspan(1, 9000)] }.into()],
                cur: Some(CompareGoOn {
                    rho1: OperandGoOn { at: n(1), surface: d1(), arranged_at: Some(Seq(7)) },
                    rho2: OperandGoOn { at: n(4097), surface: d2(), arranged_at: None },
                }),
            },
        ),
        // A region read as named beside one that floats, in one operand.
        rq(
            None,
            Op::Compare {
                rho1: vec![
                    CompareRegion {
                        region: RegionSpec { doc: d1(), spans: vec![cspan(1, 5)] },
                        own: true,
                    },
                    RegionSpec { doc: d2(), spans: vec![cspan(1, 2)] }.into(),
                ],
                rho2: vec![RegionSpec { doc: d3(), spans: vec![cspan(1, 5)] }.into()],
                cur: None,
            },
        ),
        rq(
            None,
            Op::FindDocsContaining {
                regions: vec![RegionSpec { doc: d1(), spans: vec![cspan(1, 5)] }],
            },
        ),
        rq(None, Op::Image { d: d1(), region: vec![cspan(1, 5)], own: false, cur: None }),
        rq(None, Op::Image { d: d1(), region: vec![cspan(1, 5)], own: true, cur: None }),
        // A continuation: the go-on of the page before, of a draft with a
        // position and of a member the board keeps none for.
        rq(
            None,
            Op::Image {
                d: d1(),
                region: vec![cspan(4097, 904)],
                own: false,
                cur: Some(GoOn { at: n(4097), surface: d1(), arranged_at: Some(Seq(7)) }),
            },
        ),
        rq(
            None,
            Op::Image {
                d: d1(),
                region: vec![cspan(4097, 904)],
                own: true,
                cur: Some(GoOn { at: n(4097), surface: a(&[1, 0, 1, 0, 1, 2]), arranged_at: None }),
            },
        ),
        rq(None, Op::FindLinksV { d: d1(), region: vec![cspan(1, 5)] }),
        rq(
            None,
            Op::FindLinksFtt {
                q: FourSet {
                    home: SlotSpec::Any,
                    from: SlotSpec::Spans(Endset::from_spans([iextent()])),
                    to: SlotSpec::Any,
                    ty: SlotSpec::Empty,
                },
            },
        ),
        rq(None, Op::CountV { d: d1(), region: vec![cspan(1, 5)] }),
        rq(None, Op::CountFtt { q: q_all() }),
        rq(None, Op::WindowV { d: d1(), region: vec![cspan(1, 5)], cur: None, n: 16, values: false }),
        rq(None, Op::WindowFtt { q: q_all(), cur: Some(link1()), n: 16, values: false }),
        // A window asked for its links' values: the member rides only where
        // it is set.
        rq(None, Op::WindowV { d: d1(), region: vec![cspan(1, 5)], cur: Some(link1()), n: 16, values: true }),
        rq(None, Op::WindowFtt { q: q_all(), cur: None, n: 4_096, values: true }),
        // The count by home (the link-sets design §7, W10 (a)): with homes
        // excepted, and with none — the canonical form carries the empty
        // list.
        rq(
            None,
            Op::CountVByHome {
                d: d1(),
                region: vec![cspan(1, 5)],
                n: 64,
                except: vec![d1(), d2()],
            },
        ),
        rq(None, Op::CountVByHome { d: d1(), region: vec![cspan(1, 5)], n: 1, except: vec![] }),
        // The retracted-links read (the link-sets design §7, lane 7): from
        // the start, and resumed past a link.
        rq(None, Op::FindLinksVHistory { d: d1(), region: vec![cspan(1, 5)], cur: None, n: 64 }),
        rq(
            None,
            Op::FindLinksVHistory { d: d1(), region: vec![cspan(1, 5)], cur: Some(link1()), n: 1 },
        ),
        rq(None, Op::RetrieveEndsets { d: d1(), region: vec![cspan(1, 5)] }),
        rq(None, Op::Project { a: link1(), slot: 2, d: d2(), region: vec![cspan(1, 5)], cur: None }),
        // A paged projection's continuation: the rest of the region, and
        // the go-on of the page before.
        rq(
            None,
            Op::Project {
                a: link1(),
                slot: 2,
                d: d2(),
                region: vec![cspan(4097, 904)],
                cur: Some(GoOn { at: n(4097), surface: d2(), arranged_at: Some(Seq(7)) }),
            },
        ),
        rq(None, Op::DiscoverableFrom { a: link1(), d: d1(), region: vec![cspan(1, 5), lspan(1, 2)], cur: None }),
        // A paged discoverability read's continuation, its rest opening in
        // the link subspace.
        rq(
            None,
            Op::DiscoverableFrom {
                a: link1(),
                d: d1(),
                region: vec![lspan(4097, 904)],
                cur: Some(GoOn { at: n(4097), surface: d1(), arranged_at: None }),
            },
        ),
        rq(None, Op::DeleteOrphans { d: d1(), p: vp(1, 3), width: n(2) }),
        rq(None, Op::InClaims { y: link1(), view: View::Active }),
        rq(None, Op::OutClaims { x: link2(), view: View::Audit }),
        // The third documented view (wire.md §Value encodings), so all
        // three ride the canonical round trip and not just two.
        rq(None, Op::InClaims { y: link2(), view: View::Default }),
        // The two publication reads (lane 3.4).
        rq(None, Op::DocMetadata { docs: vec![d1()] }),
        rq(None, Op::DocMetadata { docs: vec![d1(), d2(), d1()] }),
        rq(None, Op::DocMetadata { docs: Vec::new() }),
        rq(None, Op::EditionClaims { target: d1() }),
        // The any-principal discovery read (PUB-8.47): one that names no page,
        // and pages from the start and from a place, with and without the
        // idempotency id.
        rq(None, Op::UniversalGrants { cur: None, n: None }),
        rq(Some("poll-1"), Op::UniversalGrants { cur: None, n: Some(64) }),
        rq(None, Op::UniversalGrants { cur: Some(a(&[1, 0, 1])), n: Some(0) }),
        rq(None, Op::IssuedGrants { account: a(&[1, 0, 1]), cur: None, n: 64 }),
        rq(Some("list-1"), Op::IssuedGrants { account: a(&[1, 0, 1]), cur: Some(a(&[1, 0, 1, 0, 1, 0, 2, 7])), n: 0 }),
    ];
    // The price read carries a publication's members under its own name:
    // every `publish` above, as the `publish_cost` that prices it.
    let priced: Vec<Request> = all
        .iter()
        .filter_map(|req| match &req.op {
            Op::Publish { target, shot, places, also_places, deposits } => Some(Request {
                op: Op::PublishCost {
                    target: target.clone(),
                    shot: shot.clone(),
                    places: places.clone(),
                    also_places: also_places.clone(),
                    deposits: deposits.clone(),
                },
                ..req.clone()
            }),
            _ => None,
        })
        .collect();
    assert!(priced.len() >= 8, "every shape of publication is priced");
    all.extend(priced);
    all
}

/// Every op name the wire publishes, one per `Op` variant, in the order
/// `OpKind` declares them. Its length IS the enum's variant count, with no
/// number written here to drift: [`op_index`] holds every `OpKind` to a
/// place in this list by an exhaustive match, and
/// [`every_op_round_trips_canonically`] holds every place to a request that
/// exercises it — so the enum cannot grow without this list, nor this list
/// without a request.
const OP_NAMES: &[&str] = &[
    "create_new_document",
    "delegate",
    "register_node",
    "fork",
    "create_well_known_document",
    "next_account_prefix",
    "principal_prefix",
    "effective_owner",
    "insert",
    "delete",
    "copy",
    "reinstate",
    "rearrange",
    "set_arrangement",
    "edit",
    "version",
    "stage",
    "publish",
    "make_link",
    "emit",
    "nullify",
    "assert_sup",
    "edit_link",
    "read_link",
    "follow_link",
    "retrieve_v",
    "retrieve_i",
    "content_frontier",
    "retrieve_doc_v_span",
    "retrieve_doc_v_span_set",
    "line_numbers",
    "show_origin",
    "show_deletions",
    "compare",
    "find_docs_containing",
    "image",
    "find_links_v",
    "find_links_ftt",
    "count_v",
    "count_ftt",
    "window_v",
    "window_ftt",
    "count_v_by_home",
    "find_links_v_history",
    "retrieve_endsets",
    "project",
    "discoverable_from",
    "delete_orphans",
    "in_claims",
    "out_claims",
    "doc_metadata",
    "edition_claims",
    "universal_grants",
    "publish_cost",
    "issued_grants",
];

/// Each `OpKind`'s place in [`OP_NAMES`] — an exhaustive match, so a new
/// `Op` variant fails to compile here until it is placed, and its place is
/// then held to a request by the coverage check in
/// [`every_op_round_trips_canonically`]. `Unparseable` is no op: `Op::kind`
/// never answers it.
fn op_index(kind: OpKind) -> usize {
    match kind {
        OpKind::CreateNewDocument => 0,
        OpKind::Delegate => 1,
        OpKind::RegisterNode => 2,
        OpKind::Fork => 3,
        OpKind::CreateWellKnownDocument => 4,
        OpKind::NextAccountPrefix => 5,
        OpKind::PrincipalPrefix => 6,
        OpKind::EffectiveOwner => 7,
        OpKind::Insert => 8,
        OpKind::Delete => 9,
        OpKind::Copy => 10,
        OpKind::Reinstate => 11,
        OpKind::Rearrange => 12,
        OpKind::SetArrangement => 13,
        OpKind::Edit => 14,
        OpKind::Version => 15,
        OpKind::Stage => 16,
        OpKind::Publish => 17,
        OpKind::MakeLink => 18,
        OpKind::Emit => 19,
        OpKind::Nullify => 20,
        OpKind::AssertSup => 21,
        OpKind::EditLink => 22,
        OpKind::ReadLink => 23,
        OpKind::FollowLink => 24,
        OpKind::RetrieveV => 25,
        OpKind::RetrieveI => 26,
        OpKind::ContentFrontier => 27,
        OpKind::RetrieveDocVSpan => 28,
        OpKind::RetrieveDocVSpanSet => 29,
        OpKind::LineNumbers => 30,
        OpKind::ShowOrigin => 31,
        OpKind::ShowDeletions => 32,
        OpKind::Compare => 33,
        OpKind::FindDocsContaining => 34,
        OpKind::Image => 35,
        OpKind::FindLinksV => 36,
        OpKind::FindLinksFtt => 37,
        OpKind::CountV => 38,
        OpKind::CountFtt => 39,
        OpKind::WindowV => 40,
        OpKind::WindowFtt => 41,
        OpKind::CountVByHome => 42,
        OpKind::FindLinksVHistory => 43,
        OpKind::RetrieveEndsets => 44,
        OpKind::Project => 45,
        OpKind::DiscoverableFrom => 46,
        OpKind::DeleteOrphans => 47,
        OpKind::InClaims => 48,
        OpKind::OutClaims => 49,
        OpKind::DocMetadata => 50,
        OpKind::EditionClaims => 51,
        OpKind::UniversalGrants => 52,
        OpKind::PublishCost => 53,
        OpKind::IssuedGrants => 54,
        OpKind::Unparseable | OpKind::LandPreview | OpKind::Land => {
            unreachable!("`Op::kind` answers none of them: no `Op` asks for a landing, or what one would make")
        }
    }
}

/// parse ∘ marshal_request is the identity on canonical frames, for every
/// variant; and the emitted op names are exactly [`OP_NAMES`], each at the
/// place [`op_index`] gives its kind and every place exercised — which is
/// what holds the list's length to the enum's variant count.
#[test]
fn every_op_round_trips_canonically() {
    let codec = JsonCodec;
    let mut exercised = vec![false; OP_NAMES.len()];
    for req in all_requests() {
        let bytes = codec.marshal_request(&req);
        let parsed = parse_ok(&codec, &bytes);
        let bytes2 = codec.marshal_request(&parsed);
        assert_eq!(
            bytes,
            bytes2,
            "round-trip not a fixpoint for {}",
            String::from_utf8_lossy(&bytes)
        );
        let v: Value = serde_json::from_slice(&bytes).expect("canonical frame is JSON");
        let place = op_index(req.op.kind());
        assert_eq!(
            OP_NAMES.get(place).copied(),
            v["op"].as_str(),
            "the op name at place {place} drifted from the frame's"
        );
        exercised[place] = true;
    }
    let missing: Vec<&str> =
        OP_NAMES.iter().zip(&exercised).filter(|(_, hit)| !**hit).map(|(name, _)| *name).collect();
    assert!(missing.is_empty(), "op-name coverage drifted: no request exercises {missing:?}");
}

/// The publish shot's base travels with the extent its copy took, or not at
/// all (wire v7.3): `base` without `base_extent` and `base_extent` without
/// `base` are both parse faults, and an ispan that is no ispan — a zero width, a
/// start that is not a full element position — is refused at the door
/// through M5's own `Ispan::new`, never coerced, and told which it is.
#[test]
fn a_shot_base_travels_with_its_extent_and_an_ispan_is_an_ispan() {
    let codec = JsonCodec;
    let frame = |fields: &str| {
        format!(
            r#"{{"op":"publish","doc":"1.0.1.0.1","ispans":[{{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1.0.1.1","width":"3"}}]{fields}}}"#
        )
        .into_bytes()
    };
    parse_ok(&codec, &frame(""));
    parse_ok(&codec, &frame(r#","base":"1.0.1.0.1.2","base_extent":"3""#));
    parse_ok(&codec, &frame(r#","base":"1.0.1.0.1.2","base_extent":"3","draft":"1.0.1.0.69""#));
    for bad in [
        r#","base":"1.0.1.0.1.2""#,
        r#","base_extent":"3""#,
        r#","base":"1.0.1.0.1.2","base_extent":"three""#,
        r#","draft":"not-an-address""#,
    ] {
        assert!(codec.parse(&frame(bad)).is_err(), "{bad} must not parse");
    }
    let ispan = |body: &str| {
        format!(r#"{{"op":"publish","doc":"1.0.1.0.1","ispans":[{body}]}}"#).into_bytes()
    };
    for bad in [
        r#"{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1.0.1.1","width":"0"}"#,
        r#"{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1","width":"1"}"#,
        r#"{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1.0.1","width":"1"}"#,
        r#"{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1.0.1.1"}"#,
        r#"{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1.0.1.1","width":"1","extra":1}"#,
    ] {
        assert!(codec.parse(&ispan(bad)).is_err(), "{bad} is no ispan");
    }
    // The refusal names the clause the ispan broke — M5's own verdict — so a
    // zero width and a start that is not an element position read apart.
    let refusal = |body: &str| codec.parse(&ispan(body)).expect_err("no ispan").to_string();
    let zero = refusal(r#"{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1.0.1.1","width":"0"}"#);
    assert!(zero.contains(&IspanError::ZeroWidth.to_string()), "{zero}");
    let document = refusal(r#"{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1","width":"1"}"#);
    assert!(document.contains(&IspanError::NotAnElementPosition.to_string()), "{document}");
}

/// The publish shot's kept places (the link-sets design §5.7; lanes S2 and
/// F4): `places` is a list parallel to `ispans` by index, each entry a
/// V-position as `reinstate`'s `at` is spelled or `null`. Absent, empty, or
/// `null` at every entry — a short list included — is today's shot and
/// parses to no place, and marshals to no member; a list with a place
/// parses to `ispans`' length, a short one padded with `null`, and marshals
/// as that list, which parses back to the same request. A place stands
/// beside a draft-native ispan or beside an ispan of any published document's
/// identity — a STRAY ispan of `doc`'s own, or another document's words, each
/// re-composed by reference to a record's published words, whether it
/// re-windows being the commit's to decide — at either form, one rule; and
/// the shape refusals name their entry in the `malformed` rejection's
/// `site.index`: a list longer than `ispans` (the first entry past them), a
/// place with no draft named, a place outside the content subspace, one
/// that is no V-position, one with a member of its own (a place beside an
/// ispan of a draft `also` names is ADMITTED — the rendering draft's own
/// position of that ispan — the family cell's); a `places` that is no array
/// is refused with no site. The member is read against the envelope as
/// every other is: `extra` beside it stays refused.
#[test]
fn a_shots_kept_places_are_parallel_to_its_ispans_and_refused_by_entry() {
    let codec = JsonCodec;
    // Two ispans: the edition's own, then the draft's.
    let frame = |draft: &str, places: &str| {
        format!(
            r#"{{"op":"publish","doc":"1.0.1.0.1"{draft},"ispans":[{{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1.0.1.1","width":"3"}},{{"origin":"1.0.1.0.69","i_start":"1.0.1.0.69.0.1.1","width":"2"}}]{places}}}"#
        )
        .into_bytes()
    };
    let drafted = |places: &str| frame(r#","draft":"1.0.1.0.69""#, places);
    let places_of = |req: &Request| match &req.op {
        Op::Publish { places, .. } => places.clone(),
        other => panic!("a publish, not {other:?}"),
    };
    let canonical = |req: &Request| String::from_utf8(codec.marshal_request(req)).expect("utf-8");
    // Today's shot: no place, and no member in the canonical form.
    for none in ["", r#","places":[]"#, r#","places":[null]"#, r#","places":[null,null]"#] {
        let req = parse_ok(&codec, &drafted(none));
        assert!(places_of(&req).is_empty(), "{none}: today's shot");
        assert!(!canonical(&req).contains("places"), "{none}: no member in the canonical form");
    }
    // A place on the draft's ispan: the list as given, and the canonical form
    // carries it, keys sorted, parsing back to the same request.
    let req = parse_ok(&codec, &drafted(r#","places":[null,{"subspace":"1","ordinal":"4"}]"#));
    assert_eq!(places_of(&req), vec![None, Some(vp(1, 4))]);
    let text = canonical(&req);
    assert!(text.contains(r#""places":[null,{"ordinal":"4","subspace":"1"}]"#), "{text}");
    assert_eq!(parse_ok(&codec, text.as_bytes()), req, "the canonical form parses to the same request");
    // Padding: the draft's ispan first and a one-entry list, read as `ispans`'
    // length and written back so.
    let first = |places: &str| {
        format!(
            r#"{{"op":"publish","doc":"1.0.1.0.1","draft":"1.0.1.0.69","ispans":[{{"origin":"1.0.1.0.69","i_start":"1.0.1.0.69.0.1.1","width":"2"}},{{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1.0.1.1","width":"3"}}]{places}}}"#
        )
        .into_bytes()
    };
    let req = parse_ok(&codec, &first(r#","places":[{"subspace":"1","ordinal":"4"}]"#));
    assert_eq!(places_of(&req), vec![Some(vp(1, 4)), None], "padded with null to ispans' length");
    assert!(canonical(&req).contains(r#""places":[{"ordinal":"4","subspace":"1"},null]"#));
    // The shape refusals, each naming its entry — `malformed`, with the
    // entry as `site.index` through `Rejection::unparseable`.
    let index_of = |frame: &[u8]| {
        let e = codec.parse(frame).expect_err("refused");
        assert!(e.detail.as_deref().is_some_and(|d| d.contains("places")), "{e}");
        let site = e.site.clone();
        let rej = Rejection::unparseable(e);
        assert_eq!((rej.op, rej.code), (OpKind::Unparseable, RejectCode::Malformed));
        assert_eq!(rej.site, site);
        site.and_then(|s| s.index)
    };
    assert_eq!(index_of(&drafted(r#","places":[null,null,null]"#)), Some(2), "longer than ispans: the first entry past them");
    // A place on the edition's own ispan: a stray ispan, admitted (lane F4) —
    // the list as given, and the canonical form carries it.
    let req = parse_ok(&codec, &drafted(r#","places":[{"subspace":"1","ordinal":"1"},null]"#));
    assert_eq!(places_of(&req), vec![Some(vp(1, 1)), None], "a place on the edition's own ispan is a stray place");
    assert!(canonical(&req).contains(r#""places":[{"ordinal":"1","subspace":"1"},null]"#));
    // A place beside a window onto another document, with the draft named,
    // is ADMITTED and carried by the canonical form — whether it re-windows
    // is the commit's, through the records the caller may read — and so is
    // one beside any ispan at the mint form: one rule at both forms.
    let windowed = |places: &str| {
        format!(
            r#"{{"op":"publish","doc":"1.0.1.0.1","draft":"1.0.1.0.69","ispans":[{{"origin":"1.0.1.0.69","i_start":"1.0.1.0.69.0.1.1","width":"2"}},{{"origin":"1.0.1.0.71","i_start":"1.0.1.0.71.0.1.1","width":"1"}}]{places}}}"#
        )
        .into_bytes()
    };
    let req = parse_ok(&codec, &windowed(r#","places":[null,{"subspace":"1","ordinal":"3"}]"#));
    assert_eq!(places_of(&req), vec![None, Some(vp(1, 3))], "a place beside another document's ispan is admitted");
    let text = canonical(&req);
    assert!(text.contains(r#""places":[null,{"ordinal":"3","subspace":"1"}]"#), "{text}");
    assert_eq!(parse_ok(&codec, text.as_bytes()), req, "the canonical form carries it and parses to the same request");
    assert_eq!(places_of(&parse_ok(&codec, &windowed(r#","places":[{"subspace":"1","ordinal":"1"},null]"#))), vec![Some(vp(1, 1)), None], "the draft's ispan beside it, admitted");
    let minted = br#"{"op":"publish","mint":true,"account":"1.0.1","draft":"1.0.1.0.69","ispans":[{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1.0.1.1","width":"3"}],"places":[{"subspace":"1","ordinal":"1"}]}"#;
    assert_eq!(places_of(&parse_ok(&codec, minted)), vec![Some(vp(1, 1))], "at the mint form a place stands beside another document's ispan as at the document form");
    assert_eq!(index_of(&frame("", r#","places":[null,{"subspace":"1","ordinal":"4"}]"#)), Some(1), "no draft named: no draft to window");
    assert_eq!(index_of(&frame("", r#","places":[{"subspace":"1","ordinal":"1"},null]"#)), Some(0), "no draft named: no stray ispan either, the re-window having no draft");
    assert_eq!(index_of(&drafted(r#","places":[null,{"subspace":"2","ordinal":"1"}]"#)), Some(1), "the link subspace");
    assert_eq!(index_of(&drafted(r#","places":[null,{"subspace":"1"}]"#)), Some(1), "no V-position");
    assert_eq!(index_of(&drafted(r#","places":[null,7]"#)), Some(1), "no object");
    assert_eq!(index_of(&drafted(r#","places":[null,{"subspace":"1","ordinal":"4","extra":1}]"#)), Some(1), "a member of its own");
    assert_eq!(index_of(&drafted(r#","places":{}"#)), None, "no array: refused with no site");
    assert!(codec.parse(&drafted(r#","places":[null,{"subspace":"1","ordinal":"4"}],"extra":1"#)).is_err());
}

/// THE FAMILY's OTHER DRAFTS (the Nelson way, B3-S10; wire.md §Arrangement,
/// `publish`): `also`, a list of addresses beside `draft`, parsed into the
/// shot in the request's order and written back where non-empty — the empty
/// list and the absent member alike the one-draft shot, no member in the
/// canonical form, the round trip a fixpoint; and its shapes refused at the
/// door as `malformed`: `also` without `draft` (no entry at fault), an
/// entry that is the `draft` itself, a repeated entry and an entry that is
/// no address each naming the entry in `site.index`, a member that is no
/// array naming none; and a `places` entry beside an ispan of a draft `also`
/// names is ADMITTED — the rendering draft's own position of an ispan it holds
/// by identity (skep #739; the `also` draft's own place rides
/// `also_places`) — at either form, as the rendering draft's ispan's and the
/// trunk's own are.
#[test]
fn a_shots_also_names_the_familys_other_drafts_and_is_refused_by_entry() {
    let codec = JsonCodec;
    // Three ispans: the edition's own, the rendering draft's, the other draft's.
    const ISPANS: &str = r#"[{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1.0.1.1","width":"3"},{"origin":"1.0.1.0.69","i_start":"1.0.1.0.69.0.1.1","width":"2"},{"origin":"1.0.1.0.70","i_start":"1.0.1.0.70.0.1.1","width":"1"}]"#;
    let frame = |head: &str, tail: &str| format!(r#"{{"op":"publish","doc":"1.0.1.0.1"{head},"ispans":{ISPANS}{tail}}}"#).into_bytes();
    let also_of = |req: &Request| match &req.op {
        Op::Publish { shot, .. } => shot.also.clone(),
        other => panic!("a publish, not {other:?}"),
    };
    let canonical = |req: &Request| String::from_utf8(codec.marshal_request(req)).expect("utf-8");
    let req = parse_ok(&codec, &frame(r#","draft":"1.0.1.0.69","also":["1.0.1.0.70","1.0.1.0.71"]"#, ""));
    assert_eq!(also_of(&req), vec![a(&[1, 0, 1, 0, 70]), a(&[1, 0, 1, 0, 71])], "the request's order");
    let text = canonical(&req);
    assert!(text.contains(r#""also":["1.0.1.0.70","1.0.1.0.71"]"#), "{text}");
    assert_eq!(parse_ok(&codec, text.as_bytes()), req, "the canonical form parses to the same request");
    for one_draft in [r#","draft":"1.0.1.0.69""#, r#","draft":"1.0.1.0.69","also":[]"#] {
        let req = parse_ok(&codec, &frame(one_draft, ""));
        assert!(also_of(&req).is_empty(), "{one_draft}: the one-draft shot");
        assert!(!canonical(&req).contains("also"), "{one_draft}: no member in the canonical form");
    }
    let refused = |frame: &[u8]| -> (String, Option<usize>) {
        let e = codec.parse(frame).expect_err("refused");
        let (site, detail) = (e.site.clone(), e.detail.clone().unwrap_or_default());
        let rej = Rejection::unparseable(e);
        assert_eq!((rej.op, rej.code), (OpKind::Unparseable, RejectCode::Malformed));
        assert_eq!(rej.site, site);
        (detail, site.and_then(|s| s.index))
    };
    let (detail, index) = refused(&frame(r#","also":["1.0.1.0.70"]"#, ""));
    assert!(detail.contains("'also'") && detail.contains("'draft'") && index.is_none(), "also without draft: {detail}");
    let (detail, index) = refused(&frame(r#","draft":"1.0.1.0.69","also":["1.0.1.0.70","1.0.1.0.69"]"#, ""));
    assert!(detail.contains("'also'") && index == Some(1), "the draft itself: {detail}");
    let (detail, index) = refused(&frame(r#","draft":"1.0.1.0.69","also":["1.0.1.0.70","1.0.1.0.71","1.0.1.0.70"]"#, ""));
    assert!(detail.contains("repeats") && index == Some(2), "a repeat: {detail}");
    let (detail, index) = refused(&frame(r#","draft":"1.0.1.0.69","also":["1.0.1.0.70","x"]"#, ""));
    assert!(detail.contains("'also'") && index == Some(1), "no address: {detail}");
    let (detail, index) = refused(&frame(r#","draft":"1.0.1.0.69","also":"1.0.1.0.70""#, ""));
    assert!(detail.contains("'also'") && index.is_none(), "no array: {detail}");
    // A place beside the other draft's ispan is ADMITTED — the rendering
    // draft's own position of an ispan it holds by identity — and carried by
    // the canonical form, at either form; the trunk's own ispan and the
    // rendering draft's keep theirs.
    let family = |places: &str| frame(r#","draft":"1.0.1.0.69","also":["1.0.1.0.70"]"#, places);
    let places_of = |req: &Request| match &req.op {
        Op::Publish { places, .. } => places.clone(),
        other => panic!("a publish, not {other:?}"),
    };
    let req = parse_ok(&codec, &family(r#","places":[null,null,{"subspace":"1","ordinal":"6"}]"#));
    assert_eq!(places_of(&req), vec![None, None, Some(vp(1, 6))], "a place beside the `also` draft's ispan: the rendering draft's position of it");
    let text = canonical(&req);
    assert!(text.contains(r#""places":[null,null,{"ordinal":"6","subspace":"1"}]"#), "{text}");
    assert_eq!(parse_ok(&codec, text.as_bytes()), req, "the canonical form parses to the same request");
    let minted_family = br#"{"op":"publish","mint":true,"account":"1.0.1","draft":"1.0.1.0.69","also":["1.0.1.0.70"],"ispans":[{"origin":"1.0.1.0.70","i_start":"1.0.1.0.70.0.1.1","width":"1"}],"places":[{"subspace":"1","ordinal":"1"}]}"#;
    assert_eq!(places_of(&parse_ok(&codec, minted_family)), vec![Some(vp(1, 1))], "at the mint form too");
    let req = parse_ok(&codec, &family(r#","places":[{"subspace":"1","ordinal":"1"},{"subspace":"1","ordinal":"4"},null]"#));
    assert_eq!(places_of(&req), vec![Some(vp(1, 1)), Some(vp(1, 4)), None]);
}

/// A shot's `keep_base` is a flag the codec reads beside `draft` alone.
///
/// It keeps the rendering draft's base (skep #944; wire.md §Arrangement,
/// `publish`). `keep_base: true` rides the canonical form and parses back
/// to the same request; absent, `null` and `false` alike are the draft's
/// own publication, no member in the canonical form; the flag without
/// `draft`, or one that is no boolean, is refused at the door as
/// `malformed`, no entry at fault.
#[test]
fn a_shots_keep_base_rides_only_beside_its_draft() {
    let codec = JsonCodec;
    const ISPANS: &str = r#"[{"origin":"1.0.1.0.69","i_start":"1.0.1.0.69.0.1.1","width":"2"}]"#;
    let frame = |members: &str| format!(r#"{{"op":"publish","doc":"1.0.1.0.1"{members},"ispans":{ISPANS}}}"#).into_bytes();
    let keep_base_of = |req: &Request| match &req.op {
        Op::Publish { shot, .. } => (shot.keep_base, shot.moves_base_of()),
        other => panic!("a publish, not {other:?}"),
    };
    let canonical = |req: &Request| String::from_utf8(codec.marshal_request(req)).expect("utf-8");
    let req = parse_ok(&codec, &frame(r#","draft":"1.0.1.0.69","keep_base":true"#));
    assert_eq!(keep_base_of(&req), (true, None), "the base kept: the shot moves none");
    let text = canonical(&req);
    assert!(text.contains(r#""keep_base":true"#), "{text}");
    assert_eq!(parse_ok(&codec, text.as_bytes()), req, "the canonical form parses to the same request");
    for unset in [r#","draft":"1.0.1.0.69""#, r#","draft":"1.0.1.0.69","keep_base":false"#, r#","draft":"1.0.1.0.69","keep_base":null"#] {
        let req = parse_ok(&codec, &frame(unset));
        assert_eq!(keep_base_of(&req), (false, Some(a(&[1, 0, 1, 0, 69]))), "{unset}: the draft's own publication");
        assert!(!canonical(&req).contains("keep_base"), "{unset}: no member in the canonical form");
    }
    for (members, what) in [(r#","keep_base":true"#, "without draft"), (r#","draft":"1.0.1.0.69","keep_base":"yes""#, "no boolean")] {
        let e = codec.parse(&frame(members)).expect_err("refused");
        let (site, detail) = (e.site.clone(), e.detail.clone().unwrap_or_default());
        let rej = Rejection::unparseable(e);
        assert_eq!((rej.op, rej.code), (OpKind::Unparseable, RejectCode::Malformed), "{what}");
        assert!(detail.contains("'keep_base'") && site.and_then(|s| s.index).is_none(), "{what}: {detail}");
    }
}

/// A publication's `require_head` is a flag the codec reads beside `base`
/// alone, at either form, for `publish` and `publish_cost` alike.
///
/// It asks that the publication land as the trunk's next member (wire.md
/// §Arrangement, `publish`). `require_head: true` rides the canonical form
/// and parses back to the same request; absent, `null` and `false` alike are
/// the flag unset, no member in the canonical form, refused nowhere — beside
/// no base too. The flag without `base`, or one that is no boolean, is
/// refused at the door as `malformed`, the member named and no entry at
/// fault. The mint form naming a base is the store's to refuse, not the
/// codec's.
#[test]
fn a_publications_require_head_rides_only_beside_its_base() {
    let codec = JsonCodec;
    const ISPANS: &str = r#"[{"origin":"1.0.1.0.69","i_start":"1.0.1.0.69.0.1.1","width":"2"}]"#;
    const BASE: &str = r#","base":"1.0.1.0.1.2","base_extent":"3""#;
    const FORMS: [&str; 2] = [r#""doc":"1.0.1.0.1""#, r#""mint":true,"account":"1.0.1""#];
    let require_head_of = |req: &Request| match &req.op {
        Op::Publish { deposits, .. } | Op::PublishCost { deposits, .. } => (deposits.require_head, deposits.is_empty()),
        other => panic!("a publication or its price, not {other:?}"),
    };
    let canonical = |req: &Request| String::from_utf8(codec.marshal_request(req)).expect("utf-8");
    for op in ["publish", "publish_cost"] {
        for form in FORMS {
            let frame = |members: &str| format!(r#"{{"op":"{op}",{form}{members},"ispans":{ISPANS}}}"#).into_bytes();
            let req = parse_ok(&codec, &frame(&format!(r#"{BASE},"require_head":true"#)));
            assert_eq!(require_head_of(&req), (true, false), "{op}, {form}: asked, and the plan is asked for it");
            let text = canonical(&req);
            assert!(text.contains(r#""require_head":true"#), "{text}");
            assert_eq!(parse_ok(&codec, text.as_bytes()), req, "the canonical form parses to the same request");
            for base in [BASE, ""] {
                let absent = parse_ok(&codec, &frame(base));
                assert_eq!(require_head_of(&absent), (false, true), "{op}, {form}: the flag unset");
                assert!(!canonical(&absent).contains("require_head"), "{op}, {form}: no member in the canonical form");
                for unset in [r#","require_head":null"#, r#","require_head":false"#] {
                    assert_eq!(parse_ok(&codec, &frame(&format!("{base}{unset}"))), absent, "{op}, {form}, {base}{unset}: as the member absent");
                }
            }
            let beside_base = |value: &str| format!(r#"{BASE},"require_head":{value}"#);
            for (members, what) in [
                (r#","require_head":true"#.to_string(), "without base"),
                (beside_base(r#""yes""#), "no boolean"),
                (beside_base("1"), "a number"),
            ] {
                let e = codec.parse(&frame(&members)).expect_err("refused");
                let (site, detail) = (e.site.clone(), e.detail.clone().unwrap_or_default());
                let rej = Rejection::unparseable(e);
                assert_eq!((rej.op, rej.code), (OpKind::Unparseable, RejectCode::Malformed), "{op}, {form}: {what}");
                assert!(detail.contains("'require_head'") && site.and_then(|s| s.index).is_none(), "{op}, {form}: {what}: {detail}");
            }
        }
    }
}

/// EACH `also` DRAFT's OWN KEPT PLACES (the link-sets design §5.7 (viii);
/// skep #739; wire.md §Arrangement, `publish`): `also_places`, a list of
/// `{draft, places}` entries beside `also`, each `draft` one `also` names
/// and each `places` parallel to `ispans` as the rendering draft's is — parsed
/// in the order given, a shorter list padded with `null` to `ispans`' length,
/// an all-`null` entry dropped, and written back in `also`'s order where an
/// entry carries a place, the round trip a fixpoint; absent, all-`null` and
/// the empty list alike are a shot re-windowing no `also` draft, no member
/// in the canonical form. Its shapes refused at the door as `malformed`: a
/// draft `also` does not name, a repeated draft, an entry that is no object
/// of `draft` and `places`, more entries than `also` names drafts — each
/// naming the ENTRY in `site.index`; a list longer than `ispans`, a place that
/// is no V-position or outside the content subspace, and a place beside an
/// ispan of the RENDERING draft's identity or of ANOTHER `also` draft's — each
/// naming the PLACE in `site.index` as `places` does; a member that is no
/// array naming none. And the two lists stand together: `places` admits the
/// rendering draft's place beside the `also` ispan the entry places too.
#[test]
fn a_shots_also_places_are_each_also_drafts_own_kept_places_and_refused_by_entry() {
    let codec = JsonCodec;
    // Four ispans: the edition's own, the rendering draft's (7), the first
    // `also` draft's (8), the second `also` draft's (9).
    const ISPANS: &str = r#"[{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1.0.1.1","width":"3"},{"origin":"1.0.1.0.69","i_start":"1.0.1.0.69.0.1.1","width":"2"},{"origin":"1.0.1.0.70","i_start":"1.0.1.0.70.0.1.1","width":"1"},{"origin":"1.0.1.0.71","i_start":"1.0.1.0.71.0.1.1","width":"1"}]"#;
    let frame = |tail: &str| format!(r#"{{"op":"publish","doc":"1.0.1.0.1","draft":"1.0.1.0.69","also":["1.0.1.0.70","1.0.1.0.71"],"ispans":{ISPANS}{tail}}}"#).into_bytes();
    let also_places_of = |req: &Request| match &req.op {
        Op::Publish { also_places, .. } => also_places.clone(),
        other => panic!("a publish, not {other:?}"),
    };
    let canonical = |req: &Request| String::from_utf8(codec.marshal_request(req)).expect("utf-8");
    let entry = |draft: &str, places: &str| format!(r#"{{"draft":"{draft}","places":{places}}}"#);
    let place = |ordinal: u32| format!(r#"{{"subspace":"1","ordinal":"{ordinal}"}}"#);
    // Parsed: each draft's own place beside its own ispan, the lists padded to
    // `ispans`' length; and the rendering draft's `places` beside the `also`
    // ispans too, admitted together.
    let both = frame(&format!(
        r#","places":[null,{p4},{p6},{p7}],"also_places":[{e9},{e8}]"#,
        p4 = place(4),
        p6 = place(6),
        p7 = place(7),
        e9 = entry("1.0.1.0.71", &format!("[null,null,null,{}]", place(2))),
        e8 = entry("1.0.1.0.70", &format!("[null,null,{}]", place(1))),
    ));
    let req = parse_ok(&codec, &both);
    assert_eq!(
        also_places_of(&req),
        vec![
            AlsoPlaces { draft: a(&[1, 0, 1, 0, 71]), places: vec![None, None, None, Some(vp(1, 2))] },
            AlsoPlaces { draft: a(&[1, 0, 1, 0, 70]), places: vec![None, None, Some(vp(1, 1)), None] },
        ],
        "each draft's own places, in the order given, padded to ispans' length"
    );
    match &req.op {
        Op::Publish { places, .. } => assert_eq!(places, &vec![None, Some(vp(1, 4)), Some(vp(1, 6)), Some(vp(1, 7))], "the rendering draft's places beside every ispan"),
        other => panic!("a publish, not {other:?}"),
    }
    // Canonical: in `also`'s order (8 before 9), keys sorted, the lists
    // `ispans`' length; and the canonical form parses to the same request.
    let text = canonical(&req);
    assert!(
        text.contains(r#""also_places":[{"draft":"1.0.1.0.70","places":[null,null,{"ordinal":"1","subspace":"1"},null]},{"draft":"1.0.1.0.71","places":[null,null,null,{"ordinal":"2","subspace":"1"}]}]"#),
        "{text}"
    );
    let again = parse_ok(&codec, text.as_bytes());
    assert_eq!(also_places_of(&again), vec![also_places_of(&req)[1].clone(), also_places_of(&req)[0].clone()], "re-parsed in `also`'s order");
    assert_eq!(canonical(&again), text, "the canonical form is a fixpoint");
    // Today's shot: absent, the empty list, and an all-null entry alike.
    for none in ["", r#","also_places":[]"#, &format!(r#","also_places":[{}]"#, entry("1.0.1.0.70", "[null,null,null]"))] {
        let req = parse_ok(&codec, &frame(none));
        assert!(also_places_of(&req).is_empty(), "{none}: no `also` draft re-windowed");
        assert!(!canonical(&req).contains("also_places"), "{none}: no member in the canonical form");
    }
    // A stray place in an `also` draft's list — beside the edition's own ispan,
    // of no named draft's identity — is admitted: whether it re-windows is
    // the commit's, through the records the caller may read.
    let strayed = parse_ok(&codec, &frame(&format!(r#","also_places":[{}]"#, entry("1.0.1.0.70", &format!("[{}]", place(1))))));
    assert_eq!(also_places_of(&strayed), vec![AlsoPlaces { draft: a(&[1, 0, 1, 0, 70]), places: vec![Some(vp(1, 1)), None, None, None] }]);
    // The shape refusals: `malformed` through `Rejection::unparseable`, the
    // detail naming the member and the site the entry or the place.
    let refused = |frame: &[u8]| -> (String, Option<usize>) {
        let e = codec.parse(frame).expect_err("refused");
        let (site, detail) = (e.site.clone(), e.detail.clone().unwrap_or_default());
        let rej = Rejection::unparseable(e);
        assert_eq!((rej.op, rej.code), (OpKind::Unparseable, RejectCode::Malformed));
        assert_eq!(rej.site, site);
        assert!(detail.contains("also_places"), "{detail}");
        (detail, site.and_then(|s| s.index))
    };
    let one = |draft: &str, places: &str| frame(&format!(r#","also_places":[{}]"#, entry(draft, places)));
    // The entry at fault.
    let (detail, index) = refused(&one("1.0.1.0.67", &format!("[{}]", place(1))));
    assert!(detail.contains("'also'") && index == Some(0), "a draft `also` does not name: {detail}");
    let (detail, index) = refused(&one("1.0.1.0.69", &format!("[null,{}]", place(1))));
    assert!(detail.contains("'also'") && index == Some(0), "the rendering draft itself is no `also` draft: {detail}");
    let (detail, index) = refused(&frame(&format!(r#","also_places":[{},{}]"#, entry("1.0.1.0.70", &format!("[null,null,{}]", place(1))), entry("1.0.1.0.70", "[null]"))));
    assert!(detail.contains("repeats") && index == Some(1), "a repeated draft: {detail}");
    let (detail, index) = refused(&frame(&format!(r#","also_places":[{},{},{}]"#, entry("1.0.1.0.70", "[null]"), entry("1.0.1.0.71", "[null]"), entry("1.0.1.0.70", "[null]"))));
    assert!(detail.contains("entries beside") && index == Some(2), "more entries than drafts: the first past them: {detail}");
    let (detail, index) = refused(&frame(r#","also_places":[7]"#));
    assert!(detail.contains("object") && index == Some(0), "no object: {detail}");
    let (detail, index) = refused(&frame(r#","also_places":[{"draft":"1.0.1.0.70"}]"#));
    assert!(detail.contains("places") && index == Some(0), "no places: {detail}");
    let (detail, index) = refused(&frame(&format!(r#","also_places":[{{"draft":"1.0.1.0.70","places":[{}],"extra":1}}]"#, place(1))));
    assert!(detail.contains("extra") && index == Some(0), "a member of its own: {detail}");
    let (detail, index) = refused(&one("x", "[null]"));
    assert!(detail.contains("draft") && index == Some(0), "no address: {detail}");
    let (_, index) = refused(&one("1.0.1.0.70", "7"));
    assert_eq!(index, Some(0), "places no array: the entry");
    // The place at fault.
    let (detail, index) = refused(&one("1.0.1.0.70", "[null,null,null,null,null]"));
    assert!(detail.contains("entries beside") && index == Some(4), "longer than ispans: the first place past them: {detail}");
    let (detail, index) = refused(&one("1.0.1.0.70", &format!("[null,{}]", place(5))));
    assert!(detail.contains("rendering draft") && index == Some(1), "beside the rendering draft's ispan: {detail}");
    let (detail, index) = refused(&one("1.0.1.0.70", &format!("[null,null,null,{}]", place(5))));
    assert!(detail.contains("'also'") && index == Some(3), "beside another `also` draft's ispan: {detail}");
    let (detail, index) = refused(&one("1.0.1.0.70", r#"[null,null,{"subspace":"2","ordinal":"1"}]"#));
    assert!(detail.contains("content") && index == Some(2), "the link subspace: {detail}");
    let (_, index) = refused(&one("1.0.1.0.70", r#"[null,null,{"subspace":"1"}]"#));
    assert_eq!(index, Some(2), "no V-position");
    let (_, index) = refused(&one("1.0.1.0.70", "[null,null,7]"));
    assert_eq!(index, Some(2), "no object for a place");
    // No array: refused with no site. Without `also`: no draft to name.
    let (_, index) = refused(&frame(r#","also_places":{}"#));
    assert_eq!(index, None, "no array: no site");
    let (detail, index) = refused(format!(r#"{{"op":"publish","doc":"1.0.1.0.1","draft":"1.0.1.0.69","ispans":{ISPANS},"also_places":[{}]}}"#, entry("1.0.1.0.70", &format!("[null,null,{}]", place(1)))).as_bytes());
    assert!(detail.contains("'also'") && index == Some(0), "no `also`: no draft an entry may name: {detail}");
    // The member is read against the envelope as every other is.
    assert!(codec.parse(&frame(&format!(r#","also_places":[{}],"extra":1"#, entry("1.0.1.0.70", &format!("[null,null,{}]", place(1)))))).is_err());
}

/// The publication's members (the link-sets design §5.7; lane S3), at the
/// parse: the target is ONE of two forms — `doc`, or `account` with
/// `mint: true` — and every other spelling is `malformed`; `claim: true`
/// rides EITHER form (skep #692), round-tripping at both, and `claim`
/// without `draft` is `malformed` at both; a `links` entry's ends take the address form (the tags `member`
/// and, with `mint`, `edition` admitted among the addresses), the I-span
/// form or the member-position form, and a V-spec array is refused in
/// every entry; the member-position form is held to its canonical spelling
/// over the shot's ispans; `ty` takes no tag and no member position; a
/// refused entry of `links`, `retract`, `originals` or `read_with` names
/// its index in
/// `site.index`, a list that is no array none; an unset flag marshals to
/// no member, and the canonical form parses back to the same request.
#[test]
fn a_publications_members_parse_in_their_forms_and_are_refused_by_entry() {
    let codec = JsonCodec;
    // Three ispans: the edition's own three positions, the draft's two, a
    // window of one — placed = 6.
    const ISPANS: &str = r#"[{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1.0.1.1","width":"3"},{"origin":"1.0.1.0.65","i_start":"1.0.1.0.65.0.1.1","width":"2"},{"origin":"1.0.1.0.64","i_start":"1.0.1.0.64.0.1.4","width":"1"}]"#;
    let frame = |head: &str, tail: &str| format!(r#"{{"op":"publish"{head},"draft":"1.0.1.0.65","ispans":{ISPANS}{tail}}}"#).into_bytes();
    let doc = |tail: &str| frame(r#","doc":"1.0.1.0.1""#, tail);
    let mint = |tail: &str| frame(r#","account":"1.0.1","mint":true"#, tail);
    let index_of = |frame: &[u8]| {
        let e = codec.parse(frame).expect_err("refused");
        let site = e.site.clone();
        let rej = Rejection::unparseable(e);
        assert_eq!((rej.op, rej.code), (OpKind::Unparseable, RejectCode::Malformed));
        site.and_then(|s| s.index)
    };
    let detail_of = |frame: &[u8]| codec.parse(frame).expect_err("refused").detail.unwrap_or_default();
    // The target's two forms, and the shapes that are neither.
    let plain = parse_ok(&codec, &doc(""));
    assert!(matches!(&plain.op, Op::Publish { target: PublishTarget::Document(d), deposits, .. } if *d == d1() && deposits.is_empty()));
    // The base's ispans are the board's own member (E4 2.1): never read off
    // the wire — a parsed request carries none, and a frame naming the
    // member is refused as any member the op does not take.
    let Op::Publish { deposits, .. } = &plain.op else { panic!("a publish") };
    assert!(deposits.base_ispans.is_empty(), "the codec reads no base ispans");
    assert!(detail_of(&doc(r#","base_ispans":[]"#)).contains("'base_ispans'"), "the board's member on the wire is refused");
    let minted = parse_ok(&codec, &mint(r#","claim":true"#));
    assert!(matches!(&minted.op, Op::Publish { target: PublishTarget::Mint { account }, deposits, .. } if *account == a(&[1, 0, 1]) && deposits.claim));
    let unclaimed = parse_ok(&codec, &mint(r#","claim":false"#));
    assert!(matches!(&unclaimed.op, Op::Publish { target: PublishTarget::Mint { .. }, deposits, .. } if !deposits.claim));
    let canonical = String::from_utf8(codec.marshal_request(&unclaimed)).expect("utf-8");
    assert!(!canonical.contains("claim"), "an unset flag is no member: {canonical}");
    assert_eq!(parse_ok(&codec, canonical.as_bytes()), unclaimed);
    // The document form carries the claim too (skep #692): the flag read
    // into the deposits, written back as `claim: true`, the round trip a
    // fixpoint; unset, no member at this form either.
    let claimed_doc = parse_ok(&codec, &doc(r#","claim":true"#));
    assert!(matches!(&claimed_doc.op, Op::Publish { target: PublishTarget::Document(d), deposits, .. } if *d == d1() && deposits.claim));
    let canonical = String::from_utf8(codec.marshal_request(&claimed_doc)).expect("utf-8");
    assert!(canonical.contains(r#""claim":true"#) && canonical.contains(r#""doc":"1.0.1.0.1""#), "{canonical}");
    assert_eq!(parse_ok(&codec, canonical.as_bytes()), claimed_doc);
    let unclaimed_doc = parse_ok(&codec, &doc(r#","claim":false"#));
    assert!(!String::from_utf8(codec.marshal_request(&unclaimed_doc)).expect("utf-8").contains("claim"), "an unset flag is no member at the document form either");
    for (bad, why) in [
        (frame(r#","doc":"1.0.1.0.1","account":"1.0.1""#, ""), "'account'"),
        (frame(r#","doc":"1.0.1.0.1","mint":true"#, ""), "'doc'"),
        (frame(r#","account":"1.0.1""#, ""), "'account'"),
        (frame(r#","mint":true"#, ""), "'account'"),
        (frame("", ""), "'doc'"),
        (frame(r#","doc":"1.0.1.0.1","mint":"yes""#, ""), "'mint'"),
    ] {
        let detail = detail_of(&bad);
        assert!(detail.contains(why), "{}: {detail}", String::from_utf8_lossy(&bad));
        assert_eq!(index_of(&bad), None, "the target names no entry");
    }
    // `claim` without `draft`, at either form: the claim names the staging
    // draft, so the member is required beside it.
    let claim_no_draft = format!(r#"{{"op":"publish","account":"1.0.1","mint":true,"claim":true,"ispans":{ISPANS}}}"#);
    assert!(detail_of(claim_no_draft.as_bytes()).contains("'draft'"));
    let claim_no_draft_doc = format!(r#"{{"op":"publish","doc":"1.0.1.0.1","claim":true,"ispans":{ISPANS}}}"#);
    assert!(detail_of(claim_no_draft_doc.as_bytes()).contains("'draft'"), "at the document form too");
    // The ends' three forms on one entry, the tags among the addresses, and
    // the canonical form parsing back.
    let entry = |home: &str, from: &str, to: &str, ty: &str, old: &str| {
        format!(r#"{{"home":{home},"from":{from},"to":{to},"ty":{ty}{old}}}"#)
    };
    let ty = r#"{"addrs":["1.1.0.1.0.1.0.3.13"]}"#;
    let links = doc(&format!(
        r#","links":[{}],"retract":["1.0.1.0.1.0.2.1"],"read_with":["1.0.1.0.64"]"#,
        entry(r#""member""#, r#"{"addrs":["member","1.0.1.0.64"]}"#, r#"{"member":[{"ordinal":"4","width":"2"}]}"#, ty, r#","old":"1.0.1.0.65.0.2.1""#)
    ));
    let req = parse_ok(&codec, &links);
    let Op::Publish { deposits, .. } = &req.op else { panic!("a publish") };
    assert_eq!(deposits.links.len(), 1);
    assert_eq!(deposits.links[0].home, NamedAddress::Member);
    assert_eq!(deposits.links[0].from, EndArg::Addrs(vec![NamedAddress::Member, NamedAddress::Address(d2())]));
    assert_eq!(deposits.links[0].to, EndArg::Member(vec![MemberSpan { ordinal: 4, width: 2 }]));
    assert_eq!(deposits.links[0].old, Some(a(&[1, 0, 1, 0, 65, 0, 2, 1])));
    assert_eq!(deposits.retract, vec![link1()]);
    assert_eq!(deposits.read_with, vec![d2()]);
    let canonical = codec.marshal_request(&req);
    assert_eq!(parse_ok(&codec, &canonical), req, "the canonical form parses to the same request");
    let text = String::from_utf8(canonical).expect("utf-8");
    assert!(text.contains(r#""to":{"member":[{"ordinal":"4","width":"2"}]}"#), "{text}");
    // The I-span form, and the empty `to`.
    let spans = doc(&format!(r#","links":[{}]"#, entry(r#""1.0.1.0.64""#, r#"{"spans":[{"start":"1.0.1.0.64.0.1.1","width":"2"}]}"#, r#"{"spans":[]}"#, ty, "")));
    let req = parse_ok(&codec, &spans);
    let Op::Publish { deposits, .. } = &req.op else { panic!("a publish") };
    assert!(matches!(&deposits.links[0].from, EndArg::Spans(s) if s.len() == 1));
    assert_eq!(deposits.links[0].to, EndArg::Spans(vec![]));
    assert_eq!(parse_ok(&codec, &codec.marshal_request(&req)), req);
    // `edition` is a tag at the mint form alone.
    let edition_end = |head: &dyn Fn(&str) -> Vec<u8>| head(&format!(r#","links":[{}]"#, entry(r#""member""#, r#"{"addrs":["edition"]}"#, r#"{"addrs":[]}"#, ty, "")));
    assert!(codec.parse(&edition_end(&mint)).is_ok(), "the edition by tag, minting");
    assert_eq!(index_of(&edition_end(&doc)), Some(0), "the edition by tag, minting none: the entry");
    // The refusals, each naming its entry: a V-spec end, a tag in `ty`, the
    // member-position form in `ty`, a non-canonical member row (the
    // edition's own three positions spelled as two spans), a row past the
    // placed positions, a zero width, a null `old`, a `home` that is no
    // address, a missing slot, a stray member; the second entry refused
    // names index 1; a `retract` or `read_with` entry that is no address
    // names its own index; a list that is no array names none.
    let vspec = r#"[{"source":"1.0.1.0.64","span":{"start":"1.1","width":"0.2"}}]"#;
    let good = entry(r#""member""#, r#"{"addrs":[]}"#, r#"{"addrs":[]}"#, ty, "");
    for (bad, want, why) in [
        (entry(r#""member""#, vspec, r#"{"addrs":[]}"#, ty, ""), Some(0), "a V-spec end"),
        (entry(r#""member""#, r#"{"addrs":[]}"#, r#"{"addrs":[]}"#, r#"{"addrs":["member"]}"#, ""), Some(0), "a tag in ty"),
        (entry(r#""member""#, r#"{"addrs":[]}"#, r#"{"addrs":[]}"#, r#"{"member":[{"ordinal":"1","width":"1"}]}"#, ""), Some(0), "the member form in ty"),
        (entry(r#""member""#, r#"{"member":[{"ordinal":"1","width":"1"},{"ordinal":"2","width":"2"}]}"#, r#"{"addrs":[]}"#, ty, ""), Some(0), "not canonical"),
        (entry(r#""member""#, r#"{"member":[{"ordinal":"6","width":"2"}]}"#, r#"{"addrs":[]}"#, ty, ""), Some(0), "past the placed positions"),
        (entry(r#""member""#, r#"{"member":[{"ordinal":"1","width":"0"}]}"#, r#"{"addrs":[]}"#, ty, ""), Some(0), "a zero width"),
        (entry(r#""member""#, r#"{"addrs":[]}"#, r#"{"addrs":[]}"#, ty, r#","old":null"#), Some(0), "a null old"),
        (entry("7", r#"{"addrs":[]}"#, r#"{"addrs":[]}"#, ty, ""), Some(0), "a home that is no address"),
        (format!(r#"{{"home":"member","from":{{"addrs":[]}},"ty":{ty}}}"#), Some(0), "a missing slot"),
        (format!(r#"{{"home":"member","from":{{"addrs":[]}},"to":{{"addrs":[]}},"ty":{ty},"extra":1}}"#), Some(0), "a stray member"),
        (format!("{good},{}", entry(r#""member""#, r#"{"addrs":[]}"#, r#"{"addrs":[],"spans":[]}"#, ty, "")), Some(1), "two forms in one end, the second entry"),
    ] {
        assert_eq!(index_of(&doc(&format!(r#","links":[{bad}]"#))), want, "{why}");
    }
    assert_eq!(index_of(&doc(r#","retract":["1.0.1.0.1.0.2.1","x"]"#)), Some(1), "a retract entry that is no address");
    assert_eq!(index_of(&doc(r#","read_with":[7]"#)), Some(0), "a read_with entry that is no address");
    assert_eq!(index_of(&doc(r#","links":{}"#)), None, "no array: refused with no site");
    // THE PRIVATE RIDER (the link-sets design §5.7 (vi′)): `originals`, one
    // entry per original the commit ends — `old` the address, `rest` its
    // spans in the I-span form where one stands — parsed in order and
    // written back only where it holds an entry, `rest` only where it holds
    // a span; absent, `null` and the empty list alike are the empty rider
    // and no member; a `rest` that is absent or `null` is the empty rest.
    // A request carrying the rider alone is not empty. An entry that is no
    // object of `old` and `rest`, one with no `old`, one whose `old` is no
    // address, a stray member, a zero-width rest span and a rest that is no
    // array each name the entry's index; a rider that is no array none.
    let ridden = parse_ok(&codec, &doc(r#","originals":[{"old":"1.0.1.0.65.0.2.1"},{"old":"1.0.1.0.65.0.2.2","rest":[{"start":"1.0.1.0.65.0.1.4","width":"1"}]}]"#));
    let Op::Publish { deposits, .. } = &ridden.op else { panic!("a publish") };
    assert_eq!(deposits.originals.len(), 2);
    assert_eq!((&deposits.originals[0].old, deposits.originals[0].rest.len()), (&a(&[1, 0, 1, 0, 65, 0, 2, 1]), 0));
    assert_eq!(deposits.originals[1].old, a(&[1, 0, 1, 0, 65, 0, 2, 2]));
    assert_eq!(deposits.originals[1].rest.len(), 1);
    assert!(!deposits.is_empty(), "the rider alone is a member the plan reads");
    let canonical = codec.marshal_request(&ridden);
    let text = String::from_utf8_lossy(&canonical);
    assert!(text.contains(r#""originals":[{"old":"1.0.1.0.65.0.2.1"},{"old":"1.0.1.0.65.0.2.2","rest":[{"start":"1.0.1.0.65.0.1.4","width":"1"}]}]"#), "{text}");
    assert_eq!(parse_ok(&codec, &canonical), ridden, "the canonical form parses to the same request");
    for (tail, why) in [(r#","originals":[]"#, "the empty rider"), (r#","originals":null"#, "null"), ("", "absent")] {
        let req = parse_ok(&codec, &doc(tail));
        let Op::Publish { deposits, .. } = &req.op else { panic!("a publish") };
        assert!(deposits.originals.is_empty(), "{why}");
        assert!(!String::from_utf8_lossy(&codec.marshal_request(&req)).contains("originals"), "{why}: no member written");
    }
    let empty_rest = parse_ok(&codec, &doc(r#","originals":[{"old":"1.0.1.0.65.0.2.1","rest":null}]"#));
    let Op::Publish { deposits, .. } = &empty_rest.op else { panic!("a publish") };
    assert!(deposits.originals[0].rest.is_empty(), "a null rest is the empty rest");
    for (bad, why) in [
        (r#","originals":["1.0.1.0.65.0.2.1"]"#, "an entry that is no object"),
        (r#","originals":[{"rest":[]}]"#, "no old"),
        (r#","originals":[{"old":7}]"#, "an old that is no address"),
        (r#","originals":[{"old":"1.0.1.0.65.0.2.1","extra":1}]"#, "a stray member"),
        (r#","originals":[{"old":"1.0.1.0.65.0.2.1","rest":[{"start":"1.0.1.0.65.0.1.4","width":"0"}]}]"#, "a zero-width rest span"),
        (r#","originals":[{"old":"1.0.1.0.65.0.2.1","rest":{}}]"#, "a rest that is no array"),
    ] {
        assert_eq!(index_of(&doc(bad)), Some(0), "{why}");
    }
    assert_eq!(index_of(&doc(r#","originals":[{"old":"1.0.1.0.65.0.2.1"},{"old":"x"}]"#)), Some(1), "the second entry refused names index 1");
    assert_eq!(index_of(&doc(r#","originals":{}"#)), None, "no array: refused with no site");
    // The fourth list (the merge bridge lane, brief A): `supersede`, the
    // daughters by address, parsed in order and written back only where it
    // holds an entry — absent, `null` and the empty list alike are the
    // empty list and no member; a non-address entry names its index, a
    // list that is no array none. Membership of the chain is the plan's.
    let merged = parse_ok(&codec, &doc(r#","supersede":["1.0.1.0.1.1.1","1.0.1.0.1.2.1"]"#));
    let Op::Publish { deposits, .. } = &merged.op else { panic!("a publish") };
    assert_eq!(deposits.supersede, vec![a(&[1, 0, 1, 0, 1, 1, 1]), a(&[1, 0, 1, 0, 1, 2, 1])]);
    assert!(!deposits.is_empty(), "a daughter is a deposit");
    let canonical = codec.marshal_request(&merged);
    assert!(String::from_utf8_lossy(&canonical).contains(r#""supersede":["1.0.1.0.1.1.1","1.0.1.0.1.2.1"]"#), "{}", String::from_utf8_lossy(&canonical));
    assert_eq!(parse_ok(&codec, &canonical), merged, "the canonical form parses to the same request");
    for (tail, why) in [(r#","supersede":[]"#, "the empty list"), (r#","supersede":null"#, "null"), ("", "absent")] {
        let req = parse_ok(&codec, &doc(tail));
        let Op::Publish { deposits, .. } = &req.op else { panic!("a publish") };
        assert!(deposits.supersede.is_empty(), "{why}: the empty list");
        assert!(!String::from_utf8_lossy(&codec.marshal_request(&req)).contains("supersede"), "{why}: no member");
    }
    assert_eq!(index_of(&doc(r#","supersede":["1.0.1.0.1.1.1",7]"#)), Some(1), "a supersede entry that is no address");
    assert_eq!(index_of(&doc(r#","supersede":"1.0.1.0.1.1.1""#)), None, "no array: refused with no site");
    assert!(detail_of(&doc(&format!(r#","links":[{}]"#, entry(r#""member""#, r#"{"member":[{"ordinal":"1","width":"1"},{"ordinal":"2","width":"2"}]}"#, r#"{"addrs":[]}"#, ty, "")))).contains(r#"[{"ordinal":"1","width":"3"}]"#), "the canonical spelling owed is named");
}

/// The idempotency id rides the frame and survives the round trip.
#[test]
fn request_id_round_trips() {
    let codec = JsonCodec;
    let req = rq(Some("key-9"), Op::Fork { published: None });
    let parsed = parse_ok(&codec, &codec.marshal_request(&req));
    assert_eq!(parsed.id, Some(ReqId(b"key-9".to_vec())));
}

/// The owner-of-address read on the wire (AUTH-6.37). THE OP: one argument,
/// `addr`, an address of ANY tier in the board's local form — no document
/// argument, no principal, and under the frame discipline of every other op
/// (a missing, mistyped or misnamed field is a parse fault). THE ANSWER: ω
/// UNPROJECTED as two keys over one optional value — `prefix` and
/// `principal` are ALWAYS present, carried together or `null` TOGETHER, so
/// no marshal of this shape says one without the other.
#[test]
fn the_owner_of_address_read_parses_strictly_and_answers_the_pair_or_neither() {
    let codec = JsonCodec;
    for (frame, expect) in [
        (r#"{"op":"effective_owner","addr":"1.0.1.1"}"#, a(&[1, 0, 1, 1])),
        (r#"{"op":"effective_owner","addr":"1"}"#, a(&[1])),
        (r#"{"op":"effective_owner","addr":"1.0.1.0.1.0.1.5"}"#, a(&[1, 0, 1, 0, 1, 0, 1, 5])),
        (r#"{"op":"effective_owner","addr":"2.0.7","id":"k"}"#, a(&[2, 0, 7])),
    ] {
        let req = parse_ok(&codec, frame.as_bytes());
        assert!(req.op.is_read(), "{frame}: a read");
        assert!(req.op.doc_arguments().is_empty(), "{frame}: no document argument");
        match req.op {
            Op::EffectiveOwner { addr } => assert_eq!(addr, expect, "{frame}"),
            _ => panic!("{frame} parsed to another op"),
        }
    }
    for bad in [
        r#"{"op":"effective_owner"}"#,
        r#"{"op":"effective_owner","addr":null}"#,
        r#"{"op":"effective_owner","addr":7}"#,
        r#"{"op":"effective_owner","addr":"1.0"}"#,
        r#"{"op":"effective_owner","addr":"1..1"}"#,
        r#"{"op":"effective_owner","doc":"1.0.1.0.1"}"#,
        r#"{"op":"effective_owner","addr":"1.0.1","doc":"1.0.1.0.1"}"#,
        r#"{"op":"effective_owner","addr":"1.0.1","principal":900}"#,
    ] {
        assert!(codec.parse(bad.as_bytes()).is_err(), "{bad} must not parse");
    }

    let marshal = |owner: Option<(Address, PrincipalId)>| -> Value {
        serde_json::from_slice(&codec.marshal(&Response::EffectiveOwner { owner, as_of: Seq(9) }))
            .expect("marshal emits JSON")
    };
    assert_eq!(
        marshal(Some((a(&[1, 0, 1]), PrincipalId(900)))),
        serde_json::json!({"as_of": 9, "prefix": "1.0.1", "principal": 900, "resp": "effective_owner"}),
    );
    // Absent: both keys PRESENT and both null — never omitted, never split.
    let none = marshal(None);
    assert_eq!(
        none,
        serde_json::json!({"as_of": 9, "prefix": null, "principal": null, "resp": "effective_owner"}),
    );
    let keys: Vec<&str> = none.as_object().expect("an object").keys().map(String::as_str).collect();
    assert_eq!(keys, ["as_of", "prefix", "principal", "resp"], "the absent answer keeps its shape");
}

/// The any-principal discovery read on the wire (PUB-8.47). THE OP:
/// bare, `{"op":"universal_grants"}`, which names no page; or `cur` and `n`, a
/// window's; the idempotency `id` admitted as on every read — and any other
/// field is a parse fault, as everywhere. THE ANSWER: `rows`, ALWAYS present, one object per served
/// prefix carrying exactly `prefix` and `issuers`, in the order M10 served
/// them, with `next` and `exhausted` beside them; the guest's empty answer is `rows: []` under the same tag, never a
/// rejection and never an omitted key.
#[test]
fn the_universal_grants_read_parses_bare_and_answers_rows_always_present() {
    let codec = JsonCodec;
    for frame in [
        r#"{"op":"universal_grants"}"#,
        r#"{"op":"universal_grants","id":"poll-7"}"#,
        r#"{"id":"k","op":"universal_grants"}"#,
    ] {
        let req = parse_ok(&codec, frame.as_bytes());
        assert!(req.op.is_read(), "{frame}: a read");
        assert!(req.op.doc_arguments().is_empty(), "{frame}: no document argument");
        assert!(matches!(req.op, Op::UniversalGrants { cur: None, n: None }), "{frame} parsed to another op");
    }
    // A page: `cur` absent and `null` alike its start, and `n` read only where it stands.
    for (frame, cur, n) in [
        (r#"{"op":"universal_grants","cur":null,"n":5}"#, None, Some(5)),
        (r#"{"op":"universal_grants","n":0}"#, None, Some(0)),
        (r#"{"op":"universal_grants","cur":"1.0.1","n":5}"#, Some(a(&[1, 0, 1])), Some(5)),
        (r#"{"op":"universal_grants","cur":"1.0.1"}"#, Some(a(&[1, 0, 1])), None),
    ] {
        match parse_ok(&codec, frame.as_bytes()).op {
            Op::UniversalGrants { cur: read, n: asked } => assert_eq!((read, asked), (cur, n), "{frame}"),
            other => panic!("{frame}: {other:?}"),
        }
    }
    for bad in [
        r#"{"op":"universal_grants","doc":"1.0.1.0.1"}"#,
        r#"{"op":"universal_grants","principal":900}"#,
        r#"{"op":"universal_grants","prefix":"1.0.1"}"#,
        r#"{"op":"universal_grants","rows":[]}"#,
        r#"{"op":"universal_grants","addr":null}"#,
        r#"{"op":"universal_grants","cur":"1.0.x","n":1}"#,
        r#"{"op":"universal_grants","cur":7,"n":1}"#,
        r#"{"op":"universal_grants","n":-1}"#,
        r#"{"op":"universal_grants","n":"5"}"#,
    ] {
        assert!(codec.parse(bad.as_bytes()).is_err(), "{bad} must not parse");
    }

    let marshal = |rows: Vec<UniversalGrant>, next: Option<Address>, exhausted: bool| -> Value {
        serde_json::from_slice(&codec.marshal(&Response::UniversalGrants { rows, next, exhausted, as_of: Seq(9) }))
            .expect("marshal emits JSON")
    };
    assert_eq!(
        marshal(vec![
            UniversalGrant { prefix: d2(), issuers: BTreeSet::from([a(&[1, 0, 1])]) },
            UniversalGrant {
                prefix: a(&[1, 0, 2, 1]),
                issuers: BTreeSet::from([a(&[1, 0, 2]), a(&[1, 0, 2, 1])]),
            },
        ], Some(a(&[1, 0, 9])), false),
        serde_json::json!({
            "as_of": 9,
            "exhausted": false,
            "next": "1.0.9",
            "resp": "universal_grants",
            "rows": [
                {"issuers": ["1.0.1"], "prefix": "1.0.1.0.64"},
                {"issuers": ["1.0.2", "1.0.2.1"], "prefix": "1.0.2.1"},
            ],
        }),
        "rows in the order served, each exactly `prefix` and `issuers`"
    );
    // Empty: `rows` PRESENT and empty — never omitted, the tag unchanged.
    let empty = marshal(Vec::new(), None, true);
    assert_eq!(empty, serde_json::json!({"as_of": 9, "exhausted": true, "next": null, "resp": "universal_grants", "rows": []}));
    let keys: Vec<&str> = empty.as_object().expect("an object").keys().map(String::as_str).collect();
    assert_eq!(keys, ["as_of", "exhausted", "next", "resp", "rows"], "the empty answer keeps its shape");
}

/// `delegate` REFUSES a `new_id` outside the wire's exactly-representable
/// range AT THE PARSE (AUTH-6.36's clause; AUTH-5.20): `2^53 − 1` is the
/// largest id a JSON number carries exactly — past it a JavaScript-backed
/// client rounds and would name a different principal than the board
/// registered. A PARSE FAULT in the existing vocabulary: the `unparseable`
/// rejection, `malformed`, `permanent`, a `detail` naming the field — no new
/// code and no new token. The bound is `delegate`'s ALONE: it is the one
/// field that MINTS an id, so a read naming an id past it still parses (and
/// answers absent, no such id being registrable).
#[test]
fn delegate_refuses_a_new_id_past_the_exactly_representable_range_at_the_parse() {
    const MAX_EXACT: u64 = (1 << 53) - 1;
    assert_eq!(MAX_EXACT, 9_007_199_254_740_991, "2^53 − 1, JavaScript's MAX_SAFE_INTEGER");
    let codec = JsonCodec;
    let delegate = |id: &str| {
        format!(r#"{{"op":"delegate","new_prefix":"1.0.2","new_id":{id}}}"#).into_bytes()
    };

    // The top of the range is admitted, and round-trips exactly.
    for id in [0, 1, 900, MAX_EXACT - 1, MAX_EXACT] {
        let req = parse_ok(&codec, &delegate(&id.to_string()));
        match &req.op {
            Op::Delegate { new_id, .. } => assert_eq!(*new_id, PrincipalId(id)),
            _ => panic!("delegate expected"),
        }
        let again = parse_ok(&codec, &codec.marshal_request(&req));
        assert_eq!(again, req, "new_id {id} survives the canonical round trip");
    }

    // One past it, and everything above, is a parse fault naming the field.
    for id in [MAX_EXACT + 1, MAX_EXACT + 2, 1 << 60, u64::MAX] {
        let err = codec.parse(&delegate(&id.to_string())).err().unwrap_or_else(|| {
            panic!("new_id {id} is past 2^53 − 1 and must not parse")
        });
        let detail = err.to_string();
        assert!(detail.contains("new_id"), "the fault names the field: {detail}");
        assert!(detail.contains(&MAX_EXACT.to_string()), "…and the bound: {detail}");
        // The transport's answer to it is the ordinary unparseable rejection.
        let v: Value = serde_json::from_slice(&codec.marshal(&codec.unparseable(err)))
            .expect("marshal emits JSON");
        assert_eq!(v["resp"], "rejected", "{v}");
        assert_eq!(v["op"], "unparseable", "{v}");
        assert_eq!(v["code"], "malformed", "no new code: {v}");
        assert_eq!(v["disposition"], "permanent", "{v}");
    }
    // The forms that were never integers stay what they were: faults.
    for bad in ["9007199254740992.0", "1e16", "-1", "\"900\"", "18446744073709551616", "null"] {
        assert!(codec.parse(&delegate(bad)).is_err(), "new_id {bad} must not parse");
    }

    // The bound is the MINTING field's alone.
    let read = format!(r#"{{"op":"principal_prefix","principal":{}}}"#, MAX_EXACT + 1);
    match parse_ok(&codec, read.as_bytes()).op {
        Op::PrincipalPrefix { id } => assert_eq!(id, PrincipalId(MAX_EXACT + 1)),
        _ => panic!("principal_prefix expected"),
    }
}

/// The deposit declaration on `insert` (PUB-9.13's DECLARED horn; PUB-2.64 as
/// RES-249 re-cut it): THE VALUE IS THE RECORD CLASS's TYPE, an address
/// string. ABSENT is the one spelling of no declaration; a present field
/// declares the address it carries — ANY T4-valid address, the codec knowing
/// no class, membership being M5's door's to test — and everything else is a
/// parse fault: the retired `true` and `false`, an explicit `null` (which
/// every `take_opt` field reads as absence and this one does not), and any
/// string that is no address. The canonical form carries the field only when
/// the declaration was made, as the address it named, so the type the client
/// sent is what the daemon holds and nothing is coerced either way.
#[test]
fn the_deposit_declaration_reads_absent_or_a_class_type_address_and_nothing_else() {
    let codec = JsonCodec;
    let frame = |field: &str| {
        format!(
            r#"{{"op":"insert","doc":"1.0.1.0.1","at":{{"subspace":"1","ordinal":"1"}},"values":["a"],"as_of":7{field}}}"#
        )
        .into_bytes()
    };
    let deposit_of = |req: &Request| match &req.op {
        Op::Insert { deposit, .. } => deposit.clone(),
        _ => panic!("insert expected"),
    };
    let absent = deposit_of(&parse_ok(&codec, &frame("")));
    assert_eq!(absent, Deposit::Undeclared, "absent is no declaration");
    // A class type declares — ENROLL's, RETIRE's — and so does an address the
    // deposit class does not hold (the grant type; a document): the parse is
    // class-blind, and the refusal of a non-member is the store's
    // (`published_target`), never a parse fault.
    for ty in [
        a(&[1, 1, 0, 1, 0, 1, 0, 3, 1]),
        a(&[1, 1, 0, 1, 0, 1, 0, 3, 2]),
        a(&[1, 1, 0, 1, 0, 1, 0, 3, 90]),
        d1(),
    ] {
        let field = format!(r#","deposit":"{}""#, ty.tumbler());
        assert_eq!(deposit_of(&parse_ok(&codec, &frame(&field))), Deposit::Declared(ty));
    }
    for bad in [
        r#","deposit":true"#,
        r#","deposit":false"#,
        r#","deposit":null"#,
        r#","deposit":1"#,
        r#","deposit":"true""#,
        r#","deposit":"""#,
        r#","deposit":"1.0""#,
        r#","deposit":"1..1""#,
        r#","deposit":[]"#,
        r#","deposit":["1.1.0.1.0.1.0.3.1"]"#,
        r#","deposit":{"addrs":["1.1.0.1.0.1.0.3.1"]}"#,
    ] {
        let err = match codec.parse(&frame(bad)) {
            Err(e) => e,
            Ok(req) => {
                panic!("{bad} is not a declaration, and is never coerced: parsed to {req:?}")
            }
        };
        let detail = err.detail.clone().expect("a parse failure names what failed");
        assert!(detail.contains("field 'deposit'"), "{bad}: the detail names the field: {detail}");
        // The transport's answer to it is the ordinary unparseable rejection.
        let v: Value = serde_json::from_slice(&codec.marshal(&codec.unparseable(err)))
            .expect("marshal emits JSON");
        assert_eq!(v["code"], "malformed", "{bad}: {v}");
    }
    // Canonical: the field rides only when the declaration was made, as the
    // address it named.
    let canon = |field: &str| -> Value {
        serde_json::from_slice(&codec.marshal_request(&parse_ok(&codec, &frame(field)))).expect("json")
    };
    assert!(canon("").get("deposit").is_none());
    assert_eq!(
        canon(r#","deposit":"1.1.0.1.0.1.0.3.1""#)["deposit"],
        Value::String("1.1.0.1.0.1.0.3.1".into())
    );
}

/// wire v5.2 (PUB-8.16): the three-valued `published` flag on the minting
/// ops. Absent and explicit `null` are the SAME absence (`None`); `true` and
/// `false` are honored; a non-boolean is a parse fault; and an unknown
/// sibling field is refused (never-silent), the flag having been consumed
/// first so `finish()` sees the stray key.
#[test]
fn the_publication_flag_reads_absent_null_true_and_false() {
    let codec = JsonCodec;
    // (op name, argument fragment) for each op that carries the flag.
    let ops: [(&str, &str); 3] = [
        ("create_new_document", r#""account":"1.0.1""#),
        ("fork", ""),
        ("version", r#""d_src":"1.0.1.0.1""#),
    ];
    let flag_of = |op: &Op| -> Option<bool> {
        match op {
            Op::CreateNewDocument { published, .. }
            | Op::Fork { published }
            | Op::Version { published, .. } => *published,
            _ => panic!("expected a minting op"),
        }
    };
    for (name, arg) in ops {
        let sep = if arg.is_empty() { "" } else { "," };
        let frame = |flag: &str| format!(r#"{{"op":"{name}"{sep}{arg}{flag}}}"#).into_bytes();
        // absent
        assert_eq!(flag_of(&parse_ok(&codec, &frame("")).op), None, "{name}: absent");
        // explicit null == absent
        assert_eq!(
            flag_of(&parse_ok(&codec, &frame(r#","published":null"#)).op),
            None,
            "{name}: null is absence"
        );
        // true / false
        assert_eq!(
            flag_of(&parse_ok(&codec, &frame(r#","published":true"#)).op),
            Some(true),
            "{name}: true"
        );
        assert_eq!(
            flag_of(&parse_ok(&codec, &frame(r#","published":false"#)).op),
            Some(false),
            "{name}: false"
        );
        // a non-boolean is a parse fault, never coerced
        assert!(codec.parse(&frame(r#","published":"yes""#)).is_err(), "{name}: string flag");
        // an unknown sibling field is still refused, the flag consumed first
        assert!(
            codec.parse(&frame(r#","published":true,"surprise":1"#)).is_err(),
            "{name}: unknown sibling field"
        );
    }
}

/// The read-as-named member, `own`, reads absent, `null` and `false` alike
/// as unset and `true` as set — on `image`, and on each region of a
/// `compare` operand, region by region — and the canonical frame carries it
/// only where set, so a frame that asks nothing of it marshals exactly as a
/// frame without the member. A non-boolean is refused, never coerced, and
/// `find_docs_containing`, whose regions never float, refuses the member as
/// an unknown field.
#[test]
fn the_read_as_named_member_rides_image_and_each_compare_region_and_nothing_else() {
    let codec = JsonCodec;
    let span = r#"{"start":"1.1","width":"0.5"}"#;
    let image = |own: &str| format!(r#"{{"d":"1.0.1.0.1","op":"image","region":[{span}]{own}}}"#);
    let own_of = |frame: &str| match parse_ok(&codec, frame.as_bytes()).op {
        Op::Image { own, .. } => own,
        other => panic!("expected an image, got {other:?}"),
    };
    for (member, set) in [
        ("", false),
        (r#","own":null"#, false),
        (r#","own":false"#, false),
        (r#","own":true"#, true),
    ] {
        assert_eq!(own_of(&image(member)), set, "image{member}");
        let canonical: Value = serde_json::from_slice(
            &codec.marshal_request(&parse_ok(&codec, image(member).as_bytes())),
        )
        .expect("canonical is JSON");
        assert_eq!(canonical.get("own").is_some(), set, "written only where set: {canonical}");
    }
    assert!(codec.parse(image(r#","own":"yes""#).as_bytes()).is_err(), "a string flag");
    let region = |doc: &str, own: &str| format!(r#"{{"doc":"{doc}"{own},"spans":[{span}]}}"#);
    let frame = format!(
        r#"{{"op":"compare","rho1":[{},{}],"rho2":[{}]}}"#,
        region("1.0.1.0.1", r#","own":true"#),
        region("1.0.1.0.64", r#","own":false"#),
        region("1.0.1.0.65", ""),
    );
    let Op::Compare { rho1, rho2, cur: None } = parse_ok(&codec, frame.as_bytes()).op else {
        panic!("expected a compare");
    };
    let flags: Vec<bool> = rho1.iter().chain(&rho2).map(|r| r.own).collect();
    assert_eq!(flags, [true, false, false], "region by region");
    let canonical: Value =
        serde_json::from_slice(&codec.marshal_request(&rq(None, Op::Compare { rho1, rho2, cur: None })))
            .expect("canonical is JSON");
    assert_eq!(canonical["rho1"][0]["own"], Value::Bool(true));
    assert!(
        canonical["rho1"][1].get("own").is_none() && canonical["rho2"][0].get("own").is_none(),
        "{canonical}"
    );
    let bad =
        format!(r#"{{"op":"compare","rho1":[{}],"rho2":[]}}"#, region("1.0.1.0.1", r#","own":1"#));
    assert!(codec.parse(bad.as_bytes()).is_err(), "a numeric flag");
    let find = format!(
        r#"{{"op":"find_docs_containing","regions":[{}]}}"#,
        region("1.0.1.0.1", r#","own":true"#)
    );
    let refused = codec.parse(find.as_bytes()).expect_err("find_docs_containing takes no `own`");
    let detail = refused.detail.unwrap_or_default();
    assert!(detail.contains("unknown field 'own'"), "{detail}");
}

/// Every non-rejected `Response` shape, built fresh on each call so
/// determinism can be checked across two independent constructions
/// (`Response` derives no `Clone`, deliberately).
fn all_responses() -> Vec<(&'static str, Response)> {
    vec![
        ("ack", Response::Ack { at: Seq(7), head_moved: None }),
        // The landing's tell (skep #764): the trunk's current head beside the
        // position, on the one ack that carries it.
        ("ack", Response::Ack { at: Seq(9), head_moved: Some(a(&[1, 0, 1, 0, 1, 3])) }),
        ("ack_addr", Response::AckAddr { addr: a(&[1, 0, 1, 0, 1, 0, 1, 1]), at: Seq(7), committed: true, head_moved: None }),
        // A write that found its work done (skep #1043): the address standing,
        // the base it was read at, and `committed: false` beside them.
        ("ack_addr", Response::AckAddr { addr: a(&[1, 0, 1, 0, 2]), at: Seq(9), committed: false, head_moved: None }),
        (
            "ack_edit",
            Response::AckEdit {
                successor: link2(),
                claim: a(&[1, 0, 1, 0, 1, 0, 2, 3]),
                at: Seq(7),
            },
        ),
        (
            "delivery",
            Response::Delivery {
                items: Delivery(vec![
                    DeliveryItem::Content(Val::new(vec![b'h'])),
                    DeliveryItem::Content(Val::new(vec![b'i'])),
                    DeliveryItem::Content(Val::new(b"hello".to_vec())),
                    DeliveryItem::Content(Val::new(vec![0u8, 255])),
                    DeliveryItem::Ref(link1()),
                ]),
                as_of: Seq(9),
            },
        ),
        // A delivery with the two items that stand for what they do not hold,
        // each between two runs, and an empty one.
        (
            "delivery_marks",
            Response::Delivery {
                items: Delivery(vec![
                    DeliveryItem::Bytes(b"ab"[..].into()),
                    DeliveryItem::Withheld { origin: d2(), width: n(3) },
                    DeliveryItem::Bytes(b"c"[..].into()),
                    DeliveryItem::LongValue { bytes: 4_000_000 },
                    DeliveryItem::Bytes(b"d"[..].into()),
                ]),
                as_of: Seq(9),
            },
        ),
        ("delivery_empty", Response::Delivery { items: Delivery::default(), as_of: Seq(9) }),
        // The read by identity: a run, a composite, a value by its length and
        // positions that hold none; and one that asked nothing.
        (
            "i_delivery",
            Response::IDelivery {
                items: vec![
                    IItem { at: a(&[1, 0, 1, 0, 1, 0, 1, 1]), width: n(2), value: IValue::Bytes(b"hi".to_vec()) },
                    IItem { at: a(&[1, 0, 1, 0, 1, 0, 1, 3]), width: n(1), value: IValue::Atom(Val::new(b"chunk".to_vec())) },
                    IItem { at: a(&[1, 0, 1, 0, 1, 0, 1, 4]), width: n(1), value: IValue::LongValue { bytes: 4_000_000 } },
                    IItem { at: a(&[1, 0, 1, 0, 1, 0, 1, 5]), width: n(3), value: IValue::Absent },
                ],
                as_of: Seq(9),
            },
        ),
        ("i_delivery_empty", Response::IDelivery { items: Vec::new(), as_of: Seq(9) }),
        (
            "span_set",
            Response::SpanSet { set: [iextent()].into_iter().collect::<SpanSet>(), as_of: Seq(9) },
        ),
        // The line read: a line, a start beside a line that names none, and
        // the count; the same answer masked; and an empty document's.
        ("line_numbers", Response::LineNumbers { numbers: line_numbers(false), as_of: Seq(9) }),
        (
            "line_numbers_masked",
            Response::LineNumbers { numbers: line_numbers(true), as_of: Seq(9) },
        ),
        (
            "line_numbers_empty",
            Response::LineNumbers {
                numbers: LineNumbers {
                    positions: Vec::new(),
                    lines: Vec::new(),
                    count: Flagged { number: n(0), masked: false },
                },
                as_of: Seq(9),
            },
        ),
        ("addrs", Response::Addrs { addrs: vec![link1()], as_of: Seq(9) }),
        ("maybe_addr", Response::MaybeAddr { addr: Some(a(&[1, 0, 2])), as_of: Seq(9) }),
        ("maybe_addr_none", Response::MaybeAddr { addr: None, as_of: Seq(9) }),
        // The owner-of-address answer (AUTH-6.37): ω's pair, and its absence.
        (
            "effective_owner",
            Response::EffectiveOwner {
                owner: Some((a(&[1, 0, 1]), PrincipalId(900))),
                as_of: Seq(9),
            },
        ),
        ("effective_owner_none", Response::EffectiveOwner { owner: None, as_of: Seq(9) }),
        ("count", Response::Count { n: 2, as_of: Seq(9) }),
        (
            "page",
            Response::Page {
                window: Window { batch: vec![link1()], next: Some(link1()), exhausted: true },
                as_of: Seq(9),
            },
        ),
        // A page of links' values: a row a link, its address beside its
        // value and the position that minted it, the page the last; a page
        // a bound ended, a row whose position predates the map; and the
        // empty page, exhausted with its cursor unchanged.
        (
            "link_value_page",
            Response::LinkValuePage {
                links: vec![LinkValueRow {
                    a: link1(),
                    at: Some(Seq(7)),
                    link: Link::new([Endset::from_spans([iextent()]), Endset::empty(), Endset::empty()]).expect("arity-3 link fixture"),
                }],
                next: Some(link1()),
                exhausted: true,
                as_of: Seq(9),
            },
        ),
        (
            "link_value_page_ended",
            Response::LinkValuePage {
                links: vec![LinkValueRow {
                    a: link2(),
                    at: None,
                    link: Link::new([Endset::empty(), Endset::from_spans([iextent()]), Endset::from_spans([iextent()])]).expect("arity-3 link fixture"),
                }],
                next: Some(link2()),
                exhausted: false,
                as_of: Seq(9),
            },
        ),
        ("link_value_page_empty", Response::LinkValuePage { links: Vec::new(), next: Some(link2()), exhausted: true, as_of: Seq(9) }),
        // The count by home: rows in address order, the walk ended under
        // its budget; and the empty answer, exhausted at once.
        (
            "homes",
            Response::Homes { homes: vec![(d1(), 2), (d2(), 1)], exhausted: true, as_of: Seq(9) },
        ),
        ("homes_empty", Response::Homes { homes: Vec::new(), exhausted: true, as_of: Seq(9) }),
        // The retracted-links read: an active row beside a retracted one,
        // the window full; a row whose positions predate the map, both
        // null; and the empty window, exhausted with its cursor unchanged.
        (
            "links",
            Response::Links {
                links: vec![
                    LinkRow { a: link1(), at: Some(Seq(5)), retracted_at: None },
                    LinkRow { a: link2(), at: Some(Seq(6)), retracted_at: Some(Seq(8)) },
                ],
                next: Some(link2()),
                exhausted: false,
                as_of: Seq(9),
            },
        ),
        (
            "links_unmapped",
            Response::Links {
                links: vec![LinkRow { a: link1(), at: None, retracted_at: None }],
                next: Some(link1()),
                exhausted: true,
                as_of: Seq(9),
            },
        ),
        (
            "links_empty",
            Response::Links { links: Vec::new(), next: Some(link2()), exhausted: true, as_of: Seq(9) },
        ),
        (
            "endsets",
            Response::Endsets {
                pairs: vec![(1, Endset::from_spans([cspan(1, 5)]))],
                as_of: Seq(9),
            },
        ),
        (
            "ispans",
            Response::Ispans {
                ispans: vec![Ispan::new(a(&[1, 0, 1, 0, 1, 0, 1, 1]), n(5))
                    .expect("element-level ispan fixture")],
                as_of: Seq(9),
            },
        ),
        (
            "image_page",
            Response::ImagePage {
                ispans: vec![Ispan::new(a(&[1, 0, 1, 0, 1, 0, 1, 1]), n(5))
                    .expect("element-level ispan fixture")],
                next: GoOn { at: n(6), surface: a(&[1, 0, 1, 0, 1]), arranged_at: Some(Seq(7)) },
                as_of: Seq(9),
            },
        ),
        ("bool", Response::Bool { val: true, as_of: Seq(9) }),
        (
            "discoverable_from_page",
            Response::DiscoverablePage {
                next: GoOn { at: n(4097), surface: d1(), arranged_at: Some(Seq(7)) },
                as_of: Seq(9),
            },
        ),
        (
            "project_page",
            Response::ProjectPage {
                set: [cspan(1, 5)].into_iter().collect::<SpanSet>(),
                next: GoOn { at: n(6), surface: d2(), arranged_at: Some(Seq(7)) },
                as_of: Seq(9),
            },
        ),
        (
            "compare_page",
            Response::ComparePage {
                rep: CompareReport(vec![CorrPair { d1: d1(), u1: vp(1, 1), d2: d2(), u2: vp(1, 3), width: n(5) }]),
                next: CompareGoOn {
                    rho1: OperandGoOn { at: n(1), surface: d1(), arranged_at: Some(Seq(7)) },
                    rho2: OperandGoOn { at: n(4097), surface: d2(), arranged_at: None },
                },
                as_of: Seq(9),
            },
        ),
        (
            "link_value",
            Response::LinkValue {
                links: vec![LinkRead {
                    link: Some(
                        Link::new([
                            Endset::from_spans([iextent()]),
                            Endset::from_spans([sp(
                                &[1, 0, 1, 0, 64, 0, 1, 1],
                                &[0, 0, 0, 0, 0, 0, 0, 6],
                            )]),
                            Endset::from_spans([sp(
                                &[1, 0, 1, 0, 65, 0, 1, 1],
                                &[0, 0, 0, 0, 0, 0, 0, 1],
                            )]),
                        ])
                        .expect("arity-3 link fixture"),
                    ),
                    at: Some(Seq(7)),
                    time: Some(MintTime { millis: 1_786_838_400_047, source: TimeSource::Feed }),
                    retracted_at: None,
                }],
                as_of: Seq(9),
            },
        ),
        ("link_value_null", Response::LinkValue { links: vec![LinkRead { link: None, at: None, time: None, retracted_at: None }], as_of: Seq(9) }),
        // A list of two: a link read beside an address no link holds, the
        // absent one answered in its place; the link retracted at 8.
        (
            "link_value_two",
            Response::LinkValue {
                links: vec![
                    LinkRead {
                        link: Some(Link::new([Endset::from_spans([iextent()]), Endset::empty(), Endset::empty()]).expect("arity-3 link fixture")),
                        at: Some(Seq(7)),
                        time: None,
                        retracted_at: Some(Seq(8)),
                    },
                    LinkRead { link: None, at: None, time: None, retracted_at: None },
                ],
                as_of: Seq(9),
            },
        ),
        ("link_value_empty", Response::LinkValue { links: Vec::new(), as_of: Seq(9) }),
        (
            "follow",
            Response::Follow {
                result: Ok([iextent()].into_iter().collect::<SpanSet>()),
                as_of: Seq(9),
            },
        ),
        ("follow_invalid", Response::Follow { result: Err(Invalid), as_of: Seq(9) }),
        (
            "deletions",
            Response::Deletions {
                rep: Deletions { deleted_from_a_with_b: vec![a(&[1, 0, 1, 0, 1, 0, 1, 1])], deleted_from_b_with_a: vec![] },
                as_of: Seq(9),
            },
        ),
        (
            "compare",
            Response::Compare {
                rep: CompareReport(vec![CorrPair {
                    d1: d1(),
                    u1: vp(1, 1),
                    d2: d2(),
                    u2: vp(1, 3),
                    width: n(5),
                }]),
                as_of: Seq(9),
            },
        ),
        (
            "orphans",
            Response::Orphans { report: OrphanReport { orphaned: vec![link1()] }, as_of: Seq(9) },
        ),
        (
            "claims",
            Response::Claims {
                claims: vec![SupClaim {
                    claim: a(&[1, 0, 1, 0, 1, 0, 2, 3]),
                    old: link1(),
                    new: link2(),
                    home: d1(),
                    active: true,
                }],
                as_of: Seq(9),
            },
        ),
        (
            "doc_metadata",
            Response::DocMetadata {
                docs: vec![Ok(DocumentMetadata {
                    doc: d1(),
                    published: true,
                    owner: Some(a(&[1, 0, 1])),
                    birth: Some(BirthVersion { addr: a(&[1, 0, 1, 0, 1, 1]), extent: n(5) }),
                    head: Some(a(&[1, 0, 1, 0, 1, 1])),
                    terms: Some(ShotTerms { placed: n(5), base_extent: Some(n(3)), base: Some(d1()), stretches: Vec::new(), chain_depth: 0 }),
                    source: None,
                    source_copied: None,
                    base: None,
                    base_copied: None,
                    merge: None,
                    own_count: n(5),
                    arranged_at: Some(Seq(7)),
                    at: Some(Seq(7)),
                    time: Some(MintTime { millis: 1_786_838_400_047, source: TimeSource::Feed }),
                })],
                as_of: Seq(9),
            },
        ),
        // A list of two: the member above's document read, a draft the
        // reader may not read refused in its place.
        (
            "doc_metadata_withheld",
            Response::DocMetadata {
                docs: vec![
                    Ok(DocumentMetadata {
                        doc: d1(),
                        published: true,
                        owner: Some(a(&[1, 0, 1])),
                        birth: None,
                        head: None,
                        terms: None,
                        source: None,
                        source_copied: None,
                        base: None,
                        base_copied: None,
                        merge: None,
                        own_count: n(0),
                        arranged_at: None,
                        at: Some(Seq(3)),
                        time: None,
                    }),
                    Err(Rejection::classified(OpKind::DocMetadata, RejectCode::Withheld, Some(FaultSite { addr: Some(d2()), ..FaultSite::default() }))),
                ],
                as_of: Seq(9),
            },
        ),
        // A private draft the staging act minted off the member above: its
        // `source` the member copied with `source_copied` the five positions
        // the copy took, its `base` the member and `base_copied` the same
        // five (the staging act, B3-S10), its arrangement last changed by the
        // stage that minted it.
        (
            "doc_metadata_unborn",
            Response::DocMetadata {
                docs: vec![Ok(DocumentMetadata {
                    doc: d2(),
                    published: false,
                    owner: Some(a(&[1, 0, 1])),
                    birth: None,
                    head: None,
                    terms: None,
                    source: Some(a(&[1, 0, 1, 0, 1, 1])),
                    source_copied: Some(n(5)),
                    base: Some(a(&[1, 0, 1, 0, 1, 1])),
                    base_copied: Some(n(5)),
                    merge: None,
                    own_count: n(5),
                    arranged_at: Some(Seq(8)),
                    at: Some(Seq(8)),
                    time: Some(MintTime { millis: 1_786_838_400_052, source: TimeSource::Anchor }),
                })],
                as_of: Seq(9),
            },
        ),
        // A cross-owner fork: a fresh private document in another account,
        // born sharing the member `1.0.1.0.1.1` — its `source`, the five
        // positions its copy took its `source_copied` — with no base: a
        // `version` records none. A build before the position map minted
        // it, so the board keeps neither its mint position nor the position
        // its arrangement last changed at.
        (
            "doc_metadata_fork",
            Response::DocMetadata {
                docs: vec![Ok(DocumentMetadata {
                    doc: a(&[1, 0, 2, 0, 1]),
                    published: false,
                    owner: Some(a(&[1, 0, 2])),
                    birth: None,
                    head: None,
                    terms: None,
                    source: Some(a(&[1, 0, 1, 0, 1, 1])),
                    source_copied: Some(n(5)),
                    base: None,
                    base_copied: None,
                    merge: None,
                    own_count: n(5),
                    arranged_at: None,
                    at: None,
                    time: None,
                })],
                as_of: Seq(9),
            },
        ),
        // The staged draft above after a landing (skep #764): its base the
        // head the merge was composed on, and the marker beside it — the
        // sides, the head at the extent read, the landing's position — its
        // `source_copied` the five its copy took, unmoved by the landing, and
        // its arrangement last changed by the landing.
        (
            "doc_metadata_marked",
            Response::DocMetadata {
                docs: vec![Ok(DocumentMetadata {
                    doc: d2(),
                    published: false,
                    owner: Some(a(&[1, 0, 1])),
                    birth: None,
                    head: None,
                    terms: None,
                    source: Some(a(&[1, 0, 1, 0, 1, 1])),
                    source_copied: Some(n(5)),
                    base: Some(a(&[1, 0, 1, 0, 1, 2])),
                    base_copied: Some(n(6)),
                    merge: Some(Marker {
                        sides: vec![a(&[1, 0, 1, 0, 1, 1, 1])],
                        head: a(&[1, 0, 1, 0, 1, 2]),
                        head_copied: n(6),
                        at: Seq(14),
                    }),
                    own_count: n(7),
                    arranged_at: Some(Seq(14)),
                    at: Some(Seq(8)),
                    time: Some(MintTime { millis: 1_786_838_400_052, source: TimeSource::Anchor }),
                })],
                as_of: Seq(15),
            },
        ),
        (
            "edition_claims",
            Response::EditionClaims {
                claims: vec![EditionClaim {
                    claim: a(&[1, 0, 1, 0, 67, 0, 2, 1]),
                    home: a(&[1, 0, 1, 0, 67]),
                    to: Endset::from_spans([sp(&[1, 0, 1, 0, 1], &[0, 0, 0, 0, 1])]),
                    active: false,
                }],
                as_of: Seq(9),
            },
        ),
        // The any-principal discovery read (PUB-8.47): served rows, and the
        // guest's empty answer under the same tag.
        (
            "universal_grants",
            Response::UniversalGrants {
                rows: vec![UniversalGrant {
                    prefix: d2(),
                    issuers: BTreeSet::from([a(&[1, 0, 1])]),
                }],
                next: Some(d2()),
                exhausted: true,
                as_of: Seq(9),
            },
        ),
        ("universal_grants_empty", Response::UniversalGrants { rows: Vec::new(), next: None, exhausted: true, as_of: Seq(9) }),
        (
            "issued_grants",
            Response::IssuedGrants {
                rows: vec![issued(false, IssuedState::Stands), issued(true, IssuedState::TakenBack { by: a(&[1, 0, 1, 0, 1, 0, 2, 4]) }), issued(false, IssuedState::CountsForNothing)],
                next: Some(a(&[1, 0, 1, 0, 1, 0, 2, 3])),
                exhausted: false,
                as_of: Seq(9),
            },
        ),
        ("issued_grants_empty", Response::IssuedGrants { rows: Vec::new(), next: None, exhausted: true, as_of: Seq(9) }),
        (
            "rejected",
            Response::Rejected(Rejection {
                op: OpKind::Insert,
                code: RejectCode::Unauthenticated,
                disposition: Disposition::Permanent,
                site: None,
                detail: None,
                io_kind: None,
            }),
        ),
        // The price of a publication: the seven figures, whole.
        (
            "publish_cost",
            Response::PublishCost {
                price: ReadPrice { homes: 3, entries: 4, rewindow: 150_261, fence: 1_613, by_reference: 2_554, staged_bytes: 2_471_033, units: 1_613 },
                as_of: Seq(9),
            },
        ),
        (
            "rejected_site",
            Response::Rejected(Rejection {
                op: OpKind::RetrieveV,
                code: RejectCode::MalformedSpan,
                disposition: Disposition::Permanent,
                site: Some(FaultSite {
                    index: Some(1),
                    fault: Some(SpanFault::NotOrdinalLevel),
                    ..FaultSite::default()
                }),
                detail: None,
                io_kind: None,
            }),
        ),
        (
            "rejected_unparseable",
            JsonCodec.unparseable(ParseError {
                detail: Some("unknown op 'frobnicate'".into()),
                site: None,
            }),
        ),
    ]
}

/// The doc-metadata answer's `source` member (the fork-source design record's
/// arm A) and, beside it, the draft base's two (the staging act, B3-S10):
/// payload options, always present — `source` the address a `version` minted
/// the document sharing or a `stage` copied into it, `base` the member the
/// draft's next publication lands after and `base_copied` the positions the
/// copy took, each in the wire's spelling, and `null` where the board holds
/// none. Pinned here as members beside `placed` and `base_extent`, which the
/// same fixtures carry, so a marshal that dropped or renamed one fails by
/// name rather than only in wire.md's examples.
#[test]
fn doc_metadata_marshals_its_source_as_an_address_or_null() {
    let codec = JsonCodec;
    // Each fixture is a list of one: its one entry carries the members.
    let marshaled = |name: &str| -> Value {
        let (_, resp) =
            all_responses().into_iter().find(|(n, _)| *n == name).expect("a fixture by name");
        let answer: Value = serde_json::from_slice(&codec.marshal(&resp)).expect("marshal emits JSON");
        answer["docs"][0].clone()
    };
    let fork = marshaled("doc_metadata_fork");
    assert_eq!(fork["source"], Value::String("1.0.1.0.1.1".into()), "{fork}");
    assert_eq!(
        fork["source_copied"],
        Value::String("5".into()),
        "the count its copy took, a decimal string: {fork}"
    );
    assert_eq!(fork["doc"], Value::String("1.0.2.0.1".into()), "the fork's own document: {fork}");
    assert!(
        fork["placed"].is_null() && fork["base_extent"].is_null() && fork["shot_base"].is_null(),
        "no shot terms: {fork}"
    );
    assert!(fork["base"].is_null() && fork["base_copied"].is_null(), "a `version` records no base: {fork}");
    let staged = marshaled("doc_metadata_unborn");
    assert_eq!(staged["source"], Value::String("1.0.1.0.1.1".into()), "the member the stage copied: {staged}");
    assert_eq!(staged["base"], Value::String("1.0.1.0.1.1".into()), "the base the stage recorded: {staged}");
    assert_eq!(staged["base_copied"], Value::String("5".into()), "the extent the copy took, a decimal string: {staged}");
    let member = marshaled("doc_metadata");
    for name in ["source", "source_copied", "base", "base_copied", "merge"] {
        assert!(member.get(name).is_some(), "{name}: the member is present");
        assert!(member[name].is_null(), "{name}: null where neither a `version` nor a `stage` minted it: {member}");
    }
    // The shot's recorded base (skep #1111): the member's own, an address,
    // and null where no shot minted the address named.
    assert_eq!(
        member["shot_base"],
        Value::String("1.0.1.0.1".into()),
        "the base the shot recorded: {member}"
    );
    assert!(
        staged.get("shot_base").is_some_and(Value::is_null),
        "no shot minted the draft: {staged}"
    );
    // The merge marker (skep #764): null on the three above, and beside the
    // base on a marked draft — the sides, the head, the head's extent as
    // read and the position, in the wire's spellings.
    assert!(fork["merge"].is_null() && staged["merge"].is_null(), "no marker on a fork or a plain staged draft");
    let marked = marshaled("doc_metadata_marked");
    assert_eq!(
        marked["merge"],
        serde_json::json!({"at": 14, "head": "1.0.1.0.1.2", "head_copied": "6", "sides": ["1.0.1.0.1.1.1"]}),
        "{marked}"
    );
    assert_eq!(marked["base"], Value::String("1.0.1.0.1.2".into()), "the base the landing recorded: {marked}");
    // The own count: the address named's own content count, a decimal
    // string on every answer, never null.
    for (answer, count) in [(&member, "5"), (&staged, "5"), (&fork, "5"), (&marked, "7")] {
        assert_eq!(answer["own_count"], Value::String(count.into()), "{answer}");
    }
    // The arranged-at position: a JSON number where the board keeps an
    // entry, as `at` is, and present and null where it keeps none.
    for (answer, position) in [(&member, 7u64), (&staged, 8), (&marked, 14)] {
        assert_eq!(answer["arranged_at"], Value::from(position), "{answer}");
    }
    assert!(fork.get("arranged_at").is_some_and(Value::is_null), "no entry kept: {fork}");
    // The landing's ack (skep #764): `head_moved` rides only where told.
    let acks: Vec<Value> = all_responses()
        .into_iter()
        .filter(|(n, _)| *n == "ack")
        .map(|(_, resp)| serde_json::from_slice(&codec.marshal(&resp)).expect("marshal emits JSON"))
        .collect();
    assert_eq!(acks.len(), 2);
    assert!(acks[0].get("head_moved").is_none(), "absent where no head moved: {}", acks[0]);
    assert_eq!(acks[1]["head_moved"], Value::String("1.0.1.0.1.3".into()), "{}", acks[1]);
}

/// An `ack_addr` says `committed: false` only where told (skep #1043).
///
/// The member is absent on the ack of a write that committed, whose object is
/// `resp`, `addr` and `at` alone; and `false` on one that found its work
/// done — a dedup hit, a mailbox standing — whose `at` a client must not
/// count as a commit of its own (the mutant that writes the member on every
/// ack changes every committed ack's bytes; the one that drops it hands the
/// client another write's position as this call's).
#[test]
fn an_ack_addr_says_committed_false_only_where_nothing_committed() {
    let codec = JsonCodec;
    let acks: Vec<Value> = all_responses()
        .into_iter()
        .filter(|(n, _)| *n == "ack_addr")
        .map(|(_, resp)| serde_json::from_slice(&codec.marshal(&resp)).expect("marshal emits JSON"))
        .collect();
    assert_eq!(acks.len(), 2);
    assert_eq!(
        acks[0],
        serde_json::json!({"resp": "ack_addr", "addr": "1.0.1.0.1.0.1.1", "at": 7}),
        "a commit's ack carries no member"
    );
    assert_eq!(
        acks[1],
        serde_json::json!({"resp": "ack_addr", "addr": "1.0.1.0.2", "at": 9, "committed": false}),
        "the ack of a write that committed nothing says so"
    );
}

/// The landing's frame (wire.md §Arrangement, `set_arrangement`; skep #764):
/// `changes` and `as_of` required, the head pair, the base pair and the
/// merge's sides each optional and each read as an object of its own
/// members alone, `null` reading as absent; a merge's position optional
/// beside its sides (skep #870); a `merge` without a `head` is refused, the
/// marker's head being the frame's, and a position without a `base`; and
/// `attest` is an unknown field, the op lying outside the checked set as
/// `stage` does.
#[test]
fn a_set_arrangement_takes_its_three_optional_members_and_refuses_a_merge_without_a_head() {
    let codec = JsonCodec;
    let frame = |fields: &str| {
        format!(
            r#"{{"op":"set_arrangement","doc":"1.0.1.0.65","changes":[{{"at":{{"subspace":"1","ordinal":"1"}},"width":"5","ispans":[{{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1.0.1.1","width":"3"}}]}}],"as_of":7{fields}}}"#
        )
        .into_bytes()
    };
    let plain = parse_ok(&codec, &frame(""));
    let Op::SetArrangement { arrangement, .. } = &plain.op else { panic!("{plain:?}") };
    assert!(arrangement.head.is_none() && arrangement.base.is_none() && arrangement.merge.is_none());
    assert_eq!(arrangement.changes, vec![placing(1, 5, vec![shot_ispan(d1(), a(&[1, 0, 1, 0, 1, 0, 1, 1]), 3)])]);
    assert_eq!(
        String::from_utf8(codec.marshal_request(&plain)).expect("utf-8"),
        r#"{"as_of":7,"changes":[{"at":{"ordinal":"1","subspace":"1"},"ispans":[{"i_start":"1.0.1.0.1.0.1.1","origin":"1.0.1.0.1","width":"3"}],"width":"5"}],"doc":"1.0.1.0.65","op":"set_arrangement"}"#,
        "the canonical form carries no absent member"
    );
    let landing = parse_ok(
        &codec,
        &frame(r#","head":{"at":"1.0.1.0.1.2","extent":"4"},"base":{"at":"1.0.1.0.1.2","extent":"4"},"merge":{"sides":["1.0.1.0.1.1.1"]}"#),
    );
    let Op::SetArrangement { arrangement, .. } = &landing.op else { panic!("{landing:?}") };
    assert_eq!(arrangement.head, Some(Base { member: a(&[1, 0, 1, 0, 1, 2]), extent: n(4) }));
    assert_eq!(arrangement.base, Some(Base { member: a(&[1, 0, 1, 0, 1, 2]), extent: n(4) }));
    assert_eq!(arrangement.merge, Some(SetMerge { sides: vec![a(&[1, 0, 1, 0, 1, 1, 1])], at: None }));
    assert_eq!(parse_ok(&codec, &codec.marshal_request(&landing)), landing, "parse ∘ marshal is a fixpoint");
    // A merge put back (skep #870): `at` beside the sides, read as the
    // position it names and marshaled back in place; `null` reads absent.
    let put_back = parse_ok(
        &codec,
        &frame(r#","head":{"at":"1.0.1.0.1.2","extent":"4"},"base":{"at":"1.0.1.0.1.2","extent":"4"},"merge":{"sides":["1.0.1.0.1.1.1"],"at":5}"#),
    );
    let Op::SetArrangement { arrangement, .. } = &put_back.op else { panic!("{put_back:?}") };
    assert_eq!(arrangement.merge, Some(SetMerge { sides: vec![a(&[1, 0, 1, 0, 1, 1, 1])], at: Some(Seq(5)) }));
    assert!(
        String::from_utf8(codec.marshal_request(&put_back)).expect("utf-8").contains(r#""merge":{"at":5,"sides":["1.0.1.0.1.1.1"]}"#),
        "the position rides inside the merge"
    );
    assert_eq!(parse_ok(&codec, &codec.marshal_request(&put_back)), put_back, "parse ∘ marshal is a fixpoint");
    let unpositioned = parse_ok(
        &codec,
        &frame(r#","head":{"at":"1.0.1.0.1.2","extent":"4"},"base":{"at":"1.0.1.0.1.2","extent":"4"},"merge":{"sides":["1.0.1.0.1.1.1"],"at":null}"#),
    );
    assert_eq!(unpositioned, landing, "a `null` position is a landing's");
    // `null` reads as absent on each of the three; an empty `sides` is a
    // marker with no side, the draft-side shape.
    let nulls = parse_ok(&codec, &frame(r#","head":null,"base":null,"merge":null"#));
    assert_eq!(nulls, plain);
    let sideless = parse_ok(&codec, &frame(r#","head":{"at":"1.0.1.0.1.2","extent":"4"},"merge":{"sides":[]}"#));
    let Op::SetArrangement { arrangement, .. } = &sideless.op else { panic!("{sideless:?}") };
    assert_eq!(arrangement.merge, Some(SetMerge { sides: vec![], at: None }));
    for (bad, detail) in [
        (r#","merge":{"sides":[]}"#, "carried without 'head'"),
        (r#","head":{"at":"1.0.1.0.1.2"}"#, "missing field 'extent'"),
        (r#","head":{"at":"1.0.1.0.1.2","extent":"4","member":"x"}"#, "unknown field 'member'"),
        (r#","base":{"at":"1.0.1.0.1.2","extent":"four"}"#, "'base'"),
        (r#","merge":{"sides":"1.0.1.0.1.1.1"}"#, "expected a JSON array"),
        (r#","merge":{"head":"1.0.1.0.1.2","sides":[]}"#, "unknown field 'head'"),
        (r#","head":{"at":"1.0.1.0.1.2","extent":"4"},"merge":{"sides":[],"at":5}"#, "'at' carried without 'base'"),
        (r#","head":{"at":"1.0.1.0.1.2","extent":"4"},"base":{"at":"1.0.1.0.1.2","extent":"4"},"merge":{"sides":[],"at":"5"}"#, "at: expected a non-negative JSON integer"),
        (r#","head":{"at":"1.0.1.0.1.2","extent":"4"},"base":{"at":"1.0.1.0.1.2","extent":"4"},"merge":{"sides":[],"at":-1}"#, "at: expected a non-negative JSON integer"),
        (r#","attest":{"alg":"x","sig":"00"}"#, "unknown field 'attest'"),
    ] {
        let e = codec.parse(&frame(bad)).err().unwrap_or_else(|| panic!("{bad} must not parse"));
        let got = e.detail.expect("a parse failure names what failed");
        assert!(got.contains(detail), "{bad}: {got}");
    }
    let e = codec.parse(br#"{"op":"set_arrangement","doc":"1.0.1.0.65","changes":[]}"#).expect_err("as_of is required");
    assert!(e.detail.expect("named").contains("missing field 'as_of'"));
    let e = codec.parse(br#"{"op":"set_arrangement","doc":"1.0.1.0.65","as_of":7}"#).expect_err("changes is required");
    assert!(e.detail.expect("named").contains("missing field 'changes'"));
    // The whole form is no frame: a top-level `ispans` beside no `changes` is
    // a frame missing its list, and beside one an unknown field.
    let ispan = r#"{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1.0.1.1","width":"3"}"#;
    let whole = format!(r#"{{"op":"set_arrangement","doc":"1.0.1.0.65","ispans":[{ispan}],"as_of":7}}"#);
    assert!(codec.parse(whole.as_bytes()).expect_err("the whole form").detail.expect("named").contains("missing field 'changes'"));
    let both = format!(r#"{{"op":"set_arrangement","doc":"1.0.1.0.65","ispans":[{ispan}],"changes":[],"as_of":7}}"#);
    assert!(codec.parse(both.as_bytes()).expect_err("a list beside the changes").detail.expect("named").contains("unknown field 'ispans'"));
}

/// The edit's frame, under either of its names (wire.md §Arrangement,
/// `edit`): `changes` a list under the wire's cap, each an object of `at`,
/// `width` and the one member its frame's name carries — `values` on
/// `edit`, `ispans` on `set_arrangement` — the other name's member an unknown
/// field of the change; the changes ascending and apart, two that touch
/// admitted; the values of an `edit` held over all its changes to the
/// frame's cap and the ispans of a `set_arrangement` over all its changes to
/// the cap on what one frame places, each ahead of the store; `attest` an unknown field on
/// both; and each refusal about one change naming it in `site.index`.
#[test]
fn an_edits_changes_are_capped_ordered_and_of_their_frames_one_form() {
    let codec = JsonCodec;
    let refused = |frame: &str| {
        let e = codec.parse(frame.as_bytes()).err().unwrap_or_else(|| panic!("frame must not parse: {}", &frame[..frame.len().min(200)]));
        (e.detail.expect("a parse failure names what failed"), e.site.and_then(|s| s.index))
    };
    let change = |at: usize, width: usize, member: &str| format!(r#"{{"at":{{"subspace":"1","ordinal":"{at}"}},"width":"{width}",{member}}}"#);
    let edit = |changes: &[String]| format!(r#"{{"op":"edit","doc":"1.0.1.0.65","changes":[{}],"as_of":7}}"#, changes.join(","));
    let set = |changes: &[String]| format!(r#"{{"op":"set_arrangement","doc":"1.0.1.0.65","changes":[{}],"as_of":7}}"#, changes.join(","));
    let ispan = r#""ispans":[{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1.0.1.1","width":"1"}]"#;
    // The canonical form, and the fixpoint.
    let text = parse_ok(&codec, edit(&[change(1, 0, r#""values":["hi"]"#), change(4, 2, r#""values":[{"atom":"an atom"},"x"]"#), change(6, 1, r#""values":[]"#)]).as_bytes());
    let Op::Edit { edit: parsed, .. } = &text.op else { panic!("{text:?}") };
    assert_eq!(
        parsed.changes,
        vec![
            minting(1, 0, vec![Val::new(vec![b'h']), Val::new(vec![b'i'])]),
            minting(4, 2, vec![Val::new(b"an atom".to_vec()), Val::new(vec![b'x'])]),
            minting(6, 1, vec![]),
        ],
        "two changes that touch are apart: the third begins where the second ends"
    );
    assert_eq!(
        String::from_utf8(codec.marshal_request(&text)).expect("utf-8"),
        r#"{"as_of":7,"changes":[{"at":{"ordinal":"1","subspace":"1"},"values":["hi"],"width":"0"},{"at":{"ordinal":"4","subspace":"1"},"values":[{"atom":"an atom"},"x"],"width":"2"},{"at":{"ordinal":"6","subspace":"1"},"values":[],"width":"1"}],"doc":"1.0.1.0.65","op":"edit"}"#
    );
    assert_eq!(parse_ok(&codec, &codec.marshal_request(&text)), text, "parse ∘ marshal is a fixpoint");
    // (a) Out of order, and overlapping: refused, naming the change.
    for (changes, why) in [
        (vec![change(5, 0, r#""values":["a"]"#), change(4, 0, r#""values":["b"]"#)], "out of order"),
        (vec![change(2, 3, r#""values":["a"]"#), change(4, 1, r#""values":["b"]"#)], "overlapping"),
    ] {
        let (detail, index) = refused(&edit(&changes));
        assert!(detail.contains("ascending and apart"), "{why}: {detail}");
        assert_eq!(index, Some(1), "{why}: the change named");
    }
    let (detail, index) = refused(&set(&[change(2, 3, ispan), change(4, 1, ispan)]));
    assert!(detail.contains("ascending and apart") && index == Some(1), "{detail}");
    // (b) One change past the list cap.
    let many = |count: usize| (0..count).map(|k| change(k + 1, 0, r#""values":["a"]"#)).collect::<Vec<_>>();
    assert!(codec.parse(edit(&many(MAX_SLOT_SPANS)).as_bytes()).is_ok(), "the cap's changes parse");
    let (detail, index) = refused(&edit(&many(MAX_SLOT_SPANS + 1)));
    assert!(detail.contains("past the 4096-element wire cap"), "{detail}");
    assert_eq!(index, None);
    // (c) The values of the frame, over its changes, one past their cap.
    const VALUES: usize = 1 << 18;
    let half = "a".repeat(VALUES / 2);
    let two = |second: &str| edit(&[change(1, 0, &format!(r#""values":["{half}"]"#)), change(2, 0, &format!(r#""values":["{second}"]"#))]);
    assert!(codec.parse(two(&half).as_bytes()).is_ok(), "the cap's values parse");
    let (detail, index) = refused(&two(&format!("{half}a")));
    assert!(detail.contains("more than the 262144-value cap on one edit"), "{detail}");
    assert_eq!(index, Some(1), "the change that crosses the cap");
    // (d) The ispans of the frame, over its changes, one past the cap on what
    // one frame places — the store's own number, sixteen list caps: a
    // draft's whole arrangement of 5,000 ispans rides one frame, in one
    // change, and the frame is refused only past the store's count.
    let ispans = |count: usize| format!(r#""ispans":[{}]"#, vec![r#"{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1.0.1.1","width":"1"}"#; count].join(","));
    assert!(codec.parse(set(&[change(1, 0, &ispans(5_000))]).as_bytes()).is_ok(), "one change of 5,000 ispans parses");
    assert!(codec.parse(set(&[change(1, 0, &ispans(MAX_PLACED_ISPANS / 2)), change(2, 0, &ispans(MAX_PLACED_ISPANS / 2))]).as_bytes()).is_ok(), "the cap's ispans parse");
    let (detail, index) = refused(&set(&[change(1, 0, &ispans(MAX_PLACED_ISPANS / 2)), change(2, 0, &ispans(MAX_PLACED_ISPANS / 2 + 1))]));
    assert!(detail.contains("the changes place 65537 ispans, past the 65536-ispan cap on one frame"), "{detail}");
    assert_eq!(index, None);
    let (detail, _) = refused(&set(&[change(1, 0, &ispans(MAX_PLACED_ISPANS + 1))]));
    assert!(detail.contains("past the 65536-ispan cap on one frame"), "{detail}");
    // (e) `attest` is an unknown field on both.
    for frame in [edit(&[change(1, 0, r#""values":["a"]"#)]), set(&[change(1, 0, ispan)])] {
        let attested = format!(r#"{},"attest":{{"alg":"x","sig":"00"}}}}"#, &frame[..frame.len() - 1]);
        assert!(refused(&attested).0.contains("unknown field 'attest'"), "{attested}");
    }
    // Each name's changes carry its own member alone, and all three of a
    // change's members are required.
    let (detail, index) = refused(&edit(&[change(1, 0, r#""values":["a"]"#), change(2, 0, ispan)]));
    assert!(detail.contains("unknown field 'ispans'") && index == Some(1), "{detail}");
    let (detail, index) = refused(&set(&[change(1, 0, r#""values":["a"]"#)]));
    assert!(detail.contains("unknown field 'values'") && index == Some(0), "{detail}");
    let (detail, _) = refused(&edit(&[r#"{"at":{"subspace":"1","ordinal":"1"},"values":["a"]}"#.to_string()]));
    assert!(detail.contains("missing field 'width'"), "{detail}");
    let (detail, _) = refused(&edit(&[r#"{"at":{"subspace":"1","ordinal":"1"},"width":"1"}"#.to_string()]));
    assert!(detail.contains("missing field 'values'"), "{detail}");
    let (detail, _) = refused(r#"{"op":"edit","doc":"1.0.1.0.65","as_of":7}"#);
    assert!(detail.contains("missing field 'changes'"), "{detail}");
    let (detail, _) = refused(r#"{"op":"edit","doc":"1.0.1.0.65","changes":[]}"#);
    assert!(detail.contains("missing field 'as_of'"), "{detail}");
    // An empty list parses under both names: whether a frame of no change
    // stands is the store's to say.
    assert!(codec.parse(br#"{"op":"edit","doc":"1.0.1.0.65","changes":[],"as_of":7}"#).is_ok());
}

/// An `edit` frame carries no landing (wire.md §Arrangement, `edit`): the
/// base pair and the merge's sides are `set_arrangement`'s alone, and an
/// `edit` carrying either is refused as an unknown field, `null` and all,
/// whatever stands beside it; the head pair it keeps, read as the landing's
/// is. The same members under `set_arrangement` parse.
#[test]
fn an_edit_frame_refuses_a_landings_base_and_merge() {
    let codec = JsonCodec;
    let frame = |op: &str, member: &str, fields: &str| {
        format!(
            r#"{{"op":"{op}","doc":"1.0.1.0.65","changes":[{{"at":{{"subspace":"1","ordinal":"1"}},"width":"0",{member}}}],"as_of":7{fields}}}"#
        )
    };
    let edit = |fields: &str| frame("edit", r#""values":["hi"]"#, fields);
    let set = |fields: &str| {
        frame("set_arrangement", r#""ispans":[{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1.0.1.1","width":"1"}]"#, fields)
    };
    let head = r#","head":{"at":"1.0.1.0.1.2","extent":"4"}"#;
    let base = r#","base":{"at":"1.0.1.0.1.2","extent":"4"}"#;
    let merge = r#","merge":{"sides":["1.0.1.0.1.1.1"]}"#;
    for (fields, named) in [
        (base.to_string(), "unknown field 'base'"),
        (format!("{head}{merge}"), "unknown field 'merge'"),
        (format!("{head}{base}{merge}"), "unknown field 'base'"),
        (r#","base":null"#.to_string(), "unknown field 'base'"),
        (format!(r#"{head},"merge":null"#), "unknown field 'merge'"),
    ] {
        let refused = codec.parse(edit(&fields).as_bytes()).expect_err("an edit carries no landing");
        let detail = refused.detail.expect("a parse failure names what failed");
        assert!(detail.contains(named), "{fields}: {detail}");
        assert!(codec.parse(set(&fields).as_bytes()).is_ok(), "a landing is set_arrangement's: {fields}");
    }
    // The head pair stays the edit's own.
    let headed = parse_ok(&codec, edit(head).as_bytes());
    let Op::Edit { edit: parsed, .. } = &headed.op else { panic!("{headed:?}") };
    assert_eq!(parsed.head, Some(Base { member: a(&[1, 0, 1, 0, 1, 2]), extent: n(4) }));
    assert!(parsed.base.is_none() && parsed.merge.is_none());
    assert_eq!(parse_ok(&codec, &codec.marshal_request(&headed)), headed, "parse ∘ marshal is a fixpoint");
}

/// A paged image's continuation and its page (wire.md §Link discovery
/// reads, `image`; §The response envelope, `image_page`): `cur` reads
/// absent and `null` alike as a first page and an object of `at`, `surface`
/// and `arranged_at` as the go-on, its position `null` or absent where the
/// board keeps none; the canonical frame carries `cur` only where set, all
/// three members in it; and the page marshals under a `resp` of its own,
/// its ispans under the member the whole image carries, `ispans`, with the
/// go-on beside them in the form a continuation sends back.
#[test]
fn an_images_continuation_and_its_page_carry_the_go_on_whole() {
    let codec = JsonCodec;
    let image = |cur: &str| {
        format!(r#"{{"d":"1.0.1.0.1","op":"image","region":[{{"start":"1.4097","width":"0.904"}}]{cur}}}"#)
    };
    let cur_of = |frame: &str| match parse_ok(&codec, frame.as_bytes()).op {
        Op::Image { cur, .. } => cur,
        other => panic!("expected an image, got {other:?}"),
    };
    assert_eq!(cur_of(&image("")), None);
    assert_eq!(cur_of(&image(r#","cur":null"#)), None);
    let draft = GoOn { at: n(4097), surface: d1(), arranged_at: Some(Seq(7)) };
    let whole = r#","cur":{"arranged_at":7,"at":"4097","surface":"1.0.1.0.1"}"#;
    assert_eq!(cur_of(&image(whole)), Some(draft.clone()));
    let unplaced = GoOn { arranged_at: None, ..draft.clone() };
    for cur in [
        r#","cur":{"arranged_at":null,"at":"4097","surface":"1.0.1.0.1"}"#,
        r#","cur":{"at":"4097","surface":"1.0.1.0.1"}"#,
    ] {
        assert_eq!(cur_of(&image(cur)), Some(unplaced.clone()), "{cur}");
    }
    // Canonical: `cur` where set, whole, and the frame a fixpoint.
    let canonical = |frame: &str| {
        String::from_utf8(codec.marshal_request(&parse_ok(&codec, frame.as_bytes()))).expect("utf-8")
    };
    assert_eq!(
        canonical(&image(whole)),
        r#"{"cur":{"arranged_at":7,"at":"4097","surface":"1.0.1.0.1"},"d":"1.0.1.0.1","op":"image","region":[{"start":"1.4097","width":"0.904"}]}"#
    );
    assert_eq!(canonical(&image(r#","cur":{"at":4097,"surface":"1.0.1.0.1"}"#)), canonical(&image(r#","cur":{"arranged_at":null,"at":"4097","surface":"1.0.1.0.1"}"#)));
    assert_eq!(canonical(&image(r#","cur":null"#)), canonical(&image("")), "written only where set");
    for (bad, named) in [
        (r#","cur":"1.0.1.0.1""#, "field 'cur': expected a JSON object"),
        (r#","cur":{"arranged_at":7,"surface":"1.0.1.0.1"}"#, "missing field 'at'"),
        (r#","cur":{"arranged_at":7,"at":"4097"}"#, "missing field 'surface'"),
        (r#","cur":{"arranged_at":"7","at":"4097","surface":"1.0.1.0.1"}"#, "arranged_at: expected a non-negative JSON integer"),
        (r#","cur":{"arranged_at":7,"at":"4097","surface":"1.0.1.0.1","own":true}"#, "unknown field 'own'"),
        (r#","cur":{"arranged_at":7,"at":"x","surface":"1.0.1.0.1"}"#, "at:"),
    ] {
        let refused = codec.parse(image(bad).as_bytes()).err().unwrap_or_else(|| panic!("{bad} must not parse"));
        let detail = refused.detail.expect("a parse failure names what failed");
        assert!(detail.contains(named), "{bad}: {detail}");
    }
    // The page: its own `resp` over the whole image's member, `ispans`.
    let page = Response::ImagePage {
        ispans: vec![Ispan::new(a(&[1, 0, 1, 0, 1, 0, 1, 1]), n(5)).expect("an ispan")],
        next: draft,
        as_of: Seq(9),
    };
    assert_eq!(
        String::from_utf8(codec.marshal(&page)).expect("utf-8"),
        r#"{"as_of":9,"ispans":[{"i_start":"1.0.1.0.1.0.1.1","width":"5"}],"next":{"arranged_at":7,"at":"4097","surface":"1.0.1.0.1"},"resp":"image_page"}"#
    );
    let v: Value = serde_json::from_slice(&codec.marshal(&page)).expect("json");
    assert_eq!((v["resp"].as_str(), v.get("next").is_some()), (Some("image_page"), true), "a page is told from the whole image by its `resp`, its go-on beside it: {v}");
    let fits = Response::Ispans { ispans: vec![Ispan::new(a(&[1, 0, 1, 0, 1, 0, 1, 1]), n(5)).expect("an ispan")], as_of: Seq(9) };
    assert_eq!(
        String::from_utf8(codec.marshal(&fits)).expect("utf-8"),
        r#"{"as_of":9,"ispans":[{"i_start":"1.0.1.0.1.0.1.1","width":"5"}],"resp":"ispans"}"#,
        "an image that fits answers as it did, no go-on beside it"
    );
}

/// The other three paged reads' frames and pages (wire.md §Link discovery
/// reads, `project` and `discoverable_from`; §Content & provenance reads,
/// `compare`; §The response envelope, their pages): `project` and
/// `discoverable_from` carry the stretch asked, `region`, REQUIRED — a
/// frame without it is refused at the parse, a link span admitted behind a
/// content span on the second — and `cur`, the go-on an image's
/// continuation carries, read and written the same way; `compare` carries
/// `cur` as one go-on an operand, `rho1` and `rho2` both required in it;
/// the canonical frame carries `cur` only where set; and each page
/// marshals under a `resp` of its own beside the go-on in the form its
/// continuation sends back — `discoverable_from_page` with no `val`.
#[test]
fn the_other_paged_reads_carry_their_stretch_and_their_go_on_whole() {
    let codec = JsonCodec;
    let canonical = |frame: &str| {
        String::from_utf8(codec.marshal_request(&parse_ok(&codec, frame.as_bytes()))).expect("utf-8")
    };
    let refused = |frame: &str| -> String {
        let refused = codec.parse(frame.as_bytes()).err().unwrap_or_else(|| panic!("{frame} must not parse"));
        refused.detail.expect("a parse failure names what failed")
    };
    let go_on = GoOn { at: n(4097), surface: d2(), arranged_at: Some(Seq(7)) };
    let whole = r#","cur":{"arranged_at":7,"at":"4097","surface":"1.0.1.0.64"}"#;

    // project: the stretch, and the go-on.
    let project = |members: &str| format!(r#"{{"a":"1.0.1.0.1.0.2.1","d":"1.0.1.0.64","op":"project","slot":2{members}}}"#);
    let stretch = r#","region":[{"start":"1.4097","width":"0.904"}]"#;
    let projected = |frame: &str| match parse_ok(&codec, frame.as_bytes()).op {
        Op::Project { region, cur, .. } => (region, cur),
        other => panic!("expected a project, got {other:?}"),
    };
    assert_eq!(projected(&project(stretch)), (vec![cspan(4097, 904)], None));
    assert_eq!(projected(&project(&format!(r#"{stretch},"cur":null"#))).1, None);
    assert_eq!(projected(&project(&format!("{stretch}{whole}"))), (vec![cspan(4097, 904)], Some(go_on.clone())));
    assert!(refused(&project("")).contains("missing field 'region'"), "the stretch is required");
    assert!(refused(&project(&format!(r#"{stretch},"cur":{{"at":"4097"}}"#))).contains("missing field 'surface'"));
    assert!(refused(&project(&format!(r#"{stretch},"own":true"#))).contains("unknown field 'own'"), "no `own` rides a projection");
    assert_eq!(
        canonical(&project(&format!("{stretch}{whole}"))),
        r#"{"a":"1.0.1.0.1.0.2.1","cur":{"arranged_at":7,"at":"4097","surface":"1.0.1.0.64"},"d":"1.0.1.0.64","op":"project","region":[{"start":"1.4097","width":"0.904"}],"slot":2}"#
    );
    assert_eq!(canonical(&project(&format!(r#"{stretch},"cur":null"#))), canonical(&project(stretch)), "written only where set");

    // discoverable_from: content spans and then link spans, and the go-on.
    let discoverable = |members: &str| format!(r#"{{"a":"1.0.1.0.1.0.2.1","d":"1.0.1.0.64","op":"discoverable_from"{members}}}"#);
    let surface = r#","region":[{"start":"1.4097","width":"0.904"},{"start":"2.1","width":"0.3"}]"#;
    let asked = |frame: &str| match parse_ok(&codec, frame.as_bytes()).op {
        Op::DiscoverableFrom { region, cur, .. } => (region, cur),
        other => panic!("expected a discoverable_from, got {other:?}"),
    };
    assert_eq!(asked(&discoverable(surface)), (vec![cspan(4097, 904), lspan(1, 3)], None));
    assert_eq!(asked(&discoverable(&format!("{surface}{whole}"))).1, Some(go_on.clone()));
    assert!(refused(&discoverable("")).contains("missing field 'region'"), "the stretch is required");
    assert_eq!(
        canonical(&discoverable(&format!("{surface}{whole}"))),
        r#"{"a":"1.0.1.0.1.0.2.1","cur":{"arranged_at":7,"at":"4097","surface":"1.0.1.0.64"},"d":"1.0.1.0.64","op":"discoverable_from","region":[{"start":"1.4097","width":"0.904"},{"start":"2.1","width":"0.3"}]}"#
    );

    // compare: one go-on an operand, both required.
    let region = |doc: &str| format!(r#"[{{"doc":"{doc}","spans":[{{"start":"1.1","width":"0.5000"}}]}}]"#);
    let compare = |cur: &str| format!(r#"{{"op":"compare","rho1":{},"rho2":{}{cur}}}"#, region("1.0.1.0.1"), region("1.0.1.0.64"));
    let cur_of = |frame: &str| match parse_ok(&codec, frame.as_bytes()).op {
        Op::Compare { cur, .. } => cur,
        other => panic!("expected a compare, got {other:?}"),
    };
    assert_eq!(cur_of(&compare("")), None);
    assert_eq!(cur_of(&compare(r#","cur":null"#)), None);
    let operands = CompareGoOn {
        rho1: OperandGoOn { at: n(1), surface: d1(), arranged_at: Some(Seq(7)) },
        rho2: OperandGoOn { at: n(4097), surface: d2(), arranged_at: None },
    };
    let both = r#","cur":{"rho1":{"arranged_at":7,"at":"1","surface":"1.0.1.0.1"},"rho2":{"arranged_at":null,"at":"4097","surface":"1.0.1.0.64"}}"#;
    assert_eq!(cur_of(&compare(both)), Some(operands.clone()));
    assert_eq!(cur_of(&compare(r#","cur":{"rho1":{"arranged_at":7,"at":1,"surface":"1.0.1.0.1"},"rho2":{"at":"4097","surface":"1.0.1.0.64"}}"#)), Some(operands.clone()), "an absent position reads as `null`");
    assert_eq!(
        canonical(&compare(both)),
        format!(r#"{{"cur":{{"rho1":{{"arranged_at":7,"at":"1","surface":"1.0.1.0.1"}},"rho2":{{"arranged_at":null,"at":"4097","surface":"1.0.1.0.64"}}}},"op":"compare","rho1":{},"rho2":{}}}"#, region("1.0.1.0.1"), region("1.0.1.0.64"))
    );
    assert_eq!(canonical(&compare(r#","cur":null"#)), canonical(&compare("")), "written only where set");
    for (bad, named) in [
        (r#","cur":"1.0.1.0.1""#, "field 'cur': expected a JSON object"),
        (r#","cur":{"rho1":{"at":"1","surface":"1.0.1.0.1"}}"#, "missing field 'rho2'"),
        (r#","cur":{"rho2":{"at":"1","surface":"1.0.1.0.1"}}"#, "missing field 'rho1'"),
        (r#","cur":{"rho1":{"at":"1","surface":"1.0.1.0.1"},"rho2":{"at":"1"}}"#, "missing field 'surface'"),
        (r#","cur":{"rho1":{"at":"1","surface":"1.0.1.0.1"},"rho2":{"at":"1","surface":"1.0.1.0.64"},"region":0}"#, "unknown field 'region'"),
        (r#","cur":{"at":"1","surface":"1.0.1.0.1"}"#, "unknown field"),
    ] {
        let detail = refused(&compare(bad));
        assert!(detail.contains(named), "{bad}: {detail}");
    }

    // The pages: each its own `resp`, the go-on beside what the page holds.
    let marshaled = |response: &Response| String::from_utf8(codec.marshal(response)).expect("utf-8");
    assert_eq!(
        marshaled(&Response::ProjectPage { set: [cspan(1, 5)].into_iter().collect::<SpanSet>(), next: go_on.clone(), as_of: Seq(9) }),
        r#"{"as_of":9,"next":{"arranged_at":7,"at":"4097","surface":"1.0.1.0.64"},"resp":"project_page","set":[{"start":"1.1","width":"0.5"}]}"#
    );
    assert_eq!(
        marshaled(&Response::DiscoverablePage { next: go_on, as_of: Seq(9) }),
        r#"{"as_of":9,"next":{"arranged_at":7,"at":"4097","surface":"1.0.1.0.64"},"resp":"discoverable_from_page"}"#,
        "a page that found no touch carries no `val`"
    );
    let pairs = || CompareReport(vec![CorrPair { d1: d1(), u1: vp(1, 1), d2: d2(), u2: vp(1, 3), width: n(5) }]);
    assert_eq!(
        marshaled(&Response::ComparePage { rep: pairs(), next: operands, as_of: Seq(9) }),
        r#"{"as_of":9,"next":{"rho1":{"arranged_at":7,"at":"1","surface":"1.0.1.0.1"},"rho2":{"arranged_at":null,"at":"4097","surface":"1.0.1.0.64"}},"pairs":[{"d1":"1.0.1.0.1","d2":"1.0.1.0.64","u1":{"ordinal":"1","subspace":"1"},"u2":{"ordinal":"3","subspace":"1"},"width":"5"}],"resp":"compare_page"}"#
    );
    assert_eq!(
        marshaled(&Response::Compare { rep: pairs(), as_of: Seq(9) }),
        r#"{"as_of":9,"pairs":[{"d1":"1.0.1.0.1","d2":"1.0.1.0.64","u1":{"ordinal":"1","subspace":"1"},"u2":{"ordinal":"3","subspace":"1"},"width":"5"}],"resp":"compare"}"#,
        "a compare that fits answers as it did, no go-on beside it"
    );
}

/// Returns the line read's answer to wire.md's own example request.
///
/// Over `a\nb\n`, asked position 3 and lines 2 and 9: line 2, a start at
/// position 3 and no line 9, two lines — every number flagged where `masked`.
fn line_numbers(masked: bool) -> LineNumbers {
    LineNumbers {
        positions: vec![Flagged { number: n(2), masked }],
        lines: vec![Some(Flagged { number: vp(1, 3), masked }), None],
        count: Flagged { number: n(2), masked },
    }
}

/// The line read marshals its numbers and bounds its two lists.
///
/// Each number is a decimal string beside its flag, and a line that names
/// none is `null` in its place: the response is wire.md's own example, byte
/// for byte, and its masked twin differs in the three flags alone. A
/// request's two lists are each one wire list: absent, `null` and the empty
/// list are one request, whose canonical form carries `[]`; a list at the
/// cap parses and one past it is refused at the parse with the cap named;
/// and an entry that is no position, or no natural, is refused by its index.
#[test]
fn the_line_read_marshals_its_numbers_and_bounds_its_two_lists() {
    let codec = JsonCodec;
    let marshaled = |numbers| {
        String::from_utf8(codec.marshal(&Response::LineNumbers { numbers, as_of: Seq(9) }))
            .expect("the marshal is UTF-8")
    };
    let plain = r#"{"as_of":9,"count":{"masked":false,"n":"2"},"lines":[{"masked":false,"start":{"ordinal":"3","subspace":"1"}},null],"positions":[{"line":"2","masked":false}],"resp":"line_numbers"}"#;
    assert_eq!(marshaled(line_numbers(false)), plain);
    assert_eq!(marshaled(line_numbers(true)), plain.replace("false", "true"));

    let bare = br#"{"op":"line_numbers","doc":"1.0.1.0.1"}"#;
    let with_null = br#"{"op":"line_numbers","doc":"1.0.1.0.1","lines":null,"positions":null}"#;
    let with_empty = br#"{"op":"line_numbers","doc":"1.0.1.0.1","lines":[],"positions":[]}"#;
    let canonical = codec.marshal_request(&parse_ok(&codec, bare));
    assert_eq!(canonical, codec.marshal_request(&parse_ok(&codec, with_null)));
    assert_eq!(canonical, codec.marshal_request(&parse_ok(&codec, with_empty)));
    assert_eq!(
        String::from_utf8(canonical).expect("the canonical form is UTF-8"),
        r#"{"doc":"1.0.1.0.1","lines":[],"op":"line_numbers","positions":[]}"#,
        "the canonical form carries both empty lists"
    );

    let frame = |positions: usize, lines: usize| {
        let positions = vec![r#"{"ordinal":"1","subspace":"1"}"#; positions].join(",");
        let lines = vec![r#""1""#; lines].join(",");
        format!(
            r#"{{"op":"line_numbers","doc":"1.0.1.0.1","lines":[{lines}],"positions":[{positions}]}}"#
        )
    };
    match parse_ok(&codec, frame(MAX_SLOT_SPANS, MAX_SLOT_SPANS).as_bytes()).op {
        Op::LineNumbers { positions, lines, .. } => {
            assert_eq!((positions.len(), lines.len()), (MAX_SLOT_SPANS, MAX_SLOT_SPANS));
        }
        other => panic!("parsed to another op: {other:?}"),
    }
    for (over, field) in
        [(frame(MAX_SLOT_SPANS + 1, 0), "positions"), (frame(0, MAX_SLOT_SPANS + 1), "lines")]
    {
        let refused = codec.parse(over.as_bytes()).expect_err("one past the cap");
        let detail = refused.detail.expect("the refusal names the cap");
        assert!(detail.contains(field) && detail.contains("wire cap"), "{detail}");
    }
    for (bad, field) in [
        (
            r#"{"op":"line_numbers","doc":"1.0.1.0.1","positions":[{"ordinal":"1","subspace":"1"},"1.1"]}"#,
            "positions",
        ),
        (r#"{"op":"line_numbers","doc":"1.0.1.0.1","lines":["1","-1"]}"#, "lines"),
    ] {
        let refused = codec.parse(bad.as_bytes()).expect_err("an entry of the wrong shape");
        let detail = refused.detail.expect("the refusal names the entry");
        assert!(detail.contains(field) && detail.contains("[1]"), "refused by its index: {detail}");
    }
    let e = codec.parse(br#"{"op":"line_numbers","lines":["1"]}"#).expect_err("doc is required");
    assert!(e.detail.expect("named").contains("missing field 'doc'"));
}

/// Marshal determinism: same value twice → byte-equal; two independent
/// constructions of the same value → byte-equal; and every shape name is
/// distinct where it should be.
#[test]
fn every_response_shape_marshals_deterministically() {
    let codec = JsonCodec;
    let first = all_responses();
    let second = all_responses();
    assert_eq!(first.len(), second.len());
    for ((name_a, resp_a), (name_b, resp_b)) in first.iter().zip(second.iter()) {
        assert_eq!(name_a, name_b);
        let one = codec.marshal(resp_a);
        assert_eq!(one, codec.marshal(resp_a), "double marshal differs for {name_a}");
        assert_eq!(one, codec.marshal(resp_b), "independent construction differs for {name_a}");
        // Every marshaled response is itself valid JSON with a resp tag.
        let v: Value = serde_json::from_slice(&one).expect("marshal emits JSON");
        assert!(v["resp"].is_string(), "{name_a} lacks a resp tag");
    }
}

/// Every answer's bytes are the canonical ones (DAEMON-1121): each object's
/// keys in order and nothing between two tokens, a delivery written an item
/// at a time as an answer written off one tree. Parsed and written again by
/// the one writer of a tree, each is the same bytes.
#[test]
fn every_answer_parsed_and_written_again_is_the_same_bytes() {
    let mut deliveries = 0;
    for (name, answer) in all_responses() {
        let bytes = JsonCodec.marshal(&answer);
        let tree: Value = serde_json::from_slice(&bytes).expect("marshal emits JSON");
        assert_eq!(String::from_utf8_lossy(&bytes), String::from_utf8_lossy(&to_bytes(&tree)), "{name}");
        deliveries += usize::from(matches!(answer, Response::Delivery { .. } | Response::IDelivery { .. }));
    }
    assert_eq!(deliveries, 5, "both deliveries, mixed and empty, are among them");
}

/// The rejection codes wire.md documents: every backtick-quoted
/// snake_case token in §Rejection codes. Harvested from the arbiter rather
/// than restated, because a third hand transcription would drift the same
/// way the table below already did.
///
/// The section ends at the next heading of ANY level, not at the next
/// top-level one: §Credential refusals follows it and spells out the
/// DETAIL tokens `credential_refused` carries (`already_claimed`,
/// `mint_home_first`, `malformed_payload:<sub>`, …). Those are not codes,
/// no `RejectCode` row can pin them, and reading them as codes would make
/// this harvest measure the table against the wrong list.
fn documented_reject_codes() -> Vec<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/wire.md");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    let after = text
        .split_once("### Rejection codes")
        .expect("wire.md names its rejection-code section")
        .1;
    let end = [after.find("\n### "), after.find("\n## ")]
        .into_iter()
        .flatten()
        .min()
        .expect("the section ends at the next heading");
    let section = &after[..end];
    let mut out: Vec<String> = section
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(|t| {
            !t.is_empty()
                && t.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
        .map(str::to_string)
        .collect();
    out.sort();
    out.dedup();
    // The harvest must not go vacuous if the section's prose is reshaped:
    // an empty list would make the check below pass by finding nothing.
    assert!(out.len() > 50, "harvested only {} codes; wire.md's section shape changed", out.len());
    out
}

/// The full `RejectCode` wire-name table — all 100 codes, pinned.
/// `code_name` is exhaustive over the enum, so the compiler forces a new
/// variant to be NAMED; this forces the name to be the one wire.md
/// publishes, and the harvest above forces the table to hold every code
/// the document lists save the one the daemon originates itself, and the
/// document to list every code of the table.
#[test]
fn reject_code_names_are_pinned() {
    let table: [(RejectCode, &str); 100] = [
        (RejectCode::Unauthenticated, "unauthenticated"),
        (RejectCode::Malformed, "malformed"),
        (RejectCode::Durability, "durability"),
        (RejectCode::TxnUnencodable, "txn_unencodable"),
        (RejectCode::TxnOverBudget, "txn_over_budget"),
        (RejectCode::Poisoned, "poisoned"),
        (RejectCode::HomeNotRegistered, "home_not_registered"),
        (RejectCode::DocNotRegistered, "doc_not_registered"),
        (RejectCode::SourceNotRegistered, "source_not_registered"),
        (RejectCode::ParentNotRegistered, "parent_not_registered"),
        (RejectCode::NotRegistered, "not_registered"),
        (RejectCode::OriginalNotResident, "original_not_resident"),
        (RejectCode::EndpointNotResident, "endpoint_not_resident"),
        (RejectCode::NotOwner, "not_owner"),
        (RejectCode::NotAnAccount, "not_an_account"),
        (RejectCode::SystemAccountNoWellKnown, "system_account_no_well_known"),
        (RejectCode::Gate, "gate"),
        (RejectCode::DelegatorUnknown, "delegator_unknown"),
        (RejectCode::DuplicateId, "duplicate_id"),
        (RejectCode::NotAncestor, "not_ancestor"),
        (RejectCode::NotAuthorized, "not_authorized"),
        (RejectCode::NotAccountTier, "not_account_tier"),
        (RejectCode::NotTopDown, "not_top_down"),
        (RejectCode::NotNextForm, "not_next_form"),
        (RejectCode::NotValid, "not_valid"),
        (RejectCode::NotNode, "not_node"),
        (RejectCode::TooDeep, "too_deep"),
        (RejectCode::NotDescendantOfBootstrap, "not_descendant_of_bootstrap"),
        (RejectCode::NotFresh, "not_fresh"),
        (RejectCode::EmptyContent, "empty_content"),
        (RejectCode::Content, "content"),
        (RejectCode::EmptySource, "empty_source"),
        (RejectCode::NotOrdinalVSpan, "not_ordinal_vspan"),
        (RejectCode::DanglingSource, "dangling_source"),
        (RejectCode::TooManyIspans, "too_many_ispans"),
        (RejectCode::TooManyValues, "too_many_values"),
        (RejectCode::EmptyResult, "empty_result"),
        (RejectCode::NotArranged, "not_arranged"),
        (RejectCode::OutOfBounds, "out_of_bounds"),
        (RejectCode::ArrangementMoved, "arrangement_moved"),
        (RejectCode::EmptyWidth, "empty_width"),
        (RejectCode::BadCutCount, "bad_cut_count"),
        (RejectCode::NotAscending, "not_ascending"),
        (RejectCode::EmptyContentSubspace, "empty_content_subspace"),
        (RejectCode::NotAPrincipal, "not_a_principal"),
        (RejectCode::NodeTierCrossOwner, "node_tier_cross_owner"),
        (RejectCode::NotLinkAddress, "not_link_address"),
        (RejectCode::NotHomeLink, "not_home_link"),
        (RejectCode::AlreadySeated, "already_seated"),
        (RejectCode::NotContentSubspace, "not_content_subspace"),
        (RejectCode::PublishedTarget, "published_target"),
        (RejectCode::PrivateVersionOfPublished, "private_version_of_published"),
        (RejectCode::PrivateSourceVersionless, "private_source_versionless"),
        (RejectCode::Withheld, "withheld"),
        (RejectCode::BadIspan, "bad_ispan"),
        (RejectCode::BaseNotInChain, "base_not_in_chain"),
        (RejectCode::BaseSuperseded, "base_superseded"),
        (RejectCode::BaseExtentTooLarge, "base_extent_too_large"),
        (RejectCode::ForkBaseMoved, "fork_base_moved"),
        (RejectCode::NoBaseToRecord, "no_base_to_record"),
        (RejectCode::MarkerNotRestorable, "marker_not_restorable"),
        (RejectCode::AlreadyPublished, "already_published"),
        (RejectCode::KeptPlaceMoved, "kept_place_moved"),
        (RejectCode::StrayPlaceUnrecorded, "stray_place_unrecorded"),
        (RejectCode::IllFormedSpec, "ill_formed_spec"),
        (RejectCode::SlotTooLarge, "slot_too_large"),
        (RejectCode::EmptyTypeResolution, "empty_type_resolution"),
        (RejectCode::ShapeViolation, "shape_violation"),
        (RejectCode::RetractionClass, "retraction_class"),
        (RejectCode::NonAddressDenotingType, "non_address_denoting_type"),
        (RejectCode::BadTarget, "bad_target"),
        (RejectCode::SelfSupersession, "self_supersession"),
        (RejectCode::IllFormedSuccessor, "ill_formed_successor"),
        (RejectCode::DcViolation, "dc_violation"),
        (RejectCode::LinkHomeRefused, "link_home_refused"),
        (RejectCode::OldRefused, "old_refused"),
        (RejectCode::DuplicateOriginal, "duplicate_original"),
        (RejectCode::ReadWithInLinks, "read_with_in_links"),
        (RejectCode::RecordInLinks, "record_in_links"),
        (RejectCode::RetractRefused, "retract_refused"),
        (RejectCode::OriginalRefused, "original_refused"),
        (RejectCode::ReadWithRefused, "read_with_refused"),
        (RejectCode::SupersedeRefused, "supersede_refused"),
        (RejectCode::ClaimRefused, "claim_refused"),
        (RejectCode::HeadMoved, "head_moved"),
        (RejectCode::PublicationOverBudget, "publication_over_budget"),
        (RejectCode::NoSuchSubspace, "no_such_subspace"),
        (RejectCode::EmptySubspace, "empty_subspace"),
        (RejectCode::DepthIncompatible, "depth_incompatible"),
        (RejectCode::RangeNotPresent, "range_not_present"),
        (RejectCode::MalformedSpan, "malformed_span"),
        (RejectCode::TooManyBlocks, "too_many_blocks"),
        (RejectCode::TooManyPairs, "too_many_pairs"),
        (RejectCode::TooMuchCoverage, "too_much_coverage"),
        (RejectCode::TooManyItems, "too_many_items"),
        (RejectCode::NotALink, "not_a_link"),
        (RejectCode::BadRegion, "bad_region"),
        (RejectCode::PageMoved, "page_moved"),
        (RejectCode::ImageTooLarge, "image_too_large"),
        (RejectCode::EndsetsTooLarge, "endsets_too_large"),
    ];
    let codec = JsonCodec;
    for (code, name) in table {
        let resp = Response::Rejected(Rejection {
            op: OpKind::Insert,
            code,
            disposition: Disposition::Permanent,
            site: None,
            detail: None,
            io_kind: None,
        });
        let v: Value = serde_json::from_slice(&codec.marshal(&resp)).expect("json");
        assert_eq!(v["code"].as_str(), Some(name), "wire name drifted for {code:?}");
    }
    // The harvest reads prose, so it cannot tell a code from a word the
    // prose quotes while describing one. These three are every such word
    // §Rejection codes carries, each with the reason it is not a table
    // error and where it IS watched:
    //
    // * `credential_refused` — a code, but the DAEMON's own, built by
    //   `daemon_rejected` rather than lowered from `RejectCode`, which has
    //   no such variant (wire.md: "the auth work's one new code"). Its
    //   wire shape is asserted end to end in `tests/it/auth_wire/credentials.rs`.
    // * `permanent` — a disposition, pinned by
    //   `every_disposition_marshals_and_diagnostics_are_omitted_when_absent`.
    // * `detail` — the rejection envelope's own field, pinned by that same
    //   test's presence rules.
    //
    // Named rather than filtered by shape, and each required below to
    // still appear in the section, so an exemption cannot outlive the
    // sentence that earns it. A FOURTH word appearing here should fail
    // this test: the right answer is to read the new sentence and decide
    // whether it names a code, not to widen the list to quiet it.
    const NOT_TABLE_ROWS: [&str; 3] = ["credential_refused", "detail", "permanent"];
    // Every other code the document lists must be pinned here, and every
    // code pinned here must be in the document's list: a code a client can
    // be answered and cannot look up is a gap in the document.
    let documented = documented_reject_codes();
    let pinned: std::collections::HashSet<&str> = table.iter().map(|&(_, n)| n).collect();
    for name in &documented {
        assert!(
            pinned.contains(name.as_str()) || NOT_TABLE_ROWS.contains(&name.as_str()),
            "wire.md documents rejection code '{name}', which this table does not pin"
        );
    }
    for (code, name) in table {
        assert!(
            documented.iter().any(|d| d == name),
            "{code:?} is answered as '{name}', which wire.md §Rejection codes does not list"
        );
    }
    for name in NOT_TABLE_ROWS {
        assert!(
            documented.iter().any(|d| d == name),
            "'{name}' is exempted from the table, but §Rejection codes no longer quotes it"
        );
    }
}

/// The four dispositions and the diagnostic-field presence rules.
#[test]
fn every_disposition_marshals_and_diagnostics_are_omitted_when_absent() {
    let codec = JsonCodec;
    let table = [
        (Disposition::Permanent, "permanent"),
        (Disposition::Reorder, "reorder"),
        (Disposition::Retry, "retry"),
        (Disposition::Halt, "halt"),
    ];
    for (disp, name) in table {
        let resp = Response::Rejected(Rejection {
            op: OpKind::Delete,
            code: RejectCode::OutOfBounds,
            disposition: disp,
            site: None,
            detail: None,
            io_kind: None,
        });
        let v: Value = serde_json::from_slice(&codec.marshal(&resp)).expect("json");
        assert_eq!(v["disposition"].as_str(), Some(name));
        // Diagnostic options are OMITTED when absent, not null.
        assert!(v.get("site").is_none());
        assert!(v.get("detail").is_none());
    }
    // …and present when carried, including the full site field set.
    let resp = Response::Rejected(Rejection {
        op: OpKind::Compare,
        code: RejectCode::DocNotRegistered,
        disposition: Disposition::Reorder,
        site: Some(FaultSite {
            operand: Some(skep_retrieval::Operand::Second),
            region: Some(0),
            slot: Some(skep_febe::FROM),
            index: Some(2),
            fault: Some(SpanFault::StartTooShallow),
            addr: Some(d2()),
            as_of: Some(Seq(5)),
            current: Some(Seq(9)),
            budget: Some(131_072),
            fits: Some(FaultSite::MOST_FITS),
        }),
        detail: Some("d2 not registered".into()),
        io_kind: None,
    });
    let v: Value = serde_json::from_slice(&codec.marshal(&resp)).expect("json");
    assert_eq!(v["site"]["operand"].as_str(), Some("second"));
    assert_eq!(v["site"]["region"].as_u64(), Some(0));
    assert_eq!(v["site"]["slot"].as_u64(), Some(skep_febe::FROM as u64));
    assert_eq!(v["site"]["index"].as_u64(), Some(2));
    assert_eq!(v["site"]["fault"].as_str(), Some("start_too_shallow"));
    assert_eq!(v["site"]["addr"].as_str(), Some("1.0.1.0.64"));
    // The stale-edit refusal's two positions ride as positions (skep #442).
    assert_eq!(v["site"]["as_of"].as_u64(), Some(5));
    assert_eq!(v["site"]["current"].as_u64(), Some(9));
    // A refused delivery's two numbers ride as numbers.
    assert_eq!(v["site"]["budget"].as_u64(), Some(131_072));
    assert_eq!(v["site"]["fits"].as_u64(), Some(9_007_199_254_740_991));
    assert_eq!(v["detail"].as_str(), Some("d2 not registered"));
}

/// The operations design §1.1 m1, NOTHING CROSSES THE WIRE:
/// `Rejection::io_kind` is the daemon's to read and is never marshaled. A
/// durability rejection carrying `Some(StorageFull)` and the same rejection
/// carrying `None` marshal to the same bytes; the object's keys are the
/// rejection's five documented members (wire.md §Rejections) and the `resp`
/// tag, and the kind's name appears nowhere in them.
#[test]
fn a_rejection_s_io_kind_never_crosses_the_wire() {
    let codec = JsonCodec;
    let with_kind = Rejection {
        op: OpKind::Insert,
        code: RejectCode::Durability,
        disposition: Disposition::Retry,
        site: None,
        detail: Some("no space left on device".into()),
        io_kind: Some(std::io::ErrorKind::StorageFull),
    };
    let without = Rejection { io_kind: None, ..with_kind.clone() };
    let bytes = codec.marshal(&Response::Rejected(with_kind));
    assert_eq!(
        bytes,
        codec.marshal(&Response::Rejected(without)),
        "the kind changes nothing on the wire: byte-equal with and without it"
    );
    let v: Value = serde_json::from_slice(&bytes).expect("json");
    let keys: BTreeSet<&str> =
        v.as_object().expect("an object").keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        BTreeSet::from(["code", "detail", "disposition", "op", "resp"]),
        "the five members and the tag, and no sixth"
    );
    assert!(
        !String::from_utf8_lossy(&bytes).contains("StorageFull"),
        "the kind's name is nowhere in the frame"
    );
}

/// wire.md §Value encodings: "Span sets and endsets are JSON arrays of
/// spans, ORDER PRESERVED VERBATIM" — the rule `Endset::from_spans` states
/// upstream too ("stored exactly as given, never canonicalized at rest").
/// Every endset fixture in this suite carries exactly one span, so nothing
/// watched the sequence: a sort, a merge of the two adjacent spans, or a
/// dedup of the repeated one would pass every test and silently change
/// what a client reads back from `read_link` and what an addrs-form `ty`
/// denotes.
#[test]
fn an_endset_round_trips_its_spans_in_the_order_given() {
    let codec = JsonCodec;
    // Descending, then two adjacent (mergeable), then a repeat: the three
    // shapes a canonicalizer touches.
    let frame = br#"{"op":"emit","home":"1.0.1.0.1","from":"1.0.1.0.1","to":[],"ty":[{"start":"1.9","width":"0.1"},{"start":"1.1","width":"0.1"},{"start":"1.2","width":"0.1"},{"start":"1.1","width":"0.1"}]}"#;
    let canon: Value =
        serde_json::from_slice(&codec.marshal_request(&parse_ok(&codec, frame))).expect("json");
    let expect: Value = serde_json::from_str(
        r#"[{"start":"1.9","width":"0.1"},{"start":"1.1","width":"0.1"},{"start":"1.2","width":"0.1"},{"start":"1.1","width":"0.1"}]"#,
    )
    .expect("json");
    assert_eq!(canon["ty"], expect, "an endset keeps the order and the multiplicity given");
}

/// Lenient parse, canonical emit: integer naturals, uppercase hex, shuffled
/// field order, and the empty slot-constraint normalization all read; the
/// canonical form is what comes back out.
#[test]
fn lenient_forms_parse_and_re_emit_canonically() {
    let codec = JsonCodec;
    // Integer nats and shuffled fields.
    let lenient =
        br#"{"values":["hi"],"doc":"1.0.1.0.1","op":"insert","as_of":7,"at":{"subspace":1,"ordinal":1}}"#;
    let parsed = parse_ok(&codec, lenient);
    let canon: Value = serde_json::from_slice(&codec.marshal_request(&parsed)).expect("json");
    assert_eq!(canon["at"]["subspace"].as_str(), Some("1"), "canonical nats are strings");
    // Uppercase hex reads; canonical output is lowercase.
    let hexed = br#"{"op":"insert","doc":"1.0.1.0.1","at":{"subspace":"1","ordinal":"1"},"values":[{"hex":"00FF"}],"as_of":7}"#;
    let parsed = parse_ok(&codec, hexed);
    let canon: Value = serde_json::from_slice(&codec.marshal_request(&parsed)).expect("json");
    assert_eq!(canon["values"][0]["hex"].as_str(), Some("00ff"));
    // Empty slot-constraint array normalizes onto "empty".
    let ftt = br#"{"op":"count_ftt","q":{"home":[],"from":"any","to":"any","ty":"any"}}"#;
    let parsed = parse_ok(&codec, ftt);
    let canon: Value = serde_json::from_slice(&codec.marshal_request(&parsed)).expect("json");
    assert_eq!(canon["q"]["home"].as_str(), Some("empty"));
    // A beyond-u64 natural rides the string form.
    let wide = br#"{"op":"delete","doc":"1.0.1.0.1","p":{"subspace":"1","ordinal":"1"},"width":"18446744073709551616","as_of":7}"#;
    let parsed = parse_ok(&codec, wide);
    let canon: Value = serde_json::from_slice(&codec.marshal_request(&parsed)).expect("json");
    assert_eq!(canon["width"].as_str(), Some("18446744073709551616"));
    // An absent `cur` is ⊥, exactly as an explicit null is (wire.md §Value
    // encodings: "An absent `cur` field means `null`") — the one accessor
    // whose absence is not a missing field. Both doc examples spell it out,
    // so no frame in this suite had ever omitted it.
    let bare = br#"{"op":"window_v","d":"1.0.1.0.1","region":[{"start":"1.1","width":"0.5"}],"n":16}"#;
    let with_null = br#"{"op":"window_v","cur":null,"d":"1.0.1.0.1","region":[{"start":"1.1","width":"0.5"}],"n":16}"#;
    assert_eq!(
        codec.marshal_request(&parse_ok(&codec, bare)),
        codec.marshal_request(&parse_ok(&codec, with_null)),
        "an absent cursor is the same request as an explicit null one"
    );
    // The count by home's `except` the same way: absent, `null` and the
    // empty list are one request, whose canonical form carries `[]`.
    let bare = br#"{"op":"count_v_by_home","d":"1.0.1.0.1","region":[{"start":"1.1","width":"0.5"}],"n":64}"#;
    let with_null = br#"{"op":"count_v_by_home","d":"1.0.1.0.1","except":null,"region":[{"start":"1.1","width":"0.5"}],"n":64}"#;
    let with_empty = br#"{"op":"count_v_by_home","d":"1.0.1.0.1","except":[],"region":[{"start":"1.1","width":"0.5"}],"n":64}"#;
    let canonical = codec.marshal_request(&parse_ok(&codec, bare));
    assert_eq!(canonical, codec.marshal_request(&parse_ok(&codec, with_null)));
    assert_eq!(canonical, codec.marshal_request(&parse_ok(&codec, with_empty)));
    let canon: Value = serde_json::from_slice(&canonical).expect("json");
    assert_eq!(canon["except"], Value::Array(vec![]), "the canonical form carries the empty list");
}

/// The count by home's `except` is one wire list (wire.md §Link discovery
/// reads): a list at the cap parses, one past it is refused at the parse
/// with the cap named — `malformed` under `unparseable`, as every over-long
/// list is — and an entry that is no address is refused by its index.
#[test]
fn an_except_list_is_bounded_by_the_wire_list_cap() {
    let codec = JsonCodec;
    let frame = |homes: usize| {
        let list = vec![r#""1.0.1.0.64""#; homes].join(",");
        format!(
            r#"{{"op":"count_v_by_home","d":"1.0.1.0.1","except":[{list}],"region":[{{"start":"1.1","width":"0.5"}}],"n":64}}"#
        )
    };
    let at_cap = parse_ok(&codec, frame(MAX_SLOT_SPANS).as_bytes());
    match at_cap.op {
        Op::CountVByHome { except, .. } => assert_eq!(except.len(), MAX_SLOT_SPANS),
        other => panic!("parsed to another op: {other:?}"),
    }
    let over = codec.parse(frame(MAX_SLOT_SPANS + 1).as_bytes()).expect_err("one past the cap");
    let detail = over.detail.expect("the refusal names the cap");
    assert!(detail.contains("except") && detail.contains("wire cap"), "{detail}");
    let marshaled: Value =
        serde_json::from_slice(&codec.marshal(&JsonCodec.unparseable(ParseError { detail: Some(detail), site: None })))
            .expect("json");
    assert_eq!(marshaled["code"].as_str(), Some("malformed"));
    assert_eq!(marshaled["op"].as_str(), Some("unparseable"));
    let bad = br#"{"op":"count_v_by_home","d":"1.0.1.0.1","except":["1.0.1.0.64","x"],"region":[{"start":"1.1","width":"0.5"}],"n":64}"#;
    let e = codec.parse(bad).expect_err("an entry that is no address");
    assert!(e.detail.is_some_and(|d| d.contains("[1]")), "refused by its index");
}

/// Wire v2 write forms: `"str"`/`{"hex"}` mint one single-byte value per
/// byte, `{"atom"}`/`{"atom_hex"}` mint one composite value; mixed arrays
/// concatenate in order; the canonical form coalesces maximal per-byte runs
/// and renders one-byte atoms per-byte; empty per-byte forms are vacuous and
/// empty atoms are inexpressible.
#[test]
fn value_write_forms_round_trip() {
    let codec = JsonCodec;
    let frame = |values: &str| {
        format!(
            r#"{{"op":"insert","doc":"1.0.1.0.1","at":{{"subspace":"1","ordinal":"1"}},"values":{values},"as_of":7}}"#
        )
    };
    let vals = |req: &Request| match &req.op {
        Op::Insert { values, .. } => values.clone(),
        _ => panic!("insert expected"),
    };
    let canon = |req: &Request| -> Value {
        serde_json::from_slice::<Value>(&codec.marshal_request(req)).expect("canonical is JSON")
            ["values"]
            .clone()
    };
    let jv = |s: &str| serde_json::from_str::<Value>(s).expect("expectation is JSON");

    // "str": one single-byte value per UTF-8 byte ("hé" = 'h' + 2 bytes of 'é').
    let parsed = parse_ok(&codec, frame(r#"["hé"]"#).as_bytes());
    let values = vals(&parsed);
    assert_eq!(values.len(), 3);
    assert!(values.iter().all(|v| v.as_bytes().len() == 1));
    assert_eq!(canon(&parsed), jv(r#"["hé"]"#));

    // {"hex"}: per-byte as well; a non-UTF-8 run re-marshals on the hex path.
    let parsed = parse_ok(&codec, frame(r#"[{"hex":"00ff"}]"#).as_bytes());
    let values = vals(&parsed);
    assert_eq!(values.len(), 2);
    assert_eq!(canon(&parsed), jv(r#"[{"hex":"00ff"}]"#));

    // {"atom"}: ONE composite value; {"atom_hex"}: one composite of raw bytes.
    let parsed = parse_ok(&codec, frame(r#"[{"atom":"hello"}]"#).as_bytes());
    let values = vals(&parsed);
    assert_eq!(values.len(), 1);
    assert_eq!(values[0].as_bytes(), b"hello");
    assert_eq!(canon(&parsed), jv(r#"[{"atom":"hello"}]"#));
    let parsed = parse_ok(&codec, frame(r#"[{"atom_hex":"00ff"}]"#).as_bytes());
    let values = vals(&parsed);
    assert_eq!(values.len(), 1);
    assert_eq!(values[0].as_bytes(), &[0x00, 0xff]);
    assert_eq!(canon(&parsed), jv(r#"[{"atom_hex":"00ff"}]"#));

    // Mixed arrays concatenate in order and are canonical as given.
    let parsed = parse_ok(&codec, frame(r#"["ab",{"atom":"cd"},"ef"]"#).as_bytes());
    assert_eq!(vals(&parsed).len(), 5);
    assert_eq!(canon(&parsed), jv(r#"["ab",{"atom":"cd"},"ef"]"#));

    // Adjacent per-byte elements canonicalize onto one maximal run…
    let parsed = parse_ok(&codec, frame(r#"["ab","cd"]"#).as_bytes());
    assert_eq!(canon(&parsed), jv(r#"["abcd"]"#));
    // …and a one-byte atom IS a single-byte value (granularity distinguishes
    // only multi-byte payloads), canonicalizing onto the per-byte form.
    let parsed = parse_ok(&codec, frame(r#"[{"atom":"x"}]"#).as_bytes());
    assert_eq!(canon(&parsed), jv(r#"["x"]"#));

    // Empty per-byte forms contribute zero values (the store still rejects a
    // zero-total insert; that verdict is the store's, not the parse's).
    let parsed = parse_ok(&codec, frame(r#"["",{"hex":""}]"#).as_bytes());
    assert!(vals(&parsed).is_empty());
    assert_eq!(canon(&parsed), jv("[]"));

    // Zero-byte atoms and multi-key objects are parse failures.
    for bad in [
        r#"[{"atom":""}]"#,
        r#"[{"atom_hex":""}]"#,
        r#"[{"atom":"a","hex":"00"}]"#,
        r#"[{}]"#,
    ] {
        assert!(codec.parse(frame(bad).as_bytes()).is_err(), "{bad} must not parse");
    }
}

/// The delivery marshal is injective across granularity: N per-byte values
/// and one N-byte composite render differently, so a client always knows
/// which world it is looking at — and a byte-run item, M6's `Bytes`, renders
/// as the per-byte values it stands for, so the store's form never reaches
/// the wire.
#[test]
fn delivery_marshal_distinguishes_granularity() {
    let codec = JsonCodec;
    let per_byte = Response::Delivery {
        items: Delivery(
            b"hello".iter().map(|&b| DeliveryItem::Content(Val::new(vec![b]))).collect(),
        ),
        as_of: Seq(9),
    };
    let run = Response::Delivery {
        items: Delivery(vec![DeliveryItem::Bytes(b"hello"[..].into())]),
        as_of: Seq(9),
    };
    let atom = Response::Delivery {
        items: Delivery(vec![DeliveryItem::Content(Val::new(b"hello".to_vec()))]),
        as_of: Seq(9),
    };
    let per_bytes = codec.marshal(&per_byte);
    let run_bytes = codec.marshal(&run);
    let atom_bytes = codec.marshal(&atom);
    assert_ne!(per_bytes, atom_bytes, "granularity must survive the marshal");
    assert_eq!(per_bytes, run_bytes, "a byte-run item renders as its per-byte values");
    let v: Value = serde_json::from_slice(&per_bytes).expect("json");
    assert_eq!(v["items"], serde_json::from_str::<Value>(r#"[{"content":"hello"}]"#).unwrap());
    let v: Value = serde_json::from_slice(&atom_bytes).expect("json");
    assert_eq!(v["items"], serde_json::from_str::<Value>(r#"[{"atom":"hello"}]"#).unwrap());
}

/// Delivery runs coalesce maximally and are judged UTF-8 on the whole
/// concatenation; refs and atoms break runs; non-UTF-8 takes the hex paths;
/// a byte-run item joins the pending run byte by byte, so a run split across
/// per-byte and byte-run items renders as one, and the mixed insert's three
/// store entries — a stretch, an atom, a stretch — render as the three items
/// a per-byte delivery of the same positions renders.
#[test]
fn delivery_runs_coalesce_and_split() {
    let codec = JsonCodec;
    let c = |b: u8| DeliveryItem::Content(Val::new(vec![b]));
    let run = |b: &[u8]| DeliveryItem::Bytes(b.into());
    let items_of = |resp: &Response| -> Value {
        serde_json::from_slice::<Value>(&codec.marshal(resp)).expect("json")["items"].clone()
    };
    // 'é' arrives as two per-byte values; the run is one valid-UTF-8 item.
    let utf8 =
        Response::Delivery { items: Delivery(vec![c(b'h'), c(0xc3), c(0xa9)]), as_of: Seq(9) };
    assert_eq!(items_of(&utf8), serde_json::from_str::<Value>(r#"[{"content":"hé"}]"#).unwrap());
    // …and split across a byte-run item and per-byte items, the same item.
    let split = Response::Delivery {
        items: Delivery(vec![run(b"h"), c(0xc3), run(&[0xa9])]),
        as_of: Seq(9),
    };
    assert_eq!(items_of(&split), items_of(&utf8));
    // An invalid concatenation renders the WHOLE run as hex.
    let raw = Response::Delivery { items: Delivery(vec![c(0xc3), c(0x28)]), as_of: Seq(9) };
    assert_eq!(items_of(&raw), serde_json::from_str::<Value>(r#"[{"hex":"c328"}]"#).unwrap());
    // The seam: `Bytes`, `Content`, `Bytes` renders as the per-byte delivery
    // of the same seven positions does.
    let seam = Response::Delivery {
        items: Delivery(vec![
            run(b"abc"),
            DeliveryItem::Content(Val::new(b"XY".to_vec())),
            run(b"def"),
        ]),
        as_of: Seq(9),
    };
    let per_byte_seam = Response::Delivery {
        items: Delivery(vec![
            c(b'a'),
            c(b'b'),
            c(b'c'),
            DeliveryItem::Content(Val::new(b"XY".to_vec())),
            c(b'd'),
            c(b'e'),
            c(b'f'),
        ]),
        as_of: Seq(9),
    };
    assert_eq!(items_of(&seam), items_of(&per_byte_seam));
    assert_eq!(
        items_of(&seam),
        serde_json::from_str::<Value>(r#"[{"content":"abc"},{"atom":"XY"},{"content":"def"}]"#)
            .unwrap()
    );
    // Refs and atoms break runs; a non-UTF-8 composite is atom_hex.
    let mixed = Response::Delivery {
        items: Delivery(vec![
            c(b'a'),
            DeliveryItem::Ref(link1()),
            c(b'b'),
            DeliveryItem::Content(Val::new(vec![0u8, 255])),
            c(b'c'),
        ]),
        as_of: Seq(9),
    };
    let expect: Value = serde_json::from_str(
        r#"[{"content":"a"},{"ref":"1.0.1.0.1.0.2.1"},{"content":"b"},{"atom_hex":"00ff"},{"content":"c"}]"#,
    )
    .unwrap();
    assert_eq!(items_of(&mixed), expect);
}

/// The characters a JSON string spells `byte` in, where it is one byte of
/// text, by JSON's shortest escapes (DAEMON-1247).
fn shortest_escape(byte: u8) -> usize {
    match byte {
        b'"' | b'\\' | 0x08 | 0x09 | 0x0a | 0x0c | 0x0d => 2,
        0x00..=0x1f => 6,
        _ => 1,
    }
}

/// The one composite value `value` as each of the three renderings spells it:
/// a delivery's item, an item by identity's value, and a request's.
fn renderings(value: &[u8]) -> [Value; 3] {
    let val = || Val::new(value.to_vec());
    let items = |answer: &Response| serde_json::from_slice::<Value>(&JsonCodec.marshal(answer)).expect("json")["items"][0].clone();
    let by_position = items(&Response::Delivery { items: Delivery(vec![DeliveryItem::Content(val())]), as_of: Seq(9) });
    let item = IItem { at: a(&[1, 0, 1, 0, 1, 0, 1, 1]), width: n(1), value: IValue::Atom(val()) };
    let by_identity = items(&Response::IDelivery { items: vec![item], as_of: Seq(9) })["value"].clone();
    let insert = Op::Insert { doc: d1(), at: vp(1, 1), values: vec![val()], deposit: Deposit::Undeclared, as_of: Seq(9) };
    let request: Value = serde_json::from_slice(&JsonCodec.marshal_request(&Request::from(insert))).expect("json");
    [by_position, by_identity, request["values"][0].clone()]
}

/// A composite value comes back in the shorter of its two forms, a tie as
/// text (DAEMON-1246): so in at most two characters a byte, and no longer
/// than the shortest frame that could send it.
///
/// Each of the 256 byte values in values of its own kind, mixes a byte either
/// side of the tie and at it, a long text with one zero, and bytes that are
/// no UTF-8, by position, by identity and in a request written back, which
/// parses to the same value.
#[test]
fn a_composite_comes_back_in_the_shorter_of_its_forms() {
    // The writer spells each byte of text in its shortest escape.
    for byte in 0..=0x7fu8 {
        let written = to_bytes(&Value::String(char::from(byte).to_string()));
        assert_eq!(written.len() - 2, shortest_escape(byte), "byte {byte:#04x}");
    }
    let mut values: Vec<Vec<u8>> = (0..=255u8).flat_map(|byte| [2, 3, 7].map(|n| vec![byte; n])).collect();
    let filled = |n: usize, head: &[u8]| [head, &vec![b'x'; n - head.len()]].concat();
    // Six for the zero and one for each byte after it, against two a byte:
    // five bytes tie. A quotation mark and a line break tie at two.
    values.extend([4, 5, 6].map(|n| filled(n, b"\0")));
    values.extend([9, 10, 11].map(|n| filled(n, b"\0\x1f")));
    values.extend([6, 7, 8].map(|n| filled(n, b"\0\"\n")));
    values.extend([b"\"\\".to_vec(), b"\n\t\r".to_vec(), "é".as_bytes().to_vec(), "é\0".as_bytes().to_vec(), "日本語\0".as_bytes().to_vec()]);
    values.push(filled(100_000, b"\0"));
    values.push([&vec![b'x'; 100_000][..], b"\xff"].concat());
    values.push("word ".bytes().cycle().take(20_000).flat_map(|b| [b, 0]).collect());

    let (mut texts, mut hexes) = (0, 0);
    for value in &values {
        let what = format!("{} bytes from {:02x?}", value.len(), &value[..value.len().min(4)]);
        let hex = 2 * value.len();
        let text = std::str::from_utf8(value).ok().map(|_| value.iter().map(|b| shortest_escape(*b)).sum::<usize>());
        let expected = match text {
            Some(length) if length <= hex => ("atom", length),
            _ => ("atom_hex", hex),
        };
        for spelled in renderings(value) {
            let (form, held) = spelled.as_object().and_then(|item| item.iter().next()).unwrap_or_else(|| panic!("{what}: an atom item: {spelled}"));
            let length = to_bytes(held).len() - 2;
            assert_eq!((form.as_str(), length), expected, "{what}");
            assert!(length <= hex && length <= text.unwrap_or(hex), "{what}: no longer than the shortest frame that sends it");
        }
        let insert = Op::Insert { doc: d1(), at: vp(1, 1), values: vec![Val::new(value.clone())], deposit: Deposit::Undeclared, as_of: Seq(9) };
        let written = JsonCodec.marshal_request(&Request::from(insert));
        let Op::Insert { values: read, .. } = parse_ok(&JsonCodec, &written).op else { panic!("{what}: an insert") };
        assert_eq!(read, [Val::new(value.clone())], "{what}: the same value read back");
        *(if expected.0 == "atom" { &mut texts } else { &mut hexes }) += 1;
    }
    assert!(texts > 100 && hexes > 100, "both forms are met: {texts} and {hexes}");
}

/// A content read's `longest_value` is one optional number, on both reads:
/// absent and `null` alike none, any whole number of a machine word taken, and
/// a wrong type or a misspelled member refused, naming it (DAEMON-1248).
#[test]
fn a_content_read_names_the_longest_value_it_wants_in_one_optional_number() {
    let codec = JsonCodec;
    let frames = |member: &str| {
        [
            format!(r#"{{"op":"retrieve_v","specs":[{{"doc":"1.0.1.0.1","span":{{"start":"1.1","width":"0.3"}}}}]{member}}}"#),
            format!(r#"{{"op":"retrieve_i","spans":[{{"start":"1.0.1.0.1.0.1.1","width":"3"}}]{member}}}"#),
        ]
    };
    for (member, wanted) in [("", None), (r#","longest_value":null"#, None), (r#","longest_value":0"#, Some(0)), (r#","longest_value":65536"#, Some(65_536)), (r#","longest_value":18446744073709551615"#, Some(u64::MAX))] {
        for frame in frames(member) {
            let request = parse_ok(&codec, frame.as_bytes());
            let (Op::RetrieveV { longest_value, .. } | Op::RetrieveI { longest_value, .. }) = &request.op else { panic!("{frame}: a content read") };
            assert_eq!(*longest_value, wanted, "{frame}");
            let written: Value = serde_json::from_slice(&codec.marshal_request(&request)).expect("json");
            assert_eq!(written.get("longest_value").and_then(Value::as_u64), wanted, "{frame}: written back only where it is named");
        }
    }
    for bad in [r#","longest_value":"5""#, r#","longest_value":-1"#, r#","longest_value":1.5"#, r#","longest_value":[5]"#, r#","longest_value":18446744073709551616"#, r#","longest_values":5"#] {
        for frame in frames(bad) {
            let refused = codec.parse(frame.as_bytes()).err().unwrap_or_else(|| panic!("{frame} must not parse"));
            let detail = refused.detail.expect("a parse failure names what failed");
            assert!(detail.contains("longest_value"), "{frame}: {detail}");
        }
    }
}

/// wire.md §Value encodings: a zero-width span is "rejected at parse" — so
/// a frame carrying one is answered on the PARSE channel, with a detail
/// naming the span, never admitted for a store to judge later under some
/// other code. Every op shape that carries a span is checked, since each
/// reaches `p_span` by its own path.
#[test]
fn a_zero_width_span_is_refused_at_parse() {
    let codec = JsonCodec;
    let frames: [&[u8]; 4] = [
        br#"{"op":"retrieve_v","specs":[{"doc":"1.0.1.0.1","span":{"start":"1.1","width":"0.0"}}]}"#,
        br#"{"op":"show_origin","doc":"1.0.1.0.1","span":{"start":"1.1","width":"0.0"}}"#,
        br#"{"op":"image","d":"1.0.1.0.1","region":[{"start":"1.1","width":"0.0"}]}"#,
        br#"{"op":"emit","home":"1.0.1.0.1","from":"1.0.1.0.1","to":[],"ty":[{"start":"1.1","width":"0.0"}]}"#,
    ];
    for frame in frames {
        let err = match codec.parse(frame) {
            Err(e) => e,
            Ok(req) => panic!(
                "a zero-width span must not parse: {} parsed to {req:?}",
                String::from_utf8_lossy(frame)
            ),
        };
        let detail = err.detail.expect("a parse failure names what failed");
        assert!(
            detail.contains("ill-formed span"),
            "the detail must localize the span, not something else: {detail}"
        );
    }
}

/// Never-silent applied to typos: unknown ops, unknown fields, missing
/// fields, malformed addresses, and non-object frames all fail parse with a
/// detail message. The make_link slot grammar is exactly three forms: the
/// tagged `{"resolve"}` object belongs to edit_link's successor `ty` alone,
/// addrs names must be T4-valid addresses, and the I-span form (W6 (a))
/// refuses at the parse exactly what no stored slot can hold — a zero
/// width, as a zero-width V-span is refused — plus an object naming two
/// forms at once and the address form on a successor's end (the narrowing
/// the successor keeps).
#[test]
fn every_malformed_frame_fails_parse_with_a_detail() {
    let codec = JsonCodec;
    let bad: [&[u8]; 15] = [
        b"not json at all",
        br#"["op","fork"]"#,
        br#"{"op":"frobnicate"}"#,
        br#"{"op":"fork","surprise":1}"#,
        br#"{"op":"version"}"#,
        br#"{"op":"version","d_src":"0.1"}"#,
        br#"{"op":"insert","doc":"1.0.1.0.1","at":{"subspace":"1","ordinal":"1"},"values":[true],"as_of":7}"#,
        br#"{"op":"make_link","home":"1.0.1.0.1","from":[],"to":[],"ty":{"resolve":[]}}"#,
        br#"{"op":"make_link","home":"1.0.1.0.1","from":[],"to":[],"ty":{"addrs":["0.1"]}}"#,
        br#"{"op":"make_link","home":"1.0.1.0.1","from":{"spans":[{"start":"1.0.1.0.1.0.1.1","width":"0"}]},"to":[],"ty":{"addrs":["1.0.1.0.65.0.3.6.1"]}}"#,
        br#"{"op":"make_link","home":"1.0.1.0.1","from":{"addrs":[],"spans":[]},"to":[],"ty":{"addrs":["1.0.1.0.65.0.3.6.1"]}}"#,
        br#"{"op":"edit_link","original":"1.0.1.0.1.0.2.1","d_s":"1.0.1.0.1","d_a":"1.0.1.0.1","successor":{"from":{"addrs":["1.0.1.0.1"]},"to":[],"ty":{"addrs":["1.0.1.0.65.0.3.6.1"]}}}"#,
        // Signed and fractional numbers where the wire says "non-negative
        // integer": a slot index, a natural width, and a page size. Each
        // wraps rather than merely differing if the parse is ever widened
        // to `as_i64()`.
        br#"{"op":"follow_link","a":"1.0.1.0.1.0.2.1","slot":-1}"#,
        br#"{"op":"delete","doc":"1.0.1.0.1","p":{"subspace":"1","ordinal":"1"},"width":-1,"as_of":7}"#,
        br#"{"op":"window_v","d":"1.0.1.0.1","region":[{"start":"1.1","width":"0.5"}],"cur":null,"n":2.5}"#,
    ];
    for frame in bad {
        let err = match codec.parse(frame) {
            Err(e) => e,
            Ok(_) => panic!("frame must not parse: {}", String::from_utf8_lossy(frame)),
        };
        assert!(err.detail.is_some(), "parse failure must carry a detail");
    }
}

/// `marshal_request`'s stated precondition, at the boundary: a `Request`
/// past the wire caps marshals fine and produces a frame `parse` refuses.
///
/// The caps are the parse side's trust-boundary obligation and this
/// direction does not re-check them — one check, one owner — so the
/// round-trip promise is conditional, and this is where that condition is
/// a fact rather than a sentence. `MAX_SLOT_SPANS` is M7's published
/// per-slot budget, which the codec adopts verbatim as its list cap.
#[test]
fn an_over_cap_request_marshals_to_a_frame_parse_refuses() {
    let codec = JsonCodec;
    let spans = |n: usize| Endset::from_spans((0..n).map(|_| iextent()));

    // At the cap the promise holds in full.
    let at_cap = rq(
        None,
        Op::FindLinksFtt {
            q: FourSet {
                home: SlotSpec::Any,
                from: SlotSpec::Spans(spans(MAX_SLOT_SPANS)),
                to: SlotSpec::Any,
                ty: SlotSpec::Any,
            },
        },
    );
    let bytes = codec.marshal_request(&at_cap);
    assert_eq!(
        codec.marshal_request(&parse_ok(&codec, &bytes)),
        bytes,
        "a request at the cap round-trips"
    );

    // One past it, the marshal still succeeds — and the parse refuses it.
    let over = rq(
        None,
        Op::FindLinksFtt {
            q: FourSet {
                home: SlotSpec::Any,
                from: SlotSpec::Spans(spans(MAX_SLOT_SPANS + 1)),
                to: SlotSpec::Any,
                ty: SlotSpec::Any,
            },
        },
    );
    let bytes = codec.marshal_request(&over);
    let err = match codec.parse(&bytes) {
        Err(e) => e,
        Ok(_) => panic!("an over-cap frame must not parse"),
    };
    let detail = err.detail.expect("a parse failure names what failed");
    assert!(detail.contains("wire cap"), "the refusal names the cap: {detail}");
}

/// The I-span form at the cap (W6 (a)): a `spans` list of `MAX_SLOT_SPANS`
/// parses and round-trips — on a make_link slot and on a successor end
/// alike — and one past it is refused at the parse by the wire list cap M7's
/// budget sets, so no over-cap I-span slot reaches the store's own
/// `slot_too_large`. The form's one shape fact the parse checks is also
/// pinned here: a span's `width` rides as the count, and the stored span is
/// the ordinal displacement of that count at the start's own length — what
/// `retrieve_i`'s I-span names and `Ispan::iextent` yields.
#[test]
fn an_ispan_slot_round_trips_at_the_cap_and_is_refused_past_it() {
    let codec = JsonCodec;
    let spans = |n: usize| (0..n).map(|_| iextent()).collect::<Vec<Span>>();
    let ty = || SlotArg::Addrs(vec![a(&[1, 0, 1, 0, 65, 0, 3, 6, 1])]);
    let make = |n: usize| {
        rq(
            None,
            Op::MakeLink {
                home: d1(),
                from: SlotArg::Spans(spans(n)),
                to: SlotArg::Spans(vec![]),
                ty: ty(),
                replaces: None,
            },
        )
    };
    let edit = |n: usize| {
        rq(
            None,
            Op::EditLink {
                original: link1(),
                successor: SuccessorSpec {
                    from: SlotArg::Spans(vec![]),
                    to: SlotArg::Spans(spans(n)),
                    ty: ty(),
                },
                d_s: d1(),
                d_a: d1(),
            },
        )
    };
    for at_cap in [make(MAX_SLOT_SPANS), edit(MAX_SLOT_SPANS)] {
        let bytes = codec.marshal_request(&at_cap);
        assert_eq!(parse_ok(&codec, &bytes), at_cap, "an I-span slot at the cap round-trips");
    }
    for over in [make(MAX_SLOT_SPANS + 1), edit(MAX_SLOT_SPANS + 1)] {
        let bytes = codec.marshal_request(&over);
        let err = match codec.parse(&bytes) {
            Err(e) => e,
            Ok(_) => panic!("an over-cap I-span slot must not parse"),
        };
        let detail = err.detail.expect("a parse failure names what failed");
        assert!(detail.contains("wire cap"), "the refusal names the cap: {detail}");
    }

    // The wire's I-span and the stored span: `{"start": …, "width": "5"}`
    // is the span whose width is `0.0.0.0.0.0.0.5` — one spelling on the
    // wire, `retrieve_i`'s, for the slot form and the read by identity.
    let frame = br#"{"from":{"spans":[{"start":"1.0.1.0.1.0.1.1","width":"5"}]},"home":"1.0.1.0.1","op":"make_link","to":{"spans":[]},"ty":{"addrs":["1.0.1.0.65.0.3.6.1"]}}"#;
    let req = parse_ok(&codec, frame);
    assert_eq!(req, make(1), "the I-span parses to the span of five positions from its start");
    assert_eq!(codec.marshal_request(&req), frame, "and renders back as the I-span it was sent as");
}

/// The typed state's grammar (wire.md §Arrangement, the typed state; skep
/// #442): each of the five in-place edits, and the edit under both of its
/// names beside them, REQUIRES `as_of` — a frame without it is "missing field", `malformed` by
/// the envelope's rule, and one whose member is no position is refused on
/// the field — and no other op admits it: present on a mint, a read or a
/// link write it is "unknown field", as any member an op does not take.
/// With it the frame parses, carries the position, and marshals it back in
/// the canonical form.
#[test]
fn the_typed_state_is_required_on_the_five_edits_and_unknown_on_every_other_op() {
    let codec = JsonCodec;
    let refused = |frame: &str| match codec.parse(frame.as_bytes()) {
        Err(e) => e.detail.unwrap_or_else(|| panic!("{frame}: a parse failure carries a detail")),
        Ok(_) => panic!("frame must not parse: {frame}"),
    };
    let six = [
        r#"{"op":"insert","doc":"1.0.1.0.1","at":{"subspace":"1","ordinal":"1"},"values":["a"]}"#,
        r#"{"op":"delete","doc":"1.0.1.0.1","p":{"subspace":"1","ordinal":"1"},"width":"1"}"#,
        r#"{"op":"copy","doc":"1.0.1.0.1","at":{"subspace":"1","ordinal":"1"},"specs":[{"source":"1.0.1.0.64","span":{"start":"1.1","width":"0.1"}}]}"#,
        r#"{"op":"reinstate","doc":"1.0.1.0.1","at":{"subspace":"1","ordinal":"1"},"ispans":[{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1.0.1.1","width":"1"}]}"#,
        r#"{"op":"rearrange","doc":"1.0.1.0.1","cuts":[{"subspace":"1","ordinal":"1"},{"subspace":"1","ordinal":"2"},{"subspace":"1","ordinal":"3"}]}"#,
        r#"{"op":"set_arrangement","doc":"1.0.1.0.1","changes":[{"at":{"subspace":"1","ordinal":"1"},"width":"0","ispans":[{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1.0.1.1","width":"1"}]}]}"#,
        r#"{"op":"edit","doc":"1.0.1.0.1","changes":[{"at":{"subspace":"1","ordinal":"1"},"width":"0","values":["a"]}]}"#,
    ];
    for frame in six {
        let detail = refused(frame);
        assert!(detail.contains("missing field 'as_of'"), "{frame}: {detail}");
        let with = |member: &str| format!("{},\"as_of\":{member}}}", &frame[..frame.len() - 1]);
        // A position: parsed, carried, marshaled back.
        let req = parse_ok(&codec, with("7").as_bytes());
        let typed = match &req.op {
            Op::Insert { as_of, .. }
            | Op::Delete { as_of, .. }
            | Op::Copy { as_of, .. }
            | Op::Reinstate { as_of, .. }
            | Op::Rearrange { as_of, .. }
            | Op::SetArrangement { as_of, .. }
            | Op::Edit { as_of, .. } => *as_of,
            other => panic!("{frame}: {other:?}"),
        };
        assert_eq!(typed, Seq(7), "{frame}");
        let canonical = String::from_utf8(codec.marshal_request(&req)).expect("utf-8");
        assert!(canonical.starts_with(r#"{"as_of":7,"#), "the member marshals first, a position: {canonical}");
        assert_eq!(parse_ok(&codec, canonical.as_bytes()), req, "parse ∘ marshal is a fixpoint");
        // No position: a string, a negative, a null — refused on the field.
        for bad in [r#""7""#, "-1", "null", "7.5"] {
            let detail = refused(&with(bad));
            assert!(detail.contains("'as_of'"), "{frame} with as_of {bad}: {detail}");
        }
    }
    for frame in [
        r#"{"op":"create_new_document","account":"1.0.1","as_of":7}"#,
        r#"{"op":"version","d_src":"1.0.1.0.1","as_of":7}"#,
        r#"{"op":"retrieve_v","specs":[{"doc":"1.0.1.0.1","span":{"start":"1.1","width":"0.1"}}],"as_of":7}"#,
        r#"{"op":"make_link","home":"1.0.1.0.1","from":{"addrs":["1.0.1.0.1.0.1.1"]},"to":{"addrs":["1.0.1.0.1.0.1.2"]},"ty":{"addrs":["1.0.1.0.65.0.3.6.1"]},"as_of":7}"#,
        r#"{"op":"doc_metadata","docs":["1.0.1.0.1"],"as_of":7}"#,
    ] {
        let detail = refused(frame);
        assert!(detail.contains("unknown field 'as_of'"), "{frame}: {detail}");
    }
}

/// The staging act's frame (wire.md §Namespace, `stage`): one argument, the
/// source staged from, parsed and marshaled canonically; and no flag and no
/// attest — the draft is always private and the op outside the checked set,
/// so `published` and `attest` on it are unknown fields, refused as any
/// member an op does not take (never-silent).
#[test]
fn a_stage_takes_its_source_alone_and_refuses_a_flag_and_an_attest() {
    let codec = JsonCodec;
    let frame = r#"{"from":"1.0.1.0.1.1","op":"stage"}"#;
    let req = parse_ok(&codec, frame.as_bytes());
    assert_eq!(req.op, Op::Stage { from: a(&[1, 0, 1, 0, 1, 1]) });
    assert_eq!(req.attest, None, "no attest rides a stage");
    assert_eq!(
        String::from_utf8(codec.marshal_request(&req)).expect("utf-8"),
        frame,
        "the canonical form: the one argument, then the op"
    );
    for (member, extra) in [
        ("published", r#""published":false"#),
        ("published", r#""published":true"#),
        ("attest", r#""attest":{"alg":"x","sig":"00"}"#),
    ] {
        let with = format!(r#"{{"from":"1.0.1.0.1.1","op":"stage",{extra}}}"#);
        let e = codec.parse(with.as_bytes()).expect_err("an unknown member is refused");
        let detail = e.detail.expect("a parse failure names what failed");
        assert!(detail.contains(&format!("'{member}'")), "{with}: {detail}");
    }
    let e = codec.parse(br#"{"op":"stage"}"#).expect_err("the source is required");
    let detail = e.detail.expect("a parse failure names what failed");
    assert!(detail.contains("missing field 'from'"), "{detail}");
}

/// The well-known creation's frame (wire.md §Namespace,
/// `create_well_known_document`): two arguments, both required — the account,
/// and the slot of the well-known document it creates there, a number —
/// parsed and marshaled canonically, the idempotency `id` riding it as it
/// rides any write, and the `attest` member admitted on it at every slot,
/// the op being of the checked set. A frame with no `slot` is refused as a
/// missing field, and never read as the mailbox's; a `slot` that names no
/// well-known slot — doc 1's number, a number of the reserved block past the
/// named four, an ordinary document's, a string, a fraction, a negative, a
/// list — is refused at the field. No flag: the slot fixes the document's
/// state, so `published` on it is an unknown field, refused as any member an
/// op does not take (never-silent).
#[test]
fn a_well_known_creation_requires_its_account_and_its_slot_and_admits_an_attest() {
    let codec = JsonCodec;
    for (number, slot) in [
        (2, WellKnownSlot::Mailbox),
        (3, WellKnownSlot::Bio),
        (4, WellKnownSlot::LinkPage),
        (5, WellKnownSlot::Policy),
    ] {
        let frame = format!(r#"{{"account":"1.0.1","op":"create_well_known_document","slot":{number}}}"#);
        let req = parse_ok(&codec, frame.as_bytes());
        assert_eq!(req.op, Op::CreateWellKnownDocument { account: a(&[1, 0, 1]), slot });
        assert_eq!(req.id, None);
        assert_eq!(req.attest, None, "{frame}: no attest was sent");
        assert_eq!(
            String::from_utf8(codec.marshal_request(&req)).expect("utf-8"),
            frame,
            "the canonical form: the account, the op, then the slot"
        );
        // The attest rides it at every slot, parsed and unverified: the
        // check, never the grammar, decides what a slot's creation owes.
        let attested = format!(
            r#"{{"account":"1.0.1","attest":{{"alg":"mldsa65-ed25519","sig":"00"}},"op":"create_well_known_document","slot":{number}}}"#
        );
        let req = parse_ok(&codec, attested.as_bytes());
        assert_eq!(req.op, Op::CreateWellKnownDocument { account: a(&[1, 0, 1]), slot });
        let attest = req.attest.as_ref().unwrap_or_else(|| panic!("{attested}: the attest is admitted"));
        assert_eq!((attest.sig_alg(), attest.sig()), (1, &[0u8][..]), "{attested}");
        assert_eq!(
            String::from_utf8(codec.marshal_request(&req)).expect("utf-8"),
            attested,
            "the attested form round-trips byte for byte"
        );
    }
    let keyed = r#"{"account":"1.0.1","id":"mailbox-1","op":"create_well_known_document","slot":2}"#;
    let req = parse_ok(&codec, keyed.as_bytes());
    assert_eq!(req.id, Some(ReqId(b"mailbox-1".to_vec())), "the optional idempotency id");
    assert_eq!(String::from_utf8(codec.marshal_request(&req)).expect("utf-8"), keyed);

    // The slot is required: a frame without one is no mailbox's by default.
    let e = codec
        .parse(br#"{"account":"1.0.1","op":"create_well_known_document"}"#)
        .expect_err("the slot is required");
    let detail = e.detail.expect("a parse failure names what failed");
    assert!(detail.contains("missing field 'slot'"), "{detail}");
    // …and names one of the four: every other value is refused at the field.
    for bad in [
        "0", "1", "6", "7", "62", "63", "64", "65", "4294967298", "18446744073709551615", "-2", "2.0",
        "2.5", r#""2""#, r#""mailbox""#, r#""policy""#, "true", "null", "[5]", r#"{"slot":5}"#,
    ] {
        let with = format!(r#"{{"account":"1.0.1","op":"create_well_known_document","slot":{bad}}}"#);
        let e = codec.parse(with.as_bytes()).expect_err("a slot no well-known document has is refused");
        let detail = e.detail.expect("a parse failure names what failed");
        assert!(
            detail.contains("field 'slot'") || detail.contains("missing field 'slot'"),
            "{with}: {detail}"
        );
    }
    let e = codec
        .parse(br#"{"account":"1.0.1","op":"create_well_known_document","slot":6}"#)
        .expect_err("document 6 names no slot");
    assert!(e.detail.expect("named").contains("field 'slot': 6 is no well-known slot"), "the number is named");
    // No flag: the slot fixes the state.
    for extra in [r#""published":false"#, r#""published":true"#] {
        let with = format!(r#"{{"account":"1.0.1","op":"create_well_known_document","slot":5,{extra}}}"#);
        let e = codec.parse(with.as_bytes()).expect_err("an unknown member is refused");
        let detail = e.detail.expect("a parse failure names what failed");
        assert!(detail.contains("unknown field 'published'"), "{with}: {detail}");
    }
    let e = codec
        .parse(br#"{"op":"create_well_known_document","slot":2}"#)
        .expect_err("the account is required");
    let detail = e.detail.expect("a parse failure names what failed");
    assert!(detail.contains("missing field 'account'"), "{detail}");
    // The account is an address, as `create_new_document`'s is: no tumbler
    // that fails T4 parses into one.
    let e = codec
        .parse(br#"{"account":"1.0.0.1","op":"create_well_known_document","slot":2}"#)
        .expect_err("an account that is no address is refused");
    let detail = e.detail.expect("a parse failure names what failed");
    assert!(detail.contains("field 'account'"), "{detail}");
}

/// A `publish`'s stretch list (wire.md §Arrangement, `publish`): the
/// optional member `stretches`, each entry `{start, width, count}`, parsed
/// into the shot beside the ispans it partitions and written back in the one
/// canonical form; absent and `null` alike the whole form, which marshals
/// to no member. The list is held to the shot by request arithmetic before
/// any read, each refusal about one entry naming it in `site.index`; it is
/// one wire list under the list cap; and the shot's `ispans` take the cap on
/// what one frame places, with a list or without, refused past it with the
/// count and never split.
#[test]
fn a_publishs_stretch_list_is_parsed_held_by_request_arithmetic_and_written_back() {
    let codec = JsonCodec;
    let ispan = r#"{"origin":"1.0.1.0.9","i_start":"1.0.1.0.9.0.1.1","width":"2"}"#;
    let frame = |members: &str, ispans: usize| {
        format!(r#"{{"op":"publish","doc":"1.0.1.0.1","ispans":[{}]{members}}}"#, vec![ispan; ispans].join(","))
    };
    let based = |stretches: &str, ispans: usize| {
        frame(&format!(r#","base":"1.0.1.0.1.2","base_extent":"10","stretches":{stretches}"#), ispans)
    };
    let stretch = |start: u64, width: u64, count: u64| format!(r#"{{"start":"{start}","width":"{width}","count":"{count}"}}"#);
    let refused = |frame: &str| {
        let e = codec.parse(frame.as_bytes()).err().unwrap_or_else(|| panic!("frame must not parse: {}", &frame[..frame.len().min(240)]));
        (e.detail.expect("a parse failure names what failed"), e.site.and_then(|s| s.index))
    };
    // The canonical form, and the fixpoint: three stretches — a placement
    // before a position, a replacement that touches the next, a removal at
    // the extent's end — whose counts take the three ispans in order.
    let text = based(&format!("[{},{},{}]", stretch(2, 0, 1), stretch(4, 2, 2), stretch(9, 2, 0)), 3);
    let parsed = parse_ok(&codec, text.as_bytes());
    let Op::Publish { shot, .. } = &parsed.op else { panic!("{parsed:?}") };
    assert_eq!(
        shot.stretches,
        vec![
            ShotStretch { start: n(2), width: n(0), count: 1 },
            ShotStretch { start: n(4), width: n(2), count: 2 },
            ShotStretch { start: n(9), width: n(2), count: 0 },
        ]
    );
    assert_eq!(shot.stretch_fault(), None);
    assert_eq!(
        shot.stretch_terms(),
        vec![
            Stretch { start: n(2), width: n(0), placed: n(2) },
            Stretch { start: n(4), width: n(2), placed: n(4) },
            Stretch { start: n(9), width: n(2), placed: n(0) },
        ],
        "each count read as the positions its ispans hold"
    );
    let marshaled = String::from_utf8(codec.marshal_request(&parsed)).expect("utf-8");
    assert!(
        marshaled.contains(r#""stretches":[{"count":"1","start":"2","width":"0"},{"count":"2","start":"4","width":"2"},{"count":"0","start":"9","width":"2"}]"#),
        "{marshaled}"
    );
    assert_eq!(parse_ok(&codec, marshaled.as_bytes()), parsed, "parse ∘ marshal is a fixpoint");
    // The price read carries the same member, parsed by the one parser.
    let priced = parse_ok(&codec, text.replace(r#""op":"publish""#, r#""op":"publish_cost""#).as_bytes());
    assert!(matches!(&priced.op, Op::PublishCost { shot: cost_shot, .. } if cost_shot == shot));
    // Absent and null alike are the whole form, which writes no member.
    for whole in [frame(r#","base":"1.0.1.0.1.2","base_extent":"10""#, 2), frame(r#","base":"1.0.1.0.1.2","base_extent":"10","stretches":null"#, 2)] {
        let parsed = parse_ok(&codec, whole.as_bytes());
        let Op::Publish { shot, .. } = &parsed.op else { panic!("{parsed:?}") };
        assert!(shot.stretches.is_empty());
        assert!(!String::from_utf8(codec.marshal_request(&parsed)).expect("utf-8").contains("stretches"));
    }
    // The request's arithmetic, each fault at its entry.
    for (stretches, ispans, index, why) in [
        (format!("[{},{}]", stretch(5, 1, 1), stretch(3, 1, 0)), 1, Some(1), "ascending and apart"),
        (format!("[{},{}]", stretch(3, 4, 1), stretch(6, 1, 0)), 1, Some(1), "ascending and apart"),
        (format!("[{}]", stretch(0, 0, 1)), 1, Some(0), "starts at position 0"),
        (format!("[{}]", stretch(12, 0, 1)), 1, Some(0), "starts past 'base_extent' + 1"),
        (format!("[{}]", stretch(10, 2, 1)), 1, Some(0), "replaces positions past 'base_extent'"),
        (format!("[{},{}]", stretch(2, 1, 1), stretch(5, 1, 2)), 2, Some(1), "do not sum to the 2 ispans"),
        (format!("[{},{}]", stretch(2, 1, 1), stretch(5, 1, 0)), 2, Some(1), "do not sum to the 2 ispans"),
        (format!("[{}]", stretch(2, 1, u64::MAX)), 1, Some(0), "do not sum to the 1 ispans"),
    ] {
        let (detail, at) = refused(&based(&stretches, ispans));
        assert!(detail.contains("field 'stretches'") && detail.contains(why), "{why}: {detail}");
        assert_eq!(at, index, "{why}: the entry named");
    }
    // A stretch at the last boundary, replacing nothing, is a placement past
    // the positions the copy took: admitted.
    assert!(codec.parse(based(&format!("[{}]", stretch(11, 0, 1)), 1).as_bytes()).is_ok());
    // No base, the empty list, an entry of another shape: refused.
    let (detail, index) = refused(&frame(&format!(r#","stretches":[{}]"#, stretch(1, 0, 1)), 1));
    assert!(detail.contains("carried without 'base'") && index.is_none(), "{detail}");
    let (detail, _) = refused(&based("[]", 1));
    assert!(detail.contains("names no stretch"), "{detail}");
    let (detail, index) = refused(&based(r#"[{"start":"1","width":"0","count":"1","ispans":[]}]"#, 1));
    assert!(detail.contains("unknown field 'ispans'") && index == Some(0), "{detail}");
    let (detail, index) = refused(&based(r#"[{"start":"1","count":"1"}]"#, 1));
    assert!(detail.contains("missing field 'width'") && index == Some(0), "{detail}");
    // The list is one wire list: 4,096 entries parse, 4,097 are refused
    // with the count, before any entry is read.
    let many = |count: usize| {
        let entries: Vec<String> = (0..count as u64).map(|k| stretch(k + 1, 0, 0)).collect();
        format!(r#"{{"op":"publish","doc":"1.0.1.0.1","ispans":[],"base":"1.0.1.0.1.2","base_extent":"5000","stretches":[{}]}}"#, entries.join(","))
    };
    assert!(codec.parse(many(4_096).as_bytes()).is_ok(), "the list cap's stretches parse");
    let (detail, index) = refused(&many(4_097));
    assert!(detail.contains("field 'stretches': array has 4097 elements, past the 4096-element wire cap"), "{detail}");
    assert_eq!(index, None);
    // The ispans take the cap on what one frame places, with a list or
    // without: a birth and a whole form with its base of 65,536 ispans parse,
    // and one ispan more is refused with the count.
    assert!(codec.parse(frame("", 5_000).as_bytes()).is_ok(), "a birth past the list cap parses");
    assert!(codec.parse(frame(r#","base":"1.0.1.0.1.2","base_extent":"10""#, MAX_PLACED_ISPANS).as_bytes()).is_ok(), "the whole form at the cap, with its base");
    assert!(codec.parse(based(&format!("[{}]", stretch(3, 1, MAX_PLACED_ISPANS as u64)), MAX_PLACED_ISPANS).as_bytes()).is_ok(), "a change at the cap");
    for over in [frame("", MAX_PLACED_ISPANS + 1), based(&format!("[{}]", stretch(3, 1, MAX_PLACED_ISPANS as u64 + 1)), MAX_PLACED_ISPANS + 1)] {
        let (detail, _) = refused(&over);
        assert!(detail.contains("field 'ispans': array has 65537 ispans, past the 65536-ispan cap on what one frame places"), "{detail}");
    }
}

/// **A frame's ispan list is read under one name.** `reinstate`, a change of
/// `set_arrangement`, `publish` and `publish_cost` each carry the list as
/// `ispans` and parse so. The same frame carrying it under any other name —
/// the name the member had before it was `ispans`, a singular, another case —
/// is refused, its list missing; and carrying that name BESIDE `ispans` it is
/// refused as an unknown field: the codec reads no second spelling of the
/// member.
#[test]
fn a_frames_ispan_list_is_read_under_its_one_name_and_no_other() {
    let codec = JsonCodec;
    let ispan = r#"{"origin":"1.0.1.0.1","i_start":"1.0.1.0.1.0.1.1","width":"1"}"#;
    let list = format!(r#""ispans":[{ispan}]"#);
    let frames = [
        format!(r#"{{"op":"reinstate","doc":"1.0.1.0.1","at":{{"subspace":"1","ordinal":"1"}},{list},"as_of":7}}"#),
        format!(r#"{{"op":"set_arrangement","doc":"1.0.1.0.65","changes":[{{"at":{{"subspace":"1","ordinal":"1"}},"width":"1",{list}}}],"as_of":7}}"#),
        format!(r#"{{"op":"publish","doc":"1.0.1.0.1",{list}}}"#),
        format!(r#"{{"op":"publish_cost","doc":"1.0.1.0.1",{list}}}"#),
    ];
    let refused = |frame: &str| -> String {
        let e = codec.parse(frame.as_bytes()).err().unwrap_or_else(|| panic!("frame must not parse: {frame}"));
        e.detail.unwrap_or_else(|| panic!("{frame}: a parse failure carries a detail"))
    };
    // The member's earlier name, spelled in two halves so no source holds it.
    let earlier = ["ru", "ns"].concat();
    for frame in &frames {
        parse_ok(&codec, frame.as_bytes());
        for other in [earlier.as_str(), "ispan", "Ispans"] {
            let named = format!(r#""{other}":[{ispan}]"#);
            let alone = frame.replace(&list, &named);
            assert_ne!(&alone, frame, "the frame names its list");
            let detail = refused(&alone);
            assert!(detail.contains("missing field 'ispans'") || detail.contains(&format!("unknown field '{other}'")), "{alone}: {detail}");
            let beside = frame.replace(&list, &format!("{list},{named}"));
            let detail = refused(&beside);
            assert!(detail.contains(&format!("unknown field '{other}'")), "{beside}: {detail}");
        }
    }
}

/// THE TWO LIST READS ARE LIST-ONLY (wire.md §Links (raw reads),
/// §Namespace): `read_link` takes `links` and `doc_metadata` `docs`, each a
/// wire list of addresses — a single address a list of one — parsed and
/// marshaled canonically; the member the single read named, `a` or `doc`,
/// is an unknown field, beside the list or in its place, so no frame of the
/// replaced form is read; a list at the wire's list cap parses, and one past
/// it is refused as every wire list is, the field named. Their answers
/// marshal each entry in its place under the request's own name, `as_of`
/// once: a link read beside an absent one, `link` null in its place, each
/// entry's `retracted_at` beside its age — a position for the retracted
/// link, null with `link` for the absent one; a
/// document read beside a refused one, the refusal less `resp` and `op`.
#[test]
fn the_link_and_metadata_reads_take_their_lists_alone_and_answer_each_entry_in_place() {
    let codec = JsonCodec;
    for (frame, op) in [
        (r#"{"links":["1.0.1.0.1.0.2.1","1.0.1.0.1.0.2.2"],"op":"read_link"}"#, Op::ReadLink { links: vec![link1(), link2()] }),
        (r#"{"docs":["1.0.1.0.1"],"op":"doc_metadata"}"#, Op::DocMetadata { docs: vec![d1()] }),
        (r#"{"docs":[],"op":"doc_metadata"}"#, Op::DocMetadata { docs: Vec::new() }),
    ] {
        let req = parse_ok(&codec, frame.as_bytes());
        assert_eq!(req.op, op, "{frame}");
        assert_eq!(String::from_utf8(codec.marshal_request(&req)).expect("UTF-8"), frame, "canonical: the list before `op`");
    }
    let refused = |frame: &str| -> String {
        let err = codec.parse(frame.as_bytes()).err().unwrap_or_else(|| panic!("{frame} must not parse"));
        err.detail.unwrap_or_default()
    };
    for (frame, said) in [
        (r#"{"a":"1.0.1.0.1.0.2.1","op":"read_link"}"#, "missing field 'links'"),
        (r#"{"a":"1.0.1.0.1.0.2.1","links":["1.0.1.0.1.0.2.1"],"op":"read_link"}"#, "unknown field 'a'"),
        (r#"{"doc":"1.0.1.0.1","op":"doc_metadata"}"#, "missing field 'docs'"),
        (r#"{"doc":"1.0.1.0.1","docs":["1.0.1.0.1"],"op":"doc_metadata"}"#, "unknown field 'doc'"),
        (r#"{"links":"1.0.1.0.1.0.2.1","op":"read_link"}"#, "field 'links': expected a JSON array"),
        (r#"{"docs":["1.0.1.0.1",7],"op":"doc_metadata"}"#, "field 'docs': [1]:"),
    ] {
        let detail = refused(frame);
        assert!(detail.contains(said), "{frame}: {detail}");
    }
    let list = |op: &str, member: &str, n: usize| format!(r#"{{"{member}":[{}],"op":"{op}"}}"#, vec![r#""1.0.1.0.1""#; n].join(","));
    for (op, member) in [("read_link", "links"), ("doc_metadata", "docs")] {
        let at_cap = parse_ok(&codec, list(op, member, 4_096).as_bytes());
        assert_eq!(String::from_utf8(codec.marshal_request(&at_cap)).expect("UTF-8"), list(op, member, 4_096), "a list at the cap round-trips");
        let detail = refused(&list(op, member, 4_097));
        assert!(detail.contains(&format!("field '{member}': array has 4097 elements, past the 4096-element wire cap")), "{op}: {detail}");
    }
    let marshaled = |name: &str| -> String {
        let (_, resp) = all_responses().into_iter().find(|(n, _)| *n == name).expect("a fixture by name");
        String::from_utf8(codec.marshal(&resp)).expect("UTF-8")
    };
    assert_eq!(
        marshaled("link_value_two"),
        r#"{"as_of":9,"links":[{"at":7,"link":{"slots":[[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}],[],[]]},"retracted_at":8,"time":null,"time_from":null},{"at":null,"link":null,"retracted_at":null,"time":null,"time_from":null}],"resp":"link_value"}"#
    );
    assert_eq!(marshaled("link_value_empty"), r#"{"as_of":9,"links":[],"resp":"link_value"}"#);
    // A page of values: the rows under `links`, each `{a, at, link}` and no
    // other member, the cursor and the terminal flag beside them.
    assert_eq!(
        marshaled("link_value_page"),
        r#"{"as_of":9,"exhausted":true,"links":[{"a":"1.0.1.0.1.0.2.1","at":7,"link":{"slots":[[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}],[],[]]}}],"next":"1.0.1.0.1.0.2.1","resp":"link_value_page"}"#
    );
    assert_eq!(
        marshaled("link_value_page_ended"),
        r#"{"as_of":9,"exhausted":false,"links":[{"a":"1.0.1.0.1.0.2.2","at":null,"link":{"slots":[[],[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}],[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}]]}}],"next":"1.0.1.0.1.0.2.2","resp":"link_value_page"}"#
    );
    assert_eq!(marshaled("link_value_page_empty"), r#"{"as_of":9,"exhausted":true,"links":[],"next":"1.0.1.0.1.0.2.2","resp":"link_value_page"}"#);
    let withheld: Value = serde_json::from_str(&marshaled("doc_metadata_withheld")).expect("JSON");
    assert_eq!(withheld["docs"][1], serde_json::json!({"code": "withheld", "disposition": "reorder", "site": {"addr": "1.0.1.0.64"}}), "the refusal less `resp` and `op`: {withheld}");
    assert_eq!((withheld["docs"][0]["doc"].as_str(), withheld["as_of"].as_u64()), (Some("1.0.1.0.1"), Some(9)), "{withheld}");
    assert!(withheld["docs"][0].get("as_of").is_none() && withheld["docs"][0].get("resp").is_none(), "`as_of` once, on the answer: {withheld}");
}

/// A row of an account's grants: a draft of `1.0.1`'s, to every account or,
/// `named`, over a wider prefix, to one and after a withdrawal.
fn issued(named: bool, state: IssuedState) -> IssuedGrant {
    IssuedGrant {
        at: a(&[1, 0, 1, 0, 1, 0, 2, 3]),
        prefix: if named { a(&[1]) } else { a(&[1, 0, 1, 0, 64]) },
        opens: named.then(|| a(&[1, 0, 1])),
        grantee: named.then(|| a(&[1, 0, 7])),
        replaces: named.then(|| a(&[1, 0, 1, 0, 1, 0, 2, 2])),
        state,
    }
}

/// The codec renders an answer M10 weighs in no more than its weight, with
/// room for a head beside it: a `read_link` list and a page of links'
/// values, over entries of every shape — an absent address, a link of one
/// span a slot and one of 4,096 in each of three, tumblers of eight
/// components and of 256 with ordinals of one digit and of twenty, the two
/// positions and the time at their longest and the time's longer source —
/// spell, tumbler for tumbler, the text the weight counts, inside the frames
/// it allows. So do the two deliveries (ENG-2341, ENG-2475), over items of
/// every kind at their longest and their shortest. So an answer the surface
/// admits at its budget is one this codec sends within it. And the weight is
/// close: past the tumblers' text it allows a list its frames and nothing
/// else, and an item of a delivery at its longest nothing at all.
#[test]
fn the_codec_renders_a_weighed_answer_within_its_weight() {
    /// The bytes a transport's head may take of an answer's frame; the
    /// daemon's own is some 220.
    const HEAD: usize = 512;
    let codec = JsonCodec;
    let deep = |comps: usize, last: u64| -> Vec<Nat> { std::iter::repeat_n(Nat::from(1u32), comps - 1).chain([Nat::from(last)]).collect() };
    let span = |comps: usize, last: u64| {
        let start = Tumbler::new(deep(comps, last)).expect("nonempty");
        let width = Tumbler::new(std::iter::repeat_n(Nat::from(0u32), comps - 1).chain([Nat::from(last)])).expect("nonempty");
        Span::new(start, width).expect("a span of one level")
    };
    let link = |spans: usize, comps: usize, last: u64| {
        let slot = || Endset::from_spans((0..spans).map(|_| span(comps, last)));
        Link::new([slot(), slot(), slot()]).expect("arity-3 link")
    };
    let longest = Some(Seq(u64::MAX));
    let anchor = Some(MintTime { millis: u64::MAX, source: TimeSource::Anchor });
    let entries = vec![
        LinkRead { link: None, at: None, time: None, retracted_at: None },
        LinkRead { link: Some(link(1, 8, 5)), at: Some(Seq(7)), time: None, retracted_at: None },
        LinkRead { link: Some(link(1, 8, 5)), at: longest, time: anchor, retracted_at: longest },
        LinkRead { link: Some(link(4_096, 8, 100_001)), at: longest, time: anchor, retracted_at: longest },
        LinkRead { link: Some(link(64, 256, u64::MAX)), at: longest, time: anchor, retracted_at: longest },
        LinkRead { link: Some(Link::new([Endset::empty(), Endset::empty(), Endset::empty()]).expect("arity-3 link")), at: longest, time: anchor, retracted_at: longest },
    ];
    let within = |answer: &Response, what: &str| -> (usize, usize) {
        let (rendered, weight) = (codec.marshal(answer).len(), answer.weight().expect("a weighed answer"));
        assert!(rendered + HEAD <= weight, "{what}: {rendered} B rendered, with a head past its weight of {weight} B");
        (rendered, weight)
    };
    // Each entry alone, and the list of them all.
    for (k, entry) in entries.iter().enumerate() {
        within(&Response::LinkValue { links: vec![entry.clone()], as_of: Seq(u64::MAX) }, &format!("the list of entry {k}"));
    }
    let list = Response::LinkValue { links: entries.clone(), as_of: Seq(u64::MAX) };
    let (rendered, weight) = within(&list, "the list of every entry");
    // The weight's room over the rendering is the frames' and the head's:
    // an entry's frame at its longest, a separator a slot and a span.
    let (slots, spans): (usize, usize) = entries.iter().filter_map(|e| e.link.as_ref()).fold((0, 0), |(slots, spans), link| (slots + link.slots().count(), spans + link.slots().map(Endset::len).sum::<usize>()));
    assert!(weight - rendered <= 1_024 + 136 * entries.len() + slots + spans, "the list's weight of {weight} B over its {rendered} B rendered is past its frames' room");
    // The same links as a page's rows, deep addresses and the cursor's too.
    let address = |comps: usize| validate(Tumbler::new(deep(comps - 3, 1).into_iter().chain([Nat::from(0u32), Nat::from(2u32), Nat::from(u64::MAX)])).expect("nonempty")).expect("a link's address");
    let rows: Vec<LinkValueRow> = entries.iter().filter_map(|e| e.link.clone()).enumerate().map(|(k, link)| LinkValueRow { a: address(if k % 2 == 0 { 8 } else { 256 }), at: longest, link }).collect();
    for (k, row) in rows.iter().enumerate() {
        within(&Response::LinkValuePage { links: vec![row.clone()], next: Some(row.a.clone()), exhausted: false, as_of: Seq(u64::MAX) }, &format!("the page of row {k}"));
    }
    let next = rows.last().map(|row| row.a.clone());
    within(&Response::LinkValuePage { links: rows, next, exhausted: false, as_of: Seq(u64::MAX) }, "the page of every row");
    within(&Response::LinkValuePage { links: Vec::new(), next: Some(address(256)), exhausted: true, as_of: Seq(u64::MAX) }, "the empty page at a deep cursor");
    // An account's grants: each row alone at its longest, every address of it
    // deep, and at its shortest; and many of the longest, so that a row a byte
    // past its frame shows.
    let deep_grant = IssuedGrant {
        at: address(256),
        prefix: address(200),
        opens: Some(address(64)),
        grantee: Some(address(256)),
        replaces: Some(address(256)),
        state: IssuedState::TakenBack { by: address(256) },
    };
    for (what, row) in [("the longest grant", &deep_grant), ("a grant of a short one", &issued(false, IssuedState::Stands)), ("one that counts for nothing", &issued(false, IssuedState::CountsForNothing))] {
        within(&Response::IssuedGrants { rows: vec![row.clone()], next: Some(row.at.clone()), exhausted: false, as_of: Seq(u64::MAX) }, what);
        within(&Response::IssuedGrants { rows: vec![row.clone(); 2_000], next: Some(row.at.clone()), exhausted: false, as_of: Seq(u64::MAX) }, &format!("many of {what}"));
    }
    assert_eq!(Response::Count { n: 1, as_of: Seq(9) }.weight(), None, "no other answer is weighed");

    // The two deliveries, every kind of item at its longest and its shortest:
    // alone, and more of them together than the bytes the answer's own frame
    // leaves over, so that an item a byte past its frame shows. A run's items
    // stand between marks, since two that meet are one.
    const MANY: usize = 2_000;
    let element = |comps: usize, last: u64| validate(Tumbler::new(deep(comps - 3, 1).into_iter().chain([Nat::from(0u32), Nat::from(1u32), Nat::from(last)])).expect("nonempty")).expect("an element's address");
    let document = |comps: usize| validate(Tumbler::new([1, 0, 1, 0].map(|c| Nat::from(c as u32)).into_iter().chain(deep(comps - 4, 1))).expect("nonempty")).expect("a document's address");
    let long = |bytes: u64| DeliveryItem::LongValue { bytes };
    let value = |bytes: &[u8]| DeliveryItem::Content(Val::new(bytes.to_vec()));
    // Each kind, whether its rendering is its longest, and its item with what
    // parts it from the next.
    let kinds: Vec<(&str, bool, Vec<DeliveryItem>)> = vec![
        ("a run of escapes", true, vec![DeliveryItem::Bytes([0u8; 5][..].into()), long(2)]),
        ("a run of text", false, vec![DeliveryItem::Bytes(b"text"[..].into()), long(2)]),
        ("a run in hex", false, vec![DeliveryItem::Bytes([0xffu8; 5][..].into()), long(2)]),
        ("a byte stored alone", true, vec![value(&[0]), long(2)]),
        ("a value in hex", true, vec![value(&[0xff, 0xfe, 0xfd])]),
        ("a value of zeros", true, vec![value(&[0, 0])]),
        ("a value of text", false, vec![value(b"text")]),
        ("a value of quotation marks", false, vec![value(b"\"\"\"")]),
        ("a link position", true, vec![DeliveryItem::Ref(address(8))]),
        ("a deep link position", true, vec![DeliveryItem::Ref(address(256))]),
        ("a withheld ispan", true, vec![DeliveryItem::Withheld { origin: document(5), width: n(1) }]),
        ("a deep withheld ispan", true, vec![DeliveryItem::Withheld { origin: document(256), width: n(u64::MAX) }]),
        ("a short length", true, vec![long(2)]),
        ("a long length", true, vec![long(u64::MAX)]),
    ];
    let mut every = Vec::new();
    for (what, longest, items) in &kinds {
        within(&Response::Delivery { items: Delivery(items.clone()), as_of: Seq(u64::MAX) }, what);
        let many = Delivery(std::iter::repeat_n(items, MANY).flatten().cloned().collect());
        let (rendered, weight) = within(&Response::Delivery { items: many, as_of: Seq(u64::MAX) }, &format!("many of {what}"));
        assert!(!longest || weight - rendered < 1_024, "{what}: the frame is what the longest rendering takes: {weight} B over {rendered} B");
        every.extend(items.clone());
    }
    within(&Response::Delivery { items: Delivery(every), as_of: Seq(u64::MAX) }, "every kind of item");

    let by_identity: Vec<(&str, bool, Nat, IValue)> = vec![
        ("a run of escapes", true, n(5), IValue::Bytes(vec![0; 5])),
        ("a run of text", false, n(4), IValue::Bytes(b"text".to_vec())),
        ("a run in hex", false, n(5), IValue::Bytes(vec![0xff; 5])),
        ("one byte", true, n(1), IValue::Bytes(vec![0])),
        ("a value in hex", true, n(1), IValue::Atom(Val::new(vec![0xff, 0xfe, 0xfd]))),
        ("a value of text", false, n(1), IValue::Atom(Val::new(b"text".to_vec()))),
        ("a short length", true, n(1), IValue::LongValue { bytes: 2 }),
        ("a long length", true, n(1), IValue::LongValue { bytes: u64::MAX }),
        ("no value", true, n(1), IValue::Absent),
        ("no value at many positions", true, n(131_072), IValue::Absent),
    ];
    let mut every = Vec::new();
    for (what, longest, width, value) in &by_identity {
        for at in [element(8, 1), element(256, u64::MAX)] {
            let item = IItem { at, width: width.clone(), value: value.clone() };
            within(&Response::IDelivery { items: vec![item.clone()], as_of: Seq(u64::MAX) }, &format!("{what}, by identity"));
            let many = vec![item.clone(); MANY];
            let (rendered, weight) = within(&Response::IDelivery { items: many, as_of: Seq(u64::MAX) }, &format!("many of {what}, by identity"));
            assert!(!longest || weight - rendered < 1_024, "{what}, by identity: the frame is what the longest rendering takes: {weight} B over {rendered} B");
            every.push(item);
        }
    }
    within(&Response::IDelivery { items: every, as_of: Seq(u64::MAX) }, "every kind of item, by identity");
}
