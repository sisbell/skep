//! `skep/docs/wire.md` is tested, not decorative: every fenced JSON example
//! annotated `<!-- wire: request <op> -->` must parse and be canonical,
//! every `<!-- wire: response <name> -->` block must equal the marshal of
//! the corresponding fixture here, every `<!-- wire: op_at <name> -->`
//! block must be the strict history envelope around a canonical read frame,
//! and every `<!-- wire: error <name> -->` block must equal its
//! transport-error fixture. Coverage is asserted both ways — an op or
//! response shape missing from the doc fails, and a doc marker without a
//! fixture fails.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::Value;
use skep_address::{validate, Address, Nat, Span, SpanSet, Tumbler};
use skep_arrangement::{Ispan, VPos};
use skep_content::Val;
use skep_discovery::{GoOn, LinkRow, OrphanReport, SupClaim, Window};
use skep_febe::{
    BirthVersion, Codec, Disposition, DocumentMetadata, EditionClaim, FaultSite, IItem, IValue, LinkRead, Marker, MintTime, OpKind,
    IssuedGrant, IssuedState, ParseError, RejectCode, Rejection, Response, ShotTerms, TimeSource, UniversalGrant,
};
use skep_kernel::Seq;
use skep_links::{Endset, Invalid, Link};
use skep_namespace::PrincipalId;
use skep_retrieval::{
    CompareGoOn, CompareReport, CorrPair, Deletions, Delivery, DeliveryItem, Flagged, LineNumbers, OperandGoOn, SpanFault,
};
use skep_core::codec::{doc_metadata_reply, EntryReply};
use skepd::JsonCodec;

use crate::fuzz_common::{blocks, wire_md};

const OP_NAMES: [&str; 55] = [
    "create_new_document",
    "delegate",
    "register_node",
    "fork",
    "create_well_known_document",
    "next_account_prefix",
    "principal_prefix",
    "effective_owner",
    "doc_metadata",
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
    "edition_claims",
    "universal_grants",
    "issued_grants",
    "publish_cost",
];

/// Every request example parses, is canonical (re-marshal equals the doc
/// value), is tagged with the marker's own op name — and every op appears.
#[test]
fn doc_request_examples_are_canonical_and_complete() {
    let codec = JsonCodec;
    let mut seen: Vec<String> = Vec::new();
    for (kind, name, body) in blocks() {
        if kind != "request" {
            continue;
        }
        let req = codec
            .parse(body.as_bytes())
            .unwrap_or_else(|e| panic!("doc request '{name}' does not parse: {:?}", e.detail));
        let canonical: Value =
            serde_json::from_slice(&codec.marshal_request(&req)).expect("canonical is JSON");
        let doc: Value = serde_json::from_str(&body).expect("doc block is JSON");
        assert_eq!(canonical, doc, "doc request '{name}' is not in canonical form");
        assert_eq!(canonical["op"].as_str(), Some(name.as_str()), "marker/op mismatch");
        seen.push(name);
    }
    seen.sort();
    seen.dedup();
    let mut expected: Vec<&str> = OP_NAMES.to_vec();
    expected.sort();
    assert_eq!(seen, expected, "every op must carry at least one doc example");
}

// ── the response fixtures behind the doc's examples ──

fn t(comps: &[u64]) -> Tumbler {
    Tumbler::new(comps.iter().map(|&c| Nat::from(c))).expect("nonempty component list")
}

fn a(comps: &[u64]) -> Address {
    validate(t(comps)).expect("T4-valid doc-example address")
}

fn n(x: u64) -> Nat {
    Nat::from(x)
}

fn sp(start: &[u64], width: &[u64]) -> Span {
    Span::new(t(start), t(width)).expect("well-formed doc-example span")
}

fn link1() -> Address {
    a(&[1, 0, 1, 0, 1, 0, 2, 1])
}

fn ispan() -> Span {
    sp(&[1, 0, 1, 0, 1, 0, 1, 1], &[0, 0, 0, 0, 0, 0, 0, 5])
}

/// The documented link, read at its address, with its age.
fn link_read() -> LinkRead {
    LinkRead {
        link: Some(
            Link::new([
                Endset::from_spans([ispan()]),
                Endset::from_spans([sp(&[1, 0, 1, 0, 64, 0, 1, 1], &[0, 0, 0, 0, 0, 0, 0, 6])]),
                Endset::from_spans([sp(&[1, 0, 1, 0, 65, 0, 1, 1], &[0, 0, 0, 0, 0, 0, 0, 1])]),
            ])
            .expect("arity-3 link fixture"),
        ),
        at: Some(Seq(7)),
        time: Some(MintTime { millis: 1_786_838_400_047, source: TimeSource::Feed }),
        retracted_at: None,
    }
}

/// The line read's documented answer, every number flagged where `masked`.
fn line_numbers(masked: bool) -> LineNumbers {
    let start = VPos { subspace: n(1), ordinal: n(3) };
    LineNumbers {
        positions: vec![Flagged { number: n(2), masked }],
        lines: vec![Some(Flagged { number: start, masked }), None],
        count: Flagged { number: n(2), masked },
    }
}

fn fixture(name: &str) -> Response {
    match name {
        "ack" => Response::Ack { at: Seq(7), head_moved: None },
        // The landing's tell: a `set_arrangement` composed on
        // `1.0.1.0.1.2` after `1.0.1.0.1.3` was published lands and names
        // the trunk's current head.
        "ack_head_moved" => Response::Ack { at: Seq(14), head_moved: Some(a(&[1, 0, 1, 0, 1, 3])) },
        "ack_addr" => Response::AckAddr { addr: a(&[1, 0, 1, 0, 1, 0, 1, 1]), at: Seq(7), committed: true, head_moved: None },
        // A write that found its work done: the mailbox standing
        // at `1.0.1.0.2`, answered at the head the call was judged at.
        "ack_addr_committed_nothing" => {
            Response::AckAddr { addr: a(&[1, 0, 1, 0, 2]), at: Seq(9), committed: false, head_moved: None }
        }
        // The tell beside the address: an `edit` that minted in the draft
        // `1.0.1.0.64` and named a head the trunk has moved past.
        "ack_addr_head_moved" => Response::AckAddr {
            addr: a(&[1, 0, 1, 0, 64, 0, 1, 3]),
            at: Seq(14),
            committed: true,
            head_moved: Some(a(&[1, 0, 1, 0, 1, 3])),
        },
        "ack_edit" => Response::AckEdit {
            successor: a(&[1, 0, 1, 0, 1, 0, 2, 2]),
            claim: a(&[1, 0, 1, 0, 1, 0, 2, 3]),
            at: Seq(7),
        },
        // Five per-byte values coalesce into one content item (the text
        // discipline's common case); the ref breaks the run.
        "delivery" => Response::Delivery {
            items: Delivery(
                b"hello"
                    .iter()
                    .map(|&b| DeliveryItem::Content(Val::new(vec![b])))
                    .chain([DeliveryItem::Ref(link1())])
                    .collect(),
            ),
            as_of: Seq(9),
        },
        // A composite value is its own atom item, never coalesced with the
        // per-byte run beside it.
        "delivery_atom" => Response::Delivery {
            items: Delivery(vec![
                DeliveryItem::Content(Val::new(vec![b'h'])),
                DeliveryItem::Content(Val::new(vec![b'i'])),
                DeliveryItem::Content(Val::new(b"chunk".to_vec())),
            ]),
            as_of: Seq(9),
        },
        // The withheld arm: a readable per-byte run, then
        // a masked ispan at its own position — one item, never coalesced.
        "delivery_withheld" => Response::Delivery {
            items: Delivery(vec![
                DeliveryItem::Content(Val::new(vec![b'a'])),
                DeliveryItem::Withheld { origin: a(&[1, 0, 1, 0, 64]), width: n(3) },
            ]),
            as_of: Seq(9),
        },
        // A composite value given by its length, between two runs it parts.
        "delivery_long_value" => Response::Delivery {
            items: Delivery(vec![
                DeliveryItem::Bytes(b"a"[..].into()),
                DeliveryItem::LongValue { bytes: 4_000_000 },
                DeliveryItem::Bytes(b"b"[..].into()),
            ]),
            as_of: Seq(9),
        },
        "i_delivery_long_value" => Response::IDelivery {
            items: vec![IItem { at: a(&[1, 0, 1, 0, 1, 0, 1, 3]), width: n(1), value: IValue::LongValue { bytes: 4_000_000 } }],
            as_of: Seq(9),
        },
        // The read by identity: one item per stretch of
        // the positions asked — two per-byte values, a composite value on
        // its own, and three positions the document never minted, `null` —
        // each with its first address and its width.
        "i_delivery" => Response::IDelivery {
            items: vec![
                IItem { at: a(&[1, 0, 1, 0, 1, 0, 1, 1]), width: n(2), value: IValue::Bytes(b"hi".to_vec()) },
                IItem { at: a(&[1, 0, 1, 0, 1, 0, 1, 3]), width: n(1), value: IValue::Atom(Val::new(b"chunk".to_vec())) },
                IItem { at: a(&[1, 0, 1, 0, 1, 0, 1, 4]), width: n(3), value: IValue::Absent },
            ],
            as_of: Seq(9),
        },
        // The content-frontier read: `next`, the next unminted content
        // ordinal, a natural as every count rides the wire.
        "frontier" => Response::Frontier { next: n(5), as_of: Seq(9) },
        // The line read, asked position 3 and lines 2 and 9 of `a\nb\n`:
        // line 2, a start at position 3 beside a line that names none, and
        // two lines — and the same numbers to a reader who may not read the
        // ispan at the first position, every one flagged.
        "line_numbers" => Response::LineNumbers { numbers: line_numbers(false), as_of: Seq(9) },
        "line_numbers_masked" => {
            Response::LineNumbers { numbers: line_numbers(true), as_of: Seq(9) }
        }
        "span_set" => {
            Response::SpanSet { set: [ispan()].into_iter().collect::<SpanSet>(), as_of: Seq(9) }
        }
        // A projection cut short at its page: the footprint among the
        // ispans the page read, in V-coordinates, and the go-on beside it.
        "project_page" => Response::ProjectPage {
            set: [sp(&[1, 1], &[0, 5])].into_iter().collect::<SpanSet>(),
            next: GoOn { at: n(6), surface: a(&[1, 0, 1, 0, 64]), arranged_at: Some(Seq(7)) },
            as_of: Seq(9),
        },
        "addrs" => Response::Addrs { addrs: vec![link1()], as_of: Seq(9) },
        "maybe_addr" => Response::MaybeAddr { addr: Some(a(&[1, 0, 2])), as_of: Seq(9) },
        "maybe_addr_none" => Response::MaybeAddr { addr: None, as_of: Seq(9) },
        // The owner-of-address answer: ω's pair — the claimant's
        // seat and the principal at it — and the both-null answer an address
        // under no registered prefix takes.
        "effective_owner" => Response::EffectiveOwner {
            owner: Some((a(&[1, 0, 1]), PrincipalId(900))),
            as_of: Seq(9),
        },
        "effective_owner_none" => Response::EffectiveOwner { owner: None, as_of: Seq(9) },
        "count" => Response::Count { n: 2, as_of: Seq(9) },
        "page" => Response::Page {
            window: Window { batch: vec![link1()], next: Some(link1()), exhausted: true },
            as_of: Seq(9),
        },
        // A page of links' values: the one row is the link the `link_value`
        // example reads, under its address, the page the last.
        "link_value_page" => Response::LinkValuePage {
            links: vec![skep_discovery::LinkValueRow { a: link1(), at: Some(Seq(7)), link: link_read().link.expect("the fixture's link") }],
            next: Some(link1()),
            exhausted: true,
            as_of: Seq(9),
        },
        // The count by home: two homes' rows in address order, the walk
        // ended under its budget.
        "homes" => Response::Homes {
            homes: vec![(a(&[1, 0, 1, 0, 1]), 2), (a(&[1, 0, 1, 0, 64]), 1)],
            exhausted: true,
            as_of: Seq(9),
        },
        // The retracted-links read: an active row beside a retracted one,
        // the window of two full, its cursor the second row's address.
        "links" => Response::Links {
            links: vec![
                LinkRow { a: link1(), at: Some(Seq(5)), retracted_at: None },
                LinkRow { a: a(&[1, 0, 1, 0, 1, 0, 2, 2]), at: Some(Seq(6)), retracted_at: Some(Seq(8)) },
            ],
            next: Some(a(&[1, 0, 1, 0, 1, 0, 2, 2])),
            exhausted: false,
            as_of: Seq(9),
        },
        "endsets" => Response::Endsets {
            pairs: vec![(1, Endset::from_spans([sp(&[1, 1], &[0, 5])]))],
            as_of: Seq(9),
        },
        "ispans" => Response::Ispans {
            ispans: vec![
                Ispan::new(a(&[1, 0, 1, 0, 1, 0, 1, 1]), n(5)).expect("element-level ispan fixture")
            ],
            as_of: Seq(9),
        },
        // An image cut short at the ispan budget: the page's ispans under
        // `ispans` and the go-on beside them — the next ordinal, the
        // arrangement read and its position.
        "image_page" => Response::ImagePage {
            ispans: vec![
                Ispan::new(a(&[1, 0, 1, 0, 1, 0, 1, 1]), n(5)).expect("element-level ispan fixture")
            ],
            next: GoOn { at: n(6), surface: a(&[1, 0, 1, 0, 1]), arranged_at: Some(Seq(7)) },
            as_of: Seq(9),
        },
        "bool" => Response::Bool { val: true, as_of: Seq(9) },
        // A discoverability read's page that found no touch: its go-on, and
        // no `val`.
        "discoverable_from_page" => Response::DiscoverablePage {
            next: GoOn { at: n(4097), surface: a(&[1, 0, 1, 0, 1]), arranged_at: Some(Seq(7)) },
            as_of: Seq(9),
        },
        "link_value" => Response::LinkValue { links: vec![link_read()], as_of: Seq(9) },
        "link_value_null" => Response::LinkValue { links: vec![LinkRead { link: None, at: None, time: None, retracted_at: None }], as_of: Seq(9) },
        // A list of two: the link above, retracted at 8, and an address no
        // link the reader may read holds, answered in its place.
        "link_value_two" => Response::LinkValue {
            links: vec![LinkRead { retracted_at: Some(Seq(8)), ..link_read() }, LinkRead { link: None, at: None, time: None, retracted_at: None }],
            as_of: Seq(9),
        },
        "follow" => Response::Follow {
            result: Ok([ispan()].into_iter().collect::<SpanSet>()),
            as_of: Seq(9),
        },
        "follow_invalid" => Response::Follow { result: Err(Invalid), as_of: Seq(9) },
        "deletions" => Response::Deletions {
            rep: Deletions {
                deleted_from_a_with_b: vec![a(&[1, 0, 1, 0, 1, 0, 1, 1])],
                deleted_from_b_with_a: vec![],
            },
            as_of: Seq(9),
        },
        "compare" => Response::Compare {
            rep: CompareReport(vec![CorrPair {
                d1: a(&[1, 0, 1, 0, 1]),
                u1: VPos { subspace: n(1), ordinal: n(1) },
                d2: a(&[1, 0, 1, 0, 64]),
                u2: VPos { subspace: n(1), ordinal: n(3) },
                width: n(5),
            }]),
            as_of: Seq(9),
        },
        // One page of a compare: the page's pairs, and one go-on an
        // operand — the first operand's page again, the second's next.
        "compare_page" => Response::ComparePage {
            rep: CompareReport(vec![CorrPair {
                d1: a(&[1, 0, 1, 0, 1]),
                u1: VPos { subspace: n(1), ordinal: n(1) },
                d2: a(&[1, 0, 1, 0, 64]),
                u2: VPos { subspace: n(1), ordinal: n(3) },
                width: n(5),
            }]),
            next: CompareGoOn {
                rho1: OperandGoOn { at: n(1), surface: a(&[1, 0, 1, 0, 1]), arranged_at: Some(Seq(7)) },
                rho2: OperandGoOn { at: n(4097), surface: a(&[1, 0, 1, 0, 64]), arranged_at: Some(Seq(8)) },
            },
            as_of: Seq(9),
        },
        "orphans" => {
            Response::Orphans { report: OrphanReport { orphaned: vec![link1()] }, as_of: Seq(9) }
        }
        "claims" => Response::Claims {
            claims: vec![SupClaim {
                claim: a(&[1, 0, 1, 0, 1, 0, 2, 3]),
                old: link1(),
                new: a(&[1, 0, 1, 0, 1, 0, 2, 2]),
                home: a(&[1, 0, 1, 0, 1]),
                active: true,
            }],
            as_of: Seq(9),
        },
        // A born document with a birth version and its base extent, asked
        // of the birth version `D.1` itself, which the shot minted from the
        // memberless document taken at three positions, placing five: its
        // shot terms beside the document's state, the base its shot
        // recorded that document, its arrangement
        // last changed by that shot.
        "doc_metadata" => Response::DocMetadata {
            docs: vec![Ok(DocumentMetadata {
                doc: a(&[1, 0, 1, 0, 1]),
                published: true,
                owner: Some(a(&[1, 0, 1])),
                birth: Some(BirthVersion { addr: a(&[1, 0, 1, 0, 1, 1]), extent: n(5) }),
                head: Some(a(&[1, 0, 1, 0, 1, 1])),
                terms: Some(ShotTerms {
                    placed: n(5),
                    base_extent: Some(n(3)),
                    base: Some(a(&[1, 0, 1, 0, 1])),
                    stretches: Vec::new(),
                    chain_depth: 0,
                }),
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
        // A private draft the staging act minted off the birth version
        // above: no chain member and no shot terms, its `source` the member
        // copied and `source_copied` the five positions the copy took, its
        // `base` that member and `base_copied` the same five, its arrangement
        // last changed by the stage that minted it.
        "doc_metadata_unborn" => Response::DocMetadata {
            docs: vec![Ok(DocumentMetadata {
                doc: a(&[1, 0, 1, 0, 64]),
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
        // A cross-owner FORK: a
        // private document of another account, minted by `version` off the
        // member `1.0.1.0.1.1`, which it was born sharing — its `source`, the
        // five positions its copy took its `source_copied`. Its own chain has
        // no member and no shot minted it, so the other per-member facts are
        // null — the base among them: a `version` records none. A build
        // before the position map minted it, so the board keeps neither its
        // mint position nor the position its arrangement last changed at.
        "doc_metadata_fork" => Response::DocMetadata {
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
        // The staged draft above after a merge's landing: a
        // `set_arrangement` composed on version 2 at six
        // positions moved its base there and put the marker beside it — the
        // one side merged, the head at the extent read, the landing's
        // position — its `source_copied` the five its stage copied, its
        // `own_count` the seven positions the landing left it holding, and
        // its `arranged_at` the landing's own position.
        "doc_metadata_marked" => Response::DocMetadata {
            docs: vec![Ok(DocumentMetadata {
                doc: a(&[1, 0, 1, 0, 64]),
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
        // The trunk's second member, asked by its own address: minted at 12
        // by a shot that named its change against the birth version — its
        // fourth position replaced by two of the shot's own — so its terms
        // carry the stretch in positions and stand one deep in the chain of
        // bases; it holds six positions.
        "doc_metadata_change" => Response::DocMetadata {
            docs: vec![Ok(DocumentMetadata {
                doc: a(&[1, 0, 1, 0, 1]),
                published: true,
                owner: Some(a(&[1, 0, 1])),
                birth: Some(BirthVersion { addr: a(&[1, 0, 1, 0, 1, 1]), extent: n(5) }),
                head: Some(a(&[1, 0, 1, 0, 1, 2])),
                terms: Some(ShotTerms {
                    placed: n(2),
                    base_extent: Some(n(5)),
                    base: Some(a(&[1, 0, 1, 0, 1, 1])),
                    stretches: vec![skep_arrangement::Stretch { start: n(4), width: n(1), placed: n(2) }],
                    chain_depth: 1,
                }),
                source: None,
                source_copied: None,
                base: None,
                base_copied: None,
                merge: None,
                own_count: n(6),
                arranged_at: Some(Seq(12)),
                at: Some(Seq(12)),
                time: Some(MintTime { millis: 1_786_838_400_061, source: TimeSource::Feed }),
            })],
            as_of: Seq(13),
        },
        // A list of two: the birth version above read, and a draft the
        // reader may not read refused in its place — the refusal a read of
        // it alone answers, less `resp` and `op`.
        "doc_metadata_withheld" => {
            let Response::DocMetadata { docs, .. } = fixture("doc_metadata") else { unreachable!("the fixture above") };
            let withheld = Rejection::classified(
                OpKind::DocMetadata,
                RejectCode::Withheld,
                Some(FaultSite { addr: Some(a(&[1, 0, 1, 0, 64])), ..FaultSite::default() }),
            );
            Response::DocMetadata { docs: docs.into_iter().chain([Err(withheld)]).collect(), as_of: Seq(9) }
        }
        "edition_claims" => Response::EditionClaims {
            claims: vec![EditionClaim {
                claim: a(&[1, 0, 1, 0, 67, 0, 2, 1]),
                home: a(&[1, 0, 1, 0, 67]),
                to: Endset::from_spans([sp(&[1, 0, 1, 0, 1], &[0, 0, 0, 0, 1])]),
                active: true,
            }],
            as_of: Seq(9),
        },
        // The any-principal discovery read: one served row — the
        // claimant's draft, granted to every principal by the claimant — and
        // the guest's empty answer under the same tag.
        "universal_grants" => Response::UniversalGrants {
            rows: vec![UniversalGrant {
                prefix: a(&[1, 0, 1, 0, 64]),
                issuers: BTreeSet::from([a(&[1, 0, 1])]),
            }],
            next: Some(a(&[1, 0, 1, 0, 64])),
            exhausted: true,
            as_of: Seq(9),
        },
        "universal_grants_more" => Response::UniversalGrants { rows: Vec::new(), next: Some(a(&[1, 0, 9, 0, 4160])), exhausted: false, as_of: Seq(9) },
        "universal_grants_empty" => Response::UniversalGrants { rows: Vec::new(), next: None, exhausted: true, as_of: Seq(9) },
        // What an account has shared: a grant that stands, one that was taken
        // back, and one that counts for nothing; a page that looked at none of
        // them and is not the last; and the account that has shared nothing.
        "issued_grants" => {
            let row = |k: u64, prefix: Address, grantee: Option<Address>, replaces: Option<Address>, state: IssuedState| IssuedGrant { at: a(&[1, 0, 1, 0, 1, 0, 2, k]), prefix, opens: None, grantee, replaces, state };
            let record = |k: u64| a(&[1, 0, 1, 0, 1, 0, 2, k]);
            Response::IssuedGrants {
                rows: vec![
                    row(1, a(&[1, 0, 1, 0, 64]), Some(a(&[1, 0, 7])), None, IssuedState::TakenBack { by: record(2) }),
                    row(3, a(&[1, 0, 1, 0, 64]), Some(a(&[1, 0, 7])), Some(record(2)), IssuedState::Stands),
                    row(5, a(&[1, 0, 9, 0, 64]), None, None, IssuedState::CountsForNothing),
                ],
                next: Some(record(5)),
                exhausted: true,
                as_of: Seq(9),
            }
        }
        "issued_grants_wider" => Response::IssuedGrants {
            rows: vec![IssuedGrant { at: a(&[1, 0, 1, 1, 0, 1, 0, 2, 1]), prefix: a(&[1, 0, 1]), opens: Some(a(&[1, 0, 1, 1])), grantee: Some(a(&[1, 0, 7])), replaces: None, state: IssuedState::Stands }],
            next: Some(a(&[1, 0, 1, 1, 0, 1, 0, 2, 1])),
            exhausted: true,
            as_of: Seq(9),
        },
        "issued_grants_more" => Response::IssuedGrants { rows: Vec::new(), next: Some(a(&[1, 0, 1, 0, 1, 0, 2, 4100])), exhausted: false, as_of: Seq(9) },
        "issued_grants_empty" => Response::IssuedGrants { rows: Vec::new(), next: None, exhausted: true, as_of: Seq(9) },
        // The price of a publication: the seven figures, a member each, the
        // five budgets beside them.
        "publish_cost" => Response::PublishCost {
            price: skep_links::ReadPrice { homes: 3, entries: 4, rewindow: 150_261, fence: 1_613, by_reference: 2_554, staged_bytes: 2_471_033, units: 1_613 },
            as_of: Seq(9),
        },
        "rejected" => Response::Rejected(Rejection {
            op: OpKind::Insert,
            code: RejectCode::Unauthenticated,
            disposition: Disposition::Permanent,
            site: None,
            detail: None,
            io_kind: None,
        }),
        "rejected_site" => Response::Rejected(Rejection {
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
        // A delivery past the answer's bytes: the bound it met and how many
        // of the positions asked fit it, two numbers under the site.
        "rejected_delivery" => Response::Rejected(Rejection {
            op: OpKind::RetrieveV,
            code: RejectCode::TooManyItems,
            disposition: Disposition::Permanent,
            site: Some(FaultSite { budget: Some(skep_febe::Response::MAX_ANSWER_BYTES as u64), fits: Some(2), ..FaultSite::default() }),
            detail: None,
            io_kind: None,
        }),
        // A paged image's continuation of a draft written since its page
        // was read: the code, permanent, the document under the site.
        "rejected_page_moved" => Response::Rejected(Rejection {
            op: OpKind::Image,
            code: RejectCode::PageMoved,
            disposition: Disposition::Permanent,
            site: Some(FaultSite { addr: Some(a(&[1, 0, 1, 0, 64])), ..FaultSite::default() }),
            detail: None,
            io_kind: None,
        }),
        "rejected_unparseable" => {
            JsonCodec.unparseable(ParseError {
                detail: Some("unknown op 'frobnicate'".into()),
                site: None,
            })
        }
        other => panic!("doc marker 'response {other}' has no fixture in wire_doc.rs"),
    }
}

/// The `doc_metadata` lists the daemon answers itself at a past position
/// whose reconstruction it refused for its load (wire.md §Reading history),
/// marshaled by the codec's own door for them, `doc_metadata_reply`: a
/// document the head refuses `withheld` in its place, beside one the past
/// world was needed for given the load's refusal by its name and members.
/// `None` for every other example, which `fixture` answers.
fn daemon_list(name: &str) -> Option<Vec<u8>> {
    let withheld = Rejection::classified(
        OpKind::DocMetadata,
        RejectCode::Withheld,
        Some(FaultSite { addr: Some(a(&[1, 0, 1, 0, 64])), ..FaultSite::default() }),
    );
    let (code, members) = match name {
        "land_preview" => return Some(landing_word()),
        "doc_metadata_busy" => {
            ("history_busy", vec![("detail", Value::String("all reconstruction permits are in use; retry shortly".into()))])
        }
        "doc_metadata_reclaimed" => ("history_reclaimed", vec![("floor", Value::from(2048u64))]),
        _ => return None,
    };
    Some(doc_metadata_reply(Seq(9), &[EntryReply::Rejected(&withheld), EntryReply::Refused { code, members }]))
}

/// The 36 response shapes every client must decode; each must appear as a
/// doc marker (variant markers like `follow_invalid` are extra coverage).
const REQUIRED_SHAPES: [&str; 36] = [
    "ack",
    "ack_addr",
    "ack_edit",
    "delivery",
    "i_delivery",
    "frontier",
    "line_numbers",
    "span_set",
    "project_page",
    "addrs",
    "maybe_addr",
    "effective_owner",
    "count",
    "page",
    "link_value_page",
    "homes",
    "links",
    "endsets",
    "ispans",
    "image_page",
    "bool",
    "discoverable_from_page",
    "link_value",
    "follow",
    "deletions",
    "compare",
    "compare_page",
    "orphans",
    "claims",
    "doc_metadata",
    "edition_claims",
    "universal_grants",
    "issued_grants",
    "publish_cost",
    "land_preview",
    "rejected",
];

/// The documented word on a landing: one entry of each kind, so that each
/// form is seen once.
fn landing_word() -> Vec<u8> {
    use skep_core::codec::land::landing_reply;
    use skep_engine::landing::{Foretold, ForetoldLink, ForetoldRecord, ForetoldVersion, Quoted, Words};
    let unit = |address: &[u64]| Endset::from_spans([sp(address, &[vec![0; address.len() - 1], vec![1]].concat())]);
    let from = |start: &[u64], width: u64| Ispan::new(a(start), n(width)).expect("an ispan");
    landing_reply(
        Seq(40),
        &Foretold {
            documents: vec![(0, a(&[1, 0, 1, 0, 70])), (1, a(&[1, 0, 1, 0, 71]))],
            versions: vec![ForetoldVersion {
                part: 3,
                doc: a(&[1, 0, 1, 0, 65]),
                version: a(&[1, 0, 1, 0, 65, 4]),
                base: Some(a(&[1, 0, 1, 0, 65, 3])),
                extent: n(12),
                changes: vec![Quoted {
                    at: n(3),
                    ispans: vec![from(&[1, 0, 1, 0, 65, 0, 1, 3], 1), from(&[1, 0, 1, 0, 68, 0, 1, 1], 2), from(&[1, 0, 1, 0, 65, 0, 1, 6], 1)],
                }],
            }],
            record: ForetoldRecord {
                part: 0,
                doc: a(&[1, 0, 1, 0, 70]),
                version: a(&[1, 0, 1, 0, 70, 1]),
                words: vec![(from(&[1, 0, 1, 0, 70, 0, 1, 1], 6), vec![Words::Bytes(b"landed"[..].into())])],
            },
            links: vec![ForetoldLink {
                part: 5,
                address: a(&[1, 0, 1, 0, 64, 0, 2, 5]),
                link: Link::new([
                    unit(&[1, 0, 1, 0, 64, 0, 2, 4]),
                    unit(&[1, 0, 1, 0, 64, 0, 2, 2]),
                    unit(&[1, 1, 0, 1, 0, 1, 0, 3, 12]),
                ])
                .expect("three ends"),
            }],
            draft: a(&[1, 0, 1, 0, 69]),
            draft_links: 1,
            newer_seal: None,
        },
    )
}

/// The prose between `from` and the first of `until` after it, with every
/// whitespace ispan collapsed — so a re-wrap of a paragraph moves no pin.
/// Searched from the first occurrence of `after` (`""` is the top), so a
/// caller can skip past a section whose entries share the form it is after.
/// A read whose stops are all gone panics, so it never runs on into the
/// sections past it; an empty `until` reads to the file's end.
fn prose_after(after: &str, from: &str, until: &[&str]) -> String {
    let text = wire_md();
    let base = text.find(after).unwrap_or_else(|| panic!("wire.md no longer carries {after:?}"));
    let text = &text[base..];
    let start = text.find(from).unwrap_or_else(|| panic!("wire.md no longer carries {from:?}"));
    let rest = &text[start + from.len()..];
    let end = if until.is_empty() {
        rest.len()
    } else {
        until
            .iter()
            .filter_map(|u| rest.find(u))
            .min()
            .unwrap_or_else(|| panic!("wire.md carries none of the stops {until:?} after {from:?}"))
    };
    rest[..end].split_whitespace().collect::<Vec<_>>().join(" ")
}

fn prose(from: &str, until: &[&str]) -> String {
    prose_after("", from, until)
}

/// One op's row of §Operations: from its bold name to the next row or heading.
/// Searched from §Operations, since a shape's entry under §The response
/// envelope opens with the same bold name where the shape and the op share
/// one (`effective_owner`, `universal_grants`).
fn op_row(name: &str) -> String {
    prose_after("\n## Operations", &format!("\n**`{name}`** —"), &["\n**`", "\n### ", "\n## "])
}

/// Checks that the document shows a file tree's links and says which of them
/// are kept from retraction.
///
/// Among the `make_link` requests one is a snapshot's, one a piece's and one a
/// path's, each in the slots its kind takes: a snapshot with its record's
/// words in the I-span form, what it holds by address and the snapshot it
/// follows; a piece with an empty `from` and no `replaces`; a path with its
/// bytes in the I-span form and the document by address, each homed in one
/// tree. The `nullify` class's list names both families' parents, and what
/// stands outside it names the tree's designation, which the list does not.
#[test]
fn doc_shows_a_file_trees_links_and_names_the_two_kept_from_retraction() {
    use skep_engine::types::{t_file_metadata, t_tree_state};

    let links: Vec<Value> = blocks()
        .into_iter()
        .filter(|(kind, name, _)| kind == "request" && name == "make_link")
        .map(|(_, _, body)| serde_json::from_str(&body).expect("doc block is JSON"))
        .collect();
    let typed = |path: &str| -> &Value {
        let ty = serde_json::json!({"addrs": [format!("1.1.0.1.0.1.0.3.{path}")]});
        let of_type: Vec<&Value> = links.iter().filter(|link| link["ty"] == ty).collect();
        assert_eq!(of_type.len(), 1, "one `make_link` example is typed `3.{path}`: {of_type:?}");
        of_type[0]
    };
    let filled =
        |slot: &Value, form: &str| slot[form].as_array().is_some_and(|items| !items.is_empty());
    let tree = typed("31.1")["home"].as_str().expect("the snapshot's home");

    let snapshot = typed("31.1");
    assert!(
        filled(&snapshot["from"], "spans"),
        "a snapshot's `from`, its record's words: {snapshot}"
    );
    let held: Vec<&str> = snapshot["to"]["addrs"]
        .as_array()
        .expect("by address")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let own = format!("{tree}.0.2.");
    assert_eq!(
        held.iter().filter(|a| a.starts_with(&own)).count(),
        2,
        "a name link and a piece of the tree: {held:?}"
    );
    assert_eq!(
        held.iter().filter(|a| !a.contains(".0.2.")).count(),
        1,
        "a file's version: {held:?}"
    );
    let before = snapshot["replaces"].as_str().expect("the snapshot it follows");
    assert!(
        before.starts_with(&own) && !held.contains(&before),
        "a link of the tree it does not hold: {before}"
    );

    let piece = typed("31.2");
    assert_eq!(
        piece["from"],
        serde_json::json!({"addrs": []}),
        "a piece's `from` is empty: {piece}"
    );
    assert!(
        filled(&piece["to"], "addrs") && piece.get("replaces").is_none(),
        "what it holds, and no `replaces`: {piece}"
    );

    let path = typed("27.1");
    assert!(filled(&path["from"], "spans"), "a path's bytes: {path}");
    assert_eq!(path["to"]["addrs"].as_array().map(Vec::len), Some(1), "one document: {path}");
    for link in [piece, path] {
        assert_eq!(link["home"].as_str(), Some(tree), "homed in the one tree: {link}");
    }

    let kept = prose("\n   * `nullify_audit_view`:", &["\n   OUTSIDE the list"]);
    let outside = prose("\n   OUTSIDE the list", &["\n\n"]);
    for class in [t_tree_state(), t_file_metadata()] {
        assert!(kept.contains(&format!("`{class}`")), "the class's list names {class}");
    }
    assert!(outside.contains("`…3.28`"), "the designation stands outside the list: {outside}");
    assert!(!kept.contains("3.28`"), "and not in it");
}

/// Checks that the document lists a judgment and a landing's links among what
/// is kept from retraction, and says what of them is not kept.
///
/// The `nullify` class's list names both parents. What stands outside it
/// names both in a private home, the links that lead from a change, and a
/// link whose type slot names two types.
#[test]
fn doc_names_a_judgment_and_a_landings_links_among_the_kept() {
    use skep_engine::types::{t_judgment, t_landing_link};

    let kept = prose("\n   * `nullify_audit_view`:", &["\n   OUTSIDE the list"]);
    let outside = prose("\n   OUTSIDE the list", &["\n\n"]);
    for class in [t_judgment(), t_landing_link()] {
        assert!(kept.contains(&format!("`{class}`")), "the class's list names {class}");
    }
    assert!(!kept.contains("3.66"), "a change's links are not in it");
    for words in ["a judgment or a landing's link in a private home", "`…3.66`", "names two types"] {
        assert!(outside.contains(words), "outside the list stands {words:?}: {outside}");
    }
}

/// The `new_id` bound is one number in two places, the `delegate` entry and
/// the codec's parse. The first backticked number of two or more digits in
/// the entry is read out, checked to be 2^53 − 1, and handed to the codec:
/// that bound parses, and one past it does not.
#[test]
fn doc_new_id_bound_is_the_codecs_own() {
    let row = op_row("delegate");
    let bound: u64 = row
        .split('`')
        .skip(1)
        .step_by(2)
        .find(|t| t.len() > 1 && t.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or_else(|| panic!("the delegate row spells the bound as a literal: {row}"))
        .parse()
        .expect("the literal is a u64");
    assert_eq!(bound, (1u64 << 53) - 1, "the literal IS 2^53 − 1");
    let codec = JsonCodec;
    let frame = |id: u64| format!(r#"{{"new_id":{id},"new_prefix":"1.0.2","op":"delegate"}}"#);
    assert!(codec.parse(frame(bound).as_bytes()).is_ok(), "the doc's own bound is admitted");
    assert!(codec.parse(frame(bound + 1).as_bytes()).is_err(), "one past it is a parse fault");
}

/// §Rejection codes carries the store's code for a well-known creation
/// that names the system account, `system_account_no_well_known`, as a
/// backticked token.
#[test]
fn doc_tables_the_stores_system_account_no_well_known_code() {
    let codes = prose("\n### Rejection codes", &["\n### The version-chain refusals"]);
    assert!(
        codes.contains("`system_account_no_well_known`"),
        "§Rejection codes carries the code `system_account_no_well_known`"
    );
}

/// `create_well_known_document`'s entry tables its four slots, row for
/// row, and holds its two request examples byte for byte inside the entry:
/// the slot-2 frame and the attested slot-5 frame.
#[test]
fn doc_states_the_well_known_creation_its_slots_its_refusals_and_its_feed_row() {
    let row = op_row("create_well_known_document");
    for form in [
        "| `2` | the account's MAILBOX, `1.0.1.0.2` for the account `1.0.1` | PRIVATE |",
        "| `3` | the account's BIO | PUBLISHED |",
        "| `4` | the account's LINK PAGE | PUBLISHED |",
        "| `5` | the account's POLICY DOCUMENT | PUBLISHED |",
    ] {
        assert!(row.contains(form), "the create_well_known_document entry tables {form:?}: {row}");
    }
    // The entry's two examples, byte for byte: the mailbox's frame, and the
    // policy document's with its `attest`.
    let examples: Vec<String> = blocks()
        .into_iter()
        .filter(|(kind, name, _)| kind == "request" && name == "create_well_known_document")
        .map(|(_, _, body)| body.trim().to_string())
        .collect();
    assert_eq!(
        examples,
        [
            r#"{"account":"1.0.1","op":"create_well_known_document","slot":2}"#,
            r#"{"account":"1.0.1","attest":{"alg":"mldsa65-ed25519","sig":"00"},"op":"create_well_known_document","slot":5}"#,
        ],
        "the row's request examples"
    );
    for example in &examples {
        assert!(row.contains(example.as_str()), "the example stands in the op's own row: {example}");
    }
}

/// `register_node`'s entry names each refused caller's answer by its
/// token: `unauthenticated`, `credential_refused:claim_first`,
/// `credential_refused:signed_session_required` and
/// `credential_refused:not_registrar`.
#[test]
fn doc_states_register_nodes_gate_and_each_refused_callers_answer() {
    let row = op_row("register_node");
    for token in [
        "`unauthenticated`",
        "`credential_refused:claim_first`",
        "`credential_refused:signed_session_required`",
        "`credential_refused:not_registrar`",
    ] {
        assert!(row.contains(token), "the register_node entry names {token}: {row}");
    }
}

/// §The response envelope heads each shape a client must decode,
/// `universal_grants`'s and `effective_owner`'s among them: the list whole,
/// no shape documented under its op alone. `rejected` is left to its own
/// section.
#[test]
fn doc_response_envelope_heads_each_shape_a_client_decodes() {
    let envelope = prose("\n## The response envelope", &["\n## Rejections"]);
    for shape in REQUIRED_SHAPES {
        if shape == "rejected" {
            continue; // its own section
        }
        assert!(
            envelope.contains(&format!("**`{shape}`** —")),
            "§The response envelope lists `{shape}`"
        );
    }
}

/// The line read's cap, and its place among the reads that float.
///
/// The cap on `line_numbers`' two lists is one number in two places, so it
/// is read out of the entry and handed to the codec: a list of that many
/// entries parses and one more does not. Head-float names the read among
/// the reads that float. The daemon's answers are pinned in
/// `line_numbers.rs`; this pins that the contract says so.
#[test]
fn doc_states_the_line_reads_cap_and_that_it_floats() {
    let row = op_row("line_numbers");
    let cap = figure_after(&row, "`MAX_SLOT_SPANS` = ");
    let codec = JsonCodec;
    let frame = |entries: usize| {
        let lines = vec![r#""1""#; entries].join(",");
        format!(r#"{{"doc":"1.0.1.0.1","lines":[{lines}],"op":"line_numbers"}}"#)
    };
    assert!(codec.parse(frame(cap).as_bytes()).is_ok(), "a list at the row's own cap is admitted");
    assert!(codec.parse(frame(cap + 1).as_bytes()).is_err(), "one entry past it is a parse fault");

    let float = prose("\n**Head-float**.", &["\n**The deposit cell**"]);
    assert!(
        float.contains("`retrieve_v`, `line_numbers`, `retrieve_doc_v_span`"),
        "head-float names the read: {float}"
    );
}

/// §Links (writes) names the token that fences the `replaces` member on a
/// credential-typed `make_link`, `replaces_not_credential`. The daemon's
/// tokens are pinned end to end in `signed_ops.rs`; this pins that the
/// contract names it.
#[test]
fn doc_names_the_credential_replaces_token_under_links_writes() {
    let links = prose("\n### Links (writes)", &["\n### Links (raw reads)"]);
    assert!(
        links.contains("`replaces_not_credential`"),
        "§Links (writes) names the token that fences the member on a credential-typed make_link"
    );
}

/// The deposits' tokens: §Rejection codes carries the tokens a
/// publication's deposits answer, and §Links (writes) the `retract`
/// entry's. The daemon's answers are pinned in `publish.rs` and
/// `signed_ops.rs`; this pins that the contract names them.
#[test]
fn doc_carries_the_deposits_tokens() {
    let codes = prose("\n### Rejection codes", &["\n### The version-chain refusals"]);
    for token in ["`link_home_refused`", "`old_refused`", "`duplicate_original`", "`read_with_in_links`", "`record_in_links`", "`retract_refused`", "`read_with_refused`", "`supersede_refused`", "`claim_refused`"] {
        assert!(codes.contains(token), "§Rejection codes carries {token}");
    }
    let links = prose("\n### Links (writes)", &["\n### Links (raw reads)"]);
    assert!(links.contains("`retract_refused`"), "§Links (writes) names the retract entry's token");
}

/// The types that no publication may link are tabled, each and no other, with
/// the refusal as the board gives it. The types are the daemon's own, asked of
/// every type of the vocabulary: one that becomes a record's is missed here
/// until the table has it.
#[test]
fn doc_tables_the_types_that_no_publication_links() {
    use skep_core::auth::policy::record_sequence;
    use skep_febe::{Op, SlotArg};
    let told = prose("\n**No record comes in by a publication.**", &["\n**The race at a supersession claim.**"]);
    let table: String = told.split(" - The type is refused alone").next().expect("the table").to_string();
    let listed: std::collections::BTreeSet<&str> = table.split('`').skip(1).step_by(2).filter(|code| code.starts_with("1.1.0.1.")).collect();
    let home = a(&[1, 0, 1, 0, 1]);
    let empty = || SlotArg::Addrs(Vec::new());
    let of_types = skep_registry::vocabulary().iter().filter(|row| {
        let ty = SlotArg::Addrs(vec![row.address.clone()]);
        record_sequence(&Op::MakeLink { home: home.clone(), from: empty(), to: empty(), ty, replaces: None }).is_some()
    });
    let of_types: std::collections::BTreeSet<String> = of_types.map(|row| row.address.to_string()).collect();
    assert_eq!(listed, of_types.iter().map(String::as_str).collect(), "{table}");
    assert!(told.contains(r#"{"code":"record_in_links","disposition":"permanent","op":"publish","resp":"rejected","site":{"addr":"1.1.0.1.0.1.0.3.1","index":2}}"#), "{told}");
}

/// The private rider's token: §Rejection codes carries
/// `original_refused`, and §Links (writes) names it. The daemon's answers
/// are pinned in `publish.rs`; this pins that the contract names it.
#[test]
fn doc_carries_the_private_riders_token() {
    let codes = prose("\n### Rejection codes", &["\n### The version-chain refusals"]);
    assert!(codes.contains("`original_refused`"), "§Rejection codes carries the token");
    let links = prose("\n### Links (writes)", &["\n### Links (raw reads)"]);
    assert!(links.contains("`original_refused`"), "§Links (writes) names the rider's token");
}

/// The supersession claim's token: §Rejection codes carries
/// `supersede_refused`. The daemon's answers are pinned in `publish.rs`
/// and `nullify_class.rs`; this pins that the contract names it.
#[test]
fn doc_carries_the_supersession_claims_token() {
    let codes = prose("\n### Rejection codes", &["\n### The version-chain refusals"]);
    assert!(codes.contains("`supersede_refused`"), "§Rejection codes carries the token");
}

/// The moved head's token under `require_head`: §Rejection codes carries
/// `head_moved` as a code of its own, beside the cause of
/// `supersede_refused` that is spelled the same; the `publish` entry names
/// the member with it, and so do the destination and the table of the
/// shot's refusals. The daemon's answers are pinned in `publish.rs`; this
/// pins that the contract names both words.
#[test]
fn doc_carries_the_moved_heads_token_and_the_member_that_asks_for_it() {
    let codes = prose("\n### Rejection codes", &["\n### The version-chain refusals"]);
    assert!(codes.contains("- `head_moved`: the shot carries require_head: true"), "§Rejection codes carries the token as its own code");
    let row = op_row("publish");
    assert!(row.contains("`require_head`, optional, is a flag.") && row.contains("refused `head_moved`"), "the `publish` entry gives the member and its refusal");
    assert!(row.contains("`require_head` without `base` is `malformed`"), "and what it needs beside it");
    let shot = prose("\n### The publish shot and head-float", &["\n### Credential refusals"]);
    assert!(shot.contains("- A shot carrying `require_head: true` mints the trunk's next member or nothing."), "the destination names the member");
    assert!(shot.contains("| `head_moved` | permanent | `addr` = the trunk's head |"), "the table of the shot's refusals has its row");
}

/// THE PRICE's MEMBERS: the `publish_cost` entry lists the members a price
/// is asked with, and the list is what the codec writes.
///
/// The fullest request at each form is built with every field of the shot
/// and of the deposits named, so a field added to either fails to compile
/// here until it is given, and is then held to the list: a member the
/// written form carries and the entry leaves out turns this red, and so does
/// a member the entry lists that no request carries. `doc` is the document
/// form's alone, `account` and `mint` the mint form's.
#[test]
fn doc_lists_every_member_a_price_is_asked_with() {
    use skep_arrangement::{Base, Shot, ShotIspan, ShotStretch};
    use skep_febe::{Op, Request};
    use skep_links::{AlsoPlaces, EndArg, LinkEntry, NamedAddress, OriginalEntry, PublishDeposits, PublishTarget};

    let row = op_row("publish_cost");
    let list = row.split_once("parses it:").and_then(|(_, rest)| rest.split_once("What answers when:")).expect("the entry lists the members ahead of its answers").0;
    let listed: BTreeSet<String> = list.split('`').skip(1).step_by(2).map(str::to_string).collect();
    assert!(listed.len() > 10, "the entry's list reads as {listed:?}");

    let (doc, draft, other) = (a(&[1, 0, 1, 0, 1]), a(&[1, 0, 1, 0, 69]), a(&[1, 0, 1, 0, 70]));
    let link = |home: &Address, k: u64| a(&home.tumbler().iter().map(|c| u64::try_from(c).expect("small")).chain([0, 2, k]).collect::<Vec<_>>());
    let place = Some(VPos::content(n(4)));
    for (target, absent) in [
        (PublishTarget::Document(doc.clone()), &["account", "mint"][..]),
        (PublishTarget::Mint { account: a(&[1, 0, 1]) }, &["doc"][..]),
    ] {
        let shot = Shot {
            base: Some(Base { member: a(&[1, 0, 1, 0, 1, 2]), extent: n(3) }),
            draft: Some(draft.clone()),
            also: vec![other.clone()],
            keep_base: true,
            ispans: vec![ShotIspan { origin: draft.clone(), ispan: Ispan::new(a(&[1, 0, 1, 0, 69, 0, 1, 1]), n(2)).expect("an ispan") }],
            stretches: vec![ShotStretch { start: n(1), width: n(1), count: 1 }],
        };
        let deposits = PublishDeposits {
            claim: true,
            links: vec![LinkEntry {
                home: NamedAddress::Member,
                from: EndArg::Addrs(vec![NamedAddress::Member]),
                to: EndArg::Addrs(vec![]),
                ty: EndArg::Addrs(vec![NamedAddress::Address(a(&[1, 1, 0, 1, 0, 1, 0, 3, 13]))]),
                old: None,
            }],
            retract: vec![link(&doc, 1)],
            read_with: vec![other.clone()],
            supersede: vec![a(&[1, 0, 1, 0, 1, 1, 1])],
            originals: vec![OriginalEntry { old: link(&draft, 2), rest: vec![] }],
            require_head: true,
            base_ispans: vec![],
        };
        let also_places = vec![AlsoPlaces { draft: other.clone(), places: vec![place.clone()] }];
        let op = Op::PublishCost { target, shot, places: vec![place.clone()], also_places, deposits };
        let frame: Value = serde_json::from_slice(&JsonCodec.marshal_request(&Request { id: None, op, attest: None })).expect("the written form is JSON");
        let written: BTreeSet<String> = frame.as_object().expect("an object").keys().filter(|key| *key != "op").cloned().collect();
        let of_this_form: BTreeSet<String> = listed.iter().filter(|name| !absent.contains(&name.as_str())).cloned().collect();
        assert_eq!(written, of_this_form, "the members the codec writes, and those the `publish_cost` entry lists without {absent:?}");
    }
}

/// The kept places' token: §Rejection codes carries `kept_place_moved`.
/// The daemon's answers are pinned in `publish.rs` and skep-core's suite;
/// this pins that the contract names it.
#[test]
fn doc_carries_the_kept_places_token() {
    let codes = prose("\n### Rejection codes", &["\n### The version-chain refusals"]);
    assert!(codes.contains("`kept_place_moved`"), "§Rejection codes carries the token");
}

/// The contract states the marker put back.
///
/// The `set_arrangement` row names `merge.at` and the token of its
/// refusal; and §Rejection codes carries the token. The daemon's answers
/// are pinned in `set_arrangement.rs` and the stores' suites; this pins
/// that the contract says so.
#[test]
fn doc_states_the_marker_put_back() {
    let landing = op_row("set_arrangement");
    for token in ["`merge.at`", "`marker_not_restorable`"] {
        assert!(landing.contains(token), "the `set_arrangement` row names {token}");
    }
    let codes = prose("\n### Rejection codes", &["\n### ", "\n## "]);
    assert!(codes.contains("`marker_not_restorable`"), "§Rejection codes carries the token");
}

/// The stray places' token: §Rejection codes carries
/// `stray_place_unrecorded`. The daemon's answers are pinned in
/// `publish.rs` and the stores' suites; this pins that the contract names
/// it.
#[test]
fn doc_carries_the_stray_places_token() {
    let codes = prose("\n### Rejection codes", &["\n### The version-chain refusals"]);
    assert!(codes.contains("`stray_place_unrecorded`"), "§Rejection codes carries the token");
}

/// The staged bytes' budget, read through its constant: §The publish shot
/// and head-float states `MAX_TXN_BYTES` at the price's byte budget, in
/// bytes and in MiB, and §Rejection codes states the same figure.
#[test]
fn doc_states_the_staged_bytes_budget_through_its_constant() {
    let budget = skep_links::ReadPrice::BYTE_BUDGET;
    let shot = prose("\n### The publish shot and head-float", &["\n### Credential refusals"]);
    assert_eq!(figure_after(&shot, "`MAX_TXN_BYTES` = ") as u64, budget, "§The publish shot and head-float states the figure");
    let mib = format!("`MAX_TXN_BYTES` = {budget} ({} MiB)", budget >> 20);
    assert!(shot.contains(&mib), "§The publish shot and head-float states it in MiB, {mib:?}");
    let codes = prose("\n### Rejection codes", &["\n### The version-chain refusals"]);
    assert_eq!(figure_after(&codes, "`MAX_TXN_BYTES` = ") as u64, budget, "§Rejection codes states the figure");
}

/// The re-insert's two budgets under one code, read through their
/// constants: §Rejection codes and the publish table each state the
/// positions' budget and the units', the units' the tighter. The store's
/// messages tell the two causes apart. The daemon's answers are pinned in
/// `signed_ops.rs` and `publication_reads.rs`; this pins that the contract
/// states the figures.
#[test]
fn doc_states_the_reinserts_two_budgets_through_their_constants() {
    let positions = skep_arrangement::MAX_REINSERTED_VALUES;
    let units = skep_arrangement::MAX_REINSERTED_UNITS;
    let codes = prose("\n### Rejection codes", &["\n### The version-chain refusals"]);
    assert_eq!(figure_after(&codes, "`MAX_REINSERTED_VALUES` = "), positions, "§Rejection codes states the positions' budget");
    assert_eq!(figure_after(&codes, "`MAX_REINSERTED_UNITS` = "), units, "§Rejection codes states the units' budget");
    let shot = prose("\n### The publish shot and head-float", &["\n### Credential refusals"]);
    assert_eq!(figure_after(&shot, "`MAX_REINSERTED_VALUES` = "), positions, "the publish table states the positions' budget");
    assert_eq!(figure_after(&shot, "`MAX_REINSERTED_UNITS` = "), units, "the publish table states the units' budget");
    assert!(units < positions, "the units' budget is the tighter of the two");
    let by_positions = skep_arrangement::PublishError::TooManyValues.to_string();
    let by_units = skep_arrangement::PublishError::TooManyUnits.to_string();
    assert!(
        by_positions.contains("position budget") && by_units.contains("unit budget") && by_positions != by_units,
        "the store's message tells the two causes apart: {by_positions:?}, {by_units:?}"
    );
}

/// ONE CAUSE EACH, AND NO PRICED WAY TO A SPAN: §Rejection codes states
/// the placement's budget, `MAX_PLACED_ISPANS`, `slot_too_large`'s,
/// `MAX_SLOT_SPANS`, and a compare operand's, `MAX_COMPARE_OPERAND_BLOCKS`,
/// each figure the store's own (the list's budget is checked by
/// `doc_states_the_cap_on_an_ispan_list_and_each_write_it_refuses` below);
/// and it states the line read's price, `MAX_COMPARE_OPERAND_BLOCKS`², at
/// the figure its refusal renders. The section prices nothing in ispan-list
/// steps and names no ispan-list walk, and the document names neither
/// budget of steps. The `reinstate` row
/// states the frame's own figure, the wire's list cap, and the codec holds
/// a reinstate to it. The stores' answers are pinned in each crate's own
/// budget cells; this checks the document's figures and causes against
/// them.
#[test]
fn doc_states_one_cause_each_for_the_ispan_and_slot_refusals_and_prices_no_way_to_a_span() {
    let placed = skep_arrangement::MAX_PLACED_ISPANS;
    let spans = skep_links::MAX_SLOT_SPANS;
    let walked = skep_retrieval::MAX_COMPARE_OPERAND_BLOCKS * skep_retrieval::MAX_COMPARE_OPERAND_BLOCKS;
    let codes = prose("\n### Rejection codes", &["\n### The version-chain refusals"]);
    assert_eq!(figure_after(&codes, "`MAX_PLACED_ISPANS` = "), placed, "§Rejection codes states the placement's budget");
    let slot = format!("`slot_too_large`: a slot holds more than `MAX_SLOT_SPANS` = {spans} spans");
    assert!(codes.contains(&slot), "§Rejection codes says {slot:?}");
    assert_eq!(
        figure_after(&codes, "`MAX_COMPARE_OPERAND_BLOCKS` = "),
        skep_retrieval::MAX_COMPARE_OPERAND_BLOCKS,
        "§Rejection codes states a compare operand's budget"
    );
    assert_eq!(figure_after(&codes, "`MAX_COMPARE_OPERAND_BLOCKS`² = "), walked, "§Rejection codes states the line read's price");
    for retired in ["ispan-list steps", "ispan-list walk", "whole ispan count", "RESOLVE_STEPS", "resolution walk"] {
        assert!(!codes.contains(retired), "§Rejection codes prices no way to a span, and says {retired:?}");
    }
    let whole = wire_md();
    for retired in ["MAX_COPY_RESOLVE_STEPS", "MAX_SLOT_RESOLVE_STEPS"] {
        assert!(!whole.contains(retired), "wire.md names {retired}, a budget no store charges");
    }
    // The codec holds a reinstate's frame at the figure its row states:
    // that many ispans parse, one more is a parse fault.
    let reinstate = |ispans: usize| {
        let ispan = r#"{"i_start":"1.0.1.0.64.0.1.4","origin":"1.0.1.0.64","width":"1"}"#;
        format!(r#"{{"as_of":7,"at":{{"ordinal":"1","subspace":"1"}},"doc":"1.0.1.0.64","op":"reinstate","ispans":[{}]}}"#, vec![ispan; ispans].join(","))
    };
    assert!(spans < placed, "the wire's list cap stands inside the placement budget");
    assert!(JsonCodec.parse(reinstate(spans).as_bytes()).is_ok(), "a reinstate of the list cap's ispans is admitted");
    let past = JsonCodec.parse(reinstate(spans + 1).as_bytes()).expect_err("one ispan past it is a parse fault");
    assert!(past.to_string().contains(&format!("past the {spans}-element wire cap")), "the parse names the list cap: {past}");
    let figure = format!("{} ispans", grouped(spans));
    assert!(op_row("reinstate").contains(&figure), "the `reinstate` row states the frame's figure, {figure:?}");
    // The stores' own messages carry the one cause, and its figure.
    let ispans = skep_arrangement::CopyError::TooManyIspans.to_string();
    let slot = skep_links::MakeLinkError::SlotTooLarge.to_string();
    assert!(ispans.contains("ispan budget") && !ispans.contains("step"), "the copy's message names the ispan budget alone: {ispans:?}");
    assert!(slot.contains(&format!("more than {spans} spans")) && !slot.contains("step"), "the slot's message names the span budget alone: {slot:?}");
    // The line read's refusal renders the figure the section states.
    let lines = skep_retrieval::LinesError::TooManyItems.to_string();
    assert!(lines.contains(&walked.to_string()), "the line read's message renders {walked}: {lines:?}");
}

/// `n` in decimal with its thousands grouped by commas, as the document's
/// prose writes a count.
fn grouped(n: usize) -> String {
    let digits = n.to_string();
    let head = digits.len() % 3;
    let mut groups: Vec<&str> = Vec::new();
    if head > 0 {
        groups.push(&digits[..head]);
    }
    let mut at = head;
    while at < digits.len() {
        groups.push(&digits[at..at + 3]);
        at += 3;
    }
    groups.join(",")
}

/// THE CAP ON An ISPAN LIST, AND EACH WRITE IT REFUSES: §Rejection codes
/// states `too_many_ispans`' second budget, `MAX_LIST_ISPANS`, at the
/// store's own figure; §Arrangement states the cap once, at the same
/// figure, and each of its seven writes names the refusal in its own row;
/// the publish table carries it beside the placement's row; and
/// `make_link`'s row states the seat's figure. The store's lowering agrees
/// with what §Rejection codes says the rejection carries: the list's names
/// its document and states the count and the cap, the placement's carries
/// neither. The daemon's answer is pinned in `edit.rs`; this pins that the
/// contract says so.
#[test]
fn doc_states_the_cap_on_an_ispan_list_and_each_write_it_refuses() {
    use skep_febe::Lower;
    let cap = skep_arrangement::MAX_LIST_ISPANS;
    let codes = prose("\n### Rejection codes", &["\n### The version-chain refusals"]);
    assert_eq!(figure_after(&codes, "`MAX_LIST_ISPANS` = "), cap, "§Rejection codes states the list's budget");
    let arrangement = prose("\n### Arrangement (document editing)", &["\n**`insert`** —"]);
    let stated = format!("{} ispans (`MAX_LIST_ISPANS`)", grouped(cap));
    assert!(arrangement.contains(&stated), "§Arrangement states the cap, {stated:?}");
    for op in ["insert", "delete", "copy", "reinstate", "rearrange", "edit", "set_arrangement"] {
        let row = op_row(op);
        assert!(row.contains("`too_many_ispans`"), "the `{op}` row names the list cap's refusal: {row}");
    }
    let table = prose("\n### The publish shot and head-float", &["\n### Credential refusals"]);
    assert_eq!(figure_after(&table, "`MAX_LIST_ISPANS` = "), cap, "the publish table states the list's budget");
    let seat = format!("longer than {} ispans (`MAX_LIST_ISPANS`)", grouped(cap));
    assert!(op_row("make_link").contains(&seat), "the `make_link` row states the seat's figure, {seat:?}");
    // What the store's refusal lowers to is what the section says it
    // carries.
    let doc = a(&[1, 0, 1, 0, 64]);
    let (code, site, detail) = skep_arrangement::InsertError::ListTooLong { doc: doc.clone(), ispans: cap + 1 }.lower_with_detail();
    assert_eq!((code, code.disposition()), (RejectCode::TooManyIspans, Disposition::Permanent));
    assert_eq!(site.and_then(|site| site.addr), Some(doc), "the list's rejection names its document");
    let detail = detail.expect("the list's rejection carries a detail");
    assert!(detail.contains(&format!("{} ispans long", cap + 1)) && detail.contains(&format!("the cap of {cap} ispans")), "its detail states the count and the cap: {detail:?}");
    assert_eq!(skep_arrangement::CopyError::TooManyIspans.lower_with_detail(), (RejectCode::TooManyIspans, None, None), "the placement's names no site and carries no detail");
}

/// The shot's caps, and its change form's example. The `publish` entry
/// states the stretch list's cap and the ispans' cap, each read through
/// its constant; `set_arrangement`'s row states the ispans one frame
/// places; and the example that names its stretches parses to a shot of
/// one stretch, which the store's own rule admits. The daemon's behaviour
/// is pinned in `publish.rs` and `signed_ops.rs`.
#[test]
fn doc_states_the_shots_caps_and_its_change_example() {
    let row = op_row("publish");
    let list = format!("at most {} entries", grouped(skep_links::MAX_SLOT_SPANS));
    assert!(row.contains(&list), "the `publish` entry states the stretch list's cap, {list:?}");
    let placed = format!("{} ispans", grouped(skep_arrangement::MAX_PLACED_ISPANS));
    assert!(row.contains(&placed), "the `publish` entry states the ispans' cap, {placed:?}");
    assert!(op_row("set_arrangement").contains(&placed), "the `set_arrangement` row states the ispans one frame places, {placed:?}");
    // The request example that names its stretches is a frame the codec
    // parses to a shot of one stretch, which the store's own rule admits.
    let example = blocks().into_iter().find(|(kind, name, body)| kind == "request" && name == "publish" && body.contains("\"stretches\"")).expect("the example of a shot naming its change").2;
    let parsed = JsonCodec.parse(example.as_bytes()).expect("the example parses");
    let skep_febe::Op::Publish { shot, .. } = &parsed.op else { panic!("{parsed:?}") };
    assert_eq!((shot.stretches.len(), shot.ispans.len(), shot.stretch_fault()), (1, 1, None));
}

/// THE PRICE READ's example, at the daemon's budgets. The `publish_cost`
/// entry's example is a price a client admits by the entry's rule, its
/// five budgets the daemon's own, its units a unit a re-inserted ispan,
/// and its re-window and fence the budget paragraph's worked figure: a
/// draft's ispans and the pieces placed. The daemon's answers are pinned
/// in `publication_reads.rs`; this pins that the contract's figures agree.
#[test]
fn doc_states_the_price_reads_example_at_the_daemons_budgets() {
    let example = blocks().into_iter().find(|(kind, name, _)| kind == "response" && name == "publish_cost").map(|(_, _, body)| body).expect("the entry's example");
    let example: serde_json::Value = serde_json::from_str(&example).expect("the example is JSON");
    let figure = |member: &str| example[member].as_u64().unwrap_or_else(|| panic!("`{member}` an integer: {example}"));
    assert_eq!(
        (figure("read_budget"), figure("entry_budget"), figure("byte_budget")),
        (skep_links::ReadPrice::BUDGET as u64, skep_links::ReadPrice::ENTRY_BUDGET as u64, skep_links::ReadPrice::BYTE_BUDGET),
        "the example's budgets are the daemon's"
    );
    assert_eq!(
        (figure("unit_budget"), figure("position_budget")),
        (skep_arrangement::MAX_REINSERTED_UNITS as u64, skep_arrangement::MAX_REINSERTED_VALUES as u64),
        "and the two the store holds a re-insert to are its own"
    );
    let reads = figure("homes") * figure("entries") + figure("rewindow") + figure("fence") + figure("by_reference");
    assert!(reads <= figure("read_budget") && figure("homes") * figure("entries") <= figure("entry_budget") && figure("staged_bytes") <= figure("byte_budget"), "the example is a price a client admits: {reads} reads");
    assert!(figure("units") <= figure("unit_budget"), "its units among them");
    assert_eq!(figure("units"), figure("fence"), "the example's units: a unit a re-inserted ispan");
    let shot = prose("\n### The publish shot and head-float", &["\n### Credential refusals"]);
    assert_eq!((figure("rewindow"), figure("fence"), figure("by_reference")), (150_261, 1_613, 4_167 - 1_613), "the example's re-window and fence are the budget paragraph's worked figure, the draft's other ispans placed by reference");
    let worked = format!(
        "{} placed pieces in a draft of {} ispans, at {} steps and {} fence stabs",
        grouped(figure("fence") as usize),
        grouped((figure("fence") + figure("by_reference")) as usize),
        grouped(figure("rewindow") as usize),
        grouped(figure("fence") as usize)
    );
    assert!(shot.contains(&worked), "§The publish shot and head-float works the example's figures, {worked:?}");
}

/// THE EMPTY BODY AND THE STORED SLOT ROW: the `create_new_document`,
/// `fork` and `version` entries state the EMPTY body's form, `be32(0)`;
/// §Links (writes) states `nullify`'s and `assert_sup`'s class constants,
/// read here from the store's reserved addresses, and the EMPTY slot row.
/// The daemon's bytes are pinned in `signed_ops.rs` and `feed_class.rs`;
/// this pins that the contract says so.
#[test]
fn doc_states_the_empty_body_and_the_stored_slot_row() {
    for op in ["create_new_document", "fork"] {
        assert!(op_row(op).contains("`be32(0)`"), "the `{op}` entry states its EMPTY body's form");
    }
    assert!(op_row("version").contains("`be32(0)`"), "the `version` row states its EMPTY body's form");
    let links = prose("\n### Links (writes)", &["\n### Links (raw reads)"]);
    let reserved = skep_links::ReservedAddrs::format();
    for form in [
        format!("`{}`", reserved.retraction),
        format!("`{}`", reserved.supersedes),
        "`0x03 ‖ be64(0)`".to_string(),
    ] {
        assert!(links.contains(&form), "§Links (writes) states {form}");
    }
}

/// THE MEDIA CELL AND ITS DOOR: §Media states the cell's schema row by row,
/// its canonical formula, the kind's address and the designation, each read
/// through its constant in `skep_cell`, the vector set by path, and
/// the door's table rows for `published_target`, `unbound_cell` and
/// `unknown_cell_schema`. The vector set the section names pins the same
/// kind and designation, and the cell's cap. The daemon's answers are
/// pinned end to end in `media.rs`; this pins that the contract says so.
#[test]
fn doc_states_the_media_cell_and_its_door() {
    let media = prose("\n### Media — the reference cell and its door", &["\n### Links (writes)"]);
    for form in [
        "| `type` | string |".to_string(),
        "| `hash` | string |".to_string(),
        "| `size` | number |".to_string(),
        "`b == encode(parse(b))`".to_string(),
        format!("`{}`", skep_cell::DESIGNATION),
        format!("`{}`", skep_cell::KIND),
        "crates/skepd/tests/it/fixtures/media/cells.json".to_string(),
        "| `published_target` | `insert` | permanent |".to_string(),
        "| `credential_refused`, `detail` `unbound_cell` |".to_string(),
        "| `credential_refused`, `detail` `unknown_cell_schema` |".to_string(),
    ] {
        assert!(media.contains(&form), "§Media states {form:?}");
    }
    let fixture: Value = serde_json::from_str(
        &std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/it/fixtures/media/cells.json"),
        )
        .expect("the vector set the section names exists"),
    )
    .expect("the vector set is JSON");
    assert_eq!(fixture["kind"].as_str(), Some(skep_cell::KIND));
    assert_eq!(fixture["designation"].as_str(), Some(skep_cell::DESIGNATION));
    assert_eq!(fixture["cap"].as_u64(), Some(1024));
}

/// THE BLIND CELL AND THE FETCH: §Media states the blind document's cell —
/// its `commitment` row, its kind's address and its vector set by path —
/// and the fetch's forms: its path under both methods, `403` for
/// `withheld`, the six 404 refusals and `fetch_busy` with their statuses,
/// the content type, the two inert headers, and the fetch pool read through
/// `MAX_CONCURRENT_FETCHES`; and §HTTP status codes carries the seven. The
/// daemon's answers are pinned end to end in `blob_fetch.rs`; this pins
/// that the contract says so, and that the blind vector set the section
/// names pins the same kind and the cell's cap.
#[test]
fn doc_states_the_blind_cell_and_the_fetch() {
    let media = prose("\n### Media — the reference cell and its door", &["\n### Links (writes)"]);
    for form in [
        "| `commitment` | string |",
        "`1.1.0.1.0.1.0.3.88`",
        "crates/skepd/tests/it/fixtures/media/blind-cells.json",
        "`GET /blob?i=<address>`",
        "`HEAD /blob?i=<address>`",
        "`403` for `withheld`",
        "`404 no_value`",
        "`404 not_a_cell`",
        "`404 unknown_cell_schema`",
        "`404 blind_cell`",
        "`404 blob_missing`",
        "`404 blob_damaged`",
        "`503 fetch_busy`",
        "`Content-Type: application/octet-stream`",
        "`X-Content-Type-Options: nosniff`",
        "`Content-Security-Policy: sandbox`",
    ] {
        assert!(media.contains(form), "§Media states {form:?}");
    }
    assert_eq!(
        figure_after(&media, "the fetch pool: "),
        skep_media::limits::MAX_CONCURRENT_FETCHES,
        "§Media's pins state the fetch pool"
    );
    let fixture: Value = serde_json::from_str(
        &std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/it/fixtures/media/blind-cells.json"),
        )
        .expect("the blind vector set the section names exists"),
    )
    .expect("the blind vector set is JSON");
    assert_eq!(fixture["kind"].as_str(), Some("1.1.0.1.0.1.0.3.88"));
    assert_eq!(fixture["cap"].as_u64(), Some(1024));
    let statuses = prose("\n### HTTP status codes", &["\n### Determinism"]);
    for name in [
        "no_value",
        "not_a_cell",
        "unknown_cell_schema",
        "blind_cell",
        "blob_missing",
        "blob_damaged",
        "fetch_busy",
    ] {
        assert!(statuses.contains(&format!("`{name}`")), "§HTTP status codes lists {name}");
    }
}

/// §Registry's rows table agrees with `skep_registry::rows()` row for row,
/// in order and none short or over: a Deposits cell opens `on ` exactly
/// where the code's row carries deposits and `NONE on ` where it does not,
/// each registration row is `named` as the vocabulary names it, and the
/// parent rows are the code's two. The deposit class's members are the
/// door's set, in its order. The bodies' table has a row for each body the
/// code parses, typed as its row, and no other. The section holds the two
/// examples, the request's signature frame, the three vector paths, each
/// body cap read from its constant, the registry sequence's seven token
/// rows and its refusal example. The audit paragraph names each
/// registration member at its own address, and no parent's, kind's or
/// vouch's. The vector sets pin the code's caps and hold the two examples
/// as admitted bodies.
#[test]
fn doc_states_the_registry_rows_the_bodies_and_the_refusals() {
    let head = "\n### Registry — the rows, the bodies and the record grade";
    let registry = prose(head, &["\n### Links (writes)"]);
    // The section as written, line by line, for its tables.
    let text = wire_md();
    let raw = text.split(head).nth(1).expect("the section's head stands");
    let raw = raw.split("\n### Links (writes)").next().expect("the section's end");

    // THE TABLE, ROW FOR ROW AGAINST THE CODE: every line of the table the
    // section opens with, in order, is a row of `skep_registry::rows()`.
    let table: Vec<Vec<&str>> = raw
        .split("| Address | Row | Deposits |")
        .nth(1)
        .expect("the rows' table")
        .lines()
        .skip(2)
        .take_while(|line| line.starts_with('|'))
        .map(|line| line.trim_matches('|').split(" | ").map(str::trim).collect())
        .collect();
    let rows = skep_registry::rows();
    assert_eq!(table.len(), rows.len(), "the table holds a line a row, none short and none over");
    for (line, row) in table.iter().zip(rows) {
        let [address, what, deposits] = line.as_slice() else { panic!("three cells: {line:?}") };
        assert_eq!(*address, format!("`{}`", row.address), "the table's order is the code's");
        assert_eq!(
            deposits.starts_with("on "),
            row.carries_deposits(),
            "{address}: the Deposits cell {deposits:?}"
        );
        assert_eq!(deposits.starts_with("NONE on "), !row.carries_deposits(), "{address}");
        if row.of.kind() == skep_registry::Kind::Registration {
            let name = skep_registry::definition_at(&row.address).expect("a named row").name;
            assert!(what.contains(&format!("named `{name}`")), "{address}: {what:?} names {name}");
        }
    }
    let parents: Vec<&str> =
        table.iter().filter(|line| line[1].contains("a PARENT ROW")).map(|line| line[0]).collect();
    assert_eq!(parents, ["`1.1.0.1.0.1.0.3.54.1`", "`1.1.0.1.0.1.0.3.54.2`"], "the parent rows");

    // THE DEPOSIT CLASS's MEMBERS, as the door's own set spells them.
    let members = registry
        .split("**The deposit class's members.**")
        .nth(1)
        .and_then(|rest| rest.split("**The bodies.**").next())
        .expect("the members' sentence");
    let spelled: Vec<&str> = members
        .split('`')
        .filter(|token| token.starts_with("1.1.0.1.0.1.0.3."))
        .collect();
    let door: Vec<String> =
        skep_arrangement::deposit_class_types().iter().map(|ty| ty.to_string()).collect();
    assert_eq!(spelled, door, "the section's members are the door's set, in its order");

    // THE BODIES' TABLE: a row for every body the code parses, its `type`
    // the string its registry row holds.
    let mut parsed = vec!["binding", "endpoint"];
    parsed.extend(
        skep_registry::RegistrationKind::ALL.iter().map(|k| k.row().type_value.expect("a type")),
    );
    parsed.push(skep_registry::ALLOW_LINE_TYPE);
    for ty in &parsed {
        assert!(registry.contains(&format!("| `\"{ty}\"` |")), "the bodies' table has a row typed {ty}");
    }
    let bodies_rows = raw
        .split("| row | `type` | members, in order |")
        .nth(1)
        .expect("the bodies' table")
        .lines()
        .skip(2)
        .take_while(|line| line.starts_with('|'))
        .count();
    assert_eq!(bodies_rows, parsed.len(), "a row a parsed body, and no other");

    for form in [
        r#"{"type":"binding","prefix":"1.5"}"#,
        r#"{"type":"endpoint","origins":["https://acme.example","https://acme.example.net","http://<acme's onion host>.onion"]}"#,
        r#"framed("skep-registration-v1", [door, fresh, shape, node, board])"#,
        "crates/skep-registry/tests/vectors/records.json",
        "`registration.json`",
        "crates/skep-registry/tests/vectors/policy.json",
        "| `claim_first` | permanent |",
        "| `signed_session_required` | permanent |",
        "| `not_doc_one` | permanent |",
        "| `registry_form` | permanent |",
        "| `malformed_record:<cause>` | permanent |",
        "| `attestation_required` | reorder |",
        "| `attestation_invalid:<cause>` | the cause's |",
        r#"{"code":"registry_refused","detail":"registry_form","disposition":"permanent","op":"make_link","resp":"rejected"}"#,
    ] {
        assert!(registry.contains(form), "§Registry holds {form:?}");
    }
    // THE BODY CAP per kind, each figure read from its constant.
    for cap in [
        format!(
            "a registration request of either kind: {} bytes",
            grouped(skep_registry::MAX_REGISTRATION_REQUEST_BYTES)
        ),
        format!("every other body: {} bytes", grouped(skep_registry::MAX_REGISTRY_RECORD_BYTES)),
    ] {
        assert!(registry.contains(&cap), "§Registry states the cap {cap:?}");
    }
    // THE AUDIT MEMBERS: each registration row the section names as a
    // member is a request row, an answer row or the approval — never a
    // parent's or the kind's address, and never the vouch's.
    let audit = registry
        .split("**The audit-view refusal")
        .nth(1)
        .expect("the audit paragraph");
    for member in ["…3.54.1.1", "…3.54.1.2", "…3.54.2.1", "…3.54.2.2", "…3.54.2.3", "…3.54.4"] {
        assert!(audit.contains(&format!("`{member}`")), "the audit paragraph names {member}");
    }
    for no_member in ["`…3.54`", "`…3.54.1`", "`…3.54.2`", "`…3.54.3`"] {
        assert!(!audit.contains(no_member), "the audit paragraph names no member at {no_member}");
    }

    let fixture = |name: &str| -> Value {
        serde_json::from_str(
            &std::fs::read_to_string(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../skep-registry/tests/vectors")
                    .join(name),
            )
            .unwrap_or_else(|e| panic!("the vector set {name} the section names exists: {e}")),
        )
        .expect("the vector set is JSON")
    };
    let records = fixture("records.json");
    assert_eq!(records["cap"].as_u64(), Some(skep_registry::MAX_REGISTRY_RECORD_BYTES as u64));
    let registration = fixture("registration.json");
    for kind in skep_registry::RegistrationKind::ALL {
        let ty = kind.row().type_value.expect("a type");
        assert_eq!(registration["caps"][ty].as_u64(), Some(kind.cap() as u64), "{ty}: its cap");
    }
    assert!(fixture("policy.json")["vectors"].as_array().is_some_and(|v| !v.is_empty()));
    let vectors = records["vectors"].as_array().expect("vectors");
    for example in [
        r#"{"type":"binding","prefix":"1.5"}"#,
        r#"{"type":"endpoint","origins":["https://acme.example","https://acme.example.net","http://<acme's onion host>.onion"]}"#,
    ] {
        assert!(
            vectors.iter().any(|v| v["bytes"].as_str() == Some(example) && v["parse"] == "ok"),
            "the section's example is an admitted vector: {example}"
        );
    }
}

/// THE UPLOAD: §Media states the upload family's five method and path
/// pairs, the `Upload-Id` header, the twelve rows of the family's refusals
/// with their statuses, the deposit read's answer, the door's
/// `lease_lapsed` row, the partial's name and the vector set by path. Its
/// pins state the per-file cap, the upload pool, the fsync grain and the
/// identifier's bits, each read through its constant, and the two worker
/// counts, read through theirs. §Endpoints lists the family, §Transport the
/// family's cap read through its constant, and §HTTP status codes the
/// eleven names. The vector set the section names pins the same constants.
#[test]
fn doc_states_the_upload_its_pins_and_its_refusals() {
    let media = prose("\n### Media — the reference cell and its door", &["\n### Links (writes)"]);
    for form in [
        "`POST /blob/upload?length=<N>`",
        "`PATCH /blob/upload/<id>?offset=<K>`",
        "`GET /blob/upload/<id>`",
        "`DELETE /blob/upload/<id>`",
        "`GET /blob/upload`",
        "`Upload-Id`",
        "| 400 | `malformed_blob` |",
        "| 403 | `upload_refused` |",
        "| 404 | `no_upload` |",
        "| 409 | `upload_held` |",
        "| 409 | `upload_offset` |",
        "| 400 | `upload_length` |",
        "| 413 | `payload_too_large` |",
        "| 507 | `deposit_refused` |",
        "| 500 | `blob_io` |",
        "| 503 | `index_rebuilding` |",
        "| 503 | `index_failed` |",
        "| 503 | `upload_busy` |",
        "{\"base\":<bytes>,\"deposits\":[…],\"limits\":null,\"pending\":<bytes>,\"per_account\":<bytes>,\"uploads\":[…]}",
        "`credential_refused`, `detail` `lease_lapsed`",
        "`.upload-<identifier>`",
        "crates/skepd/tests/it/fixtures/media/uploads.json",
    ] {
        assert!(media.contains(form), "§Media states {form:?}");
    }
    for (pin, figure) in [
        ("the per-file cap: ", (skep_media::limits::MAX_BLOB_BYTES >> 20) as usize),
        ("the upload pool: ", skep_media::limits::MAX_CONCURRENT_UPLOADS),
        ("the partial's fsync grain: ", (skep_blobs::SYNC_GRAIN >> 20) as usize),
        ("the identifier: ", skep_blobs::IDENTIFIER_BYTES * 8),
    ] {
        assert_eq!(figure_after(&media, pin), figure, "§Media's pins state {pin:?}");
    }
    // The two worker counts the pool is counted into, read THROUGH the
    // constants, so the pins move with them.
    for pin in [
        format!("`MIN_WORKERS`, {}", skepd::MIN_WORKERS),
        format!("`DEFAULT_WORKERS`, {}", skepd::DEFAULT_WORKERS),
    ] {
        assert!(media.contains(&pin), "§Media says {pin:?}");
    }
    let endpoints = prose("\n### Endpoints", &["\n### Transport"]);
    assert!(endpoints.contains("`POST /blob/upload`"), "§Endpoints lists the family");
    assert!(
        endpoints.contains("`PATCH /blob/upload/<id>`"),
        "§Endpoints lists the family's resume"
    );
    let transport = prose("\n### Transport", &["\n### Identity"]);
    let cap = format!("**{} MiB** on the blob upload", skep_media::limits::MAX_BLOB_BYTES >> 20);
    assert!(transport.contains(&cap), "§Transport names the family's cap, {cap:?}");
    let statuses = prose("\n### HTTP status codes", &["\n### Determinism"]);
    for name in [
        "malformed_blob",
        "upload_refused",
        "no_upload",
        "upload_held",
        "upload_offset",
        "upload_length",
        "deposit_refused",
        "blob_io",
        "index_rebuilding",
        "index_failed",
        "upload_busy",
    ] {
        assert!(statuses.contains(&format!("`{name}`")), "§HTTP status codes lists {name}");
    }
    let fixture: Value = serde_json::from_str(
        &std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/it/fixtures/media/uploads.json"),
        )
        .expect("the vector set the section names exists"),
    )
    .expect("the vector set is JSON");
    assert_eq!(fixture["pins"]["per_file_cap"].as_u64(), Some(skep_media::limits::MAX_BLOB_BYTES));
    assert_eq!(fixture["pins"]["lease_interval_ms"].as_u64(), Some(7 * 24 * 3600 * 1000));
    assert_eq!(fixture["pins"]["lease_horizon_ms"].as_u64(), Some(30 * 24 * 3600 * 1000));
    assert_eq!(fixture["pins"]["upload_pool"].as_u64(), Some(skep_media::limits::MAX_CONCURRENT_UPLOADS as u64));
    assert_eq!(fixture["pins"]["min_workers"].as_u64(), Some(skepd::MIN_WORKERS as u64));
    assert_eq!(fixture["pins"]["default_workers"].as_u64(), Some(skepd::DEFAULT_WORKERS as u64));
    assert_eq!(fixture["refusals"]["deposit_refused"].as_u64(), Some(507));
    assert_eq!(fixture["refusals"]["index_rebuilding"].as_u64(), Some(503));
    assert_eq!(fixture["refusals"]["index_failed"].as_u64(), Some(503));
    assert_eq!(fixture["refusals"]["upload_busy"].as_u64(), Some(503));
}

/// THE WALK BEHIND THE LISTENER: §HTTP status codes carries
/// `feed_rebuilding` at 503, its row naming the file whose loss leaves the
/// positions uncovered (`commits.log`), the stream it leaves untouched
/// (`/events`) and the refusal whose retry it shares (`history_busy`). The
/// daemon's answers are pinned end to end in `feed_walk.rs`; this pins that
/// the contract says so.
#[test]
fn doc_states_the_feed_walk_behind_the_listener_and_its_token() {
    let statuses = prose("\n### HTTP status codes", &["\n### Determinism"]);
    assert!(
        statuses.contains("| 503 | `feed_rebuilding` |"),
        "§HTTP status codes carries the token at 503"
    );
    let row = statuses
        .split("| 503 | `feed_rebuilding` |")
        .nth(1)
        .and_then(|rest| rest.split(" | | ").next())
        .expect("the row's cell");
    for form in ["`commits.log`", "`/events`", "`history_busy`"] {
        assert!(row.contains(form), "the row names {form}: {row}");
    }
}

/// THE WRITE PERMIT POOL: §HTTP status codes carries the token at 503;
/// and §Media's pins state `MIN_WORKERS` and `DEFAULT_WORKERS`, each read
/// through its constant.
/// The vector set pins the same two, and its note counts the write and the
/// landing pool
/// into the minimum. The write pool's figure in §The model is read back in
/// the pools' sum, by
/// `doc_states_the_pools_widths_and_the_root_routes_row`.
/// The daemon's answers are pinned end to end in `write_pool.rs`; this
/// pins that the contract says so.
#[test]
fn doc_states_the_write_permit_pool_and_its_token() {
    let statuses = prose("\n### HTTP status codes", &["\n### Determinism"]);
    assert!(
        statuses.contains("| 503 | `write_busy` |"),
        "§HTTP status codes carries the token at 503"
    );
    let media = prose("\n### Media — the reference cell and its door", &["\n### Links (writes)"]);
    for pin in [
        format!("`MIN_WORKERS`, {}", skepd::MIN_WORKERS),
        format!("`DEFAULT_WORKERS`, {}", skepd::DEFAULT_WORKERS),
    ] {
        assert!(media.contains(&pin), "§Media's pins say {pin:?}");
    }
    let fixture: Value = serde_json::from_str(
        &std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/it/fixtures/media/uploads.json"),
        )
        .expect("the vector set exists"),
    )
    .expect("the vector set is JSON");
    assert_eq!(fixture["pins"]["min_workers"].as_u64(), Some(skepd::MIN_WORKERS as u64));
    assert_eq!(fixture["pins"]["default_workers"].as_u64(), Some(skepd::DEFAULT_WORKERS as u64));
    assert!(
        fixture["note"].as_str().is_some_and(|note| note.contains("fetch, write and landing pools")),
        "the set's note counts the write and the landing pool into the minimum"
    );
}

/// Checks that §Landings names every fault, every figure with its limit, the
/// bytes counted for the signature and the pool's one place, and that its
/// request is one the daemon parses.
#[test]
fn doc_states_the_word_on_a_landing_its_refusals_and_its_limits() {
    use skep_core::auth::policy::{landing_price, LANDING_SIGNATURE_BYTES};
    use skep_core::codec::DaemonOp;
    let text = prose("\n### Landings", &["\n## Reading history"]);
    for fault in skep_engine::landing::Fault::ALL {
        assert!(text.contains(&format!("`{}`", fault.token())), "§Landings names {fault:?}");
    }
    assert!(text.contains(&format!("and {LANDING_SIGNATURE_BYTES} for the signature")), "{LANDING_SIGNATURE_BYTES}");
    let request = text.split("```json ").nth(1).and_then(|rest| rest.split(" ```").next()).expect("an example");
    let Ok(DaemonOp::LandPreview { landing }) = JsonCodec.parse_daemon(request.as_bytes()) else {
        panic!("§Landings' request does not parse: {request}")
    };
    // Every figure of the whole, at the limit that the daemon holds it to.
    let engine = skep_engine::Engine::open(skep_engine::KernelConfig {
        durability: skep_engine::Durability::InMemory,
        checkpoint: skep_engine::CheckpointPolicy::Manual,
        salt: skep_engine::SaltSource::Seeded(1),
    })
    .expect("a board in memory");
    let world = engine.kernel().snapshot();
    let price = landing_price(world.world(), &landing, PrincipalId(1), request.len());
    assert_eq!(price.len(), 8, "nothing of a part alone is passed: {price:?}");
    for figure in price {
        let counted = if figure.reckoned { "reckoned: " } else { "" };
        assert!(text.contains(&format!("| `{}` | {} | {counted}", figure.figure, figure.limit)), "{figure:?}");
    }
    let most = 4096;
    // What it leaves to whoever sends one is said, and no more that it takes no
    // new file.
    for said in [
        "**A new file is public for good**", "**To take a file out**", "**What this board does not look at",
        "`{\"document\": n}`", "whether the project is private", "a next version of a standing file that is sent whole",
        "`allow_older_seal`, optional", "- `newer_seal`:", "`unknown field 'allow_older_seal'`",
    ] {
        assert!(text.contains(said), "§Landings says {said:?}");
    }
    assert!(!text.contains("`new_file`"));
    for figure in ["stretches", "end_spans"] {
        assert!(text.contains(&format!("| `{figure}` | {most} |")), "{figure}");
    }
    let model = prose("\n## The model", &["\n### Endpoints"]);
    assert_eq!(figure_after(&model, "`MAX_CONCURRENT_LANDING_PREVIEWS` ("), 1);
}

/// Checks that §Landings gives the write as the question's frame under its own
/// name with an `attest`, the answer as the daemon spells it, and the bytes
/// that open each thing which is signed.
#[test]
fn doc_states_the_write_of_a_landing_and_what_is_signed() {
    use skep_core::codec::DaemonOp;
    let text = prose("\n**`land`** — THE LANDING WRITTEN", &["\n## Reading history"]);
    let question = prose("\n### Landings", &["\n**`land`** — THE LANDING WRITTEN"]);
    let request = question.split("```json ").nth(1).and_then(|rest| rest.split(" ```").next()).expect("an example");
    let Ok(DaemonOp::LandPreview { landing: asked }) = JsonCodec.parse_daemon(request.as_bytes()) else { panic!("the question") };
    let mut frame: Value = serde_json::from_str(request).expect("JSON");
    frame["op"] = Value::String("land".into());
    frame["id"] = Value::String("once".into());
    let row = skep_identity::SigAlgRow::of_tag(skep_signature::TAG_MLDSA65_ED25519).expect("tag 1");
    frame["attest"] = serde_json::json!({"alg": row.token, "sig": "00".repeat(row.sig_len())});
    let Ok(DaemonOp::Land { landing, id, presented }) = JsonCodec.parse_daemon(frame.to_string().as_bytes()) else { panic!("the write") };
    assert_eq!(landing, asked, "one request under two names");
    assert!(id.is_some() && presented.is_some());
    // What is signed of it, composed from the request by the text's own rules.
    let tree = frame["tree"].as_str().expect("the project");
    let parts = frame["parts"].as_array().expect("the parts");
    let staged = |_: &str, first: u64, width: u64| -> Vec<Vec<u8>> {
        b"landed"[first as usize - 1..][..width as usize].iter().map(|b| vec![*b]).collect()
    };
    let body = crate::landing::signed::body_of_request(tree, parts, &[], &staged);
    let body: String = body.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let shown = text.split("```text ").nth(1).and_then(|rest| rest.split(" ```").next()).expect("the body").replace(' ', "");
    assert_eq!(shown, body, "the example's body");
    // The second example, with a new file ahead of the record and one file
    // that the new state no longer names.
    let other = text.split("A landing that brings in one file and takes one out").nth(1).expect("the second example");
    let request = other.split("```json ").nth(1).and_then(|rest| rest.split(" ```").next()).expect("its request");
    let Ok(DaemonOp::LandPreview { landing }) = JsonCodec.parse_daemon(request.as_bytes()) else { panic!("its request parses") };
    assert!(matches!(&landing.parts[0], skep_engine::landing::Part::NewFile(Some(shot)) if shot.ispans.len() == 1));
    let parts: Value = serde_json::from_str(request).expect("JSON");
    let body = crate::landing::signed::body_of_request(tree, parts["parts"].as_array().expect("the parts"), &[], &staged);
    let body: String = body.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let shown = other.split("```text ").nth(1).and_then(|rest| rest.split(" ```").next()).expect("its body").replace(' ', "");
    assert_eq!(shown, body, "the second example's body");
    // Its answer.
    let answer = text.split("```json ").nth(1).and_then(|rest| rest.split(" ```").next()).expect("an answer");
    let answer: Value = serde_json::from_str(answer).expect("JSON");
    let said = JsonCodec.marshal(&Response::AckAddr { addr: a(&[1, 0, 1, 0, 64, 0, 2, 4]), at: Seq(52), committed: true, head_moved: None });
    assert_eq!(answer, serde_json::from_slice::<Value>(&said).expect("JSON"));
    for term in [
        "attestation_required", "attestation_invalid:signature", "attestation_invalid:board_unavailable",
        "attestation_invalid:malformed", "attestation_invalid:not_enrolled_at_position", "write_busy", "landing_moved",
        "durability", "poisoned", "NOT DETERMINABLE HERE",
        "`0x01 ‖ be64(number)`", "`0x02 ‖ be64(number)`", "`0x03 ‖ be32(len) ‖ the file's address`",
        "`0x04 ‖ its home ‖ be64(number)`", "`0x05 ‖ be64(document) ‖ be64(ordinal) ‖ be64(width)`",
    ] {
        assert!(text.contains(term), "§Landings says {term:?} of the write");
    }
    let checked = prose("\n**The two attestation codes**", &["\n**The entry frame's rows**"]);
    assert!(checked.contains("a `land` (§Landings), the twelfth kind that is signed"));
}

/// Checks the figures §Transport states for the largest answer.
///
/// §Transport gives the largest answer a client must accept by route —
/// the blob fetch's per-file cap, a change feed page's byte budget, and a
/// frame answer's delivery, span and pair budgets. Each is read through its
/// constant, and the page budget is cross-checked against the `budget`
/// §The change feed's refusal carries, so a moved constant fails here. The
/// transport's deadlines and head cap are private to `http.rs`, whose own
/// unit test holds §Transport to them.
#[test]
fn doc_states_the_largest_single_answer() {
    let transport = prose("\n### Transport", &["\n### Identity"]);
    for figure in [
        format!("one file of up to **{} MiB**", skep_media::limits::MAX_BLOB_BYTES >> 20),
        format!("at most **{} MiB** of entries", skep_core::limits::MAX_CHANGES_PAGE_BYTES >> 20),
        format!("`MAX_DELIVERY_ITEMS` = {} items, and at {} bytes, head and body", skep_retrieval::MAX_DELIVERY_ITEMS, grouped(skep_febe::Response::MAX_ANSWER_BYTES)),
        format!("`MAX_ANSWER_SPANS` = {} spans", skep_discovery::MAX_ANSWER_SPANS),
        format!("`MAX_COMPARE_PAIRS` = {} pairs", skep_retrieval::MAX_COMPARE_PAIRS),
    ] {
        assert!(transport.contains(&figure), "§Transport states {figure:?}");
    }
    let feed = prose("\n## The change feed", &["\n## The other endpoints"]);
    assert!(
        feed.contains(&format!("\"budget\": {}", skep_core::limits::MAX_CHANGES_PAGE_BYTES)),
        "the budget §Transport spells is the budget §The change feed's refusal carries"
    );
}

/// **The image in pages, as the document states it.** §Link discovery reads'
/// `image` entry and §The response envelope's `ispans` entry state the
/// page's budget, `MAX_IMAGE_ISPANS`, at the crate's own figure. The
/// examples are held to the codec by the marker tests; the continuation's
/// parses to the go-on it spells.
#[test]
fn doc_states_the_image_in_pages_its_continuation_and_the_one_state_of_a_page_set() {
    let row = op_row("image");
    assert_eq!(
        figure_after(&row, "`MAX_IMAGE_ISPANS` = "),
        skep_discovery::MAX_IMAGE_ISPANS,
        "the image entry states the page's budget: {row}"
    );
    let whole = prose_after("\n## The response envelope", "\n**`ispans`** —", &["\n<!-- wire:"]);
    assert_eq!(
        figure_after(&whole, "`MAX_IMAGE_ISPANS` = "),
        skep_discovery::MAX_IMAGE_ISPANS,
        "the `ispans` shape states the page's budget: {whole}"
    );
    // The continuation's example carries the go-on the page's example hands
    // back, in the one form.
    let codec = JsonCodec;
    let continued = blocks().into_iter().find(|(kind, name, body)| kind == "request" && name == "image" && body.contains("\"cur\"")).expect("the continuation's example").2;
    let frame = codec.parse(continued.as_bytes()).unwrap_or_else(|e| panic!("the continuation parses: {e}"));
    let skep_febe::Op::Image { cur, region, .. } = frame.op else { panic!("an image") };
    let cur = cur.expect("the go-on");
    assert_eq!((cur.at.clone(), cur.arranged_at), (n(4097), Some(Seq(7))));
    assert_eq!(region[0].start().iter().nth(1), Some(&cur.at), "the region begins where the go-on says");
}

/// **The other reads in pages, and the preview's number, as the document
/// states them.** Each figure is the crates' own. The `project` entry
/// states a page's ispans, `MAX_IMAGE_ISPANS`, and its join's budget,
/// `MAX_ANSWER_SPANS`; the `discoverable_from` entry states a page's
/// ispans; the `compare` entry states an operand's page,
/// `MAX_COMPARE_OPERAND_BLOCKS`, and its pair budget, `MAX_COMPARE_PAIRS`;
/// the `delete_orphans` entry and §Rejection codes' `image_too_large` state
/// the preview's number, `MAX_PLACED_ISPANS`; and §Rejection codes states a
/// compare operand's budget. Each continuation's example parses to the
/// go-on it spells, its region beginning there.
#[test]
fn doc_states_the_other_reads_in_pages_and_the_previews_number() {
    use skep_arrangement::MAX_PLACED_ISPANS;
    use skep_discovery::{MAX_ANSWER_SPANS, MAX_IMAGE_ISPANS};
    use skep_retrieval::{MAX_COMPARE_OPERAND_BLOCKS, MAX_COMPARE_PAIRS};

    let project = op_row("project");
    assert_eq!(figure_after(&project, "`MAX_IMAGE_ISPANS` = "), MAX_IMAGE_ISPANS, "the project entry states a page's ispans: {project}");
    assert_eq!(figure_after(&project, "`MAX_ANSWER_SPANS` = "), MAX_ANSWER_SPANS, "the project entry states its join's budget: {project}");
    let discoverable = op_row("discoverable_from");
    assert_eq!(
        figure_after(&discoverable, "`MAX_IMAGE_ISPANS` = "),
        MAX_IMAGE_ISPANS,
        "the discoverable_from entry states a page's ispans: {discoverable}"
    );
    let compare = op_row("compare");
    assert_eq!(
        figure_after(&compare, "`MAX_COMPARE_OPERAND_BLOCKS` = "),
        MAX_COMPARE_OPERAND_BLOCKS,
        "the compare entry states an operand's page: {compare}"
    );
    assert_eq!(figure_after(&compare, "`MAX_COMPARE_PAIRS` = "), MAX_COMPARE_PAIRS, "the compare entry states its pair budget: {compare}");
    let preview = op_row("delete_orphans");
    assert_eq!(figure_after(&preview, "`MAX_PLACED_ISPANS` = "), MAX_PLACED_ISPANS, "the delete_orphans entry states the preview's number: {preview}");
    let codes = prose("\n### Rejection codes", &["\n### ", "\n## "]);
    assert_eq!(
        figure_after(&codes, "`MAX_COMPARE_OPERAND_BLOCKS` = "),
        MAX_COMPARE_OPERAND_BLOCKS,
        "§Rejection codes states a compare operand's budget"
    );
    let image_too_large = prose_after("\n### Rejection codes", "\n- `image_too_large`:", &["\n### ", "\n## "]);
    assert_eq!(
        figure_after(&image_too_large, "`MAX_PLACED_ISPANS` = "),
        MAX_PLACED_ISPANS,
        "§Rejection codes holds the preview to the placement's number"
    );
    // Each continuation's example carries a go-on in the one form, and its
    // region begins where the go-on says.
    let codec = JsonCodec;
    let continued = |name: &str| {
        let body = blocks()
            .into_iter()
            .find(|(kind, op, body)| kind == "request" && op == name && body.contains("\"cur\""))
            .unwrap_or_else(|| panic!("the {name} continuation's example"))
            .2;
        codec.parse(body.as_bytes()).unwrap_or_else(|e| panic!("the {name} continuation parses: {e}")).op
    };
    let skep_febe::Op::Project { cur, region, .. } = continued("project") else { panic!("a project") };
    let cur = cur.expect("the go-on");
    assert_eq!((cur.at.clone(), cur.arranged_at), (n(4097), Some(Seq(7))));
    assert_eq!(region[0].start().iter().nth(1), Some(&cur.at), "the region begins where the go-on says");
    let skep_febe::Op::DiscoverableFrom { cur, region, .. } = continued("discoverable_from") else { panic!("a discoverable_from") };
    let cur = cur.expect("the go-on");
    assert_eq!(region[0].start().iter().nth(1), Some(&cur.at), "the region begins where the go-on says");
    assert_eq!(region[1].start().iter().next(), Some(&n(2)), "the link span rides behind the content's rest");
    let skep_febe::Op::Compare { cur, rho1, rho2 } = continued("compare") else { panic!("a compare") };
    let cur = cur.expect("one go-on an operand");
    assert_eq!((cur.rho1.at.clone(), cur.rho2.at.clone()), (n(1), n(4097)));
    assert_eq!((rho1.len(), rho2.len()), (1, 1), "both operands ride the continuation as first sent");
}

/// **An edit carries no landing.** The `edit` row names `head`, which an
/// `edit` may carry, and `base` and `merge`, which it may not; and the
/// codec holds the document to it: its own `edit` example parses, with a
/// `head` too, and with a `base` or a `merge` beside it is refused as an
/// unknown field, where the same members under `set_arrangement` parse.
#[test]
fn doc_states_an_edit_carries_no_landing_and_the_codec_refuses_one() {
    let row = op_row("edit");
    for member in ["`head`", "`base`", "`merge`"] {
        assert!(row.contains(member), "the edit row names {member}: {row}");
    }
    let codec = JsonCodec;
    let example = blocks().into_iter().find(|(kind, name, _)| kind == "request" && name == "edit").expect("the edit's example").2;
    let with = |name: &str, members: &str| {
        let mut frame: Value = serde_json::from_str(&example).expect("the example is JSON");
        frame["op"] = Value::from(name);
        for (member, value) in serde_json::from_str::<Value>(members).expect("members").as_object().expect("an object") {
            frame[member] = value.clone();
        }
        if name == "set_arrangement" {
            frame["changes"] = Value::Array(Vec::new());
        }
        codec.parse(frame.to_string().as_bytes())
    };
    assert!(with("edit", "{}").is_ok(), "the document's own example parses");
    let head = r#""head":{"at":"1.0.1.0.1.2","extent":"4"}"#;
    assert!(with("edit", &format!("{{{head}}}")).is_ok(), "the head pair rides an edit");
    for (members, named) in [
        (r#"{"base":{"at":"1.0.1.0.1.2","extent":"4"}}"#.to_string(), "unknown field 'base'"),
        (format!(r#"{{{head},"merge":{{"sides":[]}}}}"#), "unknown field 'merge'"),
    ] {
        let refused = with("edit", &members).expect_err("an edit carries no landing");
        assert!(refused.detail.as_deref().is_some_and(|detail| detail.contains(named)), "{members}: {refused}");
        assert!(with("set_arrangement", &members).is_ok(), "a landing is set_arrangement's: {members}");
    }
}

/// **A paged past read is one reconstruction, and when it is let go.**
/// §Reading history spells the idle bound, **`KEPT_READ_IDLE`**, after
/// which a kept read with no page asked is let go by the next historical
/// request. The figure is `history.rs`'s crate-private constant, read here
/// off the document and held by the daemon's own behaviour: a read left
/// after its first page keeps its slot half-way to the document's figure
/// and has lost it at the figure, the edge clock driven through its seam;
/// the bound to the millisecond is `history.rs`'s own unit test's.
#[test]
fn doc_states_a_paged_past_read_is_one_reconstruction_and_when_it_is_let_go() {
    use crate::common::{acked_at, claimed_board, draft_with, edit_frame, expect_resp, image_frame, insert_text, op, op_at_ok, open_session, spanset_frame, CLAIMANT_PRINCIPAL};

    let history = prose("\n## Reading history", &["\n## The commit stream"]);
    let idle_ms = figure_after(&history, "**`KEPT_READ_IDLE` = ") as u64 * 1_000;
    let (_dir, sd, port) = claimed_board();
    let owner = open_session(port, CLAIMANT_PRINCIPAL);
    let draft = draft_with(port, &owner, &"a".repeat(2_501));
    let cuts: Vec<(u64, u64, &str)> = (2..=2_501).map(|at| (at, 0, "b")).collect();
    let at = acked_at(expect_resp(&op(port, Some(&owner), &edit_frame(&draft, &cuts, None)), "ack_addr"));
    expect_resp(&insert_text(port, &owner, &draft, 1, "since"), "ack_addr");
    // Held together, then counted: a permit dropped as it is taken returns
    // its slot to the pool.
    let free = || std::iter::from_fn(|| sd.daemon().try_hold_reconstruction_permit()).collect::<Vec<_>>().len();
    expect_resp(&op_at_ok(port, Some(&owner), at, &image_frame(&draft, 1, 5_001)), "image_page");
    assert_eq!(free(), 1, "the page's state is kept, its slot held");
    // Half-way to the figure: the time the requests themselves take, which
    // the seam's clock counts too, is far under the other half.
    sd.daemon().advance_edge_clock_ms(idle_ms / 2);
    expect_resp(&op_at_ok(port, Some(&owner), at, &spanset_frame(&draft)), "span_set");
    assert_eq!(free(), 1, "half-way to the document's figure it is kept still");
    sd.daemon().advance_edge_clock_ms(idle_ms - idle_ms / 2);
    expect_resp(&op_at_ok(port, Some(&owner), at, &spanset_frame(&draft)), "span_set");
    assert_eq!(free(), 2, "at the figure the next historical request lets it go");
    sd.shutdown();
}

/// THE RECONSTRUCTION POOL's WIDTH BESIDE THE CLASS-SCAN POOL's, AND THE
/// ROOT ROUTE's ROW: §Reading history spells the pool's width,
/// **`MAX_CONCURRENT_RECONSTRUCTIONS`**, where `history_busy`'s condition
/// is stated; and the endpoint table carries the `GET /` row. The width
/// is `history.rs`'s crate-private constant, pinned as its literal and
/// held by arithmetic the test CAN reach: `MIN_WORKERS` is one more than
/// the seven pools' slots together. So
/// the figures this document spells must sum to it: the reconstruction
/// pool's width; the class-scan pool's width and the per-document pool's
/// ceiling and waiting slots, `MAX_CONCURRENT_CLASS_SCANS`,
/// `MAX_CONCURRENT_REGION_READS` and `MAX_REGION_READ_WAITERS`, read off
/// §Link discovery reads; and the write and the landing pool's figures (§The
/// model), with
/// the two media pools' constants. A pool whose constant moved without its
/// sentence fails here.
#[test]
fn doc_states_the_pools_widths_and_the_root_routes_row() {
    let history = prose("\n## Reading history", &["\n## The commit stream"]);
    let scans = prose("\n### Link discovery reads", &["\n### Grants"]);
    let model = prose("\n## The model", &["\n### Endpoints"]);
    let reconstructions = figure_after(&history, "**`MAX_CONCURRENT_RECONSTRUCTIONS` = ");
    let class_scans = figure_after(&scans, "**`MAX_CONCURRENT_CLASS_SCANS` = ");
    let region_reads = figure_after(&scans, "**`MAX_CONCURRENT_REGION_READS` = ");
    let waiters = figure_after(&scans, "**`MAX_REGION_READ_WAITERS` = ");
    let writes = figure_after(&model, "`MAX_CONCURRENT_WRITES` (");
    let landings = figure_after(&model, "`MAX_CONCURRENT_LANDING_PREVIEWS` (");
    assert_eq!(
        reconstructions
            + class_scans
            + region_reads
            + waiters
            + writes
            + landings
            + skep_media::limits::MAX_CONCURRENT_FETCHES
            + skep_media::limits::MAX_CONCURRENT_UPLOADS
            + 1,
        skepd::MIN_WORKERS,
        "the seven pools' widths as the document spells them — the per-document pool's by its ceiling and its waiting slots — plus one, are `MIN_WORKERS`"
    );
    let endpoints = prose("\n### Endpoints", &["\n### Transport"]);
    assert!(endpoints.contains("| `GET /` |"), "the endpoint table carries the root route's row");
}

/// Checks that §HTTP status codes' `scan_busy` row names the region read's
/// bounded wait at the figure §Link discovery reads states for it,
/// **`REGION_READ_WAIT`**. The scan module's own unit test holds that figure
/// to the daemon's constant, and pins the wait's behaviour.
#[test]
fn doc_states_the_scan_busy_rows_wait_at_the_region_reads_figure() {
    let scans = prose("\n### Link discovery reads", &["\n### Grants"]);
    let wait = figure_after(&scans, "**`REGION_READ_WAIT` = ");
    let statuses = prose("\n### HTTP status codes", &["\n### Determinism"]);
    let row = statuses
        .split("| 503 | `scan_busy` |")
        .nth(1)
        .and_then(|rest| rest.split(" | | ").next())
        .expect("the scan_busy row's cell");
    let named = format!("a bounded wait ({wait} ms at most)");
    assert!(row.contains(&named), "the row names the wait, {named:?}: {row}");
}

/// The natural the prose spells right after `marker` — a figure read out of
/// the document, as `doc_new_id_bound_is_the_codecs_own` reads the delegate
/// row's bound.
fn figure_after(text: &str, marker: &str) -> usize {
    let at = text.find(marker).unwrap_or_else(|| panic!("wire.md no longer carries {marker:?}"));
    let rest = &text[at + marker.len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().unwrap_or_else(|_| panic!("no figure follows {marker:?}: {rest:.40}"))
}

/// THE UPLOAD SETTING, THE DEFAULT LIMIT, THE CREATION's GATE AND THE
/// OPERATOR's TOOLS: §Media states the setting with its flag, its variable
/// and its `/health` echo, the deposit read's `per_account`, the
/// `upload_refused` row with its four details, the creation's `floor` and
/// `standing` scopes, the door's `index_rebuilding` row with its `retry`
/// disposition, and the two tools' spellings. Its figures are read through
/// their constants: the default limit's share and floor, the
/// standing-uploads bound, and the compaction trigger and its minimum.
/// §Credential refusals carries the door's `index_rebuilding`. The daemon's
/// answers are pinned in `blob_routes.rs`, `media.rs`, `pruner.rs`,
/// `hazard.rs` and `tools.rs`; this pins that the contract says so, and
/// that the vector sets name the same pins.
#[test]
fn doc_states_the_upload_setting_the_default_limit_the_creations_gate_and_the_tools() {
    let media = prose("\n### Media — the reference cell and its door", &["\n### Links (writes)"]);
    for form in [
        "`--no-uploads`",
        "SKEPD_UPLOADS=false",
        "`media.uploads`",
        "`uploads_closed`",
        "`per_account`",
        "| 403 | `upload_refused` | `detail` `unauthenticated`, `claim_first`, `node_tier` or `uploads_closed`",
        "`scope` `floor`",
        "`scope` `standing`",
        "`credential_refused`, `detail` `index_rebuilding` |",
        "| retry |",
        "`skepd inventory --data-dir <dir> [--no-rehash]`",
        "`skepd pull --data-dir <dir> [--hash <hex>] <file>`",
    ] {
        assert!(media.contains(form), "§Media states {form:?}");
    }
    for (pin, figure) in [
        ("capacity divided by ", skep_media::limits::DEFAULT_LIMIT_SHARE as usize),
        ("never below ", (skep_media::limits::DEFAULT_LIMIT_FLOOR_BYTES >> 20) as usize),
        ("the standing-uploads bound: ", skep_media::limits::MAX_STANDING_UPLOADS),
        ("the compaction trigger: ", skep_media::limits::COMPACTION_TRIGGER),
        ("a minimum of ", skep_media::limits::COMPACTION_MIN_LINES),
    ] {
        assert_eq!(figure_after(&media, pin), figure, "§Media states the figure after {pin:?}");
    }
    let refusals = prose("\n### Credential refusals", &["\n## Operations"]);
    assert!(refusals.contains("`index_rebuilding`"), "§Credential refusals names the rebuild window's token");
    let fixture: Value = serde_json::from_str(
        &std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/it/fixtures/media/uploads.json"),
        )
        .expect("the vector set exists"),
    )
    .expect("the vector set is JSON");
    assert_eq!(
        fixture["pins"]["max_standing_uploads"].as_u64(),
        Some(skep_media::limits::MAX_STANDING_UPLOADS as u64)
    );
    assert_eq!(fixture["pins"]["default_limit_share"].as_u64(), Some(skep_media::limits::DEFAULT_LIMIT_SHARE));
    assert_eq!(
        fixture["pins"]["default_limit_floor_bytes"].as_u64(),
        Some(skep_media::limits::DEFAULT_LIMIT_FLOOR_BYTES)
    );
    assert_eq!(
        fixture["pins"]["compaction_trigger"].as_u64(),
        Some(skep_media::limits::COMPACTION_TRIGGER as u64)
    );
    assert_eq!(
        fixture["pins"]["compaction_min_lines"].as_u64(),
        Some(skep_media::limits::COMPACTION_MIN_LINES as u64)
    );
    assert_eq!(fixture["pins"]["uploads_closed_detail"].as_str(), Some("uploads_closed"));
    let cells: Value = serde_json::from_str(
        &std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/it/fixtures/media/cells.json"),
        )
        .expect("the cell vector set exists"),
    )
    .expect("JSON");
    let past = cells["vectors"].as_array().unwrap().iter().find(|v| v["name"] == "past_the_cap").expect("the vector");
    assert_eq!(past["names_kind"].as_bool(), Some(true), "a past-cap body opening as the kind names it");
}

/// THE READINESS TOKEN AND THE PRUNER's NAMES: §Media states the
/// readiness refusal's token, the aside name and the pinned designation;
/// and §HTTP status codes carries the token at 503. The daemon's answers
/// are pinned in `media.rs`, `pruner.rs`, `blob_routes.rs` and `hazard.rs`;
/// this pins that the contract says so.
#[test]
fn doc_states_the_readiness_token_the_aside_name_and_the_designation() {
    let media = prose("\n### Media — the reference cell and its door", &["\n### Links (writes)"]);
    for form in [
        "`index_rebuilding`".to_string(),
        "`.retired-<hex>-<n>`".to_string(),
        format!("`{}`", skep_cell::DESIGNATION),
    ] {
        assert!(media.contains(&form), "§Media states {form:?}");
    }
    let statuses = prose("\n### HTTP status codes", &["\n### Determinism"]);
    assert!(
        statuses.contains("| 503 | `index_rebuilding` |"),
        "§HTTP status codes carries the token at 503"
    );
}

/// `/health`'s example and the object's ORDER RULE: §The other endpoints'
/// example carries `"conditions":[]` and `"writes":{"halted":false}` in
/// their places; the example's top-level keys stand in the order the
/// daemon's key-sorting `obj` writes them — alphabetical, `conditions`
/// after `chain_head`, `writes` after `ok` — and a live daemon's `/health`
/// answers the same keys in the same order, `writes` false and
/// `conditions` empty on a healthy board.
#[test]
fn doc_states_the_writes_member_and_the_health_examples_keys_are_the_daemons_in_its_order() {
    // The example off the document's own lines: `prose` collapses the
    // section's whitespace, and the example is the one line opening on
    // the `auth` member.
    let text = wire_md();
    let section = text.find("\n## The other endpoints").expect("the section");
    let example = text[section..]
        .lines()
        .find(|line| line.starts_with("{\"auth\":"))
        .expect("the section's /health example");
    let keys = top_level_keys(example);
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted, "the example's keys stand in obj's alphabetical order");
    assert_eq!(
        keys,
        ["auth", "chain_head", "conditions", "head_time", "log_position", "media", "ok", "writes"],
        "the eight members, each once"
    );
    let dir = tempfile::tempdir().expect("tempdir");
    let sd = crate::common::spawn_unclaimed(dir.path());
    let (st, body) = crate::common::get(sd.port(), "/health");
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
    let served = std::str::from_utf8(&body).expect("the answer is UTF-8");
    assert_eq!(top_level_keys(served), keys, "the daemon's /health carries the example's keys in its order");
    let v: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(v["writes"], serde_json::json!({"halted": false}), "a healthy board: {v}");
    assert_eq!(v["conditions"], serde_json::json!([]), "a healthy board: no condition: {v}");
    sd.shutdown();
}

/// The in-lock reads' budget, read through its constants. §The publish
/// shot and head-float states `MAX_PUBLICATION_READS` and
/// `MAX_PUBLICATION_ENTRY_READS`, each with its multiple of
/// `MAX_SLOT_SPANS`, and what the entries' budget admits; the figures the
/// paragraph works are held by arithmetic; and §Rejection codes carries
/// the budget's token with the constant. The daemon's answers are pinned
/// in `publish.rs`; this pins that the contract states the figures.
#[test]
fn doc_states_the_reads_budget_through_its_constants() {
    let shot = prose("\n### The publish shot and head-float", &["\n### Credential refusals"]);
    for fact in [
        format!("`MAX_PUBLICATION_READS` = {} (173 × `MAX_SLOT_SPANS`)", skep_links::MAX_PUBLICATION_READS),
        format!("`MAX_PUBLICATION_ENTRY_READS` = {} (16 × `MAX_SLOT_SPANS`)", skep_links::MAX_PUBLICATION_ENTRY_READS),
        format!(
            "What the entries' budget admits: 4096 entries over {} link-holding homes, 1024 over {}, 16384 — four lists at their cap — over {}",
            skep_links::MAX_PUBLICATION_ENTRY_READS / 4096,
            skep_links::MAX_PUBLICATION_ENTRY_READS / 1024,
            skep_links::MAX_PUBLICATION_ENTRY_READS / 16384
        ),
    ] {
        assert!(shot.contains(&fact), "§The publish shot and head-float says {fact:?}");
    }
    assert_eq!(skep_links::MAX_PUBLICATION_ENTRY_READS, 16 * skep_links::MAX_SLOT_SPANS, "the entries' budget as the document derives it");
    assert_eq!(skep_links::MAX_PUBLICATION_READS, 173 * skep_links::MAX_SLOT_SPANS, "the constant as the document derives it");
    assert_eq!(skep_links::MAX_PUBLICATION_READS / 256, 2_768);
    // The figures the paragraph works: a first publication placed ispan for
    // ispan, `2 × L + 22` steps and two sevenths an ispan with its fence stab at
    // `L` levels, to the budget; and the typed words among a draft's windows.
    let ispan_for_ispan = |levels: usize, ispans: usize| (2 * levels + 22) * ispans + (2 * ispans).div_ceil(7);
    assert!(ispan_for_ispan(5, 21_948) <= skep_links::MAX_PUBLICATION_READS && ispan_for_ispan(5, 21_949) > skep_links::MAX_PUBLICATION_READS, "21,948 ispans are the most at five levels");
    assert!(ispan_for_ispan(4, 23_397) <= skep_links::MAX_PUBLICATION_READS && ispan_for_ispan(4, 23_398) > skep_links::MAX_PUBLICATION_READS, "23,397 at four levels");
    let typed = |words: usize| 158 * words + words.div_ceil(7) + 42 + words + (65_536 - words);
    assert!(typed(4_066) <= skep_links::MAX_PUBLICATION_READS && typed(4_067) > skep_links::MAX_PUBLICATION_READS, "4,066 words are the most");
    // Sixteen times the rise, rounded up: the least multiple of a slot's
    // spans that admits the 21,845 ispans the first budget was sized for.
    assert_eq!((16 * ispan_for_ispan(5, 21_845)).div_ceil(3 * 21_845), 173, "sixteen times the rise, rounded up");
    assert!(ispan_for_ispan(5, 21_845) <= skep_links::MAX_PUBLICATION_READS && ispan_for_ispan(5, 21_845) > 172 * skep_links::MAX_SLOT_SPANS, "173 is the least");
    let codes = prose("\n### Rejection codes", &["\n### The version-chain refusals"]);
    assert!(codes.contains("`publication_over_budget`"), "§Rejection codes carries the token");
    assert!(
        codes.contains(&format!("`MAX_PUBLICATION_READS` = {}", skep_links::MAX_PUBLICATION_READS)),
        "§Rejection codes states the constant"
    );
}

/// The read refusals' budgets, each read through its constant. Each
/// bullet of §Rejection codes that states a budget a read is refused past
/// states it at the crate's own figure: `too_many_pairs`,
/// `too_much_coverage`, the bounds of `too_many_items`, those of
/// `image_too_large`, and `endsets_too_large`.
#[test]
fn doc_states_the_read_refusals_budgets_through_their_constants() {
    use skep_discovery::{MAX_ANSWER_SPANS, MAX_FOUND_LINKS, MAX_IMAGE_ISPANS};
    use skep_retrieval::{MAX_COMPARE_PAIRS, MAX_DELIVERY_ITEMS, MAX_FIND_COVERAGE_SPANS};
    let code = |name: &str| prose_after("\n### Rejection codes", &format!("\n- `{name}`:"), &["\n- `", "\n### "]);
    assert_eq!(figure_after(&code("too_many_pairs"), "`MAX_COMPARE_PAIRS` = "), MAX_COMPARE_PAIRS, "`too_many_pairs` states the pair budget");
    assert_eq!(figure_after(&code("too_much_coverage"), "`MAX_FIND_COVERAGE_SPANS` = "), MAX_FIND_COVERAGE_SPANS, "`too_much_coverage` states the coverage budget");
    let items = code("too_many_items");
    assert_eq!(figure_after(&items, "`MAX_DELIVERY_ITEMS` = "), MAX_DELIVERY_ITEMS, "`too_many_items` states the delivery budget");
    assert_eq!(figure_after(&items, "`MAX_ANSWER_BYTES` = "), skep_febe::Response::MAX_ANSWER_BYTES, "`too_many_items` states the answer's bytes");
    assert_eq!(figure_after(&items, "`MAX_FOUND_LINKS` = "), MAX_FOUND_LINKS, "`too_many_items` states the four-set find's links");
    let image = code("image_too_large");
    assert_eq!(figure_after(&image, "`MAX_IMAGE_ISPANS` = "), MAX_IMAGE_ISPANS, "`image_too_large` states a region read's ispans");
    assert_eq!(figure_after(&image, "`MAX_ANSWER_SPANS` = "), MAX_ANSWER_SPANS, "`image_too_large` states a project slot's spans");
    assert_eq!(figure_after(&image, "`MAX_IMAGE_ISPANS`² = "), MAX_IMAGE_ISPANS * MAX_IMAGE_ISPANS, "`image_too_large` states a discoverable link's spans");
    assert_eq!(figure_after(&code("endsets_too_large"), "`MAX_ANSWER_SPANS` = "), MAX_ANSWER_SPANS, "`endsets_too_large` states the endsets' spans");
}

/// Each read's answer cap, read through its constant: the `retrieve_v`
/// and `retrieve_i` entries' delivery budgets, in positions and in bytes,
/// with the most a refusal says fits, the `image` entry's page,
/// the `find_links_ftt` entry's links, the windowed forms' region and
/// values page, and §The response envelope's `link_value_page` and
/// `compare_page`.
#[test]
fn doc_states_each_reads_answer_cap_through_its_constant() {
    use skep_discovery::{MAX_ANSWER_SPANS, MAX_FOUND_LINKS, MAX_IMAGE_ISPANS, MAX_PAGE_ROWS};
    use skep_retrieval::{MAX_COMPARE_OPERAND_BLOCKS, MAX_DELIVERY_ITEMS};
    assert_eq!(figure_after(&op_row("retrieve_v"), "`MAX_DELIVERY_ITEMS` = "), MAX_DELIVERY_ITEMS, "the `retrieve_v` entry states its delivery budget");
    assert_eq!(figure_after(&op_row("retrieve_i"), "`MAX_DELIVERY_ITEMS` = "), MAX_DELIVERY_ITEMS, "the `retrieve_i` entry states its delivery budget");
    let bytes = format!("{} bytes", grouped(skep_febe::Response::MAX_ANSWER_BYTES));
    for read in ["retrieve_v", "retrieve_i"] {
        assert!(op_row(read).contains(&bytes), "the `{read}` entry states its answer's bytes, {bytes:?}");
    }
    let parts = prose_after("\n## Operations", "\n**Reading in parts.**", &["\n**`"]);
    let budgets = format!("the bound the read passed, {} or {}", MAX_DELIVERY_ITEMS, skep_febe::Response::MAX_ANSWER_BYTES);
    assert!(parts.contains(&budgets), "the two figures a refusal's `budget` is, {budgets:?}");
    assert_eq!(skep_febe::FaultSite::MOST_FITS, (1 << 53) - 1);
    let machine = prose("\n**Machine-bounded integers**", &["\n**Spans**"]);
    assert!(parts.contains("`fits` is said at 2^53 − 1 at most") && machine.contains("`fits` is 2^53 − 1 at most"), "the most `fits` says");
    let page = format!("the first {MAX_IMAGE_ISPANS}, each whole");
    assert!(op_row("image").contains(&page), "the `image` entry states its page, {page:?}");
    let links = format!("{} links (`MAX_FOUND_LINKS`)", grouped(MAX_FOUND_LINKS));
    assert!(op_row("find_links_ftt").contains(&links), "the `find_links_ftt` entry states its links, {links:?}");
    let window = prose_after("\n## Operations", "\n**`window_v`** / **`window_ftt`** —", &["\n**`", "\n### ", "\n## "]);
    assert_eq!(figure_after(&window, "`MAX_IMAGE_ISPANS` = "), MAX_IMAGE_ISPANS, "the windowed forms state the region's ispans");
    let rows = format!("{} rows (`MAX_PAGE_ROWS`)", grouped(MAX_PAGE_ROWS));
    assert!(window.contains(&rows), "the windowed forms state a values page's rows, {rows:?}");
    let values = prose_after("\n## The response envelope", "\n**`link_value_page`** —", &["\n**`", "\n### ", "\n## "]);
    for figure in [
        rows.clone(),
        format!("{} bytes (`MAX_ANSWER_BYTES`)", grouped(skep_febe::Response::MAX_ANSWER_BYTES)),
        format!("{} spans (`MAX_ANSWER_SPANS`)", grouped(MAX_ANSWER_SPANS)),
    ] {
        assert!(values.contains(&figure), "`link_value_page` states {figure:?}");
    }
    let compare = prose_after("\n## The response envelope", "\n**`compare_page`** —", &["\n**`", "\n### ", "\n## "]);
    assert_eq!(figure_after(&compare, "`MAX_COMPARE_OPERAND_BLOCKS` = "), MAX_COMPARE_OPERAND_BLOCKS, "`compare_page` states an operand's page");
}

/// The cap on the values one `insert` or one `edit` mints is stated in both
/// entries at the figure the codec refuses past, and a frame at it parses.
#[test]
fn doc_states_the_cap_on_the_values_one_write_mints() {
    let cap = 262_144;
    let frame = |values: usize| format!(r#"{{"as_of":7,"at":{{"ordinal":"1","subspace":"1"}},"doc":"1.0.1.0.1","op":"insert","values":["{}"]}}"#, "x".repeat(values));
    assert!(JsonCodec.parse(frame(cap).as_bytes()).is_ok(), "the cap parses");
    assert!(JsonCodec.parse(frame(cap + 1).as_bytes()).is_err(), "one value more does not");
    for write in ["insert", "edit"] {
        assert!(op_row(write).contains(&format!("more than {} values", grouped(cap))), "the `{write}` entry states the cap");
    }
}

/// The record's cap, the shot's frame budget and the feed's resident
/// window, each read through its constant: §The claim ceremony and
/// credentials states the record's `MAX_RECORD_BYTES`, §Credential
/// refusals the frame's `MAX_REQUEST_BODY`, and §The change feed the
/// `FEED_RESIDENT_WINDOW`.
#[test]
fn doc_states_the_record_cap_the_frame_budget_and_the_resident_window() {
    let ceremony = prose("\n### The claim ceremony and credentials", &["\n### "]);
    let record = format!("{} KiB (`MAX_RECORD_BYTES`)", skep_identity::MAX_RECORD_BYTES >> 10);
    assert!(ceremony.contains(&record), "the record's cap, {record:?}");
    let refusals = prose("\n### Credential refusals", &["\n## Operations"]);
    let frame = format!("{} MiB (`MAX_REQUEST_BODY`)", skep_core::limits::MAX_REQUEST_BODY >> 20);
    assert!(refusals.contains(&frame), "the shot's frame budget, {frame:?}");
    let feed = prose("\n## The change feed", &["\n## The other endpoints"]);
    let window = usize::try_from(skep_core::limits::FEED_RESIDENT_WINDOW).expect("the window fits a usize");
    let resident = format!("(`FEED_RESIDENT_WINDOW` = {} positions)", grouped(window));
    assert!(feed.contains(&resident), "the feed's resident window, {resident:?}");
}

/// The member names of one JSON object's text at its top level, in the
/// order written — read off the bytes, since a parsed map forgets the
/// order: a string met at depth one where a member name is due.
fn top_level_keys(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut keys = Vec::new();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut string_start = 0;
    let mut name_due = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
                if depth == 1 && name_due {
                    keys.push(text[string_start..i].to_string());
                    name_due = false;
                }
            }
            continue;
        }
        match b {
            b'{' => {
                depth += 1;
                name_due = depth == 1;
            }
            b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            b',' if depth == 1 => name_due = true,
            b'"' => {
                in_string = true;
                string_start = i + 1;
            }
            _ => {}
        }
    }
    keys
}

/// Every `op_at` example is the strict `{"at", "frame"}` envelope around a
/// canonical READ frame — the doc's history examples parse through the same
/// codec the daemon uses.
#[test]
fn doc_op_at_examples_are_canonical() {
    let codec = JsonCodec;
    let mut count = 0;
    for (kind, name, body) in blocks() {
        if kind != "op_at" {
            continue;
        }
        let v: Value = serde_json::from_str(&body)
            .unwrap_or_else(|e| panic!("doc op_at '{name}' is not JSON: {e}"));
        let obj = v.as_object().unwrap_or_else(|| panic!("op_at '{name}' must be an object"));
        assert_eq!(obj.len(), 2, "op_at '{name}' carries exactly 'at' and 'frame': {v}");
        assert!(obj["at"].is_u64(), "op_at '{name}': 'at' is a JSON number");
        let frame = obj.get("frame").expect("op_at envelope carries 'frame'");
        let frame_bytes = serde_json::to_vec(frame).expect("frame re-serializes");
        let req = codec
            .parse(&frame_bytes)
            .unwrap_or_else(|e| panic!("doc op_at '{name}' frame does not parse: {:?}", e.detail));
        let canonical: Value =
            serde_json::from_slice(&codec.marshal_request(&req)).expect("canonical is JSON");
        assert_eq!(&canonical, frame, "op_at '{name}' frame is not in canonical form");
        count += 1;
    }
    assert!(count > 0, "wire.md documents no op_at example");
}

/// Every transport-error example equals its fixture — the bodies the
/// history endpoints refuse with. The server side of the same shapes is
/// asserted end-to-end in tests/it/history.rs.
#[test]
fn doc_error_examples_match_their_fixtures() {
    let mut seen: Vec<String> = Vec::new();
    for (kind, name, body) in blocks() {
        if kind != "error" {
            continue;
        }
        let doc: Value = serde_json::from_str(&body)
            .unwrap_or_else(|e| panic!("doc error '{name}' is not JSON: {e}"));
        let expect = match name.as_str() {
            "write_at_history" => serde_json::json!({"error": "write_at_history"}),
            "beyond_head" => serde_json::json!({"error": "beyond_head", "head": 12}),
            "not_a_position" => serde_json::json!({"error": "not_a_position", "nearest": 7}),
            "history_reclaimed" => {
                serde_json::json!({"error": "history_reclaimed", "floor": 2048})
            }
            other => panic!("doc marker 'error {other}' has no fixture in wire_doc.rs"),
        };
        assert_eq!(doc, expect, "doc error '{name}' drifted from its fixture");
        seen.push(name);
    }
    for required in ["write_at_history", "beyond_head", "not_a_position", "history_reclaimed"] {
        assert!(
            seen.iter().any(|n| n == required),
            "transport error '{required}' has no documented example"
        );
    }
}

/// The commit-stream example is asserted structurally, not byte-for-byte:
/// the position in the doc is illustrative, the framing is the contract —
/// an `event: commit` line, then a `data:` line whose payload is exactly
/// `{"log_position": <number>}`, nothing else. (The daemon's emitter is a
/// single format string over the same framing.)
#[test]
fn doc_sse_examples_have_the_commit_framing() {
    let mut count = 0;
    for (kind, name, body) in blocks() {
        if kind != "sse" {
            continue;
        }
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 2, "sse '{name}' is one event: event line + data line");
        assert_eq!(lines[0], "event: commit", "sse '{name}' event name");
        let data = lines[1]
            .strip_prefix("data: ")
            .unwrap_or_else(|| panic!("sse '{name}' lacks a 'data: ' line"));
        let v: Value = serde_json::from_str(data)
            .unwrap_or_else(|e| panic!("sse '{name}' data is not JSON: {e}"));
        let obj = v.as_object().unwrap_or_else(|| panic!("sse '{name}' data is an object"));
        assert_eq!(obj.len(), 1, "the v1 payload is the position alone: {data}");
        assert!(obj["log_position"].is_u64(), "sse '{name}': log_position is a number");
        count += 1;
    }
    assert!(count > 0, "wire.md documents no commit-stream event example");
}

/// Every response example equals the marshal of its fixture, and every
/// required shape is documented.
#[test]
fn doc_response_examples_match_the_codec() {
    let codec = JsonCodec;
    let mut names: Vec<String> = Vec::new();
    for (kind, name, body) in blocks() {
        if kind != "response" {
            continue;
        }
        let doc: Value = serde_json::from_str(&body)
            .unwrap_or_else(|e| panic!("doc response '{name}' is not JSON: {e}"));
        let bytes = daemon_list(&name).unwrap_or_else(|| codec.marshal(&fixture(&name)));
        let marshaled: Value = serde_json::from_slice(&bytes).expect("marshal emits JSON");
        assert_eq!(marshaled, doc, "doc response '{name}' drifted from the codec");
        names.push(name);
    }
    for required in REQUIRED_SHAPES {
        assert!(
            names.iter().any(|n| n == required),
            "response shape '{required}' has no documented example"
        );
    }
    // The other hand transcription of this list is the fuzz oracle's, which
    // judges what the DAEMON answers where this judges what wire.md
    // documents. A shape in one and not the other is a drift — and adding
    // one to the oracle is exactly what an author does to quiet it, after
    // which the shape ships undocumented and both lists pass. (A new
    // `Response` VARIANT is caught by the compiler at `response_bytes`, not by
    // either list; this catches a shape that reaches the wire without
    // reaching both.)
    let mut oracle: Vec<&str> = skepd::fuzz_support::RESP_SHAPES.to_vec();
    let mut required: Vec<&str> = REQUIRED_SHAPES.to_vec();
    oracle.sort();
    required.sort();
    assert_eq!(oracle, required, "the two transcriptions of wire.md's response shapes disagree");
}

/// Checks that §Sessions spells the nonce's lifetime and the store's cap.
///
/// A nonce lives `CHALLENGE_TTL_MS`, which the challenge's example answers
/// as `ttl_ms` and the prose states in seconds, and at most
/// `MAX_LIVE_NONCES` are live at once. Both are `skep-core`'s `pub`
/// constants, read here, so a figure that moves fails here rather than
/// leaving the document naming the old one.
#[test]
fn doc_spells_the_nonces_lifetime_and_the_stores_cap_through_their_constants() {
    use skep_core::auth::session::CHALLENGE_TTL_MS;
    use skep_core::auth::MAX_LIVE_NONCES;

    let sessions = prose("\n### Sessions", &["\n### ", "\n## "]);
    for figure in [
        format!("\"ttl_ms\":{CHALLENGE_TTL_MS}"),
        format!("It lives {} seconds", CHALLENGE_TTL_MS / 1000),
        format!("At most {MAX_LIVE_NONCES} nonces are live at once"),
    ] {
        assert!(sessions.contains(&figure), "§Sessions states {figure:?}: {sessions}");
    }
}

/// Every text file under `dir` a source check reads: sources, documents,
/// manifests, catalogs and scripts, none under a build's output, none of the
/// kernel's golden bytes.
fn text_files_under(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display())) {
        let path = entry.expect("a directory entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
        if path.is_dir() {
            if name == "target" || name.starts_with('.') || path.ends_with("skep-kernel/tests/golden") {
                continue;
            }
            text_files_under(&path, out);
        } else if ["rs", "md", "json", "toml", "sh"].iter().any(|ext| path.extension().is_some_and(|e| e == *ext)) {
            out.push(path);
        }
    }
}

/// Returns whether `text` holds `name` as a whole identifier: no letter,
/// digit or underscore on either side of it.
fn names_whole(text: &str, name: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(name).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + name.len()..].chars().next();
        !before.is_some_and(word) && !after.is_some_and(word)
    })
}

/// **The identity span has one name, in the document, the codec and the
/// source.** `docs/wire.md` and the codec's string literals name the list's
/// member, the image answer's `resp` and the two rejection codes by their
/// one spelling, and hold it — a check that read the wrong file would find
/// neither spelling and fail. No file of the workspace's crates, nor the
/// four documents beside them, names a type, constant or function of the
/// identity span by the spelling it had before `ispan`. No file names both
/// an `Ispan` and the capital-S spelling of it, so no two types stand for the
/// one word; and in the codec a helper named for the ispan never reads or
/// writes the span `retrieve_i` asks, whose helpers say `asked`.
///
/// Each earlier spelling is built from two halves, so this file holds none.
#[test]
fn the_identity_span_has_one_name_in_the_document_the_codec_and_the_source() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |path: &Path| std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    let join = |halves: (&str, &str)| [halves.0, halves.1].concat();

    // The wire's names: the member and `resp`, and the two codes.
    let (member, many, bad) = ("ispans", "too_many_ispans", "bad_ispan");
    let (old_member, old_many, old_bad) = (join(("ru", "ns")), join(("too_many_", "runs")), join(("bad_", "run")));
    let doc = wire_md();
    let codec: String = ["crates/skep-core/src/codec.rs", "crates/skep-core/src/codec/marshal.rs"].iter().map(|p| read(&root.join(p))).collect();
    for (what, text) in [("docs/wire.md", &doc), ("the codec", &codec)] {
        for name in [format!("\"{member}\""), many.to_string(), bad.to_string()] {
            assert!(text.contains(&name), "{what} holds {name}");
        }
        for old in [format!("\"{old_member}\""), format!("`{old_member}`"), old_many.clone(), old_bad.clone()] {
            let found = text.lines().enumerate().find(|(_, line)| if old.starts_with('"') || old.starts_with('`') { line.contains(&old) } else { names_whole(line, &old) });
            assert!(found.is_none(), "{what} still names {old}: line {:?}", found.map(|(n, line)| (n + 1, line)));
        }
    }

    // The source's names: none of the spellings a type, constant or function
    // of the identity span had, anywhere in the crates or the four documents.
    let old_names: Vec<String> = [
        ("Run", "List"), ("Shot", "Run"), ("IR", "un"), ("Run", "Counts"), ("MAX_LIST_", "RUNS"), ("MAX_PLACED_", "RUNS"),
        ("MAX_IMAGE_", "RUNS"), ("MAX_WIRE_", "RUNS"), ("TooMany", "Runs"), ("Bad", "Run"), ("PLACED_RUN", "_BYTES"),
        ("stored_run", "_bytes"), ("Minted", "Run"), ("Run", "Pieces"), ("too_many_", "runs"), ("bad_", "run"),
    ]
    .into_iter()
    .map(join)
    .collect();
    let new_names = ["IspanList", "ShotIspan", "ImageIspan", "IspanCounts", "MAX_LIST_ISPANS", "MAX_PLACED_ISPANS", "MAX_IMAGE_ISPANS", "MAX_WIRE_ISPANS", "TooManyIspans", "BadIspan", "PLACED_ISPAN_BYTES", "stored_ispan_bytes", "MintedIspan", "IspanPieces"];
    let mut files = Vec::new();
    text_files_under(&root.join("crates"), &mut files);
    files.extend(["docs/wire.md", "ARCHITECTURE.md", "README.md", "PATTERNS.md"].map(|p| root.join(p)));
    assert!(files.len() > 500, "the walk reads the workspace's files: {}", files.len());
    let capital_s = join(("IS", "pan"));
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for path in &files {
        let text = read(path);
        for old in &old_names {
            assert!(!names_whole(&text, old), "{} still names {old}", path.display());
        }
        for new in new_names {
            if names_whole(&text, new) {
                seen.insert(new);
            }
        }
        assert!(!(names_whole(&text, &capital_s) && names_whole(&text, "Ispan")), "{} names both an `Ispan` and an `{capital_s}`", path.display());
        assert!(!names_whole(&text, &capital_s), "{} names an `{capital_s}`: the ispan's one type name is `Ispan`", path.display());
    }
    assert_eq!(seen.len(), new_names.len(), "every name the identity span's types, constants and functions took is found: {seen:?}");

    // The codec's helpers: one named for the ispan reads and writes the
    // ispan, and the span `retrieve_i` asks has helpers of its own name.
    let (mut ispan_helpers, mut asked_helpers) = (0, 0);
    for line in codec.lines().filter(|line| line.trim_start().starts_with("fn ") || line.trim_start().starts_with("pub(super) fn ") || line.trim_start().starts_with("pub(crate) fn ")) {
        let name = line.split("fn ").nth(1).and_then(|rest| rest.split(['(', '<']).next()).unwrap_or_default();
        if name.contains("asked_ispan") {
            asked_helpers += 1;
            assert!(line.contains("AskedIspan"), "a helper named for the asked span reads or writes it: {line}");
        } else if ["ispans", "p_ispan", "p_ispans", "j_ispan", "j_ispans"].contains(&name) {
            ispan_helpers += 1;
            assert!(!line.contains("AskedIspan"), "a helper named for the ispan reads or writes no asked span: {line}");
        }
    }
    assert!(ispan_helpers >= 2 && asked_helpers >= 2, "the codec's helpers of both kinds are found: {ispan_helpers} of the ispan, {asked_helpers} of the asked span");
}

/// Checks the doc states a link read's state and the type lookup's home.
///
/// §The response envelope, `link_value`; the type lookup's example
/// (§Link discovery reads); §A first board. Every `link_value` example's every entry carries
/// `retracted_at`, a position or `null`, and `null` wherever its `link` is; one
/// example shows a retracted link; and each parses and marshals to itself
/// through the codec's own fixtures (`doc_response_examples…`). The lookup
/// of a type's name — the `find_links_ftt`
/// example whose `ty` is the meta-type, and the first board's frame — names the
/// registry document's unit span as its `home`, and no example or frame of it
/// leaves `home` `"any"`.
#[test]
fn doc_states_a_link_reads_state_and_the_type_lookups_home() {
    let examples: Vec<(String, serde_json::Value)> = blocks()
        .into_iter()
        .filter(|(kind, name, _)| kind == "response" && name.starts_with("link_value") && name != "link_value_page")
        .map(|(_, name, body)| (name, serde_json::from_str(&body).expect("a link_value example is JSON")))
        .collect();
    assert_eq!(examples.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(), ["link_value", "link_value_null", "link_value_two"], "the list answer's three examples");
    let mut retracted = 0;
    for (name, example) in &examples {
        for entry in example["links"].as_array().unwrap_or_else(|| panic!("{name}: entries")) {
            let state = entry.get("retracted_at").unwrap_or_else(|| panic!("{name}: every entry carries `retracted_at`: {entry}"));
            assert!(state.is_null() || state.is_u64(), "{name}: a position or null: {entry}");
            assert!(!entry["link"].is_null() || state.is_null(), "{name}: null wherever `link` is: {entry}");
            retracted += usize::from(state.is_u64());
        }
        assert_eq!(String::from_utf8(JsonCodec.marshal(&fixture(name))).expect("UTF-8"), serde_json::to_string(example).expect("JSON"), "{name}: the example is what the codec marshals");
    }
    assert_eq!(retracted, 1, "one example shows a retracted link");
    // The type lookup: the example whose `ty` is the meta-type, and the
    // first board's frame.
    const META_TYPE: &str = "1.1.0.1.0.1.0.3.50";
    let registry = serde_json::json!([{"start": "1.1.0.1.0.1", "width": "0.0.0.0.0.1"}]);
    let lookups: Vec<serde_json::Value> = blocks()
        .into_iter()
        .filter(|(kind, name, _)| kind == "request" && name == "find_links_ftt")
        .map(|(_, _, body)| serde_json::from_str::<serde_json::Value>(&body).expect("a request example is JSON"))
        .filter(|frame| frame["q"]["ty"][0]["start"] == META_TYPE)
        .collect();
    assert_eq!(lookups.len(), 1, "the type lookup's one example");
    assert_eq!(lookups[0]["q"]["home"], registry, "the lookup names the registry document's unit span as its home");
    let first_board = prose("\n## A first board, end to end", &[]);
    assert!(first_board.contains(r#""home": [{"start": "1.1.0.1.0.1", "width": "0.0.0.0.0.1"}]"#), "the first board's lookup names the registry document's home");
    let whole = wire_md().split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(!whole.contains(&format!(r#""home":"any","to":[{{"start":"1.1.0.1.0.1.0.3.13","width":"0.0.0.0.0.0.0.0.1"}}],"ty":[{{"start":"{META_TYPE}""#)), "no example of the lookup leaves its home `any`");
    assert!(!first_board.contains(r#""from": "any", "home": "any", "to": [{"start": "1.1.0.1.0.1.0.3.13""#), "no frame of the first board's lookup leaves its home `any`");
}
