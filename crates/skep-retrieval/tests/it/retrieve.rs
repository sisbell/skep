//! §A RETRIEVEV (ASN-0115): exact per-position delivery in submitted order —
//! a run of single-byte positions as one `Bytes` item, an atom as its own
//! `Content` item, the seams between them kept, an ispan whose I-extent holds a
//! key off its chain delivered whole — each stored atom delivered itself and
//! never a copy of its bytes, R6's silent degradations, the whole-request
//! gate, the delivery budget and the caller's weigher with what each says
//! fits, a value given by its length, the masked form's per-origin consult,
//! asked once per ispan, and the withheld item an ispan whose origin is not
//! registered takes, asking nothing.

use std::cell::RefCell;

use skep_address::{ordinal, Address, Nat, Span};
use skep_arrangement::AsOf;
use skep_arrangement::{seat_link, Deposit, HasM5, VSpec, Vstream};
use skep_content::HasContent;
use skep_namespace::{HasM3, PrincipalId};
use skep_retrieval::{
    Delivery, DeliveryItem, Overweight, Query, RetrieveError, Spec, SpanFault,
    MAX_COMPARE_OPERAND_BLOCKS, MAX_DELIVERY_ITEMS,
};

use crate::common::*;

#[test]
fn retrieve_v_delivers_one_item_per_position_in_v_order_with_verbatim_bytes() {
    // ASN-0115 R2/R3: exact per-position delivery, ascending V, bytes
    // verbatim (M4 permanence/faithfulness) — the three per-byte values are
    // one stretch in M4 and one `Bytes` item here, standing for the three
    // positions; a window inside it is clipped to the positions named.
    let k = mem_kernel();
    insert3(&k);
    let s = k.snapshot();
    let q = Query::new(&s);
    let got = ok_of(q.retrieve_v(&[spec(doc1(), vspan(1, 1, 3))]));
    assert_eq!(got, Delivery(vec![text(b"abc")]));
    assert_eq!(positions(&got), 3);
    assert_eq!(ok_of(q.retrieve_v(&[spec(doc1(), vspan(1, 2, 1))])), Delivery(vec![text(b"b")]));
}

#[test]
fn retrieve_v_concatenates_per_spec_in_submitted_order_without_dedup() {
    // ASN-0115 R5/R8: per-spec concatenation in the ORDER submitted, no
    // merge, no global sort; a repeated spec repeats its contribution — and
    // two specs' ispans are two items even where they would coalesce as one
    // ispan, since each spec is delivered on its own.
    let k = mem_kernel();
    insert3(&k);
    let s = k.snapshot();
    let q = Query::new(&s);
    let got = ok_of(q.retrieve_v(&[
        spec(doc1(), vspan(1, 2, 2)),
        spec(doc1(), vspan(1, 1, 1)),
        spec(doc1(), vspan(1, 1, 1)),
    ]));
    assert_eq!(got, Delivery(vec![text(b"bc"), text(b"a"), text(b"a")]));
}

#[test]
fn retrieve_v_delivers_link_positions_as_address_references() {
    // ASN-0115 R3 link case: a link position's reference IS the address —
    // M4 is never consulted for it.
    let k = mem_kernel();
    insert3(&k);
    seat_link(&k, &doc1(), &la(1)).expect("seat commits");
    seat_link(&k, &doc1(), &la(2)).expect("seat commits");
    let s = k.snapshot();
    let q = Query::new(&s);
    let got = ok_of(q.retrieve_v(&[spec(doc1(), vspan(2, 1, 2)), spec(doc1(), vspan(1, 1, 1))]));
    assert_eq!(
        got,
        Delivery(vec![DeliveryItem::Ref(la(1)), DeliveryItem::Ref(la(2)), text(b"a")])
    );
}

#[test]
fn retrieve_v_delivers_a_mixed_insert_as_bytes_content_bytes_across_the_seams() {
    // THE SEAM, driven: the mixed insert `["abc", {"atom":"XY"}, "def"]` is
    // one ispan by I-adjacency and three entries in M4 — a stretch, a value, a
    // stretch — and RETRIEVEV delivers it as `Bytes`, `Content`, `Bytes`, the
    // widths 3 / 1 / 3, seven positions; a window crossing both seams from
    // one byte before the first is delivered piece by piece the same way.
    let k = mem_kernel();
    let vs = Vstream::new(&k);
    vs.insert(
        P1,
        &doc1(),
        vp(1, 1),
        vec![val(b"a"), val(b"b"), val(b"c"), val(b"XY"), val(b"d"), val(b"e"), val(b"f")],
        Deposit::Undeclared,
        AsOf::Typed(k.current_seq()),
    )
    .expect("insert commits");
    let s = k.snapshot();
    assert_eq!(s.world().content().len(), 3, "the premise: a stretch, an atom, a stretch");
    assert_eq!(s.world().m5().content_ispan_count(&doc1()), 1, "the premise: one ispan");
    let q = Query::new(&s);
    let got = ok_of(q.retrieve_v(&[spec(doc1(), vspan(1, 1, 7))]));
    assert_eq!(
        got,
        Delivery(vec![text(b"abc"), DeliveryItem::Content(val(b"XY")), text(b"def")])
    );
    assert_eq!(positions(&got), 7);
    assert_eq!(
        ok_of(q.retrieve_v(&[spec(doc1(), vspan(1, 3, 3))])),
        Delivery(vec![text(b"c"), DeliveryItem::Content(val(b"XY")), text(b"d")])
    );
}

#[test]
fn retrieve_v_delivers_an_ispan_whose_extent_holds_a_key_off_its_chain() {
    // M4's run read (`ContentStore::pieces`), driven: a key that extends an
    // ispan's address — `D·0·1·4·7`, under the atom at ca4, stored by M4's
    // test-only `write`, since no mint issues one — sorts inside the ispan's
    // I-extent and holds none of its positions. RETRIEVEV walks the ispan's
    // pieces and asks `covered` after; the walk passes over the key, so the
    // mixed insert is delivered whole, `Bytes`, `Content`, `Bytes`, and the
    // S3★ assertion holds.
    let k = mem_kernel();
    let vs = Vstream::new(&k);
    vs.insert(
        P1,
        &doc1(),
        vp(1, 1),
        vec![val(b"a"), val(b"b"), val(b"c"), val(b"XY"), val(b"d"), val(b"e"), val(b"f")],
        Deposit::Undeclared,
        AsOf::Typed(k.current_seq()),
    )
    .expect("insert commits");
    skep_content::write(&k, &a(&[1, 0, 1, 0, 1, 0, 1, 4, 7]), val(b"i"))
        .expect("M4's test-only write commits: nothing covers the key");
    let s = k.snapshot();
    assert_eq!(
        s.world().content().len(),
        4,
        "the premise: a stretch, an atom, the key off the chain, a stretch"
    );
    assert_eq!(s.world().m5().content_ispan_count(&doc1()), 1, "the premise: one ispan");
    let q = Query::new(&s);
    assert_eq!(
        ok_of(q.retrieve_v(&[spec(doc1(), vspan(1, 1, 7))])),
        Delivery(vec![text(b"abc"), DeliveryItem::Content(val(b"XY")), text(b"def")])
    );
}

#[test]
fn retrieve_v_degrades_silently_where_r6_mandates() {
    // ASN-0115 R6: gaps/overruns clip, a depth-incompatible (#start ≥ 3)
    // span and a foreign subspace yield empty contributions, a
    // registered-empty document yields empty — the request still SUCCEEDS.
    let k = mem_kernel();
    insert3(&k);
    let s = k.snapshot();
    let q = Query::new(&s);
    // Empty spec-set ⇒ Ok(empty).
    assert_eq!(ok_of(q.retrieve_v(&[])), Delivery(vec![]));
    // Overrun clips (accept-and-intersect upstream).
    let got = ok_of(q.retrieve_v(&[spec(doc1(), vspan(1, 2, 10))]));
    assert_eq!(got, Delivery(vec![text(b"bc")]));
    // Depth-incompatible: well-formed, passes the gate, resolves to ⟨⟩ —
    // the good spec's contribution survives beside it.
    let got = ok_of(q.retrieve_v(&[spec(doc1(), deep_span(1)), spec(doc1(), vspan(1, 1, 1))]));
    assert_eq!(got, Delivery(vec![text(b"a")]));
    // Foreign subspace: force-emptied upstream, never an error here.
    assert_eq!(
        ok_of(q.retrieve_v(&[spec(doc1(), vspan(3, 1, 1))])),
        Delivery(vec![])
    );
    // Registered-empty document contributes nothing.
    assert_eq!(
        ok_of(q.retrieve_v(&[spec(doc2(), vspan(1, 1, 1))])),
        Delivery(vec![])
    );
}

#[test]
fn retrieve_v_delivers_every_ispan_of_a_multi_block_document_in_v_order() {
    // ASN-0115 R3/R8: exactness is per ACTIVE V-POSITION, over every block
    // the span resolves to — a transcluding document resolves to several
    // ispans, and an address at two V-positions is delivered twice.
    let k = mem_kernel();
    three_ispans(&k);
    let s = k.snapshot();
    let q = Query::new(&s);
    assert_eq!(
        ok_of(q.retrieve_v(&[spec(doc2(), vspan(1, 1, 4))])),
        Delivery(vec![
            text(b"x"),  // doc2's own block
            text(b"ab"), // transcluded [ca1, ca2], one piece of doc1's stretch
            text(b"a"),  // ca1 a second time — R8, no dedup
        ])
    );
}

#[test]
fn retrieve_v_delivers_each_stored_atom_itself_and_a_stretch_piece_as_one_allocation() {
    // §A's cost argument: a content item for an ATOM is an `Arc` clone of
    // the value M4 stores — one pointer per item however many bytes the value
    // holds — so a delivery naming one value many times (R8: no dedup) costs
    // its item count and not the bytes repeated. `Val::as_bytes` borrows the
    // value's one allocation, so the value itself and a copy are told apart
    // by address, which no `==` on a delivery can do. A run of single-byte
    // positions is delivered as one `Bytes` item per piece — one allocation
    // of the piece's width, fewer than the per-position refcount bumps it
    // replaces — holding the same bytes.
    let k = mem_kernel();
    let vs = Vstream::new(&k);
    vs.insert(P1, &doc1(), vp(1, 1), vec![val(b"hello")], Deposit::Undeclared, AsOf::Typed(k.current_seq()))
        .expect("an atom commits");
    for at in [1, 2] {
        vs.copy(P1, &doc2(), vp(1, at), &[VSpec { source: doc1(), span: vspan(1, 1, 1) }], AsOf::Typed(k.current_seq()))
            .expect("copy commits");
    }
    let s = k.snapshot();
    let q = Query::new(&s);
    let stored = s.world().content().value_at(ca(1).tumbler()).expect("ca1 is stored");
    let delivery = ok_of(q.retrieve_v(&[
        spec(doc1(), vspan(1, 1, 1)),
        spec(doc2(), vspan(1, 1, 1)),
        spec(doc2(), vspan(1, 2, 1)),
    ]));
    assert_eq!(delivery.len(), 3);
    for item in &delivery {
        let DeliveryItem::Content(v) = item else {
            panic!("ca1 is an atom, delivered as {item:?}");
        };
        assert!(
            std::ptr::eq(v.as_bytes(), stored.as_bytes()),
            "a delivered {v:?} is a copy of the stored value's bytes, not the value"
        );
    }
    // The stretch: three per-byte values, one piece, one item of three bytes.
    let k = mem_kernel();
    insert3(&k);
    let s = k.snapshot();
    let q = Query::new(&s);
    let delivery = ok_of(q.retrieve_v(&[spec(doc1(), vspan(1, 1, 3)), spec(doc1(), vspan(1, 1, 3))]));
    let [DeliveryItem::Bytes(first), DeliveryItem::Bytes(second)] = delivery.as_slice() else {
        panic!("two byte-run items: {delivery:?}");
    };
    assert_eq!((&first[..], &second[..]), (&b"abc"[..], &b"abc"[..]));
}

#[test]
fn retrieve_v_delivers_content_a_source_document_has_deleted() {
    // §Invariants: delivered content is permanent and faithful — M4 has no
    // delete, so a position a source document dropped still delivers its
    // bytes wherever it remains arranged. A document emptied by deletion is
    // registered-empty, which is a success, not a rejection.
    let k = mem_kernel();
    let vs = three_ispans(&k);
    vs.delete(P1, &doc1(), vp(1, 1), n(3), AsOf::Typed(k.current_seq()))
        .expect("delete commits"); // doc1 drops all three
    let s = k.snapshot();
    let q = Query::new(&s);
    assert_eq!(
        ok_of(q.retrieve_v(&[spec(doc1(), vspan(1, 1, 3))])),
        Delivery::default()
    );
    assert_eq!(ok_of(q.retrieve_v(&[spec(doc2(), vspan(1, 2, 2))])), Delivery(vec![text(b"ab")]));
}

#[test]
fn retrieve_v_masked_withholds_each_unreadable_ispan_at_its_own_position() {
    // PUB-6.41/6.58, the door M10 calls: an ispan whose ORIGIN the reader may
    // not read is one `Withheld` item at the ispan's own position, carrying the
    // origin and the ispan's width — and two masked ispans sharing an origin are
    // two items, never one of the summed width. M6 decides nothing about who
    // may read: it applies the predicate it is handed, per ispan.
    let k = mem_kernel();
    three_ispans(&k); // doc2 = [x][ca1, ca2][ca1]: origins doc2, doc1, doc1
    let s = k.snapshot();
    let q = Query::new(&s);
    let not_doc1 = |d: &Address| *d != doc1();
    assert_eq!(
        ok_of(masked(&q, &[spec(doc2(), vspan(1, 1, 4))], &not_doc1)),
        Delivery(vec![
            text(b"x"),
            DeliveryItem::Withheld {
                origin: doc1(),
                width: n(2)
            },
            DeliveryItem::Withheld {
                origin: doc1(),
                width: n(1)
            },
        ])
    );
    // The consult is on the ispan's ORIGIN, not the document named: masking
    // doc2 withholds its own ispan and delivers the transcluded ones.
    assert_eq!(
        ok_of(masked(&q, &[spec(doc2(), vspan(1, 1, 4))], &|d| *d != doc2())),
        Delivery(vec![
            DeliveryItem::Withheld {
                origin: doc2(),
                width: n(1)
            },
            text(b"ab"),
            text(b"a"),
        ])
    );
    // The identity predicate IS the unmasked door.
    assert_eq!(
        ok_of(masked(&q, &[spec(doc2(), vspan(1, 1, 4))], &|_| true)),
        ok_of(q.retrieve_v(&[spec(doc2(), vspan(1, 1, 4))]))
    );
    // The width withheld is the WINDOW's share of the ispan, not the ispan's
    // whole: positions 3..4 cut the second ispan to one position.
    let delivery = ok_of(masked(&q, &[spec(doc2(), vspan(1, 3, 2))], &not_doc1));
    assert_eq!(
        delivery,
        Delivery(vec![
            DeliveryItem::Withheld {
                origin: doc1(),
                width: n(1)
            },
            DeliveryItem::Withheld {
                origin: doc1(),
                width: n(1)
            },
        ])
    );
    // Every ispan of that window is masked, so it delivers nothing — and is
    // NOT empty: `is_empty` asks whether the delivery carries any item, and
    // each withheld ispan is one (`Delivery::is_empty`'s card).
    assert!(
        !delivery.is_empty(),
        "an all-masked delivery carries its withheld items: {delivery:?}"
    );
    // A delivery counts a withheld ispan ONCE, however many positions it spans.
    assert_eq!(
        ok_of(masked(&q, &[spec(doc2(), vspan(1, 1, 4))], &not_doc1)).len(),
        3
    );
}

#[test]
fn retrieve_v_masked_withholds_a_link_ispan_against_its_home_document() {
    // A link ispan is consulted like any other ispan — against its ORIGIN, which
    // for a link is its home (CL-OWN, no special case) — and withheld whole.
    // The consult is NOT redundant with the caller's consult on the document
    // named: under head-float the ispan delivered is the head's, and its home
    // is the head, not the address asked about.
    let k = mem_kernel();
    let vs = deposit3(&k);
    let (fork, _) = vs
        .version(PrincipalId(1), &pdoc(), None)
        .expect("fork commits");
    assert_eq!(fork, vdoc());
    seat_link(&k, &fork, &vla(1)).expect("seat commits");
    let s = k.snapshot();
    let q = Query::new(&s);
    // Named pdoc, the head's link ispan is delivered, and its home is the fork.
    assert_eq!(
        ok_of(q.retrieve_v(&[spec(pdoc(), vspan(2, 1, 1))])),
        Delivery(vec![DeliveryItem::Ref(vla(1))])
    );
    assert_eq!(
        ok_of(masked(&q, &[spec(pdoc(), vspan(2, 1, 1))], &|d| *d != vdoc())),
        Delivery(vec![DeliveryItem::Withheld {
            origin: vdoc(),
            width: n(1)
        }])
    );
    // Masking the address NAMED withholds nothing: no delivered ispan
    // originates there.
    assert_eq!(
        ok_of(masked(&q, &[spec(pdoc(), vspan(2, 1, 1))], &|d| *d != pdoc())),
        Delivery(vec![DeliveryItem::Ref(vla(1))])
    );
}

#[test]
fn retrieve_v_masked_consults_its_predicate_after_the_gate_and_once_per_resolved_ispan() {
    // `retrieve_v_masked`'s card, the clauses M10 relies on about WHEN and OF
    // WHAT its predicate is asked: only after the gate has passed the WHOLE
    // request (a rejected request consults it of nothing), and then once per
    // resolved ispan, in delivery order, of the ispan's origin — three consults
    // for four positions, and an ispan cut by the window still one.
    let k = mem_kernel();
    three_ispans(&k); // doc2 = [x][ca1, ca2][ca1]: origins doc2, doc1, doc1
    let s = k.snapshot();
    let q = Query::new(&s);
    let asked: RefCell<Vec<Address>> = RefCell::new(Vec::new());
    let recording = |d: &Address| {
        asked.borrow_mut().push(d.clone());
        true
    };
    // Rejected on its SECOND spec: the first, which would resolve to three
    // ispans, is not resolved and its origins are not consulted.
    let _ = err_of(masked(&q, &[
            spec(doc2(), vspan(1, 1, 4)),
            spec(unregistered(), vspan(1, 1, 1)),
        ],
        &recording,
    ));
    assert!(
        asked.borrow().is_empty(),
        "a rejected request consults the predicate of nothing"
    );
    // Answered whole: once per ispan, in ispan order, of each ispan's origin —
    // doc2, the document named, among them as its own ispan's origin.
    let _ = ok_of(masked(&q, &[spec(doc2(), vspan(1, 1, 4))], &recording));
    assert_eq!(*asked.borrow(), vec![doc2(), doc1(), doc1()]);
    // A window cutting an ispan consults it once; a second spec of the same
    // origin consults again — per ispan, never memoized per origin.
    asked.borrow_mut().clear();
    let _ = ok_of(masked(&q, &[spec(doc2(), vspan(1, 3, 1)), spec(doc1(), vspan(1, 1, 3))],
        &recording,
    ));
    assert_eq!(*asked.borrow(), vec![doc1(), doc1()]);
}

#[test]
fn retrieve_v_masked_consults_its_predicate_of_the_floated_ispans_origin_not_of_the_address_named() {
    // The same card: the predicate is asked of ORIGIN documents alone — which
    // may be a version address — and of the document named only where it is
    // some ispan's origin. Named pdoc, the head's one link ispan is delivered,
    // and its home, the fork, is the one document asked about; pdoc, the
    // origin of no ispan delivered, is asked about nowhere.
    let k = mem_kernel();
    let vs = deposit3(&k);
    let (fork, _) = vs
        .version(PrincipalId(1), &pdoc(), None)
        .expect("fork commits");
    seat_link(&k, &fork, &vla(1)).expect("seat commits");
    let s = k.snapshot();
    let q = Query::new(&s);
    let asked: RefCell<Vec<Address>> = RefCell::new(Vec::new());
    let recording = |d: &Address| {
        asked.borrow_mut().push(d.clone());
        true
    };
    let _ = ok_of(masked(&q, &[spec(pdoc(), vspan(2, 1, 1))], &recording));
    assert_eq!(*asked.borrow(), vec![vdoc()]);
}

#[test]
fn retrieve_v_withholds_an_ispan_whose_origin_is_not_registered_without_asking_its_predicate() {
    // `retrieve_v`'s and `retrieve_v_masked`'s cards (PUB-1.57, PUB-6.37,
    // RES-162): an ispan whose ORIGIN — M1's `document_of` of its I-start — is
    // not a registered document takes the withheld arm directly, one item at
    // its own position carrying that origin and the ispan's width, and the
    // predicate, contracted to registered documents, is never asked about it;
    // the all-true door withholds it too. RES-162's case is the unheld origin
    // at a mirror that never held the draft a published window names;
    // `unheld_origin_head` reaches the same arm on one node.
    let k = mem_kernel();
    unheld_origin_head(&k); // pdoc's head vdoc = [pca1][two positions under the unheld member]
    let s = k.snapshot();
    let q = Query::new(&s);
    assert!(
        !s.world().m3().is_registered_document(&unheld_member()),
        "the premise: the second ispan's origin is registered nowhere on this node"
    );
    let want = Delivery(vec![
        text(b"a"),
        DeliveryItem::Withheld {
            origin: unheld_member(),
            width: n(2),
        },
    ]);
    // Read through the published document, as the edition's reader reads it.
    assert_eq!(ok_of(q.retrieve_v(&[spec(pdoc(), vspan(1, 1, 3))])), want);
    let asked: RefCell<Vec<Address>> = RefCell::new(Vec::new());
    let recording = |d: &Address| {
        asked.borrow_mut().push(d.clone());
        true
    };
    assert_eq!(
        ok_of(masked(&q, &[spec(pdoc(), vspan(1, 1, 3))], &recording)),
        want
    );
    // Asked about the registered origin — the control that the consult runs
    // here at all — and never about the unregistered one.
    assert_eq!(*asked.borrow(), vec![pdoc()]);
}

#[test]
fn retrieve_v_delivers_exactly_the_spans_intersection_with_the_bound_prefix() {
    // ASN-0115 R3 + R6 as the LAW they are: for every well-formed
    // ordinal-level span, the delivery is the document's V-sequence clipped
    // to [start, start + width) ∩ [1, n_C] — never an error, never a clamp to
    // anything else. Enumerated over the whole grid, so the boundaries no
    // hand-picked example visits (a start past the last position, a width
    // landing exactly on the end) are visited too.
    // Two inserts, so M4 holds two stretches — `abc` and `d` — under one
    // arranged ispan (the fresh addresses are I-adjacent): a window over both
    // is delivered as two pieces, one per stretch.
    let k = mem_kernel();
    let vs = insert3(&k);
    vs.insert(P1, &doc1(), vp(1, 4), vec![val(b"d")], Deposit::Undeclared, AsOf::Typed(k.current_seq()))
        .expect("insert commits");
    let s = k.snapshot();
    assert_eq!(s.world().m5().content_ispan_count(&doc1()), 1, "the premise: one arranged ispan");
    assert_eq!(s.world().content().len(), 2, "the premise: two stretches");
    let q = Query::new(&s);
    let bytes: [u8; 4] = *b"abcd";
    for start in 1..=6u32 {
        // Width 0 is not constructible: T12 forbids a zero width.
        for width in 1..=6u32 {
            let covered: Vec<u32> =
                (start..start + width).filter(|p| (1..=4).contains(p)).collect();
            let mut want: Vec<DeliveryItem> = Vec::new();
            let first_stretch: Vec<u8> =
                covered.iter().filter(|&&p| p <= 3).map(|&p| bytes[p as usize - 1]).collect();
            if !first_stretch.is_empty() {
                want.push(text(&first_stretch));
            }
            if covered.contains(&4) {
                want.push(text(b"d"));
            }
            assert_eq!(
                ok_of(q.retrieve_v(&[spec(doc1(), vspan(1, start, width))])),
                Delivery(want),
                "span [1,{start}] x [0,{width}] over a four-position document"
            );
        }
    }
}

#[test]
fn retrieve_v_rejects_the_whole_request_on_any_malformed_spec() {
    // ASN-0115 well-formedness precondition: one bad spec rejects the WHOLE
    // request; the fault names the spec index; DocNotRegistered is checked
    // before the span gate within each spec.
    let k = mem_kernel();
    insert3(&k);
    let s = k.snapshot();
    let q = Query::new(&s);
    // Unregistered document — the error carries the offending address.
    assert!(matches!(
        err_of(q.retrieve_v(&[spec(unregistered(), vspan(1, 1, 1))])),
        RetrieveError::DocNotRegistered(d) if d == unregistered()
    ));
    // Registered-before-gate: an unregistered doc with a malformed span
    // still reports DocNotRegistered.
    assert!(matches!(
        err_of(q.retrieve_v(&[spec(unregistered(), not_ordinal_level_span())])),
        RetrieveError::DocNotRegistered(d) if d == unregistered()
    ));
    // Each SpanFault, with index attribution (the good spec at 0 does not
    // save the request — whole-request rejection).
    assert!(matches!(
        err_of(q.retrieve_v(&[
            spec(doc1(), vspan(1, 1, 1)),
            spec(doc1(), not_ordinal_level_span())
        ])),
        RetrieveError::MalformedSpec {
            index: 1,
            fault: SpanFault::NotOrdinalLevel
        }
    ));
    let not_uniform = Span::new(t(&[1, 1]), t(&[1])).expect("T12-legal");
    assert!(matches!(
        err_of(q.retrieve_v(&[spec(doc1(), not_uniform)])),
        RetrieveError::MalformedSpec {
            index: 0,
            fault: SpanFault::NotLevelUniform
        }
    ));
    let zeroed = Span::new(t(&[1, 0, 1]), t(&[0, 0, 1])).expect("T12-legal");
    assert!(matches!(
        err_of(q.retrieve_v(&[spec(doc1(), zeroed)])),
        RetrieveError::MalformedSpec {
            index: 0,
            fault: SpanFault::StartNotZeroFree
        }
    ));
    let shallow = Span::new(t(&[5]), t(&[1])).expect("T12-legal");
    assert!(matches!(
        err_of(q.retrieve_v(&[spec(doc1(), shallow)])),
        RetrieveError::MalformedSpec {
            index: 0,
            fault: SpanFault::StartTooShallow
        }
    ));
}

/// The refusal at the budget in positions, `fits` of them let by.
fn past_positions(fits: Nat) -> RetrieveError {
    RetrieveError::TooManyItems { budget: MAX_DELIVERY_ITEMS as u64, fits }
}

/// A weigher that lets `most` items in and refuses the next at a budget of 7,
/// `fits` of that item's positions fitting still.
fn lets_in(most: usize, fits: u64) -> impl FnMut(&DeliveryItem) -> Result<(), Overweight> {
    let mut asked = 0;
    move |_| {
        asked += 1;
        if asked > most {
            return Err(Overweight { budget: 7, fits });
        }
        Ok(())
    }
}

#[test]
fn a_delivery_stops_at_the_item_its_weigher_refuses_before_it_is_kept() {
    // Many items, each in an ispan of its own: the weigher is asked of each
    // item in order and `readable` of each ispan's origin, and neither is
    // asked past the third, which the weigher refuses. The request is refused
    // whole, by the weigher's own budget.
    let k = mem_kernel();
    fragmented_doc2(&k); // doc2 = 8192 one-position ispans
    let s = k.snapshot();
    let q = Query::new(&s);
    let (origins, weighed) = (RefCell::new(0), RefCell::new(Vec::new()));
    let mut third = lets_in(2, 0);
    let refused = err_of(q.retrieve_v_masked(
        &[spec(doc2(), vspan(1, 1, 8192))],
        &|_| {
            *origins.borrow_mut() += 1;
            true
        },
        None,
        &mut |item| {
            weighed.borrow_mut().push(item.clone());
            third(item)
        },
    ));
    assert_eq!((*origins.borrow(), weighed.borrow().len()), (3, 3), "no ispan and no item past the one refused");
    assert_eq!(refused, RetrieveError::TooManyItems { budget: 7, fits: n(2) });
    let first = ok_of(q.retrieve_v(&[spec(doc2(), vspan(1, 1, 3))]));
    assert_eq!(*weighed.borrow(), first.0, "each item weighed as it would be kept");
}

#[test]
fn what_fits_counts_the_positions_the_request_names() {
    // doc2 = [x][ca1, ca2][ca1], four positions. Whatever ends the delivery,
    // the count is over the specs' own spans, end to end in the order sent: a
    // withheld ispan at its width, a position that holds nothing as one, a
    // spec before at the whole width it names, and of the run refused as many
    // bytes as still fit.
    let k = mem_kernel();
    three_ispans(&k);
    let s = k.snapshot();
    let q = Query::new(&s);
    let not_doc1 = |d: &Address| *d != doc1();
    let fits = |specs: &[Spec], readable: &dyn Fn(&Address) -> bool, most: usize, part: u64| {
        match err_of(q.retrieve_v_masked(specs, readable, None, &mut lets_in(most, part))) {
            RetrieveError::TooManyItems { budget: 7, fits } => fits,
            other => panic!("{other:?}"),
        }
    };
    let whole = || spec(doc2(), vspan(1, 1, 4));
    let all = |_: &Address| true;
    assert_eq!(fits(&[whole()], &all, 0, 1), n(1), "part of the first item");
    assert_eq!(fits(&[whole()], &all, 1, 0), n(1), "the first ispan");
    assert_eq!(fits(&[whole()], &all, 1, 1), n(2), "the first ispan, and one byte of the run after it");
    assert_eq!(fits(&[whole()], &not_doc1, 2, 0), n(3), "a withheld ispan at its two positions");
    // Past the document's end: two positions of the first spec hold nothing,
    // and a spec of nothing at all counts every position it names. So does one
    // whose depth no position has.
    let past_the_end = spec(doc2(), vspan(1, 1, 6));
    assert_eq!(fits(&[past_the_end, whole()], &all, 4, 0), n(6 + 1));
    let nothing = || spec(doc2(), vspan(1, 1_000, 1_000));
    assert_eq!(fits(&[nothing(), nothing(), whole()], &all, 0, 0), n(2_000));
    let deep = spec(doc2(), deep_span(1));
    let named = ordinal(deep.span.width()).clone();
    assert_eq!(fits(&[deep, whole()], &all, 1, 0), named + n(1));
}

#[test]
fn what_fits_at_the_budget_in_positions_is_counted_the_same_way() {
    // doc2 = doc1's 64 positions, 4096 times. What the budget lets by is that
    // many positions of what is delivered, but a withheld ispan costs it one
    // and counts 64, and what holds nothing costs it none and counts all.
    let k = mem_kernel();
    let vs = Vstream::new(&k);
    vs.insert(P1, &doc1(), vp(1, 1), vec![val(b"x"); 64], Deposit::Undeclared, AsOf::Typed(k.current_seq())).expect("insert commits");
    let whole = VSpec { source: doc1(), span: vspan(1, 1, 64) };
    vs.copy(P1, &doc2(), vp(1, 1), &vec![whole; 4096], AsOf::Typed(k.current_seq())).expect("copy commits");
    let s = k.snapshot();
    let q = Query::new(&s);
    let budget = u32::try_from(MAX_DELIVERY_ITEMS).expect("the budget fits a u32");
    let named = 1u32 << 18;
    let all = spec(doc2(), vspan(1, 1, named));
    let nothing = spec(doc2(), vspan(1, named + 1, 500));
    assert_eq!(err_of(q.retrieve_v(&[nothing.clone(), all.clone()])), past_positions(n(500 + budget)));
    // One position short of an ispan's edge: the last ispan let by is parted.
    assert_eq!(err_of(q.retrieve_v(&[spec(doc2(), vspan(1, 1, 1)), all.clone()])), past_positions(n(budget)));
    // Withheld ispans alone, one item each: past the budget only in number.
    let many = vec![all.clone(); 33];
    assert_eq!(
        err_of(masked(&q, &many, &|_| false)),
        past_positions(n(64) * n(budget)),
        "131,072 withheld ispans of 64 positions"
    );
    // What fits is what is answered: that many of the positions, asked again.
    assert_eq!(positions(&ok_of(q.retrieve_v(&[nothing, spec(doc2(), vspan(1, 1, budget))]))), MAX_DELIVERY_ITEMS);
}

#[test]
fn a_value_longer_than_the_request_wants_is_delivered_by_its_length() {
    // An atom of three bytes between two runs. At its own length it comes
    // whole; one byte less and its length stands at its one position; and a
    // single byte is a run's whatever is wanted, stored alone or in a
    // stretch.
    let k = mem_kernel();
    let vs = Vstream::new(&k);
    vs.insert(P1, &doc1(), vp(1, 1), vec![val(b"a"), val(b"b"), val(b"XYZ"), val(b"c")], Deposit::Undeclared, AsOf::Typed(k.current_seq()))
        .expect("insert commits");
    let s = k.snapshot();
    let q = Query::new(&s);
    let read = |longest: Option<u64>| ok_of(q.retrieve_v_masked(&[spec(doc1(), vspan(1, 1, 4))], &|_| true, longest, &mut |_| Ok(())));
    let whole = Delivery(vec![text(b"ab"), DeliveryItem::Content(val(b"XYZ")), text(b"c")]);
    for longest in [None, Some(3), Some(4), Some(u64::MAX)] {
        assert_eq!(read(longest), whole, "{longest:?}");
    }
    for longest in [Some(0), Some(1), Some(2)] {
        let marked = read(longest);
        assert_eq!(marked, Delivery(vec![text(b"ab"), DeliveryItem::LongValue { bytes: 3 }, text(b"c")]), "{longest:?}");
        assert_eq!(positions(&marked), 4, "one position still");
    }
}

#[test]
fn retrieve_v_refuses_a_delivery_past_its_budget_whole() {
    // `MAX_DELIVERY_ITEMS`' card: a document's extent is VIRTUAL — one COPY
    // of 4096 specs places a 64-position ispan 4096 times, 2^18 positions from
    // 64 stored values — so ONE spec names a delivery the request's size says
    // nothing about. Exactly the budget is delivered, completely; one
    // position more is refused whole, never truncated (R3).
    let k = mem_kernel();
    let vs = Vstream::new(&k);
    vs.insert(
        P1,
        &doc1(),
        vp(1, 1),
        vec![val(b"x"); 64],
        Deposit::Undeclared,
        AsOf::Typed(k.current_seq()),
    )
    .expect("insert commits");
    let whole = VSpec {
        source: doc1(),
        span: vspan(1, 1, 64),
    };
    vs.copy(P1, &doc2(), vp(1, 1), &vec![whole; 4096], AsOf::Typed(k.current_seq()))
        .expect("copy commits");
    let s = k.snapshot();
    let q = Query::new(&s);
    assert_eq!(
        s.world().m5().content_count(&doc2()),
        n(1 << 18),
        "the premise: 2^18 positions, past the budget, from 64 stored values"
    );
    let budget = u32::try_from(MAX_DELIVERY_ITEMS).expect("the budget fits a u32");
    // The budget counts POSITIONS: exactly the budget's worth is delivered,
    // as one `Bytes` item per 64-position ispan — 2048 items for 2^17
    // positions, the whole stretch each time.
    let at_budget = ok_of(q.retrieve_v(&[spec(doc2(), vspan(1, 1, budget))]));
    assert_eq!(positions(&at_budget), MAX_DELIVERY_ITEMS);
    assert_eq!(at_budget.len(), MAX_DELIVERY_ITEMS / 64);
    assert!(at_budget.iter().all(|item| *item == text(&[b'x'; 64])));
    let e = err_of(q.retrieve_v(&[spec(doc2(), vspan(1, 1, budget + 1))]));
    assert_eq!(e, past_positions(n(budget)));
    // The refusal names its budget and what of the request fits it, so a
    // client asks for that much, and is answered.
    assert!(e.to_string().contains(&MAX_DELIVERY_ITEMS.to_string()));
    // The budget is the SPEC-SET's: two specs of half the budget and a
    // position more — each under it alone — are refused together.
    let past_half = budget / 2 + 1;
    assert_eq!(
        err_of(q.retrieve_v(&[
            spec(doc2(), vspan(1, 1, past_half)),
            spec(doc2(), vspan(1, 1, past_half)),
        ])),
        past_positions(n(budget))
    );
    // The budget counts ITEMS, and a withheld ispan is one item however many
    // positions it spans: the whole document, every ispan masked, is 4096
    // items and is answered.
    assert_eq!(
        ok_of(masked(&q, &[spec(doc2(), vspan(1, 1, 1 << 18))], &|d| *d != doc1())).len(),
        4096
    );
}

#[test]
fn retrieve_v_answers_a_spec_set_of_specs_past_the_end_of_a_fragmented_document() {
    // What reaching a span costs is no budget's: M5 reaches a span by a
    // descent of the ispan list, so a spec opening past the end of a fragmented
    // document reads no ispan and delivers nothing. Over doc2's 8192 ispans one
    // spec more than `MAX_COMPARE_OPERAND_BLOCKS² / 8192` such specs, a
    // product past that budget's square, is answered with the empty delivery.
    let k = mem_kernel();
    fragmented_doc2(&k); // doc2 = 8192 one-position ispans
    let s = k.snapshot();
    let q = Query::new(&s);
    let ispan_count = s.world().m5().content_ispan_count(&doc2());
    assert_eq!(ispan_count, 8192, "the premise: doc2 is 8192 ispans");
    let many = MAX_COMPARE_OPERAND_BLOCKS * MAX_COMPARE_OPERAND_BLOCKS / ispan_count + 1;
    assert!(ok_of(q.retrieve_v(&vec![spec(doc2(), vspan(1, 8193, 1)); many])).is_empty());
    // Specs that do resolve are delivered wherever along doc2 they reach:
    // the wire's whole 4096 at its first position, and at its last.
    for at in [1u32, 8192] {
        assert_eq!(
            ok_of(q.retrieve_v(&vec![spec(doc2(), vspan(1, at, 1)); 4096])).len(),
            4096,
            "at position {at}"
        );
    }
    // The predicate is consulted of the ispans resolved and of nothing else:
    // a first spec whose one ispan is reached, then the specs past the end,
    // ask it once, of that ispan's origin.
    let asked: RefCell<Vec<Address>> = RefCell::new(Vec::new());
    let recording = |d: &Address| {
        asked.borrow_mut().push(d.clone());
        true
    };
    let mut specs = vec![spec(doc2(), vspan(1, 1, 1))];
    specs.extend(vec![spec(doc2(), vspan(1, 8193, 1)); many]);
    assert_eq!(ok_of(masked(&q, &specs, &recording)).len(), 1);
    assert_eq!(*asked.borrow(), vec![doc1()], "one ispan resolved, one origin asked");
}
