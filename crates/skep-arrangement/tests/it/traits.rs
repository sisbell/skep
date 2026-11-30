//! The public values' standard traits, which a foreign crate cannot add:
//! `Hash` agreeing with `Eq`, the V-span reading, the lent ispan walk, the
//! `Copy` handle, and the `Send + Sync` the request values and every refusal
//! carry.

use skep_address::{Address, Span};
use skep_arrangement::{
    as_ordinal_vspan, is_ordinal_vspan, seat_link, Base, Caller, CopyError, DeleteError, Deposit,
    HasM5, InsertError, PublishError, RearrangeError, Ispan, IspanError, IspanView, Ispans, SeatError,
    SegmentIspan,
    Shot, ShotIspan, ShotTerms, VPos, VSpec, VersionError, Vstream,
};

use crate::common::*;

#[test]
fn the_public_values_key_a_hash_set_by_the_equality_they_compare_on() {
    // A foreign crate cannot add `Hash` to M5's types (the orphan rule), so
    // the promise is witnessed from one: each public value keys a set, and a
    // repeat collapses there exactly as `==` says it should — the agreement
    // between `Hash` and `Eq` every set and map rests on.
    fn one_and_another<T: std::hash::Hash + Eq + Clone + std::fmt::Debug>(one: T, another: T) {
        assert_ne!(one, another);
        let set: std::collections::HashSet<T> = [one.clone(), another, one].into_iter().collect();
        assert_eq!(set.len(), 2, "{set:?}");
    }
    let ispan = |start: &Address, width: u32| Ispan::new(start.clone(), n(width)).expect("an ispan");
    // Two ispans sharing a start are two ispans: an ispan is its start AND width.
    one_and_another(ispan(&ca(1), 2), ispan(&ca(1), 3));
    one_and_another(IspanError::ZeroWidth, IspanError::NotAnElementPosition);
    one_and_another(vp(1, 2), vp(2, 1));
    one_and_another(
        VSpec { source: doc1(), span: vspan(1, 1, 2) },
        VSpec { source: doc2(), span: vspan(1, 1, 2) },
    );
    one_and_another(P1, Caller::System);
    one_and_another(declared(), Deposit::Undeclared);
    // A declaration is the type it names: two classes are two declarations.
    one_and_another(Deposit::Declared(enroll_ty()), Deposit::Declared(retire_ty()));
    one_and_another(shot_ispan(&pdoc(), &pca(1), 1), shot_ispan(&pdoc(), &pca(1), 2));
    one_and_another(base(&pdoc(), 1), base(&pdoc(), 2));
    one_and_another(
        Shot { base: None, draft: None, also: vec![], keep_base: false, ispans: vec![], stretches: Vec::new() },
        Shot { base: Some(base(&pdoc(), 0)), draft: None, also: vec![], keep_base: false, ispans: vec![], stretches: Vec::new() },
    );
    // The birth bit is part of the terms: a base extent of zero and no base
    // at all are two terms, and they key two entries.
    one_and_another(
        ShotTerms {
            placed: n(2),
            base_extent: None,
            base: None,
            stretches: Vec::new(),
            chain_depth: 0,
        },
        ShotTerms {
            placed: n(2),
            base_extent: Some(n(0)),
            base: Some(pdoc()),
            stretches: Vec::new(),
            chain_depth: 0,
        },
    );
    // So is the base itself: one extent off two bases is two terms — the
    // memberless document and its first member, which a daughter's address
    // alone does not tell apart.
    one_and_another(
        ShotTerms { placed: n(2), base_extent: Some(n(0)), base: Some(pdoc()), stretches: Vec::new(), chain_depth: 0 },
        ShotTerms {
            placed: n(2),
            base_extent: Some(n(0)),
            base: Some(a(&[1, 0, 1, 0, nth_doc(3), 1])),
            stretches: Vec::new(),
            chain_depth: 0,
        },
    );
    // A segment ispan is its class AND its ispan: one ispan in two classes keys
    // two entries.
    one_and_another(
        SegmentIspan::Value(ispan(&ca(1), 1)),
        SegmentIspan::Window(ispan(&ca(1), 1)),
    );
}

#[test]
fn the_v_span_reading_hands_a_foreign_caller_the_parts_it_would_otherwise_index() {
    // The reader is public so no neighbour re-extracts a V-span's parts by
    // position: the three quantities come back named, and the content clause
    // the neighbours add is answered by the reading itself. The reading is a
    // VIEW into the span it read, so the span outlives it.
    let content = vspan(1, 7, 4);
    let reading = as_ordinal_vspan(&content).expect("an ordinal V-span reads");
    assert_eq!((reading.subspace, reading.ordinal, reading.count), (&n(1), &n(7), &n(4)));
    assert!(reading.is_content());
    assert!(!as_ordinal_vspan(&vspan(2, 1, 1)).expect("a link V-span reads").is_content());
    // What the verdict refuses, the reading refuses: one shape, two forms.
    let action_point_1 = Span::new(t(&[1, 1]), t(&[1, 0])).expect("T12-legal");
    assert!(as_ordinal_vspan(&action_point_1).is_none());
    assert!(!is_ordinal_vspan(&action_point_1));
}

#[test]
fn the_ispan_reads_lend_a_walk_that_knows_its_length_and_both_ends() {
    // `content_ispans`/`link_ispans` lend the stored ispans as `Ispans`, a view of
    // each, whose
    // backing is hidden and to which a foreign crate can add no trait — so
    // what the loan promises is witnessed from one: a nameable type, the
    // exact length, the reverse walk and fusing, `Debug`, and `Send + Sync`,
    // which the type has because of what it borrows and which a caller
    // handing a walk to another thread depends on without any signature
    // saying so.
    fn lends<'a, I>(walk: I) -> usize
    where
        I: ExactSizeIterator<Item = IspanView<'a>>
            + DoubleEndedIterator
            + std::iter::FusedIterator
            + std::fmt::Debug
            + Send
            + Sync,
    {
        walk.len()
    }
    let k = mem_kernel();
    insert_abc(&k);
    seat_link(&k, &doc1(), &a(&[1, 0, 1, 0, 1, 0, 2, 1])).expect("seat commits");
    let s = k.snapshot();
    let m5 = s.world().m5();
    let content: Ispans<'_> = m5.content_ispans(&doc1());
    assert_eq!(format!("{content:?}"), "Ispans { .. }", "the cursor, not the ispans");
    assert_eq!(lends(content), m5.content_ispan_count(&doc1()));
    assert_eq!(lends(m5.link_ispans(&doc1())), m5.link_ispan_count(&doc1()));
}

#[test]
fn a_view_of_an_ispan_copies_compares_and_keys_a_set_as_the_ispan_it_stands_for() {
    // A walk lends each ispan as a view, which a foreign crate cannot add a
    // trait to: what it promises is witnessed from one. It copies, compares
    // and hashes as the ispan it stands for — against another view, against
    // an owned ispan and against a borrowed one — is made of a borrowed ispan,
    // prints as the ispan, and crosses threads as what it borrows does.
    fn promised<'a, V>()
    where
        V: Copy + Eq + std::hash::Hash + std::fmt::Debug + Send + Sync + PartialEq<Ispan> + PartialEq<&'a Ispan> + From<&'a Ispan>,
    {
    }
    promised::<IspanView<'_>>();
    let k = mem_kernel();
    insert_abc(&k);
    let vs = Vstream::new(&k);
    let specs: Vec<VSpec> = [3u32, 1, 2, 1].into_iter().map(|at| VSpec { source: doc1(), span: vspan(1, at, 1) }).collect();
    vs.copy(P1, &doc2(), vp(1, 1), &specs, now(&k)).expect("the copy commits");
    let s = k.snapshot();
    let m5 = s.world().m5();
    let owned: Vec<Ispan> = m5.content_ispans(&doc2()).map(|view| view.to_ispan()).collect();
    assert_eq!(owned.len(), 3, "the premise: several ispans, two of them I-adjacent and merged");
    let keyed: std::collections::HashSet<IspanView<'_>> = m5.content_ispans(&doc2()).chain(owned.iter().map(IspanView::from)).collect();
    assert_eq!(keyed.len(), owned.len(), "a view a walk lends and a view of the owned ispan are one key");
    for (view, ispan) in m5.content_ispans(&doc2()).zip(&owned) {
        let copy = view;
        assert!(view == copy && view == *ispan && view == ispan, "{ispan:?}");
        assert_eq!(format!("{view:?}"), format!("{ispan:?}"));
        assert_eq!((view.i_start(), view.width(), view.reach(), view.iextent()), (ispan.i_start().clone(), ispan.width().clone(), ispan.reach(), ispan.iextent()));
        assert!(view.addrs().eq(ispan.addrs()), "{ispan:?}: its addresses");
    }
    let (first, second) = (IspanView::from(&owned[0]), IspanView::from(&owned[1]));
    assert!(first != second && !keyed.is_empty());
}

#[test]
fn the_op_handle_copies_as_the_reference_it_is() {
    // Two borrows — the kernel and, on an attested handle, the attestation:
    // a foreign caller holding the handle may hold it twice without asking
    // the kernel again, and the promise is a trait only this crate can
    // supply. Using `vs` after it has been copied out
    // is the compile-time proof; the insert makes the test earn its name.
    fn copies<T: Copy>(_: T) {}
    let k = mem_kernel();
    let vs = Vstream::new(&k);
    copies(vs);
    vs.insert(P1, &doc1(), vp(1, 1), vec![val(b"a")], Deposit::Undeclared, now(&k))
        .expect("the handle is still usable after being copied out");
}

#[test]
fn the_request_values_and_every_refusal_cross_threads() {
    // A caller moves M5's request values and refusals across threads — a
    // refusal boxed into `Box<dyn Error + Send + Sync>`, a shot handed to a
    // worker — and no signature says they may: each is `Send` and `Sync`
    // because of what it holds, and the refusals hold M3's `MintError` and
    // M4's `ContentError`, so a change in either crate could revoke the
    // promise with no M5 signature moving. Witnessed from a foreign crate,
    // so the build that breaks it is this one. `M5State` and `M5Rec` — and
    // `Ispan` and `ShotTerms` inside them — are witnessed already by every
    // test world, `WorldState` asking `Send + Sync + 'static` of the slice
    // and its record.
    fn crosses<T: Send + Sync + 'static>() {}
    fn crosses_as_refusal<E: std::error::Error + Send + Sync + 'static>() {}
    crosses::<VPos>();
    crosses::<VSpec>();
    crosses::<Caller>();
    crosses::<Deposit>();
    crosses::<ShotIspan>();
    crosses::<Base>();
    crosses::<Shot>();
    crosses::<SegmentIspan>();
    crosses_as_refusal::<IspanError>();
    crosses_as_refusal::<InsertError>();
    crosses_as_refusal::<CopyError>();
    crosses_as_refusal::<DeleteError>();
    crosses_as_refusal::<RearrangeError>();
    crosses_as_refusal::<VersionError>();
    crosses_as_refusal::<PublishError>();
    crosses_as_refusal::<SeatError>();
}
