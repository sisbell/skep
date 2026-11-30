//! The store's form of a link's two ends, held to the links deposited: a
//! stored `FROM` or `TO` is a block of places — each span a pointer to the
//! axis the span index holds, a first coordinate and a width — or the whole
//! endset where a span is no place, and no read can tell which.
//!
//! Every cell here folds a list of deposits it keeps as whole [`Link`]s and
//! holds the store to them: each read answered from the deposits by the
//! read's own definition, each stored end's form and each place's axis read
//! through the slice's test seam, the bytes a store writes against the bytes
//! a map of the whole links writes. The figures are answers, forms, places
//! where a value stands, bytes and counts; none is a time.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::hash::{Hash, Hasher};

use bincode::Options;
use skep_address::{classify_spans, is_prefix, subtree_of, validate, Address, Nat, Span, SpanRel, SpanSet, Tumbler};
use skep_kernel::Kernel;
use skep_links::{
    coverage_class, enc, EndView, Endset, HasLinks, HeldForm, Link, LinkState, Pattern, SlotArg, SpanView, Tuple, View,
    FROM, TO,
};
use tempfile::tempdir;

use crate::common::*;
use crate::heap::{freed_by_dropping, heap_bytes};
use crate::measure::{board_links, codec, deposit_record, documents_for, folded, journaled_at, links_section, Shape};

// ───────────────────────────── the deposits ─────────────────────────────

/// One deposit: the address a link lands at, and the link, whole.
type Deposit = (Address, Link);

/// A tumbler of the components given, each a number of any size.
fn wide(comps: impl IntoIterator<Item = Nat>) -> Tumbler {
    Tumbler::new(comps).expect("a test tumbler is nonempty")
}

/// The sibling run `[axis · first, axis · (first + width))`, as a whole
/// span.
fn run_on(axis: &[u32], first: Nat, width: Nat) -> Span {
    let start = wide(axis.iter().map(|&c| Nat::from(c)).chain([first]));
    let displacement = wide(axis.iter().map(|_| Nat::from(0u32)).chain([width]));
    Span::new(start, displacement).expect("a positive width at the start's last component")
}

/// `2^64`, the first number past a machine word.
fn past_a_word() -> Nat {
    Nat::from(1u32) << 64u32
}

/// The half-open span between two tumblers of one length.
fn between(lo: &[u32], hi: &[u32]) -> Span {
    Span::from_endpoints(t(lo), &t(hi)).expect("lo < hi at one length")
}

/// doc1's content elements `lo..hi` of each pair, as an endset of extents.
fn runs(pairs: &[(u32, u32)]) -> Endset {
    Endset::from_spans(pairs.iter().map(|&(lo, hi)| iext(lo, hi)))
}

/// A span whose width is nonzero ahead of its last component, so that it
/// is no sibling run: from `ca(k)` through doc1's first link elements.
fn crossing(k: u32) -> Span {
    Span::new(ca(k).tumbler().clone(), t(&[0, 0, 0, 0, 0, 0, 1, 3])).expect("T12 admits it")
}

/// The spans whose numbers sit at a machine word's edge, on doc1's content
/// axis: one reaching the last word, one reaching exactly `2^64`, one
/// reaching past it, and one starting past it.
fn at_the_words_edge() -> [Span; 4] {
    let axis = [1u32, 0, 1, 0, 1, 0, 1];
    let edge = past_a_word();
    [
        run_on(&axis, &edge - 6u32, Nat::from(5u32)),
        run_on(&axis, &edge - 5u32, Nat::from(5u32)),
        run_on(&axis, &edge - 5u32, Nat::from(6u32)),
        run_on(&axis, &edge + 9u32, Nat::from(4u32)),
    ]
}

/// A list of deposits holding every shape of span a store can be handed,
/// in the order they are folded, each link homed in doc1 or doc2.
///
/// The shapes a write path stores — unit spans at every level, a node's
/// one-component span among them, extents of every width, nested, abutting
/// and repeated, an empty slot, runs on an axis beneath an element and on
/// short axes — and the shapes only a decoded body or record can hold: a
/// span that is no sibling run, a span that is not level-uniform, a first
/// coordinate of zero, numbers at a machine word's edge and past it, an end
/// mixing a place-shaped span with one that is not, and a link of four
/// slots. Beside them the typed tuples the read surface answers from: a
/// unary class's, the read filter's, supersession claims in a chain and a
/// branch, and retractions of a tuple and of a claim.
fn every_shape() -> Vec<Deposit> {
    let mut out: Vec<Deposit> = Vec::new();
    let (mut in_doc1, mut in_doc2) = (0u32, 0u32);
    let mut land = |elsewhere: bool, link: Link| -> Address {
        let at = if elsewhere {
            in_doc2 += 1;
            la2(in_doc2)
        } else {
            in_doc1 += 1;
            la(in_doc1)
        };
        out.push((at.clone(), link));
        at
    };
    let of = Link::triple;

    // Element-level unit spans, every third link homed in doc2.
    for i in 1..=24u32 {
        land(i % 3 == 0, of(enc(&[ca(i)]), enc(&[ca(2 * i), la(i)]), unregistered_ty(1 + i % 4)));
    }
    // Unit spans at every other level: the node — a start of one component,
    // whose axis is empty — an account, a document beside its own element,
    // an address named twice, a link, a subspace.
    land(false, of(enc(&[a(&[1])]), enc(&[a(&[1, 0, 1])]), enc(&[doc1()])));
    land(false, of(enc(&[doc1(), ca(3)]), enc(&[doc2(), doc2()]), enc(&[sib_doc()])));
    land(true, of(enc(&[la(2)]), enc(&[a(&[1, 0, 2])]), enc(&[a(&[1, 0, 1, 0, 1, 0, 1])])));
    // Extents: widths one to nine and runs crossing 64; nested, abutting,
    // separated and repeated; an empty slot on either side.
    land(false, of(runs(&[(10, 11), (12, 14), (15, 18)]), runs(&[(20, 24), (25, 30), (31, 37)]), unregistered_ty(101)));
    land(false, of(runs(&[(40, 47), (48, 56), (57, 66)]), runs(&[(63, 66), (60, 70)]), unregistered_ty(102)));
    land(true, of(runs(&[(1, 9), (2, 4)]), runs(&[(1, 3), (3, 5)]), unregistered_ty(103)));
    land(false, of(runs(&[(1, 3), (7, 9)]), runs(&[(2, 4), (2, 4)]), unregistered_ty(104)));
    land(false, of(Endset::empty(), runs(&[(5, 6)]), unregistered_ty(105)));
    land(true, of(runs(&[(6, 8)]), Endset::empty(), unregistered_ty(106)));
    // A run on an axis beneath an element — an axis the content axis is a
    // proper prefix of — and runs on short axes, the empty one among them.
    let beneath = between(&[1, 0, 1, 0, 1, 0, 1, 3, 0, 1, 4], &[1, 0, 1, 0, 1, 0, 1, 3, 0, 1, 9]);
    land(
        false,
        of(Endset::from_spans([beneath]), Endset::from_spans([between(&[1, 2], &[1, 6]), between(&[1], &[3])]), unregistered_ty(107)),
    );
    // A first coordinate of zero: a start ending in a separator.
    land(false, of(Endset::from_spans([run_on(&[1, 0, 1], Nat::from(0u32), Nat::from(2u32))]), enc(&[ca(9)]), unregistered_ty(108)));
    // What only a decoded body or record holds. A span that is no sibling
    // run, alone and beside place-shaped spans; a span that is not
    // level-uniform; numbers at a machine word's edge and past it.
    land(false, of(Endset::from_spans([crossing(5)]), enc(&[ca(9)]), unregistered_ty(109)));
    land(true, of(Endset::from_spans([iext(30, 33), crossing(31), iext(34, 36)]), runs(&[(30, 33)]), unregistered_ty(110)));
    land(false, of(skew(), enc(&[ca(11)]), unregistered_ty(111)));
    let [fits, reaches, passes, starts_past] = at_the_words_edge();
    land(false, of(Endset::from_spans([fits.clone()]), Endset::from_spans([reaches.clone()]), unregistered_ty(112)));
    land(false, of(Endset::from_spans([passes]), Endset::from_spans([starts_past]), unregistered_ty(113)));
    land(true, of(Endset::from_spans([iext(50, 52), reaches, fits]), enc(&[ca(12)]), unregistered_ty(114)));
    // A link of four slots.
    land(
        false,
        Link::new([runs(&[(70, 72)]), enc(&[ca(13)]), unregistered_ty(115), Endset::from_spans([iext(72, 75), crossing(73)])])
            .expect("four slots are past the floor"),
    );

    // The typed tuples. A unary class: tuples denoting one address, several,
    // and one whose F is an extent, which denotes none and covers many.
    let stable = pred_stable_ty();
    let ended_tuple = land(false, of(enc(&[ca(1)]), Endset::empty(), stable.clone()));
    land(true, of(enc(&[ca(2), ca(3)]), enc(&[ca(20)]), stable.clone()));
    land(false, of(runs(&[(4, 8)]), enc(&[ca(21), ca(22)]), stable.clone()));
    land(false, of(enc(&[doc2()]), enc(&[ca(23)]), stable));
    // The read filter: a retired element, a retired document, and a tuple
    // whose F holds a span that denotes no address.
    land(false, of(enc(&[ca(2)]), Endset::empty(), retired_ty()));
    land(true, of(enc(&[doc2()]), Endset::empty(), retired_ty()));
    let retired_extent = land(false, of(runs(&[(21, 23)]), Endset::empty(), retired_ty()));
    // Supersession claims: a chain, a branch, and a claim a retraction ends.
    for (old, new) in [(1, 2), (2, 4), (5, 7), (5, 8)] {
        land(false, of(enc(&[la(old)]), enc(&[la(new)]), supersedes_ty()));
    }
    let ended_claim = land(false, of(enc(&[la(4)]), enc(&[la(10)]), supersedes_ty()));
    // Retractions: of a tuple, of a claim, and of the tuple whose F is an
    // extent.
    land(false, of(enc(&[doc1()]), enc([&ended_tuple]), retraction_ty()));
    land(true, of(enc(&[doc2()]), enc([&ended_claim]), retraction_ty()));
    land(false, of(enc(&[doc1()]), enc([&retired_extent]), retraction_ty()));
    out
}

/// The slice a fold of `deposits` leaves, and the same slice as an open
/// makes it from the bytes that slice writes.
fn built_and_opened(deposits: &[Deposit]) -> (LinkState, LinkState) {
    let built = folded(deposits);
    let opened = opened(&built);
    (built, opened)
}

/// `slice` as an open makes it from a checkpoint: written under the
/// checkpoint's codec, read back, and its hints rebuilt.
fn opened(slice: &LinkState) -> LinkState {
    let decoded: LinkState = codec().deserialize(&links_section(slice)).expect("the section decodes");
    decoded.rebuild_derived()
}

// ───────────────────────────── the reads, from the deposits ─────────────────────────────

/// The reads of the store's surface, answered from a list of whole links by
/// each read's own definition.
struct Oracle<'d> {
    /// Every deposit, in address order.
    audit: Vec<&'d Deposit>,
    /// The deposits no retraction names, in address order.
    active: Vec<&'d Deposit>,
    /// Every address a retraction's `TO` denotes: the tombstone set.
    nullified: BTreeSet<Tumbler>,
}

impl<'d> Oracle<'d> {
    fn of(deposits: &'d [Deposit]) -> Oracle<'d> {
        let retraction = coverage_class(&retraction_ty());
        let nullified: BTreeSet<Tumbler> = deposits
            .iter()
            .filter(|(_, link)| coverage_class(link.type_slot()) == retraction)
            .flat_map(|(_, link)| link.to_slot().addrs().cloned())
            .collect();
        let mut audit: Vec<&Deposit> = deposits.iter().collect();
        audit.sort_by(|(a, _), (b, _)| a.cmp(b));
        let active = audit.iter().copied().filter(|(at, _)| !nullified.contains(at.tumbler())).collect();
        Oracle { audit, active, nullified }
    }

    /// The deposits `view` admits, in address order.
    fn seen(&self, view: View) -> &[&'d Deposit] {
        if view == View::Audit {
            &self.audit
        } else {
            &self.active
        }
    }

    /// The deposits of `ty`'s class that `view` admits, in address order.
    fn typed(&self, ty: &Endset, view: View) -> Vec<&'d Deposit> {
        let class = coverage_class(ty);
        self.seen(view).iter().copied().filter(|(_, link)| coverage_class(link.type_slot()) == class).collect()
    }

    /// The addresses the active read-filter tuples' `FROM`s denote.
    fn retired_roots(&self) -> Vec<Tumbler> {
        self.typed(&retired_ty(), View::Active).iter().flat_map(|(_, link)| link.from_slot().addrs().cloned()).collect()
    }

    fn is_filtered(&self, probe: &Tumbler) -> bool {
        self.retired_roots().iter().any(|root| is_prefix(root, probe))
    }

    /// A denoted set as the two filtered reads answer it: each address
    /// once, in tumbler order, less the filtered ones under the default
    /// view of a class other than the filter's own.
    fn answered(&self, ty: &Endset, view: View, denoted: impl Iterator<Item = Tumbler>) -> Vec<Address> {
        let subtract = view == View::Default && coverage_class(ty) != coverage_class(&retired_ty());
        let denoted: BTreeSet<Tumbler> = denoted.collect();
        denoted
            .into_iter()
            .filter(|t| !(subtract && self.is_filtered(t)))
            .map(|t| validate(t).expect("a denoted address is T4-valid"))
            .collect()
    }

    fn observe(&self, ty: &Endset, pattern: Pattern<'_>, view: View) -> Vec<(Address, Endset, Endset)> {
        self.typed(ty, view)
            .into_iter()
            .filter(|(_, link)| {
                pattern.from.iter().all(|probe| link.from_slot().covers(probe)) && pattern.to.iter().all(|probe| link.to_slot().covers(probe))
            })
            .map(|(at, link)| (at.clone(), link.from_slot().clone(), link.to_slot().clone()))
            .collect()
    }

    fn is_k(&self, ty: &Endset, probe: &Tumbler) -> bool {
        self.typed(ty, View::Active).iter().any(|(_, link)| link.from_slot().covers(probe))
    }

    fn members(&self, ty: &Endset, view: View) -> Vec<Address> {
        let members = self.typed(ty, view).into_iter().flat_map(|(_, link)| link.from_slot().addrs().cloned());
        self.answered(ty, view, members)
    }

    fn targets_of(&self, ty: &Endset, x: &Address, view: View) -> Vec<Address> {
        let targets = self
            .typed(ty, view)
            .into_iter()
            .filter(|(_, link)| link.from_slot().covers(x.tumbler()))
            .flat_map(|(_, link)| link.to_slot().addrs().cloned());
        self.answered(ty, view, targets)
    }

    fn sources_to(&self, ty: &Endset, target: &Address) -> Vec<Address> {
        let sources = self
            .typed(ty, View::Active)
            .into_iter()
            .filter(|(_, link)| link.to_slot().covers(target.tumbler()))
            .flat_map(|(_, link)| link.from_slot().addrs().cloned());
        self.answered(ty, View::Active, sources)
    }

    fn target_of(&self, ty: &Endset, source: &Address) -> Option<Address> {
        let naming: Vec<&Deposit> =
            self.typed(ty, View::Active).into_iter().filter(|(_, link)| link.from_slot().addrs().any(|f| f == source.tumbler())).collect();
        match naming[..] {
            [(_, link)] => link.to_slot().single_denoted().map(|t| validate(t.clone()).expect("T4-valid")),
            _ => None,
        }
    }

    /// The operative successors of `x`: the addresses the active claims
    /// naming `x` as their old name as their new.
    fn succs(&self, x: &Address) -> Vec<Address> {
        let news = self
            .typed(&supersedes_ty(), View::Active)
            .into_iter()
            .filter(|(_, link)| link.from_slot().addrs().any(|old| old == x.tumbler()))
            .flat_map(|(_, link)| link.to_slot().addrs().cloned());
        self.answered(&supersedes_ty(), View::Active, news)
    }

    /// The links `view` admits whose `slot` some span of `query` overlaps,
    /// by M1's classification of every pair.
    fn stab(&self, slot: usize, query: &Endset, view: View) -> Vec<Address> {
        self.seen(view)
            .iter()
            .filter(|(_, link)| {
                link.slot(slot).is_some_and(|stored| {
                    query.spans().any(|q| {
                        stored.spans().any(|s| matches!(classify_spans(q, s), SpanRel::ProperOverlap | SpanRel::Containment | SpanRel::Equal))
                    })
                })
            })
            .map(|(at, _)| at.clone())
            .collect()
    }
}

/// A tuple as the oracle spells one.
fn spelled(tuples: Vec<Tuple>) -> Vec<(Address, Endset, Endset)> {
    tuples.into_iter().map(|tuple| (tuple.addr, tuple.from.to_endset(), tuple.to.to_endset())).collect()
}

/// The tumblers a stored span is probed at: its start, its last position,
/// its reach, the position before its start, and a tumbler beneath its
/// start — the edges a place's two numbers are read at.
fn probes_of(span: &Span) -> Vec<Tumbler> {
    let mut probes = vec![span.start().clone(), span.reach()];
    let comps: Vec<Nat> = span.start().iter().cloned().collect();
    probes.push(wide(comps.iter().cloned().chain([Nat::from(7u32)])));
    if span.is_level_uniform() {
        let (leading, last) = comps.split_at(comps.len() - 1);
        let step = span.width().iter().next_back().expect("nonempty").clone();
        probes.push(wide(leading.iter().cloned().chain([&last[0] + &step - 1u32])));
        if last[0] > Nat::from(0u32) {
            probes.push(wide(leading.iter().cloned().chain([&last[0] - 1u32])));
        }
    }
    probes
}

/// Every probe of every span of `deposits`, each once.
fn every_probe(deposits: &[Deposit]) -> Vec<Tumbler> {
    let probes: BTreeSet<Tumbler> =
        deposits.iter().flat_map(|(_, link)| link.slots().flat_map(Endset::spans)).flat_map(probes_of).collect();
    probes.into_iter().collect()
}

/// The queries a stab is asked: every stored span alone, the subtree of
/// every prefix of every stored start, and each probe's own unit span.
fn every_query(deposits: &[Deposit]) -> Vec<Endset> {
    let mut seen: HashSet<Endset> = HashSet::new();
    let mut queries = Vec::new();
    let mut ask = |query: Endset| {
        if seen.insert(query.clone()) {
            queries.push(query);
        }
    };
    for (_, link) in deposits {
        for span in link.slots().flat_map(Endset::spans) {
            ask(Endset::from_spans([span.clone()]));
            let comps: Vec<Nat> = span.start().iter().cloned().collect();
            for depth in 1..=comps.len() {
                ask(Endset::from_spans([subtree_of(&wide(comps[..depth].iter().cloned()))]));
            }
        }
    }
    for probe in every_probe(deposits) {
        ask(Endset::from_spans([subtree_of(&probe)]));
    }
    queries
}

/// Holds every read of `links` to the answer `deposits` give it.
fn hold_every_read(links: &LinkState, deposits: &[Deposit], when: &str) {
    hold_the_reads(links, deposits, when, 1);
}

/// Holds the reads of `links` to the answers `deposits` give them: every
/// link read whole, and of the stabs and the typed reads every `stride`-th
/// query and probe.
fn hold_the_reads(links: &LinkState, deposits: &[Deposit], when: &str, stride: usize) {
    let oracle = Oracle::of(deposits);
    // The raw reads: each link, slot by slot and span by span, each view's
    // own answers against the whole value's, and the slot folded whole.
    for (at, link) in deposits {
        let read = links.readlink(at).unwrap_or_else(|| panic!("{when}: {at} is resident"));
        assert_eq!(read.arity(), link.arity(), "{when}: {at}: the arity");
        assert_eq!(read, link, "{when}: {at}: the link read is the link deposited");
        assert_eq!(read.to_link(), *link, "{when}: {at}: and so is the link built of it");
        assert_eq!(read.type_slot(), link.type_slot(), "{when}: {at}: the type slot");
        for (slot, (end, whole)) in read.slots().zip(link.slots()).enumerate() {
            let slot = slot + 1;
            assert_eq!(read.slot(slot), Some(EndView::from(whole)), "{when}: {at}: slot {slot} by its position");
            assert_eq!((end.len(), end.is_empty()), (whole.len(), whole.is_empty()), "{when}: {at}: slot {slot}'s length");
            assert_eq!(end.to_endset(), *whole, "{when}: {at}: slot {slot} built whole");
            assert_eq!(end.addrs().collect::<Vec<_>>(), whole.addrs().cloned().collect::<Vec<_>>(), "{when}: {at}: slot {slot}'s addresses");
            assert_eq!(end.single_denoted(), whole.single_denoted().cloned(), "{when}: {at}: slot {slot}'s one address");
            assert_eq!(end.is_address_denoting(), whole.is_address_denoting(), "{when}: {at}: slot {slot} denotes addresses");
            assert_eq!(end.is_level_uniform(), whole.is_level_uniform(), "{when}: {at}: slot {slot} is level-uniform");
            if whole.is_level_uniform() {
                assert_eq!(end.coverage_class(), coverage_class(whole), "{when}: {at}: slot {slot}'s class");
            }
            for (span, held) in end.spans().zip(whole.spans()) {
                assert_eq!(
                    (span.start(), span.width(), span.reach(), span.to_span()),
                    (held.start().clone(), held.width().clone(), held.reach(), held.clone()),
                    "{when}: {at}: a span of slot {slot}"
                );
                assert_eq!(span.start_len(), held.start().len());
                assert_eq!(span.is_level_uniform(), held.is_level_uniform());
                for probe in probes_of(held) {
                    assert_eq!(span.contains(&probe), held.contains(&probe), "{when}: {at}: {held:?} contains {probe}");
                    assert_eq!(span.cmp_start(&probe), held.start().cmp(&probe), "{when}: {at}: {held:?}'s start against {probe}");
                    assert_eq!(span.cmp_reach(&probe), held.reach().cmp(&probe), "{when}: {at}: {held:?}'s reach against {probe}");
                    assert_eq!(span.starts_under(&probe), is_prefix(&probe, held.start()), "{when}: {at}: {held:?} starts under {probe}");
                }
            }
            assert_eq!(
                links.followlink(at, slot).expect("a slot of a resident link"),
                whole.spans().cloned().collect::<SpanSet>(),
                "{when}: {at}: slot {slot} followed"
            );
        }
        assert!(links.followlink(at, link.arity() + 1).is_err(), "{when}: {at}: a slot past the arity");
        assert_eq!(links.is_active(at), !oracle.nullified.contains(at.tumbler()), "{when}: {at} is active");
    }
    // The stabs, at every slot and view, and the conjunction of two.
    let queries: Vec<Endset> = every_query(deposits).into_iter().step_by(stride).collect();
    for query in &queries {
        for slot in 1..=4 {
            for view in [View::Audit, View::Active] {
                assert_eq!(
                    links.stab(slot, query, view).into_iter().collect::<Vec<_>>(),
                    oracle.stab(slot, query, view),
                    "{when}: stab of slot {slot} under {view:?} by {query:?}"
                );
            }
        }
        let both: Vec<Address> = oracle.stab(FROM, query, View::Active).into_iter().filter(|at| oracle.stab(TO, query, View::Active).contains(at)).collect();
        assert_eq!(
            links.match_links(&[(FROM, query), (TO, query)], View::Active).into_iter().collect::<Vec<_>>(),
            both,
            "{when}: both ends matched by {query:?}"
        );
    }
    // The typed reads, of each class the deposits hold a tuple of, at every
    // probe.
    let probes: Vec<Tumbler> = every_probe(deposits).into_iter().step_by(stride).collect();
    let addresses: Vec<Address> = probes.iter().filter_map(|probe| validate(probe.clone()).ok()).collect();
    for ty in [pred_stable_ty(), retired_ty(), supersedes_ty(), retraction_ty(), unregistered_ty(1), unregistered_ty(200)] {
        for view in [View::Audit, View::Active, View::Default] {
            assert_eq!(spelled(links.observe(&ty, Pattern::default(), view)), oracle.observe(&ty, Pattern::default(), view), "{when}: observe under {view:?}");
            assert_eq!(links.members(&ty, view), oracle.members(&ty, view), "{when}: members under {view:?}");
        }
        for probe in &probes {
            let (from, to) = (Pattern { from: std::slice::from_ref(probe), to: &[] }, Pattern { from: &[], to: std::slice::from_ref(probe) });
            for pattern in [from, to] {
                assert_eq!(
                    spelled(links.observe(&ty, pattern, View::Active)),
                    oracle.observe(&ty, pattern, View::Active),
                    "{when}: observe of {pattern:?}"
                );
            }
            assert_eq!(links.is_k(&ty, probe), oracle.is_k(&ty, probe), "{when}: is_k at {probe}");
        }
        for x in &addresses {
            for view in [View::Audit, View::Default] {
                assert_eq!(links.targets_of(&ty, x, view), oracle.targets_of(&ty, x, view), "{when}: targets_of {x} under {view:?}");
            }
            assert_eq!(links.sources_to(&ty, x), oracle.sources_to(&ty, x), "{when}: sources_to {x}");
            assert_eq!(links.target_of(&ty, x), oracle.target_of(&ty, x), "{when}: target_of {x}");
        }
        for query in queries.iter().step_by(7) {
            let stabbed: Vec<(Address, Endset, Endset)> = oracle
                .observe(&ty, Pattern::default(), View::Active)
                .into_iter()
                .filter(|(at, _, _)| oracle.stab(FROM, query, View::Active).contains(at))
                .collect();
            assert_eq!(spelled(links.stab_typed(&ty, FROM, query, View::Active)), stabbed, "{when}: the typed stab by {query:?}");
        }
    }
    for probe in &probes {
        assert_eq!(links.is_filtered(probe), oracle.is_filtered(probe), "{when}: is_filtered at {probe}");
    }
    for x in &addresses {
        assert_eq!(links.succs(&supersedes_ty(), x), oracle.succs(x), "{when}: the successors of {x}");
    }
}

#[test]
fn every_read_of_a_store_answers_what_the_links_deposited_answer() {
    // The store folds every shape of span, and each read of its surface is
    // held to the answer the deposits themselves give:
    // each link slot by slot and span by span, each span at its edges, the
    // stabs at every slot against M1's classification of every pair, and
    // the typed reads by their definitions.
    let deposits = every_shape();
    let built = folded(&deposits);
    hold_every_read(&built, &deposits, "as built");
    // The reads are not vacuous: the store holds ends of both forms, a
    // retraction ends a tuple, the filter filters, and a claim has a
    // successor.
    let (mut placed, mut whole) = (0, 0);
    built.each_held_end(&mut |_, _, form| match form {
        HeldForm::Places(_) => placed += 1,
        HeldForm::Whole(_) => whole += 1,
    });
    assert!(placed > 60 && whole >= 6, "{placed} ends held as places and {whole} held whole");
    let oracle = Oracle::of(&deposits);
    assert_eq!(oracle.nullified.len(), 3);
    assert!(built.is_filtered(ca(2).tumbler()) && built.is_filtered(la2(1).tumbler()) && !built.is_filtered(ca(21).tumbler()));
    assert_eq!(built.succs(&supersedes_ty(), &la(1)), [la(2)]);
    assert_eq!(built.succs(&supersedes_ty(), &la(5)), [la(7), la(8)]);
    assert!(built.succs(&supersedes_ty(), &la(4)).is_empty(), "the ended claim names no successor");
}

#[test]
fn every_read_of_an_opened_store_answers_what_the_links_deposited_answer() {
    // The same store as an open makes it from the bytes it writes: each end
    // read whole by the decode and made places by the rebuild, and every
    // read held to the deposits again.
    let deposits = every_shape();
    let (_, reopened) = built_and_opened(&deposits);
    hold_every_read(&reopened, &deposits, "as opened");
}

#[test]
fn an_older_state_and_a_store_after_a_refused_deposit_read_every_end_as_deposited() {
    // A state taken before a deposit reads every end as it did, whatever is
    // deposited after it; and the root after a transaction that staged a
    // deposit on an axis no stored span names, and was refused, reads as it
    // did and holds the axes it held.
    let deposits = every_shape();
    let (earlier, later) = deposits.split_at(deposits.len() - 9);
    let before = folded(earlier);
    let after = later.iter().fold(before.clone(), |state, (at, link)| state.apply_link(&deposit_record(at, link)));
    hold_the_reads(&before, earlier, "the earlier state, after later deposits", 3);
    hold_the_reads(&after, &deposits, "the later state", 3);
    assert!(before.readlink(&later[0].0).is_none(), "the earlier state holds no later link");

    let k = kernel();
    let w = writer(&k);
    let mut written: Vec<Deposit> = Vec::new();
    for i in 1..=6u32 {
        let (from, to, ty) = (vec![ca(i)], vec![doc2(), ca(40 + i)], vec![unregistered_ta(1 + i % 2)]);
        let at = open_deposit(&w, &from, &to, &ty);
        written.push((at, Link::triple(enc(&from), enc(&to), enc(&ty))));
    }
    let axes_of = |links: &LinkState| {
        let mut held: Vec<(usize, Vec<Nat>, usize)> = Vec::new();
        links.each_held_axis(&mut |slot, axis| held.push((slot, axis.to_vec(), axis.as_ptr() as usize)));
        held
    };
    let held = axes_of(k.snapshot().world().links());
    let refused = k.transact(&[], |staging| {
        let on_new_axes = Link::triple(
            Endset::from_spans([between(&[1, 0, 77, 0, 3, 0, 1, 1], &[1, 0, 77, 0, 3, 0, 1, 5])]),
            enc(&[a(&[1, 0, 78])]),
            enc(&[unregistered_ta(1)]),
        );
        staging.push(Record::Links(deposit_record(&la(100), &on_new_axes)));
        assert_eq!(axes_of(staging.working().links()).len(), held.len() + 2, "the staging's own world holds the two new axes");
        Err::<(), &str>("refused")
    });
    assert!(refused.is_err());
    let snap = k.snapshot();
    assert_eq!(axes_of(snap.world().links()), held, "the store holds the axes it held, each where it stood");
    hold_every_read(snap.world().links(), &written, "after a refused deposit");
}

// ───────────────────────────── the form, built and opened ─────────────────────────────

/// A sibling run's parts, read off a whole span by the rule the store's
/// form follows: its axis, its first coordinate and its width where the
/// span is level-uniform, its width zero in every component but its last,
/// and its first and its first plus its width each a machine word.
fn place_of(span: &Span) -> Option<(Vec<Nat>, u64, u64)> {
    let (start, width): (Vec<Nat>, Vec<Nat>) = (span.start().iter().cloned().collect(), span.width().iter().cloned().collect());
    if start.len() != width.len() || width[..width.len() - 1].iter().any(|c| *c != Nat::from(0u32)) {
        return None;
    }
    let (axis, first) = start.split_at(start.len() - 1);
    let (first, step) = (&first[0], &width[width.len() - 1]);
    let (word, end) = (u64::try_from(first).ok()?, u64::try_from(&(first + step)).ok()?);
    Some((axis.to_vec(), word, end - word))
}

/// How a store holds its ends: by form, how many; and the allocations its
/// places' axes stand at.
#[derive(Debug, PartialEq, Eq)]
struct Forms {
    /// Ends held as places, the places they hold, and the ends held whole.
    counts: (usize, usize, usize),
    /// How many distinct allocations the places' axes stand at.
    axes: usize,
}

/// Holds every stored end of `links` to the form the deposit it stands for
/// gives it, and every place's axis to the allocation the span index of its
/// slot holds; answers the counts.
fn hold_every_form(links: &LinkState, deposits: &[Deposit], when: &str) -> Forms {
    let by_address: BTreeMap<&Tumbler, &Link> = deposits.iter().map(|(at, link)| (at.tumbler(), link)).collect();
    // The index's axes, a slot at a time: where each stands, by its value.
    let mut index: BTreeMap<(usize, Vec<Nat>), usize> = BTreeMap::new();
    links.each_held_axis(&mut |slot, axis| {
        let displaced = index.insert((slot, axis.to_vec()), axis.as_ptr() as usize);
        assert!(displaced.is_none(), "{when}: slot {slot}'s index holds the axis {axis:?} twice");
    });
    let (mut placed, mut places, mut whole, mut visited) = (0, 0, 0, 0);
    let mut stand: BTreeSet<usize> = BTreeSet::new();
    links.each_held_end(&mut |at, slot, form| {
        visited += 1;
        let deposited = by_address[at].slot(slot).expect("a deposited link has the slot");
        let expected: Option<Vec<(Vec<Nat>, u64, u64)>> = deposited.spans().map(place_of).collect();
        match (form, expected) {
            (HeldForm::Places(held), Some(expected)) => {
                placed += 1;
                places += held.len();
                assert_eq!(held.len(), expected.len(), "{when}: {at} slot {slot}: a place a span");
                for ((axis, first, width), wanted) in held.iter().zip(&expected) {
                    assert_eq!((axis.to_vec(), *first, *width), *wanted, "{when}: {at} slot {slot}: a place's parts");
                    assert_eq!(
                        index.get(&(slot, axis.to_vec())),
                        Some(&(axis.as_ptr() as usize)),
                        "{when}: {at} slot {slot}: a place's axis is the allocation slot {slot}'s index holds"
                    );
                    stand.insert(axis.as_ptr() as usize);
                }
            }
            (HeldForm::Whole(held), None) => {
                whole += 1;
                assert_eq!(held, deposited, "{when}: {at} slot {slot}: an end holding a span that is no place is held whole");
            }
            (form, expected) => panic!("{when}: {at} slot {slot}: held as {form:?}, where the deposit's spans come to {expected:?}"),
        }
    });
    assert_eq!(visited, 2 * deposits.len(), "{when}: each link's two ends are lent");
    Forms { counts: (placed, places, whole), axes: stand.len() }
}

#[test]
fn a_stored_end_is_places_on_the_span_indexs_own_axes_built_and_opened() {
    // Every shape, folded and then opened from the bytes it writes: each end
    // is places exactly where every span of it is a sibling run whose
    // numbers fit a machine word, each place's axis the one allocation the
    // span index of its slot holds, and an opened store holds each end in
    // the form the fold left it in.
    let deposits = every_shape();
    let (built, reopened) = built_and_opened(&deposits);
    let as_built = hold_every_form(&built, &deposits, "as built");
    let as_opened = hold_every_form(&reopened, &deposits, "as opened");
    assert_eq!(as_built, as_opened, "an opened store holds what the fold held");
    assert!(as_built.counts.0 > 60 && as_built.counts.2 >= 6 && as_built.axes > 10, "both forms are held: {as_built:?}");
    // A store folded again over an opened store's own map holds the same
    // forms over the same allocations: nothing is copied for it.
    let (again, bytes) = heap_bytes(|| reopened.clone());
    assert_eq!(bytes, 0, "a copy of the store asks the heap for nothing");
    let again = again.rebuild_derived();
    assert_eq!(hold_every_form(&again, &deposits, "as folded again"), as_opened);
    let places_of = |links: &LinkState| {
        let mut stand: Vec<(Tumbler, usize, Vec<usize>)> = Vec::new();
        links.each_held_end(&mut |at, slot, form| {
            if let HeldForm::Places(places) = form {
                stand.push((at.clone(), slot, places.iter().map(|(axis, _, _)| axis.as_ptr() as usize).collect()));
            }
        });
        stand
    };
    assert_eq!(places_of(&again), places_of(&reopened), "a store folded again keeps each place on the axis it stood on");

    // And through a kernel: one link of each kind a write deposits — a
    // passage, a link of many targets, a document end, the node's
    // one-component end, an idempotent tuple, a claim and a retraction —
    // as the commits left them, and as an open makes them from a checkpoint.
    let dir = tempdir().expect("a directory for the board");
    let k = Kernel::<World>::open(journaled_at(dir.path()), genesis_world()).expect("the board opens");
    seed_content(&k, &doc1(), 40);
    let w = writer(&k);
    let mut written: Vec<Deposit> = Vec::new();
    let mut make = |from: SlotArg, to: SlotArg, ty: Address, value: Link| {
        let (at, _) = w.makelink(P1, &doc1(), from, to, SlotArg::Addrs(vec![ty])).expect("a deposit");
        written.push((at, value));
    };
    let ty = unregistered_ta(1);
    make(
        SlotArg::Resolve(vec![spec(&doc1(), 1, 1, 16)]),
        SlotArg::Addrs(vec![doc2()]),
        ty.clone(),
        Link::triple(Endset::from_spans([iext(1, 17)]), enc(&[doc2()]), enc([&ty])),
    );
    let many: Vec<Address> = (1..=13).map(ca).collect();
    make(SlotArg::Addrs(vec![]), SlotArg::Addrs(many.clone()), ty.clone(), Link::triple(Endset::empty(), enc(&many), enc([&ty])));
    make(
        SlotArg::Addrs(vec![doc1()]),
        SlotArg::Addrs(vec![a(&[1])]),
        ty.clone(),
        Link::triple(enc(&[doc1()]), enc(&[a(&[1])]), enc([&ty])),
    );
    let old = w.emit(P1, &doc1(), &pred_stable_ty(), &ca(3), &[]).expect("a tuple").fresh();
    let new = w.emit(P1, &doc1(), &pred_stable_ty(), &ca(4), &[]).expect("a second").fresh();
    let claim = w.assert_sup(P1, &doc1(), &old, &new).expect("a claim").fresh();
    let retraction = w.nullify(P1, &doc2(), &old).expect("a retraction").fresh();
    written.push((old.clone(), Link::triple(enc(&[ca(3)]), Endset::empty(), pred_stable_ty())));
    written.push((new.clone(), Link::triple(enc(&[ca(4)]), Endset::empty(), pred_stable_ty())));
    written.push((claim, skep_links::supersession_claim(&old, &new)));
    written.push((retraction, skep_links::retraction_tuple(&doc2(), &old)));
    let snap = k.snapshot();
    let live = hold_every_form(snap.world().links(), &written, "as the commits left it");
    hold_every_read(snap.world().links(), &written, "as the commits left it");
    assert_eq!(live.counts, (14, 2 + 13 + 2 + 1 + 1 + 2 + 2, 0), "every end a write deposits is places");
    drop(snap);
    k.checkpoint().expect("a checkpoint");
    drop(k);
    let k = Kernel::<World>::open(journaled_at(dir.path()), genesis_world()).expect("the board opens again");
    let snap = k.snapshot();
    assert_eq!(hold_every_form(snap.world().links(), &written, "as an open makes it"), live, "an opened board holds what the live one held");
    hold_every_read(snap.world().links(), &written, "as an open makes it");
}

// ───────────────────────────── only the fold adds an axis ─────────────────────────────

/// The axes `links`' span index holds: a slot and an axis's components
/// apiece.
fn held_axes(links: &LinkState) -> BTreeSet<(usize, Vec<Nat>)> {
    let mut held = BTreeSet::new();
    links.each_held_axis(&mut |slot, axis| assert!(held.insert((slot, axis.to_vec())), "an axis is held once a slot"));
    held
}

#[test]
fn only_the_fold_adds_an_axis_to_the_span_index() {
    let deposits = every_shape();
    let (built, reopened) = built_and_opened(&deposits);
    let held = held_axes(&built);
    assert_eq!(held_axes(&reopened), held, "an open's rebuild holds the axes the fold held");

    // The decode adds none: a decoded slice holds no axis until the fold has
    // run over it, each end whole, and no read of it adds one.
    let decoded: LinkState = codec().deserialize(&links_section(&built)).expect("the section decodes");
    assert!(held_axes(&decoded).is_empty(), "the decode adds no axis");
    let mut whole = 0;
    decoded.each_held_end(&mut |_, _, form| match form {
        HeldForm::Whole(_) => whole += 1,
        HeldForm::Places(places) => assert!(places.is_empty(), "the decode makes no place"),
    });
    assert!(whole > 100, "a decoded slice holds its ends whole");
    for (at, link) in &deposits {
        assert_eq!(decoded.readlink(at).expect("resident"), link, "a decoded slice reads the links it read");
        let _ = decoded.followlink(at, FROM);
    }
    let _ = decoded.stab(FROM, &enc(&[ca(1)]), View::Audit);
    let _ = decoded.observe(&pred_stable_ty(), Pattern::default(), View::Active);
    assert!(held_axes(&decoded).is_empty(), "and no read of a decoded slice adds one");

    // No read adds one, a query on an axis no stored span names among them,
    // and neither does a look through the seam.
    hold_the_reads(&built, &deposits, "the reads asked", 3);
    let unheld = Endset::from_spans([between(&[1, 0, 77, 0, 3, 0, 1, 1], &[1, 0, 77, 0, 3, 0, 1, 5]), between(&[9], &[12])]);
    for slot in 1..=3 {
        let _ = built.stab(slot, &unheld, View::Audit);
        let _ = built.match_links(&[(slot, &unheld)], View::Active);
        let _ = built.homes_touching([(slot, &unheld)]).count();
        let _ = built.stab_typed(&pred_stable_ty(), slot, &unheld, View::Active);
    }
    let _ = built.observe(&unheld, Pattern { from: &[t(&[1, 0, 77, 0, 3, 0, 1, 2])], to: &[] }, View::Audit);
    built.each_held_end(&mut |_, _, _| {});
    built.each_held_address(&mut |_, _| {});
    let _ = LinkState::sizes();
    assert_eq!(held_axes(&built), held, "no read, and no look through the seam, adds an axis");

    // A deposit adds an axis for each slot a span of it names a new one in,
    // and none for an axis already held.
    let next = la(500);
    let on_held = Link::triple(Endset::from_spans([iext(90, 95)]), enc(&[ca(91)]), unregistered_ty(1));
    assert_eq!(held_axes(&built.apply_link(&deposit_record(&next, &on_held))), held, "a deposit on held axes adds none");
    let on_new = Link::triple(
        Endset::from_spans([between(&[1, 0, 77, 0, 3, 0, 1, 1], &[1, 0, 77, 0, 3, 0, 1, 5]), iext(1, 2)]),
        enc(&[a(&[1, 0, 77, 0, 3])]),
        unregistered_ty(1),
    );
    let grown = held_axes(&built.apply_link(&deposit_record(&next, &on_new)));
    let added: Vec<&(usize, Vec<Nat>)> = grown.difference(&held).collect();
    let axis = |comps: &[u32]| comps.iter().map(|&c| Nat::from(c)).collect::<Vec<Nat>>();
    assert_eq!(added, [&(FROM, axis(&[1, 0, 77, 0, 3, 0, 1])), &(TO, axis(&[1, 0, 77, 0]))], "a deposit on new axes adds each once");
    assert_eq!(held_axes(&built), held, "to the state it made, never the one it was folded from");
}

// ───────────────────────────── the long form, through the doors ─────────────────────────────

#[test]
fn a_span_that_is_no_place_is_held_whole_and_read_back_through_every_door() {
    // Each shape the store cannot hold as places, and each it can at the
    // edge of the rule, alone in a link: deposited through the record's
    // door, and opened through the checkpoint body's — read back as
    // deposited, found by the coverage index, and written as the whole link
    // is written.
    let [fits, reaches, passes, starts_past] = at_the_words_edge();
    let zero_first = run_on(&[1, 0, 1], Nat::from(0u32), Nat::from(2u32));
    let node = subtree_of(&t(&[1]));
    let shapes: Vec<(&str, Endset, bool)> = vec![
        ("a span that is no sibling run", Endset::from_spans([crossing(5)]), false),
        ("a span that is not level-uniform", skew(), false),
        ("a first plus a width one short of 2^64", Endset::from_spans([fits.clone()]), true),
        ("a first plus a width of exactly 2^64", Endset::from_spans([reaches.clone()]), false),
        ("a first plus a width of 2^64 + 1", Endset::from_spans([passes]), false),
        ("a first past a machine word", Endset::from_spans([starts_past]), false),
        ("a first of zero", Endset::from_spans([zero_first]), true),
        ("an empty axis", Endset::from_spans([node]), true),
        ("no span", Endset::empty(), true),
        ("a place-shaped span beside one that is not", Endset::from_spans([iext(1, 4), crossing(2), iext(6, 9)]), false),
        ("a place-shaped span beside one reaching 2^64", Endset::from_spans([iext(1, 4), reaches]), false),
    ];
    for (what, end, placed) in &shapes {
        // The shape as a link's FROM, and as its TO, each under a type of
        // one span and of two.
        for (ty, at) in [(unregistered_ty(1), la(1)), (enc(&[unregistered_ta(2), unregistered_ta(3)]), la(2))] {
            let deposits: Vec<Deposit> = vec![
                (at.clone(), Link::triple(end.clone(), enc(&[ca(9)]), ty.clone())),
                (la(7), Link::triple(enc(&[ca(8)]), end.clone(), ty.clone())),
            ];
            // The record's door: a deposit record of the link, decoded.
            let (built, reopened) = built_and_opened(&deposits);
            for (links, when) in [(&built, format!("{what}, deposited")), (&reopened, format!("{what}, opened"))] {
                hold_every_read(links, &deposits, when.as_str());
                let forms = hold_every_form(links, &deposits, when.as_str());
                let (as_places, as_whole) = if *placed { (4, 0) } else { (2, 2) };
                assert_eq!((forms.counts.0, forms.counts.2), (as_places, as_whole), "{when}: the ends' forms");
                // Found by the coverage index, at each of its spans.
                for span in end.spans() {
                    let query = Endset::from_spans([span.clone()]);
                    assert!(links.stab(FROM, &query, View::Audit).contains(&at), "{when}: found at FROM by {span:?}");
                    assert!(links.stab(TO, &query, View::Audit).contains(&la(7)), "{when}: found at TO by {span:?}");
                }
            }
            // The body's door: the section a map of the whole links writes,
            // decoded and rebuilt, writes the section it read.
            let whole: BTreeMap<&Tumbler, &Link> = deposits.iter().map(|(at, link)| (at.tumbler(), link)).collect();
            let body = codec().serialize(&whole).expect("a map of links encodes");
            assert!(links_section(&built) == body && links_section(&reopened) == body, "{what}: written as the whole links are written");
            let crafted: LinkState = codec().deserialize(&body).expect("the crafted body decodes");
            let crafted = crafted.rebuild_derived();
            hold_every_read(&crafted, &deposits, &format!("{what}, through a crafted body"));
            assert!(links_section(&crafted) == body, "{what}: a store opened from the body writes it again");
        }
    }
}

#[test]
fn a_store_is_written_as_the_map_of_the_whole_links_it_stands_for() {
    // The bytes a store writes are the bytes a map of its links' addresses
    // to the whole links writes, whatever form its ends are held in, built
    // and opened: a place never reaches a byte.
    let deposits = every_shape();
    let whole: BTreeMap<&Tumbler, &Link> = deposits.iter().map(|(at, link)| (at.tumbler(), link)).collect();
    let body = codec().serialize(&whole).expect("a map of links encodes");
    let (built, reopened) = built_and_opened(&deposits);
    assert!(links_section(&built) == body, "a built store writes the map of its whole links");
    assert!(links_section(&reopened) == body, "and so does an opened one");
    assert_eq!(codec().serialized_size(&built).expect("a size"), body.len() as u64);
    // And the write asks the heap for one buffer of a tumbler's components,
    // whatever the store holds: no span is built to be written.
    let (_, bytes) = heap_bytes(|| codec().serialized_size(&built).expect("a size"));
    assert!(bytes <= 1_024, "writing {} links asked the heap for {bytes} B", deposits.len());
}

// ───────────────────────────── the starts' order ─────────────────────────────

#[test]
fn a_stab_finds_the_starts_inside_a_query_whatever_axes_they_lie_on() {
    // Runs filed at several first coordinates on an axis and on an axis it
    // is a proper prefix of, on axes of unlike depth, at a first of zero and
    // at firsts past a machine word: every query span is answered as M1's
    // classification of every pair answers it. An order of the starts that
    // took the axes in their own order, a prefix before what extends it,
    // would lose the runs on the shorter axis that start past the longer
    // one.
    let edge = past_a_word();
    let short = [1u32, 0, 1];
    let long = [1u32, 0, 1, 0, 3];
    let longer = [1u32, 0, 1, 0, 3, 0, 2];
    let mut deposits: Vec<Deposit> = Vec::new();
    let mut k = 0u32;
    let mut file = |span: Span| {
        k += 1;
        deposits.push((la(k), Link::triple(Endset::from_spans([span.clone()]), Endset::from_spans([span]), unregistered_ty(1))));
    };
    for first in [0u32, 1, 2, 5, 9, 64, 200] {
        file(run_on(&short, Nat::from(first), Nat::from(1u32)));
        file(run_on(&short, Nat::from(first), Nat::from(3u32)));
        file(run_on(&long, Nat::from(first), Nat::from(2u32)));
        file(run_on(&longer, Nat::from(first), Nat::from(70u32)));
        file(run_on(&[], Nat::from(first), Nat::from(2u32)));
    }
    for first in [&edge - 2u32, edge.clone(), &edge + 5u32] {
        file(run_on(&short, first.clone(), Nat::from(1u32)));
        file(run_on(&long, first.clone(), Nat::from(4u32)));
        file(run_on(&[], first, Nat::from(1u32)));
    }
    let (built, reopened) = built_and_opened(&deposits);
    let oracle = Oracle::of(&deposits);
    let mut queries = every_query(&deposits);
    // Wide queries, across axes: from a start on one axis to a start on
    // another.
    let starts: Vec<Tumbler> = deposits.iter().map(|(_, link)| link.from_slot().spans().next().expect("one span").start().clone()).collect();
    for (i, lo) in starts.iter().enumerate().step_by(3) {
        for hi in starts.iter().skip(i % 5).step_by(4) {
            if lo < hi {
                let width = skep_address::sub(hi, lo).expect("hi ≥ lo");
                if let Ok(span) = Span::new(lo.clone(), width) {
                    queries.push(Endset::from_spans([span]));
                }
            }
        }
    }
    let mut answered = 0;
    for query in &queries {
        for slot in [FROM, TO] {
            let scanned = oracle.stab(slot, query, View::Audit);
            answered += usize::from(!scanned.is_empty());
            for (links, when) in [(&built, "built"), (&reopened, "opened")] {
                assert_eq!(links.stab(slot, query, View::Audit).into_iter().collect::<Vec<_>>(), scanned, "{when}: slot {slot} by {query:?}");
            }
        }
    }
    assert!(answered > queries.len(), "{answered} answered stabs over {} queries", queries.len());
}

// ───────────────────────────── a view is its span ─────────────────────────────

/// The hash of `value`.
fn hash_of(value: &impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

#[test]
fn a_view_is_equal_and_hashed_as_the_span_it_stands_for() {
    // Two stores of one list of links, folded in two orders, so that no
    // axis of one is an allocation of the other: a view lent by one equals,
    // and hashes as, the view the other lends of the same link, the whole
    // span or endset it stands for, and nothing else.
    let deposits = every_shape();
    let reversed: Vec<Deposit> = deposits.iter().rev().cloned().collect();
    let (one, other) = (folded(&deposits), folded(&reversed));
    let (mut mine, mut theirs) = (HashSet::new(), HashSet::new());
    one.each_held_axis(&mut |_, axis| {
        mine.insert(axis.as_ptr() as usize);
    });
    other.each_held_axis(&mut |_, axis| {
        theirs.insert(axis.as_ptr() as usize);
    });
    assert!(mine.is_disjoint(&theirs), "the two stores share no axis");

    // Every end of every link, once by value: the ends two links hold alike
    // are one end.
    let mut distinct: HashSet<(usize, Endset)> = HashSet::new();
    let mut seen: HashSet<(usize, EndView<'_>)> = HashSet::new();
    let mut spans: HashSet<SpanView<'_>> = HashSet::new();
    let mut whole_spans: HashSet<Span> = HashSet::new();
    for (at, link) in &deposits {
        let (a, b) = (one.readlink(at).expect("resident"), other.readlink(at).expect("resident"));
        assert_eq!(a, b, "{at}: the two stores' views of one link are equal");
        assert!(a == *link && b == link, "{at}: and equal the link");
        for (slot, ((end, twin), whole)) in a.slots().zip(b.slots()).zip(link.slots()).enumerate() {
            assert_eq!(end, twin, "{at}: slot {slot}");
            assert_eq!(hash_of(&end), hash_of(&twin), "{at}: slot {slot}'s hash");
            assert_eq!(hash_of(&end), hash_of(&EndView::from(whole)), "{at}: slot {slot} hashes as the whole endset's view");
            assert!(end == *whole && end == whole && *whole == end, "{at}: slot {slot} equals the endset of the same spans");
            distinct.insert((slot, whole.clone()));
            seen.insert((slot, end));
            seen.insert((slot, twin));
            seen.insert((slot, EndView::from(whole)));
            for ((span, twin), held) in end.spans().zip(twin.spans()).zip(whole.spans()) {
                assert_eq!(span, twin, "{at}: a span of slot {slot}");
                assert_eq!(hash_of(&span), hash_of(&twin));
                assert_eq!(hash_of(&span), hash_of(&SpanView::from(held)), "{at}: a span hashes as the whole span's view");
                assert!(span == *held && span == held && span == SpanView::from(held), "{at}: a span equals the span it stands for");
                whole_spans.insert(held.clone());
                spans.insert(span);
                spans.insert(twin);
                spans.insert(SpanView::from(held));
            }
        }
    }
    assert_eq!(seen.len(), distinct.len(), "a set of end views holds each distinct end once, whichever store lent it");
    assert_eq!(spans.len(), whole_spans.len(), "and a set of span views each distinct span once");

    // Unequal spans are unequal views, and the views' order is the spans':
    // by start and then by width.
    let every: Vec<(SpanView<'_>, &Span)> = deposits
        .iter()
        .flat_map(|(at, link)| one.readlink(at).expect("resident").slots().flat_map(|end| end.spans()).zip(link.slots().flat_map(Endset::spans)))
        .collect();
    for (view, span) in every.iter().step_by(3) {
        for (other_view, other_span) in every.iter().step_by(5) {
            assert_eq!(view == other_view, span == other_span, "{span:?} against {other_span:?}");
            assert_eq!(
                view.cmp(other_view),
                (span.start(), span.width()).cmp(&(other_span.start(), other_span.width())),
                "{span:?} ordered against {other_span:?}"
            );
            assert_eq!(*view == **other_span, span == other_span);
        }
    }
    // A tuple's ends, carried out of the store, are equal and hashed alike
    // across the two stores too.
    let (tuples, twins) = (one.observe(&pred_stable_ty(), Pattern::default(), View::Audit), other.observe(&pred_stable_ty(), Pattern::default(), View::Audit));
    assert!(!tuples.is_empty());
    assert_eq!(tuples, twins, "the two stores' tuples are equal");
    for (tuple, twin) in tuples.iter().zip(&twins) {
        assert_eq!((hash_of(&tuple.from), hash_of(&tuple.to)), (hash_of(&twin.from), hash_of(&twin.to)));
        assert!(tuple.from == tuple.from.to_endset() && tuple.from.to_endset() == twin.from, "a held end equals the endset of its spans");
    }
}

// ───────────────────────────── what the starts keep ─────────────────────────────

/// The bytes the `starts` sets of `slice`'s span index alone give back a
/// link: the slice taken apart, every other part still standing.
fn starts_bytes_a_link(slice: LinkState) -> f64 {
    let held = slice.match_links(&[], View::Audit).len();
    let mut freed = 0i64;
    let mut kept = Vec::new();
    for (name, slot, part) in slice.into_parts() {
        if name == "spanfilade.starts" {
            let boxed = std::mem::size_of_val(&*part) as i64;
            freed += freed_by_dropping(part) - boxed;
        } else {
            kept.push((name, slot, part));
        }
    }
    drop(kept);
    freed as f64 / held as f64
}

/// The most bytes the `starts` sets may keep a link on a board of passage
/// links and on one of commits of eighteen.
///
/// An entry is a home, an axis, a first coordinate and a link — three
/// pointers and a word, forty bytes — and a set keeps its entries in nodes
/// of sixty-four, half full where the entries arrive in order: the sets
/// keep 241 bytes a passage link at a thousand links and 263 at ten
/// thousand, three filings a link, and 1,166 and 945 a link of the commits
/// of eighteen, some fourteen filings a link — figures of the links alone,
/// the same every run. The bounds stand a tenth above the larger. A set
/// that kept a copy of each start beside its entry keeps 624 bytes more a
/// passage link and some 2,400 more a link of the commits of eighteen.
const STARTS_MOST: [(Shape, f64); 2] = [(Shape::P, 290.0), (Shape::T, 1_285.0)];

/// Holds each board of `links` links to the bytes its `starts` sets may
/// keep a link, built and opened.
fn hold_the_starts(links: u32) {
    let mut weighed = Vec::new();
    let mut past = Vec::new();
    for (shape, most) in STARTS_MOST {
        let built = folded(&board_links(shape, links, documents_for(links)));
        let reopened = opened(&built);
        let (built, again) = (starts_bytes_a_link(built), starts_bytes_a_link(reopened));
        weighed.push(format!("{shape:?} {links}: {built:.1} B a link as built, {again:.1} B as opened"));
        for (bytes, when) in [(built, "built"), (again, "opened")] {
            if bytes > most {
                past.push(format!("{shape:?} {links}: {bytes:.1} B a link as {when} is past {most}"));
            }
        }
    }
    eprintln!("places: the starts keep: {}", weighed.join("; "));
    assert!(past.is_empty(), "the starts keep more than their entries: {}; weighed: {}", past.join("; "), weighed.join("; "));
}

#[test]
fn the_starts_keep_an_entry_a_filing_and_no_copy_of_a_start() {
    hold_the_starts(1_000);
}

/// The same at ten thousand links.
#[test]
#[ignore = "boards of ten thousand links folded and weighed - gate-full only"]
fn the_starts_of_ten_thousand_links_keep_an_entry_a_filing_and_no_copy_of_a_start() {
    hold_the_starts(10_000);
}
