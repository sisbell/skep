use skep_address::{validate, Nat, Span};
use skep_arrangement::AsOf;
use skep_arrangement::{Caller, Deposit, VPos, VSpec};
use skep_content::Val;
use skep_links::SlotArg;

use crate::testkit::{a_published_home_and_a_private_draft, delegated_account, mem_engine, USER};
use crate::Engine;

use super::*;

/// A content V-spec over `doc`: `width` positions of its content subspace
/// from `ordinal`. Shared with the `filter` submodule's tests, whose
/// open-surface deposits resolve slots through it.
pub(super) fn vspec(doc: &Address, ordinal: u32, width: u32) -> VSpec {
    let span = Span::new(
        Tumbler::new([Nat::from(1u32), Nat::from(ordinal)]).expect("nonempty"),
        Tumbler::new([Nat::from(0u32), Nat::from(width)]).expect("nonempty"),
    )
    .expect("well-formed test span");
    VSpec { source: doc.clone(), span }
}

pub(super) fn render_of(tree: &SerdeTree) -> String {
    tree.to_string()
}

/// An in-memory engine whose every slice holds something, driven through
/// the real drivers: an account and a document (M3), two content values
/// (M4, arranged by M5), and one link (M7) — the account off the crate's
/// `testkit`, and the mints and deposits this fixture's own, cut to
/// exactly what these tests read. Shared with the `filter` submodule's
/// tests, which need a world holding an entry in every family the
/// reduction reaches.
pub(super) fn populated_world() -> (Engine, World) {
    let engine = mem_engine();
    let acct = delegated_account(&engine, USER);
    // A DRAFT (explicit `false`): the flagless first mint would be the
    // published home, which takes no in-place edit (PUB-2.11).
    let (doc, _) = engine
        .namespace()
        .create_new_document(USER, &acct, Some(false))
        .expect("the delegated owner may create a document");
    engine
        .vstream()
        .insert(
            Caller::Principal(USER),
            &doc,
            VPos { subspace: Nat::from(1u32), ordinal: Nat::from(1u32) },
            vec![Val::new(vec![b'a']), Val::new(vec![b'b'])],
            Deposit::Undeclared,
            AsOf::Typed(engine.kernel().current_seq()),
        )
        .expect("insert succeeds");
    engine
        .linkstore(&World::visible_to(Caller::Principal(USER)))
        .makelink(
            Caller::Principal(USER),
            &doc,
            SlotArg::Resolve(vec![vspec(&doc, 1, 1)]),
            SlotArg::Resolve(vec![vspec(&doc, 2, 1)]),
            SlotArg::Resolve(vec![vspec(&doc, 1, 2)]),
        )
        .expect("makelink succeeds");

    let world = engine.kernel().snapshot().world().clone();
    (engine, world)
}

/// The authoritative section renders EVERY slice: a world differing in
/// exactly one slice must render a different authoritative section, or the
/// harnesses' byte comparison is blind to that store. Only a test inside
/// the crate can pose the question, because only here can a world be built
/// one slice at a time.
#[test]
fn the_authoritative_section_renders_every_slice() {
    let (_engine, rich) = populated_world();
    let bare = World::genesis();
    let base = render_of(&authoritative_tree(&bare));

    for (slice, hybrid) in [
        ("namespace", World { namespace: rich.namespace.clone(), ..bare.clone() }),
        ("content", World { content: rich.content.clone(), ..bare.clone() }),
        ("arrangement", World { arrangement: rich.arrangement.clone(), ..bare.clone() }),
        ("links", World { links: rich.links.clone(), ..bare.clone() }),
    ] {
        assert_ne!(
            render_of(&authoritative_tree(&hybrid)),
            base,
            "the authoritative section ignores the {slice} slice"
        );
    }
}

/// A dump renders each stored link as the link deposited. The link store
/// holds a link's two ends in a form of its own — each span a place on an
/// axis its coverage index holds — and writes each link as the whole link
/// it stands for, so its slice renders as a map of the links' addresses to
/// the whole links renders, node for node: a store that wrote a place's
/// own parts, or grouped a span's bytes otherwise, renders another tree.
#[test]
fn the_links_slice_renders_each_link_as_the_whole_link_deposited() {
    use std::collections::BTreeMap;

    use skep_address::{content_subspace, elem_addr, subtree_of, ElemPos};
    use skep_links::{enc, Endset, Link};

    let (engine, world) = populated_world();
    let home = world.links.homes().into_iter().next().expect("the fixture's link has a home");
    let element = |ordinal: u32| {
        elem_addr(ElemPos { doc: home.clone(), subspace: content_subspace(), ordinal: Nat::from(ordinal) })
            .expect("a document's content element")
    };
    let positions = |from: u32, past: u32| {
        Endset::from_spans([Span::from_endpoints(element(from).tumbler().clone(), element(past).tumbler()).expect("an extent")])
    };
    // A second link, its ends named by address: a document, an account and
    // an element twice, each a unit span on an axis of another depth.
    let account = skep_address::parent(&home).expect("a document has an account");
    let named = vec![home.clone(), account.clone(), element(2), element(2)];
    let (second, _) = engine
        .linkstore(&World::visible_to(Caller::Principal(USER)))
        .makelink(
            Caller::Principal(USER),
            &home,
            SlotArg::Addrs(named.clone()),
            SlotArg::Addrs(vec![]),
            SlotArg::Addrs(vec![element(1)]),
        )
        .expect("makelink succeeds");
    let world = engine.kernel().snapshot().world().clone();
    let first = world.links.match_links(&[], View::Audit).into_iter().next().expect("the fixture's link");
    assert_ne!(first, second);
    let whole: BTreeMap<Tumbler, Link> = BTreeMap::from([
        (first.tumbler().clone(), Link::triple(positions(1, 2), positions(2, 3), positions(1, 3))),
        (second.tumbler().clone(), Link::triple(enc(&named), Endset::empty(), Endset::from_spans([subtree_of(element(1).tumbler())]))),
    ]);
    #[derive(serde::Serialize)]
    struct Slice<'a> {
        links: &'a BTreeMap<Tumbler, Link>,
    }
    assert_eq!(
        render_of(&to_tree(&world.links)),
        render_of(&to_tree(&Slice { links: &whole })),
        "the links slice renders as the map of its whole links"
    );
    // And the world as an open makes it renders the same tree.
    let reopened = world.clone().rebuild_derived().expect("a live world's slice is carried");
    assert_eq!(render_of(&to_tree(&reopened.links)), render_of(&to_tree(&world.links)));
}

/// The field `name` of the struct or map node `tree`.
fn field<'t>(tree: &'t SerdeTree, name: &str) -> &'t SerdeTree {
    let SerdeTree::Map(entries) = tree else {
        panic!("`{name}` is asked of a node that is no map")
    };
    entries
        .iter()
        .find_map(|(key, value)| matches!(key, SerdeTree::Str(key) if key == name).then_some(value))
        .unwrap_or_else(|| panic!("no field `{name}`"))
}

/// A dump is a function of each list's ispan sequence, never of how the list
/// is held. M5's checkpoint form writes its ispan-lists as one table of the
/// nodes they are held as, and how a list's nodes are grouped follows the
/// records it was folded from: a list grown an insert at a time and the
/// same ispans placed at once are equal lists in two shapes, and write two
/// tables. The dump renders M5 by its ispan sequences, so the two worlds —
/// equal as states — dump byte-equal, each list renders as its ispans in
/// V-order, and the rendered slice reads back, through the transcode's way
/// back and M5's own doors, as the slice it was rendered from.
#[test]
fn a_dump_renders_each_ispan_list_as_its_ispans_whatever_its_shape() {
    use serde::Deserialize;
    use skep_arrangement::{M5State, Ispan};

    use crate::canon::TreeDe;

    let engine = mem_engine();
    let acct = delegated_account(&engine, USER);
    let (doc, _) = engine
        .namespace()
        .create_new_document(USER, &acct, Some(false))
        .expect("the delegated owner may create a document");
    // Forty values, each inserted before everything the draft holds: forty
    // ispans, none I-adjacent to the next, in a list grown a splice at a time.
    for byte in 0..40u8 {
        engine
            .vstream()
            .insert(
                Caller::Principal(USER),
                &doc,
                VPos { subspace: Nat::from(1u32), ordinal: Nat::from(1u32) },
                vec![Val::new(vec![b'a' + byte % 26])],
                Deposit::Undeclared,
                AsOf::Typed(engine.kernel().current_seq()),
            )
            .expect("insert succeeds");
    }
    let grown = engine.kernel().snapshot().world().clone();
    assert_eq!(grown.arrangement.content_ispan_count(&doc), 40, "the premise: forty ispans");

    // The same slice read back from its ispan-sequence rendering: every list
    // built at once from its ispans.
    let rendered = to_tree(&grown.arrangement.as_ispan_sequences());
    let read_back = M5State::from_ispan_sequences(TreeDe(&rendered)).expect("the rendered slice reads back through M5's doors");
    assert_eq!(read_back, grown.arrangement, "the slice read back is the slice rendered");
    let at_once = World { arrangement: read_back, ..grown.clone() };
    assert_ne!(
        render_of(&to_tree(&at_once.arrangement)),
        render_of(&to_tree(&grown.arrangement)),
        "the premise: the two slices hold the list in two shapes, so their checkpoint forms differ"
    );

    // Equal states, two shapes, one dump.
    assert_eq!(dump(&at_once), dump(&grown), "equal worlds dump byte-equal whatever shape their lists have");
    assert_eq!(
        render_of(&authoritative_tree(&at_once)),
        render_of(&authoritative_tree(&grown)),
        "…and so does the authoritative section alone"
    );

    // The list renders as its ispans in V-order: the draft's entry of the
    // arrangements map, its content a sequence the length of its ispans, each
    // element an ispan through `Ispan`'s own door.
    let authoritative = authoritative_tree(&grown);
    let arrangements = field(field(&authoritative, "arrangement"), "arrangements");
    let SerdeTree::Map(entries) = arrangements else {
        panic!("the arrangements render as a map by document")
    };
    let (_, of_doc) = entries
        .iter()
        .find(|(key, _)| Address::deserialize(TreeDe(key)).ok().as_ref() == Some(&doc))
        .expect("the draft's arrangement is rendered");
    let SerdeTree::Seq(content) = field(of_doc, "content") else {
        panic!("a content list renders as a sequence of ispans")
    };
    let ispans: Vec<Ispan> = content.iter().map(|ispan| Ispan::deserialize(TreeDe(ispan)).expect("each element is an ispan")).collect();
    assert!(grown.arrangement.content_ispans(&doc).eq(ispans.iter()), "the rendered sequence is the list's ispans in V-order");
    assert!(matches!(field(of_doc, "link"), SerdeTree::Seq(links) if links.is_empty()), "an empty list renders as the empty sequence");
}

/// A dump writes whole ispans and whole spans, never the number the slice
/// gives an origin. M5 holds an ispan as a place in its origins — the origin's
/// number, an ordinal and a width — and numbers the origins in the order
/// its records first placed an ispan of each; its checkpoint form writes those
/// numbers. The dump renders M5 by its ispan sequences, which carry none: a
/// slice read back from that rendering numbers its origins in the order the
/// reading meets them, another order, and the two worlds — equal as states
/// — dump byte-equal. The slice here holds ispans of many documents' content,
/// placed so the two orders differ, an ispan wider than a machine word, which
/// the slice holds whole and records as a whole span, and a version's
/// named list.
#[test]
fn a_dump_is_the_same_whatever_numbers_the_slice_gives_its_origins() {
    use serde::Deserialize;
    use skep_address::Tumbler;
    use skep_arrangement::{M5Rec, M5State, Ispan};
    use skep_kernel::Seq;

    use crate::canon::TreeDe;

    let engine = mem_engine();
    let acct = delegated_account(&engine, USER);
    let (doc, _) = engine.namespace().create_new_document(USER, &acct, Some(false)).expect("the delegated owner may create a document");
    let world = engine.kernel().snapshot().world().clone();
    let address = |comps: &[u32]| validate(Tumbler::new(comps.iter().map(|&c| Nat::from(c))).expect("nonempty")).expect("an address");
    // No foreign crate builds an `M5Rec`, so each record is decoded from
    // its bytes as the journal decodes one: a variant's index, then its
    // fields. A placement is variant 0 — its document, its ordinal, its
    // ispans — and a version's snapshot variant 4, its source and the new
    // document.
    let placement = |ispans: Vec<Ispan>| -> M5Rec {
        bincode::deserialize(&bincode::serialize(&(0u32, &doc, skep_address::written::Natural(&Nat::from(1u32)), ispans)).expect("the fields encode")).expect("a placement decodes")
    };
    let version = address(&[1, 0, 9, 0, 77]);
    let snapshot: M5Rec = bincode::deserialize(&bincode::serialize(&(4u32, &doc, &version)).expect("the fields encode")).expect("a snapshot decodes");
    let of = |document: u32, ordinal: u32, width: u32| Ispan::new(address(&[1, 0, 9, 0, document, 0, 1, ordinal]), Nat::from(width)).expect("an ispan");
    let wide = Ispan::new(address(&[1, 0, 9, 0, 500, 0, 1, 3]), Nat::from(1u8) << 70usize).expect("an ispan");
    // Twelve placements, each before everything placed so far, of
    // documents 12 down to 1: the fold numbers document 12's origin first,
    // and the draft's V-order — the order a reading of its ispans meets them
    // — starts at document 1's. Then the version, the wide ispan, and ispans
    // of two more documents.
    let mut records: Vec<M5Rec> = (1..=12u32).rev().map(|document| placement(vec![of(document, 1, 2), of(document, 9, 1)])).collect();
    records.push(snapshot);
    records.push(placement(vec![wide.clone()]));
    records.push(placement(vec![of(40, 1, 3), of(39, 1, 3)]));
    let folded = records.iter().zip(1u64..).fold(world.arrangement.clone(), |slice, (record, at)| slice.apply_m5(Seq(1_000 + at), record));
    assert_eq!(folded.content_ispan_count(&doc), 12 * 2 + 1 + 2, "the premise: every ispan arranged");
    let numbered_by_the_fold = World { arrangement: folded.clone(), ..world.clone() };

    // The same slice read back from its ispan-sequence rendering.
    let rendered = to_tree(&folded.as_ispan_sequences());
    let read_back = M5State::from_ispan_sequences(TreeDe(&rendered)).expect("the rendered slice reads back through M5's doors");
    assert_eq!(read_back, folded, "the slice read back is the slice rendered");
    // The origins lead a slice's checkpoint form, in the order numbered:
    // their count, then each as M1 writes a component sequence. The two
    // slices write the same count and another first origin.
    let first_origin = |slice: &M5State| {
        let bytes = bincode::serialize(slice).expect("the slice serializes");
        let count = u64::from_le_bytes(bytes[..8].try_into().expect("eight bytes"));
        let first: Tumbler = bincode::deserialize(&bytes[8..]).expect("the first origin reads as a component sequence");
        (count, first)
    };
    let (by_the_fold, by_the_reading) = (first_origin(&folded), first_origin(&read_back));
    assert_eq!((by_the_fold.0, by_the_reading.0), (15, 15), "the premise: fifteen origins either way");
    assert_ne!(by_the_fold.1, by_the_reading.1, "the premise: the two slices number their origins in two orders");
    let numbered_by_the_reading = World { arrangement: read_back, ..world.clone() };

    // Equal states, two numberings, one dump.
    assert_eq!(dump(&numbered_by_the_reading), dump(&numbered_by_the_fold), "equal worlds dump byte-equal whatever numbers their origins go by");
    assert_eq!(
        render_of(&authoritative_tree(&numbered_by_the_reading)),
        render_of(&authoritative_tree(&numbered_by_the_fold)),
        "…and so does the authoritative section alone"
    );

    // What is rendered is whole: the draft's list as ispans, the wide one
    // among them, and its record as spans, the wide ispan's extent among
    // them.
    let authoritative = authoritative_tree(&numbered_by_the_fold);
    let of_doc = |map: &SerdeTree| -> SerdeTree {
        let SerdeTree::Map(entries) = map else { panic!("a map by document") };
        entries.iter().find(|(key, _)| Address::deserialize(TreeDe(key)).ok().as_ref() == Some(&doc)).expect("the draft's entry").1.clone()
    };
    let SerdeTree::Seq(content) = field(&of_doc(field(field(&authoritative, "arrangement"), "arrangements")), "content").clone() else {
        panic!("a content list renders as a sequence of ispans")
    };
    let ispans: Vec<Ispan> = content.iter().map(|ispan| Ispan::deserialize(TreeDe(ispan)).expect("each element is an ispan")).collect();
    assert!(folded.content_ispans(&doc).eq(ispans.iter()) && ispans.contains(&wide), "the rendered sequence is the list's ispans in V-order");
    let SerdeTree::Seq(recorded) = of_doc(field(field(field(&authoritative, "arrangement"), "provenance"), "appended")) else {
        panic!("a document's record renders as a sequence of spans")
    };
    let spans: Vec<Span> = recorded.iter().map(|span| Span::deserialize(TreeDe(span)).expect("each element is a span")).collect();
    assert_eq!(spans.len(), 12 * 2 + 1 + 2, "a span a placed ispan");
    assert!(spans.contains(&wide.iextent()) && spans.contains(&of(12, 1, 2).iextent()), "each span whole, the wide ispan's among them");
}

/// The term that dominates a dump's cost, pinned where the cost is
/// claimed: a content byte is a whole serialized ELEMENT, not a byte of a
/// blob. serde has no byte specialization for `[u8]`, so M4's `Val` walks
/// the data model through `serialize_seq` — one integer node per byte —
/// and a world holding N bytes of content transcodes into a tree with N
/// nodes in it before a byte of text is written. The transcode's `Bytes`
/// arm exists and says the opposite at a glance, which is exactly why the
/// ratio [`crate::Engine::dump_of`] states is a test and not a sentence.
#[test]
fn a_content_byte_costs_a_whole_tree_node() {
    let payload: Vec<u8> = (0..64u8).collect();
    let SerdeTree::Seq(nodes) = to_tree(&Val::new(payload.clone())) else {
        panic!("a content value transcodes as a sequence, not as a byte blob")
    };
    assert_eq!(nodes.len(), payload.len(), "one tree node per content byte");
    assert!(
        nodes.iter().all(|n| matches!(n, SerdeTree::U64(_))),
        "every content byte arrives as its own integer element"
    );

    // …and the text is proportional to the same term: decimal digits and
    // separators per byte, never the two hex characters the `Bytes` arm
    // would have written.
    let text = render_of(&to_tree(&Val::new(vec![255u8; 4])));
    assert_eq!(text, "[255, 255, 255, 255]");
}

/// The hint check's rebuild runs FROM SCRATCH, and that is what makes it an
/// oracle over a LIVE world: a fold that drifted leaves its index POPULATED
/// and wrong, never empty. The integration suite's
/// `the_hint_check_refuses_a_world_whose_derived_state_was_never_rebuilt`
/// holds the EMPTY case — a decoded world, every derived index empty — and a
/// rebuild that re-seeded only an EMPTY index would go on refusing that
/// world while passing every drifted one it is handed, every recovered
/// world M2's crash harness ends a full-depth judgment on among them. So
/// each engine index is drifted here while it stays populated: the
/// exception set one entry wider than M3's publication map, and a grant
/// fold holding a record this world's links never deposited.
#[test]
fn the_hint_check_refuses_a_populated_index_that_drifted_from_its_rebuild() {
    let (engine, world) = populated_world();
    engine.check_hints_of(&world).expect("the premise: the populated world is faithful");

    // The exception set, one entry wider: a document-tier address under the
    // draft's own owner that no mint produced, memoized beside the draft.
    // The fixture's draft is picked by its owner, the account `USER` is
    // seated at, never by its place in the set's walk: the set is
    // hash-keyed, and genesis's staging draft stands in it too.
    let seat =
        world.namespace.principal_prefix(USER).expect("the fixture seats USER at its account");
    let owner = world
        .drafts()
        .find(|d| d.owner_account == seat)
        .expect("the fixture's draft")
        .owner_account
        .clone();
    let comps = owner.tumbler().iter().cloned().chain([Nat::from(0u32), Nat::from(99u32)]);
    let phantom = validate(Tumbler::new(comps).expect("nonempty"))
        .expect("a document-tier address under the owner is T4-valid");
    let wider = World { drafts: world.drafts.update(phantom, owner), ..world.clone() };
    engine
        .check_hints_of(&wider)
        .expect_err("an exception set one entry wider than its rebuild must fail the check");

    // The grant fold, holding a record of ANOTHER world's: an admitted
    // grant deposited through a second engine, carried over whole.
    let (granting, home, draft) = a_published_home_and_a_private_draft();
    let caller = Caller::Principal(USER);
    granting
        .linkstore(&World::visible_to(caller))
        .makelink(
            caller,
            &home,
            SlotArg::Addrs(vec![draft]),
            SlotArg::Addrs(vec![]),
            SlotArg::Addrs(vec![crate::types::t_grant().clone()]),
        )
        .expect("a grant in the issuer's own doc 1");
    let granted = granting.kernel().snapshot().world().clone();
    assert_eq!(granted.universal_grants().len(), 1, "the premise: the grant is admitted");
    let foreign = World { grants: granted.grants.clone(), ..world.clone() };
    engine
        .check_hints_of(&foreign)
        .expect_err("a grant fold its links never deposited must fail the check");
}

fn divergence(live: &str, rebuilt: &str) -> HintDivergence {
    HintDivergence {
        live: WorldDump(live.to_owned()),
        rebuilt: WorldDump(rebuilt.to_owned()),
    }
}

/// The report a real divergence produces — the one text a harness prints
/// when the check finds what it exists to find: it names the byte the two
/// renderings first disagree on and shows both sides around it.
#[test]
fn a_hint_divergence_localizes_the_first_differing_byte() {
    let rendered = divergence("hints: [a, b]", "hints: [a, c]").to_string();
    assert!(rendered.contains("byte 11"), "the offset must be named: {rendered}");
    assert!(
        rendered.contains("hints: [a, b]") && rendered.contains("hints: [a, c]"),
        "both renderings must be shown: {rendered}"
    );
}

/// …and it survives the strings a real divergence carries: a difference
/// inside multibyte text, where a fixed-width window lands mid-character
/// at both ends; one at the very first byte; and one where a rendering is
/// a strict prefix of the other, so there is no differing byte at all and
/// the shorter length is the offset.
#[test]
fn a_hint_divergence_report_survives_multibyte_and_prefix_cases() {
    let snow = "☃".repeat(20);

    let live = format!("{snow}abc{snow}");
    let rebuilt = format!("{snow}abd{snow}");
    let rendered = divergence(&live, &rebuilt).to_string();
    assert!(rendered.contains("byte 62"), "the offset must be named: {rendered}");

    let rendered = divergence(&snow, &format!("z{snow}")).to_string();
    assert!(rendered.contains("byte 0"), "the offset must be named: {rendered}");

    let rendered = divergence("ab", &format!("abx{}", "🌍".repeat(20))).to_string();
    assert!(rendered.contains("byte 2"), "a prefix diverges at its own end: {rendered}");
}

/// …and the OTHER carrier localizes too. `Result::expect` and `unwrap`
/// print `Debug`, which is how every caller of `check_hints` in this
/// workspace meets a divergence, and a rendering costs a tree node per
/// content byte — so a `Debug` that carried the two dumps would put two
/// whole worlds of escaped text on one line. The size assertion is the
/// claim: the report is smaller than ONE rendering, where carrying them
/// would make it larger than two.
#[test]
fn a_hint_divergence_debugs_as_its_localization_and_not_as_two_worlds() {
    let filler = "a, ".repeat(4096);
    let (live, rebuilt) = (format!("hints: [{filler}b]"), format!("hints: [{filler}c]"));
    let at = "hints: [".len() + filler.len();

    let rendered = format!("{:?}", divergence(&live, &rebuilt));
    assert!(
        rendered.contains(&format!("at_byte: {at}")),
        "the offset must be named: {rendered:.160}"
    );
    assert!(
        rendered.contains("b]") && rendered.contains("c]"),
        "both sides must be shown around it: {rendered:.160}"
    );
    assert!(
        rendered.len() < live.len(),
        "the report carried the renderings: {} bytes for two dumps of {} each",
        rendered.len(),
        live.len()
    );
}
