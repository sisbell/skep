use std::sync::Arc;

use skep_address::validate;
use skep_arrangement::{AsOf, Base, DraftBase, Edit, SetMerge, Shot, ShotTerms};
use skep_content::Val;
use skep_links::{Caller, SlotArg};

use crate::canon::{to_tree, SerdeTree};
use crate::testkit::{addr, delegated_account, element, mem_engine, USER};

use super::*;

/// The top-level field names a value's serde form carries, in the order
/// its `Serialize` impl emits them — which is the order bincode lays their
/// bytes down in, and so the order M2's checkpoints encode.
fn field_names(value: &impl Serialize) -> Vec<String> {
    let SerdeTree::Map(entries) = to_tree(value) else {
        panic!("a struct transcodes as a map of its fields")
    };
    entries
        .into_iter()
        .map(|(k, _)| match k {
            SerdeTree::Str(s) => s,
            other => panic!("struct field keys are strings, got {other:?}"),
        })
        .collect()
}

/// `World`'s DECLARATION order is what M2's bincode checkpoints encode —
/// positionally, with no field names — so a reordering silently mis-reads
/// every checkpoint on disk while a rename is byte-neutral. Serde emits
/// fields in declaration order to any serializer, so the transcode's
/// COLLECTION order (before a rendering sorts it) is that order. The names
/// are here to identify the fields; the ORDER is the claim — the format
/// stamp FIRST (it is what refuses a base under a foreign format count
/// before any slice is read), the identity slice LAST, and the two
/// skip-serialized derived fields absent, since they occupy no bytes.
#[test]
fn the_world_serializes_its_slices_in_declaration_order() {
    assert_eq!(
        field_names(&World::genesis()),
        ["format", "namespace", "content", "arrangement", "links", "identity"]
    );
}

/// Each slice's own checkpoint layout, at its TOP LEVEL, pinned to the
/// World format count that names it. A slice's layout is a World layout
/// ([`FormatStamp`]), and the author who changes one is a store's, with
/// no edge to this file: count 1 names eighteen layouts because slices grew
/// fields under it. This pin is where such a change meets the count — a
/// field appended, removed, renamed or reordered on any slice fails here,
/// and the failure says what it owes. The count is asserted beside the
/// fields, so a bump that leaves this pin behind fails too.
///
/// It cannot see BELOW a slice's top level: a nested type gaining a field
/// moves the World's bytes with every name here unchanged. A store that
/// pins its slice's bytes whole meets that change in its own suite — M4's
/// `the_slice_serializes_as_its_map_alone_in_tumbler_order` and M5's
/// `the_slice_serializes_as_its_origins_its_node_table_and_nine_maps_down_to_each_entry_s_fields`,
/// each message naming the same debt, and `skep-identity`'s checkpoint
/// encodings (AUTH-1.40) — and M3's and M7's nested forms are held by M2's
/// golden where its fixture's ops reach them. Nor is the
/// dump filter's field-set check a substitute: that one asks for a
/// reduction's DISPOSITION, compiles with the `dump` feature alone, and is
/// answered without touching the count.
#[test]
fn each_slice_serializes_the_fields_the_format_count_names() {
    const PINNED_COUNT: u64 = 0x534B_5057_0000_0001;
    assert_eq!(
        WORLD_FORMAT, PINNED_COUNT,
        "WORLD_FORMAT moved without this pin: restate each slice's fields under the new count"
    );
    let world = World::genesis();
    for (slice, found, pinned) in [
        // M3's fifth field, `minted_at` — the commit position of every
        // document, member and link minted — joined the slice under the
        // same ruling renewed (the permanence record, 2026-10-22), so the
        // count did not move with it either.
        (
            "namespace",
            field_names(&world.namespace),
            &["frontiers", "nodes", "principals", "publication", "minted_at"][..],
        ),
        ("content", field_names(&world.content), &["map"]),
        // M5's fifth field, `fork_sources`, joined the slice under the
        // standing no-stamp ruling renewed (the fork-source design record,
        // decision 3, 2026-10-17: no served board exists; dev boards
        // regenerate), so the count above did not move with it — its
        // sixth, `arranged_at`, the position each document's content
        // arrangement last changed at (skep #442), under the same ruling
        // renewed once more — its seventh, `draft_bases`, each staged
        // draft's base, the extent its copy took and its source (the
        // staging act, B3-S10), under the same ruling renewed again — and
        // its eighth, `source_copied`, each forked or staged document's
        // count of its source the copy took (skep #1111), under the same
        // ruling once more — and `nodes`, which leads them: the table of
        // the nodes its ispan-lists are held as, each list a root of it,
        // under the same ruling again — and `origins`, which leads that:
        // the origins the slice's ispans name, each once, which a leaf's
        // places and the relation's recorded spans name by their place in
        // it, under the same ruling once more.
        (
            "arrangement",
            field_names(&world.arrangement),
            &[
                "origins",
                "nodes",
                "arrangements",
                "provenance",
                "birth_extents",
                "shot_terms",
                "fork_sources",
                "arranged_at",
                "draft_bases",
                "source_copied",
            ],
        ),
        ("links", field_names(&world.links), &["links"]),
        // AUTH-1.40's compatibility surface, at the World: the slice's two
        // fields, in the order `skep-identity`'s own suite pins their bytes.
        ("identity", field_names(&world.identity), &["sets", "claimant"]),
    ] {
        assert_eq!(
            found, pinned,
            "{slice}'s checkpoint layout moved under WORLD_FORMAT {WORLD_FORMAT:#018x}: \
             that is a World layout change — bump the count, then this pin; or, under the \
             owner's no-stamp ruling, name the change in FormatStamp's list of the layouts the \
             count names, then this pin"
        );
    }
}

/// Decodes `bytes` as a World and returns the slice its refusal names.
///
/// The refusal must say the body is in another layout of this build's format
/// (`slice`'s words) and name one of the five slices; a body that decodes,
/// or a refusal in other words, fails at the caller's line.
#[track_caller]
fn refused_in(bytes: &[u8], what: &str) -> &'static str {
    let refusal = match bincode::deserialize::<World>(bytes) {
        Ok(_) => panic!("{what}: the body decoded"),
        Err(refusal) => refusal.to_string(),
    };
    assert!(
        refusal.contains(&format!("a body in another layout of world format {WORLD_FORMAT:#018x}")),
        "{what}: the refusal does not name another layout of this build's format: {refusal}"
    );
    ["namespace", "content", "arrangement", "links", "identity"]
        .into_iter()
        .find(|slice| refusal.contains(&format!("its {slice} slice does not decode")))
        .unwrap_or_else(|| panic!("{what}: the refusal names no slice: {refusal}"))
}

/// Each slice's decode refusal names that slice by its field name.
///
/// Each decodes through a door that names it: a body cut one byte into a
/// slice, every slice before it whole, is refused naming that slice by the
/// field name the World's serde form gives it, and the format beside it.
/// So the five names the doors spell are the five slice fields
/// `the_world_serializes_its_slices_in_declaration_order` pins, in that
/// order, the identity slice the last of them. And a body that ends where
/// a slice would begin is refused naming that slice, the identity slice's
/// too: the end of the bytes is no slice.
#[test]
fn a_body_that_stops_decoding_in_a_slice_is_refused_naming_it() {
    let world = World::genesis();
    let names = field_names(&world);
    let slices = [
        bincode::serialize(&world.namespace).expect("M3 serializes"),
        bincode::serialize(&world.content).expect("M4 serializes"),
        bincode::serialize(&world.arrangement).expect("M5 serializes"),
        bincode::serialize(&world.links).expect("M7 serializes"),
        bincode::serialize(&world.identity).expect("the identity slice serializes"),
    ];
    assert_eq!(names.len(), 1 + slices.len(), "the premise: the stamp, then a field a slice");
    let mut whole = bincode::serialize(&FormatStamp).expect("the stamp serializes");
    for (field, bytes) in names[1..].iter().zip(&slices) {
        assert_eq!(
            refused_in(&whole, field),
            field.as_str(),
            "the body ending where {field} would begin"
        );
        let cut = [whole.as_slice(), &bytes[..1]].concat();
        assert_eq!(refused_in(&cut, field), field.as_str(), "the body cut one byte into {field}");
        whole.extend_from_slice(bytes);
    }
    assert!(
        bincode::deserialize::<World>(&whole).is_ok(),
        "the premise: the five slices whole are a body"
    );
}

/// [`Record`]'s VARIANT ORDER is what M2's replay decodes by: bincode
/// encodes a variant as its INDEX, positionally and with no name, so a
/// rename is byte-neutral for replay and a reordering silently mis-reads
/// every journal and checkpoint on disk.
/// `the_world_serializes_its_slices_in_declaration_order` holds the same
/// obligation for [`World`]'s fields; this holds it here, where the enum
/// is `#[non_exhaustive]` because the set grows with the decomposition —
/// and the next state-contributing store's variant would sit most
/// naturally in the MIDDLE of this list, which is the edit that costs.
///
/// Four payloads come from their own stores' public steps — M3's
/// `mint_document`, M4's `stage_write` and `stage_stretch`, M5's
/// `stage_seat_link` — so each index is read off a record a store really
/// built. M7 seals its `Deposit` variant, so no crate but M7 can construct
/// a [`LinkRec`] — its index is pinned by what the decoder REFUSES instead.
/// A bare tag naming a variant gets past the tag and runs out of payload
/// (an I/O end-of-file), where one naming none is refused as a value serde
/// has no variant for. So index 3 NAMES a variant, index 4 is M4's second
/// record, `ContentStretch`, read off a record, and index 5 names the end
/// of the list; with the other four pinned that says `Links` is at 3.
///
/// A variant APPENDED after `ContentStretch` is byte-safe for replay and
/// still reddens the last refusal. That is the intent: the enum is expected
/// to grow, and an addition should be made to state where it landed here
/// rather than to land anywhere in silence.
#[test]
fn the_central_record_lifts_each_store_to_its_own_variant_index() {
    let doc = addr(&[1, 0, 1, 0, 1]);
    let (_, namespace_rec) = M3State::genesis()
        .mint_document(&skep_namespace::system_account(), false)
        .expect("the seeded system account mints a document");
    let content_rec = skep_content::stage_write(
        &ContentStore::default(),
        addr(&[1, 0, 1, 0, 1, 0, 1, 1]),
        Val::new(vec![b'x']),
    )
    .expect("a fresh content address stages a write");
    let arrangement_rec = skep_arrangement::stage_seat_link(
        &M5State::genesis(),
        &doc,
        &addr(&[1, 0, 1, 0, 1, 0, 2, 1]),
    )
    .expect("an unseated link of the document stages a seat");
    let stretch_rec = skep_content::stage_stretch(
        &ContentStore::default(),
        addr(&[1, 0, 1, 0, 1, 0, 1, 1]),
        Arc::from(&b"xy"[..]),
    )
    .expect("a fresh content address stages a stretch");

    let tag_of = |r: Record| {
        let bytes = bincode::serialize(&r).expect("a record serializes");
        u32::from_le_bytes(
            bytes[..4].try_into().expect("bincode writes a four-byte variant tag"),
        )
    };
    assert_eq!(tag_of(namespace_rec.into()), 0, "Namespace is variant 0");
    assert_eq!(tag_of(content_rec.into()), 1, "Content is variant 1");
    assert_eq!(tag_of(arrangement_rec.into()), 2, "Arrangement is variant 2");
    assert_eq!(tag_of(stretch_rec.into()), 4, "ContentStretch is variant 4");

    let refuses = |tag: u32| -> bincode::ErrorKind {
        *bincode::deserialize::<Record>(&tag.to_le_bytes())
            .expect_err("a bare tag is not a whole record")
    };
    // A tag naming a variant runs out of payload, in the words of whichever
    // read met the end: the codec's own for M7's inner tag, M1's for the
    // stretch's address, which says where in a tumbler the bytes ended and
    // carries the codec's words beside it.
    let ran_out = |tag: u32| refuses(tag).to_string().contains("unexpected end of file");
    assert!(
        matches!(refuses(3), bincode::ErrorKind::Io(_)) && ran_out(3),
        "index 3 names no variant, so Links is not there: {}",
        refuses(3)
    );
    assert!(ran_out(4), "index 4 names no variant, so ContentStretch is not there: {}", refuses(4));
    assert!(
        matches!(refuses(5), bincode::ErrorKind::Custom(_)) && !ran_out(5),
        "index 5 names a variant, so ContentStretch is not the last: {}",
        refuses(5)
    );
}

/// ONE NUMBER, TWO RECORDS, the fold-side fence: a range mint of N beside a
/// stretch of N + 1 — a pair M5's one staging site never produces, so it is
/// built here by hand through the stores' own public doors, the range off
/// M3's `mint_content_range` and the stretch off M4's `stage_stretch` —
/// fail-stops a debug build at `World::apply`'s `ContentStretch` arm, which
/// holds the stretch to the chain's frontier M3's slice carries, live and on
/// replay. The pair the staging site DOES produce, N beside N, folds and
/// answers every byte (the test below).
#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "a content stretch reaches past its document's content frontier")]
fn a_stretch_longer_than_its_range_mint_fail_stops_the_fold() {
    let engine = mem_engine();
    let acct = delegated_account(&engine, USER);
    let (doc, _) = engine
        .namespace()
        .create_new_document(USER, &acct, Some(false))
        .expect("an explicit-false mint is a draft");
    let _ = engine.kernel().transact::<_, skep_content::ContentError>(
        &[M3State::content_lock_key(&doc)],
        |stg| {
            let (first, range) = stg
                .working()
                .m3()
                .mint_content_range(&doc, &Nat::from(3u32))
                .expect("the draft is registered");
            stg.push(range.into());
            let stretch =
                skep_content::stage_stretch(stg.working().content(), first, Arc::from(&b"abcd"[..]))?;
            // The fold runs at the push: four bytes over a range of three.
            stg.push(stretch.into());
            Ok(())
        },
    );
}

/// The pair the staging site produces — a range of N and a stretch of N —
/// folds through the engine's two arms into a world whose content answers
/// every byte at the address the range minted, whose frontier stands at the
/// range's reach, and whose checkpoint bytes carry the one entry.
#[test]
fn a_range_mint_and_its_stretch_fold_into_a_world_that_answers_every_byte() {
    let engine = mem_engine();
    let acct = delegated_account(&engine, USER);
    let (doc, _) = engine
        .namespace()
        .create_new_document(USER, &acct, Some(false))
        .expect("an explicit-false mint is a draft");
    let (first, _) = engine
        .kernel()
        .transact::<_, skep_content::ContentError>(&[M3State::content_lock_key(&doc)], |stg| {
            let (first, range) = stg
                .working()
                .m3()
                .mint_content_range(&doc, &Nat::from(5u32))
                .expect("the draft is registered");
            stg.push(range.into());
            let stretch = skep_content::stage_stretch(
                stg.working().content(),
                first.clone(),
                Arc::from(&b"hello"[..]),
            )?;
            stg.push(stretch.into());
            Ok(first)
        })
        .expect("a range and its stretch commit");
    let snapshot = engine.kernel().snapshot();
    let world = snapshot.world();
    for (k, byte) in b"hello".iter().enumerate() {
        let at = validate(shift(first.tumbler(), &Nat::from(k))).expect("T4-valid");
        assert_eq!(
            world.content().value_at(at.tumbler()).map(|piece| piece.as_bytes().to_vec()),
            Some(vec![*byte])
        );
        assert!(world.m3().is_allocated(&at));
    }
    assert_eq!(
        world.m3().next_content_address(&doc),
        Some(validate(shift(first.tumbler(), &Nat::from(5u32))).expect("T4-valid")),
        "the frontier stands at the range's reach"
    );
    assert_eq!(world.content().len(), 1, "one entry for the five addresses");
    let decoded: World =
        bincode::deserialize(&bincode::serialize(world).expect("a world serializes"))
            .expect("this build's own bytes decode");
    assert_eq!(decoded.content().len(), 1);
}

/// A journaled board's configuration over `dir`, checkpointing only when
/// asked.
fn journaled(dir: &std::path::Path) -> skep_kernel::KernelConfig {
    use skep_kernel::{BurnedSeqPolicy, CheckpointPolicy, Durability, KernelConfig, Reclaim, SaltSource};
    KernelConfig {
        durability: Durability::Fsync {
            journal_path: dir.to_path_buf(),
            retain_checkpoints: 1,
            reclaim: Reclaim::BelowOldestRetained,
            burned_seq: BurnedSeqPolicy::Rollback,
            cut_damaged_tail: false,
        },
        checkpoint: CheckpointPolicy::Manual,
        salt: SaltSource::Seeded(0),
    }
}

/// A number of any size crosses the board's two files whole.
///
/// The numbers are the ones a written form turns at: 1, the last of one
/// byte and the first of two, the first past a machine word and three
/// beyond it, and one of the widest a request may carry, 4,096 decimal
/// digits. Each rides a record and a section twice over. As a bare natural
/// it is a range mint's count, and then part of the frontier the mint
/// moved; as a part of a tumbler it is the ordinal a span starts at and the
/// width it reaches, in a link's slot, and the last component of the
/// address the next mint issues. Zero is every address's separators.
///
/// The board is checkpointed mid-history, so one open reads the first half
/// from a section and the second from the journal's records, and a second
/// open, the checkpoint removed, reads every record from genesis: each
/// holds the world the writes left, to the byte, and answers each number
/// as written.
#[test]
fn a_number_of_any_size_crosses_a_journal_and_a_checkpoint_whole() {
    use skep_address::{Span, Tumbler};

    let two_to = |bits: u32, more: u32| (Nat::from(1u32) << bits) + Nat::from(more);
    let numbers = [
        Nat::from(1u32),
        Nat::from(127u32),
        Nat::from(128u32),
        two_to(64, 0),
        two_to(64, 7),
        two_to(128, 9),
        two_to(12_288, 1),
        Nat::from(10u32).pow(4_095),
    ];
    assert_eq!(numbers[7].to_string().len(), 4_096, "the premise: a number of 4,096 decimal digits");
    // The span of `doc`'s content that starts at ordinal `number` and
    // reaches `number` positions.
    let span_at = |doc: &Address, number: &Nat| {
        let start: Vec<Nat> =
            doc.tumbler().iter().cloned().chain([Nat::from(0u32), Nat::from(1u32), number.clone()]).collect();
        let mut width = vec![Nat::from(0u32); start.len()];
        width[start.len() - 1] = number.clone();
        Span::new(Tumbler::new(start).expect("nonempty"), Tumbler::new(width).expect("nonempty"))
            .expect("a span of content positions")
    };
    // What a world must answer: the frontier past every count, and each
    // link's span.
    let answers = |world: &World, draft: &Address, first: &Address, links: &[Address], what: &str| {
        let minted: Nat = numbers.iter().sum();
        assert_eq!(
            world.m3().next_content_address(draft),
            Some(validate(shift(first.tumbler(), &minted)).expect("T4-valid")),
            "{what}: the frontier stands past every count"
        );
        for (link, number) in links.iter().zip(&numbers) {
            let held = world.links().readlink(link).unwrap_or_else(|| panic!("{what}: a link is not held"));
            let from = held.slots().next().expect("a link has a from slot");
            assert_eq!(from.spans().collect::<Vec<_>>(), [&span_at(draft, number)], "{what}: the span a link names");
        }
    };

    let dir = tempfile::tempdir().expect("a directory for the board");
    let (draft, first, links, base, head, live) = {
        let engine = crate::Engine::open(journaled(dir.path())).expect("a fresh journaled board");
        let acct = delegated_account(&engine, USER);
        let namespace = engine.namespace();
        let (home, _) = namespace.create_new_document(USER, &acct, None).expect("the account's home, born published");
        let (draft, _) = namespace.create_new_document(USER, &acct, Some(false)).expect("a draft");
        let caller = Caller::Principal(USER);
        let (mut firsts, mut links, mut base) = (Vec::new(), Vec::new(), None);
        for (k, number) in numbers.iter().enumerate() {
            let (first, _) = engine
                .kernel()
                .transact::<_, skep_content::ContentError>(&[M3State::content_lock_key(&draft)], |stg| {
                    let (first, range) =
                        stg.working().m3().mint_content_range(&draft, number).expect("the draft is registered");
                    stg.push(range.into());
                    Ok(first)
                })
                .expect("a range of any count commits");
            firsts.push(first);
            let (link, _) = engine
                .linkstore(&World::visible_to(caller))
                .makelink(
                    caller,
                    &home,
                    SlotArg::Spans(vec![span_at(&draft, number)]),
                    SlotArg::Addrs(vec![]),
                    SlotArg::Addrs(vec![element(&home, 3, 1)]),
                )
                .expect("a link of a span at any ordinal");
            links.push(link);
            if k == numbers.len() / 2 {
                base = Some(engine.kernel().checkpoint().expect("a checkpoint mid-history"));
            }
        }
        let snapshot = engine.kernel().snapshot();
        answers(snapshot.world(), &draft, &firsts[0], &links, "as written");
        let live = bincode::serialize(snapshot.world()).expect("a world serializes");
        (draft, firsts.swap_remove(0), links, base.expect("a checkpoint was taken"), snapshot.seq(), live)
    };
    assert!(dir.path().join("seg-1.wal").exists(), "the premise: the journal still reaches genesis");

    let holds = |engine: &crate::Engine, what: &str| {
        let snapshot = engine.kernel().snapshot();
        assert_eq!(snapshot.seq(), head, "{what}: the head");
        assert!(
            bincode::serialize(snapshot.world()).expect("a world serializes") == live,
            "{what}: the world is not the one the writes left"
        );
        answers(snapshot.world(), &draft, &first, &links, what);
        engine.check_hints().unwrap_or_else(|unfaithful| panic!("{what}: {unfaithful}"));
    };
    {
        let engine = crate::Engine::open(journaled(dir.path())).expect("the board opens from its checkpoint");
        let recovery = engine.recovery().expect("a journaled open says what it found");
        assert_eq!(recovery.start_point, base, "the open starts from the checkpoint's section");
        assert!(recovery.replayed > 0, "and replays the records past it");
        holds(&engine, "an open from the checkpoint and the journal past it");
    }
    for entry in std::fs::read_dir(dir.path()).expect("the board's directory lists") {
        let path = entry.expect("an entry").path();
        if path.file_name().is_some_and(|name| name.to_string_lossy().starts_with("checkpoint.")) {
            std::fs::remove_file(&path).expect("the checkpoint, removed");
        }
    }
    let engine = crate::Engine::open(journaled(dir.path())).expect("the board replays from genesis");
    assert_eq!(engine.recovery().expect("journaled").start_point, Seq(0), "no section read: every record replayed");
    holds(&engine, "a replay of every record from genesis");
}

/// The stamp leads the encoding, and it is eight bytes of a value no
/// pre-stamp checkpoint's first word can equal: that word is M3's
/// frontier-map LENGTH, a count.
#[test]
fn the_format_stamp_leads_the_world_s_bytes() {
    let stamp = bincode::serialize(&FormatStamp).expect("a u64 serializes");
    assert_eq!(stamp, WORLD_FORMAT.to_le_bytes(), "bincode writes the word little-endian");
    let world = bincode::serialize(&World::genesis()).expect("a world serializes");
    assert!(world.starts_with(&stamp), "the stamp is the first field");
    assert_eq!(
        bincode::deserialize::<FormatStamp>(&stamp).expect("this build's word decodes"),
        FormatStamp
    );
    assert!(
        bincode::deserialize::<FormatStamp>(&(WORLD_FORMAT + 1).to_le_bytes()).is_err(),
        "any other word refuses"
    );
}

/// PUB-7.8, at the World: a checkpoint written without the publication
/// bit FAILS TO DECODE — and so does one written with the bit but before
/// the stamp. The premise is pinned first, so the hand-built shapes are
/// the old ones and not a strawman: the current encoding IS the stamp
/// followed by the four slices and then the identity slice, and M3's slice
/// at genesis IS its old bytes followed by the publication map and the
/// position map — PUB-6.65's seed: the system account's four documents, each
/// with the bit it was born with, behind an eight-byte length, then the same
/// four at the genesis coordinate behind another (M3's own test pins that
/// half; this one rides it).
#[test]
fn a_checkpoint_without_the_bit_or_the_stamp_fails_to_decode() {
    use skep_namespace::{ghost_home_document, head_document, staging_draft, time_document};

    let world = World::genesis();
    let current = bincode::serialize(&world).expect("a world serializes");
    let stamp = bincode::serialize(&FormatStamp).expect("a u64 serializes");
    let identity = bincode::serialize(&world.identity).expect("the slice serializes");

    // The pre-stamp layout (the bit present, no leading stamp): the four
    // slices alone, in order — a tuple encodes exactly as a struct does.
    let pre_stamp =
        bincode::serialize(&(&world.namespace, &world.content, &world.arrangement, &world.links))
            .expect("the slices serialize");
    assert_eq!(
        current,
        [stamp.as_slice(), pre_stamp.as_slice(), identity.as_slice()].concat(),
        "the current layout is the stamp, then the old bytes, then the identity slice"
    );
    assert!(
        bincode::deserialize::<World>(&pre_stamp).is_err(),
        "a pre-stamp checkpoint decoded — it must refuse at the stamp"
    );

    // The pre-bit layout: additionally without M3's publication map, which
    // at genesis holds the seed's four documents and nothing else — three
    // born published and the staging draft born unpublished, hand-built
    // from the seed's public pins (a `Vec` of pairs encodes exactly as the
    // map does) — and without the position map after it, the same four
    // documents at the genesis coordinate; the two maps are pinned as the
    // bytes that end M3's slice.
    let namespace_bytes = bincode::serialize(&world.namespace).expect("M3 serializes");
    let seeded = [
        (ghost_home_document(), true),
        (head_document(), true),
        (staging_draft(), false),
        (time_document(), true),
    ];
    let publication_bytes =
        bincode::serialize(&seeded.to_vec()).expect("the map's entries serialize");
    let position_bytes =
        bincode::serialize(&seeded.iter().map(|(doc, _)| (doc.clone(), 0u64)).collect::<Vec<_>>())
            .expect("the map's entries serialize");
    let trailing = [publication_bytes.as_slice(), position_bytes.as_slice()].concat();
    assert!(
        namespace_bytes.ends_with(&trailing),
        "genesis's publication map and position map are the seed's four documents: their \
         entries end M3's bytes"
    );
    let mut pre_bit = pre_stamp.clone();
    pre_bit.drain(namespace_bytes.len() - trailing.len()..namespace_bytes.len());
    assert!(
        bincode::deserialize::<World>(&pre_bit).is_err(),
        "a pre-publication checkpoint decoded — it must fail, never read as everything-published"
    );

    // …and this build's own bytes decode. The exception set is no part of
    // the bytes, so the decoded world's is empty though genesis registers a
    // draft, and stays so until a rebuild runs over it: the hazard the
    // invariant note names, which
    // `the_hint_check_refuses_a_world_whose_derived_state_was_never_rebuilt`
    // holds over a world a write minted its draft in.
    let decoded = bincode::deserialize::<World>(&current).expect("this build's own bytes decode");
    assert_eq!(world.drafts().count(), 1, "genesis seeds its one draft's entry");
    assert_eq!(decoded.drafts().count(), 0, "a decoded world's set is empty until rebuilt");
}

/// A world holding one link per entry of `shapes`, each homed in a
/// private DRAFT — where no version mints, so M5's birth memo stays empty
/// — its `from` and its `to` each naming one never-minted content position
/// of the draft (`true`) or none, and its type slot a never-minted address
/// of the draft's own subspace 3.
fn links_in_a_draft(shapes: &[(bool, bool)]) -> World {
    links_in_a_draft_named(shapes).0
}

/// [`links_in_a_draft`] with the draft's address beside the world, for a pin
/// that hand-builds the slice's bytes from the addresses the fixture minted.
fn links_in_a_draft_named(shapes: &[(bool, bool)]) -> (World, Address) {
    let engine = mem_engine();
    let acct = delegated_account(&engine, USER);
    let (draft, _) = engine
        .namespace()
        .create_new_document(USER, &acct, Some(false))
        .expect("an explicit-false mint is a draft");
    let caller = Caller::Principal(USER);
    let visibility = World::visible_to(caller);
    let writer = engine.linkstore(&visibility);
    let slot = |names: bool, subspace: u32| {
        SlotArg::Addrs(if names { vec![element(&draft, subspace, 1)] } else { Vec::new() })
    };
    for &(with_from, with_to) in shapes {
        writer
            .makelink(caller, &draft, slot(with_from, 1), slot(with_to, 1), slot(true, 3))
            .expect("a link in the owner's own draft");
    }
    (engine.kernel().snapshot().world().clone(), draft)
}

/// `world`'s bytes as a build from before M5's birth memo wrote them — in
/// all but M5's lists, which stand as this build writes them, a table of
/// nodes and a root a list — the
/// stamp, then each store slice's, with M5's cut short of its six trailing
/// maps — the memo, after it the shot terms that joined the slice with D25's
/// (c′), after those the fork sources that joined it with the fork-source
/// record's arm A, after those the arranged-at positions that joined it
/// with the stale-edit check (skep #442), after those the draft bases that
/// joined it with the staging act (B3-S10), and after those the copied
/// counts that joined it with the recorded base (skep #1111)
/// (`each_slice_serializes_the_fields_the_format_count_names`), all EMPTY
/// in every world handed here, so the six eight-byte zero lengths that
/// end M5's bytes — and no identity slice, which no build of that age wrote
/// either. Checked rather than assumed: each length is read off the slice's
/// serde form, and the same parts kept whole, with the identity slice after
/// them, must be this build's own bytes.
fn written_before_the_birth_memo(world: &World) -> Vec<u8> {
    let SerdeTree::Map(fields) = to_tree(&world.arrangement) else {
        panic!("M5State serializes as a struct — a map of its fields")
    };
    for trailing in [
        "birth_extents",
        "shot_terms",
        "fork_sources",
        "arranged_at",
        "draft_bases",
        "source_copied",
    ] {
        let field = fields.iter().find_map(|(name, value)| match name {
            SerdeTree::Str(s) if s.as_str() == trailing => Some(value),
            _ => None,
        });
        assert!(
            matches!(field, Some(SerdeTree::Map(entries)) if entries.is_empty()),
            "the fixture must leave M5's {trailing} empty, or cutting its length misreads M5"
        );
    }
    let stamp = bincode::serialize(&FormatStamp).expect("the stamp serializes");
    let namespace_bytes = bincode::serialize(&world.namespace).expect("M3 serializes");
    let content_bytes = bincode::serialize(&world.content).expect("M4 serializes");
    let arrangement_bytes = bincode::serialize(&world.arrangement).expect("M5 serializes");
    let links_bytes = bincode::serialize(&world.links).expect("M7 serializes");
    let identity_bytes = bincode::serialize(&world.identity).expect("the identity slice serializes");
    assert_eq!(
        bincode::serialize(world).expect("a world serializes"),
        [
            stamp.as_slice(),
            namespace_bytes.as_slice(),
            content_bytes.as_slice(),
            arrangement_bytes.as_slice(),
            links_bytes.as_slice(),
            identity_bytes.as_slice(),
        ]
        .concat(),
        "a World's bytes are the stamp, then each store slice's, then the identity slice"
    );
    assert!(
        arrangement_bytes.ends_with(&[0u8; 48]),
        "the empty memo's, the empty shot terms', the empty fork sources', the empty \
         arranged-at positions', the empty draft bases' and the empty copied counts' zero \
         lengths end M5's bytes"
    );
    [
        stamp.as_slice(),
        namespace_bytes.as_slice(),
        content_bytes.as_slice(),
        &arrangement_bytes[..arrangement_bytes.len() - 48],
        links_bytes.as_slice(),
    ]
    .concat()
}

/// The older layout count 1 has also named — the publication-bit layout,
/// before M5's birth memo was appended — fails to DECODE under a header
/// this build loads, and by the encoding's arithmetic rather than by
/// chance. No base any build wrote in that layout reaches the decoder,
/// since M2's stamps refuse it first (`FormatStamp`'s card); what this
/// holds is the World door's own refusal of such a body under a current
/// header.
///
/// This build reads such a base's M7 bytes as the memo. With no link, the
/// memo takes M7's link count as its own empty length, and the map after
/// the memo finds nothing left to read. Otherwise the memo takes that count
/// as its own, the first link's key as its first key (both are addresses),
/// and the first byte of that link as its first value: a natural under 128
/// is written in one byte, and the byte it meets is the low byte of the
/// link's arity, 3 for every stored link. The seven bytes after it are the
/// rest of that count, zeros. Where the store holds more links the memo's
/// second key opens on them — a tumbler of no component, which `Tumbler`'s
/// door refuses. Where it holds one, every count M5 reads after the memo
/// is read seven bytes early: seven zeros and then the low byte of a
/// count, the link's three span counts in turn — `from`'s, `to`'s and the
/// type slot's. A slot of no span reads as an empty map; the first slot
/// that holds one reads as a map of 2⁵⁶ entries, whose first key opens on
/// the zeros that follow and is refused likewise. One of the three always
/// holds a span: the open gate refuses an empty type slot (MAKELINK's
/// `EmptyTypeResolution`) and the managed gate types every tuple with a
/// registered class.
///
/// So the refusal is held on each shape that arithmetic branches on: no
/// link; one link through its type slot, through a `to` and through a
/// `from`; and two links — each world's own bytes decoding beside it, so
/// the cut and not the fixture is what refuses, and each refusal saying the
/// body is in another layout of this format and naming the slice it stopped
/// in. Pinned because
/// `each_slice_serializes_the_fields_the_format_count_names` cannot see
/// beneath a slice's top level: a change to `Link`, `Endset`, `Span`,
/// `Tumbler` or `Nat`'s encoding that moved this arithmetic would otherwise
/// let such a body decode as a world with its links misread.
#[test]
fn a_base_written_before_the_birth_memo_fails_to_decode() {
    let stores: [(&str, &[(bool, bool)]); 5] = [
        ("no link", &[]),
        ("one link, `from` and `to` empty: the type slot's span count", &[(false, false)]),
        ("one link with a `to`: the `to` slot's span count", &[(false, true)]),
        ("one link with a `from`: the `from` slot's span count", &[(true, false)]),
        ("two links: the memo's second key", &[(false, false), (false, false)]),
    ];
    for (store, shapes) in stores {
        let world = links_in_a_draft(shapes);
        bincode::deserialize::<World>(&bincode::serialize(&world).expect("a world serializes"))
            .expect("this build's own bytes decode");
        refused_in(
            &written_before_the_birth_memo(&world),
            &format!("{store}: a base written before the birth memo, its links read as the memo"),
        );
    }
}

/// The bytes of `world` as a build before the position map wrote them: M3's
/// slice without its trailing `minted_at` map, the rest as this build
/// writes it. The map's bytes are hand-built from the public read, one
/// entry per address the fixture minted — the seed's four documents and
/// whatever `addresses` names — in address order, a `Vec` of pairs encoding
/// exactly as the map does; the cut is pinned against the slice's own
/// bytes first, so the shape is the old one and not a strawman.
fn written_before_the_position_map(world: &World, addresses: &[Address]) -> Vec<u8> {
    let mut entries: Vec<(Address, u64)> = [
        skep_namespace::ghost_home_document(),
        skep_namespace::head_document(),
        skep_namespace::staging_draft(),
        skep_namespace::time_document(),
    ]
        .into_iter()
        .chain(addresses.iter().cloned())
        .map(|a| {
            let at = world.namespace.minted_at(&a).unwrap_or_else(|| panic!("{a} was minted")).0;
            (a, at)
        })
        .collect();
    entries.sort();
    let map_bytes = bincode::serialize(&entries).expect("the map's entries serialize");
    let namespace_bytes = bincode::serialize(&world.namespace).expect("M3 serializes");
    assert!(
        namespace_bytes.ends_with(&map_bytes),
        "the position map's entries end M3's bytes, one per document, member and link minted"
    );
    let stamp = bincode::serialize(&FormatStamp).expect("the stamp serializes");
    let rest = bincode::serialize(&(&world.content, &world.arrangement, &world.links, &world.identity))
        .expect("the slices serialize");
    [stamp.as_slice(), &namespace_bytes[..namespace_bytes.len() - map_bytes.len()], rest.as_slice()]
        .concat()
}

/// A base written before the position map — the seventh layout count 1
/// names, under a current header — fails to DECODE, by the encoding's
/// arithmetic: this build reads the content slice's bytes as the map, and
/// every slice after it the bytes of the slice before, so the decode stops
/// where a shifted read meets bytes no entry is written as — never a
/// decoded world, and a refusal that says the body is in another layout of
/// this format and names the slice it stopped in. Held on genesis, where
/// every slice is empty and the shifted read finds nothing to refuse until
/// the last: M7 reads the identity slice's count, a table that keys no
/// account, as a map of no link, and the identity slice is left the one
/// byte of the table's claimant where its own count would stand — the
/// bytes end, and it is the identity slice that is refused; and
/// on the link worlds the birth-memo pin uses, where M4 reads M5's leading
/// origin as its first key and the node table's count after it as that
/// entry's tag and length, a stretch of no bytes, which M4's door refuses
/// — each world's own bytes decoding
/// beside it, so the cut and not the fixture is what refuses. The engine
/// opens such a board from genesis where its journal still reaches it
/// (`FormatStamp`'s card); what this pins is that it never opens it from
/// the base.
#[test]
fn a_base_written_before_the_position_map_fails_to_decode() {
    let genesis = World::genesis();
    bincode::deserialize::<World>(&bincode::serialize(&genesis).expect("a world serializes"))
        .expect("this build's own bytes decode");
    assert_eq!(
        refused_in(
            &written_before_the_position_map(&genesis, &[]),
            "genesis written before the position map"
        ),
        "identity",
        "genesis: the slice the decode stopped in"
    );
    let stores: [(&str, &[(bool, bool)]); 3] = [
        ("one link, `from` and `to` empty", &[(false, false)]),
        ("one link with a `from` and a `to`", &[(true, true)]),
        ("two links", &[(false, false), (true, false)]),
    ];
    for (store, shapes) in stores {
        let (world, draft) = links_in_a_draft_named(shapes);
        // The draft, the mailbox its commit made beside it — the account's
        // first mint (M3's mailbox rule) — and each link.
        let account = skep_address::parent(&draft).expect("a document lies in an account");
        let mailbox = skep_namespace::mailbox_address(&account).expect("an account's slot");
        let mut minted = vec![draft.clone(), mailbox];
        minted.extend((1..=shapes.len() as u32).map(|k| element(&draft, 2, k)));
        bincode::deserialize::<World>(&bincode::serialize(&world).expect("a world serializes"))
            .expect("this build's own bytes decode");
        refused_in(
            &written_before_the_position_map(&world, &minted),
            &format!("{store}: a base written before the position map"),
        );
    }
}

/// The genesis world's body as a build wrote it while a tumbler was its
/// count of components in eight bytes and each component a count of 32-bit
/// digits in eight more and its digits, four bytes each: 1,024 bytes, kept
/// from then, thirty-two a line.
const GENESIS_AS_COUNTED_DIGITS: &str = "\
    0100000057504b53020000000000000002000000000000000100000000000000 \
    0100000001000000000000000100000002010000000000000001000000040000 \
    0000000000010000000000000001000000010000000000000001000000000000 \
    0000000000010000000000000001000000020100000000000000010000000200 \
    0000000000000100000000000000010000000000000001000000020000000000 \
    0000010000000000000001000000010000000000000001000000020000000000 \
    0000010000000000000001000000000000000100000000000000000000000400 \
    0000000000000100000000000000010000000100000000000000010000000000 \
    0000000000000100000000000000010000000080faca73f91f00040000000000 \
    0000060000000000000001000000000000000100000001000000000000000100 \
    0000000000000000000001000000000000000100000000000000000000000100 \
    0000000000000100000001060000000000000001000000000000000100000001 \
    0000000000000001000000000000000000000001000000000000000100000000 \
    0000000000000001000000000000000200000001060000000000000001000000 \
    0000000001000000010000000000000001000000000000000000000001000000 \
    0000000001000000000000000000000001000000000000000300000000060000 \
    0000000000010000000000000001000000010000000000000001000000000000 \
    0000000000010000000000000001000000000000000000000001000000000000 \
    0004000000010400000000000000060000000000000001000000000000000100 \
    0000010000000000000001000000000000000000000001000000000000000100 \
    0000000000000000000001000000000000000100000000000000000000000600 \
    0000000000000100000000000000010000000100000000000000010000000000 \
    0000000000000100000000000000010000000000000000000000010000000000 \
    0000020000000000000000000000060000000000000001000000000000000100 \
    0000010000000000000001000000000000000000000001000000000000000100 \
    0000000000000000000001000000000000000300000000000000000000000600 \
    0000000000000100000000000000010000000100000000000000010000000000 \
    0000000000000100000000000000010000000000000000000000010000000000 \
    0000040000000000000000000000000000000000000000000000000000000000 \
    0000000000000000000000000000000000000000000000000000000000000000 \
    0000000000000000000000000000000000000000000000000000000000000000 \
    0000000000000000000000000000000000000000000001000000000000000000";

/// A base written before a number had its one spelling fails to decode, on
/// every board: the first tumbler its namespace slice holds stops the
/// read. The body is genesis's own, kept byte for byte from a build that
/// wrote a tumbler as counted digits; this build's body of the same world
/// opens with the same stamp and the same first count, and is under a
/// third of its length. Past that count stands the first frontier's
/// anchor, which the older body opens with its count of components in
/// eight bytes: this build reads the first of them as the whole count and
/// the zero bytes after it as that many components, an address of zeros,
/// and the anchor's own door refuses it. The refusal says the body is in
/// another layout of this format and names the namespace slice; M2 passes
/// such a base over for an older one, or genesis, where the board's
/// journal is refused in its turn, with the remedy.
#[test]
fn a_base_written_before_the_one_spelling_of_a_number_fails_to_decode() {
    let digits: Vec<u8> = GENESIS_AS_COUNTED_DIGITS.bytes().filter(|byte| !byte.is_ascii_whitespace()).collect();
    let before: Vec<u8> = digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16).expect("hex digits"))
        .collect();
    assert_eq!(before.len(), 1_024, "the premise: the body kept is whole");
    let now = bincode::serialize(&World::genesis()).expect("a world serializes");
    bincode::deserialize::<World>(&now).expect("this build's own bytes decode");
    assert_eq!(before[..16], now[..16], "the premise: one stamp and one first count, so the two part at a tumbler");
    assert!(now.len() * 3 < before.len(), "the premise: the same world, each number written shorter: {} bytes", now.len());
    assert_eq!(
        refused_in(&before, "genesis as a build before the one spelling wrote it"),
        "namespace",
        "the slice the decode stopped in"
    );
}

/// Returns a world of staged drafts, with merges landed and links homed.
///
/// One draft is staged per entry of `landed`, a merge landed in each whose
/// entry is `true`, and `links` links homed in the first. The drafts are
/// staged from the birth version of the owner's memberless published
/// edition, in mint order, so their draft-base entries lie in that order and
/// are the map's only ones. Each landing sets its draft to an empty
/// arrangement, the version at extent zero named as both its head and its
/// base, and carries a merge of one side, which the fold stamps at the
/// landing's commit.
fn staged_drafts(landed: &[bool], links: u32) -> (World, Vec<Address>) {
    let engine = mem_engine();
    let acct = delegated_account(&engine, USER);
    let (edition, _) = engine
        .namespace()
        .create_new_document(USER, &acct, Some(true))
        .expect("a published edition, memberless");
    let vstream = engine.vstream();
    let (version, _) = vstream.version(USER, &edition, None).expect("the edition's birth version");
    let drafts: Vec<Address> = landed
        .iter()
        .map(|_| vstream.stage(USER, &version).expect("a staging draft of the version").0)
        .collect();
    let base = Base { member: version, extent: Nat::from(0u32) };
    // The landing changes no position — the draft and the merge are both
    // empty — so its list of changes is empty beside the base and the merge.
    let landing = Edit {
        changes: Vec::new(),
        head: Some(base.clone()),
        base: Some(base),
        merge: Some(SetMerge { sides: vec![edition], at: None }),
    };
    for (draft, _) in drafts.iter().zip(landed).filter(|(_, land)| **land) {
        vstream
            .edit(skep_arrangement::Caller::Principal(USER), draft, landing.clone(), AsOf::Unchecked)
            .expect("a merge landed in the owner's staged draft");
    }
    let caller = Caller::Principal(USER);
    let visibility = World::visible_to(caller);
    let writer = engine.linkstore(&visibility);
    for n in 1..=links {
        let ty = SlotArg::Addrs(vec![element(&drafts[0], 3, n)]);
        writer
            .makelink(caller, &drafts[0], SlotArg::Addrs(Vec::new()), SlotArg::Addrs(Vec::new()), ty)
            .expect("a link in the owner's own draft");
    }
    (engine.kernel().snapshot().world().clone(), drafts)
}

/// Returns `world`'s bytes as a build before the marker stamps wrote them.
///
/// Each draft-base entry is written without its stamps, and the slice ends
/// at the draft bases, the copied counts a later layout appended after them
/// left off; the rest as this build writes it. The entries' bytes are
/// hand-built from the public reads — one per draft in `drafts`, in address
/// order, and one copied count per document the fixture's snapshots minted,
/// the edition's version the drafts were staged from and each draft — each
/// list a `Vec` of pairs encoding exactly as its map does, and pinned
/// against the slice's own bytes first, so the shape is the old one and not
/// a strawman.
fn written_before_the_marker_stamps(world: &World, drafts: &[Address]) -> Vec<u8> {
    let entries: Vec<(&Address, &DraftBase)> = drafts
        .iter()
        .map(|draft| (draft, world.arrangement.draft_base(draft).expect("a staged draft has a base")))
        .collect();
    let stamped = bincode::serialize(&entries).expect("the entries serialize");
    let version =
        world.arrangement.fork_source(&drafts[0]).expect("a staged draft has a source").clone();
    let mut minted: Vec<Address> = drafts.to_vec();
    minted.push(version);
    minted.sort();
    let copied: Vec<(&Address, skep_address::written::Natural<'_>)> = minted
        .iter()
        .map(|doc| {
            (doc, skep_address::written::Natural(world.arrangement.fork_source_copied(doc).expect("a snapshot noted its count")))
        })
        .collect();
    let copied = bincode::serialize(&copied).expect("the counts serialize");
    let arrangement_bytes = bincode::serialize(&world.arrangement).expect("M5 serializes");
    assert!(
        arrangement_bytes.ends_with(&[stamped.as_slice(), copied.as_slice()].concat()),
        "the draft bases' entries, one per staged draft, then the copied counts end M5's bytes"
    );
    let unstamped = bincode::serialize(
        &entries
            .iter()
            .map(|(draft, b)| (*draft, (&b.base, skep_address::written::Natural(&b.extent), &b.source, &b.merge)))
            .collect::<Vec<_>>(),
    )
    .expect("the entries serialize");
    let stamp = bincode::serialize(&FormatStamp).expect("the stamp serializes");
    let before = bincode::serialize(&(&world.namespace, &world.content)).expect("M3 and M4 serialize");
    let after = bincode::serialize(&(&world.links, &world.identity)).expect("M7 and identity serialize");
    [
        stamp.as_slice(),
        before.as_slice(),
        &arrangement_bytes[..arrangement_bytes.len() - stamped.len() - copied.len()],
        unstamped.as_slice(),
        after.as_slice(),
    ]
    .concat()
}

/// A base written before the marker stamps is refused, never misread.
///
/// Such a base — the tenth layout count 1 names, under a current header,
/// its draft bases holding an entry — fails to decode, refused naming the
/// slice the decode stopped in and the layout: this build reads the eight
/// bytes after each entry's marker as that entry's stamp count. Held on each
/// shape that read branches on.
/// An entry with another after it reads the next key's first bytes, its
/// count of components and the components after it, and the markers it then
/// reads are taken off the next entry's own bytes, where a zero stands as a
/// side's count of components: a tumbler of no component, which M1's door
/// refuses. The last entry, with a link after it, reads M7's link count,
/// and the one marker it then reads takes its count of sides from the
/// link's key and its sides from the bytes after it, where a zero byte of
/// the link's slot count stands as a side's count of components, refused
/// likewise. The last entry with no link after it reads a count of zero, so
/// the draft bases decode, and the copied counts after them read their
/// count off the identity slice's own — a table that keys no account,
/// zero — so the arrangement slice is read whole, a slice early, and M7's
/// map is left the one byte of the table's claimant where its count would
/// stand: the bytes end in the links slice. Each world's own
/// bytes decode beside it, so the cut and not the fixture is what refuses. A
/// body whose draft bases are empty needs no pin: it meets the copied
/// counts' absence, as every body before the thirteenth layout does.
#[test]
fn a_base_written_before_the_marker_stamps_fails_to_decode() {
    let shapes: [(&str, &[bool], u32, &str); 3] = [
        ("an entry with a marker, another after it", &[true, false], 1, "arrangement"),
        ("the one entry, a link after it", &[true], 1, "arrangement"),
        ("the one entry, no link after it", &[true], 0, "links"),
    ];
    for (shape, landed, links, slice) in shapes {
        let (world, drafts) = staged_drafts(landed, links);
        bincode::deserialize::<World>(&bincode::serialize(&world).expect("a world serializes"))
            .expect("this build's own bytes decode");
        assert_eq!(
            refused_in(&written_before_the_marker_stamps(&world, &drafts), shape),
            slice,
            "{shape}: the slice the decode stopped in"
        );
    }
}

/// Returns a world of shot members, one per shot in `shots`, and the members.
///
/// The shots publish into the owner's memberless published edition, none of
/// them placing an ispan: the first in the birth shape, each next off the
/// member before it at that member's whole count, so its terms carry that
/// member as their base. The world has no fork source and no copied count.
fn shot_members(shots: usize) -> (World, Vec<Address>) {
    let engine = mem_engine();
    let acct = delegated_account(&engine, USER);
    let (edition, _) = engine
        .namespace()
        .create_new_document(USER, &acct, Some(true))
        .expect("a published edition, memberless");
    let caller = Caller::Principal(USER);
    let vstream = engine.vstream();
    let mut members: Vec<Address> = Vec::new();
    for _ in 0..shots {
        let base = members.last().map(|member| Base {
            member: member.clone(),
            extent: engine.kernel().snapshot().world().arrangement.content_count(member),
        });
        let shot = Shot { base, draft: None, also: vec![], keep_base: false, ispans: vec![], stretches: Vec::new() };
        let (member, _) = vstream
            .publish(caller, &edition, &shot, &World::visible_to(caller))
            .expect("a shot into the owner's own edition");
        members.push(member);
    }
    (engine.kernel().snapshot().world().clone(), members)
}

/// Returns `world`'s bytes as a build before the shot's base wrote them.
///
/// Each shot-terms entry is written without its base, and the slice without
/// the copied counts a later layout appended — the eleventh layout's shape;
/// the rest as this build writes it. The entries' bytes are hand-built from
/// the public read, one per member in `members`, in address order — a `Vec`
/// of pairs encoding exactly as the map does — and found once in the slice's
/// own bytes first, so the shape is the old one and not a strawman.
fn written_before_the_shot_base(world: &World, members: &[Address]) -> Vec<u8> {
    let entries: Vec<(&Address, &ShotTerms)> = members
        .iter()
        .map(|member| {
            (member, world.arrangement.shot_terms(member).expect("a shot's member has its terms"))
        })
        .collect();
    let based = bincode::serialize(&entries).expect("the entries serialize");
    let arrangement_bytes = bincode::serialize(&world.arrangement).expect("M5 serializes");
    let found: Vec<usize> = arrangement_bytes
        .windows(based.len())
        .enumerate()
        .filter(|(_, window)| *window == based.as_slice())
        .map(|(at, _)| at)
        .collect();
    let [at] = found[..] else {
        panic!("the shot terms' entries stand once in M5's bytes: {found:?}")
    };
    let SerdeTree::Map(fields) = to_tree(&world.arrangement) else {
        panic!("M5State serializes as a struct — a map of its fields")
    };
    assert!(
        fields.iter().any(|(name, value)| matches!(
            (name, value),
            (SerdeTree::Str(s), SerdeTree::Map(entries)) if s.as_str() == "source_copied" && entries.is_empty()
        )),
        "the fixture leaves the copied counts empty, their zero length ending M5's bytes"
    );
    assert!(arrangement_bytes.ends_with(&[0u8; 8]));
    let unbased = bincode::serialize(
        &entries
            .iter()
            .map(|(member, t)| (*member, (skep_address::written::Natural(&t.placed), t.base_extent.as_ref().map(skep_address::written::Natural))))
            .collect::<Vec<_>>(),
    )
    .expect("the entries serialize");
    let stamp = bincode::serialize(&FormatStamp).expect("the stamp serializes");
    let before =
        bincode::serialize(&(&world.namespace, &world.content)).expect("M3 and M4 serialize");
    let after =
        bincode::serialize(&(&world.links, &world.identity)).expect("M7 and identity serialize");
    [
        stamp.as_slice(),
        before.as_slice(),
        &arrangement_bytes[..at],
        unbased.as_slice(),
        &arrangement_bytes[at + based.len()..arrangement_bytes.len() - 8],
        after.as_slice(),
    ]
    .concat()
}

/// A base written before the shot's base is refused, never misread.
///
/// Such a base — the eleventh layout count 1 names, under a current header,
/// its shot terms holding an entry — fails to decode, refused naming the
/// slice the decode stopped in and the layout: this build reads the byte
/// after each entry's extent as that entry's base's option tag. Held on each
/// shape that read branches on. An entry with another after it reads the
/// next key's component count, which no option tag spells. The last entry
/// reads the low byte of the count after it, zero in this fixture, as no
/// base, and every field after it is read one byte early: the decode runs
/// off the body's end inside the arrangement slice, at a number where no
/// byte is left. Each world's own bytes decode beside it, so the cut and not the
/// fixture is what refuses. A body whose shot terms are empty needs no pin:
/// it meets the copied counts' absence, as every body before the thirteenth
/// layout does.
#[test]
fn a_base_written_before_the_shot_base_fails_to_decode() {
    for (shape, shots) in
        [("an entry with another after it", 2), ("the one entry, the fork sources after it", 1)]
    {
        let (world, members) = shot_members(shots);
        bincode::deserialize::<World>(&bincode::serialize(&world).expect("a world serializes"))
            .expect("this build's own bytes decode");
        assert_eq!(
            refused_in(&written_before_the_shot_base(&world, &members), shape),
            "arrangement",
            "{shape}: the slice the decode stopped in"
        );
    }
}

/// Returns `world`'s bytes as a build before the node table wrote them.
///
/// M5's slice with every ispan-list written as its ispans in V-order — a
/// document's arrangement its two ispan sequences, each list the provenance
/// relation names an ispan sequence — and no table before them, the
/// fourteenth layout's shape; the rest as this build writes it. Those bytes
/// are M5's ispan-sequence form, which is that layout field for field.
fn written_before_the_node_table(world: &World) -> Vec<u8> {
    [
        bincode::serialize(&FormatStamp).expect("the stamp serializes"),
        bincode::serialize(&world.namespace).expect("M3 serializes"),
        bincode::serialize(&world.content).expect("M4 serializes"),
        bincode::serialize(&world.arrangement.as_ispan_sequences()).expect("M5's ispan sequences serialize"),
        bincode::serialize(&world.links).expect("M7 serializes"),
        bincode::serialize(&world.identity).expect("the identity slice serializes"),
    ]
    .concat()
}

/// A base written before M5's node table fails to decode under a header
/// this build loads, on each shape its misreading takes.
///
/// This build reads the arrangement slice's first count as its origins',
/// where such a body holds its arrangement map's. With a document arranged,
/// the first origin is read off that document's address — an address, and
/// no origin: an origin is an ispan start less its ordinal, its element field
/// one component, and a document has no element field — and the decode
/// stops in the arrangement slice. With no document arranged that count is
/// zero, no origin, and every count after it is read two fields late: the
/// slice's last two counts are taken off M7's count and the identity
/// slice's, each zero, so the slice is read whole, and M7's map is left the
/// one byte of the identity table's claimant where its count would stand —
/// the bytes end in the links slice. Each
/// world's own bytes decode beside it,
/// so the layout and not the fixture is what refuses; every refusal says
/// the body is in another layout of this format and names the slice it
/// stopped in, and M2 passes the base over for an older one, or genesis.
#[test]
fn a_base_written_before_the_node_table_fails_to_decode() {
    let lists_held = [
        ("a draft holding links", links_in_a_draft(&[(true, true), (false, false)])),
        ("staged drafts, one landed", staged_drafts(&[true, false], 1).0),
    ];
    for (shape, world) in &lists_held {
        bincode::deserialize::<World>(&bincode::serialize(world).expect("a world serializes"))
            .expect("this build's own bytes decode");
        assert!(world.arrangement != M5State::genesis(), "{shape}: the premise is a slice that holds a list");
        assert_eq!(
            refused_in(&written_before_the_node_table(world), shape),
            "arrangement",
            "{shape}: the slice the decode stopped in"
        );
    }
    // No document arranged: the slice's eleven counts read off a body that
    // carries nine, the last two off M7's count and the identity table's,
    // and the decode stops in the links slice, a byte left to it.
    let bare = World::genesis();
    assert!(bare.arrangement == M5State::genesis(), "the premise: genesis arranges nothing");
    assert_eq!(
        refused_in(&written_before_the_node_table(&bare), "genesis, no document arranged"),
        "links",
        "genesis: the slice the decode stopped in"
    );
}

/// `world`'s bytes as a build from before M5's origins wrote them: the
/// arrangement slice led by its node table, a leaf of that table its ispans
/// whole, and no origins before it; the rest as this build writes it.
///
/// For a world whose arrangement slice holds one list and nothing else —
/// `draft`'s link list, a leaf — so the slice is hand-built whole from what
/// the world answers: the list's ispans, and beside them the root that names
/// the leaf and the empty maps. Checked rather than assumed: the same parts
/// with this build's origins before them, and the leaf its places, must be
/// this build's own bytes.
fn written_before_the_origins(world: &World, draft: &Address) -> Vec<u8> {
    let m5 = &world.arrangement;
    let links: Vec<skep_arrangement::Ispan> = m5.link_ispans(draft).map(|ispan| ispan.to_ispan()).collect();
    assert!((1..=16).contains(&links.len()) && m5.content_ispan_count(draft) == 0, "the premise: one list, a leaf");
    // Everything after the node table: the draft's two roots — no content,
    // and the table's first node its links — then the relation's two maps
    // and the six maps after it, each empty.
    let none: Vec<(Address, u64)> = Vec::new();
    let after_the_table =
        bincode::serialize(&(vec![(draft, (None::<u64>, Some(0u64)))], (&none, &none), (&none, &none, &none, &none, &none, &none)))
            .expect("the fields serialize");
    // The links' one origin, and each ispan its place under it: the origin's
    // handle, 0, the ispan's first ordinal and its width.
    let origin = skep_address::Tumbler::new(links[0].i_start().leading().iter().cloned()).expect("a start holds components before its ordinal");
    let word = |n: &Nat| u64::try_from(n).expect("the fixture's numbers fit a word");
    let places: Vec<(u64, u64, u64)> = links.iter().map(|ispan| (0, word(skep_address::ordinal(ispan.i_start().tumbler())), word(ispan.width()))).collect();
    let this_build = [
        bincode::serialize(&vec![origin]).expect("the origins serialize"),
        bincode::serialize(&vec![(0u32, places)]).expect("the table serializes"),
        after_the_table.clone(),
    ]
    .concat();
    assert_eq!(this_build, bincode::serialize(m5).expect("M5 serializes"), "the premise: the parts are this build's slice");
    let before = [bincode::serialize(&vec![(0u32, &links)]).expect("the table serializes"), after_the_table].concat();
    [
        bincode::serialize(&FormatStamp).expect("the stamp serializes"),
        bincode::serialize(&world.namespace).expect("M3 serializes"),
        bincode::serialize(&world.content).expect("M4 serializes"),
        before,
        bincode::serialize(&world.links).expect("M7 serializes"),
        bincode::serialize(&world.identity).expect("the identity slice serializes"),
    ]
    .concat()
}

/// A base written before M5's origins fails to decode under a header this
/// build loads, on a slice that holds a list and on one that holds none.
///
/// This build reads the arrangement slice's first count as its origins',
/// where such a body holds its node table's. With a list held, the first
/// origin is read off the table's first node: an address opens with the
/// count of its components, and a node with its kind's index, a leaf of
/// places' a zero, so the count read is no component, which no tumbler has
/// — and the decode stops in the arrangement slice. With no list held the
/// table is empty, that count is zero, and every count after it is read one
/// field late: the slice's last is taken off M7's first bytes, an empty
/// map's, and M7's own count off the identity slice's — a table that keys
/// no account, a map of no link — so the identity slice is left the one
/// byte of the table's claimant where its count would stand, and the
/// decode stops there, the bytes ended. Each
/// world's own bytes
/// decode beside it, so the layout and not the fixture is what refuses;
/// every refusal says the body is in another layout of this format and
/// names the slice it stopped in, and M2 passes the base over for an older
/// one, or genesis — or, a board holding neither, stops the open with the
/// no-migration remedy.
#[test]
fn a_base_written_before_the_origins_fails_to_decode() {
    let (world, draft) = links_in_a_draft_named(&[(true, true), (false, false)]);
    bincode::deserialize::<World>(&bincode::serialize(&world).expect("a world serializes")).expect("this build's own bytes decode");
    assert!(world.arrangement != M5State::genesis(), "the premise is a slice that holds a list");
    assert_eq!(
        refused_in(&written_before_the_origins(&world, &draft), "a draft holding links"),
        "arrangement",
        "the slice the decode stopped in"
    );
    // No list held: the slice was its ten counts, each zero, where this
    // build writes eleven; the body is this build's less the first.
    let bare = World::genesis();
    let slice = bincode::serialize(&bare.arrangement).expect("M5 serializes");
    assert_eq!(slice, [0u8; 88], "the premise: genesis's slice is eleven empty counts, its origins' the first");
    let before = [
        bincode::serialize(&FormatStamp).expect("the stamp serializes"),
        bincode::serialize(&bare.namespace).expect("M3 serializes"),
        bincode::serialize(&bare.content).expect("M4 serializes"),
        slice[8..].to_vec(),
        bincode::serialize(&bare.links).expect("M7 serializes"),
        bincode::serialize(&bare.identity).expect("the identity slice serializes"),
    ]
    .concat();
    assert_eq!(
        refused_in(&before, "genesis, no list held"),
        "identity",
        "genesis: the slice the decode stopped in"
    );
}

/// `world`'s bytes as a build from before the identity slice lost its tag
/// wrote them: one byte ahead of the table's own — the tag of an option
/// that holds a value — and the rest as this build writes it.
fn written_with_the_identity_slices_tag(world: &World) -> Vec<u8> {
    let table = bincode::serialize(&world.identity).expect("the identity slice serializes");
    let body = bincode::serialize(world).expect("a world serializes");
    assert!(body.ends_with(&table), "the premise: the table's bytes are the body's last");
    [&body[..body.len() - table.len()], &[1u8], &table[..]].concat()
}

/// A base written while the identity slice carried a tag ahead of its table
/// fails to decode under a header this build loads, whatever the table
/// holds.
///
/// Such a body holds one byte this build's does not, a `1`, where the
/// table's count of keyed accounts begins. This build reads that byte and
/// the count's first seven as the count — one more than 256 times the
/// accounts keyed, so one at the least — and the count's last byte, a zero
/// short of 2^56 accounts, as the first account's address: a tumbler of no
/// component, which M1's door refuses. So the refusal does not turn on what
/// the table holds: held on a table that keys no account and on one that
/// keys one and names a claimant, each world's own bytes decoding beside
/// it. The refusal names the identity slice, and M2 passes the base over
/// for an older one, or genesis — or, a board holding neither, stops the
/// open with the no-migration remedy.
#[test]
fn a_base_written_before_the_identity_slice_lost_its_tag_fails_to_decode() {
    let claimed = {
        let engine = mem_engine();
        let account = delegated_account(&engine, USER);
        let caller = Caller::Principal(USER);
        let (home, _) =
            engine.namespace().create_new_document(USER, &account, None).expect("the home mint");
        let key = skep_identity::PublicKey::from_halves(
            skep_identity::ALG_MLDSA65_ED25519,
            &[1; skep_identity::MLDSA65_KEY_LEN],
            &[1; 32],
        )
        .expect("the tag-1 row's widths");
        let record =
            skep_identity::encode_enroll(&[
                skep_identity::Enrollment::new(key, true, None).expect("no label")
            ]);
        let (atom, _) = engine
            .vstream()
            .insert(
                caller,
                &home,
                skep_arrangement::VPos::content(Nat::from(1u32)),
                vec![Val::new(record.into_bytes())],
                skep_arrangement::Deposit::Declared(crate::types::t_enroll().clone()),
                AsOf::Typed(engine.kernel().current_seq()),
            )
            .expect("the record's atom");
        let visible = World::visible_to(caller);
        let links = engine.linkstore(&visible);
        links
            .makelink(
                caller,
                &home,
                SlotArg::Addrs(vec![atom]),
                SlotArg::Addrs(vec![account.clone()]),
                SlotArg::Addrs(vec![crate::types::t_enroll().clone()]),
            )
            .expect("the enrollment's link");
        links
            .makelink(
                caller,
                &home,
                SlotArg::Addrs(vec![account.clone()]),
                SlotArg::Addrs(vec![]),
                SlotArg::Addrs(vec![crate::types::t_claim().clone()]),
            )
            .expect("the claim");
        let world = engine.kernel().snapshot().world().clone();
        assert_eq!(
            world.identity.claimant(),
            Some(&account),
            "the premise: a table that keys an account and names a claimant"
        );
        world
    };
    for (shape, world) in [
        ("a table that keys no account", World::genesis()),
        ("a table that keys an account", claimed),
    ] {
        bincode::deserialize::<World>(&bincode::serialize(&world).expect("a world serializes"))
            .expect("this build's own bytes decode");
        assert_eq!(
            refused_in(&written_with_the_identity_slices_tag(&world), shape),
            "identity",
            "{shape}: the slice the decode stopped in"
        );
    }
}

// ───────────────────── what a transaction asks of the fold ─────────────────────

thread_local! {
    /// How many records M2 has handed this thread's counted worlds to fold.
    static FOLDED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The engine's world, counting what M2 asks of its fold.
///
/// Every answer is the wrapped world's — the fold, the seal and each
/// accessor forward — so a kernel over this type runs the engine's own
/// records through the engine's own folds, and the count is of the calls
/// M2 makes: one a record staged, and under M2's default seal one more a
/// record of a transaction of more than one. A fold the wrapped world's own
/// seal made would not be seen here; `the_seal_of_a_links_records_asks_no_block`
/// (the integration suite) holds that it makes none.
#[derive(Clone, Serialize, Deserialize)]
struct Counted(World);

impl WorldState for Counted {
    type Record = Record;

    fn apply(&self, at: Seq, record: &Record) -> Counted {
        FOLDED.with(|folded| folded.set(folded.get() + 1));
        Counted(self.0.apply(at, record))
    }

    fn sealed(self, base: &Counted, records: &[Record], at: Seq) -> Counted {
        Counted(self.0.sealed(&base.0, records, at))
    }
}

impl HasM3 for Counted {
    fn m3(&self) -> &M3State {
        &self.0.namespace
    }
}

impl HasContent for Counted {
    fn content(&self) -> &ContentStore {
        &self.0.content
    }
}

impl HasM5 for Counted {
    fn m5(&self) -> &M5State {
        &self.0.arrangement
    }
}

impl HasLinks for Counted {
    fn links(&self) -> &LinkState {
        &self.0.links
    }
}

/// A deposit record of `value` at `at`, read through the record's own
/// decode: no foreign crate builds one by literal.
fn deposit_record(at: &Address, value: &skep_links::Link) -> LinkRec {
    let bytes =
        bincode::serialize(&(0u32, at.tumbler(), value)).expect("the record's parts serialize");
    bincode::deserialize(&bytes).expect("a deposit record decodes")
}

/// A base record naming `draft`'s base and carrying a merge, read through
/// the record's own decode, as [`deposit_record`] is.
fn base_record(draft: &Address, base: &Address) -> M5Rec {
    let extent = Nat::from(0u32);
    let merge =
        skep_arrangement::Merge { sides: vec![], head: base.clone(), head_copied: Nat::from(0u32) };
    let bytes = bincode::serialize(&(
        6u32,
        draft,
        base,
        skep_address::written::Natural(&extent),
        base,
        Some(merge),
    ))
    .expect("the record's parts serialize");
    bincode::deserialize(&bytes).expect("a base record decodes")
}

/// A transaction folds each of its records once, however many it stages.
///
/// Counted through a kernel over the engine's world, by what M2 asks of the
/// fold: transactions of one, two and four records, a link's deposit (its
/// address, the deposit, its seat), a transaction staged by hand of every
/// store's records — two mints, a base record carrying a marker, a content
/// address and its value, a link's three — and a publication of a hundred
/// links, three hundred and seven records. The world answers M2's seal by
/// moving the positions its folds kept (`World::sealed`); under M2's
/// default, which folds every record again from the base, each count past
/// the first is twice its records.
#[test]
fn a_transaction_folds_each_of_its_records_once() {
    let cfg = skep_kernel::KernelConfig {
        durability: skep_kernel::Durability::InMemory,
        checkpoint: skep_kernel::CheckpointPolicy::Manual,
        salt: skep_kernel::SaltSource::Seeded(0),
    };
    let kernel = skep_kernel::Kernel::open(cfg, Counted(World::genesis()))
        .expect("in-memory open cannot fail");
    let caller = Caller::Principal(USER);
    let visible = move |world: &Counted, doc: &Address| World::visible_to(caller)(&world.0, doc);
    let (namespace, vstream, links) = (
        skep_namespace::Namespace::new(&kernel),
        skep_arrangement::Vstream::new(&kernel),
        skep_links::LinkWriter::new(&kernel, &visible),
    );
    let prefix = kernel
        .snapshot()
        .world()
        .0
        .namespace
        .next_account_prefix(&addr(&[1]))
        .expect("a delegable prefix");
    let (account, _) = namespace
        .delegate(skep_namespace::BOOTSTRAP_PRINCIPAL, prefix.tumbler().clone(), USER)
        .expect("delegation of the peeked prefix");
    let (home, _) = namespace.create_new_document(USER, &account, None).expect("the home mint");
    let (draft, _) = namespace.create_new_document(USER, &account, Some(false)).expect("a draft");
    let text: Vec<Val> = b"some words to publish".iter().map(|&b| Val::new(vec![b])).collect();
    vstream
        .insert(
            caller,
            &draft,
            skep_arrangement::VPos::content(Nat::from(1u32)),
            text,
            skep_arrangement::Deposit::Undeclared,
            AsOf::Typed(kernel.current_seq()),
        )
        .expect("the draft's text");
    // What `write` committed — the positions the board moved by — and what
    // M2 asked of the fold for it.
    let folds_of = |write: &dyn Fn()| {
        let (position, folded) = (kernel.current_seq().0, FOLDED.with(std::cell::Cell::get));
        write();
        (kernel.current_seq().0 - position, FOLDED.with(std::cell::Cell::get) - folded)
    };
    let mut counted: Vec<(String, u64, u64)> = Vec::new();
    for mints in [1usize, 2, 4] {
        let (records, folds) = folds_of(&|| {
            kernel
                .transact::<_, ()>(&[], |stg| {
                    for _ in 0..mints {
                        let (_, record) = stg
                            .working()
                            .0
                            .namespace
                            .mint_document(&account, false)
                            .expect("a document mints");
                        stg.push(record.into());
                    }
                    Ok(())
                })
                .expect("the transaction commits");
        });
        counted.push((format!("{mints} mints"), records, folds));
    }
    let (records, folds) = folds_of(&|| {
        links
            .makelink(
                caller,
                &draft,
                SlotArg::Addrs(vec![draft.clone()]),
                SlotArg::Addrs(vec![home.clone()]),
                SlotArg::Addrs(vec![element(&draft, 3, 1)]),
            )
            .expect("a link");
    });
    counted.push(("a link's deposit".into(), records, folds));
    let (records, folds) = folds_of(&|| {
        kernel
            .transact::<_, ()>(&[], |stg| {
                let (_, mint) = stg
                    .working()
                    .0
                    .namespace
                    .mint_document(&account, false)
                    .expect("a document mints");
                stg.push(mint.into());
                stg.push(base_record(&draft, &home).into());
                let (atom, allocation) = stg
                    .working()
                    .0
                    .namespace
                    .mint_content(&draft)
                    .expect("a content address mints");
                stg.push(allocation.into());
                let write = skep_content::stage_write(
                    &stg.working().0.content,
                    atom,
                    Val::new(b"by hand".to_vec()),
                )
                .expect("a fresh address");
                stg.push(write.into());
                let (link, allocation) =
                    stg.working().0.namespace.mint_link(&draft).expect("a link address mints");
                stg.push(allocation.into());
                let value = skep_links::Link::triple(
                    skep_links::enc([&draft]),
                    skep_links::enc([&home]),
                    skep_links::enc([&element(&draft, 3, 2)]),
                );
                stg.push(deposit_record(&link, &value).into());
                let seat =
                    skep_arrangement::stage_seat_link(&stg.working().0.arrangement, &draft, &link)
                        .expect("an unseated link");
                stg.push(seat.into());
                let (_, mint) = stg
                    .working()
                    .0
                    .namespace
                    .mint_document(&account, false)
                    .expect("a document mints");
                stg.push(mint.into());
                Ok(())
            })
            .expect("the transaction commits");
    });
    counted.push(("every store's records, by hand".into(), records, folds));
    // A publication of a hundred links: the draft's words into the home's
    // first member, each link homed in that member.
    let ispans: Vec<skep_arrangement::ShotIspan> = kernel
        .snapshot()
        .world()
        .0
        .arrangement
        .content_ispans(&draft)
        .map(|ispan| skep_arrangement::ShotIspan { origin: draft.clone(), ispan: ispan.to_ispan() })
        .collect();
    let shot = Shot {
        base: None,
        draft: Some(draft.clone()),
        also: vec![],
        keep_base: false,
        ispans,
        stretches: Vec::new(),
    };
    let entries = (1..=100u32)
        .map(|k| skep_links::LinkEntry {
            home: skep_links::NamedAddress::Member,
            from: skep_links::EndArg::Addrs(vec![skep_links::NamedAddress::Member]),
            to: skep_links::EndArg::Addrs(vec![skep_links::NamedAddress::Address(draft.clone())]),
            ty: skep_links::EndArg::Addrs(vec![skep_links::NamedAddress::Address(element(
                &home, 3, k,
            ))]),
            old: None,
        })
        .collect();
    let deposits =
        skep_links::PublishDeposits { links: entries, ..skep_links::PublishDeposits::default() };
    let (records, folds) = folds_of(&|| {
        links
            .publication(
                caller,
                &skep_links::PublishTarget::Document(home.clone()),
                &shot,
                &[],
                &[],
                &deposits,
            )
            .expect("the publication commits");
    });
    counted.push(("a publication of a hundred links".into(), records, folds));
    assert_eq!(
        counted.iter().map(|(what, records, _)| (what.as_str(), *records)).collect::<Vec<_>>(),
        vec![
            ("1 mints", 1),
            ("2 mints", 2),
            ("4 mints", 4),
            ("a link's deposit", 3),
            ("every store's records, by hand", 8),
            ("a publication of a hundred links", 307),
        ],
        "the premise: the records each transaction stages"
    );
    for (what, records, folds) in &counted {
        assert_eq!(folds, records, "{what}: {records} records were folded {folds} times");
    }
}
