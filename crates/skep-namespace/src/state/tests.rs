use super::*;

use crate::ghost::{ghost_position, GHOST_POSITIONS};
use crate::ns::{account_ns, content_ns, document_ns, link_ns, ns_lock_key, version_ns};
use crate::system_account;
use skep_address::parent;

fn t(comps: &[u32]) -> Tumbler {
    Tumbler::new(comps.iter().map(|&c| Nat::from(c))).expect("nonempty")
}

fn a(comps: &[u32]) -> Address {
    validate(t(comps)).expect("T4-valid")
}

/// §1/§8: for every chain family, the key derived from a MINTED address
/// (the child side, which `apply_m3` uses to advance the frontier) is
/// byte-identical to the key its caller locks and its mint reads (the
/// anchor side). A divergence would under-serialize a namespace and
/// REUSE an address. Checked at two ordinals per chain, because every
/// slot of a chain must derive the same key or the frontier forks.
#[test]
fn each_chains_minted_addresses_advance_the_key_their_mint_read() {
    let node = a(&[1]);
    let acct = a(&[1, 0, 1]);
    let doc = a(&[1, 0, 1, 0, 1]);
    for (family, anchor_key, members) in [
        (
            "content",
            content_ns(&doc),
            [a(&[1, 0, 1, 0, 1, 0, 1, 1]), a(&[1, 0, 1, 0, 1, 0, 1, 2])],
        ),
        (
            "link",
            link_ns(&doc),
            [a(&[1, 0, 1, 0, 1, 0, 2, 1]), a(&[1, 0, 1, 0, 1, 0, 2, 2])],
        ),
        (
            "version",
            version_ns(&doc),
            [a(&[1, 0, 1, 0, 1, 1]), a(&[1, 0, 1, 0, 1, 2])],
        ),
        (
            "document",
            document_ns(&acct),
            [a(&[1, 0, 1, 0, 1]), a(&[1, 0, 1, 0, FIRST_ORDINARY_DOCUMENT])],
        ),
        (
            "account under a node",
            account_ns(&node),
            [a(&[1, 0, 1]), a(&[1, 0, 2])],
        ),
        (
            "sub-account under an account",
            account_ns(&acct),
            [a(&[1, 0, 1, 1]), a(&[1, 0, 1, 2])],
        ),
    ] {
        for member in &members {
            let child_key = namespace_of(member).expect("minted addresses have a parent");
            assert_eq!(
                child_key, anchor_key,
                "{family}: the fold's key for {member:?} is not the mint's key"
            );
            assert_eq!(
                ns_lock_key(&child_key),
                ns_lock_key(&anchor_key),
                "{family}: lock bytes differ from frontier bytes for {member:?}"
            );
        }
    }
    // The key constructors are that same encoding, so a caller's key
    // and the frontier its mint reads are one value — the account
    // chain included, whose lock `delegate` takes and whose frontier
    // `mint_account` reads.
    assert_eq!(
        M3State::content_lock_key(&doc),
        ns_lock_key(&content_ns(&doc))
    );
    assert_eq!(M3State::link_lock_key(&doc), ns_lock_key(&link_ns(&doc)));
    assert_eq!(
        M3State::version_lock_key(&doc),
        ns_lock_key(&version_ns(&doc))
    );
    assert_eq!(
        M3State::document_lock_key(&acct),
        ns_lock_key(&document_ns(&acct))
    );
    assert_eq!(
        M3State::account_lock_key(&node),
        ns_lock_key(&account_ns(&node))
    );
    assert_eq!(
        M3State::account_lock_key(&acct),
        ns_lock_key(&account_ns(&acct))
    );
}

#[test]
fn lock_keys_distinguish_every_chain_and_key_space() {
    let acct = a(&[1, 0, 1]);
    let doc = a(&[1, 0, 1, 0, 1]);
    // The three g=1 chains under ONE document — content (b_C(d),1), link
    // (b_L(d),1), version (d,1) — plus the document chain and the two
    // registry keys: all pairwise distinct (B7/B8; §1/§8 — an alias would
    // under-serialize a namespace and reuse an address).
    let keys = [
        M3State::content_lock_key(&doc),
        M3State::link_lock_key(&doc),
        M3State::version_lock_key(&doc),
        M3State::document_lock_key(&acct),
        M3State::principals_lock_key(),
        M3State::nodes_lock_key(),
    ];
    for i in 0..keys.len() {
        for j in (i + 1)..keys.len() {
            assert_ne!(keys[i], keys[j], "lock keys {i} and {j} alias");
        }
    }
    // g distinguishes the two chains anchored at the SAME tumbler: an
    // account's version-style (A,1) sub-account chain vs its (A,2) document
    // chain (ASN-0123 separation falls out of the key).
    assert_ne!(
        M3State::version_lock_key(&acct),
        M3State::document_lock_key(&acct)
    );
    // Distinct homes get distinct keys.
    assert_ne!(
        M3State::content_lock_key(&doc),
        M3State::content_lock_key(&a(&[1, 0, 1, 0, FIRST_ORDINARY_DOCUMENT]))
    );
}

/// §1: [`M3State::effective_frontier`] takes a MAX, not a fallback — so a
/// stored frontier BELOW the floor cannot drag a mint back into the ghost
/// region. Only a corrupted checkpoint carries a regressed frontier — the
/// fold refuses, on every build, the record that would set one back — and no
/// fold check reads a checkpoint's counts, so the `max` is what carries
/// non-reissue there. Built by hand rather than folded, because a checkpoint
/// is the one route such a frontier has.
#[test]
fn the_ghost_floor_holds_against_a_regressed_frontier() {
    let ghost_ns = content_ns(&ghost_home_document());
    let mut s = M3State::genesis();
    s.frontiers.insert(ghost_ns.clone(), Nat::from(2u32));

    // The mint still lands past the region, not at the stored value + 1.
    let next = s
        .next_in(&ghost_ns)
        .expect("a Document's content base is T4");
    assert_eq!(
        *skep_address::ordinal(next.tumbler()),
        Nat::from(GHOST_POSITIONS + 1),
        "a regressed frontier moved a mint into the ghost region"
    );
    // …and membership excludes all five however the frontier reads, since
    // it compares against the floor and not against the stored count.
    for ordinal in 1..=GHOST_POSITIONS {
        assert!(
            !s.is_allocated(&ghost_position(ordinal)),
            "ghost {ordinal} became a member"
        );
    }
}

/// §1: the document chain's floor is a MAX too, never a fallback for the one
/// count it is met at — so a stored count INSIDE the reserved block cannot
/// drag a mint back into it. The fold leaves a document chain's count at 1 or
/// past the block, and only a decoded checkpoint carries any other. No fold
/// check reads a checkpoint's counts, so the `max` is what keeps every mint
/// off the block there, at every count the block spans. Built by hand, as the
/// ghost cell above is, because a checkpoint is the one route such a count
/// has.
#[test]
fn the_reserved_block_holds_against_a_count_inside_it() {
    let acct = a(&[1, 0, 1]);
    let key = document_ns(&acct);
    let base = M3State::genesis()
        .apply_m3(Seq(1), &M3Rec::Allocate(Allocation {
            addr: acct.clone(),
            published: false,
        }))
        .apply_m3(Seq(1), &M3Rec::Allocate(Allocation {
            addr: a(&[1, 0, 1, 0, 1]),
            published: true,
        }));
    for stored in 1..FIRST_ORDINARY_DOCUMENT {
        let mut s = base.clone();
        s.frontiers.insert(key.clone(), Nat::from(stored));
        let next = s.next_in(&key).expect("an account anchors a document chain");
        assert_eq!(
            *skep_address::ordinal(next.tumbler()),
            Nat::from(FIRST_ORDINARY_DOCUMENT),
            "a stored count of {stored} moved a mint into the reserved block"
        );
        assert_eq!(s.mint_document(&acct, false).expect("the account mints").0, next);
        // …and membership answers every number of the block off the
        // publication map, which holds none of them here, however the count
        // reads.
        for number in 2..FIRST_ORDINARY_DOCUMENT {
            assert!(
                !s.is_registered_document(&a(&[1, 0, 1, 0, number])),
                "a stored count of {stored} registered document {number} of the block"
            );
        }
    }
    // Past the block the count is the count: the floor adds nothing to it.
    for past in [0, 1, 100] {
        let stored = FIRST_ORDINARY_DOCUMENT + past;
        let mut s = base.clone();
        s.frontiers.insert(key.clone(), Nat::from(stored));
        assert_eq!(
            s.next_in(&key).expect("an account anchors a document chain"),
            a(&[1, 0, 1, 0, stored + 1])
        );
    }
    // An empty chain has no floor, written down as empty or never written:
    // its next document is its doc 1.
    let mut emptied = base.clone();
    emptied.frontiers.insert(key.clone(), Nat::zero());
    assert_eq!(emptied.next_in(&key), Ok(a(&[1, 0, 1, 0, 1])));
    assert_eq!(
        M3State::genesis().next_in(&document_ns(&a(&[1, 0, 9]))),
        Ok(a(&[1, 0, 9, 0, 1]))
    );
    // And the floor is the document chain's alone. The account chain under a
    // node carries the same generator and counts on from where it stands, as
    // the sub-account and version chains do.
    assert_eq!(
        base.next_in(&account_ns(&a(&[1]))),
        Ok(a(&[1, 0, 2])),
        "the account chain under a node took the document chain's floor"
    );
    assert_eq!(base.next_in(&account_ns(&acct)), Ok(a(&[1, 0, 1, 1])));
    assert_eq!(base.next_in(&version_ns(&a(&[1, 0, 1, 0, 1]))), Ok(a(&[1, 0, 1, 0, 1, 1])));
    assert_eq!(
        base.next_in(&account_ns(&crate::system_node())),
        Ok(a(&[1, 1, 0, 2])),
        "genesis's own account chain counts on from the system account"
    );
}

/// §2: a number of the reserved block that no slot names is a member on NO
/// slice, a decoded one included. Membership answers the block off the
/// publication map, and the fold never writes an entry at such a number — it
/// refuses the record — so only a checkpoint can carry one. The slot's name
/// is tested ahead of the map for that slice: without it, one corrupted entry
/// registers a document at an address every reader computes as empty. Built
/// by hand, since the fold cannot build it. The control beside it is a named
/// slot's entry, which the same read answers registered.
#[test]
fn an_unnamed_number_of_the_block_is_no_member_whatever_the_maps_hold() {
    let acct = system_account();
    let mut s = M3State::genesis();
    let last_named = a(&[1, 1, 0, 1, 0, 4]);
    assert!(s.is_registered_document(&last_named), "the control: a named slot genesis filled");
    // The first number no slot names: one past the policy document's.
    let first_unnamed = crate::POLICY_SLOT + 1;
    for number in first_unnamed..FIRST_ORDINARY_DOCUMENT {
        let unnamed = a(&[1, 1, 0, 1, 0, number]);
        s.publication.insert(Key::new(unnamed.clone()), true);
        s.minted_at.insert(Key::new(unnamed.clone()), Seq(0));
        assert!(!s.is_allocated(&unnamed), "document {number} reads allocated off the map");
        assert!(!s.is_registered_document(&unnamed), "document {number} reads registered");
        assert_eq!(s.entity_level(&unnamed), None, "document {number} reads as an entity");
    }
    // …and no count makes one a member either: the interval is never asked
    // about the block.
    s.frontiers.insert(document_ns(&acct), Nat::from(FIRST_ORDINARY_DOCUMENT + 10));
    for number in first_unnamed..FIRST_ORDINARY_DOCUMENT {
        assert!(!s.is_allocated(&a(&[1, 1, 0, 1, 0, number])), "document {number}");
    }
    assert!(s.is_registered_document(&last_named));
    assert!(s.is_registered_document(&a(&[1, 1, 0, 1, 0, FIRST_ORDINARY_DOCUMENT + 10])));
}

/// §1: the allocator holds the element families to two. Asked to issue an
/// element off any chain but a content or a link chain, `next_in` panics
/// naming the guarantee instead of returning an address. No mint builds such
/// a chain; this is the one a third element family would add, and the first
/// address it would issue is the commons vocabulary's ENROLLMENT type,
/// `1.1.0.1.0.1.0.3.1` — subspace 3 of the ghost home document, which every
/// reader of a type name treats as never minted (AUTH-7.1 horn B;
/// AUTH-3.70). Reached through `namespace_of`, since no `*_ns` constructor
/// names that chain.
#[test]
#[should_panic(expected = "M3 mints elements on the content and link chains alone")]
fn the_allocator_refuses_an_element_off_the_content_and_link_chains() {
    let enroll_type = a(&[1, 1, 0, 1, 0, 1, 0, 3, 1]);
    let subspace_3_chain = namespace_of(&enroll_type).expect("an element extends a parent");
    let _ = M3State::genesis().next_in(&subspace_3_chain);
}

/// §1: a stored ZERO is an empty chain at both chain-end reads — the
/// reading [`M3State::has_documents`] and [`M3State::latest_version`] each
/// state, and which neither can reach through M3's own ops, since
/// [`M3State::apply_m3`] inserts only `effective_frontier + 1`, and genesis's
/// seed is itself folded through it. A checkpoint is bytes and `NsKey`'s
/// anchor door screens the KEY, not the count, so this is the shape those two
/// guards exist for; it is built by hand for the reason the ghost test above
/// is.
///
/// The guards fail in opposite ways. Without [`M3State::latest_version`]'s,
/// [`nth_in`] computes `0 − 1` on a `Nat` and the read PANICS — on the
/// path M5's trunk head and every daemon read of that document take.
/// Without [`M3State::has_documents`]', an empty account reads as
/// non-empty and the create path mints its doc 1 PRIVATE against PUB-8.21.
#[test]
fn a_zero_frontier_is_an_empty_chain_at_both_reads() {
    let acct = a(&[1, 0, 1]);
    let doc = a(&[1, 0, 1, 0, 1]);
    let mut s = M3State::genesis()
        .apply_m3(Seq(1), &M3Rec::Allocate(Allocation {
            addr: acct.clone(),
            published: false,
        }))
        .apply_m3(Seq(1), &M3Rec::Allocate(Allocation {
            addr: doc.clone(),
            published: true,
        }));
    // The ordinary readings first, so a guard that answers `false`/`None`
    // unconditionally is not what turns this test green.
    assert!(s.has_documents(&acct));
    assert_eq!(s.latest_version(&doc), None); // the key is ABSENT, not zero

    // Now write both chains down as EMPTY — a stored zero.
    s.frontiers.insert(document_ns(&acct), Nat::zero());
    s.frontiers.insert(version_ns(&doc), Nat::zero());

    assert!(
        !s.has_documents(&acct),
        "a zero count read as a document: PUB-8.21 would mint doc 1 private"
    );
    assert_eq!(
        s.latest_version(&doc),
        None,
        "a zero count read as a member"
    );
    // …and a written-down empty chain mints and enumerates exactly like
    // one that was never written down: c₁ is still next, and no member.
    assert_eq!(
        s.next_in(&version_ns(&doc))
            .expect("k = 1 passes TA5a on every anchor"),
        a(&[1, 0, 1, 0, 1, 1])
    );
    assert!(!s.is_allocated(&a(&[1, 0, 1, 0, 1, 1])));
}

/// PUB-1.9: a document's bit is written ONCE. A second `Allocate` naming a
/// registered document is outside [`M3State::apply_m3`]'s totality domain,
/// and the contiguity check refuses it on every build while the chain's
/// frontier stands where its records left it — but a corrupted checkpoint
/// can carry a frontier regressed below the document, and no record door can
/// carry the fact either (whether an address is already registered is a
/// claim about the registry, which a decoder holding one frame cannot
/// settle). So the insert itself is write-once, and this is the shape that
/// reaches it: a stored ZERO makes the re-staged record CONTIGUOUS, so the
/// check passes and the publication insert is reached.
#[test]
fn a_replayed_allocate_never_moves_a_documents_bit() {
    let acct = a(&[1, 0, 1]);
    let doc = a(&[1, 0, 1, 0, 1]);
    let minted = M3State::genesis()
        .apply_m3(Seq(1), &M3Rec::Allocate(Allocation {
            addr: acct.clone(),
            published: false,
        }))
        .apply_m3(Seq(1), &M3Rec::Allocate(Allocation {
            addr: doc.clone(),
            published: false,
        }));
    assert!(!minted.published(&doc), "minted private");

    let mut regressed = minted.clone();
    regressed.frontiers.insert(document_ns(&acct), Nat::zero());
    let replayed = regressed.apply_m3(Seq(1), &M3Rec::Allocate(Allocation {
        addr: doc.clone(),
        published: true,
    }));

    assert!(replayed.is_registered_document(&doc));
    assert!(
        !replayed.published(&doc),
        "a second Allocate flipped a private document public: the bit is written once (PUB-1.9)"
    );
}

/// [`M3State::latest_version`] reads the CHAIN and not the registry: it
/// answers for a document-tier address "registered or not", and PUB-6.37's
/// gate stays the caller's ([`M3State::is_registered_document`]), exactly
/// as it does on [`M3State::published`]. The discriminating shape is a
/// version chain holding a member under a document that was never minted;
/// every other fixture in the crate hands this read a registered document,
/// so a registration gate added here would pass them all.
#[test]
fn latest_version_reads_the_chain_not_the_registry() {
    let unregistered_doc = a(&[1, 0, 1, 0, 71]);
    let member = a(&[1, 0, 1, 0, 71, 1]);
    let s = M3State::genesis().apply_m3(Seq(1), &M3Rec::Allocate(Allocation {
        addr: member.clone(),
        published: false,
    }));
    assert!(
        !s.is_registered_document(&unregistered_doc),
        "the source was never minted"
    );
    assert_eq!(s.latest_version(&unregistered_doc), Some(member));
}

/// [`M3State::has_documents`] reads the CHAIN and not the registry, like
/// [`M3State::latest_version`] above: on every state M3's own ops produce an
/// unregistered account's chain is empty — `mint_document` refuses an
/// unregistered account (P8) — so the answer there is `false`, but the read
/// asks the chain, and registration stays the caller's question. The
/// discriminating shape is a document chain holding a member under an
/// account that was never minted, which only the fold can build; every other
/// fixture hands this read a registered account or an empty chain, so a
/// registration gate added here would pass them all.
#[test]
fn has_documents_reads_the_chain_not_the_registry() {
    let unregistered_acct = a(&[1, 0, 9]);
    let s = M3State::genesis().apply_m3(Seq(1), &M3Rec::Allocate(Allocation {
        addr: a(&[1, 0, 9, 0, 1]),
        published: false,
    }));
    assert!(
        !s.is_registered_account(&unregistered_acct),
        "the account was never minted"
    );
    assert!(s.has_documents(&unregistered_acct));
}

/// §6 (iv): the single probe answers "does a registered principal sit
/// STRICTLY under `p`?" — checked over the shapes one probe can meet,
/// because only ONE key is ever examined, so a wrong range bound or
/// a dropped containment test still answers correctly at a chosen point.
/// Π holds the seats each row names plus genesis's two: `[1]`, an ANCESTOR
/// of `p` that sorts before it, so no row's answer may come from it; and the
/// system account `1.1.0.1`, which sorts AFTER `p` — so in the
/// empty-subtree row the probe meets that seat, a successor that is no
/// descendant, and no row ever hands it an empty block. The assertion after
/// the loop is that block: a `p` past every seat, where the probe finds no
/// key at all.
///
/// The last two rows seat `p` itself, and the answer does not move: nothing
/// beneath reads false, a child beneath reads true. A probe that started AT
/// `p` would meet the seated `p` first — so it reads the nothing-beneath row
/// true if it counts `p` as under itself, and the child-beneath row false if
/// it skips `p` and stops. Between them, those two rows keep the bound
/// exclusive.
#[test]
fn the_top_down_probe_sees_strict_descendants_and_nothing_else() {
    let p = a(&[1, 0, 1]);
    for (shape, seats, expected) in [
        ("an empty subtree", vec![], false),
        ("a strict child", vec![vec![1, 0, 1, 1]], true),
        (
            "a deep strict descendant only",
            vec![vec![1, 0, 1, 1, 1]],
            true,
        ),
        (
            "a successor that is no descendant",
            vec![vec![1, 0, 2]],
            false,
        ),
        ("p itself, with nothing beneath", vec![vec![1, 0, 1]], false),
        (
            "p itself, with a child beneath",
            vec![vec![1, 0, 1], vec![1, 0, 1, 1]],
            true,
        ),
    ] {
        let s = seats
            .iter()
            .enumerate()
            .fold(M3State::genesis(), |s, (nth, prefix)| {
                s.apply_m3(Seq(1), &M3Rec::RegisterPrincipal(Principal {
                    prefix: a(prefix),
                    id: PrincipalId(nth as u64 + 1),
                }))
            });
        assert_eq!(
            s.has_principal_strictly_under(&p),
            expected,
            "{shape}: the top-down probe disagrees"
        );
    }
    // The probe's other arm: no key after `p` at all. Both of genesis's seats
    // sort before `[1, 2, 0, 1]`, so the block is empty and nothing sits
    // under it.
    assert!(
        !M3State::genesis().has_principal_strictly_under(&a(&[1, 2, 0, 1])),
        "past every seat the block is empty"
    );
}

/// `Allocate`'s address door (`parented_address`) tests `#a ≥ 2`;
/// [`M3State::apply_m3`]'s `expect` needs `parent(a).is_some()`. Two
/// spellings of one fact, sound only while M1's `parent` is `None` at
/// exactly one component — a property M3 asserts in prose and cannot
/// enforce. Pinned here so a change in M1 reddens this suite instead of
/// panicking the applier at every replay from then on.
#[test]
fn the_allocate_door_admits_exactly_what_the_fold_can_key() {
    for comps in [
        vec![1u32],
        vec![7],
        vec![1, 1],
        vec![1, 7],
        vec![2, 3],
        vec![1, 0, 1],
        vec![1, 0, 1, 1],
        vec![1, 0, 1, 0, 1],
        vec![1, 0, 1, 0, 1, 1],
        vec![1, 0, 1, 0, 1, 0, 1],
        vec![1, 0, 1, 0, 1, 0, 2],
        vec![1, 0, 1, 0, 1, 0, 1, 1],
        vec![1, 0, 1, 0, 1, 0, 2, 9],
    ] {
        let addr = a(&comps);
        let door_admits = addr.tumbler().len() >= 2;
        assert_eq!(
            parent(&addr).is_some(),
            door_admits,
            "{comps:?}: the door's length test and M1's `parent` disagree"
        );
        assert_eq!(
            namespace_of(&addr).is_some(),
            door_admits,
            "{comps:?}: the fold's key derivation disagrees with the door"
        );
    }
}

/// [`M3State::effective_owner_pair`] is ω UNPROJECTED — the two
/// projections' answers, as ONE entry, at every probe — and its `None` is
/// theirs. The probes are the owner-of-address read's own cells (AUTH-6.37):
/// a seat answers ITSELF (`prefix == a`; these seats are folded without
/// their allocations, so this pins ω's walk, and the account-tier
/// equivalence of seat and allocation is
/// `an_account_is_allocated_iff_a_principal_is_seated_at_it`'s); an
/// unallocated first child `inc(X, 1)` answers the seat ABOVE it, never
/// none under the node; a sub-account outranks its parent by length; and
/// an address no seat contains has neither half.
#[test]
fn effective_owner_pair_is_omega_unprojected() {
    let (x, x_id) = (a(&[1, 0, 1]), PrincipalId(7));
    let (sub_acct, sub_acct_id) = (a(&[1, 0, 1, 2]), PrincipalId(9));
    let s = M3State::genesis()
        .apply_m3(Seq(1), &M3Rec::RegisterPrincipal(Principal {
            prefix: x.clone(),
            id: x_id,
        }))
        .apply_m3(Seq(1), &M3Rec::RegisterPrincipal(Principal {
            prefix: sub_acct.clone(),
            id: sub_acct_id,
        }));

    let node = a(&[1]);
    for (probe, expected) in [
        // A seat of its own: the prefix IS the address asked.
        (x.clone(), Some((&x, x_id))),
        (sub_acct.clone(), Some((&sub_acct, sub_acct_id))),
        (node.clone(), Some((&node, BOOTSTRAP_PRINCIPAL))),
        // Unallocated `inc(X, 1)`: X's own seat, the nearest above it.
        (a(&[1, 0, 1, 1]), Some((&x, x_id))),
        // Beneath a sub-account: the LONGEST containing prefix wins.
        (a(&[1, 0, 1, 2, 0, 66]), Some((&sub_acct, sub_acct_id))),
        // A document of X's, and an unregistered sibling account under
        // the node alone.
        (a(&[1, 0, 1, 0, 65]), Some((&x, x_id))),
        (a(&[1, 0, 2]), Some((&node, BOOTSTRAP_PRINCIPAL))),
        // Under no seat: both halves absent, TOGETHER.
        (a(&[2]), None),
        (a(&[2, 0, 7]), None),
    ] {
        let pair = s.effective_owner_pair(&probe);
        assert_eq!(pair, expected, "ω's pair at {probe:?}");
        assert_eq!(
            pair.map(|(prefix, _)| prefix),
            s.effective_owner_prefix(&probe),
            "the pair's prefix is the prefix projection at {probe:?}"
        );
        assert_eq!(
            pair.map(|(_, id)| id),
            s.effective_owner(&probe),
            "the pair's principal is the id projection at {probe:?}"
        );
    }
}

/// A restamped slice is the slice its records fold to at the transaction's
/// own position.
///
/// The seal's claim, held against the fold itself: for every transaction of
/// one to four mints drawn from six — a document, a version member and a
/// link, each of which enters the position map; a content address and a
/// content range, which enter nothing; and a node's registration — the
/// slice the records leave when each is folded at its own place in the
/// journal, then restamped, equals the slice they leave when each is folded
/// at the transaction's last position. Each mint reads the slice the mints
/// before it left, as a transaction's closure does.
#[test]
fn a_restamped_slice_is_the_slice_its_records_fold_to_at_the_transactions_own_position() {
    const FIRST: u64 = 10;
    let acct = system_account();
    // A base holding a document to mint under, minted well before.
    let (home, home_rec) = M3State::genesis()
        .mint_document(&acct, true)
        .expect("a document mints");
    let base = M3State::genesis().apply_m3(Seq(3), &home_rec);
    // A mint: the record it stages over the slice so far, at its place.
    type Mint<'m> = &'m dyn Fn(&M3State, u32) -> M3Rec;
    let mints: [Mint<'_>; 6] = [
        &|s, _| s.mint_document(&acct, false).expect("a document mints").1,
        &|s, _| s.mint_version(&home, true).expect("a member mints").1,
        &|s, _| s.mint_link(&home).expect("a link mints").1,
        &|s, _| s.mint_content(&home).expect("a content address mints").1,
        &|s, _| {
            s.mint_content_range(&home, &Nat::from(3u32))
                .expect("a range mints")
                .1
        },
        &|_, place| M3Rec::RegisterNode {
            addr: a(&[1, 7 + place]),
        },
    ];
    let mut held = 0u32;
    for length in 1..=4u32 {
        for code in 0..mints.len().pow(length) {
            let last = Seq(FIRST + u64::from(length) - 1);
            let (mut staged, mut records) = (base.clone(), Vec::new());
            for place in 0..length {
                let record = mints[code / mints.len().pow(place) % mints.len()](&staged, place);
                staged = staged.apply_m3(Seq(FIRST + u64::from(place)), &record);
                records.push(record);
            }
            let folded = records
                .iter()
                .fold(base.clone(), |s, record| s.apply_m3(last, record));
            assert_eq!(
                staged.restamped(&base, &records, last),
                folded,
                "the transaction {records:?}: restamped, it is not the slice folded at {last:?}"
            );
            held += 1;
        }
    }
    assert_eq!(
        held,
        6 + 36 + 216 + 1_296,
        "every transaction of one to four mints"
    );
    // The claim has teeth where a mint that keeps a position has another
    // after it: staged and not restamped, it is another slice.
    let (link, first) = base.mint_link(&home).expect("a link mints");
    let staged = base.apply_m3(Seq(FIRST), &first);
    let second = staged
        .mint_content(&home)
        .expect("a content address mints")
        .1;
    let staged = staged.apply_m3(Seq(FIRST + 1), &second);
    assert_eq!(
        staged.minted_at(&link),
        Some(Seq(FIRST)),
        "the premise: the link stands at its record's own place"
    );
    assert_eq!(
        staged
            .restamped(&base, &[first, second], Seq(FIRST + 1))
            .minted_at(&link),
        Some(Seq(FIRST + 1))
    );
    // An address the base holds keeps its position through the restamp, as
    // it does through the fold. A record names one only over a slice whose
    // frontier a damaged checkpoint set back — the mint is then its chain's
    // next again, and the fold, which writes an entry once, leaves the
    // standing one — so that is the slice this is held on: the home's member
    // minted, the member chain's count then written down as none, and the
    // member minted over it again with a link after it.
    let (member, minted) = base.mint_version(&home, true).expect("a member mints");
    let mut regressed = base.apply_m3(Seq(5), &minted);
    regressed.frontiers.insert(version_ns(&home), Nat::zero());
    let again = regressed
        .mint_version(&home, true)
        .expect("the chain's next")
        .1;
    assert_eq!(
        again, minted,
        "the premise: over the regressed count the same member is next"
    );
    let staged = regressed.apply_m3(Seq(FIRST), &again);
    let after = staged.mint_link(&home).expect("a link mints").1;
    let staged = staged.apply_m3(Seq(FIRST + 1), &after);
    let records = [again, after];
    let folded = records.iter().fold(regressed.clone(), |s, record| {
        s.apply_m3(Seq(FIRST + 1), record)
    });
    assert_eq!(
        folded.minted_at(&member),
        Some(Seq(5)),
        "the fold leaves the standing entry"
    );
    assert_eq!(
        staged.restamped(&regressed, &records, Seq(FIRST + 1)),
        folded,
        "restamped, a member the base holds stands where the fold leaves it"
    );
    assert_eq!(
        base.clone().restamped(&base, &[], Seq(99)).minted_at(&home),
        Some(Seq(3))
    );
}
