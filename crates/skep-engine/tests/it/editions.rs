//! The audit-view edition-claim lookup (PUB-8.46; PUB round 2, lane 3.4 §2)
//! through the assembled engine: `World::edition_claims` composes M7's audit
//! reads over the pinned edition class — the class driving, the `to` range
//! narrowing it to the claims on the target — over UNSUPERSEDED claims
//! WHETHER OR NOT RETRACTED, each row naming its home (the edition) and
//! stating its retraction. The home rule is M10's and the wire shapes are the
//! daemon's (their suites); what is tested here is the CLASS the world
//! answers, that it is the class and nothing narrower, and that the class is
//! what the lookup pays for — counted on the heap, by the allocator this
//! module installs for the binary, which counts the bytes each thread asks
//! for so a cost claim is a number rather than a clock reading.

use crate::common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use common::*;
use skep_address::{document_of, parent, subtree_of, Address, Span};
use skep_arrangement::AsOf;
use skep_arrangement::{deposit_class_types, Caller, Deposit};
use skep_content::Val;
use skep_engine::{Engine, World};
use skep_febe::EditionClaim;
use skep_links::{enc, Endset, HasLinks, Link, SlotArg, View, TO, TYPE};
use skep_namespace::{PrincipalId, BOOTSTRAP_PRINCIPAL};

/// The EDITION class type address (commons-seeding.md row `3.14 | edition`,
/// confirmed by the owner 2026-09-07), as a client names it:
/// `1.1.0.1.0.1.0.3.14`.
fn t_edition() -> Address {
    addr(&[1, 1, 0, 1, 0, 1, 0, 3, 14])
}

/// The `.2 expanded` descriptive subtype beneath it — a member by PREFIX.
fn t_edition_expanded() -> Address {
    addr(&[1, 1, 0, 1, 0, 1, 0, 3, 14, 2])
}

/// The `.1 abridged` descriptive subtype beneath it — a member by PREFIX too.
fn t_edition_abridged() -> Address {
    addr(&[1, 1, 0, 1, 0, 1, 0, 3, 14, 1])
}

/// The GRANTS class — a foreign type, outside the edition class.
fn t_grant() -> Address {
    addr(&[1, 1, 0, 1, 0, 1, 0, 3, 90])
}

/// An ordinary commons type nothing in the engine reads — the type of the
/// flood of links the cost law deposits TO the target, outside the edition
/// class and outside every class a fold interprets.
fn t_foreign() -> Address {
    addr(&[1, 1, 0, 1, 0, 1, 0, 3, 91])
}

thread_local! {
    // `const`-initialized, and a `Cell<u64>` needs no destructor, so the slot
    // is a plain thread-local with no lazy initializer and no destructor to
    // register: the allocator can touch it without reentering itself.
    static HEAP_BYTES: Cell<u64> = const { Cell::new(0) };
    static HEAP_REQUESTS: Cell<u64> = const { Cell::new(0) };
    static SIZING: Cell<bool> = const { Cell::new(false) };
    static SIZES: [Cell<u32>; SIZED + 1] = const { [const { Cell::new(0) }; SIZED + 1] };
}

/// Requests of up to this many bytes are counted a size apiece while a cell
/// asks for it ([`sized`]); a larger one is counted at this size.
const SIZED: usize = 4096;

/// Wrapping, so the count can never panic inside the allocator, which must
/// not unwind.
fn count(bytes: usize) {
    HEAP_BYTES.with(|n| n.set(n.get().wrapping_add(bytes as u64)));
    HEAP_REQUESTS.with(|n| n.set(n.get().wrapping_add(1)));
    if SIZING.with(Cell::get) {
        SIZES.with(|table| {
            let slot = &table[bytes.min(SIZED)];
            slot.set(slot.get().wrapping_add(1));
        });
    }
}

/// `System`, counting what each thread asks of the heap — its requests and
/// their bytes, and while a cell asks for it each request by its size. It is
/// the test binary's global allocator, installed here because this suite
/// counts by it and `main.rs` holds module declarations alone;
/// `crafted_counts` and `folds` count through it too ([`asked`], [`sized`]).
struct CountingSystem;

// SAFETY: every method forwards its own arguments to `System` unchanged; the
// one addition, a thread-local wrapping add, neither allocates nor unwinds.
unsafe impl GlobalAlloc for CountingSystem {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(new_size);
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static COUNTING_SYSTEM: CountingSystem = CountingSystem;

/// Runs `f` and returns its value beside what it asked of the heap on this
/// thread: how many blocks — every request, fresh, zeroed or resized — and
/// their bytes.
pub(crate) fn asked<T>(f: impl FnOnce() -> T) -> (T, u64, u64) {
    let (requests, bytes) = (HEAP_REQUESTS.with(Cell::get), HEAP_BYTES.with(Cell::get));
    let value = f();
    (value, HEAP_REQUESTS.with(Cell::get).wrapping_sub(requests), HEAP_BYTES.with(Cell::get).wrapping_sub(bytes))
}

/// Runs `f` and returns its value beside the blocks it asked for on this
/// thread, each size with how many blocks of it, ascending by size; a block
/// past [`SIZED`] bytes is counted at that size. A copied address is one
/// block of its components' size, so a count by size is a count of the
/// addresses a call copied.
pub(crate) fn sized<T>(f: impl FnOnce() -> T) -> (T, Vec<(usize, u64)>) {
    SIZES.with(|table| table.iter().for_each(|slot| slot.set(0)));
    SIZING.with(|on| on.set(true));
    let value = f();
    SIZING.with(|on| on.set(false));
    let by_size = SIZES.with(|table| {
        table
            .iter()
            .enumerate()
            .filter(|(_, slot)| slot.get() > 0)
            .map(|(size, slot)| (size, u64::from(slot.get())))
            .collect()
    });
    (value, by_size)
}

/// The heap bytes `f`'s SECOND run asks for on this thread: `f` runs once
/// unmeasured and then once measured, so nothing its first run sets up is
/// counted against the call. Two such numbers taken of one read over two
/// worlds differ by the work the read does differently in them, and by
/// nothing else.
fn settled_heap_bytes<T>(f: impl Fn() -> T) -> (T, u64) {
    let _ = f();
    let before = HEAP_BYTES.with(Cell::get);
    let value = f();
    (value, HEAP_BYTES.with(Cell::get).wrapping_sub(before))
}

const A: PrincipalId = PrincipalId(1);

struct Board {
    /// A's published target document.
    target: Address,
    /// `target.1` — the target's first VERSION MEMBER, which is a version of
    /// the document and never a member of a class.
    version_member: Address,
    /// Two published editions — alike in every respect a test turns on.
    e1: Address,
    e2: Address,
    /// A third edition, PRIVATE: the one home a guest cannot read.
    draft_edition: Address,
    /// A second published TARGET, outside `target`'s subtree — so a claim
    /// denoting it is the `to`-range miss.
    other_target: Address,
}

fn board(engine: &Engine) -> Board {
    let ns = engine.namespace();
    let acct = delegated_account(engine, &node1(), BOOTSTRAP_PRINCIPAL, A);
    let mint = |flag: Option<bool>| ns.create_new_document(A, &acct, flag).expect("A mints").0;
    let _home = mint(None); // doc 1, born published
    let target = mint(Some(true));
    let e1 = mint(Some(true));
    let e2 = mint(Some(true));
    let draft_edition = mint(Some(false));
    let other_target = mint(Some(true));
    let (version_member, _) = engine
        .vstream()
        .version(A, &target, None)
        .expect("a version of the published target mints");
    Board { target, version_member, e1, e2, draft_edition, other_target }
}

/// Deposit a claim in `home`: `from` = the home (the edition), `to` = the
/// claimed target, `ty` = the type — address-form slots, MAKELINK's open
/// surface, exactly as a client deposits one.
fn claim(engine: &Engine, home: &Address, to: &Address, ty: &Address) -> Address {
    let caller = Caller::Principal(A);
    engine
        .linkstore(&World::visible_to(caller))
        .makelink(
            caller,
            home,
            SlotArg::Addrs(vec![home.clone()]),
            SlotArg::Addrs(vec![to.clone()]),
            SlotArg::Addrs(vec![ty.clone()]),
        )
        .map(|(addr, _)| addr)
        .expect("the claim deposits into A's own edition")
}

fn nullify(engine: &Engine, home: &Address, claim: &Address) {
    let caller = Caller::Principal(A);
    engine
        .linkstore(&World::visible_to(caller))
        .nullify(caller, home, claim)
        .expect("the owner retracts its own claim");
}

/// Supersede `old` by `new` through the managed class, as A, from `home`.
/// Returns the supersession claim's address.
fn supersede(engine: &Engine, home: &Address, old: &Address, new: &Address) -> Address {
    let caller = Caller::Principal(A);
    engine
        .linkstore(&World::visible_to(caller))
        .assert_sup(caller, home, old, new)
        .expect("the owner supersedes its own claim")
        .0
        .into_address()
}

fn row(claim: &Address, home: &Address, to: &Address, active: bool) -> EditionClaim {
    row_to(claim, home, enc([to]), active)
}

/// [`row`] where the `to` slot is not one address: the row carries the endset
/// AS DEPOSITED, so the wide-slot test states its whole expectation.
fn row_to(claim: &Address, home: &Address, to: Endset, active: bool) -> EditionClaim {
    EditionClaim { claim: claim.clone(), home: home.clone(), to, active }
}

/// Two editions claim the target, one through a subtype; the second is then
/// RETRACTED. The audit-view lookup lists BOTH, in link-address order, each
/// with its home and its retraction stated — where M7's active view holds
/// one. The subtype's claim is in the class by prefix.
#[test]
fn the_lookup_lists_the_class_s_claims_retracted_or_not_with_their_homes() {
    let engine = mem_engine();
    let board = board(&engine);
    let c1 = claim(&engine, &board.e1, &board.target, &t_edition());
    let c2 = claim(&engine, &board.e2, &board.target, &t_edition_expanded());
    nullify(&engine, &board.e2, &c2);

    let w = world(&engine);
    assert_eq!(
        w.edition_claims(&board.target),
        vec![row(&c1, &board.e1, &board.target, true), row(&c2, &board.e2, &board.target, false)],
        "both claims, homes named, the retraction stated"
    );
    // The active view — what a result-set read answers — holds one.
    let links = w.links();
    assert!(links.is_active(&c1) && !links.is_active(&c2));
    let active = links.type_slice(&enc([&t_edition()]), View::Active);
    assert!(active.contains(&c1) && !active.contains(&c2), "M7's active view lists one: {active:?}");
}

/// The class and nothing narrower or wider: a claim SUPERSEDED through the
/// managed class (D4, PUB-6.32) leaves the answer; a claim of a FOREIGN type
/// on the same target never enters it.
#[test]
fn a_superseded_claim_and_a_foreign_type_leave_the_class() {
    let engine = mem_engine();
    let board = board(&engine);
    let old = claim(&engine, &board.e1, &board.target, &t_edition());
    let new = claim(&engine, &board.e1, &board.target, &t_edition());
    let foreign = claim(&engine, &board.e1, &board.target, &t_grant());
    supersede(&engine, &board.e1, &old, &new);

    let w = world(&engine);
    let rows = w.edition_claims(&board.target);
    assert_eq!(rows, vec![row(&new, &board.e1, &board.target, true)], "{rows:?}");
    assert!(w.links().is_active(&old), "the superseded claim is still active — it is D4 that retires it");
    assert!(w.links().readlink(&foreign).is_some(), "the foreign-typed link is resident, and not in the class");
}

/// …and UNSUPERSEDED is the OPERATIVE reading (Df-SUCC): a supersession its
/// claimant then RETRACTED retires nothing, so the claim it named is back in
/// the class beside the one that briefly succeeded it. The test above holds
/// the retirement; this one holds that it is a present fact and not a
/// historical one — a lookup asking whether a claim was EVER superseded
/// passes the test above and keeps this row out for good.
#[test]
fn a_claim_whose_supersession_was_retracted_is_back_in_the_class() {
    let engine = mem_engine();
    let board = board(&engine);
    let old = claim(&engine, &board.e1, &board.target, &t_edition());
    let new = claim(&engine, &board.e1, &board.target, &t_edition());
    let sup = supersede(&engine, &board.e1, &old, &new);
    assert_eq!(
        world(&engine).edition_claims(&board.target),
        vec![row(&new, &board.e1, &board.target, true)],
        "the premise: superseded, the old claim leaves the class"
    );

    nullify(&engine, &board.e1, &sup);
    assert_eq!(
        world(&engine).edition_claims(&board.target),
        vec![
            row(&old, &board.e1, &board.target, true),
            row(&new, &board.e1, &board.target, true),
        ],
        "a retracted supersession retires nothing: the old claim is back, active"
    );
}

/// Class MEMBERSHIP is over EVERY denoted address: a type slot naming the
/// edition class AND a foreign class is no member, though it OVERLAPS the
/// class range and the `to`-range lookup does return it for judgement. The
/// wholly foreign type above never reaches the membership test at all — it
/// sits outside the range, so the lookup never hands it over — which is why
/// the quantifier takes a claim of its own.
#[test]
fn a_type_slot_denoting_the_class_and_a_foreign_class_is_no_member() {
    let engine = mem_engine();
    let board = board(&engine);
    let good = claim(&engine, &board.e1, &board.target, &t_edition());
    let caller = Caller::Principal(A);
    let (dual, _) = engine
        .linkstore(&World::visible_to(caller))
        .makelink(
            caller,
            &board.e2,
            SlotArg::Addrs(vec![board.e2.clone()]),
            SlotArg::Addrs(vec![board.target.clone()]),
            SlotArg::Addrs(vec![t_edition(), t_grant()]),
        )
        .expect("a dual-typed link deposits through the open surface");

    let w = world(&engine);
    assert_eq!(
        w.edition_claims(&board.target),
        vec![row(&good, &board.e1, &board.target, true)],
        "a slot that merely overlaps the class range is no member of it"
    );
    assert!(
        w.links().readlink(&dual).is_some(),
        "the dual-typed link is resident, and not in the class"
    );
}

/// …and the quantifier's other half: a slot denoting SEVERAL addresses, every
/// one of them under the class, IS a member. Membership is "each denoted
/// address lies under the class", not "the slot denotes exactly one" — the
/// grant fold's rule for its own class, which this lookup deliberately does
/// not share, and the narrowing that would bring the two into line drops this
/// row from every reader's answer.
#[test]
fn a_type_slot_denoting_several_subtypes_of_the_class_is_a_member() {
    let engine = mem_engine();
    let board = board(&engine);
    let caller = Caller::Principal(A);
    let (multi, _) = engine
        .linkstore(&World::visible_to(caller))
        .makelink(
            caller,
            &board.e1,
            SlotArg::Addrs(vec![board.e1.clone()]),
            SlotArg::Addrs(vec![board.target.clone()]),
            SlotArg::Addrs(vec![t_edition_abridged(), t_edition_expanded()]),
        )
        .expect("a claim typed with two subtypes of the class deposits");

    let w = world(&engine);
    // The premise, stated where it can fail: the slot must DENOTE two
    // addresses, or a one-address reading of it agrees with this one.
    let ty = w.links().readlink(&multi).expect("the claim is resident").type_slot();
    assert_eq!(ty.addrs().count(), 2, "the fixture must deposit a two-address type slot: {ty:?}");
    assert_eq!(
        w.edition_claims(&board.target),
        vec![row(&multi, &board.e1, &board.target, true)],
        "a slot whose every denoted address lies under the class is a member of it"
    );
}

/// …and the membership test's FIRST conjunct: a type slot that OVERLAPS the
/// class range with a NON-UNIT span denotes no address, and is no member —
/// the two tests above deposit address-form slots, where that conjunct is
/// idle, and without it an `all` over a slot denoting NOTHING holds
/// vacuously. MAKELINK cannot shape this slot; `editlink` deposits the
/// caller's own successor through the open gate, asking each of its slots
/// only to be level-uniform.
#[test]
fn a_type_slot_spanning_the_class_range_without_denoting_is_no_member() {
    let engine = mem_engine();
    let board = board(&engine);
    let good = claim(&engine, &board.e1, &board.target, &t_edition());
    let original = claim(&engine, &board.e2, &board.target, &t_grant());
    let across = Span::new(t_edition().tumbler().clone(), tum(&[0, 0, 0, 0, 0, 0, 0, 0, 2]))
        .expect("a level-uniform span across `3.14` and `3.15`");
    let successor =
        Link::triple(enc([&board.e2]), enc([&board.target]), Endset::from_spans([across]));
    let caller = Caller::Principal(A);
    let (edit, _) = engine
        .linkstore(&World::visible_to(caller))
        .editlink(caller, &original, successor, &board.e2, &board.e2)
        .expect("the open gate admits a level-uniform type span");

    let w = world(&engine);
    let ty = w.links().readlink(&edit.successor).expect("the successor is resident").type_slot();
    assert!(!ty.is_empty() && ty.addrs().next().is_none(), "a slot that denotes nothing: {ty:?}");
    let class_range = Endset::from_spans([subtree_of(t_edition().tumbler())]);
    assert!(
        w.links().match_links(&[(TYPE, &class_range)], View::Audit).contains(&edit.successor),
        "the lookup's type range hands the successor to the membership test"
    );
    assert_eq!(
        w.edition_claims(&board.target),
        vec![row(&good, &board.e1, &board.target, true)],
        "a slot spanning the class range without denoting an address is no member of it"
    );
}

/// A DRAFT edition's claim is in the class the world answers — the world
/// answers the class, unfiltered — and its home is unreadable to the guest,
/// which is the row M10's home rule drops for a stranger and keeps for the
/// owner (the daemon's suite drives that over the wire).
#[test]
fn a_draft_edition_s_claim_is_in_the_class_the_world_answers() {
    let engine = mem_engine();
    let board = board(&engine);
    let draft_claim = claim(&engine, &board.draft_edition, &board.target, &t_edition());
    let w = world(&engine);
    assert_eq!(
        w.edition_claims(&board.target),
        vec![row(&draft_claim, &board.draft_edition, &board.target, true)]
    );
    assert!(
        !w.readable(None, &board.draft_edition),
        "the draft edition is the home the guest cannot read"
    );
    assert!(w.readable(Some(A), &board.draft_edition), "…and the owner can");
}

/// The `to`-RANGE is the target's subtree: a claim denoting the target's
/// VERSION answers for the document (containment) and for the version member;
/// a claim on the document answers for its version member too (the document's
/// subtree contains the version member's); a claim on another document never
/// answers for this one, and answers for its own.
#[test]
fn the_to_range_is_the_target_s_subtree() {
    let engine = mem_engine();
    let board = board(&engine);
    let on_doc = claim(&engine, &board.e1, &board.target, &t_edition());
    let on_version_member = claim(&engine, &board.e2, &board.version_member, &t_edition());
    let on_other = claim(&engine, &board.e1, &board.other_target, &t_edition());

    let w = world(&engine);
    assert_eq!(
        w.edition_claims(&board.target),
        vec![
            row(&on_doc, &board.e1, &board.target, true),
            row(&on_version_member, &board.e2, &board.version_member, true),
        ],
        "the document names every claim denoting it or a version of it"
    );
    assert_eq!(
        w.edition_claims(&board.version_member),
        vec![
            row(&on_doc, &board.e1, &board.target, true),
            row(&on_version_member, &board.e2, &board.version_member, true),
        ],
        "a version member names the claims denoting it and those denoting its document"
    );
    assert_eq!(
        w.edition_claims(&board.other_target),
        vec![row(&on_other, &board.e1, &board.other_target, true)]
    );
    assert!(w.edition_claims(&board.e1).is_empty(), "an edition is claimed by nothing");
}

/// The `to` test is M7's OVERLAP regime and NOT denotation — and this is the
/// one shape where the two readings part. A slot resolved over a RANGE of the
/// target's content is a single non-unit span: it lies inside the target's
/// subtree, so it overlaps, and it denotes NO address at all, so a denotation
/// reading returns nothing. Every other claim in this file carries
/// address-form slots, where the two readings agree on every row.
///
/// The distinction is the containment the lookup exists for, and M10's
/// `PublicationWorld::edition_claims` states the same overlap regime in its
/// own words. A narrowing of either side to denotation drops a whole class of
/// claim from every reader's answer, and this is the row that would go with
/// it.
#[test]
fn a_to_slot_that_denotes_nothing_under_the_target_is_still_a_row() {
    let engine = mem_engine();
    let board = board(&engine);
    let caller = Caller::Principal(A);
    // Claimed here is `other_target`, the published document with NO version:
    // a declared deposit into a published document lands in its HEAD member's
    // arrangement (PUB-2.66), and this one is its own head, so the content it
    // takes is content the resolve below can name in its own V-space. The
    // declaration names ENROLL's type, the first member of M5's set
    // (PUB-2.11, RES-261) — the bytes are prose, PUB-2.60's residue.
    engine
        .vstream()
        .insert(
            caller,
            &board.other_target,
            vp(1, 1),
            vec![Val::new(vec![b'a']), Val::new(vec![b'b'])],
            Deposit::Declared(deposit_class_types()[0].clone()),
            AsOf::Typed(engine.kernel().current_seq()),
        )
        .expect("a declared deposit at fresh positions (PUB-2.59)");
    let (ranged, _) = engine
        .linkstore(&World::visible_to(caller))
        .makelink(
            caller,
            &board.e1,
            SlotArg::Addrs(vec![board.e1.clone()]),
            // TWO positions wide, so the resolved span is not unit-depth.
            SlotArg::Resolve(vec![vspec(&board.other_target, 1, 2)]),
            SlotArg::Addrs(vec![t_edition()]),
        )
        .expect("a claim over a RANGE of the target's content deposits");

    let w = world(&engine);
    let rows = w.edition_claims(&board.other_target);
    assert_eq!(rows.len(), 1, "the ranged claim is a row of the target's class: {rows:?}");
    assert_eq!(rows[0].claim, ranged);
    assert_eq!(rows[0].home, board.e1);
    // The premise, stated where it can fail: this slot must DENOTE nothing,
    // or the two readings agree here and the test says nothing about either.
    assert!(
        rows[0].to.addrs().next().is_none(),
        "the fixture must deposit a `to` slot that denotes no address: {:?}",
        rows[0].to
    );
    assert!(!rows[0].to.is_empty(), "…while still covering the target's own subtree");
}

/// The caller's share of the COST paragraph's HITS term — the BREADTH —
/// pinned: the lookup ranges over `target`'s whole subtree and restricts
/// `target`'s LEVEL nowhere, so a NODE address — three components, the
/// genesis node — answers with every edition claim under it, across accounts
/// and documents alike. What bounds this read is the store's size and not the
/// request's.
#[test]
fn the_lookup_ranges_over_whatever_tier_the_caller_names() {
    let engine = mem_engine();
    let board = board(&engine);
    let on_doc = claim(&engine, &board.e1, &board.target, &t_edition());
    let on_version_member = claim(&engine, &board.e2, &board.version_member, &t_edition());
    let on_other = claim(&engine, &board.e1, &board.other_target, &t_edition());

    let w = world(&engine);
    // The account tier: every claim on any document A owns.
    let account =
        document_of(&board.target).and_then(|d| parent(&d)).expect("the target's account");
    // …in LINK-address order, so e1's two claims precede e2's one whatever
    // the documents they name.
    assert_eq!(
        w.edition_claims(&account),
        vec![
            row(&on_doc, &board.e1, &board.target, true),
            row(&on_other, &board.e1, &board.other_target, true),
            row(&on_version_member, &board.e2, &board.version_member, true),
        ],
        "an account address ranges over every document under it"
    );
    // …and the NODE tier answers the same set, from an address of three
    // components that names no document at all.
    assert_eq!(
        w.edition_claims(&node1()),
        w.edition_claims(&account),
        "the genesis node ranges over every account under it: the whole store"
    );
    assert!(document_of(&node1()).is_none(), "the node names no document, and is not refused");
}

/// …and the containment runs the OTHER way as well: the share of the COST
/// paragraph's HITS term that no caller chooses. A claim whose `to` names an
/// ANCESTOR of the target — its account, its node — overlaps the target's
/// subtree, so it is a row of the lookup for EVERY document beneath it, a
/// registered target among them, which is all M10's registration check
/// admits. One address-form deposit naming the genesis node is thereby a row
/// of every answer on the board. Pinned as REACH, the way the test above pins
/// the caller's own breadth; which of these rows PUB-8.46 means to answer is
/// PUB's to say.
#[test]
fn a_claim_naming_an_ancestor_of_the_target_is_a_row_of_its_lookup() {
    let engine = mem_engine();
    let board = board(&engine);
    let account =
        document_of(&board.target).and_then(|d| parent(&d)).expect("the target's account");
    let on_account = claim(&engine, &board.e1, &account, &t_edition());
    let on_node = claim(&engine, &board.e2, &node1(), &t_edition());

    let w = world(&engine);
    for target in [&board.target, &board.version_member, &board.other_target] {
        assert_eq!(
            w.edition_claims(target),
            vec![
                row(&on_account, &board.e1, &account, true),
                row(&on_node, &board.e2, &node1(), true),
            ],
            "{target}: the claims naming its account and its node are rows of its lookup"
        );
    }
}

/// THE CLASS DRIVES, counted — the cost paragraph's first term: the lookup
/// pays for the edition class and not for the links the target draws from
/// other hands. Two edition claims on the target sit beside a flood of
/// foreign-typed links TO the same target — fifty in one world, five hundred
/// in the other — and the lookup's heap is the same in both, where a lookup
/// that stabbed the `to` range first lifts every link of the flood and tests
/// its type. The answer is the same two rows in both worlds, and the control
/// — the same two constraints with the flood's type in the class's place —
/// grows with the flood, so the equality is the order's doing.
#[test]
fn the_lookup_pays_for_the_class_and_not_for_the_links_the_target_draws() {
    let board_with = |flood: u32| {
        let engine = mem_engine();
        let board = board(&engine);
        let c1 = claim(&engine, &board.e1, &board.target, &t_edition());
        let c2 = claim(&engine, &board.e2, &board.target, &t_edition_expanded());
        for _ in 0..flood {
            claim(&engine, &board.e1, &board.target, &t_foreign());
        }
        (engine, board, c1, c2)
    };
    let (fewer, more) = (board_with(50), board_with(500));
    for (engine, board, c1, c2) in [&fewer, &more] {
        assert_eq!(
            world(engine).edition_claims(&board.target),
            vec![row(c1, &board.e1, &board.target, true), row(c2, &board.e2, &board.target, true)],
            "the two claims, whatever the flood"
        );
    }
    let heap_of = |(engine, board, _, _): &(Engine, Board, Address, Address)| {
        let w = world(engine);
        settled_heap_bytes(|| w.edition_claims(&board.target).len()).1
    };
    assert_eq!(
        heap_of(&more),
        heap_of(&fewer),
        "the class drives: a link the target draws from another type costs the lookup nothing"
    );
    // The control: the same `to` range narrowed by the flood's own type pays
    // for the flood, whichever side drives.
    let flood_of = |(engine, board, _, _): &(Engine, Board, Address, Address)| {
        let w = world(engine);
        let to_range = Endset::from_spans([subtree_of(board.target.tumbler())]);
        let type_range = Endset::from_spans([subtree_of(t_foreign().tumbler())]);
        settled_heap_bytes(|| {
            w.links().match_links(&[(TYPE, &type_range), (TO, &to_range)], View::Audit).len()
        })
        .1
    };
    assert!(flood_of(&more) > flood_of(&fewer), "the control pays for the flood");
}

/// …and the ANSWER's size is the DEPOSITOR's, not the request's: a row
/// matched on one address carries its `to` endset AS DEPOSITED, so a claim
/// naming the target among many addresses hands the whole slot back to a
/// caller that asked after one. The cost paragraph's last term.
#[test]
fn a_row_carries_the_to_slot_as_deposited_however_wide() {
    let engine = mem_engine();
    let board = board(&engine);
    let caller = Caller::Principal(A);
    // A `to` slot naming the target and 63 never-minted addresses in the
    // edition's own subspace 3 — one address of the request, 64 of the
    // answer.
    let mut to: Vec<Address> = vec![board.target.clone()];
    to.extend((1..64u32).map(|n| element(&board.e1, 3, n)));
    let (wide, _) = engine
        .linkstore(&World::visible_to(caller))
        .makelink(
            caller,
            &board.e1,
            SlotArg::Addrs(vec![board.e1.clone()]),
            SlotArg::Addrs(to.clone()),
            SlotArg::Addrs(vec![t_edition()]),
        )
        .expect("a wide-slotted claim deposits through the open surface");

    let w = world(&engine);
    let rows = w.edition_claims(&board.target);
    assert_eq!(rows, vec![row_to(&wide, &board.e1, enc(to.iter()), true)], "{rows:?}");
    assert_eq!(
        rows[0].to.len(),
        64,
        "the row carries every span deposited, for a request that named one address"
    );
}
