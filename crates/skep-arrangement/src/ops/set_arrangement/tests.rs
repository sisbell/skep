//! The landing's in-crate claims — an edit carrying a head, a base and a
//! merge, its one change setting the draft's whole arrangement by identity,
//! as the wire's `set_arrangement` frame sends one — in a world assembled
//! from the four slices the op and its fixtures touch — M3 for the mints, M4 for the
//! bytes, M5 for the arrangement — a state built by the ops themselves
//! (`version`, `stage`, `insert`) over a seeded edition: the refusal order
//! the op states, each refusal writing nothing; the base's extent judged
//! against its own member's count, refused past it and recorded at it; a
//! head or a base naming a chain address no mint has made refused, and the
//! base recorded once a mint makes it; the landing's one commit — the
//! arrangement set, the base moved, the marker stamped — and the tell of a
//! moved head; a base absent moving nothing and a base without a merge
//! clearing the marker; the empty draft and the empty `ispans`; the fork
//! gate's two answers and the free-standing draft admitted with nothing
//! moved, its head asked its registration alone — an extent past the
//! count of another principal's draft admitted, a head no mint has made
//! refused — and told a moved head as any draft is; a merge taken out and
//! put back at its landing's position standing as the landing left it, an
//! earlier landing's and an inherited marker put back at theirs, and a
//! position naming no stamp of the draft's refused in its place with
//! nothing written; and a pair judged against a private chain, a world no
//! op builds, stopping a debug build before that chain's count is read.

use serde::{Deserialize, Serialize};
use skep_content::{stage_write, ContentStore, ContentStretch, ContentWrite, Val};
use skep_kernel::{Kernel, Seq};
use skep_namespace::{M3Rec, PrincipalId};

use std::sync::atomic::{AtomicU64, Ordering};

use skep_content::HasContent;
use skep_kernel::{TxnError, WorldState};
use skep_namespace::HasM3;

use super::*;
use crate::error::EditError as E;
use crate::ops::{AsOf, Change, Edit, Placed, Vstream, MAX_PLACED_ISPANS};
use crate::ownership::Caller;
use crate::ispan::Ispan;
use crate::shot::ShotIspan;
use crate::state::{DraftBase, M5State, Marker};
use crate::testutil::{a, ca, doc1, doc2, la, mem_kernel_of, n, nth_doc, pca, pdoc, rejected, ispan, seeded_m3, vca, vp};
use crate::Deposit;
use crate::HasM5;

/// The world the edit's in-crate suites run in: M3, M4 and M5, folded by
/// the real folds under the real kernel.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct LandWorld {
    pub(crate) m3: M3State,
    pub(crate) content: ContentStore,
    pub(crate) m5: M5State,
}

/// The world's records, each store's own.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) enum Rec {
    M3(M3Rec),
    Content(ContentWrite),
    Stretch(ContentStretch),
    M5(M5Rec),
}

/// How many records this thread's worlds have folded, and how many of
/// those rebuilt a content ispan-list.
///
/// The fold counts itself, so a test reads what M2 asked of it: a record
/// folded at its push and again at the seal counts twice. A thread's own,
/// since each test runs on one and the suites run side by side.
#[derive(Default)]
pub(crate) struct Folds {
    records: AtomicU64,
    lists: AtomicU64,
}

thread_local! {
    static FOLDS: Folds = Folds::default();
}

impl Folds {
    /// Returns this thread's counts since the last call, `(records, lists)`,
    /// and starts both again from nothing.
    pub(crate) fn take() -> (u64, u64) {
        FOLDS.with(|folds| (folds.records.swap(0, Ordering::Relaxed), folds.lists.swap(0, Ordering::Relaxed)))
    }
}

impl From<M3Rec> for Rec {
    fn from(r: M3Rec) -> Rec {
        Rec::M3(r)
    }
}
impl From<ContentWrite> for Rec {
    fn from(r: ContentWrite) -> Rec {
        Rec::Content(r)
    }
}
impl From<ContentStretch> for Rec {
    fn from(r: ContentStretch) -> Rec {
        Rec::Stretch(r)
    }
}
impl From<M5Rec> for Rec {
    fn from(r: M5Rec) -> Rec {
        Rec::M5(r)
    }
}

impl WorldState for LandWorld {
    type Record = Rec;
    fn apply(&self, at: Seq, r: &Rec) -> LandWorld {
        // Every record folded, and each that rebuilds a content ispan-list:
        // the six records of M5's that touch one.
        let rebuilds = matches!(
            r,
            Rec::M5(
                M5Rec::ContentPlace { .. }
                    | M5Rec::ShotPlace { .. }
                    | M5Rec::ContentRemove { .. }
                    | M5Rec::ContentReorder { .. }
                    | M5Rec::ContentEdit { .. }
                    | M5Rec::VersionSnapshot { .. }
            )
        );
        FOLDS.with(|folds| {
            folds.records.fetch_add(1, Ordering::Relaxed);
            folds.lists.fetch_add(u64::from(rebuilds), Ordering::Relaxed);
        });
        match r {
            Rec::M3(x) => LandWorld { m3: self.m3.apply_m3(at, x), ..self.clone() },
            Rec::Content(x) => LandWorld { content: self.content.apply_write(x), ..self.clone() },
            Rec::Stretch(x) => LandWorld { content: self.content.apply_stretch(x), ..self.clone() },
            Rec::M5(x) => LandWorld { m5: self.m5.apply_m5(at, x), ..self.clone() },
        }
    }
}
impl HasM3 for LandWorld {
    fn m3(&self) -> &M3State {
        &self.m3
    }
}
impl HasContent for LandWorld {
    fn content(&self) -> &ContentStore {
        &self.content
    }
}
impl HasM5 for LandWorld {
    fn m5(&self) -> &M5State {
        &self.m5
    }
}

pub(crate) const P1: Caller = Caller::Principal(PrincipalId(1));
const P2: Caller = Caller::Principal(PrincipalId(2));

/// The seeded world: the published edition `pdoc` holding `a b c` at its
/// first three addresses, and the private draft `doc1` holding `x y` at its
/// own — a plain draft, never staged, the board recording no base for it.
pub(crate) fn seeded() -> Kernel<LandWorld> {
    let mut content = ContentStore::default();
    for (k, byte) in [(1u32, b'a'), (2, b'b'), (3, b'c')] {
        let cw = stage_write(&content, pca(k), Val::new(&[byte][..])).expect("written once");
        content = content.apply_write(&cw);
    }
    for (k, byte) in [(1u32, b'x'), (2, b'y')] {
        let cw = stage_write(&content, ca(k), Val::new(&[byte][..])).expect("written once");
        content = content.apply_write(&cw);
    }
    let m5 = M5State::genesis()
        .apply_m5(Seq(0), &M5Rec::ContentPlace { doc: pdoc(), at: n(1), ispans: vec![ispan(&pca(1), 3)] })
        .apply_m5(Seq(0), &M5Rec::ContentPlace { doc: doc1(), at: n(1), ispans: vec![ispan(&ca(1), 2)] });
    mem_kernel_of(LandWorld { m3: seeded_m3(), content, m5 })
}

/// The edition's first member, minted by `version`, and the staging draft of
/// it: `(member, draft)`, the draft holding the member's `a b c` by identity
/// with the member as its recorded base at three. The draft is the account's
/// fourth document, the first its counter hands out here: the seeded world
/// holds its first three.
pub(crate) fn staged(k: &Kernel<LandWorld>) -> (Address, Address) {
    let vs = Vstream::new(k);
    let (member, _) = vs.version(PrincipalId(1), &pdoc(), None).expect("the edition's first member");
    assert_eq!(member, a(&[1, 0, 1, 0, nth_doc(3), 1]));
    let (draft, _) = vs.stage(PrincipalId(1), &member).expect("the staging draft");
    assert_eq!(draft, a(&[1, 0, 1, 0, nth_doc(4)]));
    (member, draft)
}

fn now(k: &Kernel<LandWorld>) -> AsOf {
    AsOf::Typed(k.current_seq())
}

fn pair(member: &Address, extent: u32) -> Base {
    Base { member: member.clone(), extent: n(extent) }
}

/// An ispan of the edition's own words, `width` positions from `pca(start)`.
fn of_edition(start: u32, width: u32) -> ShotIspan {
    ShotIspan { origin: pdoc(), ispan: ispan(&pca(start), width) }
}

/// A draft's whole arrangement and a landing's three terms: what a request
/// sets the draft to, said as the whole list.
struct Whole {
    ispans: Vec<ShotIspan>,
    head: Option<Base>,
    base: Option<Base>,
    merge: Option<SetMerge>,
}

fn request(
    ispans: Vec<ShotIspan>,
    head: Option<Base>,
    base: Option<Base>,
    merge: Option<Vec<Address>>,
) -> Whole {
    Whole { ispans, head, base, merge: merge.map(|sides| SetMerge { sides, at: None }) }
}

/// A request putting back the marker of `sides` stamped at `at`.
fn restore(ispans: Vec<ShotIspan>, head: Option<Base>, base: Option<Base>, sides: Vec<Address>, at: Seq) -> Whole {
    Whole { ispans, head, base, merge: Some(SetMerge { sides, at: Some(at) }) }
}

/// Sets `doc`'s whole arrangement to `whole`'s ispans by one edit of one
/// change over `[1, n_C]`, `n_C` the count `doc` holds as the call is made;
/// no change at all where the draft is empty and so is the list. Answers
/// the commit position and the tell.
fn set(
    k: &Kernel<LandWorld>,
    caller: Caller,
    doc: &Address,
    whole: &Whole,
    as_of: AsOf,
) -> Result<(Seq, Option<Address>), TxnError<E>> {
    let count = k.snapshot().world().m5().content_count(doc);
    let changes = if count == n(0) && whole.ispans.is_empty() {
        Vec::new()
    } else {
        vec![Change { at: vp(1, 1), width: count, placed: Placed::Ispans(whole.ispans.clone()) }]
    };
    let request = Edit { changes, head: whole.head.clone(), base: whole.base.clone(), merge: whole.merge.clone() };
    Vstream::new(k).edit(caller, doc, request, as_of).map(|edited| (edited.at, edited.head_moved))
}

fn ispans_of(k: &Kernel<LandWorld>, doc: &Address) -> Vec<Ispan> {
    k.snapshot().world().m5().content_ispans(doc).map(|ispan| ispan.to_ispan()).collect()
}

fn base_of(k: &Kernel<LandWorld>, doc: &Address) -> Option<DraftBase> {
    k.snapshot().world().m5().draft_base(doc).cloned()
}

/// THE REFUSAL ORDER, each refusal writing nothing: the destination's own
/// four, then the head's three, the fork gate, the base's four, then the
/// ispans — each pinned against the next by a request defective in both ways,
/// so a later verdict never speaks ahead of an earlier one, and a
/// free-standing draft's head asked its registration alone, ahead of the
/// base's four, so past it its ispans speak whatever its extent; a defective
/// ispan is refused past the staged removal with nothing of the transaction
/// kept.
#[test]
fn the_refusals_come_in_the_stated_order_and_each_writes_nothing() {
    let k = seeded();
    let (member, draft) = staged(&k);
    let vs = Vstream::new(&k);
    let fork = {
        let (fork, _) = vs.version(PrincipalId(2), &member, Some(false)).expect("a private fork of the member, the stranger's");
        fork
    };
    let before = k.current_seq();
    let good = || vec![of_edition(2, 2)];
    let bad_ispan = || vec![ShotIspan { origin: doc1(), ispan: ispan(&pca(9), 1) }];
    // A document no mint has made, and an address in the edition's chain
    // that no mint has made either.
    let ghost = a(&[1, 0, 1, 0, 71]);
    let unminted = a(&[1, 0, 1, 0, 65, 9]);
    let unchanged = |what: &str| {
        assert_eq!(k.current_seq(), before, "{what}: a refusal commits nothing");
        assert_eq!(ispans_of(&k, &draft), vec![ispan(&pca(1), 3)], "{what}: the draft's arrangement stands");
        assert_eq!(base_of(&k, &draft), Some(DraftBase { base: member.clone(), extent: n(3), source: member.clone(), merge: None, stamped: vec![] }), "{what}: the record stands");
        assert_eq!(ispans_of(&k, &doc1()), vec![ispan(&ca(1), 2)], "{what}: the plain draft stands");
        assert_eq!(ispans_of(&k, &fork), vec![ispan(&pca(1), 3)], "{what}: the fork stands");
    };
    // Registration, then ω, then publication — with a bad ispan behind each.
    assert!(matches!(
        rejected(set(&k, P1, &a(&[1, 0, 1, 0, 71]), &request(bad_ispan(), None, None, None), now(&k))),
        E::DocNotRegistered
    ));
    assert!(matches!(
        rejected(set(&k, P2, &draft, &request(bad_ispan(), None, None, None), now(&k))),
        E::NotOwner(d) if d == draft
    ));
    assert!(matches!(
        rejected(set(&k, P1, &pdoc(), &request(bad_ispan(), None, None, None), now(&k))),
        E::PublishedTarget
    ));
    // The typed state, ahead of the head's checks and the ispans: typed
    // against the state before the stage, with a head off the chain.
    assert!(matches!(
        rejected(set(&k, P1, &draft, &request(bad_ispan(), Some(pair(&doc1(), 1)), None, None), AsOf::Typed(Seq(0)))),
        E::ArrangementMoved { as_of: Seq(0), current } if current > Seq(0)
    ));
    unchanged("the destination's four");
    // The head: naming no registered document, ahead of its chain and its
    // extent; off the chain the recorded base lies in, ahead of its extent;
    // its extent past the head's count, ahead of the fork gate and of a base
    // off the chain.
    assert!(matches!(
        rejected(set(&k, P1, &draft, &request(bad_ispan(), Some(pair(&ghost, 99)), None, None), now(&k))),
        E::SourceNotRegistered { .. }
    ));
    assert!(matches!(
        rejected(set(&k, P1, &draft, &request(bad_ispan(), Some(pair(&doc1(), 99)), None, None), now(&k))),
        E::BaseNotInChain
    ));
    assert!(matches!(
        rejected(set(&k, P1, &draft, &request(bad_ispan(), Some(pair(&member, 4)), Some(pair(&doc1(), 1)), None), now(&k))),
        E::BaseExtentTooLarge
    ));
    // The fork gate: the fork's source is the member, the head the trunk —
    // in the chain, under its count, not the source — ahead of the base's
    // and the ispans' verdicts.
    assert!(matches!(
        rejected(set(&k, P2, &fork, &request(bad_ispan(), Some(pair(&pdoc(), 3)), Some(pair(&pdoc(), 3)), None), now(&k))),
        E::ForkBaseMoved(source) if source == member
    ));
    assert!(matches!(
        rejected(set(&k, P2, &fork, &request(bad_ispan(), Some(pair(&pdoc(), 99)), None, None), now(&k))),
        E::BaseExtentTooLarge
    ), "the extent ahead of the gate");
    // A head in the fork's chain that no mint has made: its registration
    // ahead of the gate, which would name the source.
    assert!(matches!(
        rejected(set(&k, P2, &fork, &request(bad_ispan(), Some(pair(&unminted, 0)), None, None), now(&k))),
        E::SourceNotRegistered { .. }
    ), "the registration ahead of the gate");
    // A free-standing draft's head: its registration asked alone — naming
    // an address no mint has made, refused ahead of the ispans, and naming no
    // registered document beside a base to record, ahead of the base's
    // four — and, registered, its extent past the member's count unjudged,
    // so the bad ispan is the verdict.
    assert!(matches!(
        rejected(set(&k, P1, &doc1(), &request(bad_ispan(), Some(pair(&unminted, 0)), None, None), now(&k))),
        E::SourceNotRegistered { .. }
    ), "a free-standing draft's head asked its registration");
    assert!(matches!(
        rejected(set(&k, P1, &doc1(), &request(bad_ispan(), Some(pair(&ghost, 99)), Some(pair(&member, 3)), None), now(&k))),
        E::SourceNotRegistered { .. }
    ), "the head's registration ahead of nothing to record");
    assert!(matches!(
        rejected(set(&k, P1, &doc1(), &request(bad_ispan(), Some(pair(&member, 99)), None, None), now(&k))),
        E::BadIspan { .. }
    ), "nothing of a free-standing draft's head judged past its registration");
    unchanged("the head's three");
    // The base to record: none recorded, ahead of its extent and of its
    // registration; naming no registered document, ahead of its chain, its
    // extent and the ispans; off the chain, ahead of its extent — `doc1` holds
    // two; its extent past its member's count, the head passing, ahead of
    // the ispans.
    assert!(matches!(
        rejected(set(&k, P1, &doc1(), &request(bad_ispan(), Some(pair(&member, 3)), Some(pair(&member, 99)), None), now(&k))),
        E::NoBaseToRecord
    ));
    assert!(matches!(
        rejected(set(&k, P1, &doc1(), &request(bad_ispan(), None, Some(pair(&ghost, 99)), None), now(&k))),
        E::NoBaseToRecord
    ), "nothing to record, ahead of the registration");
    assert!(matches!(
        rejected(set(&k, P1, &draft, &request(bad_ispan(), None, Some(pair(&ghost, 99)), None), now(&k))),
        E::SourceNotRegistered { .. }
    ));
    assert!(matches!(
        rejected(set(&k, P1, &draft, &request(bad_ispan(), None, Some(pair(&unminted, 0)), None), now(&k))),
        E::SourceNotRegistered { .. }
    ), "a base in the chain that no mint has made, ahead of the ispans");
    assert!(matches!(
        rejected(set(&k, P1, &draft, &request(bad_ispan(), None, Some(pair(&doc1(), 99)), None), now(&k))),
        E::BaseNotInChain
    ));
    assert!(matches!(
        rejected(set(&k, P1, &draft, &request(bad_ispan(), Some(pair(&member, 3)), Some(pair(&member, 4)), Some(vec![])), now(&k))),
        E::BaseExtentTooLarge
    ));
    unchanged("the base's four");
    // The ispans, as REINSTATE judges them — each refused past the removal
    // the body staged first, the transaction discarded whole.
    assert!(matches!(
        rejected(set(&k, P1, &draft, &request(bad_ispan(), None, None, None), now(&k))),
        E::BadIspan { .. }
    ));
    assert!(matches!(
        rejected(set(&k, P1, &draft, &request(vec![ShotIspan { origin: ghost.clone(), ispan: ispan(&a(&[1, 0, 1, 0, 71, 0, 1, 1]), 1) }], None, None, None), now(&k))),
        E::SourceNotRegistered { .. }
    ));
    assert!(matches!(
        rejected(set(&k, P1, &draft, &request(vec![of_edition(3, 2)], None, None, None), now(&k))),
        E::DanglingSource { .. }
    ), "every address probed: the fourth holds nothing");
    let same: Vec<ShotIspan> = std::iter::repeat_with(|| of_edition(1, 1)).take(MAX_PLACED_ISPANS + 1).collect();
    assert!(matches!(
        rejected(set(&k, P1, &draft, &request(same, None, None, None), now(&k))),
        E::TooManyIspans
    ));
    unchanged("the ispans' four");
    // The control: the same draft takes a sound request.
    set(&k, P1, &draft, &request(good(), None, None, None), now(&k)).expect("a sound request lands");
    assert_eq!(ispans_of(&k, &draft), vec![ispan(&pca(2), 2)]);
}

/// THE BASE IS JUDGED AS THE HEAD IS (the owner's ruling N4): a base to
/// record whose extent passes its member's count is refused
/// `BaseExtentTooLarge` with nothing written — beside a head that passes,
/// the landing's shape, and alone, the undo's — judged against the base
/// member's count and never the draft's, which holds one more; an extent
/// AT the count records, the marker beside it.
#[test]
fn a_base_extent_past_its_members_count_is_refused_and_one_at_the_count_records() {
    let k = seeded();
    let (member, draft) = staged(&k);
    let vs = Vstream::new(&k);
    vs.insert(P1, &draft, vp(1, 4), vec![Val::new(&b"z"[..])], Deposit::Undeclared, now(&k)).expect("the draft's own word");
    assert_eq!(k.snapshot().world().m5().content_count(&draft), n(4), "the draft one past its base");
    let before = k.current_seq();
    let recorded = Some(DraftBase { base: member.clone(), extent: n(3), source: member.clone(), merge: None, stamped: vec![] });
    assert!(matches!(
        rejected(set(&k, P1, &draft, &request(vec![of_edition(2, 2)], Some(pair(&member, 3)), Some(pair(&member, 4)), Some(vec![vca(1)])), now(&k))),
        E::BaseExtentTooLarge
    ), "the landing's shape: the head at its count, the base past it");
    assert!(matches!(
        rejected(set(&k, P1, &draft, &request(vec![of_edition(1, 3)], None, Some(pair(&member, 4)), None), now(&k))),
        E::BaseExtentTooLarge
    ), "the undo's shape: the base alone, past its count");
    assert_eq!(k.current_seq(), before, "a refusal commits nothing");
    assert_eq!(base_of(&k, &draft), recorded, "the record stands");
    assert_eq!(k.snapshot().world().m5().content_count(&draft), n(4), "the arrangement stands");
    let (at, _) = set(&k, P1, &draft, &request(vec![of_edition(2, 2)], Some(pair(&member, 3)), Some(pair(&member, 3)), Some(vec![vca(1)])), now(&k))
        .expect("an extent at the count");
    assert_eq!(
        base_of(&k, &draft),
        Some(DraftBase {
            base: member.clone(),
            extent: n(3),
            source: member.clone(),
            merge: Some(Marker { sides: vec![vca(1)], head: member.clone(), head_copied: n(3), at }),
            stamped: vec![Marker { sides: vec![vca(1)], head: member.clone(), head_copied: n(3), at }],
        }),
        "recorded at the count, the marker beside it"
    );
}

/// A HEAD OR A BASE NAMING NO MEMBER (PUB-6.37): an address of the draft's
/// chain that no mint has made — the trunk's next member, or a daughter of
/// the base — lies in the chain by its address and passes an extent of
/// zero, `content_count` answering zero for an address nothing arranges,
/// yet is refused `SourceNotRegistered` as the head beside a base that
/// passes and as the base to record, with nothing written; once `version`
/// mints the trunk's next member, the same base frame records it — the
/// reorder that refusal tells.
#[test]
fn a_head_or_base_naming_no_member_is_refused_and_one_minted_since_records() {
    let k = seeded();
    let (member, draft) = staged(&k);
    let vs = Vstream::new(&k);
    let next = a(&[1, 0, 1, 0, 65, 2]);
    let daughter = a(&[1, 0, 1, 0, nth_doc(3), 1, 1]);
    let recorded = Some(DraftBase { base: member.clone(), extent: n(3), source: member.clone(), merge: None, stamped: vec![] });
    let before = k.current_seq();
    for unminted in [&next, &daughter] {
        assert!(!k.snapshot().world().m3().is_registered_document(unminted), "{unminted:?}: no mint has made it");
        assert_eq!(trunk_of(unminted), pdoc(), "{unminted:?}: in the chain by its address");
        assert!(matches!(
            rejected(set(&k, P1, &draft, &request(vec![of_edition(2, 2)], Some(pair(unminted, 0)), Some(pair(&member, 3)), Some(vec![])), now(&k))),
            E::SourceNotRegistered { .. }
        ), "{unminted:?} as the head, the base passing");
        assert!(matches!(
            rejected(set(&k, P1, &draft, &request(vec![of_edition(2, 2)], None, Some(pair(unminted, 0)), None), now(&k))),
            E::SourceNotRegistered { .. }
        ), "{unminted:?} as the base to record");
    }
    assert_eq!(k.current_seq(), before, "a refusal commits nothing");
    assert_eq!(base_of(&k, &draft), recorded, "the record stands");
    assert_eq!(ispans_of(&k, &draft), vec![ispan(&pca(1), 3)], "the arrangement stands");
    // The trunk's next member minted: the same base frame records it.
    let (second, _) = vs.version(PrincipalId(1), &pdoc(), None).expect("the second member");
    assert_eq!(second, next);
    set(&k, P1, &draft, &request(vec![of_edition(2, 2)], None, Some(pair(&next, 0)), None), now(&k))
        .expect("the member a mint has made since");
    assert_eq!(
        base_of(&k, &draft),
        Some(DraftBase { base: next, extent: n(0), source: member, merge: None, stamped: vec![] }),
        "the base recorded, the source kept"
    );
}

/// THE LANDING IS ONE COMMIT: the whole arrangement set by identity, the
/// base moved to the head told and the marker stamped with the commit's own
/// position — and THE TELL: a version published since the compose refuses
/// nothing, the base is recorded on the head used, and the answer names the
/// trunk's current head; a head that is the trunk's answers none.
#[test]
fn a_landing_sets_the_arrangement_moves_the_base_marks_the_merge_and_tells_a_moved_head() {
    let k = seeded();
    let (member, draft) = staged(&k);
    let vs = Vstream::new(&k);
    vs.insert(P1, &draft, vp(1, 4), vec![Val::new(&b"z"[..])], Deposit::Undeclared, now(&k)).expect("the draft's own word");
    assert_eq!(k.snapshot().world().m5().content_count(&draft), n(4));
    let before = k.current_seq();
    let (at, head_moved) = set(
            &k,
            P1,
            &draft,
            &request(vec![of_edition(2, 2)], Some(pair(&member, 3)), Some(pair(&member, 3)), Some(vec![vca(1)])),
            now(&k),
        )
        .expect("the landing");
    assert_eq!(head_moved, None, "the head used is the trunk's head");
    assert_eq!(at, k.current_seq(), "one commit, the ack's position");
    assert!(at > before);
    assert_eq!(ispans_of(&k, &draft), vec![ispan(&pca(2), 2)], "the whole arrangement, by identity");
    // The three records — the removal, the placement, the base record —
    // fold at the one commit's position: the arranged-at entry and the
    // marker's position are the ack's.
    assert_eq!(k.snapshot().world().m5().arranged_at(&draft), Some(at), "the typed state moves to the landing");
    assert_eq!(
        base_of(&k, &draft),
        Some(DraftBase {
            base: member.clone(),
            extent: n(3),
            source: member.clone(),
            merge: Some(Marker { sides: vec![vca(1)], head: member.clone(), head_copied: n(3), at }),
            stamped: vec![Marker { sides: vec![vca(1)], head: member.clone(), head_copied: n(3), at }],
        }),
        "the base as told, the source kept, the marker stamped at the commit"
    );
    // The removed word's bytes stand in the store (NonDestruction).
    assert!(k.snapshot().world().m5().deletions(&draft).iter().next().is_some(), "the draft's own word is a deletion, its bytes kept");
    // A second member stands: the trunk moved past the head the merge was
    // composed on. The landing lands and tells.
    let (second, _) = vs.version(PrincipalId(1), &pdoc(), None).expect("the second member");
    assert_eq!(second, a(&[1, 0, 1, 0, nth_doc(3), 2]));
    let (at2, head_moved) = set(&k, P1, &draft, &request(vec![of_edition(1, 3)], Some(pair(&member, 3)), Some(pair(&member, 3)), Some(vec![])), now(&k))
        .expect("land and tell");
    assert_eq!(head_moved, Some(second.clone()), "the trunk's current head, told");
    assert_eq!(
        base_of(&k, &draft).and_then(|b| b.merge),
        Some(Marker { sides: vec![], head: member.clone(), head_copied: n(3), at: at2 }),
        "recorded on the head used, the sides empty for the draft-side shape"
    );
    assert_eq!(base_of(&k, &draft).map(|b| b.base), Some(member.clone()));
    // Composed on the trunk's head: nothing to tell.
    let (_, head_moved) = set(&k, P1, &draft, &request(vec![of_edition(1, 3)], Some(pair(&second, 3)), Some(pair(&second, 3)), Some(vec![])), now(&k))
        .expect("on the head");
    assert_eq!(head_moved, None);
    assert_eq!(base_of(&k, &draft).map(|b| b.base), Some(second));
}

/// THE MARKER TRAVELS WITH THE BASE (the owner's ruling N3): where the
/// request names no base, nothing of the record moves — a plain
/// re-arrangement of a marked draft keeps base and marker, and a head with
/// a merge but no base records nothing; where it names a base and no
/// merge, the base moves and the marker is cleared — the undo's shape.
#[test]
fn a_base_absent_moves_nothing_and_a_base_without_a_merge_clears_the_marker() {
    let k = seeded();
    let (member, draft) = staged(&k);
    let (landed_at, _) = set(&k, P1, &draft, &request(vec![of_edition(2, 2)], Some(pair(&member, 3)), Some(pair(&member, 3)), Some(vec![vca(1)])), now(&k))
        .expect("the landing");
    let marked = base_of(&k, &draft);
    assert!(marked.as_ref().is_some_and(|b| b.merge.as_ref().is_some_and(|m| m.at == landed_at)));
    // A plain re-arrangement: the arrangement moves, the record does not.
    set(&k, P1, &draft, &request(vec![of_edition(1, 1)], None, None, None), now(&k)).expect("a plain re-arrangement");
    assert_eq!(ispans_of(&k, &draft), vec![ispan(&pca(1), 1)]);
    assert_eq!(base_of(&k, &draft), marked, "base and marker stand");
    // A head and a merge with no base: admitted, nothing recorded.
    set(&k, P1, &draft, &request(vec![of_edition(3, 1)], Some(pair(&member, 3)), None, Some(vec![])), now(&k)).expect("a head told, no base to record");
    assert_eq!(base_of(&k, &draft), marked, "the marker stands as it was: nothing moved");
    // The undo's shape: the old base, no merge — the marker cleared.
    let (undone_at, _) = set(&k, P1, &draft, &request(vec![of_edition(1, 3)], None, Some(pair(&member, 3)), None), now(&k))
        .expect("the undo");
    assert_eq!(
        base_of(&k, &draft),
        Some(DraftBase {
            base: member.clone(),
            extent: n(3),
            source: member.clone(),
            merge: None,
            stamped: vec![Marker { sides: vec![vca(1)], head: member.clone(), head_copied: n(3), at: landed_at }],
        }),
        "the base as told, the marker cleared, its stamp kept"
    );
    assert_eq!(k.snapshot().world().m5().arranged_at(&draft), Some(undone_at));
    assert_eq!(ispans_of(&k, &draft), vec![ispan(&pca(1), 3)]);
}

/// THE EMPTY COUNT AND THE EMPTY `ispans`: a draft arranging nothing takes a
/// placement with no removal staged; an empty `ispans` sets an empty
/// arrangement, admitted — the draft emptied, its typed state moved.
#[test]
fn an_empty_draft_takes_a_placement_and_an_empty_ispans_empties_the_draft() {
    let k = seeded();
    assert_eq!(k.snapshot().world().m5().content_count(&doc2()), n(0));
    let (at, head_moved) = set(&k, P1, &doc2(), &request(vec![of_edition(1, 2)], None, None, None), now(&k)).expect("into the empty draft");
    assert_eq!(head_moved, None);
    assert_eq!(ispans_of(&k, &doc2()), vec![ispan(&pca(1), 2)]);
    assert_eq!(k.snapshot().world().m5().arranged_at(&doc2()), Some(at));
    let (emptied_at, _) = set(&k, P1, &doc2(), &request(vec![], None, None, None), now(&k)).expect("the empty arrangement is admitted");
    assert_eq!(k.snapshot().world().m5().content_count(&doc2()), n(0));
    assert!(ispans_of(&k, &doc2()).is_empty());
    assert_eq!(k.snapshot().world().m5().arranged_at(&doc2()), Some(emptied_at), "the removal moved the typed state");
    assert!(emptied_at > at);
    // Typed against the state before the emptying: refused, nothing wiped.
    assert!(matches!(
        rejected(set(&k, P1, &doc2(), &request(vec![of_edition(3, 1)], None, None, None), AsOf::Typed(at))),
        E::ArrangementMoved { as_of, current } if as_of == at && current == emptied_at
    ));
    assert!(ispans_of(&k, &doc2()).is_empty());
}

/// THE FORK GATE'S TWO ANSWERS AND THE FREE-STANDING DRAFT (the owner's
/// ruling N4, its precision P5): a fork whose source IS the head named is
/// admitted, gaining no base and no marker; a document with neither a
/// recorded base nor a published source — a plain draft, an alternative of
/// one — is admitted with nothing moved and its head asked its
/// registration alone: an extent past the count of another principal's
/// draft admitted, so the answer tells nothing of that draft's size
/// (PUB-1.13), and a head naming no registered document refused
/// `SourceNotRegistered` with nothing written (PUB-6.37), a document's
/// existence being visible (PUB-1.14). The tell is answered there as on
/// any draft: a head the trunk has moved past is told the trunk's head.
#[test]
fn a_fork_is_admitted_where_its_source_is_the_head_and_a_free_standing_draft_gains_nothing() {
    let k = seeded();
    let (member, _) = staged(&k);
    let vs = Vstream::new(&k);
    let (fork, _) = vs.version(PrincipalId(2), &member, Some(false)).expect("the stranger's private fork");
    assert_eq!(k.snapshot().world().m5().fork_source(&fork), Some(&member));
    assert_eq!(base_of(&k, &fork), None);
    let (at, head_moved) = set(&k, P2, &fork, &request(vec![of_edition(3, 1)], Some(pair(&member, 3)), None, Some(vec![vca(1)])), now(&k))
        .expect("the source is the head: admitted");
    assert_eq!(head_moved, None);
    assert_eq!(ispans_of(&k, &fork), vec![ispan(&pca(3), 1)]);
    assert_eq!(base_of(&k, &fork), None, "no base, no marker");
    assert_eq!(k.snapshot().world().m5().fork_source(&fork), Some(&member), "the source stands, true");
    assert_eq!(k.snapshot().world().m5().arranged_at(&fork), Some(at));
    // The plain draft: no base, no source — the head registered, admitted,
    // and the trunk's head, so nothing told.
    let (_, head_moved) = set(&k, P1, &doc1(), &request(vec![of_edition(1, 1)], Some(pair(&member, 3)), None, Some(vec![])), now(&k))
        .expect("free-standing: admitted");
    assert_eq!(head_moved, None, "the head named is the trunk's");
    assert_eq!(ispans_of(&k, &doc1()), vec![ispan(&pca(1), 1)]);
    assert_eq!(base_of(&k, &doc1()), None);
    // The stranger's private fork, holding one, named as the head at 99:
    // registered, and nothing else of it is read — its count would answer
    // the fork's size.
    assert_eq!(k.snapshot().world().m5().content_count(&fork), n(1), "the fork holds one");
    set(&k, P1, &doc1(), &request(vec![of_edition(2, 2)], Some(pair(&fork, 99)), None, None), now(&k))
        .expect("free-standing: another's draft past its count, unread");
    assert_eq!(ispans_of(&k, &doc1()), vec![ispan(&pca(2), 2)]);
    assert_eq!(base_of(&k, &doc1()), None);
    // A head naming no registered document is refused there by its
    // registration, nothing written: an address of the edition's chain no
    // mint has made, past the zero its count answers, and a document no
    // mint has made.
    let before = k.current_seq();
    for unminted in [a(&[1, 0, 1, 0, 65, 9]), a(&[1, 0, 1, 0, 71])] {
        assert!(matches!(
            rejected(set(&k, P1, &doc1(), &request(vec![of_edition(2, 1)], Some(pair(&unminted, 5)), None, None), now(&k))),
            E::SourceNotRegistered { .. }
        ), "{unminted:?}: free-standing, refused by its registration");
    }
    assert_eq!(k.current_seq(), before, "a refusal commits nothing");
    assert_eq!(ispans_of(&k, &doc1()), vec![ispan(&pca(2), 2)], "the arrangement stands");
    assert_eq!(base_of(&k, &doc1()), None);
    // The tell, as on any draft: with the trunk's second member minted, a
    // head of the first is told the second, and a head of the second tells
    // nothing; neither is recorded.
    let (second, _) = vs.version(PrincipalId(1), &pdoc(), None).expect("the second member");
    assert_eq!(second, a(&[1, 0, 1, 0, nth_doc(3), 2]));
    let (_, head_moved) = set(&k, P1, &doc1(), &request(vec![of_edition(1, 3)], Some(pair(&member, 3)), None, None), now(&k))
        .expect("free-standing: a head the trunk has moved past");
    assert_eq!(head_moved, Some(second.clone()), "the trunk's current head, told");
    let (_, head_moved) = set(&k, P1, &doc1(), &request(vec![of_edition(1, 3)], Some(pair(&second, 3)), None, None), now(&k))
        .expect("free-standing: the trunk's head");
    assert_eq!(head_moved, None, "the head named is the trunk's");
    assert_eq!(ispans_of(&k, &doc1()), vec![ispan(&pca(1), 3)]);
    assert_eq!(base_of(&k, &doc1()), None, "nothing recorded of either head");
    // An alternative of the plain draft: its source a draft, so no fork —
    // its head asked its registration alone, and nothing moves.
    let (alternative, _) = vs.stage(PrincipalId(1), &doc1()).expect("an alternative of the plain draft");
    assert_eq!(k.snapshot().world().m5().fork_source(&alternative), Some(&doc1()));
    set(&k, P1, &alternative, &request(vec![ShotIspan { origin: doc1(), ispan: ispan(&ca(2), 1) }], Some(pair(&member, 3)), None, None), now(&k))
        .expect("free-standing: admitted");
    assert_eq!(ispans_of(&k, &alternative), vec![ispan(&ca(2), 1)]);
    assert_eq!(base_of(&k, &alternative), None);
    // A link-subspace start is a bad ispan here as everywhere.
    assert!(matches!(
        rejected(set(&k, P1, &alternative, &request(vec![ShotIspan { origin: doc1(), ispan: ispan(&la(1), 1) }], None, None, None), now(&k))),
        E::BadIspan { .. }
    ));
}

/// A PAIR IS JUDGED AGAINST A PUBLISHED CHAIN ALONE (PUB-1.13): a world no
/// op builds — a draft whose recorded base is the private draft `doc1` —
/// breaks `judge_pair`'s precondition, and a debug build stops before the
/// private draft's count is read.
#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "a pair is judged against a published chain alone")]
fn a_pair_judged_against_a_private_chain_is_the_stores_bug_and_stops() {
    let world = seeded().snapshot().world().clone();
    let m5 = world.m5.apply_m5(Seq(0), &M5Rec::DraftBase { draft: doc2(), base: doc1(), extent: n(2), source: doc1(), merge: None });
    let k = mem_kernel_of(LandWorld { m5, ..world });
    let _ = set(&k, P1, &doc2(), &request(vec![], None, Some(pair(&doc1(), 1)), None), now(&k));
}

/// A merge taken out is put back as the landing left it (skep #870).
///
/// A landing, the merge taken out — the base re-sent, no merge — and the
/// merge put back naming the landing's
/// position leave the record exactly as the landing left it, the marker's
/// `at` the landing's and the stamps one; the typed state moves to the
/// restore, as at any `set_arrangement`; the same restore again is
/// admitted, moving nothing of the record.
#[test]
fn a_merge_taken_out_is_put_back_as_the_landing_left_it_and_a_repeat_moves_nothing() {
    let k = seeded();
    let (member, draft) = staged(&k);
    let words = || vec![of_edition(2, 2)];
    let (landed_at, _) = set(&k, P1, &draft, &request(words(), Some(pair(&member, 3)), Some(pair(&member, 3)), Some(vec![vca(1)])), now(&k))
        .expect("the landing");
    let landed = base_of(&k, &draft);
    let marker = Marker { sides: vec![vca(1)], head: member.clone(), head_copied: n(3), at: landed_at };
    assert_eq!(
        landed,
        Some(DraftBase { base: member.clone(), extent: n(3), source: member.clone(), merge: Some(marker.clone()), stamped: vec![marker] })
    );
    set(&k, P1, &draft, &request(words(), None, Some(pair(&member, 3)), None), now(&k)).expect("the merge taken out");
    assert_eq!(base_of(&k, &draft).and_then(|b| b.merge), None, "the marker cleared");
    let put_back = restore(words(), Some(pair(&member, 3)), Some(pair(&member, 3)), vec![vca(1)], landed_at);
    let (restored_at, head_moved) = set(&k, P1, &draft, &put_back, now(&k)).expect("the merge put back");
    assert_eq!(head_moved, None);
    assert_eq!(base_of(&k, &draft), landed, "the marker, its position and the stamps as the landing left them");
    assert_eq!(ispans_of(&k, &draft), vec![ispan(&pca(2), 2)], "the words as sent");
    assert_eq!(k.snapshot().world().m5().arranged_at(&draft), Some(restored_at), "the typed state moves to the restore");
    set(&k, P1, &draft, &put_back, now(&k)).expect("put back again");
    assert_eq!(base_of(&k, &draft), landed, "a marker already standing is put back as itself");
}

/// A position naming no stamp of the draft's is refused (skep #870).
///
/// It is refused `MarkerNotRestorable` with nothing written: the
/// withdrawal's own
/// position, the landing's with other sides or another head extent, the
/// draft's own mint where it inherited no marker, another draft's stamp,
/// and a merge naming a position beside no base or no head. The refusal
/// stands after the base's four — a free-standing draft's base answers
/// `NoBaseToRecord`, a base past its count `BaseExtentTooLarge` — and
/// ahead of the ispans: an unstamped position beside a bad ispan answers it,
/// a stamped one beside a bad ispan answers `BadIspan`.
#[test]
fn a_position_naming_no_stamp_of_the_drafts_is_refused_in_its_place_and_writes_nothing() {
    let k = seeded();
    let (member, draft) = staged(&k);
    let minted_at = k.snapshot().world().m5().arranged_at(&draft).expect("the stage's commit");
    let vs = Vstream::new(&k);
    let (other, _) = vs.stage(PrincipalId(1), &member).expect("a second staging draft");
    let words = || vec![of_edition(2, 2)];
    let landing = request(words(), Some(pair(&member, 3)), Some(pair(&member, 3)), Some(vec![vca(1)]));
    let (landed_at, _) = set(&k, P1, &draft, &landing, now(&k)).expect("the landing");
    let (other_at, _) = set(&k, P1, &other, &landing, now(&k)).expect("the other draft's landing");
    let (withdrawn_at, _) =
        set(&k, P1, &draft, &request(words(), None, Some(pair(&member, 3)), None), now(&k)).expect("the withdrawal");
    let put_back = |ispans: Vec<ShotIspan>, sides: Vec<Address>, extent: u32, at: Seq| {
        restore(ispans, Some(pair(&member, extent)), Some(pair(&member, 3)), sides, at)
    };
    let before = k.current_seq();
    let recorded = base_of(&k, &draft);
    for (what, frame) in [
        ("the withdrawal's position", put_back(words(), vec![vca(1)], 3, withdrawn_at)),
        ("other sides", put_back(words(), vec![vca(2)], 3, landed_at)),
        ("another head extent", put_back(words(), vec![vca(1)], 2, landed_at)),
        ("the draft's own mint, no marker inherited", put_back(words(), vec![vca(1)], 3, minted_at)),
        ("another draft's stamp", put_back(words(), vec![vca(1)], 3, other_at)),
        ("no base", Whole { base: None, ..put_back(words(), vec![vca(1)], 3, landed_at) }),
        ("no head", Whole { head: None, ..put_back(words(), vec![vca(1)], 3, landed_at) }),
    ] {
        assert_eq!(rejected(set(&k, P1, &draft, &frame, now(&k))), E::MarkerNotRestorable, "{what}");
    }
    // In its place: after the base's four, ahead of the ispans'.
    let bad_ispan = || vec![ShotIspan { origin: doc1(), ispan: ispan(&pca(9), 1) }];
    assert_eq!(
        rejected(set(&k, P1, &doc1(), &put_back(bad_ispan(), vec![vca(1)], 3, landed_at), now(&k))),
        E::NoBaseToRecord,
        "a free-standing draft records no base, ahead of the stamps"
    );
    assert_eq!(
        rejected(set(&k, P1, &draft, &restore(bad_ispan(), Some(pair(&member, 3)), Some(pair(&member, 4)), vec![vca(1)], landed_at), now(&k))),
        E::BaseExtentTooLarge,
        "the base's extent ahead of the stamps"
    );
    assert_eq!(
        rejected(set(&k, P1, &draft, &put_back(bad_ispan(), vec![vca(1)], 3, withdrawn_at), now(&k))),
        E::MarkerNotRestorable,
        "an unstamped position ahead of the ispans"
    );
    assert_eq!(
        rejected(set(&k, P1, &draft, &put_back(bad_ispan(), vec![vca(1)], 3, landed_at), now(&k))),
        E::BadIspan { change: 0 },
        "a stamped position, then the ispans"
    );
    assert_eq!(k.current_seq(), before, "a refusal commits nothing");
    assert_eq!(base_of(&k, &draft), recorded, "the record stands");
    assert_eq!(ispans_of(&k, &draft), vec![ispan(&pca(2), 2)], "the arrangement stands");
}

/// An earlier landing and an inherited marker are put back (skep #870).
///
/// The same merge landed twice leaves two stamps, and the first is put
/// back over the
/// second; an alternative of the draft inherits the standing marker
/// stamped at its own mint, its stamps that one alone — the source's
/// refused there — and, taken out, it is put back at the alternative's
/// mint as the stage left it.
#[test]
fn an_earlier_landing_and_an_inherited_marker_are_each_put_back_at_their_own_positions() {
    let k = seeded();
    let (member, draft) = staged(&k);
    let vs = Vstream::new(&k);
    let words = || vec![of_edition(2, 2)];
    let landing = request(words(), Some(pair(&member, 3)), Some(pair(&member, 3)), Some(vec![vca(1)]));
    let (first, _) = set(&k, P1, &draft, &landing, now(&k)).expect("the first landing");
    let (second, _) = set(&k, P1, &draft, &landing, now(&k)).expect("the same merge landed again");
    let marker = |at| Marker { sides: vec![vca(1)], head: member.clone(), head_copied: n(3), at };
    assert_eq!(base_of(&k, &draft).map(|b| b.stamped), Some(vec![marker(first), marker(second)]), "two stamps, in order");
    let put_back = |at| restore(words(), Some(pair(&member, 3)), Some(pair(&member, 3)), vec![vca(1)], at);
    set(&k, P1, &draft, &put_back(first), now(&k)).expect("the first put back over the second");
    assert_eq!(base_of(&k, &draft).and_then(|b| b.merge), Some(marker(first)));
    let (alternative, minted_at) = vs.stage(PrincipalId(1), &draft).expect("an alternative of the marked draft");
    let stood = Some(DraftBase {
        base: member.clone(),
        extent: n(3),
        source: draft.clone(),
        merge: Some(marker(minted_at)),
        stamped: vec![marker(minted_at)],
    });
    assert_eq!(base_of(&k, &alternative), stood, "the inherited marker, stamped at the alternative's mint alone");
    set(&k, P1, &alternative, &request(words(), None, Some(pair(&member, 3)), None), now(&k)).expect("taken out");
    assert_eq!(
        rejected(set(&k, P1, &alternative, &put_back(first), now(&k))),
        E::MarkerNotRestorable,
        "the source draft's stamp is not the alternative's"
    );
    set(&k, P1, &alternative, &put_back(minted_at), now(&k)).expect("put back at its own mint");
    assert_eq!(base_of(&k, &alternative), stood, "as the stage left it");
}
