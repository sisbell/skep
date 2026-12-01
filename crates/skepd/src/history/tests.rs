//! The history surface's own unit tests: the reconstruction permits'
//! counter, which page joins a kept read and what lets one go, and which
//! refusals of a past read are damage to the journal.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use super::*;

/// Checks that the reconstruction permits' counter is exact.
///
/// [`MAX_CONCURRENT_RECONSTRUCTIONS`] acquires succeed, the next fails,
/// and a drop returns exactly one slot.
#[test]
fn reconstruction_permits_account_exactly() {
    let permits = Permits::new(MAX_CONCURRENT_RECONSTRUCTIONS);
    let first = permits.try_acquire().expect("permit 1 of 2");
    let second = permits.try_acquire().expect("permit 2 of 2");
    assert!(
        permits.try_acquire().is_none(),
        "the cap is exactly {MAX_CONCURRENT_RECONSTRUCTIONS} reconstructions"
    );
    drop(first);
    let third = permits.try_acquire().expect("a dropped permit reopens its slot");
    assert!(permits.try_acquire().is_none(), "still exactly one slot came back");
    drop(second);
    drop(third);
    let a = permits.try_acquire().expect("all slots return");
    let b = permits.try_acquire().expect("all slots return");
    drop((a, b));
}

/// Checks that real threads never hold more permits than the budget.
///
/// Under real threads, at most [`MAX_CONCURRENT_RECONSTRUCTIONS`]
/// holders exist at any instant — the invariant is asserted inside the
/// hold, so any overshoot fails loudly regardless of scheduling.
#[test]
fn reconstruction_permits_bound_concurrent_holders() {
    let permits = Permits::new(MAX_CONCURRENT_RECONSTRUCTIONS);
    let holding = AtomicUsize::new(0);
    let granted = AtomicUsize::new(0);
    thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                for _ in 0..200 {
                    let Some(permit) = permits.try_acquire() else { continue };
                    let holders = holding.fetch_add(1, Ordering::AcqRel) + 1;
                    assert!(
                        holders <= MAX_CONCURRENT_RECONSTRUCTIONS,
                        "{holders} concurrent holders exceeds the budget of \
                         {MAX_CONCURRENT_RECONSTRUCTIONS}"
                    );
                    granted.fetch_add(1, Ordering::Relaxed);
                    std::hint::spin_loop();
                    holding.fetch_sub(1, Ordering::AcqRel);
                    drop(permit);
                }
            });
        }
    });
    assert!(granted.load(Ordering::Relaxed) > 0, "some acquires must have succeeded");
}

/// Checks that `History`'s budget is the permits' budget.
///
/// Exhausting it through its test hook leaves the next hold `None`, and
/// releasing the held permits returns them to the budget.
#[test]
fn history_hands_out_exactly_the_reconstruction_budget() {
    let history = History::new();
    let held: Vec<_> = (0..MAX_CONCURRENT_RECONSTRUCTIONS)
        .map(|_| history.try_hold_permit().expect("a permit"))
        .collect();
    assert!(
        history.try_hold_permit().is_none(),
        "the budget is exactly {MAX_CONCURRENT_RECONSTRUCTIONS} reconstructions"
    );
    drop(held);
    assert!(history.try_hold_permit().is_some(), "released permits return to the budget");
}

/// Checks that `Busy` precedes the journal's verdict for every question.
///
/// [`History::admit`] stands ahead of every question that spends a
/// permit: with the budget exhausted, the reconstruction and the chain
/// read both answer `Busy` for a position the journal refuses on its own
/// — an in-memory kernel keeps no journal, so any position is
/// `Unjournaled` — and once a permit returns, the same question reaches
/// that verdict. A question that consulted the journal first would answer
/// the journal's verdict under saturation, the order the one door exists
/// to prevent.
#[test]
fn busy_precedes_the_journals_verdict_for_every_question() {
    let engine = Engine::open(KernelConfig {
        durability: Durability::InMemory,
        checkpoint: CheckpointPolicy::Manual,
        salt: SaltSource::Seeded(0),
    })
    .expect("in-memory genesis cannot fail");
    let history = History::new();
    let at = Seq(1_000);
    let held: Vec<_> = (0..MAX_CONCURRENT_RECONSTRUCTIONS)
        .map(|_| history.try_hold_permit().expect("a permit"))
        .collect();
    assert!(
        matches!(history.reconstruct(&engine, at), Err(Unavailable::Busy)),
        "a saturated reconstruction is Busy before the journal is asked"
    );
    assert!(
        matches!(history.chain_at(&engine, at), Err(Unavailable::Busy)),
        "a saturated chain read is Busy before the journal is asked"
    );
    drop(held);
    assert!(
        matches!(
            history.reconstruct(&engine, at),
            Err(Unavailable::Journal(HistoryError::Unjournaled))
        ),
        "admitted, the reconstruction meets the journal's own verdict"
    );
    assert!(
        matches!(
            history.chain_at(&engine, at),
            Err(Unavailable::Journal(HistoryError::Unjournaled))
        ),
        "admitted, the chain read meets the journal's own verdict"
    );
}

/// Checks which page joins a kept read, and what lets one go.
///
/// A continuation joins the read kept for its own position, reader,
/// question and go-on, and no other — another document, another
/// arrangement of it, another read of it, another link or slot; a first
/// page joins none and lets go of its own read's; and a read idle for
/// [`KEPT_READ_IDLE`] is let go, its permit with it.
#[test]
fn a_page_joins_its_own_kept_read_and_an_idle_one_is_let_go() {
    let history = History::new();
    let d = |n: u32| {
        let tumbler = skep_address::Tumbler::new([1, 0, 1, 0, n].map(Into::into));
        skep_address::validate(tumbler.expect("nonempty")).expect("a document address")
    };
    let asked = |doc: u32, own: bool| Asked::Image { doc: d(doc), own };
    let read = PagedRead { at: Seq(7), principal: Some(PrincipalId(1)), asked: asked(1, false) };
    let next = Next::Surface(GoOn { at: 4097u32.into(), surface: d(1), arranged_at: Some(Seq(5)) });
    let now = Instant::now();
    let keep = || {
        let permit = history.permits.try_acquire_owned().expect("a permit");
        let (read, next, world) = (read.clone(), next.clone(), World::genesis());
        history.keep(KeptRead { read, next, world, permit, last_page: now });
    };
    keep();
    for other in [
        PagedRead { at: Seq(8), ..read.clone() },
        PagedRead { principal: None, ..read.clone() },
        PagedRead { asked: asked(2, false), ..read.clone() },
        PagedRead { asked: asked(1, true), ..read.clone() },
        PagedRead { asked: Asked::Project { a: d(9), slot: 1, doc: d(1) }, ..read.clone() },
        PagedRead { asked: Asked::Discoverable { a: d(9), doc: d(1) }, ..read.clone() },
        PagedRead { asked: Asked::Compare { rho1: Vec::new(), rho2: Vec::new() }, ..read.clone() },
    ] {
        assert!(history.take_kept(&other, Some(&next)).is_none(), "{other:?}: another read");
    }
    let later = Next::Surface(GoOn { at: 8193u32.into(), surface: d(1), arranged_at: Some(Seq(5)) });
    assert!(history.take_kept(&read, Some(&later)).is_none(), "a go-on no page handed back");
    assert_eq!(history.kept().len(), 1, "kept through them all");
    assert!(history.take_kept(&read, Some(&next)).is_some(), "its own continuation");
    keep();
    assert!(history.take_kept(&read, None).is_none() && history.kept().is_empty(), "let go");
    keep();
    history.let_go_of_idle_reads(now + KEPT_READ_IDLE - Duration::from_millis(1));
    assert_eq!(history.kept().len(), 1, "short of the bound it stands, a permit held");
    history.let_go_of_idle_reads(now + KEPT_READ_IDLE);
    let free: Vec<_> = std::iter::from_fn(|| history.try_hold_permit()).collect();
    assert_eq!((history.kept().len(), free.len()), (0, MAX_CONCURRENT_RECONSTRUCTIONS));
}

/// Checks which refusals are the journal's damage (RUNBOOK §2).
///
/// At-rest corruption is, and so is an I/O failure reading the journal,
/// save `NotFound` — the segment a concurrent reclamation removed, which
/// a retry clears. The saturation is not, nor is any verdict on the
/// position asked.
#[test]
fn corruption_and_every_io_failure_but_a_removed_segment_are_the_journals_damage() {
    let journal = Unavailable::Journal;
    for damage in [
        journal(HistoryError::Corruption { at: Seq(9), cause: None }),
        journal(HistoryError::Io(std::io::Error::other("seg-3.wal: read: EIO"))),
    ] {
        assert!(damage.journal_damage().is_some(), "{damage:?}");
    }
    for refusal in [
        Unavailable::Busy,
        journal(HistoryError::Io(std::io::Error::from(std::io::ErrorKind::NotFound))),
        journal(HistoryError::BeyondHead { head: Seq(3) }),
        journal(HistoryError::NotABoundary { nearest: Seq(2) }),
        journal(HistoryError::Reclaimed { floor: Some(Seq(1)), cause: None }),
        journal(HistoryError::Unjournaled),
    ] {
        assert!(refusal.journal_damage().is_none(), "{refusal:?}");
    }
}
