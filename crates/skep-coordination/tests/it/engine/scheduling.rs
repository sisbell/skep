//! Scheduling: the peek, the fire and the step — the two-transaction gap
//! accounted, the rotation's fairness across rules and within one and its
//! rotate-past on every outcome, failure included, quiescence and its base
//! case — and the Nullify action.

use crate::common::*;
use crate::terms::*;

use skep_address::Address;
use skep_coordination::{
    Arg, Atom, Coordinator, Dom, FireAction, FireError, FireOutcome, Occurrence, Rule,
    RuleCertification, RuleId, ScopeBody, Sort, StepOutcome, Term, Trigger, TypeRef, View,
};
use skep_kernel::{Kernel, TxnError};
use skep_links::{enc, Caller, Endset, HasLinks, NullifyError, Tuple};

// ─────────────────────────── fire, step, quiescence ───────────────────────────

/// `next_enabled` peeks the first rule in REGISTRATION order among those with
/// an enabled occurrence. The control registers the same two rules the other
/// way round on a second handle: the pick follows registration, not the
/// catalog's class order nor the arguments' address order. (Ids are minted
/// per handle and collide, so the bound argument is what tells the two peeks
/// apart.)
#[test]
fn next_enabled_names_the_first_rule_in_registration_order() {
    let k = kernel();
    let writer = link_writer(&k);
    writer
        .emit(Caller::System, &doc1(), &pred_stable_ty(), &ca(1), &[])
        .expect("a pred_stable member");
    writer.emit(Caller::System, &doc1(), &pred_def_ty(), &ca(3), &[]).expect("a pred_def member");
    let pred_stable_rule = |c: &Coordinator<World>| Rule {
        domain: Dom::MembersDom(concrete(&pred_stable_ty())),
        trigger: always_addr(c),
        view: View::Audit,
        action: marker_action(),
    };
    let pred_def_rule = |c: &Coordinator<World>| Rule {
        domain: Dom::MembersDom(concrete(&pred_def_ty())),
        trigger: always_addr(c),
        view: View::Audit,
        action: marker_action(),
    };
    let s = k.snapshot();

    let mut c = coord(&k);
    let first = c.register_rule(pred_stable_rule(&c)).expect("R1");
    let second = c.register_rule(pred_def_rule(&c)).expect("R2");
    assert!(first < second, "a RuleId orders by registration");
    assert_eq!(c.next_enabled(&s), Some(Occurrence { rule: first, arg: Arg::Addr(ca(1)) }));

    let mut reversed = coord(&k);
    let pred_def_first = reversed.register_rule(pred_def_rule(&reversed)).expect("R1'");
    reversed.register_rule(pred_stable_rule(&reversed)).expect("R2'");
    assert_eq!(
        reversed.next_enabled(&s),
        Some(Occurrence { rule: pred_def_first, arg: Arg::Addr(ca(3)) })
    );
}

/// An address domain enumerates in Tumbler order — `next_enabled`'s stated
/// pick — even where its elements come from several class slices: `L_dom` is
/// the union of the catalog's classes, read class by class, and a link of an
/// earlier class homed in a later document must not be picked ahead of a
/// T1-smaller link of a later class.
#[test]
fn an_address_domain_enumerates_in_tumbler_order_across_class_slices() {
    let k = kernel();
    let mut c = coord(&k);
    let writer = link_writer(&k);
    // Retired heads the catalog's class order and PredStable ends it; doc2's
    // links are T1-greater than doc1's.
    let later = writer
        .emit(Caller::System, &doc2(), &retired_ty(), &ca(1), &[])
        .expect("a Retired link homed in doc2")
        .0
        .into_address();
    let earlier = writer
        .emit(Caller::System, &doc1(), &pred_stable_ty(), &ca(2), &[])
        .expect("a PredStable link homed in doc1")
        .0
        .into_address();
    assert!(earlier.tumbler() < later.tumbler());
    let id = c
        .register_rule(Rule {
            domain: Dom::LinkDom,
            trigger: always_addr(&c),
            view: View::Audit,
            action: marker_action(),
        })
        .expect("register");
    assert_eq!(
        c.next_enabled(&k.snapshot()),
        Some(Occurrence { rule: id, arg: Arg::Addr(earlier) })
    );
}

/// A fire's trigger and action see the STORE's domain element, never the
/// caller's: an `Occurrence` is caller-built and carries a whole `Tuple`, so
/// `fire` looks its argument up by identity (`t.addr`) and then uses what the
/// domain yielded. A forgery carrying a live address and invented slots must
/// not drive the verdict.
#[test]
fn a_fire_binds_the_store_s_element_not_the_caller_s() {
    let k = kernel();
    let mut c = coord(&k);
    let l1 = deposit_rel(&k, PRED_STABLE, &ca(1), &ca(2));
    let trig = Trigger::Inline(
        c.type_check_trigger((v(1), Sort::Tup), in_coverage_f(lit_addr(&ca(1)), 1))
            .expect("a trigger that reads the tuple's F"),
    );
    let id = c
        .register_rule(Rule {
            domain: Dom::ActiveSlice(concrete(&pred_stable_ty())),
            trigger: trig,
            view: View::Active,
            action: marker_action(),
        })
        .expect("register");
    let forged = Arg::Tuple(Tuple { addr: l1.clone(), from: enc(&[ca(9)]).into(), to: enc(&[ca(9)]).into() });
    assert!(
        matches!(
            c.fire(&Occurrence { rule: id, arg: forged }).expect("fire"),
            FireOutcome::Fired { .. }
        ),
        "the trigger read the store's F, not the forgery's"
    );
    assert!(k.snapshot().world().links().is_k(&marker_ty(), l1.tumbler()));
}

/// The empty registry is Q0's base case, vacuously true: no rule has an
/// enabled occurrence, so a driver's `while !quiescent { step }` loop STOPS —
/// `step` answers `Quiescent`, not `NoOp`, which mean opposite things to that
/// loop — and the static reads answer over the empty set.
#[test]
fn a_coordinator_with_no_rules_is_quiescent() {
    let k = kernel();
    let mut c = coord(&k);
    // State a rule could range over, so the verdict is the registry's emptiness.
    link_writer(&k).emit(Caller::System, &doc1(), &pred_stable_ty(), &ca(1), &[]).expect("rel");
    let s = k.snapshot();
    assert!(c.quiescent(&s));
    assert_eq!(c.next_enabled(&s), None);
    assert!(matches!(c.step(&s), StepOutcome::Quiescent));
    let none: Vec<Vec<RuleId>> = Vec::new();
    assert_eq!(c.armer_cycles(), none);
    let scope = c.type_check(vec![(v(9), Sort::Addr)], tru()).expect("a scope");
    assert!(c.quiescent_scoped(&scope, ScopeBody::PerAddress, &s));
}

/// The canonical SF/Marker rule end to end: certification, Q0, peek, fair
/// stepping to quiescence, extinction (NoOp on a re-aimed fire), the
/// journal-recomputed divergence count, and the self-armer warning.
#[test]
fn marker_rule_certifies_fires_and_quiesces() {
    let k = kernel();
    let mut c = coord(&k);
    let writer = link_writer(&k);
    writer.emit(Caller::System, &doc1(), &pred_stable_ty(), &ca(3), &[]).expect("rel 1");
    writer.emit(Caller::System, &doc1(), &pred_stable_ty(), &ca(1), &[]).expect("rel 2");

    let trig = Trigger::Inline(
        c.type_check_trigger((v(1), Sort::Addr), not(is_k(&marker_ty(), var(1))))
            .expect("¬is_K(marker, x) @ audit"),
    );
    let rule = Rule {
        domain: Dom::MembersDom(concrete(&pred_stable_ty())),
        trigger: trig,
        view: View::Audit,
        action: marker_action(),
    };
    assert_eq!(c.certify_rule(&rule).expect("well-formed"), RuleCertification::CertifiedTerminating);
    let id = c.register_rule(rule).expect("register");

    let s = k.snapshot();
    assert!(!c.quiescent(&s));
    let peeked = c.next_enabled(&s).expect("an enabled occurrence");
    assert_eq!(peeked.rule, id);
    assert_eq!(peeked.arg, Arg::Addr(ca(1))); // members in TUMBLER order — ca3 was deposited first

    match c.step(&k.snapshot()) {
        StepOutcome::Fired { rule, arg, .. } => {
            assert_eq!(rule, id);
            assert_eq!(arg, ca(1));
        }
        other => panic!("expected Fired(ca1), got {other:?}"),
    }
    match c.step(&k.snapshot()) {
        StepOutcome::Fired { arg, .. } => assert_eq!(arg, ca(3)),
        other => panic!("expected Fired(ca3), got {other:?}"),
    }
    assert!(matches!(c.step(&k.snapshot()), StepOutcome::Quiescent));
    assert!(c.quiescent(&k.snapshot()));

    // Extinction by construction: the marker flipped the audit trigger, so a
    // re-aimed fire is a falsified-in-place NoOp (Q1) — and the effects are
    // real M7 deposits.
    assert!(matches!(
        c.fire(&Occurrence { rule: id, arg: Arg::Addr(ca(1)) }).expect("fire"),
        FireOutcome::NoOp
    ));
    assert!(k.snapshot().world().links().is_k(&marker_ty(), ca(1).tumbler()));

    // Q-EXT: exactly one real fire per argument (the journal recompute).
    assert_eq!(c.fire_count(id, &ca(1)), 1);
    assert_eq!(c.fire_count(id, &ca(3)), 1);

    // The rule reads the class it emits: a self-loop in the armer graph —
    // the static warning (harmless here: the rule is SF).
    assert_eq!(c.armer_cycles(), vec![vec![id]]);
}

/// A rule's DECLARED view reaches its trigger, and the termination
/// certificate rests on it. `¬is_K(marker, x)` read at `audit` stays false
/// once the rule's marker exists, even after that marker is retracted — the
/// audit slice keeps the record — so a `CertifiedTerminating` rule is not
/// re-armed by a retraction of its own effect. The same rule at `active` IS
/// re-armed by it, which is why the lint's Marker leg demands `audit`; and
/// Q0 judges each rule at its own view, so one registry holds the extinct
/// rule beside the re-armed one. A trigger's view shows only once a witness
/// is retracted, which is why the history retracts one.
#[test]
fn a_certified_marker_rule_is_not_re_armed_by_retracting_its_own_marker() {
    let k = kernel();
    let mut c = coord(&k);
    link_writer(&k).emit(Caller::System, &doc1(), &pred_stable_ty(), &ca(1), &[]).expect("rel");
    let rule = |c: &Coordinator<World>, view: View| Rule {
        domain: Dom::MembersDom(concrete(&pred_stable_ty())),
        trigger: not_marked(c),
        view,
        action: marker_action(),
    };
    assert_eq!(
        c.certify_rule(&rule(&c, View::Audit)).expect("well-formed"),
        RuleCertification::CertifiedTerminating
    );
    let audit_rule = c.register_rule(rule(&c, View::Audit)).expect("the certified rule");
    let active_rule = c.register_rule(rule(&c, View::Active)).expect("its active twin");
    let marker = match c.step(&k.snapshot()) {
        StepOutcome::Fired { rule: fired, effect, .. } if fired == audit_rule => effect,
        other => panic!("expected the certified rule to fire first, got {other:?}"),
    };
    assert!(c.quiescent(&k.snapshot()), "its marker falsifies both triggers");

    link_writer(&k)
        .nullify(Caller::System, &doc1(), &marker)
        .expect("retract the rule's own marker");
    assert_eq!(
        c.next_enabled(&k.snapshot()),
        Some(Occurrence { rule: active_rule, arg: Arg::Addr(ca(1)) }),
        "only the active twin is re-armed: the audit trigger still reads the marker's record"
    );
    assert!(matches!(
        c.step(&k.snapshot()),
        StepOutcome::Fired { rule: fired, .. } if fired == active_rule
    ));
    assert!(c.quiescent(&k.snapshot()));
}

/// The dedup a fire can see: a rule whose trigger no fire falsifies meets its
/// own marker at its second fire — an incumbent already resident at that
/// fire's own snapshot — so M7 answers the incumbent with its base `Seq` and
/// commits nothing, the step reports `Deduped`, the recomputed count does not
/// move, and the rule stays enabled: SF and grow-only as `certify_rule` reads
/// it, and never `Quiescent` — the case `step`'s claim excludes by extinction
/// discipline (ASN-0133 Q5a). The first fire's `Fired` carries its own
/// commit. A witness planted AFTER a fire's snapshot reports `Fired` instead
/// (`Coordinator::fire`'s one-way miscount), which no single-threaded test
/// can arrange.
#[test]
fn a_dedup_onto_an_incumbent_the_fire_can_see_reports_deduped_and_commits_nothing() {
    let k = kernel();
    let mut c = coord(&k);
    link_writer(&k).emit(Caller::System, &doc1(), &pred_stable_ty(), &ca(1), &[]).expect("rel");
    let rule = Rule {
        domain: Dom::MembersDom(concrete(&pred_stable_ty())),
        trigger: always_addr(&c),
        view: View::Audit,
        action: marker_action(),
    };
    assert_eq!(
        c.certify_rule(&rule).expect("well-formed"),
        RuleCertification::Uncertified { sf: true, marker: false, grow_only: true },
        "all-SF and grow-only: what `step`'s claim needs extinction discipline beside"
    );
    let id = c.register_rule(rule).expect("register");
    let first = match c.step(&k.snapshot()) {
        StepOutcome::Fired { rule, arg, effect, seq } => {
            assert_eq!((rule, arg), (id, ca(1)));
            assert_eq!(seq, k.current_seq(), "a fresh deposit carries its own commit");
            effect
        }
        other => panic!("expected Fired, got {other:?}"),
    };
    let before = k.current_seq();
    match c.step(&k.snapshot()) {
        StepOutcome::Deduped { rule, arg, effect, seq } => {
            assert_eq!((rule, arg), (id, ca(1)));
            assert_eq!(effect, first, "the incumbent, not a fresh deposit");
            assert_eq!(seq, before, "M7's base Seq: nothing committed");
        }
        other => panic!("expected Deduped, got {other:?}"),
    }
    assert_eq!(k.current_seq(), before, "M7 committed nothing");
    assert_eq!(
        c.fire_count(id, &ca(1)),
        1,
        "a dedup deposits nothing, so the recomputed count does not move"
    );
    assert!(!c.quiescent(&k.snapshot()), "a ⊤ trigger stays enabled");
}

/// The peek answers as of the snapshot the caller pins — `quiescent`,
/// `next_enabled` and `step`'s pick alike — and `fire` pins its own: an
/// occurrence enabled at a stale snapshot and falsified since is still enabled
/// there to Q0 and to the peek, and its step is a `NoOp` — no second deposit,
/// no dedup — while the fresh snapshot is quiescent.
#[test]
fn the_peek_answers_at_the_caller_s_snapshot_and_the_fire_at_its_own() {
    let k = kernel();
    let mut c = coord(&k);
    link_writer(&k).emit(Caller::System, &doc1(), &pred_stable_ty(), &ca(1), &[]).expect("rel");
    let id = c
        .register_rule(Rule {
            domain: Dom::MembersDom(concrete(&pred_stable_ty())),
            trigger: not_marked(&c),
            view: View::Audit,
            action: marker_action(),
        })
        .expect("register");
    let stale = k.snapshot();
    assert!(matches!(
        c.fire(&Occurrence { rule: id, arg: Arg::Addr(ca(1)) }).expect("fire"),
        FireOutcome::Fired { .. }
    ));
    // Q0 and the peek answer as of `stale`, never the present: there the
    // occurrence is still enabled.
    assert!(!c.quiescent(&stale));
    assert_eq!(c.next_enabled(&stale), Some(Occurrence { rule: id, arg: Arg::Addr(ca(1)) }));
    assert!(matches!(c.step(&stale), StepOutcome::NoOp));
    assert!(matches!(c.step(&k.snapshot()), StepOutcome::Quiescent));
    assert_eq!(c.fire_count(id, &ca(1)), 1);
}

/// Weak fairness is the rotation's: with two rules each holding enabled
/// occurrences, `step` alternates between them rather than draining the
/// first.
#[test]
fn step_rotates_across_rules_rather_than_draining_one() {
    let k = kernel();
    let mut c = coord(&k);
    let writer = link_writer(&k);
    writer.emit(Caller::System, &doc1(), &pred_stable_ty(), &ca(1), &[]).expect("rel 1");
    writer.emit(Caller::System, &doc1(), &pred_stable_ty(), &ca(3), &[]).expect("rel 2");
    writer.emit(Caller::System, &doc1(), &pred_def_ty(), &ca(5), &[]).expect("def-classed on ca5");
    let r1 = c
        .register_rule(Rule {
            domain: Dom::MembersDom(concrete(&pred_stable_ty())),
            trigger: not_marked(&c),
            view: View::Audit,
            action: marker_action(),
        })
        .expect("R1");
    let r2 = c
        .register_rule(Rule {
            domain: Dom::MembersDom(concrete(&pred_def_ty())),
            trigger: not_marked(&c),
            view: View::Audit,
            action: marker_action(),
        })
        .expect("R2");
    let mut fired = Vec::new();
    loop {
        match c.step(&k.snapshot()) {
            StepOutcome::Fired { rule, arg, .. } => fired.push((rule, arg)),
            StepOutcome::Quiescent => break,
            other => panic!("expected Fired or Quiescent, got {other:?}"),
        }
    }
    assert_eq!(fired, vec![(r1, ca(1)), (r2, ca(5)), (r1, ca(3))]);
}

/// Rotate-past on failure: a rule that fails at every fire is reported as
/// `Failed` and the cursor moves past it, so the rest of the agenda runs;
/// the failing occurrence stays enabled and comes round again.
#[test]
fn a_failing_rule_does_not_starve_the_agenda() {
    let k = kernel();
    let mut c = coord(&k);
    link_writer(&k).emit(Caller::System, &doc1(), &pred_stable_ty(), &ca(1), &[]).expect("rel");
    let unregistered = a(&[1, 0, 1, 0, 69]);
    let r1 = c
        .register_rule(Rule {
            domain: Dom::MembersDom(concrete(&pred_stable_ty())),
            trigger: always_addr(&c),
            view: View::Audit,
            action: FireAction::Marker { home: unregistered, ty: key(&marker_ty()) },
        })
        .expect("R1: fails at every fire");
    let r2 = c
        .register_rule(Rule {
            domain: Dom::MembersDom(concrete(&pred_stable_ty())),
            trigger: not_marked(&c),
            view: View::Audit,
            action: marker_action(),
        })
        .expect("R2");
    assert!(matches!(
        c.step(&k.snapshot()),
        StepOutcome::Failed { rule, err: FireError::HomeNotRegistered, .. } if rule == r1
    ));
    assert!(matches!(
        c.step(&k.snapshot()),
        StepOutcome::Fired { rule, arg, .. } if rule == r2 && arg == ca(1)
    ));
    assert!(
        matches!(c.step(&k.snapshot()), StepOutcome::Failed { rule, .. } if rule == r1),
        "the failing occurrence stays enabled; the cursor rotated past it, not around it"
    );
}

/// Rotate-past holds WITHIN a rule as well as across rules (§7: the rotation
/// is over the agenda, every enabled occurrence): a rule's next turn takes its
/// first enabled argument past the one it last picked, wrapping. Here the
/// first member's fire stops at the draft boundary every time — its document
/// a draft the guest class refuses, its witnessing tuple readable — and the
/// second, readable member still fires on the rule's next turn; the failing
/// occurrence comes round again after it.
#[test]
fn a_failing_occurrence_does_not_starve_its_own_rule_s_later_arguments() {
    let k = kernel();
    let mut c = coord_with_guest(&k, |_, d| *d != doc2());
    let in_draft = a(&[1, 0, 1, 0, nth_doc(2), 0, 1, 1]); // an element of the draft doc2
    let readable = a(&[1, 0, 1, 0, nth_doc(3), 0, 1, 1]); // of the published doc3, after it in T1
    let writer = link_writer(&k);
    for member in [&in_draft, &readable] {
        writer.emit(Caller::System, &doc1(), &pred_stable_ty(), member, &[]).expect("a member");
    }
    let id = c
        .register_rule(Rule {
            domain: Dom::MembersDom(concrete(&pred_stable_ty())),
            trigger: not_marked(&c),
            view: View::Audit,
            action: marker_action(),
        })
        .expect("register");
    assert!(matches!(
        c.step(&k.snapshot()),
        StepOutcome::Failed { rule, arg, err: FireError::DraftBoundary(d) }
            if rule == id && arg == in_draft && d == doc2()
    ));
    assert!(
        matches!(c.step(&k.snapshot()), StepOutcome::Fired { arg, .. } if arg == readable),
        "the rule's next turn passes the failing occurrence"
    );
    assert!(
        matches!(c.step(&k.snapshot()), StepOutcome::Failed { arg, .. } if arg == in_draft),
        "which comes round again, the readable member now marked"
    );
}

/// The same rotation under a trigger its action does not falsify, for either
/// element shape: a ⊤ trigger over two arguments fires each once, then dedups
/// each in turn — never the first alone, which a rotation over rules only
/// would hand every turn. A Marker rule over an address domain rotates in T1
/// order; a Nullify rule over a tuple slice, whose second retraction of a
/// tuple M7 absorbs into its first, rotates in M7's ascending tuple-address
/// order — the two orders a rule's rotation reads "past" by.
#[test]
fn a_rule_s_turns_rotate_through_its_enabled_arguments() {
    let four_steps = |c: &mut Coordinator<World>, k: &Kernel<World>| {
        (0..4)
            .map(|_| match c.step(&k.snapshot()) {
                StepOutcome::Fired { arg, .. } => ("fired", arg),
                StepOutcome::Deduped { arg, .. } => ("deduped", arg),
                other => panic!("expected Fired or Deduped, got {other:?}"),
            })
            .collect::<Vec<_>>()
    };

    let k = kernel();
    let mut c = coord(&k);
    let writer = link_writer(&k);
    for member in [ca(1), ca(3)] {
        writer.emit(Caller::System, &doc1(), &pred_stable_ty(), &member, &[]).expect("a member");
    }
    c.register_rule(Rule {
        domain: Dom::MembersDom(concrete(&pred_stable_ty())),
        trigger: always_addr(&c),
        view: View::Audit,
        action: marker_action(),
    })
    .expect("register");
    assert_eq!(
        four_steps(&mut c, &k),
        [("fired", ca(1)), ("fired", ca(3)), ("deduped", ca(1)), ("deduped", ca(3))]
    );

    let k = kernel();
    let mut c = coord(&k);
    let l1 = deposit_rel(&k, PRED_STABLE, &ca(1), &ca(2));
    let l2 = deposit_rel(&k, PRED_STABLE, &ca(3), &ca(4));
    c.register_rule(Rule {
        domain: Dom::AuditSlice(concrete(&pred_stable_ty())),
        trigger: always_tup(&c),
        view: View::Audit,
        action: FireAction::Nullify { home: doc1() },
    })
    .expect("register");
    assert_eq!(
        four_steps(&mut c, &k),
        [("fired", l1.clone()), ("fired", l2.clone()), ("deduped", l1), ("deduped", l2)]
    );
}

/// The cursor rotates past its pick on a `Deduped` step too: two rules whose
/// triggers no fire falsifies alternate through their dedups, where a cursor
/// that held on a dedup would hand the first rule every turn.
#[test]
fn a_deduped_step_rotates_past_its_rule() {
    let k = kernel();
    let mut c = coord(&k);
    let writer = link_writer(&k);
    writer
        .emit(Caller::System, &doc1(), &pred_stable_ty(), &ca(1), &[])
        .expect("a pred_stable member");
    writer.emit(Caller::System, &doc1(), &pred_def_ty(), &ca(5), &[]).expect("a pred_def member");
    let over = |c: &Coordinator<World>, class: &Endset| Rule {
        domain: Dom::MembersDom(concrete(class)),
        trigger: always_addr(c),
        view: View::Audit,
        action: marker_action(),
    };
    let r1 = c.register_rule(over(&c, &pred_stable_ty())).expect("R1");
    let r2 = c.register_rule(over(&c, &pred_def_ty())).expect("R2");
    let mut picks = Vec::new();
    for _ in 0..4 {
        picks.push(match c.step(&k.snapshot()) {
            StepOutcome::Fired { rule, .. } => ("fired", rule),
            StepOutcome::Deduped { rule, .. } => ("deduped", rule),
            other => panic!("expected Fired or Deduped, got {other:?}"),
        });
    }
    assert_eq!(picks, [("fired", r1), ("fired", r2), ("deduped", r1), ("deduped", r2)]);
}

/// A `NoOp` step rotates the cursor as well (`StepOutcome::NoOp`: "the
/// rotation moved past it"): two rules enabled at a stale snapshot, the first
/// falsified since — the step after its `NoOp` fires the second at that same
/// snapshot, where a cursor that held on a `NoOp` would pick the falsified
/// rule again.
#[test]
fn a_no_op_step_rotates_past_its_rule() {
    let k = kernel();
    let mut c = coord(&k);
    let writer = link_writer(&k);
    writer
        .emit(Caller::System, &doc1(), &pred_stable_ty(), &ca(1), &[])
        .expect("a pred_stable member");
    writer.emit(Caller::System, &doc1(), &pred_def_ty(), &ca(5), &[]).expect("a pred_def member");
    let over = |c: &Coordinator<World>, class: &Endset| Rule {
        domain: Dom::MembersDom(concrete(class)),
        trigger: not_marked(c),
        view: View::Audit,
        action: marker_action(),
    };
    let r1 = c.register_rule(over(&c, &pred_stable_ty())).expect("R1");
    let r2 = c.register_rule(over(&c, &pred_def_ty())).expect("R2");
    let stale = k.snapshot();
    assert!(matches!(
        c.fire(&Occurrence { rule: r1, arg: Arg::Addr(ca(1)) }).expect("fire"),
        FireOutcome::Fired { .. }
    ));
    assert!(
        matches!(c.step(&stale), StepOutcome::NoOp),
        "enabled at the stale peek, falsified at the fire's own"
    );
    assert!(
        matches!(c.step(&stale), StepOutcome::Fired { rule, arg, .. } if rule == r2 && arg == ca(5)),
        "the cursor rotated past R1"
    );
}

/// H-HOME, never a silent skip: a Marker whose home is no registered
/// document, and a Nullify whose retracting home is none, each fail loudly
/// with `HomeNotRegistered` and deposit nothing — and the draft boundary is
/// asked first, so an unreadable unregistered home is `DraftBoundary`.
#[test]
fn a_fire_into_an_unregistered_home_fails_loudly() {
    let unregistered = a(&[1, 0, 1, 0, 69]);
    let members_dom = || Dom::MembersDom(concrete(&pred_stable_ty()));
    let marker_at = |home: &Address| FireAction::Marker { home: home.clone(), ty: key(&marker_ty()) };

    // (1) A Marker into no document.
    let k = kernel();
    let mut c = coord(&k);
    link_writer(&k).emit(Caller::System, &doc1(), &pred_stable_ty(), &ca(1), &[]).expect("rel");
    let id = c
        .register_rule(Rule { domain: members_dom(), trigger: always_addr(&c), view: View::Audit, action: marker_at(&unregistered) })
        .expect("register");
    match c.step(&k.snapshot()) {
        StepOutcome::Failed { rule, arg, err: FireError::HomeNotRegistered } => {
            assert_eq!((rule, arg), (id, ca(1)));
        }
        other => panic!("expected Failed(HomeNotRegistered), got {other:?}"),
    }
    assert!(!k.snapshot().world().links().is_k(&marker_ty(), ca(1).tumbler()));
    assert_eq!(c.fire_count(id, &ca(1)), 0);

    // (2) A Nullify from no document.
    let k = kernel();
    let mut c = coord(&k);
    let l1 = deposit_rel(&k, PRED_STABLE, &ca(1), &ca(2));
    c.register_rule(Rule {
        domain: Dom::ActiveSlice(concrete(&pred_stable_ty())),
        trigger: always_tup(&c),
        view: View::Active,
        action: FireAction::Nullify { home: unregistered.clone() },
    })
    .expect("register");
    assert!(matches!(
        c.step(&k.snapshot()),
        StepOutcome::Failed { err: FireError::HomeNotRegistered, .. }
    ));
    assert!(!k.snapshot().world().links().is_nullified(&l1));

    // (3) The boundary is asked before M7's write path is entered.
    let k = kernel();
    let refused = unregistered.clone();
    let mut c = coord_with_guest(&k, move |_, d| *d != refused);
    link_writer(&k).emit(Caller::System, &doc1(), &pred_stable_ty(), &ca(1), &[]).expect("rel");
    c.register_rule(Rule { domain: members_dom(), trigger: always_addr(&c), view: View::Audit, action: marker_at(&unregistered) })
        .expect("register");
    assert!(matches!(
        c.step(&k.snapshot()),
        StepOutcome::Failed { err: FireError::DraftBoundary(d), .. } if d == unregistered
    ));
}

/// A `Def` trigger is the def's checked body, captured at registration: it
/// reads only the snapshot it is evaluated on — one pinned BEFORE the def
/// was defined serves the detector and the peek, as one pinned after does —
/// and the def's later retraction changes nothing: the rule keeps firing,
/// and the lint still reads the trigger's flat expansion.
#[test]
fn a_def_trigger_reads_only_the_snapshot_it_is_evaluated_on() {
    let k = kernel();
    let mut c = coord(&k);
    link_writer(&k).emit(Caller::System, &doc1(), &pred_stable_ty(), &ca(1), &[]).expect("rel");
    let before = k.snapshot();

    // T(x) := ¬is_K(marker, x), stored as a def AFTER `before` was pinned.
    let t = c
        .type_check(vec![(v(1), Sort::Addr)], not(is_k(&marker_ty(), var(1))))
        .expect("T type-checks");
    let (start, _) = c.define_predicate(&doc1(), &t).expect("define T");
    let rule = Rule {
        domain: Dom::MembersDom(concrete(&pred_stable_ty())),
        trigger: Trigger::Def(start.clone()),
        view: View::Audit,
        action: marker_action(),
    };
    assert_eq!(c.certify_rule(&rule).expect("well-formed"), RuleCertification::CertifiedTerminating);
    let id = c.register_rule(rule).expect("register");

    // The snapshot predating the def's registration answers, and agrees
    // with a fresh one.
    assert!(!c.quiescent(&before));
    assert_eq!(c.next_enabled(&before), Some(Occurrence { rule: id, arg: Arg::Addr(ca(1)) }));
    assert!(!c.quiescent(&k.snapshot()));

    // Retract the def: the rule's trigger is its own copy.
    c.retract_pred(&doc1(), &start).expect("retract T");
    assert!(!c.is_active_pred(&start, &k.snapshot()));
    assert!(matches!(c.step(&k.snapshot()), StepOutcome::Fired { arg, .. } if arg == ca(1)));
    assert!(matches!(c.step(&k.snapshot()), StepOutcome::Quiescent));
    assert_eq!(c.armer_cycles(), vec![vec![id]]);
}

/// A `Def` trigger may reference other defs, and each of its three readers
/// meets the reference its own way: the lint and the armer graph read the
/// FLAT expansion built at registration — here `let x' = x in ¬is_K(marker,
/// x')` — and evaluation resolves the referent through the memo. The lint's
/// Marker leg recognizes the canonical spelling by spelling alone, and the
/// expansion's `let` is not it: the rule is SF and grow-only, and
/// uncertified on that leg, as documented.
#[test]
fn a_def_trigger_through_a_reference_is_linted_flat_and_evaluated_through_the_memo() {
    let k = kernel();
    let mut c = coord(&k);
    link_writer(&k).emit(Caller::System, &doc1(), &pred_stable_ty(), &ca(1), &[]).expect("rel");
    let p = c
        .type_check(vec![(v(1), Sort::Addr)], not(is_k(&marker_ty(), var(1))))
        .expect("P(x) := ¬is_K(marker, x)");
    let (p, _) = c.define_predicate(&doc1(), &p).expect("define P");
    let q = c
        .type_check(vec![(v(1), Sort::Addr)], Term::Ref { addr: p, args: vec![at(var(1))] })
        .expect("Q(x) := P(x)");
    let (q, _) = c.define_predicate(&doc1(), &q).expect("define Q");
    let rule = Rule {
        domain: Dom::MembersDom(concrete(&pred_stable_ty())),
        trigger: Trigger::Def(q),
        view: View::Audit,
        action: marker_action(),
    };
    assert_eq!(
        c.certify_rule(&rule).expect("well-formed"),
        RuleCertification::Uncertified { sf: true, marker: false, grow_only: true }
    );
    let id = c.register_rule(rule).expect("register");
    assert_eq!(c.armer_cycles(), vec![vec![id]], "the flat expansion reads the class it emits");
    assert!(matches!(c.step(&k.snapshot()), StepOutcome::Fired { arg, .. } if arg == ca(1)));
    assert!(matches!(c.step(&k.snapshot()), StepOutcome::Quiescent));
}

/// A trigger keeps its `Reg` quantifier and class variable in its source
/// body, and the rule engine reads it by its `Reg`-expanded projection alone
/// — one instance per cataloged class: the lint classifies the instances, the
/// peek enables the argument through them, and once the rule's own marker
/// lands the marker class's instance falsifies the trigger. Neither the
/// evaluator nor the analyzer can walk a `Reg` binder, so a trigger read by
/// its source body could not be linted, registered or fired at all.
#[test]
fn a_reg_quantified_trigger_is_read_through_its_instances() {
    let k = kernel();
    let mut c = coord(&k);
    link_writer(&k).emit(Caller::System, &doc1(), &pred_stable_ty(), &ca(1), &[]).expect("rel");
    // T(x) := ∃K ∈ Reg :: is_K(x) ∧ ¬is_K(marker, x) — x heads some cataloged
    // class and bears no marker.
    let heads_a_class_unmarked = exists(
        7,
        Dom::Reg,
        and(
            Term::Atom(Atom::IsK(TypeRef::ClassVar(v(7)), at(var(1)))),
            not(is_k(&marker_ty(), var(1))),
        ),
    );
    let trigger = c
        .type_check_trigger((v(1), Sort::Addr), heads_a_class_unmarked.clone())
        .expect("a Reg-quantified trigger");
    assert_eq!(trigger.source_body(), &heads_a_class_unmarked, "the source keeps the quantifier");
    let rule = Rule {
        domain: Dom::MembersDom(concrete(&pred_stable_ty())),
        trigger: Trigger::Inline(trigger),
        view: View::Audit,
        action: marker_action(),
    };
    assert_eq!(
        c.certify_rule(&rule).expect("well-formed"),
        RuleCertification::Uncertified { sf: false, marker: false, grow_only: true }
    );
    let id = c.register_rule(rule).expect("register");
    assert_eq!(c.next_enabled(&k.snapshot()), Some(Occurrence { rule: id, arg: Arg::Addr(ca(1)) }));
    assert!(matches!(c.step(&k.snapshot()), StepOutcome::Fired { arg, .. } if arg == ca(1)));
    assert!(
        matches!(c.step(&k.snapshot()), StepOutcome::Quiescent),
        "the marker class's instance falsifies the trigger"
    );
}

/// A rule's DOMAIN is checked AND normalized at registration, as its trigger
/// is: a `Reg` quantifier inside a domain's body is legitimate PL, expanded
/// away into one instance per cataloged class, and it is that expanded domain
/// the lint analyzes and the scheduler enumerates — neither can walk a `Reg`
/// binder. Here the domain is the cataloged links that head some cataloged
/// class, `{l ∈ L_dom | ∃K ∈ Reg :: is_K(l)}`; of the world's three links only
/// `l2` heads one, so it is the one argument the rule is enabled at, and the
/// rule's own marker then quiesces it. Every other rule domain in the suite is
/// `Reg`-free, where the raw submission and the checked domain are one tree, so
/// a registry that kept the raw `rule.domain` passed them all.
#[test]
fn a_reg_quantified_rule_domain_is_read_through_its_instances() {
    let k = kernel();
    let mut c = coord(&k);
    deposit_rel(&k, PRED_STABLE, &ca(1), &ca(2));
    let l2 = deposit_rel(&k, PRED_STABLE, &ca(3), &ca(4));
    link_writer(&k)
        .emit(Caller::System, &doc1(), &pred_stable_ty(), &l2, &[])
        .expect("a tuple covering l2");
    let heads_a_class = filter(
        Dom::LinkDom,
        2,
        exists(7, Dom::Reg, Term::Atom(Atom::IsK(TypeRef::ClassVar(v(7)), at(var(2))))),
    );
    let rule = Rule {
        domain: heads_a_class,
        trigger: not_marked(&c),
        view: View::Audit,
        action: marker_action(),
    };
    assert_eq!(
        c.certify_rule(&rule).expect("well-formed"),
        RuleCertification::CertifiedTerminating,
        "the grow-only leg read the domain's instances"
    );
    let id = c.register_rule(rule).expect("register");
    assert_eq!(
        c.next_enabled(&k.snapshot()),
        Some(Occurrence { rule: id, arg: Arg::Addr(l2.clone()) })
    );
    assert!(matches!(c.step(&k.snapshot()), StepOutcome::Fired { arg, .. } if arg == l2));
    assert!(matches!(c.step(&k.snapshot()), StepOutcome::Quiescent));
}

/// A rule's domain is enumerated at the RULE's declared view: a
/// `default`-view rule never sees a UV-hidden member, while the same rule at
/// `Active` does — and the peek names the first enabled rule in
/// registration order.
#[test]
fn a_default_view_rule_never_sees_a_uv_hidden_argument() {
    let k = kernel();
    let mut c = coord(&k);
    let writer = link_writer(&k);
    writer.emit(Caller::System, &doc1(), &pred_stable_ty(), &ca(3), &[]).expect("rel");
    writer.emit(Caller::System, &doc1(), &retired_ty(), &ca(3), &[]).expect("retire ca3");
    let rule = |c: &Coordinator<World>, view: View| Rule {
        domain: Dom::MembersDom(concrete(&pred_stable_ty())),
        trigger: always_addr(c),
        view,
        action: marker_action(),
    };
    c.register_rule(rule(&c, View::Default)).expect("R_default");
    let s = k.snapshot();
    assert!(c.quiescent(&s));
    assert!(c.next_enabled(&s).is_none());
    assert!(matches!(c.step(&s), StepOutcome::Quiescent));

    let active_rule = c.register_rule(rule(&c, View::Active)).expect("R_active");
    let s = k.snapshot();
    assert!(!c.quiescent(&s));
    assert_eq!(c.next_enabled(&s), Some(Occurrence { rule: active_rule, arg: Arg::Addr(ca(3)) }));
}

// ─────────────────────────────── nullify ───────────────────────────────

/// A Nullify rule is always Uncertified (fails the Marker leg), fires as one
/// atomic retraction on a tuple domain, and — on the documented-contract
/// misuse (an Addr-over-M_K domain) — surfaces `BadTarget` as a `Failed`
/// step, never a silent skip.
#[test]
fn a_nullify_rule_is_uncertified_fires_once_and_surfaces_bad_target_as_failed() {
    let k = kernel();
    let mut c = coord(&k);
    let l1 = deposit_rel(&k, PRED_STABLE, &ca(1), &ca(2)); // a pred_stable-classed tuple

    let trig = Trigger::Inline(
        c.type_check_trigger((v(1), Sort::Tup), tru()).expect("Tup trigger"),
    );
    let rule = Rule {
        domain: Dom::ActiveSlice(concrete(&pred_stable_ty())),
        trigger: trig,
        view: View::Active,
        action: FireAction::Nullify { home: doc1() },
    };
    assert_eq!(
        c.certify_rule(&rule).expect("well-formed"),
        RuleCertification::Uncertified { sf: true, marker: false, grow_only: false }
    );
    let id = c.register_rule(rule).expect("register");
    // The tuple's OWN address, aimed as an `Addr` at a tuple domain: a domain
    // yields one shape, so a probe of the other is out of it by construction
    // — never matched by projecting the tuple to `t.addr`, which is the
    // bookkeeping key and not the element.
    assert!(
        matches!(
            c.fire(&Occurrence { rule: id, arg: Arg::Addr(l1.clone()) }).expect("fire"),
            FireOutcome::NoOp
        ),
        "an argument of a shape this domain never yields is out of it by construction"
    );
    assert!(!k.snapshot().world().links().is_nullified(&l1), "nothing fired");
    match c.step(&k.snapshot()) {
        StepOutcome::Fired { rule, arg, .. } => {
            assert_eq!(rule, id);
            assert_eq!(arg, l1); // Tup-domain bookkeeping projects to t.addr
        }
        other => panic!("expected Fired, got {other:?}"),
    }
    assert!(k.snapshot().world().links().is_nullified(&l1));
    assert!(matches!(c.step(&k.snapshot()), StepOutcome::Quiescent));
    assert_eq!(c.fire_count(id, &l1), 1);

    // The documented contract, violated: member addresses are not resident
    // links, so every fire trips M7's BadTarget — surfaced, rotate-past.
    let k2 = kernel();
    let mut c2 = coord(&k2);
    deposit_rel(&k2, PRED_STABLE, &ca(1), &ca(2));
    let trig2 = Trigger::Inline(
        c2.type_check_trigger((v(1), Sort::Addr), tru()).expect("Addr trigger"),
    );
    let bad = Rule {
        domain: Dom::MembersDom(concrete(&pred_stable_ty())),
        trigger: trig2,
        view: View::Active,
        action: FireAction::Nullify { home: doc1() },
    };
    let id2 = c2.register_rule(bad).expect("register_rule cannot decide link-ness statically");
    match c2.step(&k2.snapshot()) {
        StepOutcome::Failed {
            rule,
            err: FireError::Nullify(TxnError::Rejected(NullifyError::BadTarget)),
            ..
        } => assert_eq!(rule, id2),
        other => panic!("expected Failed(BadTarget), got {other:?}"),
    }
}

/// A Nullify fire dedups as a Marker fire does. Over the AUDIT slice a
/// nullified tuple stays in the domain, so a ⊤ trigger aims a second
/// retraction at it, and M7 absorbs it into the first (`nullify`'s
/// postcondition holds "on a dedup hit alike"): the step reports `Deduped`
/// with the first retraction's address and M7's base `Seq`, nothing
/// committed, and the recomputed count stays one.
#[test]
fn a_second_retraction_of_one_tuple_reports_deduped() {
    let k = kernel();
    let mut c = coord(&k);
    let l1 = deposit_rel(&k, PRED_STABLE, &ca(1), &ca(2));
    let id = c
        .register_rule(Rule {
            domain: Dom::AuditSlice(concrete(&pred_stable_ty())),
            trigger: always_tup(&c),
            view: View::Audit,
            action: FireAction::Nullify { home: doc1() },
        })
        .expect("register");
    let first = match c.step(&k.snapshot()) {
        StepOutcome::Fired { rule, arg, effect, .. } => {
            assert_eq!((rule, arg), (id, l1.clone()));
            effect
        }
        other => panic!("expected Fired, got {other:?}"),
    };
    let before = k.current_seq();
    match c.step(&k.snapshot()) {
        StepOutcome::Deduped { rule, arg, effect, seq } => {
            assert_eq!((rule, arg), (id, l1.clone()));
            assert_eq!(effect, first, "the first retraction, not a second");
            assert_eq!(seq, before, "M7's base Seq: nothing committed");
        }
        other => panic!("expected Deduped, got {other:?}"),
    }
    assert_eq!(k.current_seq(), before);
    assert_eq!(c.fire_count(id, &l1), 1);
}
