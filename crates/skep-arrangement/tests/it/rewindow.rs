//! THE IN-TRANSACTION RE-WINDOW OF THE DRAFT AT ITS KEPT PLACES, CHECKED BY
//! IDENTITY — the link-sets design's first gate (§5.7; the lane S site
//! survey's S-gate), proved in M5 alone. The design's words: "at commit the
//! daemon checks that `D` still arranges that ispan's I-span at that place
//! (M5's I→V projection, `M5State::project(doc, coverage)` …) and replaces it
//! THERE by the member's ispan it became: a `reinstate` of the fresh ispan at
//! the ispan's place and a `delete` of the draft-native ispan, staged in the same
//! commit and applied in turn so positions stay true, a piece of an ispan by the
//! same piece of the fresh ispan at its offset, at cost `#ispans(D) × |coverage|`;
//! where the check fails — `D` moved the ispan, split it, deleted it or
//! arranged it elsewhere since P4 — the request is REFUSED … never a guess";
//! and §5.7's ONE COMMIT: "ONE `publish` request and ONE transaction, which
//! either stands whole or not at all".
//!
//! What is composed is ONE `Kernel::transact` over the union of the three
//! stagings' keys, its closure `stage_publish` (the member, and THE PAIRING
//! of the shot's draft-native ispan with the fresh ispan it became — returned
//! beside the member, since the member's ispans coalesce and an index into
//! them pairs nothing once two have; the S-gate's ruling), the check by
//! identity (`project` on `stg.working()` against the kept place the client
//! read before the transaction), `stage_reinstate_at` at that place and
//! `stage_delete_at` at the draft-native ispan's position re-derived AFTER the
//! placement — the composite the public ops cannot make, each opening a
//! transaction of its own and M2 refusing a nested one. The kept place is a
//! value the test holds; the request member that will carry it, the token
//! a failed check refuses with and the daemon's check are the lane's later
//! steps, and nothing here is on the wire.
//!
//! What a transaction's records do after a crash — replayed whole or not at
//! all — is M2's promise and not M5's to re-prove: `recovery.rs`
//! (`the_arrangement_survives_durable_recovery_by_checkpoint_and_replay`)
//! replays a shot among every other record kind through checkpoint and
//! tail, so this suite stages, commits and reads, and nothing more. SP-21 is
//! kept as it stands: the re-window removes the draft-native ispan by a
//! `ContentRemove`, and R keeps the address it removed.
//!
//! THE ONE PASS. The link store's composite stages that pair, for every
//! kept place of a draft, as one staging body and ONE record
//! (`stage_substitute`: the check by identity, the placement and the
//! removal). The suite's last test composes the shot with it in one
//! transaction and holds it to the pair above, shape by shape: the same
//! draft, the same member, the same R and the same store where the pair
//! commits, one record fewer; refused, with nothing written, where the
//! pair's check refuses.

use skep_address::{Address, SpanSet};
use skep_arrangement::{
    head_lock_key, stage_delete_at, stage_publish, stage_reinstate_at, stage_substitute,
    trunk_head, trunk_of, AsOf, DeleteError, Deposit, HasM5, PublishError, ReinstateError,
    Replacement, Ispan, Shot, ShotIspan, SubstituteError, Substitution, Vstream,
};
use skep_content::HasContent;
use skep_kernel::{Kernel, Seq, TxnError};
use skep_namespace::{HasM3, M3State, PrincipalId};
use tempfile::tempdir;

use crate::common::*;

/// The composite's refusal: one of the three stagings' own, or the check by
/// identity failing — `D` no longer arranges the ispan's I-span at the kept
/// place. Test-local: the token the lane refuses with on the wire is S2's.
#[derive(Debug)]
enum Refused {
    Publish(PublishError),
    Reinstate(ReinstateError),
    Delete(DeleteError),
    /// `project(D, the ispan's I-span)` on the working world is not the kept
    /// place: `D` moved the ispan, split it, deleted it or arranged it
    /// elsewhere since the place was read.
    Moved {
        kept: SpanSet,
        now: SpanSet,
    },
}

impl From<PublishError> for Refused {
    fn from(e: PublishError) -> Refused {
        Refused::Publish(e)
    }
}
impl From<ReinstateError> for Refused {
    fn from(e: ReinstateError) -> Refused {
        Refused::Reinstate(e)
    }
}
impl From<DeleteError> for Refused {
    fn from(e: DeleteError) -> Refused {
        Refused::Delete(e)
    }
}

/// THE COMPOSITE the gate proves, in M5's own primitives and nothing else:
/// one transaction over the union of the three stagings' keys — the shot's
/// (`head_lock_key`, the edition's `content_lock_key`; no base, so no base
/// key) and the draft's `content_lock_key` — whose closure (i) stages the
/// shot of `shot`'s one draft-native ispan from `draft` into `pdoc()`, (ii)
/// takes the fresh ispan that ispan became off the pairing the staging returns
/// — its one entry, the ispan being the shot's one draft identity — (iii)
/// checks by identity that `draft`
/// still arranges the ispan's I-span at `kept`, exactly, (iv) stages the fresh
/// ispan's placement at that place and (v) re-derives the draft-native ispan's
/// position off the working world — it moved by the fresh ispan's width — and
/// stages its removal there. Returns the member and the one commit's `Seq`;
/// an `Err` at any step commits nothing.
fn rewindow(
    k: &Kernel<World>,
    draft: &Address,
    shot: &Shot,
    kept: &SpanSet,
) -> Result<(Address, Seq), TxnError<Refused>> {
    let doc = pdoc();
    assert_eq!(shot.ispans.len(), 1, "the gate's shots name one draft-native ispan");
    let ispan = &shot.ispans[0].ispan;
    let coverage = coverage_of(ispan);
    let keys = [
        head_lock_key(&doc),
        M3State::content_lock_key(&trunk_of(&doc)),
        M3State::content_lock_key(draft),
    ];
    let readable = readable_by(PrincipalId(1));
    k.transact(&keys, |stg| {
        // (i) The member, the shot's fresh identity minted under the
        // edition's own content chain — and the pairing.
        let (member, pairing) = stage_publish(stg, P1, &doc, shot, &readable)?;
        // (ii) The fresh ispan the draft-native ispan became: the pairing's one
        // entry, which names the ispan it was minted for.
        let [minted] = pairing.as_slice() else {
            panic!("one draft-native ispan, one minted piece: {pairing:?}");
        };
        assert_eq!(&minted.from, ispan, "the pairing names the draft-native ispan it was minted for");
        let fresh = minted.to.clone();
        assert_eq!(
            stg.working().m5().content_ispans(&member).next().map(|ispan| ispan.to_ispan()),
            Some(fresh.clone()),
            "the member's one ispan IS the fresh ispan the pairing names"
        );
        // (iii) The check by identity, against the place the client read:
        // one V-span, the ispan's width, at the place — exactly.
        let now = stg.working().m5().project(draft, &coverage);
        if now != *kept {
            return Err(Refused::Moved { kept: kept.clone(), now });
        }
        // (iv) The fresh ispan at the ispan's place.
        let placed = [ShotIspan { origin: trunk_of(&doc), ispan: fresh }];
        stage_reinstate_at(stg, P1, draft, place_of(kept), &placed, AsOf::Unchecked)?;
        // (v) The draft-native ispan, where the placement left it — read off
        // the working world, never carried over from before it.
        let after = stg.working().m5().project(draft, &coverage);
        stage_delete_at(stg, P1, draft, place_of(&after), ispan.width().clone(), AsOf::Unchecked)?;
        Ok(member)
    })
}

/// A shot of `D`'s one ispan `[start, start + width)` into the edition, the
/// birth shape, from the draft `D`.
fn shot_of(draft: &Address, start: &Address, width: u32) -> Shot {
    Shot { base: None, draft: Some(draft.clone()), also: vec![], keep_base: false, ispans: vec![shot_ispan(draft, start, width)], stretches: Vec::new() }
}

/// SAME COMMIT, CHECKED BY IDENTITY. The invariant, §5.7's: the member minted
/// and `D` re-windowed at its kept place are ONE transaction, "which either
/// stands whole or not at all", the fresh ispan placed "THERE" — at the place
/// the client read — "a piece of an ispan by the same piece of the fresh ispan at
/// its offset". A draft `D` holding a, b, c (one insert of three one-byte
/// values: M5 lists them as ONE ispan, b a strict piece of it); the shot names
/// b; the kept place is b's V-position in `D`, read by `project` BEFORE the
/// transaction (the client's P4 reading). After the one commit, on ONE
/// snapshot: `D` reads the same at every position; its ispan at the place IS
/// the member's fresh ispan, the draft-native one arranged nowhere in `D`;
/// the member reads the shot's bytes; and exactly one commit boundary stands
/// above the position before the act. Journaled, so the boundaries can be
/// read back.
#[test]
fn a_shots_fresh_ispan_replaces_the_drafts_ispan_at_its_kept_place_in_the_same_commit() {
    let dir = tempdir().expect("tempdir");
    let k = Kernel::<World>::open(cfg_fsync(dir.path()), genesis()).expect("open");
    insert_abc(&k);
    let b = Ispan::new(ca(2), n(1)).expect("b's ispan");
    let before = k.snapshot();
    assert_eq!(
        content_ispans_of(&before, &doc1()),
        vec![Ispan::new(ca(1), n(3)).expect("one ispan")],
        "the premise: M5 lists a, b, c as one ispan, b a strict piece of it"
    );
    let bytes_before = bytes_of(&before, &doc1());
    assert_eq!(bytes_before, vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]);
    // The client's P4 reading: where `D` arranges b — one V-span of b's
    // width, at content ordinal 2.
    let kept = before.world().m5().project(&doc1(), &coverage_of(&b));
    assert_eq!(kept, SpanSet::singleton(vspan(1, 2, 1)));
    assert_eq!(place_of(&kept), vp(1, 2));

    let (member, seq) = rewindow(&k, &doc1(), &shot_of(&doc1(), &ca(2), 1), &kept)
        .expect("the one commit stands whole");
    assert_eq!(member, vdoc(), "the edition's first member");

    let s = k.snapshot();
    let m5 = s.world().m5();
    // One commit: the `Seq` the one transaction answered is the head, and
    // it is the only boundary above the position before the act.
    assert_eq!(s.seq(), seq);
    assert_eq!(
        k.boundaries_above(before.seq()).expect("a journaled kernel answers its boundaries"),
        vec![(seq, None)],
        "exactly one commit position was taken"
    );
    // `D` reads the same at every position…
    assert_eq!(bytes_of(&s, &doc1()), bytes_before, "D's bytes are what they were");
    // …and its ispan at the place IS the member's fresh ispan: the draft's
    // piece replaced by the same piece of the fresh ispan, the rest of the ispan
    // untouched at its own addresses.
    let fresh = Ispan::new(pca(1), n(1)).expect("the fresh ispan, the edition's first content address");
    assert_eq!(m5.content_ispans(&member).map(|ispan| ispan.to_ispan()).collect::<Vec<_>>(), vec![fresh.clone()]);
    assert_eq!(
        content_ispans_of(&s, &doc1()),
        vec![Ispan::new(ca(1), n(1)).expect("a"), fresh.clone(), Ispan::new(ca(3), n(1)).expect("c")],
        "D's ispan at the place is the fresh ispan, not the draft-native one"
    );
    assert!(
        m5.project(&doc1(), &coverage_of(&b)).is_empty(),
        "the draft-native ispan is arranged nowhere in D"
    );
    assert_eq!(
        m5.project(&doc1(), &coverage_of(&fresh)),
        kept,
        "the fresh ispan holds the kept place"
    );
    assert_eq!(bytes_of(&s, &member), vec![b"b".to_vec()], "the member reads the shot's bytes");
    // SP-21: the removed address stays in R, as every delete leaves it.
    let d = m5.deletions(&doc1());
    assert_eq!(
        d.iter().map(|span| span.start().clone()).collect::<Vec<_>>(),
        vec![ca(2).tumbler().clone()]
    );
    assert_eq!(m5.content_count(&doc1()), n(3));
    assert_eq!(trunk_head(s.world().m3(), &pdoc()), Some(member.clone()));
    // The re-window moved the draft's recorded position to the shot's
    // commit (skep #442), and the member starts at it too: an edit typed
    // before the shot is refused on the re-windowed draft, one typed at the
    // shot's position lands. The staged bodies themselves took the unchecked
    // arm, so the commit above was never refused by the check.
    assert_eq!(m5.arranged_at(&doc1()), Some(seq), "the re-windowed draft moved at the shot");
    assert_eq!(m5.arranged_at(&member), Some(seq), "the member starts at the shot");
    let vs = Vstream::new(&k);
    assert_eq!(
        rejected(vs.insert(P1, &doc1(), vp(1, 4), vec![val(b"d")], Deposit::Undeclared, AsOf::Typed(before.seq()))),
        skep_arrangement::InsertError::ArrangementMoved { as_of: before.seq(), current: seq }
    );
    vs.insert(P1, &doc1(), vp(1, 4), vec![val(b"d")], Deposit::Undeclared, AsOf::Typed(seq))
        .expect("an edit typed at the shot's position lands on the re-windowed draft");
}

/// What `D` did to the named ispan between the kept place's reading and the
/// commit — "`D` moved the ispan, split it, deleted it or arranged it
/// elsewhere since P4" — and the footprint the check finds instead.
struct Since {
    what: &'static str,
    /// The named ispan: `[ca(start), start + width)` of the one ispan a, b, c.
    start: u32,
    width: u32,
    /// The edit `D` takes after the place is read.
    disturb: fn(&Kernel<World>, &Vstream<'_, World>),
    /// Where `D` arranges the named span afterwards.
    now: fn() -> SpanSet,
}

/// REFUSED, NOTHING WRITTEN. The invariant, §5.7's: "where the check fails —
/// `D` moved the ispan, split it, deleted it or arranged it elsewhere since P4
/// — the request is REFUSED … never a guess", and the one transaction
/// "either stands whole or not at all": the shot's mints and placement are
/// staged before the check, and the refusal discards them with it. Three
/// cells: b moved (a rearrangement puts it first); the named span split (an
/// insert inside `b c` — a one-position ispan cannot be split, so this cell
/// names two); b deleted. In each the closure refuses at the check, with the
/// kept place and the footprint found; afterwards no member is minted, the
/// edition has no head, `D` is what the disturbance left at every position
/// and in every ispan, no fresh identity was written, and the kernel's `Seq`
/// is unchanged.
#[test]
fn an_ispan_moved_split_or_deleted_since_the_place_was_read_refuses_and_nothing_is_written() {
    let cells = [
        Since {
            what: "moved",
            start: 2,
            width: 1,
            disturb: |k, vs| {
                vs.rearrange(P1, &doc1(), &[vp(1, 1), vp(1, 2), vp(1, 3)], now(&k))
                    .expect("a | b → b a: b first");
            },
            now: || SpanSet::singleton(vspan(1, 1, 1)),
        },
        Since {
            what: "split",
            start: 2,
            width: 2,
            disturb: |k, vs| {
                vs.insert(P1, &doc1(), vp(1, 3), vec![val(b"x")], Deposit::Undeclared, now(&k))
                    .expect("a b x c: x inside the named b c");
            },
            now: || [vspan(1, 2, 1), vspan(1, 4, 1)].into_iter().collect(),
        },
        Since {
            what: "deleted",
            start: 2,
            width: 1,
            disturb: |k, vs| {
                vs.delete(P1, &doc1(), vp(1, 2), n(1), now(&k)).expect("a c: b gone");
            },
            now: SpanSet::empty,
        },
    ];
    for cell in cells {
        let k = mem_kernel();
        let vs = insert_abc(&k);
        let named = Ispan::new(ca(cell.start), n(cell.width)).expect("the named ispan");
        let kept = k.snapshot().world().m5().project(&doc1(), &coverage_of(&named));
        assert_eq!(kept, SpanSet::singleton(vspan(1, cell.start, cell.width)), "{}", cell.what);
        (cell.disturb)(&k, &vs);
        let disturbed = k.snapshot();
        let ispans_before = content_ispans_of(&disturbed, &doc1());
        let bytes_before = bytes_of(&disturbed, &doc1());
        let stored_before = disturbed.world().content().len();

        let refused =
            rejected(rewindow(&k, &doc1(), &shot_of(&doc1(), &ca(cell.start), cell.width), &kept));
        let (said, now) = match refused {
            Refused::Moved { kept, now } => (kept, now),
            Refused::Publish(e) => panic!("{}: the shot itself refused: {e:?}", cell.what),
            Refused::Reinstate(e) => panic!("{}: the placement refused: {e:?}", cell.what),
            Refused::Delete(e) => panic!("{}: the removal refused: {e:?}", cell.what),
        };
        assert_eq!(said, kept, "{}: the refusal carries the place the client read", cell.what);
        assert_eq!(now, (cell.now)(), "{}: and where D arranges the span now", cell.what);

        let s = k.snapshot();
        assert_eq!(s.seq(), disturbed.seq(), "{}: nothing committed", cell.what);
        assert_eq!(trunk_head(s.world().m3(), &pdoc()), None, "{}: no member minted", cell.what);
        assert!(
            !s.world().m3().is_registered_document(&vdoc()),
            "{}: vdoc does not exist",
            cell.what
        );
        assert_eq!(content_ispans_of(&s, &doc1()), ispans_before, "{}: D's ispans unchanged", cell.what);
        assert_eq!(
            bytes_of(&s, &doc1()),
            bytes_before,
            "{}: D unchanged at every position",
            cell.what
        );
        assert_eq!(
            s.world().content().len(),
            stored_before,
            "{}: no fresh identity written",
            cell.what
        );
    }
}

/// WHOLE ISPAN AND PIECE. The invariant, §5.7's: the fresh ispan replaces the
/// draft-native ispan at its place whether the named span is a whole ispan of
/// `D` or a strict piece of one — "a piece of an ispan by the same piece of the
/// fresh ispan at its offset" — the rest of the ispan untouched at its own
/// addresses. Two cells: b inserted by its own `insert` between a and c, so
/// it is an ispan of its own (a at `ca(1)`, c at `ca(2)`, b at `ca(3)`); and
/// the one-ispan draft of `insert_abc`, b the piece at offset 1. In both, after
/// the one commit, `D` reads a, b, c with the fresh ispan at ordinal 2 between
/// the draft's own a and c.
#[test]
fn the_named_span_is_re_windowed_whether_a_whole_ispan_of_the_draft_or_a_piece_of_one() {
    let whole = |k: &Kernel<World>| {
        let vs = Vstream::new(k);
        vs.insert(P1, &doc1(), vp(1, 1), vec![val(b"a")], Deposit::Undeclared, now(&k)).expect("a at ca(1)");
        vs.insert(P1, &doc1(), vp(1, 2), vec![val(b"c")], Deposit::Undeclared, now(&k)).expect("c at ca(2)");
        vs.insert(P1, &doc1(), vp(1, 2), vec![val(b"b")], Deposit::Undeclared, now(&k))
            .expect("b at ca(3), between");
    };
    let piece = |k: &Kernel<World>| {
        insert_abc(k);
    };
    let ispan = |start: u32, width: u32| Ispan::new(ca(start), n(width)).expect("an ispan");
    let cells: [(&str, &dyn Fn(&Kernel<World>), u32, Vec<Ispan>, Vec<Ispan>); 2] = [
        ("whole", &whole, 3, vec![ispan(1, 1), ispan(3, 1), ispan(2, 1)], vec![ispan(1, 1), ispan(2, 1)]),
        ("piece", &piece, 2, vec![ispan(1, 3)], vec![ispan(1, 1), ispan(3, 1)]),
    ];
    for (what, build, b_at, ispans_before, kept_ispans) in cells {
        let k = mem_kernel();
        build(&k);
        let before = k.snapshot();
        assert_eq!(content_ispans_of(&before, &doc1()), ispans_before, "{what}: the draft's shape");
        assert_eq!(bytes_of(&before, &doc1()), vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]);
        let b = ispan(b_at, 1);
        let kept = before.world().m5().project(&doc1(), &coverage_of(&b));
        assert_eq!(kept, SpanSet::singleton(vspan(1, 2, 1)), "{what}: b at ordinal 2");

        let (member, seq) = rewindow(&k, &doc1(), &shot_of(&doc1(), &ca(b_at), 1), &kept)
            .expect("the one commit stands whole");
        let s = k.snapshot();
        let m5 = s.world().m5();
        assert_eq!(s.seq(), seq, "{what}: one commit");
        let fresh = Ispan::new(pca(1), n(1)).expect("the fresh ispan");
        assert_eq!(
            content_ispans_of(&s, &doc1()),
            vec![kept_ispans[0].clone(), fresh.clone(), kept_ispans[1].clone()],
            "{what}: the fresh ispan at the place, the rest of the draft at its own addresses"
        );
        assert_eq!(
            bytes_of(&s, &doc1()),
            vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()],
            "{what}"
        );
        assert!(
            m5.project(&doc1(), &coverage_of(&b)).is_empty(),
            "{what}: the draft-native ispan is gone from D"
        );
        assert_eq!(
            m5.project(&doc1(), &coverage_of(&fresh)),
            kept,
            "{what}: the fresh ispan holds the place"
        );
        assert_eq!(bytes_of(&s, &member), vec![b"b".to_vec()], "{what}: the member reads b");
    }
}

/// The one-pass composite's refusal: the shot's own, or the substitution's.
#[derive(Debug)]
enum OnePass {
    Publish(PublishError),
    Substitute(SubstituteError),
}

/// THE COMPOSITE AS THE LINK STORE STAGES IT: one transaction over the keys
/// [`rewindow`] takes, whose closure stages the shot of `shot`'s one
/// draft-native ispan and then the substitution of the fresh ispan for it at
/// the place the client read — the check by identity, the placement and the
/// removal one staging body. Returns the member and the one commit's `Seq`;
/// an `Err` commits nothing.
fn rewindow_in_one_pass(
    k: &Kernel<World>,
    draft: &Address,
    shot: &Shot,
    kept: &SpanSet,
) -> Result<(Address, Seq), TxnError<OnePass>> {
    let doc = pdoc();
    let keys = [
        head_lock_key(&doc),
        M3State::content_lock_key(&trunk_of(&doc)),
        M3State::content_lock_key(draft),
    ];
    let readable = readable_by(PrincipalId(1));
    k.transact(&keys, |stg| {
        let (member, pairing) =
            stage_publish(stg, P1, &doc, shot, &readable).map_err(OnePass::Publish)?;
        let [minted] = pairing.as_slice() else {
            panic!("one draft-native ispan, one minted piece: {pairing:?}");
        };
        let piece = Replacement { from: minted.from.clone(), to: minted.to.clone() };
        let entries = [Substitution { index: 0, at: place_of(kept), pieces: Some(vec![piece]) }];
        stage_substitute(stg, P1, draft, &entries, &mut |_| {}).map_err(OnePass::Substitute)?;
        Ok(member)
    })
}

/// What a re-window leaves, read off one snapshot.
#[derive(Clone, Debug, PartialEq)]
struct Left {
    /// The draft's ispans.
    draft: Vec<Ispan>,
    /// The draft's bytes, position by position.
    bytes: Vec<Vec<u8>>,
    /// What R keeps of the draft beyond what it arranges.
    removed: SpanSet,
    /// The member's ispans.
    member: Vec<Ispan>,
    /// The edition's head.
    head: Option<Address>,
    /// How many values the store holds.
    stored: usize,
}

/// Returns what `k`'s head holds of a re-window ([`Left`]).
fn left(k: &Kernel<World>) -> Left {
    let s = k.snapshot();
    Left {
        draft: content_ispans_of(&s, &doc1()),
        bytes: bytes_of(&s, &doc1()),
        removed: s.world().m5().deletions(&doc1()),
        member: content_ispans_of(&s, &vdoc()),
        head: trunk_head(s.world().m3(), &pdoc()),
        stored: s.world().content().len(),
    }
}

/// ONE PASS FOR THE PAIR. The invariant: the substitution the link store
/// stages leaves a draft exactly as the design's pair does — "a `reinstate`
/// of the fresh ispan at the ispan's place and a `delete` of the draft-native
/// ispan" — and refuses where the pair's check by identity refuses. Five
/// shapes, each built twice and re-windowed once by each composite: the
/// named span a piece of an ispan and a whole ispan of its own, which commit; and
/// the draft moved, split and deleted under the place since it was read,
/// which refuse. Where they commit, the draft's ispans and bytes, R, the
/// member, the edition's head and the store are the same, each draft's
/// arranged-at position is its own commit's, and the one pass took ONE
/// position fewer — its one record where the pair is a placement and a
/// removal. Where they refuse, the one pass answers `Moved` at the entry,
/// and nothing is written under either.
#[test]
fn the_one_pass_re_window_leaves_what_the_placement_and_the_removal_leave_and_refuses_where_they_refuse() {
    type Step = fn(&Kernel<World>);
    let abc: Step = |k| {
        insert_abc(k);
    };
    let apart: Step = |k| {
        let vs = Vstream::new(k);
        vs.insert(P1, &doc1(), vp(1, 1), vec![val(b"a")], Deposit::Undeclared, now(k)).expect("a at ca(1)");
        vs.insert(P1, &doc1(), vp(1, 2), vec![val(b"c")], Deposit::Undeclared, now(k)).expect("c at ca(2)");
        vs.insert(P1, &doc1(), vp(1, 2), vec![val(b"b")], Deposit::Undeclared, now(k)).expect("b at ca(3), between");
    };
    let moved: Step = |k| {
        Vstream::new(k).rearrange(P1, &doc1(), &[vp(1, 1), vp(1, 2), vp(1, 3)], now(k)).expect("a | b → b a: b first");
    };
    let split: Step = |k| {
        Vstream::new(k).insert(P1, &doc1(), vp(1, 3), vec![val(b"x")], Deposit::Undeclared, now(k)).expect("a b x c: x inside the named b c");
    };
    let deleted: Step = |k| {
        Vstream::new(k).delete(P1, &doc1(), vp(1, 2), n(1), now(k)).expect("a c: b gone");
    };
    // The shape, how the draft is built, the named ispan's start and width,
    // and what the draft takes after the place is read.
    let cells: [(&str, Step, u32, u32, Option<Step>); 5] = [
        ("a piece of an ispan", abc, 2, 1, None),
        ("a whole ispan", apart, 3, 1, None),
        ("moved", abc, 2, 1, Some(moved)),
        ("split", abc, 2, 2, Some(split)),
        ("deleted", abc, 2, 1, Some(deleted)),
    ];
    for (what, build, start, width, disturb) in cells {
        let (pair, one) = (mem_kernel(), mem_kernel());
        build(&pair);
        build(&one);
        let named = Ispan::new(ca(start), n(width)).expect("the named ispan");
        let kept = pair.snapshot().world().m5().project(&doc1(), &coverage_of(&named));
        assert_eq!(kept, one.snapshot().world().m5().project(&doc1(), &coverage_of(&named)), "{what}: one place, read off either");
        if let Some(disturb) = disturb {
            disturb(&pair);
            disturb(&one);
        }
        let stood = left(&one);
        let before = one.current_seq();
        assert_eq!((left(&pair), pair.current_seq()), (stood.clone(), before), "{what}: the two worlds stand alike before the act");
        let shot = shot_of(&doc1(), &ca(start), width);
        match (rewindow(&pair, &doc1(), &shot, &kept), rewindow_in_one_pass(&one, &doc1(), &shot, &kept)) {
            (Ok((member, by_pair)), Ok((same, in_one))) => {
                assert!(disturb.is_none(), "{what}: a disturbed draft is refused");
                assert_eq!(member, same, "{what}: the one member");
                assert_eq!(left(&one), left(&pair), "{what}: the draft, R, the member, the head and the store, alike");
                assert_ne!(left(&one), stood, "{what}: and the draft re-windowed");
                assert_eq!((one.current_seq(), pair.current_seq()), (in_one, by_pair), "{what}: each one commit");
                assert_eq!(in_one.0 + 1, by_pair.0, "{what}: one record where the pair is a placement and a removal");
                assert_eq!(one.snapshot().world().m5().arranged_at(&doc1()), Some(in_one), "{what}: the draft moved once, at its commit");
                assert_eq!(pair.snapshot().world().m5().arranged_at(&doc1()), Some(by_pair), "{what}");
            }
            (Err(TxnError::Rejected(Refused::Moved { .. })), Err(TxnError::Rejected(OnePass::Substitute(refused)))) => {
                assert!(disturb.is_some(), "{what}: an undisturbed draft is re-windowed");
                assert_eq!(refused, SubstituteError::Moved { index: 0 }, "{what}: refused at the entry, by identity");
                assert_eq!((left(&one), one.current_seq()), (stood.clone(), before), "{what}: nothing written by the one pass");
                assert_eq!((left(&pair), pair.current_seq()), (stood, before), "{what}: nor by the pair");
            }
            (_, Err(TxnError::Rejected(OnePass::Publish(e)))) => panic!("{what}: the shot itself refused: {e:?}"),
            (by_pair, in_one) => panic!("{what}: the two composites answered apart: {by_pair:?} / {in_one:?}"),
        }
    }
}
