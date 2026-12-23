//! The merge record over the scripted board: its currency and `verify`.
//!
//! The suite checks that a record this library writes is an atom no
//! publication publishes; `current` — the trunk owner's home first, then
//! the newest, the record whose link was minted last, and the owner's over
//! a sub-account's; a lookup reading each journal once and no other
//! account's link, and reading its links newest first, down to the floor
//! the key's head and sides set and no further than its answer — the prior
//! of a merge on a later head, a draft landed in and taken back many
//! times; `landing_record`, a draft's own landing record read
//! through the draft once the merge landed in another, another account's
//! records, another merge's, a landing past the marker's and a record a
//! take-back replaced passed over; `standing_landing`, the same read by the
//! draft's mark alone — its marker, or the landing standing by a baseless
//! draft's `set_arrangement` rows, a plain re-arrangement neither ending
//! one nor bringing one back, and none where a past state its walk needs
//! is reclaimed — none for a draft with no marker or a published document,
//! a refused read never none; `verify`'s verdicts, a withheld input
//! withholding the verdict and an unregistered one refused, a withheld ispan
//! in a readable side refused naming its origin, its images read as of one
//! position and its values at the head, a refusal naming no document at the
//! join's `compare` or the read by identity the board's own, verbatim, a
//! moved gap of two groups landing and verifying equal; and the `Record`'s
//! JSON round trip, its `type` fixed.

use super::*;

/// A record this library writes is an atom no publication publishes.
///
/// Its JSON as a journal's atom carries it is a merge record by the
/// publication's one test (`publication::is_merge_record`), at another
/// schema version too; a text, another JSON kind and a bare word are
/// none.
#[test]
fn a_record_this_library_writes_is_one_no_publication_publishes() {
    let (_, board, _) = open(World::race());
    let merged = compose(&board, Some(&token()), &race_inputs()).expect("composed");
    let atom = merged.record.to_value();
    assert!(crate::publication::is_merge_record(atom.to_string().as_bytes()), "{atom}");
    let mut later = atom.clone();
    later["v"] = json!(record::SCHEMA_VERSION + 1);
    assert!(
        crate::publication::is_merge_record(later.to_string().as_bytes()),
        "another schema version stays private too"
    );
    for other in [&b"merge"[..], b"{", br#"{"type":"skep-head"}"#, br#"["merge"]"#, b"m"] {
        assert!(
            !crate::publication::is_merge_record(other),
            "{}",
            String::from_utf8_lossy(other)
        );
    }
}

/// `current` finds the newest record per key, the trunk owner's home
/// over another account's: another account's landed record loses to
/// the owner's question; two in the owner's home, the later link wins;
/// a record of another key is no candidate, nor one whose journal is
/// unreadable. The atom is read THROUGH the journal's arrangement.
#[test]
fn current_prefers_the_trunk_owners_home_then_the_newest() {
    let (dialer, board, _) = open(World::race());
    let merged = compose(&board, Some(&token()), &race_inputs()).expect("composed");
    assert_eq!(merged.prior, None);
    let daughter = format!("{D}.1.1");
    let mut other = merged.record.clone();
    other.landed = Some(RecordLanding::Member { member: a(&format!("{D}.3")), position: 99 });
    let other_link = {
        let mut w = dialer.world();
        w.doc("1.0.2.0.67", false, "1.0.2", Vec::new());
        file(&mut w, "1.0.2.0.67", &other, &[&format!("{D}.3"), &daughter], None)
    };
    let found = current_record(&board, &merged.key, "a record");
    assert_eq!(
        (found.link.as_ref().map(ToString::to_string), found.landed.clone()),
        (Some(other_link.clone()), other.landed.clone()),
        "the one record stands"
    );
    let question = merged.record.clone();
    let owners_link = {
        let mut w = dialer.world();
        w.doc("1.0.1.0.67", false, ACCOUNT, Vec::new());
        file(&mut w, "1.0.1.0.67", &question, &[&daughter], None)
    };
    let found = current_record(&board, &merged.key, "a record");
    assert_eq!(
        (found.link.as_ref().map(ToString::to_string), found.landed.clone()),
        (Some(owners_link), None),
        "the trunk owner's home is current over another's"
    );
    let mut later = merged.record.clone();
    later.landed = Some(RecordLanding::Member { member: a(&format!("{D}.3")), position: 120 });
    let later_link =
        file(&mut dialer.world(), "1.0.1.0.67", &later, &[&format!("{D}.3"), &daughter], None);
    let mut another_key = merged.record.clone();
    another_key.base = a(&format!("{D}.2"));
    file(&mut dialer.world(), "1.0.1.0.67", &another_key, &[&daughter], None);
    dialer.clear();
    let found = current_record(&board, &merged.key, "a record");
    assert_eq!(
        (found.link.as_ref().map(ToString::to_string), found.landed.clone()),
        (Some(later_link.clone()), later.landed.clone()),
        "the newest in the owner's home"
    );
    let ops = dialer.ops();
    assert!(!ops.iter().any(|o| o == "retrieve_i"), "{ops:?}");
    assert!(
        ops.contains(&"image".to_string()) && ops.contains(&"retrieve_v".to_string()),
        "read through the arrangement: {ops:?}"
    );
    // A later compose carries the current record as its prior, beside the
    // record and never in its `replaces`, which the landing fills from its
    // own read (the mutant that copies the prior's link names it there).
    let merged = compose(&board, Some(&token()), &race_inputs()).expect("composed");
    assert_eq!(
        merged.prior.as_ref().and_then(|p| p.link.as_ref()).map(ToString::to_string),
        Some(later_link.clone())
    );
    assert_eq!(merged.record.replaces, None, "the composition's record replaces nothing yet");
    // The owner's journal unreadable: the other account's record stands.
    dialer.world().withheld.insert("1.0.1.0.67".into());
    let found = current_record(&board, &merged.key, "a record");
    assert_eq!(found.link.map(|l| l.to_string()), Some(other_link));
}

/// A RECORD LOOKUP READS EACH JOURNAL ONCE, AND NO OTHER ACCOUNT'S LINK:
/// `N` records of the merger's in one journal, each landing the race's merge
/// in `S`, the later at the later position, beside `N` of another
/// account's, linked to `S` and the daughter too and minted after them.
/// `landing_record` through `S` and `landed_draft` over the key each read
/// the newest of the merger's links alone, then the journal's extent, its
/// image and that one atom — at `N` = 2 and at 8 alike — and none of the
/// other account's links, each answering the newest of the merger's. A
/// `landing_record` whose marker names the oldest landing reads all `N` of
/// the merger's links, newest first, the journal's extent and image once
/// and the atoms in reads that double, one, two, four. The mutant keeping
/// the account's records after reading every link reads the other account's
/// newer links first; the one reading every link of the merger's reads `N`
/// at the first two; the one reading the journal again at each read of its
/// atoms reads its extent and image more than once.
#[test]
fn a_record_lookup_reads_each_journal_once_and_no_other_accounts_link() {
    const JOURNAL: &str = "1.0.1.0.80";
    const THEIRS: &str = "1.0.2.0.80";
    let reads = |dialer: &Scripted| {
        let names = dialer.names();
        ["read_link", "retrieve_doc_v_span_set", "image", "retrieve_v"].map(|op| names.iter().filter(|o| *o == op).count())
    };
    for n in [2u64, 8] {
        let (dialer, board, _) = open(World::race());
        let merged = compose(&board, Some(&token()), &race_inputs()).expect("composed");
        let daughter = format!("{D}.1.1");
        let mut links = Vec::new();
        for k in 0..n {
            let mut record = merged.record.clone();
            record.landed = Some(RecordLanding::Draft { draft: a(S), position: 20 + k });
            let mut w = dialer.world();
            links.push(file(&mut w, JOURNAL, &record, &[S, &daughter], Some(30 + k)));
            file(&mut w, THEIRS, &record, &[S, &daughter], Some(60 + k));
        }
        let marker = |at: u64| crate::board::MergeMarker {
            sides: vec![daughter.clone()],
            head: format!("{D}.2"),
            head_copied: Some(15),
            at: Some(at),
        };
        let link = |found: Option<Record>| found.and_then(|r| r.link).map(|l| l.to_string());
        let each = n as usize;
        dialer.clear();
        let found = landing_record(&board, Some(&token()), &a(K), &a(S), &marker(20 + n), ACCOUNT);
        assert_eq!(link(found.expect("read")), links.last().cloned(), "{n}: the newest");
        assert_eq!(reads(&dialer), [1, 1, 1, 1], "{n}: {:?}", dialer.names());
        dialer.clear();
        let found = landed_draft(&board, Some(&token()), &a(K), &merged.key, ACCOUNT);
        assert_eq!(link(found.expect("read")), links.last().cloned(), "{n}: the newest");
        assert_eq!(reads(&dialer), [1, 1, 1, 1], "{n}: {:?}", dialer.names());
        dialer.clear();
        let found = landing_record(&board, Some(&token()), &a(K), &a(S), &marker(20), ACCOUNT);
        assert_eq!(link(found.expect("read")), links.first().cloned(), "{n}: the oldest");
        let doublings = (each + 1).next_power_of_two().trailing_zeros() as usize;
        assert_eq!(reads(&dialer), [each, 1, 1, doublings], "{n}: {:?}", dialer.names());
    }
}

/// THE PRIOR LOOKUP READS NO RECORD OLDER THAN ITS HEAD: `n` records of the
/// race's merge on `D.2`, filed before the head `D.3` is minted, and the
/// merge composed on `D.3` reads the newest of their links alone — minted
/// below the head's mint, the lookup's floor — and answers no prior, at `n`
/// = 2 and at 40 alike; a record of the merge on `D.3`, filed after, is the
/// prior, read off its one link. The mutant with no floor reads every link;
/// the one reading on past the first record of the key reads two.
#[test]
fn a_prior_lookup_reads_no_record_older_than_its_head() {
    const JOURNAL: &str = "1.0.1.0.80";
    let daughter = format!("{D}.1.1");
    let read_links = |dialer: &Scripted| dialer.names().iter().filter(|o| *o == "read_link").count();
    for n in [2u64, 40] {
        let (dialer, board, _) = open(World::race());
        let merged = compose(&board, Some(&token()), &race_inputs()).expect("composed on D.2");
        {
            let mut w = dialer.world();
            for k in 0..n {
                file(&mut w, JOURNAL, &merged.record, &[&daughter], Some(20 + k));
            }
            w.position = 20 + n;
            w.member(&format!("{D}.3"), vec![ispan(D, 1, 4), ispan(D, 12, 4), ispan(D, 5, 7)], Some(15));
            w.trunk_head.insert(D.to_string(), format!("{D}.3"));
        }
        let on_d3 = Inputs { head: a(&format!("{D}.3")), ..race_inputs() };
        dialer.clear();
        let first = compose(&board, Some(&token()), &on_d3).expect("composed on D.3");
        assert_eq!(first.prior, None, "{n}");
        assert_eq!(read_links(&dialer), 1, "{n}: {:?}", dialer.names());
        let link = file(&mut dialer.world(), JOURNAL, &first.record, &[&daughter], Some(22 + n));
        dialer.clear();
        let again = compose(&board, Some(&token()), &on_d3).expect("composed again");
        assert_eq!(again.prior.and_then(|r| r.link).map(|l| l.to_string()), Some(link), "{n}");
        assert_eq!(read_links(&dialer), 1, "{n}: {:?}", dialer.names());
    }
}

/// A DRAFT LANDED IN AND TAKEN BACK `c` TIMES IS LOOKED UP IN CONSTANT
/// READS: the draft landing's merge landed in `S` and undone `c` times,
/// then landed and undone once more, at `c` = 2 and at 20 alike. The last
/// composition's prior reads two links — the last take-back's, above the
/// floor the draft's state sets, and the last landing's, below it; the last
/// landing reads the same two and the journal's own find one; and the last
/// undo reads its landing's record alone, the newest, and the journal's
/// find one, its record replacing that landing's. The mutant with no floor
/// reads every link at the composition and the landing; the one reading on
/// past the record of the landing reads every link at the undo; the one
/// whose named landing floors its walk at the head's mint alone reads every
/// link at the landing.
#[test]
fn a_draft_landed_and_taken_back_c_times_is_looked_up_in_constant_reads() {
    let read_links = |dialer: &Scripted| dialer.names().iter().filter(|o| *o == "read_link").count();
    for c in [2usize, 20] {
        let (dialer, board, signer, session) = signed_in(draft_landing_world());
        for _ in 0..c {
            landed_in_s(board, &session, &signer);
            undo(board, merger(&session, &signer), &a(S), &a(K), None, None).expect("undone");
        }
        dialer.clear();
        let merged = compose(board, Some(session.token()), &draft_inputs()).expect("composed");
        assert_eq!(read_links(&dialer), 2, "{c}: the composition: {:?}", dialer.names());
        dialer.clear();
        let landing = draft_landing(&session, &signer, Some(a(S)));
        let (_, record) = landing_of(&land(board, &merged, landing).expect("landed"));
        assert_eq!(read_links(&dialer), 3, "{c}: the landing: {:?}", dialer.names());
        dialer.clear();
        undo(board, merger(&session, &signer), &a(S), &a(K), None, None).expect("undone");
        assert_eq!(read_links(&dialer), 2, "{c}: the undo: {:?}", dialer.names());
        let taken_back = appended_record(&dialer);
        assert!(taken_back["landed"].is_null(), "{c}: {taken_back}");
        assert_eq!(taken_back["replaces"].as_str(), Some(record.to_string().as_str()), "{c}");
    }
}

/// THE NEWEST RECORD IS THE ONE WHOSE LINK WAS MINTED LAST (§4, "Its
/// currency"): two records of one key in two journals of the account's,
/// the later link at the lower address, and every read that picks the
/// newest picks the later — `current` and the composition's `prior`,
/// the landing's read-first, whose record replaces it, and a take-back's
/// read of the record naming its draft, whose record replaces that one.
#[test]
fn the_newest_record_is_the_one_whose_link_was_minted_last() {
    let (dialer, board, signer, session) = signed_in(World::race());
    let merged = compose(board, Some(session.token()), &race_inputs()).expect("composed");
    let daughter = format!("{D}.1.1");
    let later = {
        let mut w = dialer.world();
        file(&mut w, "1.0.1.0.74", &merged.record, &[&daughter], Some(20));
        file(&mut w, "1.0.1.0.68", &merged.record, &[&daughter], Some(40))
    };
    let link = |r: Option<Record>| r.and_then(|r| r.link).map(|l| l.to_string());
    assert_eq!(
        link(current(board, Some(&token()), &a(K), &merged.key).expect("the lookup")),
        Some(later.clone()),
        "`current`"
    );
    let again = compose(board, Some(session.token()), &race_inputs()).expect("composed again");
    assert_eq!(link(again.prior.clone()), Some(later.clone()), "the composition's prior");
    dialer.clear();
    land(board, &again, shot(&session, &signer)).expect("landed");
    assert_eq!(
        appended_record(&dialer)["replaces"].as_str(),
        Some(later.as_str()),
        "the landing's record replaces the later"
    );
    // The record naming a draft landing: the take-back's read.
    let (dialer, board, signer, session) = signed_in(draft_landing_world());
    let (merged, landed) = landed_in_s(board, &session, &signer);
    let (position, first) = landing_of(&landed);
    assert!(
        first.to_string().starts_with("1.0.1.0.72.0.2."),
        "the premise: the landing's record at the greater address"
    );
    let mut record = merged.record.clone();
    record.landed = Some(RecordLanding::Draft { draft: a(S), position });
    let later = {
        let mut w = dialer.world();
        let at = w.position + 100;
        file(&mut w, "1.0.1.0.68", &record, &[S], Some(at))
    };
    dialer.clear();
    withdraw(board, merger(&session, &signer), &a(S), &a(K), None).expect("withdrawn");
    assert_eq!(
        appended_record(&dialer)["replaces"].as_str(),
        Some(later.as_str()),
        "the withdrawal's record replaces the later"
    );
}

/// THE TRUNK OWNER'S RECORD IS CURRENT OVER A SUB-ACCOUNT'S (§4, "Its
/// currency"; decision 8): the owner's record of the key in a journal of
/// its own and a sub-account's in the sub-account's, at the greater
/// address and minted later — `current` and the composition's `prior`
/// answer the owner's, an account's records being those whose links lie
/// in it exactly, never in an account nested under it. With the owner's
/// journal withheld, the sub-account's record stands.
#[test]
fn the_trunk_owners_record_is_current_over_a_sub_accounts() {
    let (dialer, board, _, session) = signed_in(World::race());
    let merged = compose(board, Some(session.token()), &race_inputs()).expect("composed");
    let daughter = format!("{D}.1.1");
    let (owners, subs) = {
        let mut w = dialer.world();
        let owners = file(&mut w, "1.0.1.0.68", &merged.record, &[&daughter], Some(20));
        let subs = file(&mut w, "1.0.1.2.0.65", &merged.record, &[&daughter], Some(40));
        (owners, subs)
    };
    let link = |r: Option<Record>| r.and_then(|r| r.link).map(|l| l.to_string());
    assert_eq!(
        link(current(board, Some(&token()), &a(K), &merged.key).expect("the lookup")),
        Some(owners.clone()),
        "`current`"
    );
    let again = compose(board, Some(session.token()), &race_inputs()).expect("composed again");
    assert_eq!(link(again.prior), Some(owners), "the composition's prior");
    dialer.world().withheld.insert("1.0.1.0.68".into());
    assert_eq!(
        link(current(board, Some(&token()), &a(K), &merged.key).expect("the lookup")),
        Some(subs),
        "the owner's journal unreadable"
    );
}

/// THE RECORD A DRAFT'S LANDING STANDS ON IS READ THROUGH THE DRAFT (skep
/// #1140): case (j)'s fork `F` lands in a fresh draft `L`; edited by the
/// forker, the merge composed again lands in a fresh draft `L2`, whose
/// record is the merger's newest of the merge (`landed_draft`). By each
/// draft's marker, `landing_record` answers that draft's own record, and so
/// does `standing_landing`, given the draft alone (the mutant that answers
/// the merger's newest record of the merge answers `L2`'s at `L`); and both
/// go on answering `L`'s as records stand beside it, one at a time:
/// a sub-account's record of the merge naming `L` at the marker's position,
/// newer (the mutant that keeps every account's records answers it); that
/// sub-account's take-back replacing `L`'s record (the mutant that lets
/// another account's records replace the merger's answers none); the
/// merger's record of another merge in `L` (the mutant that tests no head
/// and sides answers it); the merger's record of this merge naming `L` past
/// the marker's position (the mutant that bounds no position answers it);
/// and a newer record of the merger's naming `L` at that position, replaced
/// by a take-back of theirs (the mutant that reads no replacement answers
/// it).
#[test]
fn a_drafts_landing_record_is_read_through_the_draft_whatever_landed_since() {
    let mut w = World::race();
    w.fork(F, "1.0.2", &format!("{D}.1"), vec![ispan(D, 1, 7)]);
    let (dialer, board, signer, session) = signed_in(w);
    let inputs = Inputs { sides: vec![Side::Fork(a(F))], ..race_inputs() };
    let merged = compose(board, Some(session.token()), &inputs).expect("composed");
    let first = land(board, &merged, draft_landing(&session, &signer, None)).expect("landed");
    let Landed::Draft { into: l, record: own, .. } = first else { panic!("{first:?}") };
    dialer.world().change(F, vec![ispan(D, 5, 3)]);
    let again = compose(board, Some(session.token()), &inputs).expect("composed again");
    let second = land(board, &again, draft_landing(&session, &signer, None)).expect("landed");
    let Landed::Draft { into: l2, record: elsewhere, .. } = second else { panic!("{second:?}") };
    assert_ne!(l2, l, "the premise: a fresh draft of its own");
    assert_eq!(
        landed_draft(board, Some(session.token()), &a(K), &merged.key, ACCOUNT)
            .expect("the lookup")
            .and_then(|r| r.link),
        Some(elsewhere.clone()),
        "the premise: the merger's newest record of the merge names L2"
    );
    let marker = |draft: &Address| {
        let frame = frames::doc_metadata(&[draft.to_string()]);
        let Answer::Document(v) = board.op(Some(session.token()), &frame).expect("the read") else {
            panic!("closed")
        };
        crate::board::answers::sole_entry(&v).and_then(crate::board::answers::merge_marker).flatten().expect("the draft's marker")
    };
    let (marked, marked_elsewhere) = (marker(&l), marker(&l2));
    let at = marked.at.expect("the marker's position");
    let standing = |draft: &Address, marker: &crate::board::answers::MergeMarker| {
        landing_record(board, Some(session.token()), &a(K), draft, marker, ACCOUNT)
            .expect("the lookup")
            .and_then(|r| r.link)
    };
    assert_eq!(standing(&l2, &marked_elsewhere), Some(elsewhere.clone()), "L2's own");
    assert_eq!(standing(&l, &marked), Some(own.clone()), "L's own, the merge landed in L2 since");
    let by_mark = |draft: &Address| {
        standing_landing(board, Some(session.token()), &a(K), draft, ACCOUNT)
            .expect("the lookup")
            .and_then(|r| r.link)
    };
    assert_eq!(by_mark(&l2), Some(elsewhere.clone()), "L2's own, by the draft alone");
    assert_eq!(by_mark(&l), Some(own.clone()), "L's own, by the draft alone");
    // Each record stands beside L's in turn, its link minted after every
    // other, as a later write's is.
    let to = [l.to_string(), F.to_string()];
    let plant = |journal: &str, record: &Record| {
        let mut w = dialer.world();
        w.position += 1;
        let minted = w.position;
        a(&file(&mut w, journal, record, &[&to[0], &to[1]], Some(minted)))
    };
    let landed_in_l = |record: &Record, position: u64| Record {
        landed: Some(RecordLanding::Draft { draft: l.clone(), position }),
        ..record.clone()
    };
    let (sub, theirs) = ("1.0.1.2.0.65", "1.0.1.0.90");
    plant(sub, &landed_in_l(&merged.record, at));
    assert_eq!(standing(&l, &marked), Some(own.clone()), "a sub-account's record, newer");
    plant(sub, &Record { landed: None, replaces: Some(own.clone()), ..merged.record.clone() });
    assert_eq!(standing(&l, &marked), Some(own.clone()), "a sub-account's take-back of L's");
    let another = compose(board, Some(session.token()), &race_inputs()).expect("composed");
    plant(theirs, &landed_in_l(&another.record, at));
    assert_eq!(standing(&l, &marked), Some(own.clone()), "the merger's record of another merge");
    plant(theirs, &landed_in_l(&merged.record, at + 1));
    assert_eq!(standing(&l, &marked), Some(own.clone()), "a landing past the marker's");
    let newer = plant(theirs, &landed_in_l(&merged.record, at));
    plant(theirs, &Record { landed: None, replaces: Some(newer), ..merged.record.clone() });
    assert_eq!(
        standing(&l, &marked),
        Some(own.clone()),
        "a newer record of the merger's, taken back"
    );
    assert_eq!(by_mark(&l), Some(own), "every record beside L's, by the draft alone");
}

/// The landing standing in a draft is read by the draft's mark alone.
///
/// The draft landing's world: `S`, staged and carrying no marker, answers
/// none, and so does `D`, a published document, the feed never walked for
/// either. `P` and `P2`, drafts the board records no base for, answer none
/// before any landing; the merge landed in `P`, then in `P2`, `P` answers
/// its own record by the landing standing by its `set_arrangement` rows on
/// the supplement, nothing read at a past position with no row after the
/// landing, and `P2` its own (the mutant that answers the merger's newest
/// record of the merge answers `P2`'s at `P`; the one that reads no mark
/// with no base record answers neither). Skep #914: a plain
/// re-arrangement of `P` since, naming no merge, that leaves `P` in
/// another state than before the landing leaves the landing standing (the
/// mutant that reads the latest row of any kind answers none); one that
/// leaves `P` as it stood before the landing takes it back, and it stays
/// taken back once `P` is re-arranged to the merge's words again (the
/// mutant that judges only the latest plain row answers `P`'s record).
/// `P` withheld is refused `Unreadable` and a draft the board never
/// registered `NoSuchDocument`, each naming the draft, never none (SP-14).
#[test]
fn the_landing_standing_in_a_draft_is_read_by_its_mark_alone() {
    let (p, p2) = ("1.0.1.0.67", "1.0.1.0.68");
    let mut w = draft_landing_world();
    w.doc(p, false, ACCOUNT, vec![ispan(D, 1, 11)]);
    w.doc(p2, false, ACCOUNT, vec![ispan(D, 1, 11)]);
    let (dialer, board, signer, session) = signed_in(w);
    let standing = |draft: &str| {
        standing_landing(board, Some(session.token()), &a(K), &a(draft), ACCOUNT)
            .map(|r| r.and_then(|r| r.link))
    };
    let walked = |draft: &str| {
        dialer.ops().iter().any(|o| {
            o.starts_with("GET /changes?")
                && o.contains(&format!("under={draft}"))
                && o.contains("drafts=true")
        })
    };
    dialer.clear();
    assert_eq!(standing(S), Ok(None), "S carries no marker");
    assert_eq!(standing(D), Ok(None), "a published document");
    assert!(!walked(S) && !walked(D), "no feed walk: {:?}", dialer.ops());
    assert_eq!(standing(p), Ok(None), "P before any landing");
    assert!(walked(p), "P's own rows on the supplement: {:?}", dialer.ops());
    // The merge landed in P, then in P2.
    let merged = compose(board, Some(session.token()), &draft_inputs()).expect("composed");
    let first = land(board, &merged, draft_landing(&session, &signer, Some(a(p)))).expect("in P");
    let (_, own) = landing_of(&first);
    let second =
        land(board, &merged, draft_landing(&session, &signer, Some(a(p2)))).expect("in P2");
    let (_, elsewhere) = landing_of(&second);
    assert_eq!(dialer.world().standing(p), (None, None), "the premise: no base, no marker");
    dialer.clear();
    assert_eq!(standing(p), Ok(Some(own.clone())), "P's own, the merge landed in P2 since");
    assert_eq!(standing(p2), Ok(Some(elsewhere)), "P2's own");
    assert!(
        dialer.ops().iter().all(|o| !o.starts_with("at:")),
        "no row after either landing, nothing read at a past position: {:?}",
        dialer.ops()
    );
    // Plain re-arrangements of P, each naming no merge.
    let rearrange = |ispans: &[Ispan]| {
        let at = dialer.world().position;
        let plain = frames::set_arrangement(p, &whole_of(&dialer, p, ispans), at, None, None, None, None);
        let Answer::Document(ack) = board.op(Some(session.token()), &plain).expect("the write")
        else {
            panic!("closed")
        };
        assert!(acked_at(&ack).is_some(), "the premise: re-arranged: {ack}");
    };
    rearrange(&[ispan(D, 1, 5)]);
    assert_eq!(standing(p), Ok(Some(own)), "another state than before the landing: it stands");
    rearrange(&[ispan(D, 1, 11)]);
    assert_eq!(standing(p), Ok(None), "P as before the landing: taken back");
    rearrange(&draft_m());
    assert_eq!(standing(p), Ok(None), "taken back for good, the merge's words again since");
    // Refused reads, each naming the draft.
    dialer.world().withheld.insert(p.to_string());
    assert_eq!(standing(p), Err(Refusal::Unreadable(a(p))), "P withheld");
    let unregistered = "1.0.1.0.99";
    assert_eq!(standing(unregistered), Err(Refusal::NoSuchDocument(a(unregistered))));
}

/// An edit's row is none of the rows the landings' walk reads.
///
/// The merge landed in `P`, a draft the board records no base for, and `P`
/// then edited as text: one `edit` row under the draft, naming no merge,
/// `P` holding the merge's words and one more. The landing stands, and the
/// walk reads no past state: it keeps the draft's `set_arrangement` rows
/// alone, so the edit's row is no re-arrangement to compare with the state
/// before the landing (the mutant that keeps an `edit` row as a plain one
/// reads `P` before the landing and at the edit). An edit that leaves `P`
/// exactly as it stood before the landing is no take-back either, where a
/// `set_arrangement` row leaving it so is one: the landing stands still.
#[test]
fn an_edits_row_after_a_baseless_landing_is_no_row_the_landings_walk_reads() {
    let p = "1.0.1.0.67";
    let c = vec![ispan(D, 1, 11)];
    let mut w = draft_landing_world();
    w.text(p, 1, "!");
    w.doc(p, false, ACCOUNT, c.clone());
    let (dialer, board, signer, session) = signed_in(w);
    let merged = compose(board, Some(session.token()), &draft_inputs()).expect("composed");
    let landed = land(board, &merged, draft_landing(&session, &signer, Some(a(p)))).expect("in P");
    let (at, own) = landing_of(&landed);
    let standing = || baseless_landing(board, Some(session.token()), &a(p)).map(|mark| mark.and_then(|mark| mark.at));
    let record = || standing_landing(board, Some(session.token()), &a(K), &a(p), ACCOUNT).map(|r| r.and_then(|r| r.link));
    // The edit: the merge's words and one of the draft's own after them.
    let mut edited = draft_m();
    edited.push(ispan(p, 1, 1));
    let edit = dialer.world().text_edit(p, edited);
    assert!(edit > at, "the premise: the edit's row follows the landing's");
    let rows = dialer.world().rows.clone();
    assert_eq!(rows.last().map(|row| (row.op, row.docs.clone())), Some(("edit", vec![p.to_string()])), "the premise: an `edit` row under the draft");
    dialer.clear();
    assert_eq!(standing(), Ok(Some(at)), "the landing stands behind the edit's row");
    assert_eq!(record(), Ok(Some(own.clone())), "and its record with it");
    assert!(dialer.positions("image").is_empty() && dialer.positions("doc_metadata").is_empty(), "nothing read at a past position: {:?}", dialer.ops());
    // An edit back to the state before the landing: no take-back.
    let back = dialer.world().text_edit(p, c);
    assert!(back > edit);
    dialer.clear();
    assert_eq!(standing(), Ok(Some(at)), "an edit's row takes no landing back");
    assert_eq!(record(), Ok(Some(own)), "its record standing");
    assert!(dialer.positions("image").is_empty() && dialer.positions("doc_metadata").is_empty(), "nothing read at a past position: {:?}", dialer.ops());
}

/// A baseless landing whose past state is reclaimed is read as none.
///
/// Skep #914: the merge landed in `P`, a draft the board records no base
/// for, its record written, and `P` re-arranged since by a row naming no
/// merge. The board's history floor then stands at the landing, so the
/// state before it, which the walk compares that row with, is reclaimed:
/// `standing_landing` answers none, saying nothing of a landing it cannot
/// judge, while the library's `baseless_landing` and the undo are refused
/// `HistoryReclaimed` naming the position before the landing, the undo with
/// nothing sent. With no row after the landing, the floor is never met:
/// `standing_landing` answers the landing's record, nothing read at a past
/// position.
#[test]
fn a_baseless_landing_whose_past_state_is_reclaimed_is_read_as_none() {
    let p = "1.0.1.0.67";
    let mut w = draft_landing_world();
    w.doc(p, false, ACCOUNT, vec![ispan(D, 1, 11)]);
    let (dialer, board, signer, session) = signed_in(w);
    let standing = || {
        standing_landing(board, Some(session.token()), &a(K), &a(p), ACCOUNT)
            .map(|r| r.and_then(|r| r.link))
    };
    let merged = compose(board, Some(session.token()), &draft_inputs()).expect("composed");
    let before = dialer.world().position;
    let landed = land(board, &merged, draft_landing(&session, &signer, Some(a(p)))).expect("in P");
    let (at, own) = landing_of(&landed);
    dialer.world().floor = Some(at);
    dialer.clear();
    assert_eq!(standing(), Ok(Some(own)), "no row after the landing: the floor never met");
    assert!(dialer.positions("doc_metadata").is_empty(), "nothing read at a past position");
    let typed = dialer.world().position;
    let plain = frames::set_arrangement(p, &whole_of(&dialer, p, &[ispan(D, 1, 5)]), typed, None, None, None, None);
    let Answer::Document(ack) = board.op(Some(session.token()), &plain).expect("the write") else {
        panic!("closed")
    };
    assert!(acked_at(&ack).is_some(), "the premise: re-arranged: {ack}");
    let reclaimed = Refusal::HistoryReclaimed { at: before, floor: Some(at) };
    assert_eq!(standing(), Ok(None), "the state before the landing reclaimed: none");
    assert_eq!(
        baseless_landing(board, Some(session.token()), &a(p)),
        Err(reclaimed.clone()),
        "the library's reader answers the reclaim as itself"
    );
    let rows = rows_cleared(&dialer);
    assert_eq!(
        undo(board, merger(&session, &signer), &a(p), &a(K), None, None),
        Err(reclaimed),
        "the undo refused"
    );
    assert!(
        dialer.frames("set_arrangement").is_empty() && dialer.frames("insert").is_empty(),
        "nothing sent: {:?}",
        dialer.ops()
    );
    assert_eq!(dialer.world().rows.len(), rows, "nothing committed");
}

/// `verify`'s three verdicts: Equal where the member holds M over its
/// `placed` positions, Differs at the first V-ordinal where it does not,
/// Unreadable where the member is withheld — M recomputed from the
/// record's inputs, `compare` asked once as the oracle of the join.
#[test]
fn verify_answers_equal_differs_and_unreadable() {
    let (dialer, board, signer, session) = signed_in(World::race());
    let merged = compose(board, Some(session.token()), &race_inputs()).expect("composed");
    land(board, &merged, shot(&session, &signer)).expect("landed");
    let record = current_record(board, &merged.key, "the record");
    dialer.clear();
    assert_eq!(verify(board, Some(&token()), &record), Ok(Verdict::Equal));
    let ops = dialer.names();
    assert_eq!(ops.iter().filter(|o| *o == "compare").count(), 1, "{ops:?}");
    assert!(!ops.iter().any(|o| ["publish", "insert", "make_link"].contains(&o.as_str())));
    let compare = &dialer.frames("compare")[0];
    assert_eq!(compare["rho1"][0]["doc"], format!("{D}.1"));
    assert_eq!(
        compare["rho2"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["doc"].as_str().unwrap().to_string())
            .collect::<Vec<_>>(),
        [format!("{D}.2"), format!("{D}.1.1")]
    );
    let mut differs = record.clone();
    differs.landed = Some(RecordLanding::Member { member: a(&format!("{D}.2")), position: 0 });
    assert_eq!(
        verify(board, Some(&token()), &differs),
        Ok(Verdict::Differs { at: 12 }),
        "the head keeps ' sat' past M's eleven positions"
    );
    let mut another = record.clone();
    another.landed =
        Some(RecordLanding::Member { member: a(&format!("{D}.1.1")), position: 0 });
    assert_eq!(
        verify(board, Some(&token()), &another),
        Ok(Verdict::Differs { at: 5 }),
        "the daughter has no 'big ' at V 5"
    );
    dialer.world().withheld.insert(format!("{D}.3"));
    assert_eq!(
        verify(board, Some(&token()), &record),
        Ok(Verdict::Unreadable(a(&format!("{D}.3"))))
    );
    let mut question = record.clone();
    question.landed = None;
    assert!(matches!(verify(board, Some(&token()), &question), Err(Refusal::Halt(_))));
    // The oracle in pages: a board whose page is one block an operand
    // answers a frame a page of the base against a page of the sides, each
    // continuation sending the go-on back beside both operands as first
    // sent, and the join still agrees.
    dialer.world().withheld.clear();
    dialer.world().compare_cap = 1;
    dialer.clear();
    assert_eq!(verify(board, Some(&token()), &record), Ok(Verdict::Equal));
    let frames = dialer.frames("compare");
    assert!(frames.len() > 1, "{:?}", dialer.ops());
    assert!(frames[1..].iter().all(|f| f["cur"].is_object() && (&f["rho1"], &f["rho2"]) == (&frames[0]["rho1"], &frames[0]["rho2"])), "each continuation carries the go-on and the operands as first sent");
    assert!(frames[0].get("cur").is_none(), "a first page carries none");
    // The oracle in parts: a pair budget of one pair a call is no page's to
    // divide, so the read is asked a side at a time and then by halves
    // until each part answers, and the join still agrees.
    dialer.world().compare_cap = 1 << 12;
    dialer.world().pair_cap = 1;
    dialer.clear();
    assert_eq!(verify(board, Some(&token()), &record), Ok(Verdict::Equal));
    assert!(dialer.frames("compare").len() > 1, "{:?}", dialer.ops());
    assert!(dialer.frames("compare").iter().all(|f| f.get("cur").is_none()), "parts within the operand budget are one page each");
}

/// A landed member whose stretches do not read is given no verdict.
///
/// Whether its shot named a change says how far the member is read, so a
/// list with an entry that does not read, the first or a later one, and an
/// answer with no such member are each refused as an answer this client
/// cannot read. It is never [`Verdict::Differs`], which would say that the
/// member holds another merge, nor [`Verdict::Unreadable`], which says that
/// it is withheld.
#[test]
fn a_landed_member_whose_stretches_do_not_read_is_given_no_verdict() {
    let (dialer, board, signer, session) = signed_in(World::race());
    let merged = compose(board, Some(session.token()), &race_inputs()).expect("composed");
    land(board, &merged, shot(&session, &signer)).expect("landed");
    let record = current_record(board, &merged.key, "the record");
    let member = format!("{D}.3");
    let read = json!({"start": "1", "width": "0", "placed": "4"});
    assert_eq!(verify(board, Some(&token()), &record), Ok(Verdict::Equal), "the premise: a list that reads");
    for (what, list) in [
        ("the first entry", Some(json!([{"start": "1", "width": "0"}, read]))),
        ("a later entry", Some(json!([read, {"start": "9", "width": "0"}]))),
        ("no such member", None),
    ] {
        dialer.world().odd_stretches.insert(member.clone(), list);
        let refused = verify(board, Some(&token()), &record);
        assert!(matches!(&refused, Err(Refusal::Halt(halt)) if halt.to_string().contains("doc_metadata") && halt.to_string().contains(&format!("`stretches` of {member}"))), "{what}: {refused:?}");
    }
}

/// A withheld input withholds the verdict; an unregistered one is refused.
///
/// The race shape landed by a shot verifies Equal; with the trunk, the
/// head, the base or the daughter withheld alone, `verify` answers
/// Unreadable naming it. A grant withdrawn between the daughter's image
/// and the join's `compare` refuses the compare naming the daughter in
/// its `site.addr`, and the verdict names the daughter, not the base the
/// compare's first region holds. A side the board has never registered
/// is no withheld document: it is refused `NoSuchDocument` (merge record
/// §4, testimony; D14; wire.md §The read predicate).
#[test]
fn a_withheld_input_withholds_the_verdict_and_an_unregistered_one_is_refused() {
    let (dialer, board, signer, session) = signed_in(World::race());
    let merged = compose(board, Some(session.token()), &race_inputs()).expect("composed");
    land(board, &merged, shot(&session, &signer)).expect("landed");
    let record = current_record(board, &merged.key, "the record");
    dialer.clear();
    assert_eq!(verify(board, Some(&token()), &record), Ok(Verdict::Equal), "the premise");
    let compare_at = dialer
        .served
        .lock()
        .unwrap()
        .iter()
        .position(|(line, _)| line == "at:compare")
        .expect("the join's compare");
    let daughter = format!("{D}.1.1");
    for hidden in [D.to_string(), format!("{D}.2"), format!("{D}.1"), daughter.clone()] {
        dialer.world().withheld = BTreeSet::from([hidden.clone()]);
        assert_eq!(
            verify(board, Some(&token()), &record),
            Ok(Verdict::Unreadable(a(&hidden))),
            "{hidden} withheld"
        );
    }
    // The daughter's grant withdrawn after its image, before the compare.
    dialer.world().withheld.clear();
    dialer.world().withhold = Some((compare_at + 1, daughter.clone()));
    dialer.clear();
    assert_eq!(verify(board, Some(&token()), &record), Ok(Verdict::Unreadable(a(&daughter))));
    assert!(dialer.world().withhold.is_none(), "the grant withdrawn mid-walk");
    let ops = dialer.ops();
    assert!(
        dialer.frames("image").iter().any(|f| f["d"].as_str() == Some(daughter.as_str())),
        "the daughter imaged before its grant was withdrawn: {ops:?}"
    );
    assert_eq!(
        ops.last().map(String::as_str),
        Some("at:compare"),
        "the refused compare is the last read: {ops:?}"
    );
    // A side the board has never registered: refused, no verdict.
    dialer.world().withheld.clear();
    assert_eq!(record.sides[1], SideAt::Member { at: a(&daughter), role: Role::Alternative });
    let unregistered = a(&format!("{D}.1.7"));
    let mut naming = record.clone();
    naming.sides[1] = SideAt::Member { at: unregistered.clone(), role: Role::Alternative };
    assert_eq!(
        verify(board, Some(&token()), &naming),
        Err(Refusal::NoSuchDocument(unregistered))
    );
}

/// A refusal naming no document at the join's `compare` is surfaced verbatim.
///
/// The race shape landed by a shot verifies Equal, its `compare` naming the
/// base `D.1` in ρ₁ and the head and the daughter in ρ₂. The base's grant
/// withdrawn before the compare, then the daughter's, each answered with no
/// site and then with a `site.addr` no address parses, is no verdict naming
/// the base, the compare's first document: `verify` answers the board's
/// `withheld` verbatim, the refused compare its last read. So does the
/// daughter gone before the compare, whose `doc_not_registered` names no
/// document (SP-18; wire.md §Rejections). A read of one document names its
/// one argument whatever the site: the trunk withheld answers Unreadable
/// naming it.
#[test]
fn a_refusal_naming_no_document_at_the_joins_compare_is_the_boards_refusal_verbatim() {
    let (dialer, board, signer, session) = signed_in(World::race());
    let merged = compose(board, Some(session.token()), &race_inputs()).expect("composed");
    land(board, &merged, shot(&session, &signer)).expect("landed");
    let record = current_record(board, &merged.key, "the record");
    dialer.clear();
    assert_eq!(verify(board, Some(&token()), &record), Ok(Verdict::Equal), "the premise");
    let compare_at = dialer.served_index("at:compare");
    // The verification's answer is the compare's refusal of `code`, as the
    // board gave it, and the compare its last read.
    let verbatim = |code: &str, case: &str| {
        dialer.clear();
        let err = verify(board, Some(&token()), &record).expect_err(case);
        let Refusal::Halt(Halt::Refused(r)) = &err else { panic!("{case}: {err:?}") };
        assert_eq!(
            (r.code.as_str(), r.detail.as_deref(), r.op.as_deref()),
            (code, None, Some("compare")),
            "{case}"
        );
        let ops = dialer.ops();
        assert_eq!(ops.last().map(String::as_str), Some("at:compare"), "{case}: {ops:?}");
    };
    for site in [Value::Null, json!({"addr": "x"})] {
        dialer.world().withheld_site = Some(site.clone());
        for hidden in [format!("{D}.1"), format!("{D}.1.1")] {
            dialer.world().withheld.clear();
            dialer.world().withhold = Some((compare_at, hidden.clone()));
            verbatim("withheld", &format!("{hidden} withheld before the compare, site {site}"));
            assert!(dialer.world().withhold.is_none(), "the grant withdrawn mid-walk");
        }
        dialer.world().withheld = BTreeSet::from([D.to_string()]);
        assert_eq!(
            verify(board, Some(&token()), &record),
            Ok(Verdict::Unreadable(a(D))),
            "the trunk withheld, site {site}"
        );
    }
    dialer.world().withheld.clear();
    dialer.world().withheld_site = None;
    dialer.world().unregister = Some((compare_at, format!("{D}.1.1")));
    verbatim("doc_not_registered", "the daughter gone before the compare");
}

/// An ispan a readable side windows from a document the reader may not
/// read refuses where the value rule reads it, naming that document.
///
/// The race shape with a second daughter `D.1.2` adding "big " at `D·4|D·5`
/// as a window onto `W`, another account's draft, beside the head's own
/// fresh "big ": the dedup reads both groups, keeps the head's and drops
/// the daughter's copy, the record naming that place and the window
/// dropped, read back from its JSON too, and a record of it landed on the
/// head verifies Equal. With `W` withheld the daughter stays readable and
/// is imaged whole, and its delivery masks the window as a `withheld` item
/// at its own position (wire.md §Value encodings): `compose` refuses
/// `Unreadable(W)` at the value read through the daughter, and `verify`
/// answers `Unreadable(W)`, the verdict withheld (merge record §4; D14). A
/// reference in the window's place is no withheld ispan: it is faced as a
/// board fault.
#[test]
fn a_withheld_ispan_in_a_readable_side_refuses_naming_its_origin() {
    const W: &str = "1.0.2.0.70";
    let daughter = format!("{D}.1.2");
    let mut w = World::race();
    w.text(W, 1, "big ");
    w.doc(W, false, "1.0.2", vec![ispan(W, 1, 4)]);
    w.member(&daughter, vec![ispan(D, 1, 4), ispan(W, 1, 4), ispan(D, 5, 7)], Some(11));
    let (dialer, board, _) = open(w);
    let inputs = Inputs { sides: vec![Side::Member(a(&daughter))], ..race_inputs() };
    // The premise, `W` readable: the dedup fires at the order gap.
    let merged = compose(&board, Some(&token()), &inputs).expect("composed");
    assert_eq!(
        m_ispans(&merged),
        vec![ispan(D, 1, 4), ispan(D, 12, 4), ispan(D, 5, 7)],
        "the head's 'big ' kept, the daughter's copy dropped"
    );
    assert_eq!(merged.composed.values.applied, vec![GapId(1)]);
    let dropped = vec![(SideIx(1), ispan(W, 1, 4))];
    let once = vec![Deduped { gap: GapId(1), kept: vec![SideIx(0)], dropped }];
    assert_eq!(merged.record.deduped(), once, "the place kept once, the daughter's window dropped");
    let back = Record::from_value(&merged.record.to_value()).expect("the record reads back");
    assert_eq!(back.deduped(), once, "named by a record read back from its JSON");
    let mut record = merged.record.clone();
    record.landed = Some(RecordLanding::Member { member: a(&format!("{D}.2")), position: 0 });
    dialer.clear();
    assert_eq!(verify(&board, Some(&token()), &record), Ok(Verdict::Equal), "the premise");
    // The recomputation's metadata and images as of one position, its
    // values at the head (skep #1144).
    let p = dialer.world().position;
    let imaged = dialer.positions("image");
    assert!(!imaged.is_empty() && imaged.iter().all(|at| *at == p), "the images as of one position: {:?}", dialer.ops());
    assert!(
        !dialer.frames("retrieve_v").is_empty() && dialer.positions("retrieve_v").is_empty(),
        "the values at the head: {:?}",
        dialer.ops()
    );
    // `W` withheld: the daughter readable, its window masked.
    dialer.world().withheld.insert(W.to_string());
    dialer.clear();
    assert_eq!(compose(&board, Some(&token()), &inputs), Err(Refusal::Unreadable(a(W))));
    let ops = dialer.ops();
    assert!(
        dialer.frames("image").iter().any(|f| f["d"].as_str() == Some(daughter.as_str())),
        "the daughter imaged whole: {ops:?}"
    );
    assert_eq!(
        ops.last().map(String::as_str),
        Some("retrieve_v"),
        "the masked value read is the last, at the head: {ops:?}"
    );
    let masked = dialer.frames("retrieve_v").pop().expect("a value read");
    assert_eq!(
        masked["specs"][0]["doc"].as_str(),
        Some(daughter.as_str()),
        "read through the daughter by its V-ordinals, which the board answered"
    );
    assert_eq!(verify(&board, Some(&token()), &record), Ok(Verdict::Unreadable(a(W))));
    // A reference in the window's place: no withheld ispan, a board fault.
    dialer.world().withheld.clear();
    dialer.world().values.insert((W.to_string(), 1), Val::Ref(format!("{W}.0.2.1")));
    match compose(&board, Some(&token()), &inputs) {
        Err(Refusal::Halt(Halt::Halt(face))) => {
            assert!(face.cause.contains("a reference"), "{face}");
            assert!(face.act.contains("board fault"), "{face}");
        }
        other => panic!("a reference is a board fault: {other:?}"),
    }
}

/// The read by identity's `withheld` naming no document is surfaced verbatim.
///
/// The race shape with the merger's draft `S`, staged from `D.1`, adding
/// "big " at `D·4|D·5` as a window onto `W`, another account's draft,
/// beside the head's own fresh "big ": the dedup reads `S`'s group by
/// identity, one `retrieve_i` of `W`'s four words, and keeps the head's;
/// a record of it landed on the head verifies Equal. With `W` withheld and
/// the board naming it, `compose` refuses `Unreadable(W)` and `verify`
/// answers it. Answered with no site, then with a `site.addr` no address
/// parses, the read by identity — of the documents its spans lie in, `S`
/// not among them — refuses both acts with the board's `withheld`
/// verbatim, the read their last, never `S` named in the board's place
/// (SP-18; wire.md §Content & provenance reads).
#[test]
fn a_withheld_naming_no_document_at_the_read_by_identity_is_the_boards_refusal_verbatim() {
    const W: &str = "1.0.2.0.70";
    let mut w = World::race();
    w.text(W, 1, "big ");
    w.doc(W, false, "1.0.2", vec![ispan(W, 1, 4)]);
    w.doc(S, false, ACCOUNT, vec![ispan(D, 1, 4), ispan(W, 1, 4), ispan(D, 5, 7)]);
    w.staged(S, &format!("{D}.1"), 11);
    let (dialer, board, _) = open(w);
    let inputs = draft_inputs();
    // The premise, `W` readable: the dedup reads `S`'s group by identity.
    let merged = compose(&board, Some(&token()), &inputs).expect("composed");
    assert_eq!(
        m_ispans(&merged),
        vec![ispan(D, 1, 4), ispan(D, 12, 4), ispan(D, 5, 7)],
        "the head's 'big ' kept, S's copy dropped"
    );
    assert_eq!(merged.composed.values.applied, vec![GapId(1)]);
    let by_identity = dialer.frames("retrieve_i");
    assert_eq!(by_identity.len(), 1, "{:?}", dialer.ops());
    assert_eq!(by_identity[0]["spans"], json!([{"start": format!("{W}.0.1.1"), "width": "4"}]));
    let mut record = merged.record.clone();
    record.landed = Some(RecordLanding::Member { member: a(&format!("{D}.2")), position: 0 });
    assert_eq!(verify(&board, Some(&token()), &record), Ok(Verdict::Equal), "the premise");
    // `W` withheld, the board naming it.
    dialer.world().withheld.insert(W.to_string());
    assert_eq!(compose(&board, Some(&token()), &inputs), Err(Refusal::Unreadable(a(W))));
    assert_eq!(verify(&board, Some(&token()), &record), Ok(Verdict::Unreadable(a(W))));
    // The board naming no document this client parses: the act refused
    // with the read's `withheld` as the board gave it, that read its last.
    let verbatim = |err: &Refusal, case: &str| {
        let Refusal::Halt(Halt::Refused(r)) = err else { panic!("{case}: {err:?}") };
        assert_eq!(
            (r.code.as_str(), r.detail.as_deref(), r.op.as_deref()),
            ("withheld", None, Some("retrieve_i")),
            "{case}"
        );
        let ops = dialer.ops();
        assert_eq!(ops.last().map(String::as_str), Some("retrieve_i"), "{case}: {ops:?}");
    };
    for site in [Value::Null, json!({"addr": "x"})] {
        dialer.world().withheld_site = Some(site.clone());
        dialer.clear();
        let err = compose(&board, Some(&token()), &inputs).expect_err("refused");
        verbatim(&err, &format!("compose, site {site}"));
        dialer.clear();
        let err = verify(&board, Some(&token()), &record).expect_err("refused");
        verbatim(&err, &format!("verify, site {site}"));
    }
}

/// A gap of two groups the merger moved lands, and its record verifies.
///
/// The race shape with a second daughter adding "fat " at `D·4|D·5`:
/// the merger moves the order gap after `D·11`, so M is one ispan; the
/// record read back holds the gap where M holds it and re-states the
/// move, so `verify` composes the landed M again and answers `Equal`
/// (merge record §4).
#[test]
fn a_moved_gap_of_two_groups_lands_and_verifies_equal() {
    let mut w = World::race();
    w.text(D, 16, "fat ");
    w.member(&format!("{D}.1.2"), vec![ispan(D, 1, 4), ispan(D, 16, 4), ispan(D, 5, 7)], Some(11));
    let (_, board, signer, session) = signed_in(w);
    let end = a(&format!("{D}.0.1.11"));
    let inputs = Inputs {
        sides: vec![Side::Member(a(&format!("{D}.1.2")))],
        options: Options {
            resolutions: vec![Resolution {
                gap: GapId(1),
                choice: Choice::After(end.clone()),
                by: ResolvedBy::Person,
            }],
            ..Options::default()
        },
        ..race_inputs()
    };
    let merged = compose(board, Some(session.token()), &inputs).expect("composed");
    assert!(merged.composed.ignored.is_empty(), "{:?}", merged.composed.ignored);
    assert_eq!(m_ispans(&merged), vec![ispan(D, 1, 19)], "the cat satbig fat ");
    land(board, &merged, shot(&session, &signer)).expect("landed");
    let record = current_record(board, &merged.key, "the record");
    let gap = &record.gaps[0];
    assert_eq!(
        (gap.kind, gap.after.clone(), gap.before.clone()),
        (GapKind::Order, Some(end), None),
        "the gap where M holds it"
    );
    assert_eq!(verify(board, Some(&token()), &record), Ok(Verdict::Equal));
}

/// The `Record` round-trips through its JSON, its `type` fixed `merge`.
///
/// Its gaps keep their ispans and the resolutions they re-state, a draft
/// side and a draft landing included; an object of another type or
/// version is no record, nor is one whose gap names a side past the one
/// byte a side is numbered by.
#[test]
fn the_record_round_trips_and_names_its_type() {
    let (_, board, _) = open(World::race());
    let mut merged = compose(&board, Some(&token()), &race_inputs()).expect("composed");
    merged.record.sides.push(SideAt::Draft {
        at: a(S),
        position: Some(7),
        arranged: SideState::At(7),
    });
    merged.record.landed = Some(RecordLanding::Draft { draft: a(S), position: 9 });
    merged.record.claims = vec![a(&format!("{DOC1}.0.2.4"))];
    merged.record.replaces = Some(a(&format!("{DOC1}.0.2.2")));
    merged.record.gaps = vec![
        Gap {
            id: GapId(1),
            kind: GapKind::Order,
            after: Some(a(&format!("{D}.0.1.4"))),
            before: Some(a(&format!("{D}.0.1.5"))),
            ispans: vec![(SideIx(0), ispan(D, 12, 4)), (SideIx(1), ispan(D, 16, 4))],
            placed: Placement::Order(vec![SideIx(1), SideIx(0)]),
            settled: true,
            resolved_by: Some(ResolvedBy::Agent),
            spots: vec![],
            removed: vec![],
        },
        Gap {
            id: GapId(2),
            kind: GapKind::Corner,
            after: None,
            before: Some(a(&format!("{D}.0.1.1"))),
            ispans: vec![(SideIx(1), ispan(Z, 3, 2))],
            placed: Placement::Omitted,
            settled: true,
            resolved_by: Some(ResolvedBy::Answer(a(&format!("{DOC1}.0.1.7")))),
            spots: vec![],
            removed: vec![],
        },
        Gap {
            id: GapId(3),
            kind: GapKind::Anchor,
            after: Some(a(&format!("{D}.0.1.4"))),
            before: Some(a(&format!("{D}.0.1.8"))),
            ispans: vec![(SideIx(1), ispan(D, 15, 1))],
            placed: Placement::Before,
            settled: true,
            resolved_by: Some(ResolvedBy::Rule),
            spots: vec![],
            removed: vec![],
        },
    ];
    merged.record.values.applied = vec![GapId(1)];
    merged.record.values.retyped = vec![(SideIx(0), ispan(D, 20, 3))];
    let v = merged.record.to_value();
    assert_eq!(
        (v["type"].as_str(), v["v"].as_u64(), v["rules"].as_str()),
        (Some("merge"), Some(1), Some("merge-rules-4"))
    );
    assert_eq!(
        v["values"]["retyped"],
        json!([{"side": 0, "i_start": format!("{D}.0.1.20"), "width": "3"}]),
        "each ispan the retype took out of M, with its side"
    );
    assert_eq!(
        v["gaps"][0]["ispans"][0],
        json!({"side": 0, "i_start": format!("{D}.0.1.12"), "width": "4"})
    );
    assert_eq!(
        (
            v["gaps"][0]["placed"].clone(),
            v["gaps"][1]["placed"].clone(),
            v["gaps"][2]["placed"].clone()
        ),
        (json!([1, 0]), json!("omitted"), json!("before"))
    );
    assert_eq!(v["gaps"][1]["resolved_by"], format!("answer:{DOC1}.0.1.7"));
    assert_eq!(
        v["sides"][2],
        json!({"at": {"draft": S, "position": 7}, "role": "draft", "arranged": 7})
    );
    assert_eq!(v["landed"], json!({"draft": S, "position": 9}));
    assert!(v.get("link").is_none(), "the link is no member of the body");
    let back = Record::from_value(&v).expect("a record");
    assert_eq!(back, merged.record);
    let answer = ResolvedBy::Answer(a(&format!("{DOC1}.0.1.7")));
    assert_eq!(
        back.options().resolutions,
        vec![
            Resolution {
                gap: GapId(1),
                choice: Choice::After(a(&format!("{D}.0.1.4"))),
                by: ResolvedBy::Agent
            },
            Resolution {
                gap: GapId(1),
                choice: Choice::Before(a(&format!("{D}.0.1.5"))),
                by: ResolvedBy::Agent
            },
            Resolution {
                gap: GapId(1),
                choice: Choice::Order(vec![SideIx(1), SideIx(0)]),
                by: ResolvedBy::Agent
            },
            Resolution {
                gap: GapId(2),
                choice: Choice::Before(a(&format!("{D}.0.1.1"))),
                by: answer.clone()
            },
            Resolution { gap: GapId(2), choice: Choice::Omit, by: answer }
        ],
        "each gap a merger settled re-stated as its place by each anchor that stands, then its placement"
    );
    let mut other = v.clone();
    other["type"] = json!("skep-head");
    assert_eq!(Record::from_value(&other), None);
    other["type"] = json!("merge");
    other["v"] = json!(2);
    assert_eq!(Record::from_value(&other), None);
    // A gap naming a side past the one byte a side is numbered by, in its
    // ispans or its order, is no record; 255, the last, reads.
    let mut wide = v.clone();
    wide["gaps"][0]["ispans"][0]["side"] = json!(255);
    assert_eq!(Record::from_value(&wide).map(|r| r.gaps[0].ispans[0].0), Some(SideIx(255)));
    wide["gaps"][0]["ispans"][0]["side"] = json!(256);
    assert_eq!(Record::from_value(&wide), None, "never read as the head's 0");
    let mut wide = v.clone();
    wide["gaps"][0]["placed"] = json!([1, 256]);
    assert_eq!(Record::from_value(&wide), None);
}
