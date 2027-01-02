//! Nothing goes in that the last look keeps out: each thing that can come between the two looks,
//! one at a time. No landing is sent then, no signature is made, and the board stands as it did.

use skep_client::change::rests::RetiredSince;
use skep_client::landing::act::Step;
use skep_client::sign::signer_from_seed;
use skep_identity::Fingerprint;

use crate::common::wire_enroll;
use crate::tree::signed::rests::lies::{gone, letters};

use super::*;

/// What comes between the two looks.
type Comes = Box<dyn Fn(&Bench, &str)>;

/// Has `comes` happen between the two looks at one change, and holds the run to the causes
/// `expected`, in words "not yet" or not.
#[track_caller]
fn between(name: &str, comes: Comes, expected: &[&str], is_not_yet: bool) {
    let bench = Bench::new();
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let (board, sent) = bench.through(|_, _, on| on());
    let stood = std::cell::Cell::new(0);
    let (outcome, signatures) = bench.run_in(&board, &seal, &bench.known(), || {
        comes(&bench, &seal);
        sent.lock().unwrap().clear();
        stood.set(bench.position());
    });
    assert!(matches!(outcome.ended, Ended::KeptOut), "{name}: {:?}", outcome.ended);
    assert_eq!((why(&outcome.planned), outcome.planned.is_not_yet()), (expected.iter().map(ToString::to_string).collect(), is_not_yet), "{name}");
    assert_eq!((signatures, &outcome.staged, bench.position()), (0, &None, stood.get()), "{name}: nothing is signed, staged or written");
    for op in skep_client::sent::WRITES.iter().chain(&["land_preview"]) {
        assert!(of_the_op(&sent, op).is_empty(), "{name}: {op}");
    }
}

#[test]
fn a_word_of_the_judges_between_the_looks_keeps_it_out() {
    for (name, verdict, causes) in [("a no", Verdict::Declined, ["Declined", "NoYes"]), ("an asking", Verdict::Asked, ["Asked", "NoYes"])] {
        between(name, Box::new(move |bench, seal| {
            // The judge corrects their own yes.
            let yes = bench.case.over(bench.case.files.rig.board, seal).voices.iter().find_map(|voice| voice.yes()).unwrap().judgment.link.clone();
            bench.case.other.judges(&bench.case.homes[2], seal, verdict, &[&yes]);
        }), &causes, true);
    }
}

/// Has `judge` retire the key that they signed by so far, by their own hand: they have another by
/// then.
pub(super) fn retires(judge: &Rig) {
    let principal = skep_client::derive::principal_of(judge.board, &judge.account).unwrap().unwrap();
    let (full, home) = (crate::common::wire_session(judge.board, principal, &judge.signer), skep_client::address::doc_1_of(&judge.account));
    wire_enroll(judge.board, &full, &judge.signer, &home, &judge.account, &enrols(&signer_from_seed(&[97; 32]), "another")).expect("enrolled");
    wire_retire(judge.board, &full, &judge.signer, &home, &judge.account, &[Fingerprint::of(HybridSigner::public_key(&judge.signer))]).expect("retired");
}

/// A yes whose key was retired counts as it did, and a landing that rests on it says so before it
/// writes: so one that is retired behind the first look ends the run, and the next says it.
#[test]
fn a_key_that_is_retired_between_the_looks_is_told_before_anything_lands() {
    let bench = Bench::new();
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    assert!(bench.plan(&seal).standing.rests.retired_since().is_empty());
    let other = &bench.case.other;
    let (outcome, signatures) = bench.run_in(bench.case.files.rig.board, &seal, &bench.known(), || retires(other));
    let (Ended::KeptOut, [KeepsOut::RetiredMeanwhile(keys)]) = (&outcome.ended, &outcome.planned.keeps_out[..]) else { panic!("{:?} {:?}", outcome.ended, outcome.planned.keeps_out) };
    assert!(matches!(&keys[..], [RetiredSince { yes_of: Some(by), at: Some(_) }] if *by == other.account), "{keys:?}");
    assert_eq!((signatures, &outcome.staged, outcome.planned.is_not_yet()), (0, &None, true));
    assert!(outcome.planned.keeps_out.iter().all(KeepsOut::passes_by_itself));
    let again = bench.plan(&seal);
    assert_eq!((again.lands(), &again.standing.rests.retired_since()), (true, keys), "the next run says it ahead");
    assert!(matches!(bench.acts(&seal).ended, Ended::Landed(_)));
}

#[test]
fn the_persons_no_and_a_list_that_goes_first_keep_it_out() {
    between("the person's no", Box::new(|bench, seal| {
        bench.person_says(seal, Verdict::Declined, &[]);
    }), &["Declined"], true);
    between("a list of judges", Box::new(|bench, _| {
        let list = bench.case.whole_file(&bench.case.maker, PATH, &naming(&[&bench.case.judge.account]));
        bench.person_says(&list, Verdict::Accepted, &[]);
    }), &["GoesFirst"], true);
}

#[test]
fn a_newer_seal_and_a_stray_version_between_the_looks_are_refused() {
    between("a newer seal", Box::new(|bench, seal| {
        bench.case.seals(Some((seal, bench.case.maker.places(seal))));
    }), &["Newer"], false);
    between("a version that no state names", Box::new(|bench, _| {
        let held = &bench.case.files.held[MAIN];
        bench.case.files.rig.version(&held.file, Some((&held.version, held.text.len() as u64)), None, &[Run::New { atom: None, text: "stray\n" }]);
    }), &["Versions"], false);
}

/// Another change lands between the two looks: both states are named, and nothing is staged.
#[test]
fn another_landing_between_the_looks_leaves_it_behind() {
    let bench = Bench::new();
    let (seal, other) = (bench.case.seal.clone(), bench.case.another("a line\n"));
    bench.says_yes(&seal);
    bench.says_yes(&other);
    let another = TempDir::new().unwrap();
    let state = std::cell::RefCell::new(String::new());
    let (outcome, signatures) = bench.run_in(bench.case.files.rig.board, &seal, &bench.known(), || {
        let (first, _) = bench.run_in(bench.case.files.rig.board, &other, &Known::in_store(another.path()), || ());
        let Ended::Landed(landed) = first.ended else { panic!("{:?}", first.ended) };
        *state.borrow_mut() = landed.state.clone();
    });
    assert!(matches!(outcome.ended, Ended::KeptOut) && signatures == 0, "{:?}", outcome.ended);
    assert!(matches!(&outcome.planned.keeps_out[..], [KeepsOut::Cause(Cause::Moved { state: now, is_later: true })] if *now == *state.borrow()), "{:?}", why(&outcome.planned));
    assert_eq!((&outcome.staged, outcome.planned.is_not_yet()), (&None, false));
}

/// A landing of the very same seal between the two looks: the change is in, once, and this run
/// says by which state.
#[test]
fn the_same_seal_landed_between_the_looks_is_in_once() {
    let bench = Bench::new();
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let another = TempDir::new().unwrap();
    let state = std::cell::RefCell::new(String::new());
    let (outcome, signatures) = bench.run_in(bench.case.files.rig.board, &seal, &bench.known(), || {
        let (first, _) = bench.run_in(bench.case.files.rig.board, &seal, &Known::in_store(another.path()), || ());
        let Ended::Landed(landed) = first.ended else { panic!("{:?}", first.ended) };
        *state.borrow_mut() = landed.state.clone();
    });
    assert!(matches!(&outcome.ended, Ended::Unchanged(since) if since.state == *state.borrow()) && signatures == 0, "{:?}", outcome.ended);
}

/// The board moves on between any two reads of the last look. The position that the record gives is
/// the lowest at which that look was answered about the newest seal, the judgments and the
/// project's state, by the board's own word; so whatever came behind it is told by a later run.
#[test]
fn the_record_gives_the_lowest_position_that_the_last_look_read_at() {
    let bench = Arc::new(Bench::new());
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let (is_on, answered): (Arc<std::sync::atomic::AtomicBool>, Arc<Mutex<Vec<(Value, u64)>>>) = (Arc::default(), Arc::default());
    let (looks, log, aside) = (is_on.clone(), answered.clone(), bench.clone());
    let (board, _) = bench.through(move |_, asked, on| {
        let answer = on()?;
        if asked["op"] == "create_new_document" || asked["op"] == "insert" {
            looks.store(false, Ordering::SeqCst);
        }
        if looks.load(Ordering::SeqCst) {
            let as_of = serde_json::from_slice::<Value>(&answer.body).ok().and_then(|told| told["as_of"].as_u64());
            log.lock().unwrap().extend(as_of.map(|as_of| (asked.clone(), as_of)));
            aside.case.files.rig.document();
        }
        Ok(answer)
    });
    let (outcome, _) = bench.run_in(&board, &seal, &bench.known(), || is_on.store(true, Ordering::SeqCst));
    assert!(matches!(outcome.ended, Ended::Landed(_)), "{:?}", outcome.ended);
    let read_at = outcome.planned.landing.as_ref().unwrap().record.read_at;
    let (edition, answered) = (document_of(&seal).unwrap(), answered.lock().unwrap());
    let lowest = |is_of: &dyn Fn(&Value) -> bool| answered.iter().filter(|(asked, _)| is_of(asked)).map(|(_, as_of)| *as_of).min().expect("it was asked");
    let of = [
        lowest(&|asked| asked["op"] == "doc_metadata" && asked["docs"].as_array().is_some_and(|docs| docs.iter().any(|doc| *doc == *edition))),
        lowest(&|asked| [T_ACCEPTED, T_DECLINED].iter().any(|ty| asked.to_string().contains(ty))),
        lowest(&|asked| asked.to_string().contains(&format!("\"{T_SNAPSHOT}\"")) && asked.to_string().contains(&bench.case.files.tree)),
    ];
    println!("{} answers, from {} to {}; {of:?}, and the record says {read_at}", answered.len(), answered[0].1, answered.last().unwrap().1);
    assert!(of.iter().all(|lowest| read_at <= *lowest) && read_at >= answered[0].1, "{read_at}: {of:?}");
    assert!(answered.last().unwrap().1 > answered[0].1 + 50, "the board moved on all the while");
}

/// Another run of this machine lands while the last look is at work, and keeps the new state
/// here: whenever that is, the change is told as in, or the project as moved by another one. It
/// is never taken for a board that was put back.
#[test]
fn a_landing_of_this_machine_in_the_midst_of_a_look_is_no_board_that_was_put_back() {
    let mut bench = Bench::new();
    let count = {
        let seal = bench.case.seal.clone();
        bench.says_yes(&seal);
        let (board, sent) = bench.through(|_, _, on| on());
        assert!(bench.over(&board, &seal).lands());
        let count = sent.lock().unwrap().len();
        count
    };
    let store = bench.store.path().join("one-machine");
    // Each round is over the state that the one before made.
    for part in [20, 45, 60, 75, 85, 95] {
        for is_the_same in [true, false] {
            let text = format!("{is_the_same}, {part}\n");
            let seal = bench.case.whole_file(&bench.case.maker, README, &text);
            let other = bench.case.whole_file(&bench.case.maker, MAIN, &text);
            bench.says_yes(&seal);
            bench.says_yes(&other);
            let (aside, at) = (Arc::new(bench), part * count / 100);
            let (behind, own, kept) = (aside.clone(), if is_the_same { seal.clone() } else { other.clone() }, store.clone());
            let (is_on, met) = (Arc::new(std::sync::atomic::AtomicBool::new(false)), AtomicUsize::new(0));
            let (looks, made) = (is_on.clone(), Arc::new(Mutex::new(None)));
            let landed = made.clone();
            let (board, _) = aside.through(move |_, _, on| {
                if looks.load(Ordering::SeqCst) && met.fetch_add(1, Ordering::SeqCst) == at {
                    let (outcome, _) = behind.run_in(behind.case.files.rig.board, &own, &Known::in_store(&kept), || ());
                    let Ended::Landed(all) = &outcome.ended else { panic!("{:?}", outcome.ended) };
                    *landed.lock().unwrap() = Some((outcome.planned.clone(), all.state.clone()));
                }
                on()
            });
            let (outcome, _) = aside.run_in(&board, &seal, &Known::in_store(&store), || is_on.store(true, Ordering::SeqCst));
            let (planned, state) = made.lock().unwrap().take().expect("the other run came");
            match &outcome.ended {
                Ended::Unchanged(since) if is_the_same => assert_eq!(since.state, state, "{part}"),
                Ended::KeptOut if !is_the_same => assert!(matches!(&outcome.planned.keeps_out[..], [KeepsOut::Cause(Cause::Moved { state: now, .. })] if *now == state), "{part}: {:?}", why(&outcome.planned)),
                Ended::Refused { .. } if !is_the_same => {}
                other => panic!("{part}, {is_the_same}: {other:?} {:?}", why(&outcome.planned)),
            }
            drop((board, outcome));
            bench = Arc::try_unwrap(aside).unwrap_or_else(|_| panic!("held elsewhere"));
            bench.takes_up(&planned, &state);
        }
    }
}

/// A board that shows one signed seal to the one look and another to the other, or an older
/// version of a file beside the changed one: nothing is written, and what it gave otherwise is
/// said.
#[test]
fn a_board_that_answers_the_last_look_otherwise_lands_nothing() {
    let mut bench = Bench::new();
    // The neighbour has two versions, each of which a state named.
    let neighbour = bench.case.whole_file(&bench.case.maker, "docs/b.md", "b, and more\n");
    bench.says_yes(&neighbour);
    bench.goes_in(&neighbour);
    bench.case.seal = bench.case.seals(None);
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let (now, file) = (bench.case.files.held["docs/b.md"].version.clone(), bench.case.files.held["docs/b.md"].file.clone());
    let older = format!("{file}.1");
    assert_ne!(now, older);

    type Lies = Box<dyn Fn(&mut Value) + Send + Sync>;
    let in_place = |from: String, to: String| -> Lies {
        Box::new(move |told| {
            let text = told.to_string().replace(&format!("\"{from}\""), &format!("\"{to}\""));
            *told = serde_json::from_str(&text).unwrap();
        })
    };
    let cases: [(&str, &str, Lies); 2] = [
        ("the project's state beneath it", "read_link", in_place(now, older)),
        ("what was sealed", "retrieve_v", Box::new(|told| {
            let text = told.to_string().replace("It stuck", "It stood").replace("summary", "SUMMARY");
            *told = serde_json::from_str(&text).unwrap_or(Value::Null);
        })),
    ];
    for (what, op, lie) in cases {
        let lies = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let is_on = lies.clone();
        let (board, sent) = bench.through(move |_, asked, on| {
            let mut answer = on()?;
            if is_on.load(Ordering::SeqCst) && asked["op"] == op {
                if let Ok(mut told) = serde_json::from_slice(&answer.body) {
                    lie(&mut told);
                    answer.body = told.to_string().into_bytes();
                }
            }
            Ok(answer)
        });
        let stood = bench.position();
        let (outcome, signatures) = bench.run_in(&board, &seal, &bench.known(), || lies.store(true, Ordering::SeqCst));
        assert!(!matches!(outcome.ended, Ended::Landed(_) | Ended::Unchanged(_)), "{what}: {:?}", outcome.ended);
        let named = outcome.planned.keeps_out.iter().any(|one| match one {
            KeepsOut::ReadOtherwise(all) => all.contains(&what),
            // An older version in the place of one is no state that its owner signed.
            KeepsOut::Cause(Cause::NotSigned { side, .. }) => *side == Side::State && op == "read_link",
            _ => false,
        });
        assert!(named && matches!(outcome.ended, Ended::KeptOut), "{what}: {:?}", outcome.planned.keeps_out);
        assert_eq!((signatures, of_the_op(&sent, "land").len(), bench.position()), (0, 0, stood), "{what}");
    }
    assert!(matches!(bench.acts(&seal).ended, Ended::Landed(_)), "the seal stays good");
}

/// The board shows the list of judges to the first look and hides it from the last one: by other
/// words for its path, by which it is not known whether there is one, or by serving nothing of its
/// name, by which the state does not read. The judge's yes was good at the first look, and nothing
/// is signed, staged or written.
#[test]
fn a_list_that_is_hidden_from_the_last_look_lands_nothing() {
    let bench = Bench::new();
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let files = &bench.case.files;
    let lies_of = [("other words", letters(&files.paths, ".skep-judges.json", ".skep-judged.json"), true), ("not served", gone(&files.held[PATH].path), false)];
    for (what, lie, reads) in lies_of {
        let lies = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let is_on = lies.clone();
        let (board, sent) = bench.through(move |req, asked, on| {
            let mut answer = on()?;
            if is_on.load(Ordering::SeqCst) {
                if let Ok(mut told) = serde_json::from_slice(&answer.body) {
                    lie(&req.path, asked, &mut told);
                    answer.body = told.to_string().into_bytes();
                }
            }
            Ok(answer)
        });
        let stood = bench.position();
        let (outcome, signatures) = bench.run_in(&board, &seal, &bench.known(), || lies.store(true, Ordering::SeqCst));
        if reads {
            let is_told = |one: &KeepsOut| matches!(one, KeepsOut::Cause(Cause::NoJudge(nobody)) if nobody.is_not_known());
            assert!(matches!(outcome.ended, Ended::KeptOut) && outcome.planned.keeps_out.iter().any(is_told), "{what}: {:?} {:?}", outcome.ended, why(&outcome.planned));
        } else {
            assert!(matches!(outcome.ended, Ended::Stopped { step: Step::LastLook, .. }), "{what}: {:?}", outcome.ended);
        }
        assert_eq!((signatures, &outcome.staged, of_the_op(&sent, "land_preview").len(), of_the_op(&sent, "land").len(), bench.position()), (0, &None, 0, 0, stood), "{what}");
    }
    assert!(matches!(bench.acts(&seal).ended, Ended::Landed(_)), "the seal stays good");
}

/// One seal that its maker signed is shown to the first look, and another that they signed, whole
/// and with the same judge's yes, at its address to the last one: that the two are not one is
/// said, beside whatever else the other lacks there.
#[test]
fn another_seal_shown_to_the_last_look_is_told_as_another() {
    let bench = Bench::new();
    let (seal, other) = (bench.case.seal.clone(), bench.case.another("a line\n"));
    bench.says_yes(&seal);
    bench.says_yes(&other);
    let lie = in_the_place_of(&bench.case.files.rig, &seal, &other);
    let lies = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let is_on = lies.clone();
    let (board, sent) = bench.through(move |req, asked, on| {
        let mut answer = on()?;
        if is_on.load(Ordering::SeqCst) {
            if let Ok(mut told) = serde_json::from_slice(&answer.body) {
                lie(&req.path, asked, &mut told);
                answer.body = told.to_string().into_bytes();
            }
        }
        Ok(answer)
    });
    let stood = bench.position();
    let (outcome, signatures) = bench.run_in(&board, &seal, &bench.known(), || lies.store(true, Ordering::SeqCst));
    assert!(matches!(outcome.ended, Ended::KeptOut), "{:?}", outcome.ended);
    assert!(outcome.planned.keeps_out.iter().any(|one| matches!(one, KeepsOut::ReadOtherwise(all) if all.contains(&"what was sealed"))), "{:?}", why(&outcome.planned));
    assert_eq!((signatures, of_the_op(&sent, "land").len(), bench.position()), (0, 0, stood));
}
