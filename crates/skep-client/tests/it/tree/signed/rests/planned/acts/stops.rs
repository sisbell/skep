//! However a landing is stopped, what is said of it is so, and it goes in once at the most.

use skep_client::landing::act::{Moved, Refused, Step, PAUSES};

use super::*;

impl Bench {
    /// How many landings of the project stand, by what somebody with no account is shown.
    fn landed_times(&self) -> usize {
        let mut trees = Trees::new(self.case.files.rig.board, None);
        let mut states = 0;
        let mut at = Some(trees.current(&self.case.files.tree).unwrap().acted.snapshot);
        while let Some(state) = at {
            let word = self.case.files.rig.word(&state);
            let Word::Signed(signed) = &word.word else { break };
            let Covers::Landing { landing, .. } = &signed.covers else { break };
            states += 1;
            at = Some(landing.replaced.clone());
        }
        states
    }
}

/// An answer to the commit that is lost once: the landing is looked for, and told as landed with
/// one request; cut ahead of the board it goes out again as it was, and stands once.
#[test]
fn a_lost_answer_is_looked_for_and_the_change_lands_once() {
    for is_taken in [true, false] {
        let bench = Bench::new();
        let seal = bench.case.seal.clone();
        bench.says_yes(&seal);
        let stood = bench.landed_times();
        let count = AtomicUsize::new(0);
        let (board, sent) = bench.through(move |_, asked, on| {
            if asked["op"] == "land" && count.fetch_add(1, Ordering::SeqCst) == 0 {
                if is_taken {
                    on()?;
                }
                return Err(DialError::Io("cut by the test".to_string()));
            }
            on()
        });
        let (outcome, signatures) = bench.run_in(&board, &seal, &bench.known(), || ());
        let Ended::Landed(landed) = &outcome.ended else { panic!("{is_taken}: {:?}", outcome.ended) };
        assert_eq!((landed.was_found, of_the_op(&sent, "land").len(), signatures), (is_taken, if is_taken { 1 } else { 2 }, 1));
        let all = of_the_op(&sent, "land");
        assert!(all.iter().all(|one| *one == all[0]), "the same request, as it was");
        assert!(landed.kept.is_ok() && landed.read_back.is_ok());
        assert_eq!(bench.landed_times(), stood + 1);
        // The same line again, in whichever session, finds it.
        assert!(bench.plan(&seal).is_in_since().is_some_and(|since| since.state == landed.state));
    }
}

/// The commit is held up on its way: nobody finds it at the first look, the same request goes out
/// again, and then both reach the board. It takes one of them, and the run says landed, once.
#[test]
fn a_commit_that_is_held_up_and_sent_again_goes_in_once() {
    let bench = Bench::new();
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let (stood, held) = (bench.landed_times(), Arc::new(Mutex::new(None::<Request>)));
    let port = bench.case.files.rig.port();
    let (board, sent) = bench.through(move |req, asked, on| {
        if asked["op"] != "land" {
            return on();
        }
        let first = held.lock().unwrap().take();
        match first {
            None => {
                *held.lock().unwrap() = Some(req.clone());
                Err(DialError::Timeout("held up by the test".to_string()))
            }
            // The one that was held up comes in ahead of the other.
            Some(first) => {
                PlainHttp::patient().exchange(&origin_of(port), &first)?;
                on()
            }
        }
    });
    let (outcome, _) = bench.run_in(&board, &seal, &bench.known(), || ());
    assert!(matches!(outcome.ended, Ended::Landed(_)), "{:?}", outcome.ended);
    assert_eq!((of_the_op(&sent, "land").len(), bench.landed_times()), (2, stood + 1));
}

/// Every answer to the commit is lost, and nothing of it reached the board; or the board says
/// each time that it failed: nobody knows whether it is in.
#[test]
fn where_no_answer_ever_comes_it_is_not_known() {
    let bench = Bench::new();
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let (board, sent) = bench.through(|_, asked, on| if asked["op"] == "land" { Err(DialError::Timeout("cut by the test".to_string())) } else { on() });
    let (outcome, _) = bench.run_in(&board, &seal, &bench.known(), || ());
    assert!(matches!(&outcome.ended, Ended::NotKnown { is_halted: false, .. }), "{:?}", outcome.ended);
    assert_eq!(of_the_op(&sent, "land").len(), PAUSES.len() + 1, "as often as is said");
    assert!(matches!(bench.acts(&seal).ended, Ended::Landed(_)), "the same line again lands it");
}

/// The board is busy, or could not store it: once, and the run goes on; for longer than all the
/// tries, and nothing landed, which is known. Only the last answer being lost takes that away.
#[test]
fn a_busy_board_is_asked_again_and_then_nothing_landed() {
    let bench = Bench::new();
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let (board, sent) = bench.through(|_, asked, on| if asked["op"] == "land" { rejects("land", "durability") } else { on() });
    let (outcome, _) = bench.run_in(&board, &seal, &bench.known(), || ());
    assert!(matches!(&outcome.ended, Ended::Stopped { step: Step::Commit, is_halted: false, .. }), "{:?}", outcome.ended);
    assert!(of_the_op(&sent, "land").len() > PAUSES.len());

    let count = AtomicUsize::new(0);
    let (board, _) = bench.through(move |_, asked, on| {
        // Each request meets a busy board four times by itself; that is one try.
        if asked["op"] == "land" && count.fetch_add(1, Ordering::SeqCst) < 5 {
            return Ok(Response { status: 503, headers: Headers::default(), body: br#"{"error":"write_busy"}"#.to_vec() });
        }
        on()
    });
    let (outcome, _) = bench.run_in(&board, &seal, &bench.known(), || ());
    assert!(matches!(&outcome.ended, Ended::Landed(landed) if !landed.was_found), "{:?}", outcome.ended);
}

/// The board has halted at the commit, whether that stands or not: it is not known, whatever a
/// look finds; and ahead of the commit nothing was sent.
#[test]
fn a_halted_board_settles_nothing() {
    for is_taken in [true, false] {
        let bench = Bench::new();
        let seal = bench.case.seal.clone();
        bench.says_yes(&seal);
        let (board, sent) = bench.through(move |_, asked, on| {
            if asked["op"] == "land" {
                if is_taken {
                    on()?;
                }
                return rejects("land", "poisoned");
            }
            on()
        });
        let (outcome, _) = bench.run_in(&board, &seal, &bench.known(), || ());
        assert!(matches!(&outcome.ended, Ended::NotKnown { is_halted: true, .. }), "{is_taken}: {:?}", outcome.ended);
        assert_eq!(of_the_op(&sent, "land").len(), 1, "it is not sent again");
        assert_eq!(bench.plan(&seal).is_in_since().is_some(), is_taken, "what the next read finds once it goes on");
    }
    let bench = Bench::new();
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let (board, sent) = bench.through(|_, asked, on| if asked["op"] == "land_preview" { rejects("land_preview", "poisoned") } else { on() });
    let (outcome, signatures) = bench.run_in(&board, &seal, &bench.known(), || ());
    assert!(matches!(&outcome.ended, Ended::Stopped { step: Step::Foretold, is_halted: true, .. }), "{:?}", outcome.ended);
    assert_eq!((signatures, of_the_op(&sent, "land").len()), (0, 0));
}

/// Something moves between the board's word and the commit: another landing, a newer seal. The
/// board refuses the landing, the run looks once more, and names what moved. Of two runs over one
/// seal one lands it, and the other says that it is in.
#[test]
fn what_moves_behind_the_question_is_named_and_lands_nothing_twice() {
    for (name, comes) in [("another landing", 0), ("a newer seal", 1), ("the same seal", 2)] {
        let bench = Arc::new(Bench::new());
        let (seal, other) = (bench.case.seal.clone(), bench.case.another("a line\n"));
        bench.says_yes(&seal);
        bench.says_yes(&other);
        let stood = bench.landed_times();
        let (aside, own) = (bench.clone(), seal.clone());
        let (made, tells) = (Arc::new(Mutex::new(String::new())), AtomicUsize::new(0));
        let told = made.clone();
        let (board, sent) = bench.through(move |_, asked, on| {
            if asked["op"] == "land" && tells.fetch_add(1, Ordering::SeqCst) == 0 {
                let another = TempDir::new().unwrap();
                let lands = |seal: &str| {
                    let (outcome, _) = aside.run_in(aside.case.files.rig.board, seal, &Known::in_store(another.path()), || ());
                    let Ended::Landed(landed) = outcome.ended else { panic!("{:?}", outcome.ended) };
                    landed.state.clone()
                };
                *told.lock().unwrap() = match comes {
                    0 => lands(&other),
                    1 => aside.case.seals(Some((&own, aside.case.maker.places(&own)))),
                    _ => lands(&own),
                };
            }
            on()
        });
        let (outcome, _) = bench.run_in(&board, &seal, &bench.known(), || ());
        let made = made.lock().unwrap().clone();
        match comes {
            0 => assert!(matches!(&outcome.ended, Ended::Refused { why: Refused::Moved(Moved { state: Some(Some(state)), sealed: None, .. }), was_sent: true } if *state == made), "{name}: {:?}", outcome.ended),
            1 => assert!(matches!(&outcome.ended, Ended::Refused { why: Refused::Moved(Moved { state: None, sealed: Some(sealed), .. }), was_sent: true } if *sealed == made), "{name}: {:?}", outcome.ended),
            _ => assert!(matches!(&outcome.ended, Ended::Unchanged(since) if since.state == made), "{name}: {:?}", outcome.ended),
        }
        assert_eq!(of_the_op(&sent, "land").len(), 1, "{name}: a refusal is not sent again");
        // Each run keeps what it landed, and a run that the board refused landed nothing.
        assert!(!matches!(outcome.ended, Ended::Landed(_)), "{name}");
        assert_eq!(bench.landed_times(), stood + usize::from(comes != 1), "{name}");
    }
}

/// The board answers that it took the landing, and took nothing: its pages show no such landing,
/// so whether the change is in is not known, and it is no "landed". What this machine keeps of it
/// holds the board to its answer: the next landing is stopped, and both are shown.
#[test]
fn an_answer_that_the_boards_own_pages_contradict_is_not_known() {
    let bench = Bench::new();
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let tree = bench.case.files.tree.clone();
    let (board, _) = bench.through(move |_, asked, on| match asked["op"] == "land" {
        true => says(json!({"resp": "ack_addr", "addr": format!("{tree}.0.2.4000"), "at": 9_000})),
        false => on(),
    });
    let (outcome, _) = bench.run_in(&board, &seal, &bench.known(), || ());
    assert!(matches!(&outcome.ended, Ended::NotKnown { is_halted: false, why } if why.contains("shows no such landing")), "{:?}", outcome.ended);
    assert!(why(&bench.plan(&seal)).contains(&"KnownOtherwise".to_string()));
}

/// Once the commit stands it has landed, whatever fails behind it: every read after it, and the
/// file of this machine.
#[test]
fn nothing_that_fails_behind_the_commit_makes_it_fail() {
    let bench = Bench::new();
    let seal = bench.case.seal.clone();
    bench.says_yes(&seal);
    let is_over = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // What the machine keeps cannot be written: its folder is a file by then.
    let store = bench.store.path().join("a-store");
    let folder = store.clone();
    let (board, _) = bench.through(move |_, asked, on| {
        if is_over.load(Ordering::SeqCst) {
            return Err(DialError::Connect("gone".to_string()));
        }
        let answer = on();
        if asked["op"] == "land" {
            is_over.store(true, Ordering::SeqCst);
            std::fs::write(&folder, "no folder").unwrap();
        }
        answer
    });
    let known = Known::in_store(&store);
    let (outcome, _) = bench.run_in(&board, &seal, &known, || ());
    let Ended::Landed(landed) = &outcome.ended else { panic!("{:?}", outcome.ended) };
    assert!(landed.read_back.is_err() && landed.since.is_err() && landed.kept.is_err(), "{landed:?}");
    assert!(bench.plan(&seal).is_in_since().is_some_and(|since| since.state == landed.state));
}

/// Each request of a run is lost in turn, and each answer: the run lands the change all the same,
/// or says that it did not, or that it is not known; and what it says is so.
#[test]
fn each_request_lost_in_turn_leaves_a_true_answer() {
    let count = {
        let bench = Bench::new();
        let seal = bench.case.seal.clone();
        bench.says_yes(&seal);
        let (board, sent) = bench.through(|_, _, on| on());
        let (outcome, _) = bench.run_in(&board, &seal, &bench.known(), || ());
        assert!(matches!(outcome.ended, Ended::Landed(_)));
        let count = sent.lock().unwrap().len();
        println!("{count} requests from the first look to the last");
        count
    };
    // One bench for all: each run lands another change.
    let mut bench = Bench::new();
    let step = (count / 14).max(1);
    for cut in (0..count).step_by(step).chain([count - 1]) {
        for is_taken in [true, false] {
            let seal = bench.case.whole_file(&bench.case.maker, README, &format!("cut at {cut}, {is_taken}\n"));
            bench.says_yes(&seal);
            let (stood, n) = (bench.landed_times(), AtomicUsize::new(0));
            let (board, _) = bench.through(move |_, _, on| {
                if n.fetch_add(1, Ordering::SeqCst) == cut {
                    if is_taken {
                        on()?;
                    }
                    return Err(DialError::Io("cut by the test".to_string()));
                }
                on()
            });
            let (outcome, _) = bench.run_in(&board, &seal, &bench.known(), || ());
            let Ended::Landed(landed) = &outcome.ended else { panic!("cut at {cut} of {count}, {is_taken}: {:?} {:?}", outcome.ended, why(&outcome.planned)) };
            assert_eq!(bench.landed_times(), stood + 1, "cut at {cut}");
            let state = landed.state.clone();
            bench.takes_up(&outcome.planned, &state);
        }
    }
}
