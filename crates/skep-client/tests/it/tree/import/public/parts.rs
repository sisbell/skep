//! A record that goes out in several parts, for that is the ordinary case: whole,
//! stopped between any two of them, gone on with beside a run that is alive, given
//! up while one is at work, and with another hand in the draft.
//!
//! The board of these tests takes 1,048,576 positions a part. The import is told a
//! smaller bound of it, so that a small project has several.

use std::sync::mpsc;
use std::time::Duration;

use super::*;

/// The bound that the import is told: the names go out with the first part, and the
/// files' words with the first and those after it.
const TOLD: Fate = Fate::Respelled("\"position_budget\":1048576", "\"position_budget\":60");

/// How many parts the record of [`long_project`] has.
const PARTS: usize = 4;

/// `judge`, over a board that tells that bound.
pub(super) fn in_parts(mut judge: Judge) -> Judge {
    Box::new(move |line, frame| match judge(line, frame) {
        Fate::Passes if frame["op"] == "publish_cost" => TOLD,
        fate => fate,
    })
}

/// A project of three texts, one of them longer than a part and with one line that
/// is longer than one, and a file that goes by the upload.
fn long_project(bench: &Bench) -> PathBuf {
    let long = format!("one\n{}\ntwo\n", "x".repeat(130));
    let at = bench.folder("long", &[("a.txt", b"a line\nand another\n"), ("b.txt", long.as_bytes()), ("pic.png", &binary(300, 3)), ("z.txt", b"the last\nwith no end")]);
    committed(&at);
    at
}

fn holds_all(bench: &Bench, tree: &str, folder: &Path, what: &str) {
    let held = a_stranger_reads(bench, tree);
    assert_eq!(held.keys().map(String::as_str).collect::<Vec<_>>(), ["a.txt", "b.txt", "pic.png", "z.txt"], "{what}");
    for (path, (_, bytes)) in held {
        assert!(bytes == fs::read(folder.join(&path)).expect("it reads"), "{what}: {path}");
    }
}

/// The publications of parts among the writes of a run: the record's own.
pub(super) fn parts_of(went: &[Went]) -> Vec<&Went> {
    writes(went).into_iter().filter(|went| went.op() == "publish" && went.frame["draft"].is_string()).collect()
}

/// Returns the yes to `wanted`, whose plan is of that bound.
pub(super) fn yes_to(bench: &Bench, wanted: &Wanted) -> Wanted {
    let (answer, _) = bench.made_as(wanted, in_parts(passes()), &mut owner(bench));
    with_yes(wanted, &answer.plan.as_ref().unwrap_or_else(|| panic!("a plan: {:?}", answer.said)).digest().expect("a digest"))
}

/// Runs `case` for each publication of a whole run in turn, by how many had landed.
fn whole_run(bench: &Bench, wanted: &Wanted) -> usize {
    let (answer, went) = bench.made_as(&yes_to(bench, wanted), in_parts(passes()), &mut owner(bench));
    assert_eq!(answer.ending, Ending::Landed, "{:?}", answer.said);
    let refused: Vec<&str> = went.iter().filter(|went| is_a_write(&went.frame) && !went.wrote()).map(Went::op).collect();
    assert!(refused.is_empty(), "nothing is sent that the board refuses: {refused:?}");
    assert_eq!((answer.plan.as_ref().expect("a plan").editions.as_ref().expect("a bound").len(), parts_of(&went).len()), (PARTS, PARTS));
    writes(&went).len()
}

/// WHEREVER IT STOPS, the parts that are out are told, and a continue publishes the
/// others: each word once, and the project as it would have been.
#[test]
fn a_record_in_parts_is_finished_wherever_it_stopped() {
    alone_of(module_path!(), "a_record_in_parts_is_finished_wherever_it_stopped", || {
        let all = {
            let bench = Bench::new();
            whole_run(&bench, &publishes(&long_project(&bench), "main"))
        };
        let cases = each(|n| {
            if n >= all {
                return false;
            }
            let bench = Bench::new();
            let folder = long_project(&bench);
            let since = head(&bench);
            let wanted = publishes(&folder, "main");
            let (stopped, went) = bench.made_as(&yes_to(&bench, &wanted), in_parts(ended_after(n)), &mut owner(&bench));
            let out = parts_of(&went).len();
            let what = format!("after {n} writes, {out} of them parts: {:?}", stopped.said);
            assert_eq!(stopped.ending, Ending::Stopped, "{what}");
            tells_what_is_public(&bench, &stopped, since, &what);
            if out == 0 {
                return true;
            }
            // The newest write that a second start is told is the newest that this import
            // made, whatever it was at.
            let newest = feed(&bench, since, Some(&bench.bare)).last().and_then(|row| row["at"].as_u64()).expect("a write");
            let (met, _) = bench.made_as(&wanted, in_parts(passes()), &mut owner(&bench));
            let met = met.said.join("\n");
            assert!(met.contains(&format!("Its newest write is at position {newest},")), "{what}: {newest} beside {met}");
            assert!(met.contains("or still goes on") && met.contains("no read of the board tells") && met.contains("`ps axwwo ucomm,command | grep '^skep .*skep import'` lists each import that is at work there"), "{met}");
            let said = stopped.said.join("\n");
            let upto = ["the names of all its files", "a.txt", "a part of b.txt", "all their words"];
            assert!(upto.iter().any(|part| said.contains(part)), "{what}");
            let (whole, went) = bench.made_as(&yes_to(&bench, &going_on(&wanted)), in_parts(passes()), &mut owner(&bench));
            assert_eq!((whole.ending, &whole.tree), (Ending::Landed, &stopped.tree), "{what}: {:?}", whole.said);
            assert_eq!(parts_of(&went).len(), PARTS - out, "{what}");
            holds_all(&bench, whole.tree.as_deref().expect("a tree"), &folder, &what);
            let words: Vec<u64> = public_words(&bench, since).into_values().filter(|own| *own > 0).collect();
            assert_eq!(words, [whole.plan.as_ref().expect("a plan").words.positions], "{what}: each word once");
            true
        });
        assert_eq!(cases, all - 1);
    });
}

/// Runs an import that is held at its `n`th write until `beside` has ended, or has
/// made a write of its own where `meanwhile`; and returns what both came to. `None`
/// where there is no such write.
fn held_at<T: Send>(bench: &Bench, wanted: &Wanted, n: usize, meanwhile: bool, beside: impl FnOnce(Judge) -> T + Send) -> Option<(Ended, T)> {
    let ((at_it, reached), (goes, let_go)) = (mpsc::channel(), mpsc::channel());
    let let_go = Mutex::new(let_go);
    let yes = yes_to(bench, wanted);
    std::thread::scope(|scope| {
        let live = scope.spawn(|| {
            let mut wrote = 0;
            let judge: Judge = Box::new(move |_, frame| {
                wrote += usize::from(is_a_write(frame));
                if is_a_write(frame) && wrote == n {
                    at_it.send(()).expect("it waits");
                    let _ = let_go.lock().unwrap().recv_timeout(Duration::from_secs(60));
                }
                Fate::Passes
            });
            bench.made_as(&yes, in_parts(judge), &mut owner(bench)).0
        });
        if reached.recv_timeout(Duration::from_secs(60)).is_err() {
            assert_eq!(live.join().expect("it ends").ending, Ending::Landed);
            return None;
        }
        let judge: Judge = {
            let goes = goes.clone();
            Box::new(move |_, frame| {
                if meanwhile && is_a_write(frame) {
                    let _ = goes.send(());
                }
                Fate::Passes
            })
        };
        let other = beside(in_parts(judge));
        let _ = goes.send(());
        Some((live.join().expect("it ends"), other))
    })
}

/// A CONTINUE BESIDE A RUN THAT IS STILL ALIVE leaves one state, whole, and no word
/// twice: with the live run held at each of its writes while the other one ends, and
/// let go as soon as that makes a write of its own.
#[test]
fn a_continue_beside_a_live_public_run_leaves_one_state() {
    alone_of(module_path!(), "a_continue_beside_a_live_public_run_leaves_one_state", || {
        let cases = each(|n| {
            let bench = Bench::new();
            let folder = long_project(&bench);
            let since = head(&bench);
            let wanted = publishes(&folder, "main");
            // The first words stand once the page is minted, listed and written in.
            let held = held_at(&bench, &wanted, n + 5, n % 2 == 0, |judge| {
                let yes = yes_to(&bench, &going_on(&wanted));
                bench.made_as(&yes, judge, &mut owner(&bench)).0
            });
            let Some((live, beside)) = held else { return false };
            let what = format!("held at write {}: the live run {:?} {:?}; the other {:?} {:?}", n + 5, live.ending, live.said, beside.ending, beside.said);
            assert_eq!(listed(&bench).len(), 1, "{what}");
            assert!([&live, &beside].iter().any(|answer| answer.ending == Ending::Landed), "{what}");
            for answer in [&live, &beside] {
                assert!(matches!(answer.ending, Ending::Landed | Ending::Unchanged | Ending::Stopped), "{what}");
            }
            // More pages than files are told by whoever ends with them.
            for answer in [&live, &beside].into_iter().filter(|answer| answer.ending == Ending::Landed) {
                let told = &answer.document()["public"];
                let twice = told["pages"].as_u64() > told["of_pages"].as_u64();
                assert_eq!(answer.said.join("\n").contains("pages stand for its 4 files"), twice, "{told}: {what}");
            }
            holds_all(&bench, live.tree.as_deref().expect("a tree"), &folder, &what);
            assert_eq!(public_words(&bench, since).into_values().filter(|own| *own > 0).count(), 1, "{what}");
            let states = feed(&bench, since, None).iter().filter(|row| row["op"] == "make_link").count();
            assert!(states > 0, "{what}");
            true
        });
        assert!(cases > PARTS, "{cases}");
    });
}

/// GIVEN UP WHILE IT IS AT WORK, a run brings out no more than the one publication
/// that was on its way, and names no next command. It makes no state, unless that
/// one was its state: the project is then told to be whole, and on no list.
#[test]
fn a_public_run_that_is_given_up_brings_out_one_publication_more_at_the_most() {
    alone_of(module_path!(), "a_public_run_that_is_given_up_brings_out_one_publication_more_at_the_most", || {
        let cases = each(|n| {
            let bench = Bench::new();
            let folder = long_project(&bench);
            let since = head(&bench);
            let wanted = publishes(&folder, "main");
            // From the write behind the listing on.
            let held = held_at(&bench, &wanted, n + 4, false, |_| {
                let tree = listed(&bench)[0].tree.address.clone();
                given_up(&bench, &Stopped::Tree(tree), "beside a live run");
                feed(&bench, since, None).len()
            });
            let Some((live, by_then)) = held else { return false };
            let what = format!("held at write {}: {:?} {:?}", n + 4, live.ending, live.said);
            assert_eq!((live.ending, live.exit_code(), &live.next), (Ending::Stopped, 3, &None), "{what}");
            let after = feed(&bench, since, None).len();
            assert!(after <= by_then + 1, "{what}: {by_then} and then {after}");
            assert!(listed(&bench).is_empty(), "{what}");
            let tree = live.tree.as_deref().expect("a tree");
            let state = Reader::new(&bench.board(), None).current(tree).ok().map(|found| found.acted.snapshot);
            if let Some(state) = state {
                // The one that was on its way was the state itself.
                assert!(live.said[0].contains(&state) && live.said[0].contains("is whole") && live.said.len() == 1, "{what}");
                assert!(!live.answers_its_plan() && live.document()["said"] == json!(live.said), "and its plan is not told again: {what}");
                holds_all(&bench, tree, &folder, &what);
                return true;
            }
            assert!(live.said[0].contains("was given up while this import went on"), "{what}");
            tells_what_is_public(&bench, &live, since, &what);
            // No way on is named that is gone.
            let said = live.said.join("\n");
            assert!(!said.contains("--continue") && !said.contains("--abandon") && !said.contains("is listed as a project"), "{what}");
            true
        });
        assert!(cases > PARTS, "{cases}");
    });
}

/// WHAT ANOTHER HAND PUTS INTO THE DRAFT is no word of the project's and is signed by
/// nobody: put in ahead of each write in turn, at the draft's beginning, in its midst
/// and at its end, it stays private, and the project is whole all the same.
#[test]
fn nothing_that_another_hand_puts_into_the_draft_goes_out() {
    alone_of(module_path!(), "nothing_that_another_hand_puts_into_the_draft_goes_out", || {
        const FOREIGN: &str = "words of another hand";
        let cases = each(|n| {
            let bench = Bench::new();
            let folder = long_project(&bench);
            let since = head(&bench);
            let wanted = yes_to(&bench, &publishes(&folder, "main"));
            let (plain, bare) = (bench.board(), bench.bare.clone());
            let (mut wrote, mut draft, reached) = (0, None, Arc::new(Mutex::new(false)));
            let kept = reached.clone();
            let judge: Judge = Box::new(move |_, frame| {
                if is_a_write(frame) {
                    wrote += 1;
                    if let ("insert", Some(doc)) = (frame["op"].as_str().unwrap_or_default(), frame["doc"].as_str()) {
                        draft = Some(doc.to_string());
                    }
                    // The draft holds the statement by the third write.
                    if let (true, Some(draft)) = (wrote == n + 2, &draft) {
                        let stands = read(&plain, Some(&bare), &frames::span_set(draft));
                        let extent = stands["spans"].as_array().into_iter().flatten().filter(|span| span["start"].as_str().is_some_and(|at| at.starts_with("1."))).map(|span| span["width"].as_str().and_then(|width| width.strip_prefix("0.")).and_then(|width| width.parse::<u64>().ok()).unwrap_or(0)).sum::<u64>();
                        let at = [1, extent / 2 + 1, extent + 1][n % 3];
                        crate::common::insert_text(&plain, &bare, draft, at, FOREIGN);
                        *kept.lock().unwrap() = true;
                    }
                }
                Fate::Passes
            });
            let (answer, _) = bench.made_as(&wanted, in_parts(judge), &mut owner(&bench));
            if !*reached.lock().unwrap() {
                return false;
            }
            let what = format!("ahead of write {}: {:?} {:?}", n + 2, answer.ending, answer.said);
            let mut answer = answer;
            if answer.ending != Ending::Landed {
                assert!(matches!(answer.ending, Ending::Stopped | Ending::Refused), "{what}");
                let on = if answer.next == Some(Next::Continue) { going_on(&publishes(&folder, "main")) } else { publishes(&folder, "main") };
                answer = bench.made_as(&yes_to(&bench, &on), in_parts(passes()), &mut owner(&bench)).0;
            }
            assert_eq!(answer.ending, Ending::Landed, "{what}: then {:?}", answer.said);
            holds_all(&bench, answer.tree.as_deref().expect("a tree"), &folder, &what);
            let board = bench.board();
            for document in public_words(&bench, since).keys() {
                let held = read(&board, None, &json!({"op": "retrieve_v", "specs": [{"doc": document, "span": frames::v_span(1, 4096)}]})).to_string();
                assert!(!held.contains("another hand"), "{document}: {what}");
            }
            true
        });
        assert!(cases > PARTS, "{cases}");
    });
}

/// WHAT THE BOARD LET GO IS SENT AGAIN BY THE CONTINUE, a week and more after the stop, and
/// what it still keeps is not: an import that stopped behind its first part ends with the
/// commit's files, whenever it is gone on with, and no word of it stands twice.
#[test]
fn a_continue_sends_again_what_the_board_has_let_go_meanwhile() {
    alone_of(module_path!(), "a_continue_sends_again_what_the_board_has_let_go_meanwhile", || {
        for (hours, again) in [(1, 0), (8 * 24, 1), (40 * 24, 1)] {
            let bench = Bench::new();
            let folder = long_project(&bench);
            let wanted = publishes(&folder, "main");
            let mut parts = 0;
            let judge: Judge = Box::new(move |_, frame| {
                if is_a_write(frame) && parts == 1 {
                    return Fate::NotSent;
                }
                parts += usize::from(frame["op"] == "publish" && frame["draft"].is_string());
                Fate::Passes
            });
            let (stopped, _) = bench.made_as(&yes_to(&bench, &wanted), in_parts(judge), &mut owner(&bench));
            assert!(stopped.ending == Ending::Stopped && stopped.sent.iter().any(|sent| sent.path == "pic.png"), "{:?}", stopped.said);
            bench.later(hours);
            let (whole, went) = bench.made_as(&yes_to(&bench, &going_on(&wanted)), in_parts(passes()), &mut owner(&bench));
            assert_eq!((whole.ending, begun(&went)), (Ending::Landed, again), "after {hours} hours: {:?}", whole.said);
            let files = a_stranger_reads(&bench, whole.tree.as_deref().expect("a tree"));
            assert_eq!((files.len(), &files["pic.png"].1), (4, &binary(300, 3)), "after {hours} hours");
            assert_eq!(listed(&bench).len(), 1);
        }
    });
}
