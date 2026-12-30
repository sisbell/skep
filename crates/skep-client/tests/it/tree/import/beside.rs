//! What goes on beside an import that is still at work: its giving up, held
//! before each insert of its words in turn; a continue of the same commit from
//! each of its writes; and somebody who would publish its record, at every
//! moment of it.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::time::Duration;

use skep_client::address::parse_address;
use skep_client::publication::{enumerate, Fault, Inputs, Ispan, Publisher};

use super::*;

/// How many cases run side by side, each on a board of its own.
const WORKERS: usize = 4;

/// Runs `case` for each number from 1, some side by side, until it answers that
/// there is no such case; how many there are. Most of a case is waiting for the
/// disk.
pub(in crate::tree) fn each(case: impl Fn(usize) -> bool + Sync) -> usize {
    let (next, last) = (AtomicUsize::new(1), AtomicUsize::new(usize::MAX));
    std::thread::scope(|scope| {
        for _ in 0..WORKERS {
            scope.spawn(|| loop {
                let n = next.fetch_add(1, Ordering::Relaxed);
                if n > last.load(Ordering::Relaxed) {
                    break;
                }
                if !case(n) {
                    last.fetch_min(n, Ordering::Relaxed);
                }
            });
        }
    });
    last.into_inner() - 1
}

/// Whether a request leaves something on the board where it is taken.
pub(super) fn leaves_something(line: &str, frame: &Value) -> bool {
    is_a_write(frame) || line.starts_with("POST /blob") || line.starts_with("PATCH /blob")
}

/// Whether a request is of the act that is tried: how a session is opened and
/// closed is none.
pub(super) fn is_of_the_act(line: &str) -> bool {
    !["/challenge", "/session"].iter().any(|path| line.contains(path))
}

/// Whether a request brings words in. A file's draft is filled by a `reinstate`
/// of those that the record's draft has already, which brings in none.
fn puts_words(frame: &Value) -> bool {
    frame["op"] == "insert"
}

/// A LOOK THAT IS GIVEN UP WHILE ITS IMPORT IS AT WORK takes in no words after
/// that but those already on their way: given up as each insert of the run in
/// turn goes out, and none is sent after it. The tree gets no state, and the
/// run names the line that began it.
#[test]
fn a_run_whose_look_is_given_up_puts_in_no_later_words() {
    let cases = each(|n| {
        let bench = Bench::new();
        let folder = little(&bench, "live", 1);
        let since = head(&bench);
        let judge: Judge = {
            let (plain, bare) = (bench.board(), bench.bare.clone());
            let mut inserts = 0;
            Box::new(move |_, frame| {
                inserts += usize::from(puts_words(frame));
                if puts_words(frame) && inserts == n {
                    let tree = trees(&Reader::new(&plain, Some(&bare)), ACCOUNT).expect("the trees").first().map(|listed| listed.tree.address.clone()).expect("the one at work");
                    let designation = read(&plain, Some(&bare), &frames::find_links_ftt_home(T_TREE_DESIGNATION, &tree));
                    let designation = designation["addrs"][0].as_str().expect("its designation").to_string();
                    acked(plain.op(Some(&bare), &frames::nullify(&tree, &designation, None)));
                }
                Fate::Passes
            })
        };
        let (answer, went) = bench.made_as(&look_at(&folder), judge, &mut Hand::of(&bench));
        let inserts = went.iter().filter(|went| puts_words(&went.frame)).count();
        if inserts < n {
            assert_eq!(answer.ending, Ending::Landed, "{:?}", answer.said);
            return false;
        }
        assert_eq!(inserts, n, "no words follow the giving up");
        assert_eq!((answer.ending, answer.exit_code(), &answer.next), (Ending::Stopped, 3, &Some(Next::Begin)), "at insert {n}: {:?}", answer.said);
        assert!(answer.said[0].contains("given up while this import went on") && answer.said[0].contains(&format!("`skep import {} --private", folder.display())), "{:?}", answer.said);
        assert!(!written(&bench, since).is_empty() && listed(&bench).is_empty(), "at insert {n}");
        true
    });
    assert_eq!(cases, 3, "the list, the statement and the words");
}

/// A CONTINUE BESIDE A LIVE RUN, as from a second machine at the same commit,
/// begun as each write of the live run goes out: the two leave one look, whole,
/// with no file under another's words, and each of them says so or that it
/// stopped.
#[test]
fn a_continue_beside_a_live_run_leaves_one_look_whole() {
    away_from_the_machine("beside::a_continue_beside_a_live_run_leaves_one_look_whole", || {
        let cases = each(|n| {
            let bench = Bench::new();
            let folder = little(&bench, "live", 1);
            git(&folder, &["init", "-q", "-b", "main"]);
            git(&folder, &["add", "-A"]);
            git(&folder, &["commit", "-q", "-m", "one"]);
            let wanted = Wanted { source: SourceAt::Commit { folder: folder.clone(), revision: "main".to_string() }, ..look_at(&folder) };
            let n = n + TITLED;
            let ((at_it, reached), (goes, let_go)) = (channel(), channel::<()>());
            std::thread::scope(|scope| {
                let live = scope.spawn(|| {
                    let mut wrote = 0;
                    let judge: Judge = Box::new(move |_, frame| {
                        wrote += usize::from(is_a_write(frame));
                        if is_a_write(frame) && wrote == n {
                            at_it.send(()).expect("it waits");
                            let _ = let_go.recv_timeout(Duration::from_secs(60));
                        }
                        Fate::Passes
                    });
                    bench.made_as(&wanted, judge, &mut Hand::of(&bench)).0
                });
                if reached.recv_timeout(Duration::from_secs(60)).is_err() {
                    assert_eq!(live.join().expect("it ends").ending, Ending::Landed);
                    return false;
                }
                // The live run goes on once the other one makes its first
                // write, or has ended; for every third case, only after it has
                // ended.
                let judge: Judge = {
                    let goes = goes.clone();
                    Box::new(move |_, frame| {
                        if is_a_write(frame) && n % 3 != 0 {
                            let _ = goes.send(());
                        }
                        Fate::Passes
                    })
                };
                let (beside, _) = bench.made_as(&going_on(&wanted), judge, &mut Hand::of(&bench));
                let _ = goes.send(());
                let live = live.join().expect("it ends");
                let what = format!("from write {n}: the live run {:?} {:?}; the other {:?} {:?}", live.ending, live.said, beside.ending, beside.said);
                let listed = listed(&bench);
                assert_eq!(listed.len(), 1, "one look: {what}");
                let tree = &listed[0].tree.address;
                assert!([&live, &beside].iter().any(|answer| matches!(answer.ending, Ending::Landed)), "{what}");
                for answer in [&live, &beside] {
                    assert!(matches!(answer.ending, Ending::Landed | Ending::Unchanged | Ending::Stopped), "{what}");
                    assert_eq!(answer.tree.as_ref(), Some(tree), "{what}");
                }
                assert_eq!(bench.holds(tree), of_the_little(1), "{what}");
                true
            })
        });
        assert!(cases >= STEPS.len() - TITLED - 1, "{cases} writes after the title");
    });
}

/// NO ACT BY HAND PUBLISHES A LOOK'S RECORD: asked for by itself, or beside
/// another draft of the person's, at each stop from the record's first word on,
/// once the look is given up and once it is whole, it is refused before
/// anything is signed.
#[test]
fn the_record_of_a_look_is_published_by_nobody_at_any_moment() {
    // From the write that puts the record's first word on the board.
    const FIRST_WORD: usize = 4;
    let cases = each(|n| {
        let bench = Bench::new();
        let stop = FIRST_WORD + n - 1;
        if stop > STEPS.len() {
            return false;
        }
        let folder = little(&bench, "made", 1);
        let (_, went) = bench.made_as(&look_at(&folder), ended_after(stop), &mut Hand::of(&bench));
        // The draft into which the first words went.
        let record = went.iter().find(|went| went.op() == "insert").and_then(|went| went.frame["doc"].as_str().or(went.frame["edit"]["doc"].as_str())).unwrap_or_else(|| panic!("the draft of the list: {:?}", went.iter().find(|went| went.op() == "insert").map(|went| &went.frame))).to_string();
        let own = mint(&bench.board(), &bench.bare, ACCOUNT, false);
        crate::common::insert_text(&bench.board(), &bench.bare, &own, 1, "a page of my own");
        refuses(&bench, &record, &own, &format!("after {stop} writes"));
        if listed(&bench).iter().any(|listed| listed.came.snapshot().is_none()) {
            let board = bench.board();
            let tree = listed(&bench)[0].tree.address.clone();
            let given_up = abandon(&board, &Stopped::Tree(tree), None, &Settings::default(), &mut Hand::of(&bench).at(&board));
            assert_eq!(given_up.ending, Ending::Done, "{:?}", given_up.said);
            refuses(&bench, &record, &own, &format!("given up after {stop} writes"));
        }
        true
    });
    assert_eq!(cases, STEPS.len() - FIRST_WORD + 1);
}

/// Asks for `record` to be published in each way, and asks that each is
/// refused.
fn refuses(bench: &Bench, record: &str, own: &str, when: &str) {
    let board = bench.board();
    let session = handshake(&board, Scope::Content, &bench.device, 1, Site::Session).expect("a session");
    let publisher = Publisher::new(&board, session.token(), session.account(), &bench.device, &crate::common::NO_KEYS);
    let addr = |text: &str| parse_address(text).expect("an address");
    let inputs = |draft: &str, also: &[&str], selection: &[&str]| Inputs {
        doc: None,
        mint: Some(addr(ACCOUNT)),
        claim: true,
        base: None,
        draft: addr(draft),
        also: also.iter().map(|one| addr(one)).collect(),
        selection: selection.iter().map(|one| Ispan::new(addr(one), 1, 1)).collect(),
        notes: Vec::new(),
        readable_drafts: [record, own].iter().map(|one| addr(one)).collect(),
        published: Vec::new(),
        supersede: Vec::new(),
        merge_landing: false,
    };
    for (how, inputs) in [("by itself", inputs(record, &[], &[record])), ("beside another", inputs(own, &[record], &[own])), ("as a merge lands it", Inputs { merge_landing: true, ..inputs(record, &[], &[record]) })] {
        match enumerate(&publisher, &inputs) {
            Err(Fault::TreeRecord { draft, .. }) => assert_eq!(draft.to_string(), record, "{how}, {when}"),
            other => panic!("{how}, {when}: {other:?}"),
        }
    }
    session.close().expect("it closes");
}
