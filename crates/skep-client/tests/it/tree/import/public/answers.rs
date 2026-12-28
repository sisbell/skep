//! What a published import says where a request of it is lost, or answered by
//! another than the board: each one of a run, of a continue and of a giving up in
//! turn, held against what a stranger then reads, and against what the line that
//! the answer names does.

use super::*;

/// What becomes of one request, and of those after it.
#[derive(Clone, Copy)]
struct Wrong {
    /// What the request comes to.
    fate: fn() -> Fate,
    /// Whether no later one arrives either: the line is cut there.
    cut: bool,
    /// Whether a write alone goes wrong, or each request in turn.
    writes: bool,
}

/// Which act a case is of.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Of {
    AStart,
    AContinue,
    AGivingUp,
}

/// Runs each act with its `n`th request going wrong, for every `n` there is.
fn at_each_request(wrong: Wrong) {
    for of in [Of::AStart, Of::AContinue, Of::AGivingUp] {
        let cases = each(|n| at_the_request(wrong, of, n));
        assert!(cases >= if wrong.writes { if of == Of::AGivingUp { 1 } else { 6 } } else { 12 }, "{of:?} made {cases} requests");
    }
}

/// Runs an act on a board of its own with its `n`th request going wrong; `false`
/// where it makes no such request.
fn at_the_request(wrong: Wrong, of: Of, n: usize) -> bool {
    let bench = Bench::new();
    let (folder, _) = little_project(&bench, "a-project");
    let wanted = publishes(&folder, "main");
    let since = head(&bench);
    if of != Of::AStart {
        agreed(&bench, &wanted, ended_after(WORDS + 2));
    }
    let wanted = if of == Of::AContinue { going_on(&wanted) } else { wanted };
    let (mut count, met) = (0, Arc::new(Mutex::new(None)));
    let kept = met.clone();
    let judge: Judge = Box::new(move |line, frame| {
        // How the session is opened and closed is no request of the act's.
        if ["/challenge", "/session"].iter().any(|path| line.contains(path)) || wrong.writes && count < n && !is_a_write(frame) {
            return Fate::Passes;
        }
        count += 1;
        if count == n {
            *kept.lock().unwrap() = Some((line.to_string(), frame.clone()));
            return (wrong.fate)();
        }
        if count > n && wrong.cut { Fate::NotSent } else { Fate::Passes }
    });
    let answer = match of {
        Of::AStart | Of::AContinue => agreed(&bench, &wanted, judge).0,
        Of::AGivingUp => {
            let (which, plain) = (Stopped::Of(wanted.source.clone()), bench.board());
            let yes = abandon(&plain, &which, None, &Settings::default(), &mut owner(&bench).at(&plain)).digest.expect("a digest");
            let (board, _) = bench.wired(judge);
            let answer = abandon(&board, &which, Some(&yes), &Settings::default(), &mut owner(&bench).at(&board));
            answer
        }
    };
    let Some((line, frame)) = met.lock().unwrap().clone() else { return false };
    let what = format!("{of:?}, request {n}, {line}: {:?} {:#?}", answer.ending, answer.said);
    is_so(&bench, of, &answer, since, &frame, &what);
    follows(&bench, &folder, of, &answer, since, &what);
    true
}

/// Holds what an answer says to what stands.
fn is_so(bench: &Bench, of: Of, answer: &Ended, since: u64, frame: &Value, what: &str) {
    let whole = listed(bench).iter().any(|listed| Some(&listed.tree.address) == answer.tree.as_ref() && listed.came.snapshot().is_some());
    let said = answer.said.join("\n");
    match answer.ending {
        Ending::Landed | Ending::Unchanged => assert!(whole, "{what}"),
        Ending::Unknown => assert!(is_a_write(frame) && answer.next == Some(Next::Trees) && said.contains("is not known"), "{what}"),
        Ending::Stopped => assert_eq!(answer.exit_code(), if answer.wrote { 3 } else { 4 }, "{what}"),
        Ending::Done => assert!(of == Of::AGivingUp && listed(bench).is_empty(), "{what}"),
        Ending::Refused | Ending::Mismatched | Ending::Restated => panic!("nothing was to be judged: {what}"),
    }
    if whole {
        assert!(!matches!(answer.next, Some(Next::Continue | Next::Abandon { .. })), "{:?}: {what}", answer.next);
    }
    assert!(answer.next_line().is_none_or(|line| !line.contains("--yes")), "{what}");
    let document = answer.document();
    assert_eq!(document["sentence"], json!(answer.said[0]), "{what}");
    if of != Of::AGivingUp && !matches!(answer.ending, Ending::Landed | Ending::Unchanged) {
        if answer.ending == Ending::Stopped && whole || of == Of::AContinue && !answer.wrote {
            return;
        }
        tells_what_is_public(bench, answer, since, what);
    }
}

/// Types the line that an answer says comes next, or, where a person is to look at
/// the list, the line that began it; and asks that in the end one project stands
/// whole, and that every word is public once.
fn follows(bench: &Bench, folder: &Path, of: Of, answer: &Ended, since: u64, what: &str) {
    if of == Of::AGivingUp {
        return;
    }
    let mut answer = answer.clone();
    let mut typed = Vec::new();
    for _ in 0..4 {
        if matches!(answer.ending, Ending::Landed | Ending::Unchanged) {
            break;
        }
        let refused = answer.ending == Ending::Refused;
        let next = match &answer.next {
            Some(Next::Continue) => going_on(&publishes(folder, "main")),
            None if refused => going_on(&publishes(folder, "main")),
            Some(Next::Same) if of == Of::AContinue => going_on(&publishes(folder, "main")),
            Some(Next::Same | Next::Begin | Next::Trees) => publishes(folder, "main"),
            Some(Next::Abandon { tree }) => {
                given_up(bench, &Stopped::Tree(tree.clone()), what);
                publishes(folder, "main")
            }
            next => panic!("{next:?} comes next: {what}"),
        };
        typed.push(next.act);
        let mut hand = person(bench, &[true]);
        answer = bench.made_as(&next, passes(), &mut hand).0;
    }
    assert!(matches!(answer.ending, Ending::Landed | Ending::Unchanged), "{typed:?} ends {:?}: {what}", answer.said);
    assert_eq!(a_stranger_reads(bench, answer.tree.as_deref().expect("a tree")), of_the_little(1), "{what}");
    let with_words = public_words(bench, since).into_iter().filter(|(_, own)| *own > 0).count();
    assert_eq!(with_words, 1, "{typed:?}: each word is public once: {what}");
}

/// The line is cut before a request arrives, and stays so.
#[test]
fn a_public_line_that_is_cut_before_a_request_is_told_as_it_is() {
    alone_of(module_path!(), "a_public_line_that_is_cut_before_a_request_is_told_as_it_is", || at_each_request(Wrong { fate: || Fate::NotSent, cut: true, writes: false }));
}

/// It is cut once the request was carried out.
#[test]
fn a_public_line_that_is_cut_behind_a_write_is_told_as_it_is() {
    alone_of(module_path!(), "a_public_line_that_is_cut_behind_a_write_is_told_as_it_is", || at_each_request(Wrong { fate: || Fate::AnswerLost, cut: true, writes: true }));
}

/// One answer is lost, and the second asking tells.
#[test]
fn a_public_write_whose_answer_is_lost_once_leaves_one_copy() {
    alone_of(module_path!(), "a_public_write_whose_answer_is_lost_once_leaves_one_copy", || at_each_request(Wrong { fate: || Fate::AnswerLost, cut: false, writes: true }));
}

/// The board's own fault, with the write taken and not taken.
#[test]
fn a_fault_of_the_boards_at_a_public_write_is_told_as_it_is() {
    alone_of(module_path!(), "a_fault_of_the_boards_at_a_public_write_is_told_as_it_is", || {
        at_each_request(Wrong { fate: || Fate::Instead { status: 500, name: Some("internal_panic"), taken: true }, cut: false, writes: true });
        at_each_request(Wrong { fate: || Fate::Instead { status: 500, name: Some("internal_panic"), taken: false }, cut: false, writes: true });
    });
}

/// A gateway's answers, with the write taken and not taken.
#[test]
fn a_gateways_answer_at_a_public_write_is_told_as_it_is() {
    alone_of(module_path!(), "a_gateways_answer_at_a_public_write_is_told_as_it_is", || {
        at_each_request(Wrong { fate: || Fate::Instead { status: 504, name: None, taken: true }, cut: true, writes: true });
        at_each_request(Wrong { fate: || Fate::Instead { status: 503, name: None, taken: false }, cut: false, writes: true });
    });
}
