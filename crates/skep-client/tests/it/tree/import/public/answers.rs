//! What a published import says where a request of it is lost, or answered by
//! another than the board: each one of a run, of a continue and of a giving up in
//! turn, held against what a stranger then reads, and against what the line that
//! the answer names does.

use super::super::beside::is_of_the_act;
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
    /// The line that began an import that stopped, typed again.
    TheSameLine,
}

/// Runs the act with its `n`th request going wrong, for the `n` that is `first`
/// and each `apart` on from there.
fn at_each_request(wrong: Wrong, of: Of, (first, apart): (usize, usize)) {
    let cases = each(|case| at_the_request(wrong, of, first + (case - 1) * apart));
    assert!(cases * apart >= if wrong.writes { if of == Of::AGivingUp { 1 } else { 6 } } else { 12 }, "{of:?} made {cases} requests");
}

/// Brings `bench` to where the act begins and does it over a wire that `judge`
/// judges: its answer, with its folder and the position before it.
fn done(bench: &Bench, of: Of, judge: Judge) -> (Ended, PathBuf, u64) {
    let (folder, _) = little_project(bench, "a-project");
    let wanted = publishes(&folder, "main");
    let since = head(bench);
    if of != Of::AStart {
        agreed(bench, &wanted, ended_after(WORDS + 2));
    }
    let wanted = if of == Of::AContinue { going_on(&wanted) } else { wanted };
    let answer = match of {
        Of::AStart | Of::AContinue => agreed(bench, &wanted, judge).0,
        Of::TheSameLine => bench.made_as(&wanted, judge, &mut owner(bench)).0,
        Of::AGivingUp => {
            let (which, plain) = (Stopped::Of(wanted.source.clone()), bench.board());
            let yes = abandon(&plain, &which, None, &Settings::default(), &mut owner(bench).at(&plain)).digest.expect("a digest");
            let (board, _) = bench.wired(judge);
            let answer = abandon(&board, &which, Some(&yes), &Settings::default(), &mut owner(bench).at(&board));
            answer
        }
    };
    (answer, folder, since)
}

/// Runs an act on a board of its own with its `n`th request going wrong; `false`
/// where it makes no such request.
fn at_the_request(wrong: Wrong, of: Of, n: usize) -> bool {
    let bench = Bench::new();
    let (mut count, met) = (0, Arc::new(Mutex::new(None)));
    let kept = met.clone();
    let judge: Judge = Box::new(move |line, frame| {
        // How the session is opened and closed is no request of the act's.
        if !is_of_the_act(line) || wrong.writes && count < n && !is_a_write(frame) {
            return Fate::Passes;
        }
        count += 1;
        if count == n {
            *kept.lock().unwrap() = Some((line.to_string(), frame.clone()));
            return (wrong.fate)();
        }
        if count > n && wrong.cut { Fate::NotSent } else { Fate::Passes }
    });
    let (answer, folder, since) = done(&bench, of, judge);
    let Some((line, frame)) = met.lock().unwrap().clone() else { return false };
    let what = format!("{of:?}, request {n}, {line}: {:?} {:#?}", answer.ending, answer.said);
    is_so(&bench, of, &answer, since, &frame, &what);
    // A line that is back by then is read by once more, unless the very first request
    // reached no board.
    let out_of_reach = line.contains("/health") && !answer.said[0].starts_with("No session was opened");
    let is_read = wrong.cut || out_of_reach || !answer.document()["public"]["positions"].is_null();
    assert!(is_read || matches!(answer.ending, Ending::Unchanged | Ending::Done), "{what}");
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
        Ending::Refused if of == Of::TheSameLine => assert!(!answer.wrote, "{what}"),
        Ending::Refused | Ending::Mismatched | Ending::Restated => panic!("nothing was to be judged: {what}"),
    }
    if whole {
        assert!(!matches!(answer.next, Some(Next::Continue | Next::Abandon { .. })), "{:?}: {what}", answer.next);
    }
    assert!(answer.next_line().is_none_or(|line| !line.contains("--yes")), "{what}");
    let document = answer.document();
    assert_eq!(document["sentence"], json!(answer.said[0]), "{what}");
    if !matches!(answer.ending, Ending::Landed | Ending::Unchanged | Ending::Done) && !whole {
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

/// The one request alone is lost.
const LOST_ALONE: Wrong = Wrong { fate: || Fate::NotSent, cut: false, writes: false };

/// Every request of an act: the first to go wrong, and how far on the next one is.
/// Where a test each has a share of them, it begins at its own and passes over the
/// others'.
const EVERY: (usize, usize) = (1, 1);

/// A test for each act named, by the name of what goes wrong in it: each is to
/// take no longer than a test may.
macro_rules! told_as_it_is {
    ($($(#[$doc:meta])* $name:ident: $wrong:expr, $($act:ident of $of:ident at $which:expr),+;)+) => {
        $($(#[$doc])* mod $name {
            use super::*;

            $(#[test]
            fn $act() {
                alone_of(module_path!(), stringify!($act), || at_each_request($wrong, Of::$of, $which));
            })+
        })+
    };
}

told_as_it_is! {
    /// The line is cut before a request arrives, and stays so.
    a_public_line_that_is_cut_before_a_request_is_told_as_it_is:
        Wrong { fate: || Fate::NotSent, cut: true, writes: false }, of_a_start_from_the_first_request of AStart at (1, 3), of_a_start_from_the_second_request of AStart at (2, 3), of_a_start_from_the_third_request of AStart at (3, 3), of_a_continue_from_the_first_request of AContinue at (1, 4), of_a_continue_from_the_second_request of AContinue at (2, 4), of_a_continue_from_the_third_request of AContinue at (3, 4), of_a_continue_from_the_fourth_request of AContinue at (4, 4), of_a_giving_up_from_the_first_request of AGivingUp at (1, 2), of_a_giving_up_from_the_second_request of AGivingUp at (2, 2);
    /// ONE READ THAT IS LOST LEAVES NO WORD UNTOLD THAT IS PUBLIC. What a continue or a
    /// giving up has not read by then it looks for once more, so none of its answers says
    /// that nothing is; the same of the line that began the import, typed again.
    one_lost_read_leaves_no_public_word_untold:
        LOST_ALONE, of_a_continue_from_the_first_request of AContinue at (1, 4), of_a_continue_from_the_second_request of AContinue at (2, 4), of_a_continue_from_the_third_request of AContinue at (3, 4), of_a_continue_from_the_fourth_request of AContinue at (4, 4), of_a_giving_up_from_the_first_request of AGivingUp at (1, 2), of_a_giving_up_from_the_second_request of AGivingUp at (2, 2), of_the_same_line of TheSameLine at EVERY;
    /// And where no later read arrives either, that line says that it was not read.
    the_same_line_that_loses_every_read_says_that_it_was_not_read:
        Wrong { cut: true, ..LOST_ALONE }, of_the_same_line of TheSameLine at EVERY;
    /// It is cut once the request was carried out.
    a_public_line_that_is_cut_behind_a_write_is_told_as_it_is:
        Wrong { fate: || Fate::AnswerLost, cut: true, writes: true }, of_a_start of AStart at EVERY, of_a_continue of AContinue at EVERY, of_a_giving_up of AGivingUp at EVERY;
    /// One answer is lost, and the second asking tells.
    a_public_write_whose_answer_is_lost_once_leaves_one_copy:
        Wrong { fate: || Fate::AnswerLost, cut: false, writes: true }, of_a_start of AStart at EVERY, of_a_continue of AContinue at EVERY, of_a_giving_up of AGivingUp at EVERY;
    /// The board's own fault, with the write taken and not taken.
    a_fault_of_the_boards_behind_a_public_write_is_told_as_it_is:
        Wrong { fate: || Fate::Instead { status: 500, name: Some("internal_panic"), taken: true }, cut: false, writes: true }, of_a_start of AStart at EVERY, of_a_continue of AContinue at EVERY, of_a_giving_up of AGivingUp at EVERY;
    a_fault_of_the_boards_before_a_public_write_is_told_as_it_is:
        Wrong { fate: || Fate::Instead { status: 500, name: Some("internal_panic"), taken: false }, cut: false, writes: true }, of_a_start of AStart at EVERY, of_a_continue of AContinue at EVERY, of_a_giving_up of AGivingUp at EVERY;
    /// A gateway's answers, with the write taken and not taken.
    a_gateways_answer_behind_a_public_write_is_told_as_it_is:
        Wrong { fate: || Fate::Instead { status: 504, name: None, taken: true }, cut: true, writes: true }, of_a_start of AStart at EVERY, of_a_continue of AContinue at EVERY, of_a_giving_up of AGivingUp at EVERY;
    a_gateways_answer_before_a_public_write_is_told_as_it_is:
        Wrong { fate: || Fate::Instead { status: 503, name: None, taken: false }, cut: false, writes: true }, of_a_start of AStart at EVERY, of_a_continue of AContinue at EVERY, of_a_giving_up of AGivingUp at EVERY;
}
