//! What an import says where a request of it is lost, or answered by another
//! than the board, or refused for a while: each request of a run, of a continue
//! and of a giving up in turn, held against what then stands on the board and
//! in the folder.

use super::beside::{each, is_of_the_act, leaves_something};
use super::*;

/// What becomes of one request, and of those after it.
#[derive(Clone, Copy)]
struct Wrong {
    /// What the request comes to.
    fate: fn() -> Fate,
    /// Whether no later one arrives either: the line is cut there.
    cut: bool,
    /// Whether a request that writes alone goes wrong, or each in turn. A read
    /// leaves nothing on the board whether it was taken or not, so where two
    /// tests answer the same words and differ in that alone, one of them tries
    /// the reads.
    writes: bool,
}

/// Which act a case is of.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Of {
    AStart,
    AContinue,
    AGivingUp,
}

/// Runs the act with its `n`th request going wrong, for every `n` there is, and
/// holds what is said to what stands.
fn at_each_request(wrong: Wrong, of: Of) {
    let cases = each(|n| at_the_request(wrong, of, n));
    assert!(cases >= if wrong.writes && of == Of::AGivingUp { 1 } else { 6 }, "{of:?} made {cases} such requests");
}

/// Runs an act on a board of its own with its `n`th request going wrong;
/// `false` where it makes no such request.
fn at_the_request(wrong: Wrong, of: Of, n: usize) -> bool {
    let bench = Bench::new();
    let folder = little(&bench, "a-look", 1);
    if of != Of::AStart {
        bench.made_as(&look_at(&folder), ended_after(TITLED + 4), &mut Hand::of(&bench));
    }
    let since = head(&bench);
    let (mut count, met) = (0, Arc::new(Mutex::new(None)));
    let kept = met.clone();
    let judge: Judge = Box::new(move |line, frame| {
        // How the session is opened and closed is no request of the act's.
        if !is_of_the_act(line) || wrong.writes && count < n && !leaves_something(line, frame) {
            return Fate::Passes;
        }
        count += 1;
        if count == n {
            *kept.lock().unwrap() = Some((line.to_string(), frame.clone()));
            return (wrong.fate)();
        }
        if count > n && wrong.cut { Fate::NotSent } else { Fate::Passes }
    });
    let answer = act(&bench, &folder, of, judge);
    let Some((line, frame)) = met.lock().unwrap().clone() else { return false };
    let what = format!("{of:?}, request {n}, {line}: {:?} {:?}", answer.ending, answer.said);
    is_so(&bench, &folder, (of, wrong.cut), &answer, since, &frame, &what);
    follows(&bench, &folder, &answer, &what);
    true
}

/// Makes the act over a wire that `judge` judges.
fn act(bench: &Bench, folder: &Path, of: Of, judge: Judge) -> Ended {
    match of {
        Of::AStart => bench.made_as(&look_at(folder), judge, &mut Hand::of(bench)).0,
        Of::AContinue => bench.made_as(&going_on(&look_at(folder)), judge, &mut Hand::of(bench)).0,
        Of::AGivingUp => {
            let (board, _) = bench.wired(judge);
            let answer = abandon(&board, &Stopped::Of(SourceAt::Folder(folder.to_path_buf())), None, &Settings::default(), &mut Hand::of(bench).at(&board));
            answer
        }
    }
}

/// Holds what an answer says to what stands; `cut` where the board could not be
/// asked again before the end.
fn is_so(bench: &Bench, folder: &Path, (of, cut): (Of, bool), answer: &Ended, since: u64, frame: &Value, what: &str) {
    let landed = written(bench, since);
    let said = answer.said.join("\n");
    let recorded = matches!(record::look(folder), Ok(record::Standing::Record(_)));
    if said.contains("Nothing was written") && !said.contains("Nothing was written on the board") {
        assert!(landed.is_empty() && !recorded, "{landed:?} landed: {what}");
    }
    assert!(answer.wrote || landed.is_empty(), "{landed:?} landed, unsaid: {what}");
    let whole = answer.tree.as_ref().and_then(|tree| listed(bench).into_iter().find(|listed| listed.tree.address == *tree)).is_some_and(|tree| tree.came.snapshot().is_some());
    match answer.ending {
        Ending::Landed | Ending::Unchanged => assert!(whole && recorded, "{what}"),
        Ending::Unknown => assert!(is_a_write(frame) && answer.next == Some(Next::Trees) && said.contains("is not known"), "{what}"),
        Ending::Stopped => assert_eq!(answer.exit_code(), if answer.wrote { 3 } else { 4 }, "{what}"),
        Ending::Done => assert!(of == Of::AGivingUp && !listed(bench).iter().any(|listed| Some(&listed.tree.address) == answer.tree.as_ref()), "{what}"),
        Ending::Refused => assert!(!answer.wrote, "{what}"),
        Ending::Mismatched | Ending::Restated => panic!("nothing was altered: {what}"),
    }
    // A state that stands is told, and with it no going on or giving up.
    if whole {
        assert!(!matches!(answer.next, Some(Next::Continue | Next::Abandon { .. })), "{:?}: {what}", answer.next);
    }
    // Nor is a state that stands, or a tree on the list, said to be none.
    let is_listed = answer.tree.as_ref().is_some_and(|tree| listed(bench).iter().any(|listed| listed.tree.address == *tree));
    assert!(!(whole && said.contains("has no state")) && !(is_listed && said.contains("nothing names")), "{what}");
    // The document says no more than the screen, and nothing else of what
    // stands.
    let document = answer.document();
    let text = document.to_string().replace("Nothing was written on the board", "");
    assert_eq!(document["sentence"], json!(answer.said[0]), "{what}");
    assert!(landed.is_empty() || !text.contains("Nothing was written"), "{what}: {text}");
    if of == Of::AGivingUp {
        return;
    }
    // Each file that lies on the board with nothing to name it is told, with
    // its day where the board could be asked for it, or that it is not known;
    // and none that the board has is said to be still to be sent.
    if bench.deposits().pending > 0 {
        let is_dated = said.contains("logo.png until 20") || cut && said.contains("until the board lets it go: logo.png");
        assert!(is_dated || said.contains("Whether the board took this one is not known"), "{what}");
        assert_eq!(document["uploads"]["sent"][0]["path"], "logo.png", "{what}: {}", document["uploads"]);
        assert!(document["uploads"]["to_send"] == json!([]) || document["uploads"]["sent"][0]["is"] == "perhaps_sent", "{what}: {}", document["uploads"]);
    } else if !landed.is_empty() {
        assert_eq!(document["uploads"]["to_send"], json!([]), "{what}: {}", document["uploads"]);
    }
}

/// Types the line that an answer says comes next, and asks that it does what is
/// said of it: in the end the look stands whole, once.
fn follows(bench: &Bench, folder: &Path, answer: &Ended, what: &str) {
    let mut answer = answer.clone();
    for _ in 0..3 {
        let next = match &answer.next {
            Some(Next::Same | Next::Begin) => look_at(folder),
            Some(Next::Continue) => going_on(&look_at(folder)),
            Some(Next::Abandon { tree }) => {
                let board = bench.board();
                let given_up = abandon(&board, &Stopped::Tree(tree.clone()), None, &Settings::default(), &mut Hand::of(bench).at(&board));
                assert_eq!(given_up.ending, Ending::Done, "{:?}: {what}", given_up.said);
                return;
            }
            Some(Next::Trees) | None => return,
            Some(next) => panic!("{next:?} comes next: {what}"),
        };
        answer = bench.made(&next).0;
        if matches!(answer.ending, Ending::Landed | Ending::Unchanged) {
            assert_eq!(bench.holds(answer.tree.as_deref().expect("a tree")), of_the_little(1), "{what}");
            return;
        }
        assert!(answer.ending == Ending::Refused, "{:?}: {what}", answer.said);
    }
}

/// A test for each act, by the name of what goes wrong in it: each is to take no
/// longer than a test may.
macro_rules! told_as_it_is {
    ($($(#[$doc:meta])* $name:ident: $wrong:expr;)+) => {
        $($(#[$doc])* mod $name {
            use super::*;

            #[test]
            fn of_a_start() {
                at_each_request($wrong, Of::AStart);
            }

            #[test]
            fn of_a_continue() {
                at_each_request($wrong, Of::AContinue);
            }

            #[test]
            fn of_a_giving_up() {
                at_each_request($wrong, Of::AGivingUp);
            }
        })+
    };
}

told_as_it_is! {
    /// The line is cut before a request arrives, and stays so.
    a_line_that_is_cut_before_a_request_is_told_as_it_is: Wrong { fate: || Fate::NotSent, cut: true, writes: false };
    /// It is cut once the request was carried out.
    a_line_that_is_cut_behind_a_request_is_told_as_it_is: Wrong { fate: || Fate::AnswerLost, cut: true, writes: false };
    /// The board's own fault, with the write taken and not taken.
    a_fault_of_the_boards_is_told_as_it_is: Wrong { fate: || Fate::Instead { status: 500, name: Some("internal_panic"), taken: true }, cut: false, writes: false };
    a_fault_of_the_boards_before_it_took_anything_is_told_as_it_is: Wrong { fate: || Fate::Instead { status: 500, name: Some("internal_panic"), taken: false }, cut: false, writes: true };
    /// A gateway's answers, with the write taken and not taken, once and for good.
    a_gateways_answer_behind_a_write_is_told_as_it_is: Wrong { fate: || Fate::Instead { status: 504, name: None, taken: true }, cut: true, writes: false };
    a_gateways_answer_before_a_write_is_told_as_it_is: Wrong { fate: || Fate::Instead { status: 503, name: None, taken: false }, cut: false, writes: false };
    a_gateways_busy_answer_behind_a_write_is_told_as_it_is: Wrong { fate: || Fate::Instead { status: 503, name: None, taken: true }, cut: true, writes: true };
}

/// A busy board once, at every third request of the act: nothing of the act is
/// lost by it.
fn busy_once(of: Of) {
    let bench = Bench::new();
    for n in (1..).step_by(3) {
        let folder = little(&bench, &format!("{of:?}-{n}"), 1);
        if of != Of::AStart {
            bench.made_as(&look_at(&folder), ended_after(TITLED + 4), &mut Hand::of(&bench));
        }
        let (mut count, met) = (0, Arc::new(Mutex::new(None)));
        let kept = met.clone();
        let judge: Judge = Box::new(move |line, _| {
            count += 1;
            if count == n {
                *kept.lock().unwrap() = Some(line.to_string());
                let name = if line.starts_with("GET /blob?") { "fetch_busy" } else if line.contains("/blob/upload") { "upload_busy" } else if line.contains("/op") { "write_busy" } else { "index_rebuilding" };
                return Fate::Instead { status: 503, name: Some(name), taken: false };
            }
            Fate::Passes
        });
        let ending = act(&bench, &folder, of, judge);
        let Some(line) = met.lock().unwrap().clone() else { break };
        let well = if of == Of::AGivingUp { Ending::Done } else { Ending::Landed };
        // The end of a session is asked once, and lapses by itself.
        assert_eq!(ending.ending, well, "{of:?}, {line}: {:?}", ending.said);
    }
}

#[test]
fn a_board_that_is_busy_once_is_asked_again_by_a_start() {
    busy_once(Of::AStart);
}

#[test]
fn a_board_that_is_busy_once_is_asked_again_by_a_continue() {
    busy_once(Of::AContinue);
}

#[test]
fn a_board_that_is_busy_once_is_asked_again_by_a_giving_up() {
    busy_once(Of::AGivingUp);
}

/// A board that stays busy is asked four times in all, at whichever request,
/// and then the run ends `stopped`, exit 3, with the way on; one that could not
/// store a write is asked as often.
#[test]
fn a_board_that_stays_busy_is_asked_a_fixed_few_times() {
    let bench = Bench::new();
    let cases: [(&str, u16, &str); 7] = [
        ("GET /health", 503, "index_rebuilding"),
        ("GET /challenge", 503, "index_rebuilding"),
        ("POST /op window_ftt", 503, "scan_busy"),
        ("GET /blob/upload", 503, "index_rebuilding"),
        ("POST /blob/upload", 503, "upload_busy"),
        ("POST /op create_new_document", 503, "write_busy"),
        ("GET /blob?i=", 503, "fetch_busy"),
    ];
    for (k, (request, status, name)) in cases.into_iter().enumerate() {
        let folder = little(&bench, &format!("busy-{k}"), 1);
        let judge: Judge = Box::new(move |line, _| if line.starts_with(request) { Fate::Instead { status, name: Some(name), taken: false } } else { Fate::Passes });
        let (answer, went) = bench.made_as(&look_at(&folder), judge, &mut Hand::of(&bench));
        let asked = went.iter().filter(|went| went.line.starts_with(request)).count();
        let next = if request.starts_with("GET /blob?i=") { Next::Continue } else { Next::Same };
        assert_eq!((answer.ending, answer.exit_code(), &answer.next), (Ending::Stopped, 3, &Some(next)), "{request}: {:?}", answer.said);
        // The deposits are read once more at the end, for the day each file
        // lapses.
        assert_eq!(asked, 4, "{request}: {:?}", went.iter().map(|went| &went.line).collect::<Vec<_>>());
        assert!(answer.said.join(" ").contains("It was asked again 3 times, to the same end."), "{request}: {:?}", answer.said);
    }
}
