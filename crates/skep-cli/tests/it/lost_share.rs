//! WHAT `skep share` SAYS WHERE AN ANSWER IS LOST IS SO (PUB-1295, PUB-3032, PUB-3057). One
//! agent shares a draft with another of the same hirer, who reads nothing of it else; a door
//! loses what it is told to. HOWEVER A SHARE OR A PRIVASH ENDS, that somebody reads is said
//! only where the reader does read, and then the line that takes the share back does; that it
//! opens nothing is said only where they do not; what is not known is said to be that, with
//! a way to be sure that works as it is typed. A REVOKE says that a share is ended only once
//! it is. A CLAIM between two requests ends the run with nothing written. And each request of
//! a run is cut in turn, by itself and with all behind it.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use skep_client::address::parse_address;
use skep_client::board::{acked_addr, frames, Answer, Board, Scope, Token, HEAD_MEMBER_1};
use skep_client::ceremony::handshake::{handshake, Site};
use skep_client::dial::PlainHttp;
use skep_client::share::{self, GrantState, Issuer};
use skep_client::store::FileStore;
use skep_client::Origin;

use crate::change::asked;
use crate::common::{digest_in, origin, s, skep, Passing, Run};
use crate::import::{op_of, Stand};
use crate::judging::{agent, Agent};
use crate::publish::at_a_terminal;

/// A board behind a door, whoever shares there, and whoever is to read.
pub struct Two {
    pub stand: Stand,
    pub giver: Agent,
    pub reader: Agent,
}

/// The forms that open a draft.
const OPENS: [&str; 2] = ["share", "privash"];

pub fn key_of(agent: &Agent) -> String {
    let keys = std::fs::read_dir(agent.store.join("keys")).unwrap();
    s(&keys.map(|entry| entry.unwrap().path()).find(|path| path.is_file()).expect("a key")).to_string()
}

/// `words` as the agent types them at the board `at`.
pub fn types(at: &str, agent: &Agent, words: &[&str]) -> Run {
    skep(&[words, &["--board", at, "--dir", s(&agent.store), "--principal", &agent.principal, "--key", &key_of(agent)]].concat(), &[], None)
}

/// Types a line that was printed, as it stands.
#[track_caller]
pub fn typed(line: &str) -> Run {
    assert!(line.starts_with("skep share --") && !line.contains("--yes"), "{line}");
    skep(&line.split(' ').skip(1).collect::<Vec<_>>(), &[], None)
}

/// The one document that a run printed.
#[track_caller]
pub fn answer(run: &Run) -> Value {
    assert_eq!(run.out.lines().count(), 1, "one document: {run:?}");
    serde_json::from_str(&run.out).unwrap_or_else(|e| panic!("{e}: {run:?}"))
}

/// The line between backticks that opens so, in what was said.
#[track_caller]
pub fn line_in(said: &str, opens: &str) -> String {
    said.split('`').find(|line| line.starts_with(opens)).unwrap_or_else(|| panic!("no `{opens}`: {said}")).to_string()
}

impl Two {
    pub fn new() -> Two {
        let stand = Stand::new();
        let (giver, reader) = (agent(&stand, "giver"), agent(&stand, "reader"));
        Two { stand, giver, reader }
    }

    pub fn past(&self) -> String {
        origin(self.stand._daemon.port())
    }

    /// `ask` of the board past the door, as `who`.
    pub fn as_one<T>(&self, who: &Agent, ask: impl FnOnce(&Board, &Token) -> T) -> T {
        let board = self.stand.past_the_door().0;
        let signer = FileStore::open(&who.store).load(std::path::Path::new(&key_of(who))).unwrap().signer();
        let session = handshake(&board, Scope::Content, &signer, who.principal.parse().unwrap(), Site::Session).unwrap();
        let answer = ask(&board, session.token());
        session.close().unwrap();
        answer
    }

    pub fn draft(&self) -> String {
        self.as_one(&self.giver, |board, token| acked_addr(&asked(board, Some(token), &json!({"op": "create_new_document", "account": self.giver.account, "published": false}))).unwrap().to_string())
    }

    /// Whether the reader reads `doc`.
    pub fn reads(&self, doc: &str) -> bool {
        self.as_one(&self.reader, |board, token| {
            let Answer::Document(answer) = board.op(Some(token), &frames::span_set(doc)).unwrap() else { panic!("closed") };
            assert!(answer["resp"] == "span_set" || answer["code"] == "withheld", "{answer}");
            answer["resp"] == "span_set"
        })
    }

    /// How many records of the grants class the giver's first document holds.
    pub fn records(&self) -> usize {
        self.as_one(&self.giver, |board, token| asked(board, Some(token), &frames::find_links_ftt_home(frames::T_GRANT, &format!("{}.0.1", self.giver.account)))["addrs"].as_array().unwrap().len())
    }

    /// The words that open `doc` by `form`, with no yes.
    pub fn form(&self, form: &str, doc: &str) -> Vec<String> {
        let words = ["share", "--doc", doc].map(String::from).to_vec();
        if form == "privash" { [words, vec!["--privash".into()]].concat() } else { [words, vec!["--to".into(), self.reader.account.clone()]].concat() }
    }

    /// The line that opens `doc`, with the yes to what it says now.
    pub fn line(&self, form: &str, doc: &str) -> Vec<String> {
        let words = self.form(form, doc);
        let yes = digest_in(&self.at_the_door(&words)).expect("a digest");
        [words, vec![format!("--yes={yes}")]].concat()
    }

    pub fn at_the_door(&self, line: &[String]) -> Run {
        types(&self.stand.at, &self.giver, &line.iter().map(String::as_str).collect::<Vec<_>>())
    }

    /// Opens `doc` with nothing in the way: the grant.
    pub fn opens(&self, form: &str, doc: &str) -> String {
        answer(&self.at_the_door(&self.line(form, doc)))["at"].as_str().unwrap().to_string()
    }

    /// Another of the giver's devices, past the door, which shares `doc` by `form` or takes
    /// back what stands of it.
    ///
    /// It acts by the library, in one session: the run at the door waits for it, and would
    /// take an answer for lost that is as long in coming as several commands.
    pub fn another(&self, form: &str, doc: &str) -> impl Fn(&str) -> String + Send + 'static {
        let (past, key, store) = (self.past(), key_of(&self.giver), self.giver.store.clone());
        let (principal, is_privash) = (self.giver.principal.parse().unwrap(), form == "privash");
        let (doc, reader) = (parse_address(doc).unwrap(), parse_address(&self.reader.account).unwrap());
        move |act| {
            let board = Board::new(Origin::parse(&past).unwrap(), PlainHttp::new());
            let signer = FileStore::open(&store).load(std::path::Path::new(&key)).unwrap().signer();
            let session = handshake(&board, Scope::Content, &signer, principal, Site::Session).unwrap();
            let giver = Issuer { token: session.token(), account: session.account(), signer: &signer };
            let at = match act {
                "shares" if is_privash => share::privash(&board, &giver, &doc).unwrap().at,
                "shares" => share::share(&board, &giver, &doc, &reader).unwrap().at,
                _ => {
                    let issued = share::issued(&board, None, session.account()).unwrap();
                    let (live, _) = issued.iter().find(|(grant, state)| *state == GrantState::Live && grant.prefix == doc).unwrap_or_else(|| panic!("none stands: {issued:?}"));
                    share::revoke(&board, &giver, &live.at).unwrap().at
                }
            };
            session.close().unwrap();
            at.to_string()
        }
    }

    /// Runs `line` with `meets` at the door, which is told of each request how many writes of
    /// a record there have been, that one among them, and whether it is one. Answers the run
    /// with the writes, in order.
    pub fn meets(&self, line: &[String], mut meets: impl FnMut(usize, bool, &[u8]) -> Passing + Send + 'static) -> (Run, Vec<Vec<u8>>) {
        let writes: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let kept = Arc::clone(&writes);
        self.stand.under(move |_, body| {
            let is_write = op_of(body) == "make_link";
            if is_write {
                kept.lock().unwrap().push(body.to_vec());
            }
            let n = kept.lock().unwrap().len();
            meets(n, is_write, body)
        });
        let run = self.at_the_door(line);
        self.stand.under(|_, _| Passing::On);
        let writes = writes.lock().unwrap().clone();
        assert!(writes.len() <= 2 && writes.iter().all(|write| *write == writes[0]), "one request, twice at most");
        (run, writes)
    }

    /// Holds what a share says of who reads to what the reader reads, and types each line that
    /// it gives. Leaves the draft closed.
    #[track_caller]
    pub fn holds(&self, what: &str, line: &[String], doc: &str, run: &Run) {
        let told = answer(run);
        let says_so = run.err.contains(" from now on; the grant is ") || run.err.contains("the draft is now privashed");
        let reads = self.reads(doc);
        for blamed in ["othing was sent", "never landed", "another device"] {
            assert!(!run.err.contains(blamed), "{what}: `{blamed}`: {}", run.err);
        }
        match told["outcome"].as_str().unwrap() {
            "done" => {
                assert!(run.code == 0 && says_so && reads, "{what}: reads {reads}: {run:?}");
                let back = told["take_back"].as_str().unwrap();
                assert!(back.contains(told["at"].as_str().unwrap()) && run.err.contains(back), "{what}: {run:?}");
                assert_eq!(answer(&typed(back))["outcome"], "done", "{what}");
            }
            "refused" => assert!(run.code == 3 && !says_so && !reads && run.err.contains("nothing is opened by this"), "{what}: reads {reads}: {run:?}"),
            "unknown" => {
                assert!(run.code == 3 && !says_so && run.err.contains("not known") && !run.err.contains("nothing is opened"), "{what}: {run:?}");
                let list = told["next"]["command"].as_str().unwrap();
                assert!(run.err.contains(list) && answer(&typed(list))["issued"].is_array(), "{what}: {run:?}");
                if told["at"].is_null() && told["halted"] == false {
                    // To be sure, as it is said: the same line, and then the revoke.
                    let way = line_in(&run.err, "skep share --revoke <grant> ");
                    let again = self.at_the_door(line);
                    assert!(again.code == 0 && self.reads(doc), "{what}: {again:?}");
                    assert_eq!(typed(&way.replace("<grant>", answer(&again)["at"].as_str().unwrap())).code, 0, "{what}");
                } else if self.reads(doc) {
                    self.another("share", doc)("takes back");
                }
            }
            other => panic!("{what}: {other}: {run:?}"),
        }
        assert!(!self.reads(doc), "{what}: taken back");
    }
}

fn poisoned() -> String {
    json!({"resp": "rejected", "op": "make_link", "code": "poisoned", "disposition": "halt"}).to_string()
}

fn busy() -> Passing {
    Passing::Answered(503, json!({"error": "busy"}).to_string())
}

fn gateway() -> Passing {
    Passing::Answered(502, "<html>Bad Gateway</html>".into())
}

/// What the door does with the first write, and with the second; how many writes that makes;
/// and how the run ends: `own`, its own share is known to stand; `some`, one stands, and whose
/// is not known; `unknown`, `halted`.
type Cell = (&'static str, fn() -> Passing, fn() -> Passing, usize, &'static str);

fn lost() -> Passing {
    Passing::Lost
}

fn answer_lost() -> Passing {
    Passing::AnswerLost
}

fn on() -> Passing {
    Passing::On
}

const CELLS: [Cell; 16] = [
    ("no answer lost", on, on, 1, "own"),
    ("answer lost", answer_lost, on, 2, "own"),
    ("answer lost twice", answer_lost, answer_lost, 2, "some"),
    ("never arrived", lost, on, 2, "own"),
    ("never arrived, answer lost", lost, answer_lost, 2, "some"),
    ("never arrived twice", lost, lost, 2, "unknown"),
    ("answer lost, busy", answer_lost, busy, 2, "some"),
    ("never arrived, busy", lost, busy, 2, "unknown"),
    ("answer lost, session ended", answer_lost, || Passing::SessionEnded, 2, "some"),
    ("never arrived, a 502", lost, gateway, 2, "unknown"),
    ("a 502", gateway, on, 2, "own"),
    ("a 502, the write done", || Passing::AnsweredAfter(502, "<html>".into()), on, 2, "own"),
    ("a 500, the write done", || Passing::AnsweredAfter(500, json!({"error": "internal_panic"}).to_string()), on, 1, "some"),
    ("a 500", || Passing::Answered(500, json!({"error": "internal_panic"}).to_string()), on, 1, "unknown"),
    ("halted", || Passing::Answered(200, poisoned()), on, 1, "halted"),
    ("never arrived, halted", lost, || Passing::Answered(200, poisoned()), 2, "halted"),
];

/// EACH WAY TO LOSE AN ANSWER, at a share and at a privash, held to what the reader reads.
#[test]
fn a_share_says_that_somebody_reads_only_where_they_do() {
    std::thread::scope(|scope| {
        for form in OPENS {
            scope.spawn(move || {
                let two = Two::new();
                for (what, first, second, asked, ends) in CELLS {
                    let what = format!("{form}, {what}");
                    let doc = two.draft();
                    assert!(!two.reads(&doc), "the premise: nothing else lets the reader in");
                    let (line, before) = (two.line(form, &doc), two.records());
                    let (run, writes) = two.meets(&line, move |n, is_write, _| if !is_write { Passing::On } else if n == 1 { first() } else { second() });
                    assert_eq!(writes.len(), asked, "{what}: {run:?}");
                    let told = answer(&run);
                    let expected = match ends {
                        "own" | "some" => "done",
                        _ => "unknown",
                    };
                    assert_eq!(told["outcome"], expected, "{what}: {run:?}");
                    assert_eq!(told.get("written_by_this_run"), (ends == "some").then_some(&Value::Null), "{what}: {told}");
                    assert_eq!(run.err.contains("whether this run wrote that grant or another did is not known"), ends == "some", "{what}: {}", run.err);
                    assert_eq!(two.records(), before + usize::from(expected == "done"), "{what}: no second record");
                    if expected == "unknown" {
                        assert_eq!((&told["at"], &told["halted"]), (&Value::Null, &json!(ends == "halted")), "{what}");
                        assert!(run.err.contains("No such share was found behind it, which is no proof"), "{what}: {}", run.err);
                        assert_eq!(run.err.contains("may still come in, and open it then"), ends != "halted", "{what}: {}", run.err);
                        assert_eq!(run.err.contains("nor the same line settles anything"), ends == "halted", "{what}: {}", run.err);
                    }
                    two.holds(&what, &line, &doc, &run);
                }
            });
        }
    });
}

/// A READ THAT FAILS behind the write is told as that: of a record that the board took it is
/// said that it was taken, and of one that nobody answered for, that it is not known.
#[test]
fn a_read_that_fails_behind_a_share_is_told_as_that() {
    let two = Two::new();
    for form in OPENS {
        for answered in [0, 1, 2] {
            let doc = two.draft();
            let line = two.line(form, &doc);
            let (run, _) = two.meets(&line, move |n, is_write, body| match (is_write, n) {
                (true, n) if n == answered => Passing::On,
                (true, _) => Passing::AnswerLost,
                (false, 1..) if op_of(body) == "issued_grants" => Passing::Lost,
                _ => Passing::On,
            });
            let (what, told) = (format!("{form}, answered {answered}"), answer(&run));
            assert_eq!((run.code, &told["outcome"], told["at"].is_string()), (3, &json!("unknown"), answered > 0), "{what}: {run:?}");
            assert_eq!(run.err.contains("the board took the record"), answered > 0, "{what}: {}", run.err);
            assert!(run.err.contains(if answered > 0 { "its key could not be read again" } else { "What you have shared could not be read behind it" }) && !run.err.contains("was found behind it"), "{what}: {}", run.err);
            if answered == 0 {
                // It stands already, which the same line says, and the revoke ends it.
                two.holds(&what, &line, &doc, &run);
            }
        }
    }
}

/// WHAT WAS TAKEN BACK MEANWHILE STAYS CLOSED, and that is told (PUB-1270, PUB-1275): another
/// device takes the share back, or shares and takes back by itself, ahead of each request
/// behind the first, whether that one had landed or not. Where a further share stands then,
/// that one is named, and the draft is not called closed.
#[test]
fn a_share_that_was_taken_back_meanwhile_is_told_as_that() {
    let two = Two::new();
    for form in OPENS {
        for landed in [true, false] {
            // Ahead of the second write, or ahead of the read behind it.
            for ahead_of_the_read in [false, true] {
                for again in [false, true] {
                    let what = format!("{form}, landed {landed}, ahead of the read {ahead_of_the_read}, again {again}");
                    let doc = two.draft();
                    let (line, other) = (two.line(form, &doc), two.another(form, &doc));
                    let told_of: Arc<Mutex<Vec<String>>> = Arc::default();
                    let kept = Arc::clone(&told_of);
                    let (run, _) = two.meets(&line, move |n, is_write, _| {
                        if n == 1 && is_write {
                            return if landed { Passing::AnswerLost } else { Passing::Lost };
                        }
                        if n == 2 && is_write == !ahead_of_the_read && kept.lock().unwrap().is_empty() {
                            let mut did = kept.lock().unwrap();
                            if !landed && !ahead_of_the_read {
                                did.push(other("shares"));
                            }
                            did.push(other("takes back"));
                            if again {
                                did.push(other("shares"));
                            }
                        }
                        Passing::On
                    });
                    let (told, did) = (answer(&run), told_of.lock().unwrap().clone());
                    let by = &did[did.len() - 1 - usize::from(again)];
                    assert!(run.err.contains(&format!("by the record {by}")), "{what}: the revoke is named: {}", run.err);
                    // By its own record it knows whose was taken back: at the second asking the
                    // board gave its address.
                    let own = landed || ahead_of_the_read;
                    if again {
                        assert_eq!((run.code, &told["at"], &told["outcome"]), (0, &json!(did.last().unwrap()), &json!("done")), "{what}: {run:?}");
                        assert_eq!(told["earlier"]["taken_back_by"], *by, "{what}: {told}");
                        assert!(!run.err.contains("first, and that grant"), "{what}: {}", run.err);
                        assert_eq!(told.get("counts_for_nothing").is_some(), !own, "{what}: {told}");
                        assert!(told.get("opens").is_none() && told.get("taken_back_by").is_none(), "{what}: {told}");
                    } else {
                        assert_eq!((run.code, &told["outcome"], &told["opens"]), (3, &json!("refused"), &json!(false)), "{what}: {run:?}");
                        assert_eq!(told["taken_back_by"], if own { json!(by) } else { Value::Null }, "{what}: {told}");
                        assert_eq!(run.err.contains("this very share was taken back"), own, "{what}: {}", run.err);
                        assert_eq!(run.err.contains("it counts for nothing: another share of the same landed before it"), !own, "{what}: {}", run.err);
                    }
                    two.holds(&what, &line, &doc, &run);
                }
            }
        }
    }
}

/// Where no answer came at all, whose share was taken back is not known, and that is said;
/// where none was lost and a further one stands, this run's own is said to have been taken
/// back, and not to count for nothing.
#[test]
fn whose_share_was_taken_back_is_said_only_where_it_is_known() {
    let two = Two::new();
    for (again, answered) in [(false, false), (true, false), (true, true)] {
        let doc = two.draft();
        let (line, other) = (two.line("share", &doc), two.another("share", &doc));
        let mut done = false;
        let (run, _) = two.meets(&line, move |n, is_write, _| {
            if is_write {
                return if answered { Passing::On } else { Passing::AnswerLost };
            }
            if n > 0 && !std::mem::replace(&mut done, true) {
                other("takes back");
                if again {
                    other("shares");
                }
            }
            Passing::On
        });
        let told = answer(&run);
        match (again, answered) {
            (false, _) => assert!(told["at"].is_null() && run.err.contains("a share of this kind landed") && run.err.contains("Whether it was this run's is not known"), "{run:?}"),
            (true, false) => assert!(told["written_by_this_run"] == false && run.err.contains("another run made that grant") && run.err.contains("Whether that earlier one was this run's is not known"), "{run:?}"),
            (true, true) => assert!(told.get("counts_for_nothing").is_none() && told["earlier"]["taken_back_by"].is_string() && run.err.contains("was taken back meanwhile") && !run.err.contains("shared it first"), "{run:?}"),
        }
        two.holds(&format!("again {again}, answered {answered}"), &line, &doc, &run);
    }
}

/// ANOTHER DEVICE THAT SHARED THE SAME JUST BEFORE is named by its own grant. That it was
/// quicker is said only where this run asked once: after two askings the one that stands may
/// be this run's own.
#[test]
fn another_that_shared_first_is_blamed_only_where_that_is_known() {
    let two = Two::new();
    for form in OPENS {
        for (what, first, second) in [("none lost", on as fn() -> Passing, on as fn() -> Passing), ("the first answer lost", answer_lost, on), ("the first never arrived", lost, on), ("both answers lost", answer_lost, answer_lost)] {
            let doc = two.draft();
            let (line, other) = (two.line(form, &doc), two.another(form, &doc));
            let stood: Arc<Mutex<String>> = Arc::default();
            let kept = Arc::clone(&stood);
            let (run, writes) = two.meets(&line, move |n, is_write, _| {
                if !is_write {
                    return Passing::On;
                }
                if n == 1 {
                    *kept.lock().unwrap() = other("shares");
                }
                if n == 1 { first() } else { second() }
            });
            let (what, told) = (format!("{form}, {what}"), answer(&run));
            assert_eq!((run.code, &told["at"]), (0, &json!(*stood.lock().unwrap())), "{what}: {run:?}");
            assert_eq!(run.err.contains("another run shared it first"), writes.len() == 1, "{what}: {}", run.err);
            assert_eq!(told.get("written_by_this_run").is_some(), writes.len() == 2, "{what}: {told}");
            assert_eq!(told.get("counts_for_nothing").is_some(), !what.contains("both"), "{what}: {told}");
            two.holds(&what, &line, &doc, &run);
        }
    }
}

/// A REVOKE SAYS THAT A SHARE IS ENDED ONLY ONCE IT IS, in each way to lose its answer, with a
/// second share of the same draft standing beside. The same line, typed again after each,
/// does what was said of it.
#[test]
fn a_revoke_says_that_a_share_is_ended_only_once_it_is() {
    let two = Two::new();
    for (what, first, second, asked, ends) in CELLS {
        let doc = two.draft();
        let (grant, all) = (two.opens("share", &doc), two.opens("privash", &doc));
        let line = ["share".to_string(), "--revoke".into(), grant.clone()];
        let (run, writes) = two.meets(&line, move |n, is_write, _| if !is_write { Passing::On } else if n == 1 { first() } else { second() });
        let told = answer(&run);
        assert_eq!((writes.len(), &told["revokes"]), (asked, &json!(grant)), "{what}: {run:?}");
        assert!(run.err.contains(&format!("another grant stands: {all}")), "{what}: {}", run.err);
        let list = answer(&two.at_the_door(&["share".into(), "--list".into()]));
        let row = list["issued"].as_array().unwrap().iter().find(|row| row["at"] == grant.as_str()).unwrap();
        let is_done = ["own", "some"].contains(&ends);
        assert_eq!(row["state"], if is_done { "revoked" } else { "live" }, "{what}");
        assert_eq!(run.err.contains("opens nothing from now on"), is_done, "{what}: {}", run.err);
        if is_done {
            assert_eq!((run.code, &told["outcome"], &told["at"], &told["still_open_by"]), (0, &json!("done"), &row["revoked_by"], &json!([all])), "{what}: {run:?}");
        } else {
            assert_eq!((run.code, &told["outcome"], &told["at"], &told["still_open_by"], &told["halted"]), (3, &json!("unknown"), &Value::Null, &Value::Null, &json!(ends == "halted")), "{what}: {run:?}");
            assert!(run.err.contains(&format!("{} may be reading {doc} by it still", two.reader.account)), "{what}: {}", run.err);
            assert_eq!(run.err.contains("can be typed again, and does no harm"), ends != "halted", "{what}: {}", run.err);
            assert_eq!(run.err.contains("nor the same line settles anything"), ends == "halted", "{what}: {}", run.err);
            assert!(answer(&typed(told["next"]["command"].as_str().unwrap()))["issued"].is_array());
        }
        let again = two.at_the_door(&line);
        assert_eq!((again.code, &answer(&again)["outcome"]), (0, &json!(if is_done { "unchanged" } else { "done" })), "{what}: {again:?}");
        two.another("privash", &doc)("takes back");
        assert!(!two.reads(&doc), "{what}");
    }
}

/// A HALTED BOARD on which the write was done all the same: what stands is told, and that the
/// line which takes it back waits for the board to be started again.
#[test]
fn a_halted_board_that_shows_the_share_is_told_to_have_halted() {
    let two = Two::new();
    for form in OPENS {
        for asked in [1, 2] {
            let doc = two.draft();
            let line = two.line(form, &doc);
            let (run, writes) = two.meets(&line, move |n, is_write, _| match (is_write, n == asked) {
                (true, true) => Passing::AnsweredAfter(200, poisoned()),
                (true, false) => Passing::Lost,
                _ => Passing::On,
            });
            assert_eq!(writes.len(), asked);
            assert!(run.err.contains("the board has halted: it takes no write until it has been started again, the line that takes the grant back among them"), "{}", run.err);
            two.holds(&format!("{form}, halted at {asked}"), &line, &doc, &run);
        }
    }
}

/// NO CONNECTION FOR EITHER REQUEST is told as that, and ends 4: nothing was sent.
#[test]
fn where_no_connection_stood_nothing_was_sent() {
    for form in ["share", "privash", "revoke"] {
        let two = Two::new();
        let doc = two.draft();
        let line = if form == "revoke" { vec!["share".to_string(), "--revoke".into(), two.opens("share", &doc)] } else { two.line(form, &doc) };
        // The last request ahead of the write is found by a run that is refused there.
        let (ahead, seen) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let counted = Arc::clone(&ahead);
        two.meets(&line, move |n, _, _| {
            if n == 0 {
                counted.fetch_add(1, Ordering::SeqCst);
                return Passing::On;
            }
            busy()
        });
        let (last, before) = (ahead.load(Ordering::SeqCst), two.records());
        let (run, writes) = two.meets(&line, move |_, _, _| if seen.fetch_add(1, Ordering::SeqCst) + 1 == last { Passing::Last } else { Passing::On });
        assert!(run.code == 4 && run.out.is_empty() && writes.is_empty() && run.err.contains("nothing was sent"), "{form}: {run:?}");
        assert!(!run.err.contains("not known"), "{form}: {}", run.err);
        assert_eq!(two.records(), before);
    }
}

/// A BOARD THAT IS CLAIMED WHILE THE COMMAND IS AT WORK (PUB-3057): it reads as nobody's up to
/// the write, which goes unsigned, and the board refuses it. Nothing is sent again but a lost
/// one, nothing is written, and the same line then works: a revoke at once, a share after a
/// yes to its new statement.
#[test]
fn a_claim_meanwhile_ends_it_with_nothing_written() {
    let two = Two::new();
    for form in ["share", "privash", "revoke"] {
        for is_lost in [false, true] {
            let doc = two.draft();
            let health = json!({"auth": {"claimant": null, "local_trust": false, "origins": [two.stand.at], "signed_origins": [two.stand.at]}, "log_position": 9}).to_string();
            let claimed = Arc::new(AtomicUsize::new(0));
            let under = || {
                let (health, claimed) = (health.clone(), Arc::clone(&claimed));
                two.stand.under(move |line, body| {
                    if op_of(body) == "make_link" {
                        return if claimed.fetch_add(1, Ordering::SeqCst) == 0 && is_lost { Passing::Lost } else { Passing::On };
                    }
                    let is_nobodys = claimed.load(Ordering::SeqCst) == 0;
                    if is_nobodys && line.starts_with("GET /health") {
                        return Passing::Answered(200, health.clone());
                    }
                    if is_nobodys && op_of(body) == "retrieve_v" && String::from_utf8_lossy(body).contains(HEAD_MEMBER_1) {
                        return Passing::Answered(200, json!({"resp": "delivery", "as_of": 9, "items": []}).to_string());
                    }
                    Passing::On
                });
            };
            let grant = if form == "revoke" { Some(two.opens("share", &doc)) } else { None };
            under();
            let line = match &grant {
                Some(grant) => vec!["share".to_string(), "--revoke".into(), grant.clone()],
                None => two.line(form, &doc),
            };
            let before = two.records();
            let run = two.at_the_door(&line);
            let (what, told) = (format!("{form}, lost {is_lost}"), answer(&run));
            assert_eq!(claimed.load(Ordering::SeqCst), 1 + usize::from(is_lost), "{what}: {run:?}");
            assert_eq!((run.code, &told["outcome"], &told["claimed_meanwhile"], &told["next"]), (3, &json!("refused"), &json!(true), &Value::Null), "{what}: {run:?}");
            assert!(run.err.contains("nothing was written: the board was claimed while this was at work"), "{what}: {}", run.err);
            assert_eq!(two.records(), before, "{what}");
            two.stand.under(|_, _| Passing::On);
            let again = two.at_the_door(&line);
            if grant.is_some() {
                assert_eq!((again.code, &answer(&again)["outcome"]), (0, &json!("done")), "{what}: {again:?}");
                continue;
            }
            assert_eq!((again.code, &answer(&again)["outcome"]), (3, &json!("restated")), "{what}: {again:?}");
            let line = two.line(form, &doc);
            two.holds(&what, &line, &doc, &two.at_the_door(&line));
        }
    }
}

/// TO BE SURE AT A TERMINAL, where the yes is typed: the line that asked goes once more, and
/// then the revoke, as it was said.
#[test]
fn the_way_to_be_sure_works_by_a_typed_yes_too() {
    let stand = Stand::new();
    let doc = acked_addr(&{
        let (board, token) = stand.past_the_door();
        asked(&board, Some(&token), &json!({"op": "create_new_document", "account": "1.0.1"}))
    })
    .unwrap()
    .to_string();
    for (form, yes) in [(&["--to", "1.0.1.1"][..], "1.0.1.1".to_string()), (&["--privash"], doc.clone())] {
        let line = [&["share", "--doc", &doc], form].concat();
        stand.under(|_, body| if op_of(body) == "make_link" { Passing::Lost } else { Passing::On });
        let (code, _, seen) = at_a_terminal(&stand, &line, &format!("{yes}\n"));
        stand.under(|_, _| Passing::On);
        let plain: String = seen.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(code == 3 && plain.contains("type the same line once more"), "{seen}");
        let way = line_in(&plain, "skep share --revoke <grant> ");
        let (code, out, seen) = at_a_terminal(&stand, &line, &format!("{yes}\n"));
        assert_eq!(code, 0, "{seen}");
        let grant = serde_json::from_str::<Value>(&out).unwrap()["at"].as_str().unwrap().to_string();
        assert_eq!(answer(&typed(&way.replace("<grant>", &grant)))["revokes"], grant.as_str());
    }
}

/// EACH REQUEST OF A RUN CUT IN TURN, before the board has it or with its answer lost, by
/// itself and with all behind it: what is said of the reader is so, and the exit says whether
/// something may have been written.
#[test]
fn a_run_cut_at_each_of_its_requests_says_what_is_so() {
    std::thread::scope(|scope| {
        for form in ["share", "privash", "revoke"] {
            for (answered, all) in [(false, false), (false, true), (true, false), (true, true)] {
                scope.spawn(move || {
                    let two = Two::new();
                    for cut in 0.. {
                        assert!(cut < 60, "it never ends");
                        let doc = two.draft();
                        let line = if form == "revoke" { vec!["share".to_string(), "--revoke".into(), two.opens("share", &doc)] } else { two.line(form, &doc) };
                        let (seen, before) = (Arc::new(AtomicUsize::new(0)), two.records());
                        let count = Arc::clone(&seen);
                        let (run, writes) = two.meets(&line, move |_, _, _| match count.fetch_add(1, Ordering::SeqCst) {
                            at if at == cut && answered => Passing::AnswerLost,
                            at if at == cut || (all && at > cut) => Passing::Lost,
                            _ => Passing::On,
                        });
                        let what = format!("{form}, cut at {cut}, answered {answered}, all {all}");
                        let (reads, wrote) = (two.reads(&doc), two.records() > before);
                        assert!(!wrote || [0, 3].contains(&run.code), "{what}: {run:?}");
                        assert!(writes.is_empty() || run.code != 4, "{what}: one may have arrived: {run:?}");
                        let says_open = run.err.contains(" from now on; the grant is ") || run.err.contains("the draft is now privashed");
                        let says_ended = run.err.contains("opens nothing from now on");
                        assert!(!says_open || reads, "{what}: {run:?}");
                        assert!(!says_ended || !reads, "{what}: {run:?}");
                        assert_eq!(run.code == 0, says_open || says_ended, "{what}: {run:?}");
                        if !writes.is_empty() && run.code == 3 {
                            assert_eq!(answer(&run)["outcome"], "unknown", "{what}: {run:?}");
                            assert!(!run.err.contains("othing was written") && !run.err.contains("othing was sent"), "{what}: {run:?}");
                        }
                        if reads {
                            two.another("share", &doc)("takes back");
                        }
                        if seen.load(Ordering::SeqCst) <= cut {
                            assert!(cut > 4 && run.code == 0, "{what}: {run:?}");
                            break;
                        }
                    }
                });
            }
        }
    });
}
