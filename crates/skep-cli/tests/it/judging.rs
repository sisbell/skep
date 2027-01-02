//! A WORD ON A CHANGE THAT WAS HANDED IN, by the thirty-sixth command (`skep judge`,
//! SOURCE-CLIENT-1145): EACH OF THE THREE, read back by somebody with no account, corrected
//! and said again; TO WHAT WAS LOOKED AT and to nothing else, on a board that answers
//! otherwise too; NO YES, and one to another statement, by which nobody finds anything new;
//! THE PERSON'S, typed at a terminal under whatever names the account; A SECRET, and A BOARD
//! that keeps no judgment; WHAT COMES BETWEEN the statement and the yes, and at the last
//! write; EACH WRITE STOPPED, with the same line typed again; THE FILE THAT NAMES THE
//! JUDGES, said before the yes; and what `skep seal` heeds of it.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{json, Value};
use skep_client::board::frames::{self, T_ACCEPTED, T_COMMENT, T_DECLINED, T_READ_WITH};
use skep_client::change::judges::{Judges, PersonFile, PATH};
use skep_client::store::FileStore;

use crate::change::{asked, begun, head, later_state, new, publishes};
use crate::common::{on_a_terminal_typing, s, shell_word, skep, skep_in, Passing, Run};
use crate::handing_in::{meets, sealed_at, second_program, Met};
use crate::hire::{agent_keygen, hired};
use crate::import::{a_token, document_of, op_of, typed, Stand};
use crate::sealing::{Made, A};
use crate::showing::{as_a_guest, causes, words_of, Hand};

const SAYS: &str = "It stuck in winter.";

/// An agent of the claimant's, with a key store of its own.
pub struct Agent {
    pub store: PathBuf,
    pub principal: String,
    pub account: String,
}

pub fn agent(stand: &Stand, name: &str) -> Agent {
    let store = stand.dir.path().join(name);
    let (payload, _) = agent_keygen(&store, name);
    let facts = hired(&stand.past_the_door().0, &stand.store, &payload, &stand.dir.path().join(format!("{name}-custody"))).facts;
    Agent { store, principal: facts.principal.to_string(), account: facts.account.to_string() }
}

impl Agent {
    pub fn runs(&self, stand: &Stand, args: &[&str]) -> Run {
        skep(&[args, &["--board", &stand.at, "--dir", s(&self.store), "--principal", &self.principal]].concat(), &[], None)
    }
}

/// A change of the claimant's own project that they handed in, with the digest of a look at
/// it.
struct Bench {
    made: Made,
    seal: String,
    read: String,
}

pub fn look(stand: &Stand, seal: &str) -> Value {
    document_of(&as_a_guest(stand, &[seal, "--json"]))
}

pub fn digest_in(document: &Value) -> String {
    document["digest"].as_str().unwrap_or_else(|| panic!("no digest: {document}")).to_string()
}

impl Bench {
    fn new() -> Bench {
        Bench::on(Stand::new())
    }

    fn on(stand: Stand) -> Bench {
        let made = Made::over(stand);
        made.edit("a.txt", "red", "blue");
        let seal = sealed_at(&made.yes(&made.change, SAYS));
        let read = digest_in(&look(&made.stand, &seal));
        Bench { made, seal, read }
    }

    fn stand(&self) -> &Stand {
        &self.made.stand
    }

    /// The line of a word on the seal, its own options behind.
    fn line<'l>(&'l self, word: &'l str, why: &'l str, more: &[&'l str]) -> Vec<&'l str> {
        [&["judge", &self.seal, word, "-m", why, "--read", &self.read], more].concat()
    }

    /// Has `by` say yes to the statement that the line gives: the run that wrote.
    #[track_caller]
    fn says(&self, by: &Agent, word: &str, why: &str) -> Run {
        let owed = document_of(&by.runs(self.stand(), &self.line(word, why, &["--json"])));
        assert_eq!((&owed["outcome"], &owed["ending"], &owed["next"]), (&json!("refused"), &json!("waits_for_a_yes"), &Value::Null), "{owed}");
        by.runs(self.stand(), &self.line(word, why, &[&format!("--yes={}", digest_in(&owed))]))
    }

    /// The person's own word, typed at a terminal.
    fn typed(&self, word: &str, why: &str, keys: &str) -> (i32, String, String) {
        crate::publish::at_a_terminal(self.stand(), &self.line(word, why, &[]), keys)
    }
}

/// The link that a run which gave a word names on stdout.
#[track_caller]
pub fn judged(run: &Run) -> String {
    assert!(run.code == 0 && run.out.lines().count() == 1, "{run:?}");
    run.out.trim_end().strip_prefix("judged ").unwrap_or_else(|| panic!("{run:?}")).to_string()
}

/// Everything public in the documents of `accounts` as somebody with no account reads it.
fn public(stand: &Stand, accounts: &[&str]) -> BTreeMap<String, String> {
    stand.asked(|board, _| {
        let documents: Vec<String> = accounts.iter().flat_map(|account| std::iter::once(1).chain(64..110).map(move |n| format!("{account}.0.{n}"))).collect();
        let answer = asked(board, None, &frames::doc_metadata(&documents));
        let mut seen = BTreeMap::new();
        for entry in answer["docs"].as_array().unwrap().iter().filter(|entry| entry["published"] == true) {
            let document = entry["doc"].as_str().unwrap();
            let last = entry["head"].as_str().and_then(|head| head.rsplit('.').next()?.parse::<u64>().ok()).unwrap_or(0);
            seen.insert(document.to_string(), String::new());
            for n in 1..=last {
                seen.insert(format!("{document}.{n}"), asked(board, None, &frames::retrieve_v(&format!("{document}.{n}"), 1, 100_000))["items"].to_string());
            }
            let links: Vec<String> = (1..40).map(|k| format!("{document}.0.2.{k}")).collect();
            let found = asked(board, None, &frames::read_link(&links));
            for (link, entry) in links.iter().zip(found["links"].as_array().unwrap()).filter(|(_, entry)| entry["link"].is_object()) {
                seen.insert(link.clone(), entry["link"].to_string());
            }
        }
        seen
    })
}

/// What the answer `document` of `change show` has of `account`: verdict, how it stands and
/// reason, each.
fn said_by(document: &Value, account: &str) -> Vec<(String, String, String)> {
    let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
    let own = document["judged"].as_array().unwrap().iter().find(|said| said["account"] == account);
    own.map(|own| own["judgments"].as_array().unwrap().iter().map(|one| (text(&one["says"]), text(&one["stands"]), text(&one["reason"]))).collect()).unwrap_or_default()
}

fn is(verdict: &str, stands: &str, reason: &str) -> (String, String, String) {
    (verdict.to_string(), stands.to_string(), reason.to_string())
}

/// An agent asks, says no, yes, no, and yes again in the words of the first yes: each is
/// read by somebody with no account with its whole reason, the last one holds, and what was
/// corrected stays with the link of what corrects it. What a word opens with is the form of
/// the design, and one document holds every link. The same line again writes nothing.
#[test]
fn each_word_is_read_by_anybody_and_the_last_one_holds() {
    let bench = Bench::new();
    let (stand, reader) = (bench.stand(), agent(bench.stand(), "reader"));
    let accounts = ["1.0.1", reader.account.as_str()];
    let before = public(stand, &accounts);
    let mut links = Vec::new();
    for (word, says, why) in [("--ask", "asked", "Make it green.\nAnd test it."), ("--decline", "declined", "It loses a word."), ("--accept", "accepted", "It works."), ("--decline", "declined", "It fails after all."), ("--accept", "accepted", "It works.")] {
        let run = bench.says(&reader, word, why);
        let link = judged(&run);
        let now = look(stand, &bench.seal);
        assert_eq!(said_by(&now, &reader.account)[0], is(says, "holds", why), "{now}");
        let own = &now["judged"].as_array().unwrap().iter().find(|said| said["account"] == reader.account.as_str()).unwrap()["judgments"];
        assert_eq!((&own[0]["link"], &own[0]["corrects"]), (&json!(link), &json!(links.last().into_iter().collect::<Vec<_>>())));
        if let Some(last) = links.last() {
            assert_eq!((&own[1]["link"], &own[1]["corrected_by"]), (&json!(last), &json!([link])));
            assert!(as_a_guest(stand, &[&bench.seal]).out.contains(&format!("by the link {last}. What corrects it is {link}.")));
            assert!(run.err.contains(&format!("It corrects an earlier word of yours of this seal, the link {last}")) && run.err.contains(&format!("Your earlier word {last} no longer counts.")), "{}", run.err);
        }
        // It is said on the run that writes too, ahead of the answer.
        let statement = run.err.find("Your word, as it will stand:").unwrap_or_else(|| panic!("{}", run.err));
        assert!(statement < run.err.find("Your word on the seal").unwrap() && run.err.contains("is public now: it "));
        for words in [format!("account:  {}, principal {}, named by --principal on this line", reader.account, reader.principal), "  title".to_string().replace("title", "| Mend the door"), "maker:    1.0.1".to_string(), format!("`skep change show {} ", bench.seal), format!("board:    {}", stand.at), "Nothing takes them back.".to_string(), "does NOT count".to_string()] {
            assert!(run.err.contains(&words), "`{words}`: {}", run.err);
        }
        links.push(link);
        let stood = head(stand);
        let again = reader.runs(stand, &bench.line(word, why, &[]));
        assert!(again.code == 0 && again.out == format!("stands {}\n", links.last().unwrap()) && head(stand) == stood, "{again:?}");
    }
    let news: BTreeMap<String, String> = public(stand, &accounts).into_iter().filter(|(at, what)| before.get(at) != Some(what)).collect();
    let homes: std::collections::BTreeSet<&str> = links.iter().map(|link| link.split(".0.2.").next().unwrap()).collect();
    assert_eq!((homes.len(), news.values().filter(|what| what.contains(T_READ_WITH)).count()), (1, 1), "one document of links: {news:?}");
    let opens: Vec<&String> = news.values().filter(|what| what.contains(r#"\"type\":\"judgment\""#)).collect();
    assert_eq!(opens.len(), 5);
    let statement = format!(r#"{{\"type\":\"judgment\",\"schema\":1,\"says\":\"asked\",\"of\":\"{}\",\"read\":\"{}\",\"by\":\"skep-client "#, bench.seal, bench.read);
    assert_eq!(opens.iter().filter(|what| what.contains(&statement)).count(), 1, "{opens:?}");
    assert_eq!(bench.made.on(&bench.made.change, &["diff"]).code, 0);
}

/// Nothing is said to a digest that another read gave: none, one of zeros, that of an older
/// seal, and two of which one is right, under every account and for each word. No answer
/// gives the right one. A board that shows this line another seal, or another file as it
/// was, gets no word.
#[test]
fn a_word_is_given_to_what_was_looked_at_and_to_nothing_else() {
    let bench = Bench::new();
    let (made, stand, reader) = (&bench.made, bench.stand(), agent(bench.stand(), "reader"));
    let older = bench.read.clone();
    made.edit("a.txt", "grey", "pink");
    let newest = sealed_at(&made.yes(&made.change, SAYS));
    let right = digest_in(&look(stand, &newest));
    let stood = head(stand);
    let nothing = |run: &Run, words: &str| {
        assert!(run.code != 0 && run.err.contains(words) && run.err.contains("skep change show"), "`{words}`: {run:?}");
        assert!(!format!("{}{}", run.out, run.err).contains(&right), "the right digest is given away: {run:?}");
        assert_eq!(head(stand), stood, "{words}");
    };
    let zeros = "0".repeat(64);
    let own = |args: &[&str]| skep(&[args, &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[], None);
    for word in ["--accept", "--decline", "--ask"] {
        for reads in [&[zeros.as_str()][..], &[older.as_str()]] {
            let line = [&["judge", &newest, word, "-m", "x"][..], &reads.iter().flat_map(|read| ["--read", read]).collect::<Vec<_>>()].concat();
            for run in [reader.runs(stand, &line), own(&line), reader.runs(stand, &[&line[..], &["--json"]].concat())] {
                assert_eq!(run.code, 3);
                nothing(&run, "Either that digest is another seal's");
            }
        }
        let run = reader.runs(stand, &["judge", &newest, word, "-m", "x"]);
        assert!(run.code == 2 && run.out.is_empty(), "{run:?}");
        nothing(&run, "--read=<digest> is required");
    }
    // The right one beside a wrong one is on the line itself, and in no answer.
    let two = reader.runs(stand, &["judge", &newest, "--accept", "-m", "x", "--read", &right, "--read", &zeros]);
    nothing(&two, "Either that digest is another seal's");
    let short = reader.runs(stand, &["judge", &newest, "--accept", "-m", "x", "--read", &right[..63]]);
    assert_eq!(short.code, 2, "{short:?}");

    // The page's address is refused with the newest seal's, and so is what is no seal.
    let page = newest.rsplit_once('.').unwrap().0;
    let run = reader.runs(stand, &["judge", page, "--accept", "-m", "x", "--read", &right]);
    assert!(run.code == 3 && run.err.contains(&format!("Its newest is {newest}: `skep change show {newest} ")), "{run:?}");
    for (at, words) in [(made.project.as_str(), "An issue is judged by no build yet"), (made.change.as_str(), "no seal stands at"), ("1.0.1.0.9999", "no seal stands at")] {
        let run = reader.runs(stand, &["judge", at, "--accept", "-m", "x", "--read", &right]);
        assert!(run.code == 3 && run.err.contains(words) && run.err.contains("Nothing was written."), "{run:?}");
    }

    for (from, to) in [("one red door", "one RED door"), (r#"\"executable\":false"#, r#"\"executable\":true "#), (r#"\"schema\":2"#, r#"\"schema\":7"#)] {
        let (board, _) = stand.past_the_door();
        stand.under(move |_, body| {
            if op_of(body) != "retrieve_v" {
                return Passing::On;
            }
            let skep_client::board::Answer::Document(answer) = board.op(None, &serde_json::from_slice(body).unwrap()).unwrap() else { panic!("closed") };
            let answer = answer.to_string();
            if answer.contains(from) { Passing::Answered(200, answer.replace(from, to)) } else { Passing::On }
        });
        let run = reader.runs(stand, &["judge", &newest, "--accept", "-m", "x", "--read", &right]);
        stand.under(|_, _| Passing::On);
        assert!(run.code == 3 && run.err.contains("Nothing was written.") && !run.err.contains(&right), "{from}: {run:?}");
        assert_eq!(head(stand), stood, "{from}");
    }
}

/// With no yes, a no, a bare one, one to another word or reason, the other digest in its
/// place, or with a word of the same account that came between: nobody finds anything new.
#[test]
fn nothing_is_public_without_a_yes_to_that_very_word() {
    let bench = Bench::new();
    let (stand, reader) = (bench.stand(), agent(bench.stand(), "reader"));
    let accounts = [reader.account.as_str()];
    let before = public(stand, &accounts);
    let owed = reader.runs(stand, &bench.line("--accept", "It works.", &[]));
    let digest = digest_in(&document_of(&reader.runs(stand, &bench.line("--accept", "It works.", &["--json"]))));
    assert!(owed.code == 3 && owed.out.contains("Your word, as it will stand:") && owed.err.contains(&format!("`--yes={digest}`, on the same line, beside the same `--read`")), "{owed:?}");
    for words in ["public for good", "A later word of yours can correct it, and takes nothing away", "0 comments stand on it", "too large to land was not worked out", "does not tell of issues", "That is no word that there is none.", "You have none yet, so one is made first", "No yes lands the change by itself.", "It is not the one for `--read`"] {
        assert!(owed.out.contains(words), "`{words}`: {}", owed.out);
    }
    let yes = format!("--yes={digest}");
    let nothing = |run: &Run, code: i32, words: &str| {
        assert!(run.code == code && run.err.contains(words), "`{words}`: {run:?}");
        assert_eq!(public(stand, &accounts), before, "{words}");
    };
    nothing(&reader.runs(stand, &bench.line("--decline", "It works.", &[&yes])), 3, "is that of another statement");
    nothing(&reader.runs(stand, &bench.line("--accept", "It works well.", &[&yes])), 3, "is that of another statement");
    nothing(&reader.runs(stand, &bench.line("--accept", "It works.", &[&format!("--yes={}", bench.read)])), 3, "is the digest of a look, which belongs behind `--read`");
    nothing(&reader.runs(stand, &["judge", &bench.seal, "--accept", "-m", "It works.", &format!("--read={digest}"), &yes]), 3, "or it is the one of `--yes`");
    let restated = document_of(&reader.runs(stand, &bench.line("--accept", "Other.", &[&yes, "--json"])));
    assert_eq!((&restated["outcome"], &restated["next"]), (&json!("restated"), &Value::Null), "{restated}");
    for (line, words) in [
        (vec!["judge", &bench.seal, "--accept", "--read", &bench.read], "a reason is required"),
        (bench.line("--accept", "  ", &[]), "the reason is empty"),
        (bench.line("--accept", "a\u{1b}[2J", &[]), "holds a control"),
        (bench.line("--accept", "x", &["--ask"]), "more were given"),
        (vec!["judge", &bench.seal, "-m", "x", "--read", &bench.read], "none was given"),
        (bench.line("--accept", "x", &["--yes"]), "needs its value joined to it"),
        (bench.line("--accept", "x", &["--yes=ab"]), "It is another one than that of --read"),
        (vec!["judge", "--accept", "-m", "x"], "<seal> is required"),
    ] {
        let run = reader.runs(stand, &[&line[..], &["--json"]].concat());
        assert!(run.out.is_empty(), "a wrong line has no document: {run:?}");
        nothing(&run, 2, words);
    }
    let long = "x".repeat(16 * 1024 + 1);
    nothing(&reader.runs(stand, &bench.line("--accept", &long, &[])), 2, "the most that whoever reads the change is shown");

    // A word of the same account that came between, by hand.
    let why = words_of(stand, &bench.made.project, "a.txt", 1, 7);
    let hand = Hand::of(stand, &reader.store, reader.principal.parse().unwrap(), &reader.account);
    let no = hand.says(&why, &[&bench.seal], T_DECLINED);
    let run = reader.runs(stand, &bench.line("--accept", "It works.", &[&yes]));
    assert!(run.code == 3 && run.out.contains(&format!("It corrects an earlier word of yours of this seal, the link {no}")), "{run:?}");
    assert_eq!(said_by(&look(stand, &bench.seal), &reader.account), [is("declined", "holds", "one red")]);
}

/// Two boards with the same addresses. The statement names the board on the run that acts
/// too, ahead of the word, and a yes that was given at the one is none at the other. In the
/// project's folder the board is the folder's, and a variable that names another is told.
#[test]
fn a_yes_is_to_a_word_on_the_board_that_the_statement_names() {
    let here = Stand::of_its_own();
    let there = here.another();
    let (here, there) = (Bench::on(here), Bench::on(there));
    assert_eq!(here.seal, there.seal, "the premise: the same address on both");
    let (ours, theirs) = (agent(here.stand(), "reader"), agent(there.stand(), "reader"));
    assert_eq!(ours.account, theirs.account, "the premise: the same account on both");
    let digest_at = |bench: &Bench, by: &Agent| digest_in(&document_of(&by.runs(bench.stand(), &bench.line("--accept", "It works.", &["--json"]))));
    let yes = format!("--yes={}", digest_at(&here, &ours));
    let stood = head(there.stand());
    let elsewhere = theirs.runs(there.stand(), &there.line("--accept", "It works.", &[&yes]));
    assert!(elsewhere.code == 3 && elsewhere.err.contains("is that of another statement") && elsewhere.out.contains(&format!("  board:    {}\n", there.stand().at)), "{elsewhere:?}");
    assert_eq!(head(there.stand()), stood, "nothing was written there");
    let given = ours.runs(here.stand(), &here.line("--accept", "It works.", &[&yes]));
    judged(&given);
    assert!(given.err.contains(&format!("  board:    {}\n", here.stand().at)) && given.err.contains("It is not said yet."), "{given:?}");

    let line = here.line("--decline", "x", &["--dir", s(&here.stand().store)]);
    let in_the_folder = skep_in(&here.made.folder, &line, &[("SKEP_BOARD", &there.stand().at)], None);
    assert!(in_the_folder.code == 3 && in_the_folder.err.contains("SKEP_BOARD names another board than this folder does") && in_the_folder.out.contains(&format!("  board:    {}\n", here.stand().at)), "{in_the_folder:?}");
    assert_eq!(head(there.stand()), stood, "nor by the line in the folder");
}

/// Under the account of the person whose project it is the word is typed at a terminal,
/// whatever names that account, and `--yes` stands for nothing. A slip is asked again, `no`
/// ends it, and three slips do not read as a `no`. The line that is given is typed by a
/// person as it stands.
#[test]
fn the_persons_word_is_typed_by_a_person() {
    let bench = Bench::new();
    let stand = bench.stand();
    let stood = head(stand);
    let line = bench.line("--decline", "It's not wanted.\nNo.", &["--board", &stand.at]);
    let dir = s(&stand.store);
    let folder = [&["judge", &bench.seal, "--decline", "-m", "It's not wanted.\nNo.", "--read", &bench.read][..], &["--dir", dir]].concat();
    let runs = [
        ("line", skep(&[&line[..], &["--dir", dir, "--principal", "1"]].concat(), &[], None)),
        ("folder", skep_in(&bench.made.folder, &folder, &[], None)),
        ("variable", skep(&[&line[..], &["--dir", dir]].concat(), &[("SKEP_PRINCIPAL", "1")], None)),
        ("store", skep(&[&line[..], &["--dir", dir]].concat(), &[], None)),
        ("line", skep(&[&line[..], &["--dir", dir, "--principal", "1", &format!("--yes={}", "0".repeat(64))]].concat(), &[], None)),
    ];
    let mut given = Vec::new();
    for (by, run) in &runs {
        assert!(run.code == 3 && run.err.contains("so a person types it, at a terminal") && run.out.contains("  it says no\n"), "{by}: {run:?}");
        assert!(!format!("{}{}", run.out, run.err).contains("--yes=") && !run.out.contains("The digest of this statement"), "{by}: {run:?}");
        given.push(run.err.split('`').find(|line| line.starts_with("skep judge ")).unwrap_or_else(|| panic!("{by}: {run:?}")).to_string());
    }
    let told = document_of(&skep(&[&line[..], &["--dir", dir, "--json", &format!("--yes={}", "0".repeat(64))]].concat(), &[], None));
    assert_eq!((&told["outcome"], &told["ending"], &told["digest"], &told["account_named_by"], &told["for_a_person"]), (&json!("refused"), &json!("waits_for_a_person"), &Value::Null, &json!("store"), &json!(given[3])), "{told}");
    assert_eq!(head(stand), stood);

    for (keys, words) in [("no\n", "no yes was given: no word was given"), ("\n", "no yes was given: no word was given"), ("yes\ndeclin\naccept\n", "was not typed in 3 answers")] {
        let (code, out, seen) = bench.typed("--decline", "It is not wanted.", keys);
        assert!(code == 3 && out.is_empty() && seen.contains(words) && !seen.contains("the typed answer was"), "{seen}");
        assert_eq!(head(stand), stood, "{keys:?}");
    }
    // The line as it was given, in a shell with none of the variables, with a slip first.
    let code_at = stand.dir.path().join("typed-code");
    let skep_at = shell_word(env!("CARGO_BIN_EXE_skep"));
    let command = format!("{skep_at} {}; echo $? > {}", given[2].strip_prefix("skep ").unwrap(), shell_word(s(&code_at)));
    let command = format!("bash -c {}", shell_word(&command));
    let seen = on_a_terminal_typing(&command, "declin\ndecline\n", &code_at);
    assert_eq!(fs::read_to_string(&code_at).unwrap().trim(), "0", "{seen}");
    assert!(seen.contains("That is neither `decline` nor `no`") && seen.contains("This no counts, since you are the person whose project it is"), "{seen}");
    let now = look(stand, &bench.seal);
    assert_eq!((said_by(&now, "1.0.1"), causes(&now)[0]), (vec![is("declined", "holds", "It's not wanted.\nNo.")], "declined"));
    // It stands already: nothing is asked, with no terminal too.
    let again = skep(&[&line[..], &["--dir", dir]].concat(), &[], None);
    assert!(again.code == 0 && again.out.starts_with("stands "), "{again:?}");
}

/// A made-up key in the reason stops each of the three words, told by its kind and place;
/// and so does a board that does not say itself that it keeps the word.
#[test]
fn a_secret_and_a_board_that_keeps_nothing_stop_each_word() {
    let bench = Bench::new();
    let (stand, reader, token) = (bench.stand(), agent(bench.stand(), "reader"), a_token());
    let stood = head(stand);
    let why = format!("It works.\nBy {token}");
    for word in ["--accept", "--decline", "--ask"] {
        for run in [reader.runs(stand, &bench.line(word, &why, &[])), reader.runs(stand, &bench.line(word, &why, &["--json"])), skep(&[&bench.line(word, &why, &[])[..], &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[], None)] {
            let said = format!("{}{}", run.out, run.err);
            assert!(run.code == 3 && said.contains("the reason, line 2: a token of GitHub's") && !said.contains(&token[6..20]), "{run:?}");
        }
        let ty = format!("1.1.0.1.0.1.0.3.63.8.{}", match word { "--accept" => 1, "--decline" => 2, _ => 3 });
        let answers = [
            (200, json!({"kept_in_public": false, "type": ty})),
            (200, json!({"kept_in_public": true, "type": "1.1.0.1.0.1.0.3.5"})),
            (200, json!({"kept_in_public": "true", "type": ty})),
            (200, json!([])),
            (404, json!({"error": "no_such_endpoint"})),
        ];
        for (status, answer) in answers {
            let given = answer.to_string();
            stand.under(move |line, _| if line.contains("/kept") { Passing::Answered(status, given.clone()) } else { Passing::On });
            let run = reader.runs(stand, &bench.line(word, "It works.", &[]));
            assert!(run.code == 3 && run.out.is_empty() && run.err.contains("does not say that it keeps such a word for good") && run.err.contains("Nothing was written."), "{answer}: {run:?}");
        }
        stand.under(|line, _| if line.contains("/kept") { Passing::Lost } else { Passing::On });
        let run = reader.runs(stand, &bench.line(word, "It works.", &["--json"]));
        assert_eq!((run.code, &document_of(&run)["outcome"], &document_of(&run)["next"]["same"]), (4, &json!("stopped"), &json!(true)), "{run:?}");
        stand.under(|_, _| Passing::On);
    }
    assert_eq!(head(stand), stood);
}

/// A newer seal that comes between the statement and the word that is typed is met by the
/// look ahead of the first write; one that comes with the last write is told behind it. A
/// later state of the project is a cause as well.
#[test]
fn what_comes_between_is_said_before_the_word_or_behind_it() {
    for at_the_last_write in [false, true] {
        let bench = Bench::new();
        let (stand, reader) = (bench.stand(), agent(bench.stand(), "reader"));
        let made = &bench.made;
        made.edit("a.txt", "grey", "pink");
        let owed = document_of(&reader.runs(stand, &bench.line("--decline", "No.", &["--json"])));
        let (second, change, looks) = (second_program(stand), made.change.clone(), AtomicUsize::new(0));
        // A digest is of the board as it is dialed.
        let digest = digest_in(&document_of(&second(&["seal", "-m", SAYS, "--change", &change, "--dry-run", "--json"])));
        stand.under(move |line, body| {
            let now = if at_the_last_write { op_of(body) == "publish" } else { line.contains("/kept") };
            if now && looks.fetch_add(1, Ordering::SeqCst) == 0 {
                let run = second(&["seal", "-m", SAYS, "--change", &change, &format!("--yes={digest}")]);
                assert_eq!(run.code, 0, "{run:?}");
            }
            Passing::On
        });
        let run = reader.runs(stand, &bench.line("--decline", "No.", &[&format!("--yes={}", digest_in(&owed)), "--json"]));
        stand.under(|_, _| Passing::On);
        let (told, page) = (document_of(&run), bench.seal.rsplit_once('.').unwrap().0);
        let own = said_by(&look(stand, &bench.seal), &reader.account);
        if at_the_last_write {
            assert_eq!((run.code, &told["outcome"], &told["came_meanwhile"]["causes"][0]), (0, &json!("done"), &json!({"is": "newer_seal", "seal": format!("{page}.2")})), "{run:?}");
            assert!(told["said"].to_string().contains("This came meanwhile, and was not in what you said yes to: A newer seal has taken its place") && own.len() == 1, "{told}");
        } else {
            assert_eq!((run.code, &told["outcome"], causes(&told)[0]), (3, &json!("restated"), "newer_seal"), "{run:?}");
            assert!(told["said"].to_string().contains("A NEWER SEAL has taken the place of this one") && own.is_empty(), "{told}");
        }
    }
    let bench = Bench::new();
    let (stand, reader) = (bench.stand(), agent(bench.stand(), "reader"));
    let owed = document_of(&reader.runs(stand, &bench.line("--accept", "Yes.", &["--json"])));
    stand.asked(|board, token| later_state(&stand.store, board, token, &bench.made.project, None));
    let run = reader.runs(stand, &bench.line("--accept", "Yes.", &[&format!("--yes={}", digest_in(&owed))]));
    assert!(run.code == 3 && run.out.contains("The maker, 1.0.1, mends that.") && said_by(&look(stand, &bench.seal), &reader.account).is_empty(), "{run:?}");
}

/// A change that was moved to a later state of its project and handed in anew: a word is of
/// the seal that the line names and of no other, by the digest of that one alone, which
/// `change show` and `export --seal` give alike. The older one can still be judged, and it is
/// said first that a newer one has taken its place. The person's no of it holds over the
/// newer one, moved or not, until a word of theirs on that one corrects it.
#[test]
fn of_a_change_that_was_moved_the_seal_that_is_named_is_judged() {
    let bench = Bench::new();
    let (made, stand, reader) = (&bench.made, bench.stand(), agent(bench.stand(), "reader"));
    judged(&bench.says(&reader, "--accept", "It works."));
    stand.asked(|board, token| later_state(&stand.store, board, token, &made.project, None));
    let left = look(stand, &bench.seal);
    assert!(causes(&left).contains(&"another_state") && left["causes"].to_string().contains("by `skep change update`"), "{left}");
    let moved = made.on(&made.change, &["change", "update"]);
    assert_eq!(moved.code, 0, "{moved:?}");
    let newer = sealed_at(&made.yes(&made.change, SAYS));
    let shown = look(stand, &newer);
    let read = digest_in(&shown);
    assert!(read != bench.read && !causes(&shown).contains(&"another_state") && said_by(&shown, &reader.account).is_empty(), "{shown}");
    let written = document_of(&skep(&["export", "--seal", &newer, s(&stand.dir.path().join("written")), "--board", &stand.at, "--dir", s(&stand.dir.path().join("nobody")), "--json"], &[], None));
    assert_eq!(written["seal"]["digest"], json!(read), "{written}");

    let stood = head(stand);
    for (seal, read, words) in [(&newer, &bench.read, "Either that digest is another seal's"), (&bench.seal, &read, "Either that digest is another seal's"), (&newer.rsplit_once('.').unwrap().0.to_string(), &read, newer.as_str())] {
        let run = reader.runs(stand, &["judge", seal, "--accept", "-m", "x", "--read", read]);
        assert!(run.code == 3 && run.err.contains(words) && run.err.contains("Nothing was written."), "{run:?}");
    }
    let older = reader.runs(stand, &bench.line("--decline", "It fails.", &[]));
    assert!(older.code == 3 && older.out.contains(&format!("A NEWER SEAL has taken the place of this one: {newer}")), "{older:?}");
    assert_eq!(head(stand), stood);

    // The digest that the export gave is that of a look.
    let line = ["judge", &newer, "--accept", "-m", "It works there too.", "--read", written["seal"]["digest"].as_str().unwrap()];
    let owed = document_of(&reader.runs(stand, &[&line[..], &["--json"]].concat()));
    assert_eq!(owed["corrects"], json!([]), "{owed}");
    judged(&reader.runs(stand, &[&line[..], &[&format!("--yes={}", digest_in(&owed))]].concat()));
    assert_eq!(said_by(&look(stand, &newer), &reader.account), [is("accepted", "holds", "It works there too.")]);
    assert_eq!(said_by(&look(stand, &bench.seal), &reader.account), [is("accepted", "holds", "It works.")]);

    let (code, _, seen) = bench.typed("--decline", "Leave the door.", "decline\n");
    assert!(code == 0 && seen.contains("Your no, since the project is yours, holds over that one too."), "{seen}");
    stand.asked(|board, token| later_state(&stand.store, board, token, &made.project, None));
    let moved = made.on(&made.change, &["change", "update"]);
    assert_eq!(moved.code, 0, "{moved:?}");
    let refused = made.on(&made.change, &["seal", "-m", SAYS]);
    assert!(refused.code == 3 && refused.err.contains(&format!("said no to the seal {}", bench.seal)) && refused.err.contains("Nothing was written."), "{refused:?}");
    let (code, _, seen) = crate::publish::at_a_terminal(stand, &["judge", &newer, "--ask", "-m", "Over the newest state.", "--read", &read], "ask\n");
    assert!(code == 0 && seen.contains(&format!("of the earlier seal {}", bench.seal)), "{seen}");
    assert!(sealed_at(&made.yes(&made.change, SAYS)).ends_with(".3"));
}

/// Two sessions of one account at their last write: neither names the other, the answer of
/// the second says so, the no counts, and a later word names both.
#[test]
fn of_two_words_at_one_moment_the_no_counts_until_a_later_one_names_both() {
    let bench = Bench::new();
    let (stand, reader) = (bench.stand(), agent(bench.stand(), "reader"));
    let yes = format!("--yes={}", digest_in(&document_of(&reader.runs(stand, &bench.line("--accept", "Good.", &["--json"])))));
    let straight = crate::common::origin(stand._daemon.port());
    let other: Vec<String> = [&bench.line("--decline", "Bad.", &[])[..], &["--board", &straight, "--dir", s(&reader.store), "--principal", &reader.principal]].concat().into_iter().map(str::to_string).collect();
    let files = FileStore::open(&reader.store);
    let key = files.key_path(&files.device_keys().unwrap().remove(0).fingerprint);
    let gone = AtomicUsize::new(0);
    stand.under(move |_, body| {
        if op_of(body) == "publish" && gone.fetch_add(1, Ordering::SeqCst) == 0 {
            // The statement's digest is of the board as it is dialed, so this one asks anew.
            let words: Vec<&str> = other.iter().map(String::as_str).chain(["--key", s(&key)]).collect();
            let owed = document_of(&skep(&[&words[..], &["--json"]].concat(), &[], None));
            let run = skep(&[&words[..], &[&format!("--yes={}", digest_in(&owed))]].concat(), &[], None);
            assert_eq!(run.code, 0, "{run:?}");
        }
        Passing::On
    });
    let run = reader.runs(stand, &bench.line("--accept", "Good.", &[&yes]));
    stand.under(|_, _| Passing::On);
    judged(&run);
    assert!(run.err.contains("Another word of your own account on this seal came meanwhile, and neither names the other"), "{}", run.err);
    assert_eq!(said_by(&look(stand, &bench.seal), &reader.account), [is("declined", "holds", "Bad."), is("accepted", "beside", "Good.")]);
    let both = bench.says(&reader, "--accept", "Good.");
    assert_eq!(both.err.matches("It corrects an earlier word of yours").count(), 2, "{}", both.err);
    assert_eq!(said_by(&look(stand, &bench.seal), &reader.account)[0], is("accepted", "holds", "Good."));
}

/// Stops a word at its write number `n`, holds the answer to what somebody with no account
/// reads then, and types the same line again: one word, and its reason public once.
fn stopped_at(n: usize, met: Met, corrects: bool) {
    let what = format!("write {n}, {met:?}, corrects {corrects}");
    let bench = Bench::new();
    let (stand, reader) = (bench.stand(), agent(bench.stand(), "reader"));
    if corrects {
        judged(&bench.says(&reader, "--decline", "Not yet."));
    }
    let held = usize::from(corrects);
    let owed = document_of(&reader.runs(stand, &bench.line("--accept", "It works.", &["--json"])));
    let yes = format!("--yes={}", digest_in(&owed));
    let writes = meets(stand, n, met);
    let run = reader.runs(stand, &bench.line("--accept", "It works.", &[&yes, "--json"]));
    stand.under(|_, _| Passing::On);
    if writes.load(Ordering::SeqCst) <= n {
        assert!(run.code == 0, "{what}: there is no such write: {run:?}");
        return;
    }
    let told = document_of(&run);
    let stands = said_by(&look(stand, &bench.seal), &reader.account).first().is_some_and(|own| *own == is("accepted", "holds", "It works."));
    let outcome = told["outcome"].as_str().unwrap();
    match met {
        Met::Refused if n == 0 => assert_eq!((run.code, outcome), (1, "refused"), "{what}: {run:?}"),
        Met::Refused => assert_eq!((run.code, outcome), (3, "stopped"), "{what}: {run:?}"),
        // A write that was found by a look is no loss.
        Met::AnswerLost | Met::HaltedAfter if stands => assert_eq!((run.code, outcome), (0, "done"), "{what}: {run:?}"),
        _ => assert!(outcome == "unknown" || (outcome == "stopped" && !stands), "{what}: {run:?}"),
    }
    assert!(!run.err.contains("Nothing was written") && !told.to_string().contains("Nothing was written") || n == 0, "{what}: {run:?}");
    if !stands {
        assert_eq!(said_by(&look(stand, &bench.seal), &reader.account).len(), held, "{what}");
    }
    // What is public by the stopped run is named.
    let accounts = [reader.account.as_str()];
    for page in public(stand, &accounts).keys().filter(|at| !at.contains(".0.2.") && at.matches('.').count() == reader.account.matches('.').count() + 2 && !at.ends_with(".0.1")) {
        assert!(corrects || told.to_string().contains(page.as_str()) || outcome == "unknown", "{what}: {page} is not named: {run:?}");
    }
    let again = reader.runs(stand, &bench.line("--accept", "It works.", &[&yes]));
    assert!(again.code == 0, "{what}: {again:?}");
    let own = said_by(&look(stand, &bench.seal), &reader.account);
    assert_eq!((own.len(), &own[0]), (held + 1, &is("accepted", "holds", "It works.")), "{what}");
    assert_eq!(public(stand, &accounts).values().filter(|page| page.contains("It works.")).count(), 1, "{what}: the reason is public once");
}

fn at_each(stops: Vec<(usize, Met, bool)>) {
    for some in stops.chunks(4) {
        std::thread::scope(|scope| some.iter().for_each(|&(n, met, corrects)| drop(scope.spawn(move || stopped_at(n, met, corrects)))));
    }
}

/// A first word is six writes: the staging draft and its link, the words, the document of
/// links and its link, and the publication.
#[test]
fn a_word_that_is_cut_off_stands_whole_or_not_at_all() {
    at_each((0..7).map(|n| (n, Met::Lost, false)).collect());
}

#[test]
fn a_word_whose_answers_are_lost_is_found_or_not_known() {
    at_each((0..7).map(|n| (n, Met::AnswerLost, false)).collect());
}

#[test]
fn a_halted_board_refuses_no_word() {
    at_each((0..7).map(|n| (n, Met::Halted, false)).chain((0..7).map(|n| (n, Met::HaltedAfter, false))).collect());
}

#[test]
fn a_write_that_is_refused_behind_another_ends_as_a_stop() {
    at_each((0..7).map(|n| (n, Met::Refused, false)).collect());
}

/// Where the board says that the very words of this run are public already, it has them by
/// the asking whose answer was lost. If the look for the word fails too, that is no refusal.
#[test]
fn a_board_that_has_the_words_already_has_refused_no_word() {
    let bench = Bench::new();
    let (stand, reader) = (bench.stand(), agent(bench.stand(), "reader"));
    let yes = format!("--yes={}", digest_in(&document_of(&reader.runs(stand, &bench.line("--accept", "It works.", &["--json"])))));
    let mut is_out = false;
    stand.under(move |_, body| {
        if is_out {
            return Passing::Lost;
        }
        is_out = op_of(body) == "publish";
        if is_out { Passing::AnsweredAfter(200, json!({"resp": "rejected", "op": "publish", "code": "already_published", "disposition": "permanent"}).to_string()) } else { Passing::On }
    });
    let run = reader.runs(stand, &bench.line("--accept", "It works.", &[&yes, "--json"]));
    stand.under(|_, _| Passing::On);
    let told = document_of(&run);
    assert_eq!((run.code, &told["outcome"], &told["ending"], &told["next"]["same"]), (3, &json!("unknown"), &json!("not_known"), &json!(true)), "{run:?}");
    assert!(!told["said"].to_string().contains("No word of yours is public"), "{told}");
    let again = reader.runs(stand, &bench.line("--accept", "It works.", &[]));
    assert!(again.code == 0 && again.out.starts_with("stands "), "{again:?}");
}

/// One that corrects writes twice.
#[test]
fn a_word_that_corrects_is_stopped_the_same() {
    at_each([Met::Lost, Met::AnswerLost, Met::Halted, Met::HaltedAfter, Met::Refused].into_iter().flat_map(|met| (0..2).map(move |n| (n, met, true))).collect());
}

/// A project of the claimant's with `record` at the judges' path, and a change of it.
fn with_a_record(record: &str) -> (Stand, String, String, PathBuf) {
    let stand = Stand::new();
    let folder = stand.folder("project", &[("a.txt", A.as_bytes()), (PATH, record.as_bytes())]);
    let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
    let change = begun(&new(&stand, &["--hidden", "-m", "Who judges", "--tree", &project]));
    (stand, project, change, folder)
}

/// Before the person says yes to a new record of the judges they read whom it lets judge and
/// what follows, in words; the yes counts, though the change is their own. One that cannot
/// be read is refused by `seal` before it is public, and named as a cause where another
/// program published it.
#[test]
fn whom_a_change_lets_judge_is_said_before_the_yes() {
    let of = |judges: &[&str], files: &[&str], folders: &[&str]| {
        let person_files = files.iter().map(|path| PersonFile { path: path.to_string(), document: "1.0.1.0.99".to_string() }).collect();
        Judges { judges: judges.iter().map(|judge| judge.to_string()).collect(), person_files, person_folders: folders.iter().map(|folder| folder.to_string()).collect(), ..Judges::default() }.text()
    };
    let old = of(&["1.0.1.1.3"], &[], &[]);
    let (stand, project, change, _) = with_a_record(&old);
    let on = |args: &[&str]| skep(&[args, &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[], None);
    let edits = |from: &str, to: &str| {
        let run = on(&["edit-text", PATH, "--change", &change, "--old", from, "--new", to]);
        assert_eq!(run.code, 0, "{run:?}");
    };
    let seals = || on(&["seal", "-m", "Another judges.", "--change", &change, "--dry-run", "--json"]);
    let sealed = || {
        let digest = digest_in(&document_of(&seals()));
        sealed_at(&on(&["seal", "-m", "Another judges.", "--change", &change, &format!("--yes={digest}")]))
    };
    // Broken by one letter.
    edits("\"judges\": [", "\"judgez\": [");
    let stood = head(&stand);
    let refused = document_of(&seals());
    assert_eq!((&refused["is"], &refused["outcome"]), (&json!("record_of_the_judges_not_read"), &json!("refused")), "{refused}");
    assert_eq!(head(&stand), stood);
    edits("\"judgez\": [", "\"judges\": [");

    edits("1.0.1.1.3", "1.0.2");
    let seal = sealed();
    let read = digest_in(&look(&stand, &seal));
    let line = ["judge", &seal, "--accept", "-m", "They judge well.", "--read", &read];
    let shown = on(&line);
    assert_eq!(shown.code, 3);
    for words in [
        "  - BECOMES a judge: 1.0.2 (an account that stands beneath no other)",
        "  - is named as a judge NO MORE: 1.0.1.1.3 (an agent of yours, beneath 1.0.1)",
        "the yes of any ONE of those whom it names can let in, for good, any change that passes the project's own checks, whatever it changes but this file. You are not asked, and you are not told.",
        "not even one on keys",
        "the board itself asks for none. The account that owns the project, 1.0.1 (you yourself), can alter it by an undo, by a redo",
        "A change of this file waits for your yes alone, now and later",
        "This yes counts, also where the change is your own",
    ] {
        assert!(shown.out.contains(words), "`{words}`: {}", shown.out);
    }
    let (code, _, seen) = crate::publish::at_a_terminal(&stand, &line, "accept\n");
    assert_eq!(code, 0, "{seen}");
    assert_eq!(causes(&look(&stand, &seal)), Vec::<&str>::new(), "their yes is there, and no judge is asked");

    // A file and a folder come to wait, and nobody judges.
    edits("[\n    \"1.0.2\"\n  ]", "[]");
    edits("\"person_files\": []", "\"person_files\": [\n    {\"path\": \"a.txt\", \"document\": \"1.0.1.0.99\"}\n  ]");
    edits("\"person_folders\": []", "\"person_folders\": [\n    \"deploy\"\n  ]");
    let next = sealed();
    let read = digest_in(&look(&stand, &next));
    let shown = on(&["judge", &next, "--accept", "-m", "x", "--read", &read]);
    for words in ["It names no judge.", "a file that comes to wait for your own yes: a.txt", "a folder whose every file comes to wait for your own yes, a new one too: deploy/", "Every other file waits for no word of yours"] {
        assert!(shown.out.contains(words), "`{words}`: {}", shown.out);
    }

    // Published by a program that does not look, in a seal that gives no SHA-256, it is a cause,
    // and gets no yes.
    let (board, _) = stand.past_the_door();
    stand.under(move |_, body| {
        if op_of(body) != "retrieve_v" {
            return Passing::On;
        }
        let skep_client::board::Answer::Document(answer) = board.op(None, &serde_json::from_slice(body).unwrap()).unwrap() else { panic!("closed") };
        let answer = answer.to_string();
        if answer.contains("deploy") || answer.contains("sha256_after") { Passing::Answered(200, crate::with_files::in_the_first_form(answer).replace("deploy", "../ple")) } else { Passing::On }
    });
    let broken = look(&stand, &next);
    let run = on(&["judge", &next, "--accept", "-m", "x", "--read", broken["digest"].as_str().unwrap_or_default()]);
    let no = on(&["judge", &next, "--decline", "-m", "x", "--read", broken["digest"].as_str().unwrap_or_default()]);
    stand.under(|_, _| Passing::On);
    if causes(&broken).contains(&"record_of_the_judges_not_read") {
        assert!(run.code == 3 && run.err.contains("cannot be read whole") && run.out.is_empty(), "{run:?}");
        assert!(no.out.contains("no yes to it is taken"), "{no:?}");
    } else {
        panic!("the board's other answer was not met: {broken}");
    }
    assert!(!project.is_empty());
}

/// A project that came in with a list that names files for the person's own yes gets its words
/// all the same, on any change and on one of that list, by an agent and by the person: no
/// landing brought that list, so it does not count. (Where one does, `skep-client`'s tests have
/// the refusal.)
#[test]
fn a_list_that_no_landing_brought_keeps_no_word_from_a_change() {
    let record = Judges { person_folders: vec!["src".to_string()], ..Judges::default() }.text();
    for path in ["a.txt", PATH] {
        let (stand, _, change, _) = with_a_record(&record);
        let on = |args: &[&str]| skep(&[args, &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[], None);
        let (old, new) = if path == PATH { ("\"src\"", "\"lib\"") } else { ("red", "blue") };
        assert_eq!(on(&["edit-text", path, "--change", &change, "--old", old, "--new", new]).code, 0);
        let digest = digest_in(&document_of(&on(&["seal", "-m", SAYS, "--change", &change, "--dry-run", "--json"])));
        let seal = sealed_at(&on(&["seal", "-m", SAYS, "--change", &change, &format!("--yes={digest}")]));
        let read = digest_in(&look(&stand, &seal));
        let reader = agent(&stand, "reader");
        for (word, says) in [("--accept", "accepted"), ("--decline", "declined"), ("--ask", "asked")] {
            let line = ["judge", &seal, word, "-m", "x", "--read", &read];
            let owed = document_of(&reader.runs(&stand, &[&line[..], &["--json"]].concat()));
            assert_eq!(owed["ending"], "waits_for_a_yes", "{owed}");
            judged(&reader.runs(&stand, &[&line[..], &[&format!("--yes={}", digest_in(&owed))]].concat()));
            assert_eq!(said_by(&look(&stand, &seal), &reader.account)[0], is(says, "holds", "x"));
            let owed = document_of(&on(&[&line[..], &["--json"]].concat()));
            assert_eq!(owed["ending"], "waits_for_a_person", "{owed}");
        }
    }
}

/// `seal` heeds the person's no, over a later seal of the same change and in the middle of a
/// run, and says whose it is with the two ways out; their asking lets the change out again
/// with nothing edited, in their words; and an agent's or a stranger's word stops nothing.
/// The person's word on a later seal lifts the no of the earlier one.
#[test]
fn a_seal_heeds_a_word_that_counts_and_no_other() {
    let bench = Bench::new();
    let (made, stand, reader) = (&bench.made, bench.stand(), agent(bench.stand(), "reader"));
    let change = &made.change;
    judged(&bench.says(&reader, "--decline", "Not by me."));
    let theirs = Hand::given_away(stand, &stand.dir.path().join("theirs"));
    let why = words_of(stand, &made.project, "a.txt", 1, 7);
    for ty in [T_DECLINED, T_ACCEPTED, T_DECLINED] {
        theirs.says(&why, &[&bench.seal], ty);
    }
    made.edit("a.txt", "grey", "pink");
    let second = sealed_at(&made.yes(change, SAYS));

    // Their no is of the first seal and holds over the second. It comes in the middle too.
    let dry = document_of(&made.on(change, &["seal", "-m", "Other words.", "--dry-run", "--json"]));
    assert!(dry["no_judge_counts"].as_str().unwrap().contains("the project names no judge") && dry["said"].to_string().contains("Nobody's yes would count as a judge's now") && dry["said"].to_string().contains("When a judge last acted cannot be told, since no judge counts"), "{dry}");
    let (code, _, seen) = bench.typed("--decline", "Leave the door.", "decline\n");
    assert_eq!(code, 0, "{seen}");
    let stood = head(stand);
    for more in [&["--dry-run"][..], &[], &[&format!("--yes={}", digest_in(&dry))]] {
        let run = made.on(change, &[&["seal", "-m", "Other words."], more].concat());
        assert!(run.code == 3 && run.out.is_empty() && run.err.contains(&format!("1.0.1 (the person whose project it is) said no to the seal {}", bench.seal)) && run.err.contains("| Leave the door.") && run.err.contains("Two ways lead out: that you correct it yourself") && run.err.contains("Nothing was written."), "{run:?}");
    }
    assert_eq!(head(stand), stood);
    let newer = look(stand, &second);
    assert_eq!((causes(&newer)[0], &newer["causes"][0]["seal"]), ("declined", &json!(bench.seal)));

    // An asking on the later seal lifts it, and lets the change out with nothing edited.
    let read = digest_in(&newer);
    let line = ["judge", &second, "--ask", "-m", "Say why in the summary.", "--read", &read];
    let (code, _, seen) = crate::publish::at_a_terminal(stand, &line, "ask\n");
    assert!(code == 0 && seen.contains(&format!("of the earlier seal {}", bench.seal)) && seen.contains("This word counts."), "{seen}");
    let old = look(stand, &bench.seal);
    assert_eq!(said_by(&old, "1.0.1"), [is("declined", "corrected", "Leave the door.")], "it is shown all the same: {old}");
    let told = made.on(change, &["seal", "-m", SAYS, "--dry-run"]);
    assert!(told.code == 0 && told.out.contains(&format!("Nothing was edited since the last seal of this change, {second}, and the summary is the same. It goes out again all the same")) && told.out.contains("  | Say why in the summary."), "{told:?}");
    let third = sealed_at(&made.yes(change, SAYS));
    assert!(third.ends_with(".3"), "{third}");
    let stands = made.on(change, &["seal", "-m", SAYS]);
    assert!(stands.code == 0 && stands.out == format!("stands {third}\n"), "the asking stays with the seal before: {stands:?}");

    // A word that this build does not know may be a no.
    let hand = Hand::of(stand, &stand.store, 1, "1.0.1");
    hand.says(&why, &[&third, "1.0.1.0.1"], T_DECLINED);
    made.edit("a.txt", "white", "grey");
    let run = made.on(change, &["seal", "-m", SAYS]);
    assert!(run.code == 3 && run.err.contains("the word of 1.0.1 counts, and what it says") && run.out.is_empty(), "{run:?}");
    let read = digest_in(&look(stand, &third));
    let run = skep(&["judge", &third, "--accept", "-m", "x", "--read", &read, "--board", &stand.at, "--dir", s(&stand.store)], &[], None);
    assert!(run.code == 3 && run.err.contains("cannot be corrected unread") && run.out.is_empty(), "{run:?}");
}

/// An account that both hands changes in and judges keeps one document of links for the
/// project, whichever it did first; no private draft is named, and what else stands in that
/// draft stays in. The words that a stranger is told say what others see of theirs.
#[test]
fn one_account_keeps_its_links_in_one_document_whatever_it_did_first() {
    for judges_first in [false, true] {
        let bench = Bench::new();
        let (stand, scribe) = (bench.stand(), agent(bench.stand(), "scribe"));
        let hands_in = || {
            let change = begun(&scribe.runs(stand, &["change", "new", "--hidden", "-m", "Paint quincunx", "--tree", &bench.made.project]));
            assert_eq!(scribe.runs(stand, &["edit-text", "src/b.txt", "--change", &change, "--old", "beta", "--new", "BETA"]).code, 0);
            let seal = |more: &[&str]| scribe.runs(stand, &[&["seal", "-m", SAYS, "--change", &change], more].concat());
            let digest = digest_in(&document_of(&seal(&["--dry-run", "--json"])));
            (change.clone(), sealed_at(&seal(&[&format!("--yes={digest}")])))
        };
        let judges = || {
            // One that is not handed in stands in the same draft.
            let hidden = begun(&scribe.runs(stand, &["change", "new", "--hidden", "-m", "Hidden zeugma", "--tree", &bench.made.project]));
            judged(&bench.says(&scribe, "--accept", "It works."));
            hidden
        };
        let (own, hidden) = if judges_first { let hidden = judges(); (hands_in(), hidden) } else { let own = hands_in(); (own, judges()) };
        let seen = public(stand, &[&scribe.account]);
        assert_eq!(seen.values().filter(|what| what.contains(T_READ_WITH)).count(), 1, "{judges_first}: {seen:?}");
        for private in ["zeugma".to_string(), format!("\"{hidden}\""), format!("\"{}\"", own.0)] {
            assert!(!seen.values().any(|what| what.contains(&private)), "{judges_first}: {private} is named: {seen:?}");
        }
        // A maker's yes on their own is none of a judge's.
        let read = digest_in(&look(stand, &own.1));
        let run = scribe.runs(stand, &["judge", &own.1, "--accept", "-m", "Mine.", "--read", &read]);
        assert!(run.out.contains("This yes does NOT count: it made the change") && run.out.contains("A maker's yes on their own change is never a judge's yes"), "{run:?}");
    }
    let bench = Bench::new();
    let store = bench.stand().dir.path().join("theirs");
    Hand::given_away(bench.stand(), &store);
    // The account was given to another party, and stands beneath the person's all the same.
    let run = skep(&[&bench.line("--accept", "x", &[])[..], &["--board", &bench.stand().at, "--dir", s(&store), "--principal", "702"]].concat(), &[], None);
    assert!(run.code == 3 && run.out.contains("does NOT count"), "{run:?}");
}

/// Somebody from outside judges a change of a project of another party's: they are told that
/// others see a number alone, and that is what others see.
#[test]
fn a_stranger_is_told_that_others_see_a_number_alone() {
    let stand = Stand::new();
    let store = stand.dir.path().join("theirs");
    Hand::given_away(&stand, &store);
    let by = |args: &[&str]| skep(&[args, &["--board", &stand.at, "--dir", s(&store), "--principal", "702"]].concat(), &[], None);
    let folder = stand.folder("project", &[("a.txt", A.as_bytes())]);
    let line = ["import", s(&folder), "--published"];
    let digest = crate::publish::digest_of(&by(&line));
    let project = crate::publish::project_of(&by(&[&line[..], &[&format!("--yes={digest}")]].concat()));
    let change = begun(&by(&["change", "new", "--hidden", "-m", "Mend\u{202e} the door", "--tree", &project]));
    assert_eq!(by(&["edit-text", "a.txt", "--change", &change, "--old", "red", "--new", "blue"]).code, 0);
    let digest = digest_in(&document_of(&by(&["seal", "-m", SAYS, "--change", &change, "--dry-run", "--json"])));
    let seal = sealed_at(&by(&["seal", "-m", SAYS, "--change", &change, &format!("--yes={digest}")]));
    let outside = agent(&stand, "outside");
    let read = digest_in(&look(&stand, &seal));
    let line = ["judge", &seal, "--decline", "-m", "Buy quincunxes.", "--read", &read];
    let owed = document_of(&outside.runs(&stand, &[&line[..], &["--json"]].concat()));
    assert_eq!((&owed["is_a_stranger"], &owed["counts"]), (&json!(true), &json!(false)), "{owed}");
    // One more comment of a stranger's voids no yes.
    let another = agent(&stand, "another");
    let hand = Hand::of(&stand, &another.store, another.principal.parse().unwrap(), &another.account);
    hand.says(&words_of(&stand, &project, "a.txt", 1, 7), &[&seal], T_COMMENT);
    let run = outside.runs(&stand, &[&line[..], &[&format!("--yes={}", digest_in(&owed))]].concat());
    assert!(run.code == 0 && run.err.contains("1 comment stands on it") && run.err.contains("gives others your word as a number alone") && run.err.contains("So it stops nobody") && !run.err.contains('\u{202e}'), "{run:?}");
    let shown = as_a_guest(&stand, &[&seal]);
    assert!(!shown.out.contains("quincunx") && shown.out.contains("Of strangers 1 judgment"), "{}", shown.out);
    // A line that an answer gives is typed as it stands.
    let line = run.err.split('`').find(|line| line.starts_with("skep change show ")).unwrap();
    assert_eq!(typed(line, stand.dir.path(), &[]).code, 0, "{line}");
}

/// In a project that an agent owns the person is still the one whose agent it is: under
/// their account the word is typed at a terminal and their no counts, and under the agent's,
/// which owns the project and does not count by that, the very same line asks for none.
#[test]
fn in_a_project_that_an_agent_owns_the_person_is_whose_agent_it_is() {
    let stand = Stand::new();
    let owner = agent(&stand, "owner");
    let by = |args: &[&str]| owner.runs(&stand, args);
    let folder = stand.folder("project", &[("a.txt", A.as_bytes())]);
    let line = ["import", s(&folder), "--published"];
    let digest = crate::publish::digest_of(&by(&line));
    let project = crate::publish::project_of(&by(&[&line[..], &[&format!("--yes={digest}")]].concat()));
    let change = begun(&by(&["change", "new", "--hidden", "-m", "Mend the door", "--tree", &project]));
    assert_eq!(by(&["edit-text", "a.txt", "--change", &change, "--old", "red", "--new", "blue"]).code, 0);
    let seals = |summary: &str| {
        let digest = digest_in(&document_of(&by(&["seal", "-m", summary, "--change", &change, "--dry-run", "--json"])));
        by(&["seal", "-m", summary, "--change", &change, &format!("--yes={digest}")])
    };
    let seal = sealed_at(&seals(SAYS));
    let read = digest_in(&look(&stand, &seal));
    let line = ["judge", &seal, "--decline", "-m", "Not in my house.", "--read", &read];
    let own = document_of(&by(&[&line[..], &["--json"]].concat()));
    assert_eq!((&own["ending"], &own["counts"], &own["is"]), (&json!("waits_for_a_yes"), &json!(false), &json!("another")), "{own}");
    let person = skep(&[&line[..], &["--json", "--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[], None);
    let person = document_of(&person);
    assert_eq!((&person["ending"], &person["counts"], &person["digest"]), (&json!("waits_for_a_person"), &json!(true), &Value::Null), "{person}");
    let (code, _, seen) = crate::publish::at_a_terminal(&stand, &line, "decline\n");
    assert_eq!(code, 0, "{seen}");
    let refused = by(&["seal", "-m", "Other words.", "--change", &change]);
    assert!(refused.code == 3 && refused.err.contains("1.0.1 (the person whose project it is) said no") && refused.err.contains("that 1.0.1 corrects it"), "{refused:?}");
}
