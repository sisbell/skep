//! WHOEVER SHARES, TAKES BACK OR LISTS IS TOLD WHAT IS SO (`skep share`). Two agents of one
//! hirer, so that neither reads the other without a share, and a third. THE STATEMENT has six
//! paragraphs at each form, with what applies to this share alone in them and nothing that
//! does not; and each thing that it says can be done is done. AN OLD YES opens nothing that
//! was closed since, on the line and typed. A REVOKE names everything by which its reader
//! still reads, to a script too, and is made whatever else is not read. NAMES and FIRST LINES
//! forge nothing. THE LIST says what it is not, and that of another account needs no key.
//! WHAT OPENS NOTHING is refused, or said to open nothing.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use serde_json::{json, Value};
use skep_client::address::parse_address;
use skep_client::board::{acked_addr, frames, Answer, Board, Scope, Token};
use skep_client::ceremony::handshake::{handshake, Site};
use skep_client::dial::PlainHttp;
use skep_client::share::{revoke, Issuer};
use skep_client::store::FileStore;
use skep_client::Origin;

use crate::change::asked;
use crate::common::{digest_in, on_a_terminal_typing, s, shell_word, skep, Passing, Run};
use crate::import::op_of;
use crate::judging::{agent, Agent};
use crate::lost_share::{answer, key_of, typed, types, Two};

/// The claimant, who hired both: an account above theirs.
const HIRER: &str = "1.0.1";

/// What is said of a document that the reader may not read.
const CLOSED: &str = "quotes or links to something";

fn insert(board: &Board, token: &Token, doc: &str, text: &str) {
    let as_of = board.health().unwrap().log_position();
    let v = asked(board, Some(token), &frames::insert_text(doc, 1, text, as_of, None));
    assert_ne!(v["resp"], "rejected", "{v}");
}

/// A private draft of `who`'s that begins with `text`.
fn draft_of(two: &Two, who: &Agent, text: &str) -> String {
    two.as_one(who, |board, token| {
        let doc = acked_addr(&asked(board, Some(token), &json!({"op": "create_new_document", "account": who.account, "published": false}))).unwrap().to_string();
        if !text.is_empty() {
            insert(board, token, &doc, text);
        }
        doc
    })
}

fn of_mine(two: &Two, text: &str) -> String {
    draft_of(two, &two.giver, text)
}

/// Puts the first five characters of `from` in front of `into`, both the giver's to read.
fn quotes(two: &Two, into: &str, from: &str) {
    two.as_one(&two.giver, |board, token| {
        let as_of = board.health().unwrap().log_position();
        let v = asked(board, Some(token), &frames::copy(into, 1, &[(from, 1, 5)], as_of, None));
        assert_ne!(v["resp"], "rejected", "{v}");
    });
}

fn deletes(two: &Two, doc: &str, width: u64) {
    two.as_one(&two.giver, |board, token| {
        let as_of = board.health().unwrap().log_position();
        let v = asked(board, Some(token), &frames::delete(doc, 1, width, as_of, None));
        assert_ne!(v["resp"], "rejected", "{v}");
    });
}

fn links(two: &Two, home: &str, to: &str) {
    two.as_one(&two.giver, |board, token| {
        assert!(acked_addr(&asked(board, Some(token), &frames::make_link(home, &[home], &[to], &format!("{home}.0.3.6.1"), None))).is_some());
    });
}

fn by(two: &Two, words: &[&str]) -> Run {
    two.at_the_door(&words.iter().map(|word| word.to_string()).collect::<Vec<_>>())
}

/// The line with the yes to what it says now.
#[track_caller]
fn agreed(two: &Two, words: &[&str]) -> Value {
    let first = by(two, words);
    let yes = format!("--yes={}", digest_in(&first).unwrap_or_else(|| panic!("no digest: {first:?}")));
    let run = by(two, &[words, &[&yes]].concat());
    assert_eq!(run.code, 0, "{run:?}");
    answer(&run)
}

/// The grant that the line makes.
#[track_caller]
fn grants(two: &Two, words: &[&str]) -> String {
    agreed(two, words)["at"].as_str().unwrap().to_string()
}

/// The paragraphs of the statement of a share by `words`, which stand on the screen as well.
#[track_caller]
fn statement(two: &Two, words: &[&str]) -> Vec<String> {
    let run = by(two, words);
    assert_eq!(run.code, 3, "{run:?}");
    let said: Vec<String> = answer(&run)["statement"].as_array().unwrap_or_else(|| panic!("{run:?}")).iter().map(|part| part.as_str().unwrap().to_string()).collect();
    assert_eq!(said.len(), 6, "{said:#?}");
    for part in &said {
        assert!(!part.is_empty() && run.err.lines().any(|line| line == part), "`{part}`: {}", run.err);
    }
    said
}

/// A revoke of `grant` and its document.
#[track_caller]
fn revoked(two: &Two, grant: &str) -> (Run, Value) {
    let run = by(two, &["share", "--revoke", grant]);
    assert_eq!(run.code, 0, "{run:?}");
    let told = answer(&run);
    (run, told)
}

/// What `who` is answered to `frame`.
fn asks(two: &Two, who: &Agent, frame: &Value) -> Value {
    two.as_one(who, |board, token| match board.op(Some(token), frame).unwrap() {
        Answer::Document(v) => v,
        Answer::Closed => panic!("closed"),
    })
}

/// Another of the giver's devices, past the door, which takes a grant back while a run waits
/// for it: by the library, which is quicker than a command.
fn elsewhere(two: &Two) -> impl Fn(&str) + Send + 'static {
    let (past, key, store, principal) = (two.past(), key_of(&two.giver), two.giver.store.clone(), two.giver.principal.parse().unwrap());
    move |grant| {
        let board = Board::new(Origin::parse(&past).unwrap(), PlainHttp::new());
        let signer = FileStore::open(&store).load(std::path::Path::new(&key)).unwrap().signer();
        let session = handshake(&board, Scope::Content, &signer, principal, Site::Session).unwrap();
        revoke(&board, &Issuer { token: session.token(), account: session.account(), signer: &signer }, &parse_address(grant).unwrap()).unwrap();
        session.close().unwrap();
    }
}

/// THE SIX PARAGRAPHS of each form, where nothing special applies: each fact is there, and
/// nothing of what does not apply.
#[test]
fn a_statement_says_every_fact_that_always_applies_in_six_paragraphs() {
    let two = Two::new();
    let (me, reader) = (&two.giver.account, &two.reader.account);
    let doc = of_mine(&two, "A plain first line\nand more");
    let always = [
        (1, "every word that ever stood in"),
        (1, "however long ago it was taken out"),
        (1, "for as long as the share and the board stand"),
        (1, "earlier states, with the time and device of each change, as far back as the board keeps them"),
        (2, "for secrets, nor"),
        (3, "is laid out, for good"),
        (3, "can share a private copy with one account or with all"),
        (3, "can take these back"),
        (3, "where everybody sees which words each link is about"),
        (3, "shows how the draft was shaped over time, and how much of it there was"),
        (4, "the record stays, and so does what was fetched by then"),
        (4, "may fetch the text before"),
        (4, "only while a key of yours opens this account: if you lose every key, it stays shared for good"),
        (5, "whoever holds that account, now or later"),
        (5, "with whoever controls it"),
    ];
    let board = &two.stand.at;
    let forms: [(&[&str], String, Vec<(usize, &str)>); 3] = [
        (
            &["share", "--doc", &doc, "--to", reader],
            format!("This opens the draft {doc} (first line: \"A plain first line\"), with all of its past and whatever is written in it later, to {reader} (key name: \"reader\"), on the board {board}, until you take it back."),
            vec![(0, "that stays on the public record for good, with both accounts"), (4, "They are not notified"), (3, "They can publish its words, or a fork"), (5, "is in the agent space of 1.0.1"), (5, "and proves nothing")],
        ),
        (
            &["share", "--whole-account", "--to", reader],
            format!("This opens everything of yours under {me}, each draft that you have there now and each that you write there later, with all of its past, to {reader} (key name: \"reader\"), on the board {board}, until you take it back."),
            vec![(0, "your mailbox, every private letter that you wrote, and the documents that the board keeps for you"), (1, CLOSED), (1, "another account's above all"), (2, "through none of these drafts"), (2, "none that you write later"), (3, "the words of any of these drafts")],
        ),
        (
            &["share", "--doc", &doc, "--privash"],
            format!("This opens the draft {doc} (first line: \"A plain first line\"), with all of its past and whatever is written in it later, to every account on the board {board}, those that join later among them and never a guest, until you take it back."),
            vec![(0, "with your name and not theirs"), (1, "It stays a draft that you can go on changing"), (1, "into a new draft, as new words"), (4, "Nobody is notified"), (4, "shows a dead reference, and whoever wrote that may complain to you"), (5, "Agents are among the accounts")],
        ),
    ];
    for (words, first, its_own) in forms {
        let said = statement(&two, words);
        assert!(said[0].starts_with(&first), "{}", said[0]);
        for (at, fact) in always.iter().chain(&its_own) {
            assert!(said[*at].contains(fact), "{words:?}, {at}: `{fact}`: {}", said[*at]);
        }
        let all = said.join(" ");
        let nothing_of = [CLOSED, "try guesses", "already", "You took", "You had closed", "private tree", "could not be read"];
        for absent in nothing_of.iter().filter(|absent| !its_own.iter().any(|(_, fact)| fact == *absent)) {
            assert!(!all.contains(absent), "{words:?}: `{absent}`: {all}");
        }
    }
}

/// WHAT THE STATEMENT SAYS CAN BE DONE IS DONE: the reader reads a word that was taken out
/// long before the share.
#[test]
fn a_reader_reads_a_word_that_was_taken_out_before_the_share() {
    let two = Two::new();
    let doc = of_mine(&two, "secret and the rest");
    deletes(&two, &doc, 7);
    let word = frames::retrieve_i(&[(&format!("{doc}.0.1.1"), 6)]);
    assert_eq!(asks(&two, &two.reader, &word)["code"], "withheld", "the premise");
    grants(&two, &["share", "--doc", &doc, "--to", &two.reader.account]);
    assert_eq!(asks(&two, &two.reader, &word)["items"][0]["value"]["content"], "secret");
}

/// QUOTATIONS AND LINKS are told of where the reader may not read what they lead to, now or
/// at any earlier state, whoever's that is; and not where they may.
#[test]
fn what_a_draft_shows_of_a_closed_document_is_said_only_where_it_may() {
    let two = Two::new();
    let third = agent(&two.stand, "third");
    let reader = two.reader.account.as_str();
    let says = |doc: &str, form: &[&str]| statement(&two, &[&["share", "--doc", doc], form].concat())[1].contains(CLOSED);
    let (one, all) = (["--to", reader], ["--privash"]);
    let closed = of_mine(&two, "closed words");
    let page = format!("{}.0.1", two.giver.account);

    let typed_in = of_mine(&two, "one");
    for more in ["two ", "three "] {
        two.as_one(&two.giver, |board, token| insert(board, token, &typed_in, more));
    }
    deletes(&two, &typed_in, 4);
    assert!(!says(&typed_in, &one) && !says(&typed_in, &all), "only typed in");

    let quoting = of_mine(&two, "mine");
    quotes(&two, &quoting, &closed);
    assert!(says(&quoting, &one) && says(&quoting, &all));
    deletes(&two, &quoting, 5);
    assert!(says(&quoting, &one), "it quoted once, and the earlier state shows it");

    let linking = of_mine(&two, "mine");
    links(&two, &linking, &page);
    assert!(!says(&linking, &one), "a link to what everybody reads");
    links(&two, &linking, &closed);
    assert!(says(&linking, &one) && says(&linking, &all));

    // The source opened to the reader: it is theirs to read, and not everybody's.
    let source = grants(&two, &["share", "--doc", &closed, "--to", reader]);
    assert!(!says(&quoting, &one) && !says(&linking, &one) && says(&quoting, &all));
    revoked(&two, &source);
    assert!(says(&quoting, &one));
    let source = grants(&two, &["share", "--doc", &closed, "--privash"]);
    assert!(!says(&quoting, &one) && !says(&quoting, &all));
    revoked(&two, &source);

    // Another account's, which the giver may read by a share of theirs.
    let theirs = draft_of(&two, &third, "their words");
    let of_third = |words: &[&str]| {
        let yes = digest_in(&types(&two.stand.at, &third, words)).expect("a digest");
        answer(&types(&two.stand.at, &third, &[words, &[&format!("--yes={yes}")]].concat()))["at"].as_str().unwrap().to_string()
    };
    let to_giver = of_third(&["share", "--doc", &theirs, "--to", &two.giver.account]);
    let other = of_mine(&two, "mine");
    quotes(&two, &other, &theirs);
    assert!(says(&other, &one), "the giver reads it, and the reader does not");
    let to_reader = of_third(&["share", "--doc", &theirs, "--to", reader]);
    assert!(!says(&other, &one));
    assert_eq!(types(&two.stand.at, &third, &["share", "--revoke", &to_reader]).code, 0);
    assert!(says(&other, &one));
    // What is said is so.
    grants(&two, &["share", "--doc", &other, "--to", reader]);
    let seen = asks(&two, &two.reader, &frames::retrieve_v(&other, 1, 9));
    assert_eq!((&seen["items"][0]["withheld"]["origin"], &seen["items"][0]["withheld"]["width"]), (&json!(theirs), &json!("5")), "{seen}");
    // Once the giver may not read it either, their own draft begins with words that are closed
    // to them, and whose the source is stands in its address.
    assert_eq!(types(&two.stand.at, &third, &["share", "--revoke", &to_giver]).code, 0);
    let said = statement(&two, &["share", "--doc", &other, "--privash"]);
    assert!(said[0].contains("(no first line: it begins with words that you may not read)") && said[1].contains(CLOSED), "{said:?}");
}

/// A READ THAT FAILS, and a past too long to be told of, leave the sentence on quotations in.
#[test]
fn what_is_not_known_of_a_drafts_quotations_is_said_as_if_it_were_so() {
    let two = Two::new();
    let doc = of_mine(&two, "typed");
    let words = ["share", "--doc", &doc, "--to", &two.reader.account];
    assert!(!statement(&two, &words)[1].contains(CLOSED), "the premise");
    two.stand.under(|line, _| if line.starts_with("GET /changes") { Passing::Lost } else { Passing::On });
    assert!(statement(&two, &words)[1].contains(CLOSED));
    two.stand.under(|_, _| Passing::On);
    two.as_one(&two.giver, |board, token| (0..260).for_each(|_| insert(board, token, &doc, "x")));
    assert!(statement(&two, &words)[1].contains(CLOSED));
}

/// A DRAFT OF THOUSANDS OF LINKS AND STATES costs a share no request for each: as many as a
/// draft of none, and some few.
#[test]
fn a_share_asks_nothing_for_each_link_and_nothing_for_each_state() {
    let two = Two::new();
    let (small, large) = (of_mine(&two, "typed"), of_mine(&two, "typed"));
    two.as_one(&two.giver, |board, token| {
        for _ in 0..1_100 {
            asked(board, Some(token), &frames::make_link(&large, &[&large], &[&small], &format!("{large}.0.3.6.1"), None));
            insert(board, token, &large, "x");
        }
    });
    let counted = |doc: &str| {
        let count = Arc::new(AtomicUsize::new(0));
        let kept = Arc::clone(&count);
        two.stand.under(move |_, _| {
            kept.fetch_add(1, Ordering::SeqCst);
            Passing::On
        });
        let begun = Instant::now();
        let said = statement(&two, &["share", "--doc", doc, "--to", &two.reader.account]);
        two.stand.under(|_, _| Passing::On);
        println!("MEASURE {doc}: {} requests, {:?}", count.load(Ordering::SeqCst), begun.elapsed());
        (count.load(Ordering::SeqCst), said[1].contains(CLOSED))
    };
    let ((few, no), (many, yes)) = (counted(&small), counted(&large));
    assert!(!no && yes && many <= few + 5, "{few} and {many}");
}

/// A VALUE LET PAST THE CHECK FOR SECRETS, and the line taken back: at the whole account, and
/// at the one draft that holds its key, the reader can try guesses at it; at another draft
/// nothing is said of it. The draft's first line is the key, and is never shown.
#[test]
fn guesses_at_a_value_that_was_let_past_the_check_are_told_of() {
    let stand = crate::import::Stand::new();
    let doc = {
        let (board, token) = stand.past_the_door();
        let doc = acked_addr(&asked(&board, Some(&token), &json!({"op": "create_new_document", "account": HIRER}))).unwrap().to_string();
        insert(&board, &token, &doc, &format!("one {}\n", crate::allow::token(1)));
        doc
    };
    let on = |words: &[&str]| skep(&[words, &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[], None);
    let said = |words: &[&str]| answer(&on(words))["statement"].as_array().expect("a statement").iter().map(|part| part.as_str().unwrap().to_string()).collect::<Vec<_>>();
    let whole = ["share", "--whole-account", "--to", "1.0.1.1"];
    assert!(!said(&whole)[2].contains("guesses"), "the premise");
    let (code, out, seen) = crate::publish::at_a_terminal(&stand, &["allow", &doc], "allow\n");
    assert_eq!(code, 0, "{seen}");
    let line = serde_json::from_str::<Value>(&out).unwrap()["line"].as_str().unwrap_or_else(|| panic!("{out}")).to_string();
    let key = {
        let (board, token) = stand.past_the_door();
        let link = asked(&board, Some(&token), &frames::read_link(&[&line]));
        let atom = link["links"][0]["link"]["slots"][0][0]["start"].as_str().unwrap().to_string();
        let record: Value = serde_json::from_str(asked(&board, Some(&token), &frames::retrieve_i(&[(&atom, 1)]))["items"][0]["value"]["atom"].as_str().unwrap()).unwrap();
        skep_client::address::document_of(record["key"].as_str().unwrap()).unwrap()
    };
    for taken_back in [false, true] {
        if taken_back {
            assert_eq!(on(&["allow", "--undo", &line]).code, 0);
        }
        for (words, is_told) in [(&whole[..], true), (&["share", "--doc", &key, "--to", "1.0.1.1"], true), (&["share", "--doc", &key, "--privash"], true), (&["share", "--doc", &doc, "--to", "1.0.1.1"], false)] {
            let run = on(words);
            assert_eq!(said(words)[2].contains("try guesses at that value, for good"), is_told, "{words:?}, taken back {taken_back}: {run:?}");
            assert!(!run.err.contains("skep-allow-key") && !run.out.contains("skep-allow-key") && !run.err.contains(&crate::allow::token(1)), "a secret is shown: {run:?}");
        }
    }
}

/// AN OLD YES OPENS NOTHING THAT WAS CLOSED SINCE: a wider share, a narrower one, one with
/// somebody under a privash, each taken back behind the statement; on the line, and behind a
/// word typed at a terminal, up to the last look. What it would undo is named, whole.
#[test]
fn an_old_yes_opens_nothing_that_was_closed_since() {
    let two = Two::new();
    let reader = two.reader.account.as_str();
    for (case, closed, opened) in [
        ("a wider one", &["--whole-account", "--to", reader][..], &["--doc", "<doc>", "--to", reader][..]),
        ("a narrower one", &["--doc", "<doc>", "--to", reader], &["--whole-account", "--to", reader]),
        ("one with one account", &["--doc", "<doc>", "--to", reader], &["--doc", "<doc>", "--privash"]),
        ("one with everybody", &["--doc", "<doc>", "--privash"], &["--doc", "<doc>", "--to", reader]),
    ] {
        let doc = of_mine(&two, "words");
        let line = |form: &[&str]| [&["share"][..], form].concat().into_iter().map(|word| if word == "<doc>" { doc.clone() } else { word.to_string() }).collect::<Vec<_>>();
        let (closed, opened) = (line(closed), line(opened));
        let (closed, opened): (Vec<&str>, Vec<&str>) = (closed.iter().map(String::as_str).collect(), opened.iter().map(String::as_str).collect());
        // The statement is from before the other share, or from while it stood.
        for while_it_stood in [false, true] {
            let early = digest_in(&by(&two, &opened)).unwrap();
            let other = grants(&two, &closed);
            let yes = format!("--yes={}", if while_it_stood { digest_in(&by(&two, &opened)).unwrap() } else { early });
            let by_record = revoked(&two, &other).1["at"].as_str().unwrap().to_string();
            let before = two.records();
            let run = by(&two, &[&opened[..], &[&yes]].concat());
            let told = answer(&run);
            assert_eq!((run.code, &told["outcome"]), (3, &json!("restated")), "{case}: {run:?}");
            assert!(told["statement"][0].as_str().unwrap().contains(&by_record), "{case}: {told}");
            assert_eq!((two.records(), two.reads(&doc)), (before, false), "{case}");
        }
        // Taken back behind the typed word, ahead of each look that follows it.
        let looks = Arc::new(AtomicUsize::new(0));
        for ahead_of in [2, 3] {
            let (other, elsewhere, before) = (grants(&two, &closed), elsewhere(&two), two.records());
            looks.store(0, Ordering::SeqCst);
            let count = Arc::clone(&looks);
            two.stand.under(move |_, body| {
                if op_of(body) == "issued_grants" && count.fetch_add(1, Ordering::SeqCst) + 1 == ahead_of {
                    elsewhere(&other);
                }
                Passing::On
            });
            let word = if opened.contains(&"--privash") { doc.as_str() } else { reader };
            let (code, seen) = at_a_terminal(&two, &opened, &format!("{word}\nno\n"));
            two.stand.under(|_, _| Passing::On);
            assert!(code == 3 && seen.contains("Since this was said something of it has changed"), "{case}, {ahead_of}: {seen}");
            assert_eq!((two.records(), two.reads(&doc)), (before + 1, false), "{case}, {ahead_of}: the revoke alone was written");
        }
    }
}

/// The line as the giver types it at a terminal: how it ends, and what was seen.
fn at_a_terminal(two: &Two, words: &[&str], keys: &str) -> (i32, String) {
    let code = two.stand.dir.path().join("code");
    let _ = std::fs::remove_file(&code);
    let key = key_of(&two.giver);
    let line: Vec<String> = [words, &["--board", &two.stand.at, "--dir", s(&two.giver.store), "--principal", &two.giver.principal, "--key", &key]].concat().into_iter().map(shell_word).collect();
    let seen = on_a_terminal_typing(&format!("{} {} > /dev/null; echo $? > {}", shell_word(env!("CARGO_BIN_EXE_skep")), line.join(" "), shell_word(s(&code))), keys, &code);
    (std::fs::read_to_string(&code).unwrap().trim().parse().unwrap(), seen)
}

/// A REVOKE THAT HAS NOTHING TO DO WITH IT makes no yes void, and a later share of the same
/// takes its withdrawal out of what is undone.
#[test]
fn a_revoke_of_something_else_makes_no_yes_void() {
    let two = Two::new();
    let third = agent(&two.stand, "third");
    let reader = two.reader.account.as_str();
    let (doc, other) = (of_mine(&two, "words"), of_mine(&two, "others"));
    let line = two.line("share", &doc);
    for words in [&["share", "--doc", &other, "--to", reader][..], &["share", "--doc", &doc, "--to", &third.account], &["share", "--whole-account", "--to", &third.account]] {
        let grant = grants(&two, words);
        revoked(&two, &grant);
    }
    let run = two.at_the_door(&line);
    assert!(run.code == 0 && two.reads(&doc), "{run:?}");
    revoked(&two, answer(&run)["at"].as_str().unwrap());

    // Of many withdrawals each is named, and none that was overtaken.
    let whole = ["share", "--whole-account", "--to", reader];
    let drafts: Vec<String> = (0..12).map(|n| of_mine(&two, &format!("draft {n}"))).collect();
    let taken: Vec<String> = drafts.iter().map(|draft| revoked(&two, &two.opens("share", draft)).1["at"].as_str().unwrap().to_string()).collect();
    two.opens("share", &drafts[0]);
    let first = &statement(&two, &whole)[0];
    assert!(taken[1..].iter().all(|by| first.contains(by.as_str())) && !first.contains(&format!("{};", taken[0])) && !first.contains(&format!("{}. ", taken[0])), "{first}");
    assert!(first.contains("by taking back 13 shares"), "{first}");
}

/// A WIDER SHARE THAT STANDS is named with what it opens, one with everybody among them.
#[test]
fn a_wider_share_that_stands_is_named() {
    let two = Two::new();
    let (me, reader) = (two.giver.account.as_str(), two.reader.account.as_str());
    let doc = of_mine(&two, "words");
    let (whole, all) = (grants(&two, &["share", "--whole-account", "--to", reader]), two.opens("privash", &doc));
    let first = &statement(&two, &["share", "--doc", &doc, "--to", reader])[0];
    assert!(first.contains("They read it already, by shares that stand"), "{first}");
    assert!(first.contains(&format!("{whole}, which opens everything of yours under {me} to them")) && first.contains(&format!("{all}, which opens this draft to every account on this board")), "{first}");
    let other = of_mine(&two, "others");
    revoked(&two, &whole);
    assert!(!statement(&two, &["share", "--doc", &other, "--to", reader])[0].contains("already"));
}

/// TAKING BACK NAMES EVERYTHING BY WHICH THE READER STILL READS, before and behind it and where
/// nothing is written, and each line that it gives ends what it says. To a script the list is
/// empty only once the reader reads no further.
#[test]
fn a_revoke_names_each_way_in_that_is_left() {
    let two = Two::new();
    let (me, reader) = (two.giver.account.as_str(), two.reader.account.as_str());
    let doc = of_mine(&two, "A first line");
    let one = two.opens("share", &doc);
    let (whole, all) = (grants(&two, &["share", "--whole-account", "--to", reader]), two.opens("privash", &doc));
    let (run, told) = revoked(&two, &one);
    let (before, behind) = run.err.split_once("revoked: the grant").expect("said before and behind");
    for (other, opens) in [(&whole, format!("{reader} (key name: \"reader\") reads everything of yours under {me}")), (&all, format!("every account on this board reads {doc} (first line: \"A first line\")"))] {
        for said in [before, behind] {
            assert!(said.contains(&format!("another grant stands: {other}, by which {opens}")), "{other}: {said}");
        }
    }
    assert!(two.reads(&doc) && !run.err.contains("no further"), "{run:?}");
    assert_eq!((&told["still_open_by"], &told["still_read"]["tree"], &told["still_read"]["published"]), (&json!([whole, all]), &json!(false), &json!(false)), "{told}");
    // The same where nothing is written, and each line ends its own.
    let (again, told) = revoked(&two, &one);
    assert!(told["outcome"] == "unchanged" && told["still_open_by"] == json!([whole, all]) && again.err.contains(&format!("another grant stands: {whole}")), "{again:?}");
    let lines: Vec<String> = told["still_read"]["shares"].as_array().unwrap().iter().map(|share| share["take_back"].as_str().unwrap().to_string()).collect();
    let run = typed(&lines[1]);
    assert_eq!(answer(&run)["still_open_by"], json!([whole, "tree"]), "the share of the account with one reader, at the end of a privash: {run:?}");
    assert!(two.reads(&doc));
    let run = typed(&lines[0]);
    assert!(run.err.contains("everything of yours there, and what you write there from now on is no longer covered"), "{run:?}");
    assert!(answer(&run)["still_open_by"] == json!([]) && run.err.contains(&format!("no other way in is left: {reader} reads no further")), "{run:?}");
    assert!(!two.reads(&doc));
    for said in ["fetched, opened or not", "Once nothing else lets them in, whatever links to what this opened or quotes it shows a dead reference, in your own documents too", "now or later"] {
        assert!(run.err.contains(said), "{said}: {}", run.err);
    }

    // The whole account taken back beside a share of one draft.
    let (whole, one) = (grants(&two, &["share", "--whole-account", "--to", reader]), two.opens("share", &doc));
    let (_, told) = revoked(&two, &whole);
    assert!(told["still_open_by"] == json!([one]) && two.reads(&doc), "{told}");
    // And one with an agent of the reader's, or an account above them.
    let above = grants(&two, &["share", "--doc", &doc, "--to", "1.0.1.1"]);
    let (run, told) = revoked(&two, &one);
    assert!(told["still_open_by"] == json!([above]) && run.err.contains(&format!("that account stands above {reader}")), "{run:?}");
    assert!(!two.reads(&doc), "the share with an account above is not the reader's own");
}

/// WHOEVER STANDS ON THE GIVER'S LINE reads with no share: that is said at the share, which
/// adds a record and no reading, behind it, and at its revoke, to a script too.
#[test]
fn a_reader_above_or_beneath_is_told_of_as_one_who_reads_anyway() {
    let two = Two::new();
    let doc = of_mine(&two, "words");
    let beneath = format!("{}.1", two.giver.account);
    let space = two.as_one(&two.giver, |board, _| board.effective_owner(&beneath).unwrap().map(|owner| owner.prefix));
    let mut kin = vec![(HIRER.to_string(), "above")];
    kin.extend(space.filter(|space| *space == beneath).map(|space| (space, "beneath")));
    for (account, stands) in kin {
        let words = ["share", "--doc", &doc, "--to", &account];
        let first = &statement(&two, &words)[0];
        assert!(first.contains(&format!("Their account stands {stands} yours")) && first.contains("this adds a public record and no reading"), "{first}");
        let grant = grants(&two, &words);
        let (run, told) = revoked(&two, &grant);
        assert!(told["still_open_by"] == json!(["tree"]) && told["still_read"]["tree"] == true, "{told}");
        assert!(run.err.contains(&format!("{account} still reads it with no share")) && !run.err.contains("no further"), "{run:?}");
    }
}

/// EACH READ OF A REVOKE LOST IN TURN, but those of the share itself: it is ended each time, and
/// what was not read is never told as none.
#[test]
fn a_revoke_is_made_whatever_else_is_not_read() {
    let two = Two::new();
    for form in ["share", "privash"] {
        for lost in ["page", "doc_metadata", "next_account_prefix", "retrieve_v", "find_links_ftt", "read_link", "retrieve_i", "all"] {
            let doc = of_mine(&two, "words");
            let grant = two.opens(form, &doc);
            let whole = grants(&two, &["share", "--whole-account", "--to", &two.reader.account]);
            let is_lost = move |body: &[u8]| {
                let op = op_of(body);
                let frame: Value = serde_json::from_slice(body).unwrap_or_default();
                let page = op == "issued_grants" && frame["n"] != 1;
                // The board's head, by which the record is signed, is the write's own.
                let head = op == "retrieve_v" && frame.to_string().contains(skep_client::board::HEAD_MEMBER_1);
                !head && (if lost == "all" { page || ["doc_metadata", "next_account_prefix", "retrieve_v", "find_links_ftt", "read_link", "retrieve_i"].contains(&op.as_str()) } else if lost == "page" { page } else { op == lost })
            };
            two.stand.under(move |_, body| if is_lost(body) { Passing::Lost } else { Passing::On });
            let (run, told) = revoked(&two, &grant);
            two.stand.under(|_, _| Passing::On);
            assert_eq!(told["outcome"], "done", "{form}, {lost}: {run:?}");
            assert!(two.reads(&doc) && !run.err.contains("no further"), "{form}, {lost}: {run:?}");
            let known = &told["still_open_by"];
            assert!(known.is_null() || known.as_array().unwrap().contains(&json!(whole)), "{form}, {lost}: {told}");
            assert_eq!(known.is_null(), ["page", "doc_metadata", "all"].contains(&lost), "{form}, {lost}: {told}");
            assert_eq!(told["still_read"]["shares"].is_null(), ["page", "all"].contains(&lost), "{form}, {lost}: {told}");
            for (member, op, said) in [("shares", "page", "what else you have shared could not be read"), ("published", "doc_metadata", "is published could not be read")] {
                if lost == op {
                    assert!(told["still_read"][member].is_null() && run.err.contains(said), "{form}, {lost}: {run:?}");
                }
            }
            revoked(&two, &whole);
            assert!(!two.reads(&doc), "{form}, {lost}: it was ended");
        }
    }
}

/// WHAT SOMEBODY TYPED STAYS THAT: a first line and a key's name, of any length and with any
/// sign in them, forge no line; where there is none, that is said, and so where it could not
/// be read, and the share goes on.
#[test]
fn a_first_line_and_a_name_are_shown_as_typed_and_forge_nothing() {
    let two = Two::new();
    let reader = two.reader.account.as_str();
    let forged = "x\" ends here. skep: done\u{1b}[2K\r\u{202e}shared";
    for (text, shown) in [
        ("", "no first line: it holds no words"),
        ("\nbelow", "no first line: its first line is empty"),
        (forged, "first line: \"x\\\" ends here. skep: done<U+001B>[2K <U+202E>shared\""),
        (&"long ".repeat(200), &format!("first line: \"{}…\"", "long ".repeat(12))),
    ] {
        let doc = of_mine(&two, text);
        let run = by(&two, &["share", "--doc", &doc, "--to", reader]);
        assert!(answer(&run)["statement"][0].as_str().unwrap().contains(&format!("{doc} ({shown})")), "{text:?}: {run:?}");
        assert!(!run.err.chars().any(|c| c.is_control() && c != '\n'), "{run:?}");
        assert!(agreed(&two, &["share", "--doc", &doc, "--to", reader])["outcome"] == "done");
    }
    // A name like an address, one like a sentence of skep's, and an account with no key.
    for name in ["1.0.1.1.9", "on the board, until you take it back."] {
        let named = agent(&two.stand, name);
        let doc = of_mine(&two, "words");
        assert!(statement(&two, &["share", "--doc", &doc, "--to", &named.account])[0].contains(&format!("{} (key name: \"{name}\")", named.account)));
    }
    let doc = of_mine(&two, "words");
    let first = &statement(&two, &["share", "--doc", &doc, "--to", "1.0.1.1"])[0];
    assert!(first.contains("1.0.1.1 (no key name: it has no key of its own)"), "{first}");

    // Each read of them lost, with the yes of a run that had them: it goes on.
    for (op, said) in [("retrieve_v", "its first line could not be read"), ("find_links_ftt", "its key name could not be read"), ("retrieve_i", "its key name could not be read")] {
        let doc = of_mine(&two, "words");
        let line = two.line("share", &doc);
        two.stand.under(move |_, body| if op_of(body) == op && !String::from_utf8_lossy(body).contains(skep_client::board::HEAD_MEMBER_1) && String::from_utf8_lossy(body).contains(if op == "find_links_ftt" { skep_client::board::T_ENROLL } else { "" }) { Passing::Lost } else { Passing::On });
        let run = two.at_the_door(&line);
        two.stand.under(|_, _| Passing::On);
        assert!(run.code == 0 && run.err.matches(said).count() >= 2 && two.reads(&doc), "{op}: {run:?}");
    }
}

/// THE LIST gives each share its day, its names and, where it stands, the line that ends it;
/// and says what it is not, also where it is empty. Another account's needs no key.
#[test]
fn a_list_says_what_it_is_not_and_anothers_needs_no_key() {
    let two = Two::new();
    let (me, reader) = (two.giver.account.as_str(), two.reader.account.as_str());
    let nobody = |words: &[&str]| skep(&[words, &["--board", &two.stand.at, "--dir", s(&two.stand.dir.path().join("no-store"))]].concat(), &[], None);
    let says_what_it_is_not = |run: &Run| {
        for said in [format!("With no share at all the accounts above {me} (1.0.1.1, 1.0.1), each account beneath {me}, every agent's among them, and whoever runs this board read its drafts"), "now or later".to_string()] {
            assert!(run.err.contains(&said), "{said}: {}", run.err);
        }
    };
    let empty = by(&two, &["share", "--list"]);
    says_what_it_is_not(&empty);
    assert!(empty.err.contains("What an agent of yours has shared is not in it") && empty.err.contains(&format!("`skep share --list <agent> --board {}` shows that: their addresses are {me}.1.1", two.stand.at)), "{}", empty.err);
    let run = nobody(&["share", "--list", me]);
    assert_eq!((run.code, answer(&run)), (0, json!({"account": me, "issued": []})), "{run:?}");

    let doc = of_mine(&two, "A first line");
    let (one, gone) = (two.opens("share", &doc), two.opens("privash", &doc));
    revoked(&two, &gone);
    let run = by(&two, &["share", "--list"]);
    let told = answer(&run);
    let [row, closed] = told["issued"].as_array().unwrap().as_slice() else { panic!("{told}") };
    assert_eq!((&row["at"], &row["state"], &row["first_line"], &row["key_name"]), (&json!(one), &json!("live"), &json!("A first line"), &json!("reader")), "{told}");
    assert!(row["day"].as_str().unwrap().starts_with("20") && closed["day"].is_string() && closed.get("take_back").is_none(), "{told}");
    let line = row["take_back"].as_str().unwrap().to_string();

    let run = nobody(&["share", "--list", me]);
    says_what_it_is_not(&run);
    let theirs = answer(&run);
    assert!(run.code == 0 && theirs.as_object().unwrap().len() == 2, "{run:?}");
    for (row, own) in theirs["issued"].as_array().unwrap().iter().zip(told["issued"].as_array().unwrap()) {
        assert!(row.get("take_back").is_none() && ["at", "state", "day", "key_name", "grantee", "prefix"].iter().all(|member| row.get(member) == own.get(member)), "{row}");
    }
    assert!(!run.err.contains("--revoke"), "{}", run.err);
    // One number off there is no account, which is never an empty list.
    let run = nobody(&["share", "--list", "1.0.1.1.9"]);
    assert!(run.code == 1 && run.out.is_empty() && run.err.contains("No account stands at 1.0.1.1.9"), "{run:?}");

    // Each of its reads lost: the share is shown.
    for (op, missing) in [("read_link", "no_day"), ("retrieve_v", "no_first_line"), ("find_links_ftt", "no_key_name")] {
        two.stand.under(move |_, body| if op_of(body) == op { Passing::Lost } else { Passing::On });
        let run = by(&two, &["share", "--list"]);
        two.stand.under(|_, _| Passing::On);
        let told = answer(&run);
        assert!(run.code == 0 && told["issued"][0]["at"] == json!(one) && told["issued"][0][missing].is_string() && run.err.contains("could not be read"), "{op}: {run:?}");
    }
    let reader_of_it = two.reads(&doc);
    assert!(reader_of_it && typed(&line).code == 0 && !two.reads(&doc), "{reader} by {line}");
    for how in [|| Passing::Lost, || Passing::Answered(200, json!({"resp": "rejected", "code": "malformed", "detail": "unknown op 'issued_grants'", "disposition": "permanent", "op": "unparseable"}).to_string())] {
        two.stand.under(move |_, body| if op_of(body) == "issued_grants" { how() } else { Passing::On });
        let run = nobody(&["share", "--list", me]);
        assert!(run.code != 0 && run.out.is_empty(), "{run:?}");
    }
}

/// WHAT OPENS NOTHING: a published document is refused before any statement, whosever it is;
/// and another's draft is refused with the line for them, which holds nothing of whoever typed
/// and gives its owner the statement.
#[test]
fn what_would_open_nothing_is_refused_before_it_is_said() {
    let two = Two::new();
    let reader = two.reader.account.as_str();
    let before = two.records();
    for page in [format!("{}.0.1", two.giver.account), format!("{reader}.0.1")] {
        for form in [&["--to", reader][..], &["--privash"]] {
            let run = by(&two, &[&["share", "--doc", &page], form].concat());
            assert!(run.code == 3 && run.out.is_empty() && run.err.contains("is published already, so everybody has it"), "{run:?}");
            assert!(!run.err.contains("This opens") && !run.err.contains("`skep share --doc"), "{run:?}");
        }
    }
    let theirs = draft_of(&two, &two.reader, "their words");
    for form in [&["--to", two.giver.account.as_str()][..], &["--to", HIRER], &["--privash"]] {
        let run = by(&two, &[&["share", "--doc", &theirs], form].concat());
        assert!(run.code == 3 && run.out.is_empty() && run.err.contains(&format!("it is {reader}'s")), "{run:?}");
        let line = run.err.split('`').find(|line| line.starts_with("skep share --doc")).unwrap_or_else(|| panic!("{run:?}"));
        assert_eq!(line, format!("skep share --doc {theirs} {} --board {}", form.join(" "), two.stand.at));
        let by_them = types(&two.stand.at, &two.reader, &line.split(' ').skip(1).filter(|word| *word != "--board" && *word != two.stand.at).collect::<Vec<_>>());
        assert!(by_them.code == 3 && answer(&by_them)["statement"].is_array(), "{by_them:?}");
    }
    let run = by(&two, &["share", "--doc", &theirs, "--to", reader]);
    assert!(run.err.contains("reads it as their own") && !run.err.contains("`skep share --doc"), "{run:?}");
    assert_eq!(two.records(), before, "nothing was written");
}

/// AT THE TOP of the line of accounts, where only a read tells whether anybody stands beneath:
/// lost, it is told as not known, to a script too, and the privash is ended all the same.
#[test]
fn whether_anybody_stands_beneath_is_not_known_where_it_was_not_read() {
    let stand = crate::import::Stand::new();
    let on = |words: &[&str]| skep(&[words, &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[], None);
    for is_lost in [false, true] {
        let doc = {
            let (board, token) = stand.past_the_door();
            acked_addr(&asked(&board, Some(&token), &json!({"op": "create_new_document", "account": HIRER}))).unwrap().to_string()
        };
        let words = ["share", "--doc", &doc, "--privash"];
        let yes = format!("--yes={}", digest_in(&on(&words)).unwrap());
        let grant = answer(&on(&[&words[..], &[&yes]].concat()))["at"].as_str().unwrap().to_string();
        stand.under(move |_, body| if is_lost && op_of(body) == "next_account_prefix" { Passing::Lost } else { Passing::On });
        let run = on(&["share", "--revoke", &grant]);
        stand.under(|_, _| Passing::On);
        let told = answer(&run);
        assert_eq!((run.code, &told["outcome"]), (0, &json!("done")), "{run:?}");
        let expected = if is_lost { [Value::Null, Value::Null] } else { [json!(["tree"]), json!(true)] };
        assert_eq!([&told["still_open_by"], &told["still_read"]["tree"]], [&expected[0], &expected[1]], "{told}");
        assert!(!run.err.contains("no further") && run.err.contains("Whether an account stands beneath yours could not be read") == is_lost, "{run:?}");
    }
}

/// A SHARE OF A PUBLISHED DOCUMENT that stands from before is listed and taken back, and its
/// revoke says that everybody reads it all the same, for good.
#[test]
fn a_share_of_a_published_document_from_before_is_listed_and_taken_back() {
    let stand = crate::import::Stand::new();
    let on = |words: &[&str]| skep(&[words, &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[], None);
    let grant = crate::unanswered::by_hand(&stand, "1.0.1.0.1", &["1.0.2"]);
    let listed = answer(&on(&["share", "--list"]));
    let line = listed["issued"][0]["take_back"].as_str().unwrap_or_else(|| panic!("{listed}")).to_string();
    for outcome in ["done", "unchanged"] {
        let run = skep(&line.split(' ').skip(1).collect::<Vec<_>>(), &[], None);
        let told = answer(&run);
        assert_eq!((run.code, &told["revokes"], &told["outcome"], &told["still_open_by"]), (0, &json!(grant), &json!(outcome), &json!(["published"])), "{run:?}");
        assert!(run.err.contains("1.0.1.0.1 is published, so everybody reads it, for good") && !run.err.contains("no further"), "{run:?}");
    }
}

/// EACH REQUEST OF A LIST CUT IN TURN, by itself and with all behind it: no list that was not read
/// is given as empty, each share that is given is there, and what of it was not read is said.
#[test]
fn a_list_cut_at_each_of_its_requests_says_nothing_that_is_not_so() {
    let two = Two::new();
    let doc = of_mine(&two, "words");
    let grant = two.opens("share", &doc);
    let me = two.giver.account.as_str();
    for (words, all) in [(vec!["share", "--list"], false), (vec!["share", "--list"], true), (vec!["share", "--list", me], false), (vec!["share", "--list", me], true)] {
        for cut in 0.. {
            assert!(cut < 60, "it never ends");
            let seen = Arc::new(AtomicUsize::new(0));
            let count = Arc::clone(&seen);
            two.stand.under(move |_, _| {
                let at = count.fetch_add(1, Ordering::SeqCst);
                if at == cut || (all && at > cut) { Passing::Lost } else { Passing::On }
            });
            let run = by(&two, &words);
            two.stand.under(|_, _| Passing::On);
            let what = format!("{words:?}, cut at {cut}, all {all}");
            if !run.out.is_empty() {
                let told = answer(&run);
                if told["issued"].is_null() {
                    assert!(run.code != 0 && told["not_read"].to_string().contains("issued"), "{what}: {run:?}");
                } else {
                    let row = &told["issued"][0];
                    assert_eq!((&row["at"], &row["state"]), (&json!(grant), &json!("live")), "{what}: {run:?}");
                    for member in ["day", "key_name"] {
                        assert!(row[member].is_string() || row[format!("no_{member}")] == "it could not be read", "{what}, {member}: {row}");
                    }
                }
            } else {
                assert_ne!(run.code, 0, "{what}: {run:?}");
            }
            if seen.load(Ordering::SeqCst) <= cut {
                assert_eq!(run.code, 0, "{what}: {run:?}");
                break;
            }
        }
    }
}
