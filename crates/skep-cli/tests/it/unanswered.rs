//! WHERE THE BOARD DOES NOT SAY WHAT WAS SHARED, NOTHING IS GUESSED (PUB-2964): the
//! commands that go by it, behind a door that refuses a page, cuts it off, damages it, or
//! answers as a board that is older than the read. A SHARE and a privash write nothing; THE
//! LISTS stand apart, one that was not read named as that; A REVOKE takes its one grant
//! back all the same, and says that the rest is not known; `change new` and a private import
//! stop, and `allow` says that it is not known who reads. And A RECORD WRITTEN BY HAND beside
//! a share of the whole account keeps none of them from naming its reader.

use serde_json::{json, Value};
use skep_address::{validate, Address, Nat, Tumbler};
use skep_client::board::{acked_addr, frames, Board, Token};
use skep_client::sign::{sig_hex, Signer};
use skep_client::store::FileStore;
use skep_identity::{entry_body_make_link, entry_frame, unit_span, DocTerm, EntrySlot, LinkSlots};

use crate::change::{asked, project};
use crate::common::{digest_in, s, skep, Passing, Run};
use crate::import::{op_of, Stand};
use crate::publish::at_a_terminal;

const ACCOUNT: &str = "1.0.1";
const READER: &str = "1.0.1.1";

fn at(stand: &Stand, args: &[&str]) -> Run {
    skep(&[args, &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[], None)
}

#[track_caller]
fn answer(run: &Run) -> Value {
    assert_eq!(run.out.lines().count(), 1, "one document: {run:?}");
    serde_json::from_str(&run.out).unwrap_or_else(|e| panic!("{e}: {run:?}"))
}

fn head(stand: &Stand) -> u64 {
    stand.past_the_door().0.health().unwrap().log_position()
}

fn draft(stand: &Stand) -> String {
    let (board, token) = stand.past_the_door();
    acked_addr(&asked(&board, Some(&token), &json!({"op": "create_new_document", "account": ACCOUNT}))).unwrap().to_string()
}

/// Shares `line`, with the yes to what it says: the grant's address.
fn shares(stand: &Stand, line: &[&str]) -> String {
    let first = at(stand, line);
    let yes = format!("--yes={}", digest_in(&first).unwrap_or_else(|| panic!("{first:?}")));
    answer(&at(stand, &[line, &[&yes]].concat()))["at"].as_str().expect("the grant").to_string()
}

/// Writes a link of the grants class into the claimant's first document as it is given, as
/// whoever holds its key can: its address.
pub fn by_hand(stand: &Stand, from: &str, to: &[&str]) -> String {
    let any = |text: &str| -> Address { validate(Tumbler::new(text.split('.').map(|number| number.parse::<Nat>().unwrap())).unwrap()).unwrap() };
    let (board, token) = stand.past_the_door();
    let signed = |board: &Board, token: &Token| {
        let home = "1.0.1.0.1";
        let (f, t, y) = ([unit_span(&any(from))], to.iter().map(|to| unit_span(&any(to))).collect::<Vec<_>>(), [unit_span(&any(frames::T_GRANT))]);
        let body = entry_body_make_link(LinkSlots { from: EntrySlot(&f), to: EntrySlot(&t), ty: EntrySlot(&y) });
        let store = FileStore::open(&stand.store);
        let key = store.device_keys().unwrap().remove(0);
        let signer = store.load(&store.key_path(&key.fingerprint)).unwrap().signer();
        let alg = Signer::public_key(&signer).alg();
        let bytes = entry_frame(alg, board.board_term().unwrap().unwrap(), &any(ACCOUNT), DocTerm::One(&any(home)), &body);
        let mut frame = frames::make_link(home, &[from], to, frames::T_GRANT, None);
        frame["attest"] = json!({"alg": alg, "sig": sig_hex(&Signer::sign(&signer, &bytes))});
        asked(board, Some(token), &frame)
    };
    acked_addr(&signed(&board, &token)).expect("the record's address").to_string()
}

/// How the door answers a page: each a way not to.
const NOT_ANSWERED: [&str; 5] = ["lost", "answer lost", "refused", "damaged", "older"];

fn not_answered(how: &str) -> Passing {
    let refused = |code: &str, detail: Value, op: &str| Passing::Answered(200, json!({"resp": "rejected", "code": code, "detail": detail, "disposition": "permanent", "op": op}).to_string());
    match how {
        "lost" => Passing::Lost,
        "answer lost" => Passing::AnswerLost,
        "refused" => refused("internal", Value::Null, "issued_grants"),
        "damaged" => Passing::Answered(200, json!({"resp": "issued_grants", "as_of": 9, "rows": [{"at": "1.0.1.0.1.0.2.1", "prefix": "1.0.1.0.64", "state": "stands"}], "next": null, "exhausted": true}).to_string()),
        _ => refused("malformed", json!("unknown op 'issued_grants'"), "unparseable"),
    }
}

/// Whether `body` asks for a page of more than one grant: all reads but a revoke's own.
fn is_a_page(body: &[u8]) -> bool {
    op_of(body) == "issued_grants" && serde_json::from_slice::<Value>(body).unwrap()["n"] != 1
}

#[test]
fn a_share_writes_nothing_and_a_revoke_is_written_where_a_page_is_not_answered() {
    let stand = Stand::new();
    let doc = draft(&stand);
    for how in NOT_ANSWERED {
        let (to_one, to_all) = (shares(&stand, &["share", "--doc", &doc, "--to", READER]), shares(&stand, &["share", "--doc", &doc, "--privash"]));
        let other = draft(&stand);
        stand.under(move |_, body| if is_a_page(body) { not_answered(how) } else { Passing::On });
        let before = head(&stand);
        for form in [&["--to", READER][..], &["--privash"]] {
            let run = at(&stand, &[&["share", "--doc", &other], form].concat());
            assert!([1, 3, 4].contains(&run.code) && run.out.is_empty(), "{how}: {run:?}");
            assert!(!run.err.contains("This opens"), "{how}: refused before it is said what it would do: {}", run.err);
            assert_eq!(run.err.contains("older than this skep"), how == "older", "{}", run.err);
        }
        assert_eq!(head(&stand), before, "{how}: nothing was written");

        for again in [false, true] {
            let run = at(&stand, &["share", "--revoke", &to_one]);
            let told = answer(&run);
            assert_eq!((run.code, &told["outcome"], &told["still_open_by"]), (0, &json!(if again { "unchanged" } else { "done" }), &Value::Null), "{how}: {run:?}");
            assert!(run.err.contains("what else you have shared could not be read") && run.err.contains(&format!("so it is not known whether another grant lets {READER} read {doc}")), "{how}: {}", run.err);
            assert!(!run.err.contains("no further") && !run.err.contains("another grant stands"), "{how}: {}", run.err);
            assert_eq!(run.err.contains(&format!("revoked: the grant {to_one}")), !again, "{how}: {}", run.err);
        }
        // Where the one page that it needs is not answered, it writes nothing.
        let before = head(&stand);
        stand.under(move |_, body| if op_of(body) == "issued_grants" { not_answered(how) } else { Passing::On });
        let run = at(&stand, &["share", "--revoke", &to_all]);
        assert!([1, 3, 4].contains(&run.code) && run.out.is_empty() && !run.err.contains("revoked:"), "{how}: {run:?}");
        assert_eq!(head(&stand), before, "{how}: nothing was written");
        stand.under(|_, _| Passing::On);
        let run = at(&stand, &["share", "--revoke", &to_all]);
        assert_eq!((run.code, &answer(&run)["still_open_by"]), (0, &json!(["tree"])), "accounts stand beneath this one: {run:?}");
    }
}

/// Each of the three lists by itself: what its read asks for is not answered, and the other
/// two are given whole.
#[test]
fn a_list_that_is_not_read_is_named_and_the_others_are_given() {
    let stand = Stand::new();
    let doc = draft(&stand);
    shares(&stand, &["share", "--doc", &doc, "--to", READER]);
    shares(&stand, &["share", "--doc", &doc, "--privash"]);
    let whole = answer(&at(&stand, &["share", "--list"]));
    assert!(whole.get("not_read").is_none() && whole["issued"].as_array().unwrap().len() == 2 && whole["privashed"].as_array().unwrap().len() == 1, "{whole}");
    for (list, op, said) in [("issued", "issued_grants", "the list of what you have shared could not be read"), ("held", "window_ftt", "the list of what is shared with you could not be read"), ("privashed", "universal_grants", "the list of what is open to every account on this board could not be read")] {
        for how in NOT_ANSWERED {
            stand.under(move |_, body| if op_of(body) == op { not_answered(how) } else { Passing::On });
            let run = at(&stand, &["share", "--list"]);
            let told = answer(&run);
            assert!([1, 3, 4].contains(&run.code), "{list}, {how}: {run:?}");
            assert!(run.err.contains(said) && run.err.contains("That is not to say that it is empty"), "{list}, {how}: {}", run.err);
            assert_eq!((&told[list], &told["not_read"][0]["list"], told["not_read"].as_array().unwrap().len()), (&Value::Null, &json!(list), 1), "{list}, {how}: {told}");
            assert!(told["not_read"][0]["why"].as_str().is_some_and(|why| !why.is_empty()), "{told}");
            for other in ["issued", "held", "privashed"].into_iter().filter(|other| *other != list) {
                assert_eq!(told[other], whole[other], "{list}, {how}: {other} is whole");
            }
        }
    }
    // Where none is read there is no list to give.
    stand.under(|_, body| if ["issued_grants", "window_ftt", "universal_grants"].contains(&op_of(body).as_str()) { Passing::Lost } else { Passing::On });
    let run = at(&stand, &["share", "--list"]);
    assert!(run.code == 4 && run.out.is_empty(), "{run:?}");
}

/// What is open to everybody comes in pages, and where one behind the first does not come the
/// prefixes before it are given, never as all there are: the count says so, `not_whole` names
/// the list, where it breaks off and why, and the exit is that of a list that was not read
/// (PUB-1299). Where the first does not come the list is one that was not read. The other two
/// are given whole in either case, and what came is given also where neither of them was read.
/// The address where it breaks off may be 1 MB long: it is told so that a person can read it.
#[test]
fn a_list_that_breaks_off_gives_what_came_and_never_as_all_there_is() {
    let stand = Stand::new();
    let doc = draft(&stand);
    shares(&stand, &["share", "--doc", &doc, "--to", READER]);
    let whole = answer(&at(&stand, &["share", "--list"]));
    let heavy = format!("1.0.4{}", format!(".{}", "9".repeat(4_096)).repeat(253));
    let row = |prefix: &str| json!({"prefix": prefix, "issuers": ["1.0.3"]});
    let page = |rows: Vec<Value>, next: Option<&str>| json!({"resp": "universal_grants", "as_of": 9, "rows": rows, "next": next, "exhausted": next.is_none()}).to_string();
    for second in ["1.0.3.0.66", &heavy] {
        // Three pages: a row, a row and maybe an address that is none, and the last row.
        let pages = [(Value::Null, page(vec![row("1.0.3.0.65")], Some("1.0.3.0.65"))), (json!("1.0.3.0.65"), page(vec![row("1.0.3.0.66")], Some(second))), (json!(second), page(vec![row("1.0.5")], None))];
        let listed = |fails: Option<(usize, &'static str)>, others: bool| {
            let pages = pages.clone();
            stand.under(move |_, body| match op_of(body).as_str() {
                "universal_grants" => {
                    let cur = serde_json::from_slice::<Value>(body).unwrap()["cur"].clone();
                    let k = pages.iter().position(|(at, _)| *at == cur).expect("a page that was told of");
                    match fails {
                        Some((page, "leads back")) if page == k => Passing::Answered(200, json!({"resp": "universal_grants", "as_of": 9, "rows": [], "next": "1.0.1", "exhausted": false}).to_string()),
                        Some((page, "too long")) if page == k => Passing::Answered(200, " ".repeat(8_454_145)),
                        Some((page, how)) if page == k => not_answered(how),
                        _ => Passing::Answered(200, pages[k].1.clone()),
                    }
                }
                "issued_grants" | "window_ftt" if !others => Passing::Lost,
                _ => Passing::On,
            });
            let run = at(&stand, &["share", "--list"]);
            let told = answer(&run);
            (run, told)
        };
        let prefixes = |told: &Value| told["privashed"].as_array().map(|rows| rows.iter().map(|row| row["prefix"].as_str().unwrap().to_string()).collect::<Vec<_>>());
        let (run, told) = listed(None, true);
        assert_eq!((run.code, prefixes(&told)), (0, Some(["1.0.3.0.65", "1.0.3.0.66", "1.0.5"].map(String::from).to_vec())), "{}", run.err);
        assert!(told.get("not_whole").is_none() && run.err.contains("3 prefixes privashed on this board\n"), "{}", run.err);
        for how in ["lost", "answer lost", "refused", "damaged", "leads back", "too long"] {
            for k in [0, 1, 2] {
                // A page that leads back to an address before the first is none to the first.
                if k == 0 && how == "leads back" {
                    continue;
                }
                let (run, told) = listed(Some((k, how)), true);
                let at = format!("{how} at page {k}");
                assert!([1, 3, 4].contains(&run.code), "{at}: {run:?}");
                assert_eq!((&told["issued"], &told["held"]), (&whole["issued"], &whole["held"]), "{at}");
                if k == 0 {
                    assert_eq!((&told["privashed"], &told["not_read"][0]["list"], told.get("not_whole")), (&Value::Null, &json!("privashed"), None), "{at}");
                    assert!(!run.err.contains("privashed on this board"), "{at}: {}", run.err);
                    continue;
                }
                let came = ["1.0.3.0.65", "1.0.3.0.66"][..k].iter().map(|prefix| prefix.to_string()).collect::<Vec<_>>();
                assert_eq!((prefixes(&told), told.get("not_read")), (Some(came), None), "{at}");
                let not_whole = &told["not_whole"][0];
                assert!(not_whole["list"] == "privashed" && not_whole["past"] == pages[k].0, "{at}");
                assert!(not_whole["why"].as_str().is_some_and(|why| !why.is_empty()), "{at}");
                let counted = format!("{k} prefix{} privashed on this board read, and not all of them", if k == 1 { "" } else { "es" });
                assert!(run.err.contains(&counted) && run.err.contains("is not whole. It breaks off at ") && run.err.contains("past that address nothing is known"), "{at}: {}", run.err);
                assert!(run.err.len() < 5_000, "{at}: what is said can be read: {} bytes", run.err.len());
            }
        }
        // The other two are lost, and only part of this one came.
        let (run, told) = listed(Some((2, "refused")), false);
        assert_eq!((&told["issued"], &told["held"], told["not_read"].as_array().map(Vec::len), prefixes(&told).map(|rows| rows.len())), (&Value::Null, &Value::Null, Some(2), Some(2)), "{}", run.err);
        assert!(run.code == 4 && told["not_whole"][0]["past"] == json!(second));
    }
}

/// A grant that names a number longer than any account's is listed as it stands on the
/// board, with the line that takes it back, and that line does.
#[test]
fn a_grant_to_an_address_past_64_bits_is_listed_with_the_line_that_takes_it_back() {
    let stand = Stand::new();
    let doc = draft(&stand);
    let ours = shares(&stand, &["share", "--doc", &doc, "--to", READER]);
    let long = format!("1.0.{}", "9".repeat(32));
    let hand = by_hand(&stand, &doc, &[&long]);
    let run = at(&stand, &["share", "--list"]);
    let told = answer(&run);
    let issued = told["issued"].as_array().unwrap();
    assert_eq!(issued.iter().map(|row| (&row["at"], &row["grantee"], &row["state"])).collect::<Vec<_>>(), [(&json!(ours), &json!(READER), &json!("live")), (&json!(hand), &json!(long), &json!("live"))]);
    assert!(issued[0]["take_back"].as_str().is_some_and(|line| line.contains(&ours)), "{told}");
    let line = issued[1]["take_back"].as_str().expect("the line").to_string();
    assert!(run.err.contains(&format!("To take it back: `{line}`")), "{}", run.err);
    let typed: Vec<&str> = line.split(' ').skip(1).collect();
    let back = skep(&typed, &[], None);
    assert_eq!((back.code, &answer(&back)["revokes"], &answer(&back)["grantee"]), (0, &json!(hand), &json!(long)), "{back:?}");
    let told = answer(&at(&stand, &["share", "--list"]));
    assert_eq!((&told["issued"][1]["state"], told["issued"][1].get("take_back")), (&json!("revoked"), None));
}

/// A version's address is refused before anything is said of what it would open, with a yes
/// and without, and nothing is written; so is the revoke of each record that is no grant
/// that stands.
#[test]
fn what_would_open_nothing_and_what_is_no_standing_grant_is_refused() {
    let stand = Stand::new();
    let doc = draft(&stand);
    let grant = shares(&stand, &["share", "--doc", &doc, "--to", READER]);
    let twice = by_hand(&stand, &doc, &[READER]);
    let anothers = by_hand(&stand, "1.0.2.0.64", &[READER]);
    let to_two = by_hand(&stand, &doc, &[READER, "1.0.1.2"]);
    let of_a_version = by_hand(&stand, "1.0.1.0.1.1", &[READER]);
    let before = head(&stand);
    for form in [&["--to", READER][..], &["--privash"]] {
        for yes in [&[][..], &["--yes=0000"]] {
            let run = at(&stand, &[&["share", "--doc", "1.0.1.0.1.1"], form, yes].concat());
            assert!(run.code == 3 && run.out.is_empty() && !run.err.contains("This opens"), "{run:?}");
            assert!(run.err.contains("not_a_prefix:1.0.1.0.1.1 is the address of one version") && run.err.contains("name 1.0.1.0.1;"), "{}", run.err);
        }
    }
    for (at_this, code) in [(&twice, "not_standing"), (&anothers, "not_standing"), (&to_two, "not_a_grant"), (&of_a_version, "not_a_grant")] {
        let run = at(&stand, &["share", "--revoke", at_this]);
        assert!(run.code == 3 && run.err.contains(&format!("{code}:")), "{code}: {run:?}");
        // Of one that counts for nothing a script is told what its reader reads by all the same.
        if code == "not_standing" {
            let told = answer(&run);
            assert!(told["outcome"] == "refused" && told["at"].is_null() && told["still_open_by"].as_array().is_some_and(|ways| ways.contains(&json!("tree"))), "{told}");
        } else {
            assert!(run.out.is_empty(), "{run:?}");
        }
        assert!(run.err.contains("nothing was written") && !run.err.contains("its key") && !run.err.contains("names a revocation"), "{}", run.err);
    }
    // Another grant that stands over the same draft is named beside the one that counts for nothing.
    assert!(at(&stand, &["share", "--revoke", &twice]).err.contains(&format!("another grant stands: {grant}")));
    assert_eq!(head(&stand), before, "nothing was written");
}

/// Who holds a share of the whole account is named beside a record that no client can hold,
/// by each command that says who reads; and where it is not answered, none of them goes on
/// as though nobody did.
#[test]
fn who_holds_a_share_of_the_whole_account_is_named_beside_a_bad_record_or_not_known() {
    let (stand, _, project) = project();
    let long = format!("1.0.{}", "9".repeat(32));
    by_hand(&stand, "1.0.1.0.64", &[&long]);
    by_hand(&stand, &format!("1.0.1.0.{}", "9".repeat(32)), &["1.0.2"]);
    by_hand(&stand, ACCOUNT, &["1.0.2"]);
    let begins = |title: &str| at(&stand, &["change", "new", "--hidden", "-m", title, "--tree", &project]);
    let folder = stand.folder("private", &[("a.txt", b"one\n")]);
    let imports = || stand.import(&[s(&folder), "--private", "--dry-run", "--json"]);
    let run = begins("one");
    assert!(run.code == 3 && run.err.contains("the account 1.0.2"), "{run:?}");
    let run = imports();
    assert!(run.out.contains("1.0.2") || run.err.contains("1.0.2"), "{run:?}");
    for how in NOT_ANSWERED {
        stand.under(move |_, body| if op_of(body) == "issued_grants" { not_answered(how) } else { Passing::On });
        let before = head(&stand);
        for (what, run) in [("change new", begins("two")), ("import", imports())] {
            assert!([1, 3, 4].contains(&run.code), "{what}, {how}: {run:?}");
            assert!(!run.err.contains("is to be begun") && !run.err.contains("Nobody") && !run.err.contains("can read it"), "{what}, {how}: {}", run.err);
            assert!(run.out.is_empty() || answer(&run)["readers"].is_null(), "{what}, {how}: no list of readers, and so no empty one: {run:?}");
        }
        assert_eq!(head(&stand), before, "{how}: nothing was written");
    }
}

/// The owner who lets a value pass is told who reads the draft that its key stands in, by a
/// share of the whole account behind a record that no client can hold; and where that is
/// not answered, that it is not known, and never that nobody does.
#[test]
fn an_owner_who_lets_a_value_pass_is_told_who_reads_or_that_it_is_not_known() {
    let stand = Stand::new();
    let doc = draft(&stand);
    let (board, token) = stand.past_the_door();
    let as_of = board.health().unwrap().log_position();
    asked(&board, Some(&token), &json!({"op": "insert", "doc": doc, "at": {"subspace": "1", "ordinal": "1"}, "values": [format!("one {}\n", crate::allow::token(1))], "as_of": as_of}));
    by_hand(&stand, &doc, &[&format!("1.0.{}", "9".repeat(32))]);
    by_hand(&stand, ACCOUNT, &["1.0.2"]);
    let before = head(&stand);
    let (code, _, seen) = at_a_terminal(&stand, &["allow", &doc], "no\n");
    assert!(code == 3 && seen.contains("A grant of yours opens it already to account 1.0.2."), "{seen}");
    for how in NOT_ANSWERED {
        stand.under(move |_, body| if op_of(body) == "issued_grants" { not_answered(how) } else { Passing::On });
        let (code, _, seen) = at_a_terminal(&stand, &["allow", &doc], "no\n");
        assert!(code == 3 && seen.contains("Whom a grant of yours opens it to already is not known: ") && !seen.contains("opens it already to account"), "{how}: {seen}");
    }
    assert_eq!(head(&stand), before, "nothing was written");
}
