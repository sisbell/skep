//! A CHANGE THAT WAS HANDED IN ONCE MORE, AS THE NEXT ONE LOOKS AT IT: WHAT WAS ASKED FOR at an
//! earlier seal, told at the newer one to the judge, the maker, a stranger and a guest, by
//! `skep change show` and by `skep judge`, in a project that names no judge and in one that
//! does (CHANGE-SETS-1238); A YES TO AN EARLIER SEAL, which does not count at the newer one, and
//! by `(you)` which words and which turn are the reader's own; WHAT BECOMES GIT's MESSAGE, said
//! before a yes; WHOSE TURN IT IS after each word, and what the maker's own
//! commands say of it (CHANGE-SETS-1048); WHAT A NEWER SEAL ALTERS, file by file, with what
//! the maker did told apart from what came from the project (CHANGE-SETS-1112), and in the
//! summary, line by line; every
//! other way to compare a seal refused; and A LONG LINE of somebody's words, broken between
//! two of them.

use serde_json::{json, Value};
use skep_client::board::frames::T_ASKED;
use skep_client::change::judges::{Judges, PATH};
use skep_client::tree::read::Reader;

use crate::change::{begun, new, publishes};
use crate::common::{s, skep, Run};
use crate::handing_in::sealed_at;
use crate::import::{document_of, typed, Stand};
use crate::judging::{agent, digest_in, judged, look, Agent};
use crate::landed::{hands_in, lands_on_a_yes};
use crate::landing::Bench;
use crate::sealing::{Made, A};
use crate::showing::{as_a_guest, causes, words_of, Hand};
use crate::updating::{made as at_the_root, Of};

const WHY: &str = "Say in the help that the door sticks.";

/// Has `by` give the word `word` on `seal`, with the reason `why`.
#[track_caller]
fn says(stand: &Stand, by: &Agent, seal: &str, word: &str, why: &str) -> String {
    let read = digest_in(&look(stand, seal));
    let line = ["judge", seal, word, "-m", why, "--read", &read];
    let owed = document_of(&by.runs(stand, &[&line[..], &["--json"]].concat()));
    judged(&by.runs(stand, &[&line[..], &[&format!("--yes={}", digest_in(&owed))]].concat()))
}

/// What `skep judge` states to `by` before a yes to `seal`.
#[track_caller]
fn states(stand: &Stand, by: &Agent, seal: &str) -> (String, Value) {
    let read = digest_in(&look(stand, seal));
    let line = ["judge", seal, "--accept", "-m", "It works.", "--read", &read];
    let run = by.runs(stand, &line);
    assert!(run.code == 3 && run.err.contains("waits for a yes"), "{run:?}");
    (run.out, document_of(&by.runs(stand, &[&line[..], &["--json"]].concat())))
}

/// `skep diff` of a seal against an older one, by somebody with no key.
fn compares(stand: &Stand, newer: &str, older: &str, more: &[&str]) -> Run {
    let nobody = stand.dir.path().join("nobody");
    skep(&[&["diff", newer, "--since", older, "--board", &stand.at, "--dir", s(&nobody)], more].concat(), &[], None)
}

/// The printed line in `text` that opens with `opens`, as it stands between its marks.
#[track_caller]
fn line_in(text: &str, opens: &str) -> String {
    let at = text.find(&format!("`{opens}")).unwrap_or_else(|| panic!("`{opens}`: {text}"));
    text[at + 1..].split('`').next().unwrap().to_string()
}

/// The rows of the file at `path` in a comparison of two seals, its first line ahead.
#[track_caller]
fn of_the_file<'t>(text: &'t str, path: &str) -> Vec<&'t str> {
    let (_, behind) = text.split_once(&format!("\n\n{path}: ")).unwrap_or_else(|| panic!("{path}: {text}"));
    behind.split("\n\n").next().unwrap().lines().collect()
}

/// In a project that names no judge an agent asks for something: it is the maker's turn, and
/// each command in the folder of the change says that the seal was judged. At the next seal
/// whoever looks is told of the asking, with its reason, that it does not count and that the
/// change was edited since. A yes of the same account to the newer seal ends that.
#[test]
fn an_asking_is_told_at_the_next_seal_where_no_judge_counts() {
    let made = Made::new();
    let (stand, change) = (&made.stand, made.change.clone());
    let (reader, other) = (agent(stand, "reader"), agent(stand, "other"));
    made.edit("a.txt", "red", "blue");
    let first = sealed_at(&made.yes(&change, "It stuck."));
    let quiet = made.here(&["diff"]);
    assert!(quiet.code == 0 && !quiet.err.contains("was judged"), "{quiet:?}");
    assert!(made.here(&["export"]).code == 0);

    let link = says(stand, &reader, &first, "--ask", WHY);
    let now = look(stand, &first);
    assert_eq!(now["turn"], json!({"is": "maker", "accounts": ["1.0.1"], "asked_by": [reader.account]}));
    assert_eq!(causes(&now), ["no_judge"], "it keeps nothing out");
    let text = as_a_guest(stand, &[&first]).out;
    assert!(text.contains(&format!("Whose turn it is: that of its maker, 1.0.1: {} asks for another seal, with something altered. That word does not count", reader.account)), "{text}");

    // Where the maker works.
    let heard = format!("The last seal of this change, {first}, was judged: {} asks for another seal, with something altered (that word does not count). The reason, and whose turn it is, are shown by `skep change show {first}", reader.account);
    for args in [&["diff"][..], &["diff", "a.txt"], &["read-lines", "a.txt"], &["export"], &["change", "mend"], &["change", "update"], &["seal", "--dry-run", "-m", "Other words."], &["seal", "-m", "It stuck."], &["edit-text", "src/b.txt", "--old", "beta", "--new", "BETA"]] {
        let run = made.here(args);
        assert!(run.code == 0 && format!("{}{}", run.out, run.err).matches(&heard).count() == 1, "{args:?}: {run:?}");
    }
    let document = document_of(&made.here(&["diff", "--json"]));
    assert_eq!(document["words_on_the_seal"]["words"], json!([{"account": reader.account, "seal": first, "says": "asked", "link": link, "yes_counts": false, "no_counts": false}]), "{document}");
    let shows = line_in(&made.here(&["diff"]).err, "skep change show");
    assert!(typed(&shows, stand.dir.path(), &[]).out.contains(&format!("  | {WHY}\n")), "{shows}");

    let second = sealed_at(&made.yes(&change, "It stuck."));
    assert!(!made.here(&["diff"]).err.contains("was judged"), "nobody has judged the newer one");
    let stranger = Hand::given_away(stand, &stand.dir.path().join("theirs"));
    let by = |store: &std::path::Path, principal: &str| skep(&["change", "show", &second, "--board", &stand.at, "--dir", s(store), "--principal", principal], &[], None).out;
    let of_it = format!(", by the link {link}. That was of an earlier seal, {first}. That word does NOT count, and keeps nothing out: ");
    for (text, you) in [(as_a_guest(stand, &[&second]).out, ""), (reader.runs(stand, &["change", "show", &second]).out, " (you)"), (by(&stand.store, "1"), ""), (by(&stand.dir.path().join("theirs"), "702"), ""), (states(stand, &reader, &second).0, " (you)"), (states(stand, &other, &second).0, "")] {
        let told = format!("  - {}{you} asks for another seal, with something altered, at position ", reader.account);
        for words in [&told, &of_it, &format!("The maker has edited the change since: `skep diff {second} --since {first}"), &format!("\n  | {WHY}\n")] {
            assert!(text.contains(words.as_str()), "`{words}`: {text}");
        }
        assert!(!text.contains("Nobody who has to do with the project or the change"), "{text}");
    }
    assert_eq!(stranger.account, "1.0.1.2");
    let now = look(stand, &second);
    assert_eq!((&now["turn"], now["judged"].as_array().unwrap().len()), (&json!({"is": "person", "accounts": ["1.0.1"]}), 0), "a new seal starts afresh");
    for document in [&now, &states(stand, &other, &second).1] {
        let before = &document["judged_before"][0];
        assert_eq!((&before["account"], &before["seal"], &before["says"], &before["reason"], &before["no_counts"], &before["edited_since"]), (&json!(reader.account), &json!(first), &json!("asked"), &json!(WHY), &json!(false), &json!(true)), "{document}");
    }

    // A third seal of the same words: whoever judged the second is led there, others to the one before.
    says(stand, &other, &first, "--decline", "Not like this.");
    let third = sealed_at(&made.yes(&change, "It stuck in winter."));
    let text = reader.runs(stand, &["change", "show", &third]).out;
    assert!(text.contains(&format!("before:   {second}, ")) && text.contains(&format!("yours:    {first}, the last one that you gave a word on.")), "{text}");
    let between = compares(stand, &third, &second, &[]);
    assert!(between.code == 0 && between.out.contains("no file reads otherwise") && between.out.contains("The summary is another one"), "{between:?}");
    let now = look(stand, &third);
    assert_eq!(now["judged_before"].as_array().unwrap().iter().map(|one| one["says"].as_str().unwrap()).collect::<Vec<_>>(), ["asked", "declined"]);
    says(stand, &reader, &third, "--accept", "It does.");
    let now = look(stand, &third);
    assert_eq!((now["judged_before"].as_array().unwrap().len(), &now["judged_before"][0]["account"], &now["turn"]["is"]), (1, &json!(other.account), &json!("person")), "who has accepted a later one asks for nothing: {now}");
}

/// The turn after each of the three words, where no judge counts: an asking alone is the
/// maker's to heed, and only while it holds.
#[test]
fn whose_turn_it_is_follows_the_last_word_of_an_account() {
    let made = Made::new();
    let (stand, reader) = (&made.stand, agent(&made.stand, "reader"));
    made.edit("a.txt", "red", "blue");
    let seal = sealed_at(&made.yes(&made.change, "It stuck."));
    let turn = || look(stand, &seal)["turn"]["is"].as_str().unwrap().to_string();
    assert_eq!(turn(), "person");
    for (word, whose) in [("--decline", "person"), ("--ask", "maker"), ("--accept", "person"), ("--ask", "maker")] {
        says(stand, &reader, &seal, word, &format!("By {word}."));
        assert_eq!(turn(), whose, "{word}");
        let heard = made.here(&["diff"]).err;
        assert!(heard.contains(&format!("The last seal of this change, {seal}, was judged: {} ", reader.account)), "{word}: {heard}");
    }
}

/// Where the project names a judge whose word counts, their asking keeps the seal out and is
/// the maker's to answer; it is told at the next seal as one that counts, and that it keeps
/// that one out no more. One of an account that the record does not name is told too, and
/// leaves the turn with the judge.
#[test]
fn an_asking_of_a_judge_who_counts_is_told_as_one() {
    let stand = Stand::new();
    let (judge, other) = (agent(&stand, "judge"), agent(&stand, "other"));
    let nobody = Judges { judges: vec!["1.0.1.1.9".to_string()], ..Judges::default() }.text();
    let folder = stand.folder("project", &[("a.txt", A.as_bytes()), (PATH, nobody.as_bytes())]);
    let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
    // The change that names the judge is landed by the board's one commit, composed here.
    let change = begun(&new(&stand, &["--hidden", "-m", "Who judges", "--tree", &project]));
    let (listed, read) = hands_in(&stand, &change, PATH, "1.0.1.1.9", &judge.account);
    lands_on_a_yes(&stand, &project, &listed, &read);
    let made = Made { stand, folder, project, change: String::new() };
    let stand = &made.stand;

    let change = begun(&new(stand, &["--hidden", "-m", "Mend the door", "--tree", &made.project]));
    let made = Made { change: change.clone(), ..made };
    let stand = &made.stand;
    made.edit("a.txt", "red", "blue");
    let first = sealed_at(&made.yes(&change, "It stuck."));
    assert_eq!(look(stand, &first)["turn"], json!({"is": "judge", "accounts": [judge.account]}));
    says(stand, &other, &first, "--ask", "Not by me.");
    let now = look(stand, &first);
    assert_eq!((&now["turn"]["is"], causes(&now)), (&json!("judge"), vec!["no_yes_of_a_judge"]), "{now}");
    says(stand, &judge, &first, "--ask", WHY);
    let now = look(stand, &first);
    assert_eq!((&now["turn"], causes(&now)), (&json!({"is": "maker", "accounts": ["1.0.1"]}), vec!["asked", "no_yes_of_a_judge"]));
    let heard = made.on(&change, &["diff"]).err;
    assert!(heard.contains(&format!("{} asks for another seal, with something altered (that word counts)", judge.account)) && heard.contains(&format!("{} asks for another seal, with something altered (that word does not count)", other.account)), "{heard}");

    made.edit("a.txt", "grey", "pink");
    let second = sealed_at(&made.yes(&change, "It stuck."));
    let now = look(stand, &second);
    assert_eq!((&now["turn"]["is"], causes(&now)), (&json!("judge"), vec!["no_yes_of_a_judge"]));
    let counts: Vec<(&str, bool)> = now["judged_before"].as_array().unwrap().iter().map(|one| (one["account"].as_str().unwrap(), one["no_counts"].as_bool().unwrap())).collect();
    let mut expected = [(judge.account.as_str(), true), (other.account.as_str(), false)];
    expected.sort();
    assert_eq!(counts, expected);
    for text in [as_a_guest(stand, &[&second]).out, states(stand, &other, &second).0] {
        assert!(text.contains(&format!("{} (a judge whom the project names) asks for another seal", judge.account)) && text.contains("That word counts. It was of that seal, and by itself it keeps this one out no more.") && text.contains("That word does NOT count, and keeps nothing out: "), "{text}");
    }
}

/// Of two seals with edits between them each file that was altered stands under its path,
/// with the lines that were put in, taken out and moved since, and none that the older seal
/// had already; one that came into the change, one that was put back and one left alone are
/// told so. The line stands in what `change show` says, and anybody can type it.
#[test]
fn what_a_newer_seal_alters_stands_file_by_file() {
    let made = Made::new();
    let (stand, change) = (&made.stand, made.change.clone());
    made.edit("a.txt", "red", "blue");
    made.edit("src/b.txt", "beta", "BETA");
    let first = sealed_at(&made.yes(&change, "It stuck."));
    made.edit("a.txt", "three green trees\nfour black cats\n", "three green trees\nfour BLACK cats\nand a half\n");
    made.edit("src/c.txt", "second", "SECOND");
    let second = sealed_at(&made.yes(&change, "It stuck."));

    let line = line_in(&as_a_guest(stand, &[&second]).out, "skep diff");
    let run = typed(&line, stand.dir.path(), &[]);
    assert_eq!(run.code, 0, "{run:?}");
    assert!(run.out.starts_with(&format!("seal {second} against the older seal {first} of the same change, ")) && run.out.contains("Both are over one state of the project, so every line that differs is the maker's."), "{}", run.out);
    assert_eq!(of_the_file(&run.out, "a.txt"), ["the maker did 2 lines new, 1 gone, 0 moved", "@@ -2,4 +2,5 @@", " 2\ttwo grey walls", " 3\tthree green trees", "-4\tfour black cats", "+4\tfour BLACK cats", "+5\tand a half", " 6\tfive white clouds"]);
    let came = of_the_file(&run.out, "src/c.txt");
    assert!(came[0] == "the maker did 1 line new, 1 gone, 0 moved" && came[1].starts_with("  The older seal did not change this file.") && came.contains(&"-2\tsecond") && came.contains(&"+2\tSECOND"), "{came:?}");
    assert!(!run.out.contains("\nsrc/b.txt: ") && run.err.contains("these are the same by both seals: src/b.txt."), "{run:?}");
    let same = compares(stand, &second, &first, &["--json"]);
    let document = document_of(&same);
    assert_eq!((&document["outcome"], &document["edited_by_the_maker"], &document["alike"], &document["files"][0]["path"], &document["files"][0]["by_the_maker"]), (&json!("diffed"), &json!(true), &json!(["src/b.txt"]), &json!("a.txt"), &json!({"added": 2, "removed": 1, "moved": 0})), "{document}");
    assert_eq!(document["files"][0]["whose"].as_array().unwrap().len(), document["files"][0]["rows"].as_array().unwrap().len());

    // What is put back is told as the project has it, and a line that was moved as moved.
    made.edit("src/c.txt", "SECOND", "second");
    made.edit("src/b.txt", "alpha\nBETA\ngamma\n", "gamma\nalpha\nBETA\n");
    let third = sealed_at(&made.yes(&change, "It stuck, and squeaked."));
    let run = compares(stand, &third, &second, &[]);
    let back = of_the_file(&run.out, "src/c.txt");
    assert!(back[1].starts_with("  The newer seal does not change this file any more") && back.contains(&"-2\tSECOND") && back.contains(&"+2\tsecond"), "{back:?}");
    assert!(run.out.contains("The summary is another one: `skep change show"), "{}", run.out);
    assert_eq!(compares(stand, &first, &first, &[]).code, 0);
}

/// Of two seals with a move to a later state between them what came from the project is told
/// apart, line by line, from what the maker put in, took out and put back; and a move alone
/// is no edit of the maker's.
#[test]
fn what_came_from_the_project_is_told_apart_from_the_makers() {
    let made = at_the_root();
    let (stand, change) = (&made.stand, made.change.clone());
    made.edit("a.txt", "one red door", "one blue door");
    let first = sealed_at(&made.yes(&change, "It stuck."));
    let reader = agent(stand, "reader");
    says(stand, &reader, &first, "--ask", WHY);
    made.lands("a.txt", A, &[Of::Lines(1, 3), Of::Lines(5, 5), Of::New("six brown mice\n")]);
    assert_eq!(made.update(&change).code, 0);
    let moved = sealed_at(&made.yes(&change, "It stuck."));
    let run = compares(stand, &moved, &first, &[]);
    assert!(run.code == 0 && run.out.contains("Its maker has edited no file of it."), "{run:?}");
    let rows = of_the_file(&run.out, "a.txt");
    assert!(rows[0] == "from the project came 1 line new, 1 gone, 0 moved" && rows.contains(&"p-4\tfour black cats") && rows.contains(&"p+5\tsix brown mice"), "{rows:?}");
    assert_eq!(look(stand, &moved)["judged_before"][0]["edited_since"], json!(false), "a move is no answer to an asking");
    assert!(as_a_guest(stand, &[&moved]).out.contains("The maker has edited no file of the change since."));

    made.edit("a.txt", "two grey walls\n", "two GREY walls\n");
    made.edit("a.txt", "six brown mice", "six brown MICE");
    made.edit("b.txt", "gamma", "GAMMA");
    let third = sealed_at(&made.yes(&change, "It stuck."));
    let run = compares(stand, &third, &first, &[]);
    let rows = of_the_file(&run.out, "a.txt");
    assert_eq!(rows[0], "the maker did 2 lines new, 1 gone, 0 moved; from the project came 0 lines new, 1 gone, 0 moved; of what came from the project the maker took out or wrote over 1 line");
    for row in ["-2\ttwo grey walls", "+2\ttwo GREY walls", "p-4\tfour black cats", "+5\tsix brown MICE", " 1\tone blue door"] {
        assert!(rows.contains(&row), "{row}: {rows:?}");
    }
    assert!(of_the_file(&run.out, "b.txt")[0].starts_with("the maker did 1 line new, 1 gone"), "{}", run.out);
    assert_eq!(look(stand, &third)["judged_before"][0]["edited_since"], json!(true));
}

/// A line that came from the project and that the maker then took out stands in neither seal.
/// It is told all the same, and that the maker has edited the change.
#[test]
fn a_line_of_the_projects_that_the_maker_took_out_is_told() {
    let made = at_the_root();
    let (stand, change) = (&made.stand, made.change.clone());
    made.edit("a.txt", "one red door", "one blue door");
    let first = sealed_at(&made.yes(&change, "It stuck."));
    says(stand, &agent(stand, "reader"), &first, "--ask", WHY);
    made.lands("a.txt", A, &[Of::Lines(1, 5), Of::New("six brown mice\n")]);
    assert_eq!(made.update(&change).code, 0);
    made.edit("a.txt", "six brown mice\n", "");
    let second = sealed_at(&made.yes(&change, "It stuck."));
    let run = compares(stand, &second, &first, &[]);
    let rows = of_the_file(&run.out, "a.txt");
    assert!(run.code == 0 && rows[0] == "of what came from the project the maker took out or wrote over 1 line" && rows[1].contains("stands in neither of the two"), "{run:?}");
    assert!(!run.out.contains("Its maker has edited no file of it."), "{run:?}");
    assert_eq!(look(stand, &second)["judged_before"][0]["edited_since"], json!(true));
    assert!(as_a_guest(stand, &[&second]).out.contains("-6\tsix brown mice"));
}

/// A seal beside anything but an older one of its change gives no rows and ends 3, with a
/// line that works; and a draft is compared as before.
#[test]
fn a_seal_is_compared_with_an_older_one_of_its_change_alone() {
    let made = Made::new();
    let (stand, change) = (&made.stand, made.change.clone());
    made.edit("a.txt", "red", "blue");
    let first = sealed_at(&made.yes(&change, "It stuck."));
    made.edit("a.txt", "grey", "pink");
    let second = sealed_at(&made.yes(&change, "It stuck."));
    let another = begun(&new(stand, &["--hidden", "-m", "Another", "--tree", &made.project]));
    assert_eq!(made.on(&another, &["edit-text", "src/b.txt", "--old", "beta", "--new", "BETA"]).code, 0);
    let other = sealed_at(&made.yes(&another, "Else."));
    let page = first.rsplit_once('.').unwrap().0.to_string();
    let (draft, version) = stand.asked(|board, token| {
        let kept = skep_client::change::read(&Reader::new(board, Some(token)), &change).unwrap();
        let found = Reader::new(board, Some(token)).current(&made.project).unwrap();
        let own = &kept.document().files[0];
        (own.draft.clone(), found.state.names().of(&own.file).unwrap().version.clone().unwrap())
    });
    let by = |args: &[&str]| skep(&[&["diff"], args, &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[], None);
    for (args, words) in [
        (vec![&second], "no older one is named"),
        (vec![&second, &other], "is a seal of another change"),
        (vec![&second, &version], "is no seal"),
        (vec![&second, &page], "is no seal"),
        (vec![&second, &draft], "is no seal"),
        (vec![&first, &second], "is the newer of the two"),
        (vec![&page, &first], "is the page of a change that was handed in"),
        (vec![&page], "is the page of a change that was handed in"),
        (vec![&draft, &second], "is the seal of a change"),
        (vec![&draft, &page], "is the page of a change that was handed in"),
        (vec![&version, &second], "is the seal of a change"),
    ] {
        let line: Vec<&str> = args.iter().enumerate().flat_map(|(k, one)| if k == 0 { vec![one.as_str()] } else { vec!["--since", one.as_str()] }).collect();
        let run = by(&line);
        assert!(run.code == 3 && run.out.is_empty() && run.err.contains("nothing was compared") && run.err.contains(words), "{line:?}: {run:?}");
        let works = document_of(&by(&[&line[..], &["--json"]].concat()))["command"].as_str().unwrap().to_string();
        assert_eq!(typed(&works, stand.dir.path(), &[]).code, 0, "{works}");
    }
    assert!(by(&[&draft]).out.contains("+1\tone blue door"));
    assert!(by(&[&draft, "--since", &version]).out.contains("+1\tone blue door"));
}

/// A word on an earlier seal that this build does not know is said at the newer one.
#[test]
fn an_earlier_word_that_is_not_known_is_said() {
    let made = Made::new();
    let (stand, change) = (&made.stand, made.change.clone());
    let reader = agent(stand, "reader");
    made.edit("a.txt", "red", "blue");
    let first = sealed_at(&made.yes(&change, "It stuck."));
    let hand = Hand::of(stand, &reader.store, reader.principal.parse().unwrap(), &reader.account);
    // It names beside the seal what is no judgment of the same account.
    hand.says(&words_of(stand, &made.project, "a.txt", 1, 3), &[&first, "1.0.1.0.1"], T_ASKED);
    made.edit("a.txt", "grey", "pink");
    let second = sealed_at(&made.yes(&change, "It stuck."));
    let now = look(stand, &second);
    assert_eq!((&now["judged_before_not_known"][0]["account"], &now["judged_before_not_known"][0]["seal"]), (&json!(reader.account), &json!(first)), "{now}");
    let text = as_a_guest(stand, &[&second]).out;
    assert!(text.contains(&format!("  - {}: this build does not know what it says of an earlier seal, {first}: ", reader.account)) && text.contains("Of this very seal nobody who has to do"), "{text}");
}

/// A summary and a reason whose lines have 72 signs are shown line for line, and a longer one
/// is broken between two words, a name in it whole.
#[test]
fn a_persons_words_are_not_cut_within_a_word() {
    let made = Made::new();
    let stand = &made.stand;
    let name = "crates/skep-cli/tests/it/mending.rs::a_draft_that_is_left_is_named_at_each_ending";
    let wrapped = "`skep import`, stopped by a connection that is never made after its firs\nt write. This second line of it has just as many signs as the first has.";
    assert_eq!(wrapped.lines().map(str::len).collect::<Vec<_>>(), [72, 72]);
    let long = format!("What the test {name} holds is that a draft is named, wherever it stands and whatever ended the run.");
    made.edit("a.txt", "red", "blue");
    let seal = sealed_at(&made.yes(&made.change, &format!("{wrapped}\n{long}")));
    let text = as_a_guest(stand, &[&seal]).out;
    for line in wrapped.lines() {
        assert!(text.contains(&format!("\n  | {line}\n")), "{text}");
    }
    assert!(text.contains(&format!("\n  : {name}\n")), "{text}");
    let shown: Vec<&str> = text.lines().filter_map(|line| line.strip_prefix("  | ").or_else(|| line.strip_prefix("  : "))).flat_map(str::split_whitespace).collect();
    assert!(long.split_whitespace().all(|word| shown.contains(&word)), "{shown:?}");
    // What skep did not do is said as its own, beside a summary that tells of tests.
    for run in [as_a_guest(stand, &[&seal]), made.here(&["seal", "--dry-run", "-m", "41 tests are green."])] {
        assert!(run.out.contains("skep itself ran nothing over") && !run.out.to_lowercase().contains("nothing was run"), "{run:?}");
    }
}

/// A yes to an older seal is told at the newer one, to whoever looks and to whoever is about to
/// judge, with who, when and why, and that it does not count there. The judge is told by `(you)`
/// that it is their own and that the turn is theirs; nobody else is. Once its writer has said
/// something of a later seal, that is told in its place.
#[test]
fn a_yes_is_told_at_the_next_seal_and_does_not_count_there() {
    let bench = Bench::new();
    let (judge, other) = (agent(&bench.stand, "judge"), agent(&bench.stand, "other"));
    bench.gets_its_judge(&judge);
    let (stand, by) = (&bench.stand, |args: &[&str]| bench.on(args));
    let waiting = bench.sealed(&by, "Another", "src/b.txt", "beta", "BETA");
    let change = begun(&by(&["change", "new", "--hidden", "-m", "Mend the door", "--tree", &bench.project]));
    let edits = |old: &str, new: &str| assert_eq!(by(&["edit-text", "a.txt", "--change", &change, "--old", old, "--new", new]).code, 0);
    let seals = || {
        let line = ["seal", "-m", "It stuck.", "--change", &change];
        let told = document_of(&by(&[&line[..], &["--dry-run", "--json"]].concat()));
        sealed_at(&by(&[&line[..], &[&format!("--yes={}", digest_in(&told))]].concat()))
    };
    edits("red", "blue");
    let first = seals();
    assert_eq!(look(stand, &first)["yes_before"], json!([]), "a first seal has none before it");
    let link = bench.says(&judge, &first, "--accept", "It opens in winter.");
    bench.says(&other, &first, "--accept", "It does.");

    // The project moves on, and the change after it.
    bench.accepts(&judge, &waiting);
    assert_eq!(by(&["land", &waiting]).code, 0);
    assert_eq!(by(&["change", "update", "--change", &change]).code, 0);
    let second = seals();
    let of_it = format!(" says yes, at position {}, by the link {link}. That was of an earlier seal, {first}, and was given on 20", look(stand, &first)["judged"].as_array().unwrap().iter().find(|one| one["account"] == json!(judge.account)).unwrap()["judgments"][0]["at"]);
    let (own, anybodys) = (format!("  - {} (you, a judge whom the project names){of_it}", judge.account), format!("  - {} (a judge whom the project names){of_it}", judge.account));
    let shows = |by: &Agent, more: &[&str]| by.runs(stand, &[&["change", "show", &second], more].concat());
    let (stated, stated_as_json) = states(stand, &judge, &second);
    let you = format!("{} (you)", judge.account);
    for (text, word, whose) in [(shows(&judge, &[]).out, &own, &you), (stated, &own, &you), (shows(&other, &[]).out, &anybodys, &judge.account), (as_a_guest(stand, &[&second]).out, &anybodys, &judge.account)] {
        for words in [word.as_str(), "It does NOT count for this one: a new seal starts afresh, and a yes is to the very seal that it was given to. The maker has edited no file of the change since. Its reason:\n  | It opens in winter.\n"] {
            assert!(text.contains(words), "`{words}`: {text}");
        }
        assert!(!text.contains("Nobody who has to do with the project or the change") && !text.contains("There is none of anybody"), "{text}");
        let turn = text.lines().find(|line| line.starts_with("Whose turn it is")).unwrap();
        assert!(turn.ends_with(&format!(": that of a judge: {whose}.")), "{turn}");
    }

    let now = look(stand, &second);
    assert_eq!((&now["you"], &now["judged_before"], causes(&now)), (&Value::Null, &json!([]), vec!["no_yes_of_a_judge"]), "{now}");
    for (by, is_your_turn, documents) in [(&judge, true, vec![document_of(&shows(&judge, &["--json"])), stated_as_json]), (&other, false, vec![document_of(&shows(&other, &["--json"]))])] {
        for document in documents {
            let yes = document["yes_before"].as_array().unwrap();
            let of = |account: &str| yes.iter().find(|one| one["account"] == json!(account)).unwrap_or_else(|| panic!("{document}"));
            let one = of(&judge.account);
            assert_eq!((yes.len(), &one["link"], &one["seal"], &one["says"], &one["reason"], &one["counts_for_this_seal"], &one["edited_since"]), (2, &json!(link), &json!(first), &json!("accepted"), &json!("It opens in winter."), &json!(false), &json!(false)), "{document}");
            assert!(one["time"].as_u64().is_some_and(|time| time > 0), "{document}");
            assert_eq!(document["you"], json!({"account": by.account, "is_your_turn": is_your_turn, "your_words": [of(&by.account)["link"]]}), "{document}");
        }
    }

    // What an account says of a later seal stands in the place of its yes to this one.
    bench.says(&other, &second, "--ask", "Say why.");
    bench.accepts(&judge, &second);
    let now = look(stand, &second);
    assert_eq!((&now["yes_before"], causes(&now)), (&json!([]), vec![]), "{now}");
    edits("grey", "pink");
    let third = look(stand, &seals());
    let of = |member: &str| third[member].as_array().unwrap().iter().map(|one| (one["account"].as_str().unwrap().to_string(), one["seal"].as_str().unwrap().to_string(), one["edited_since"] == true)).collect::<Vec<_>>();
    assert_eq!((of("yes_before"), of("judged_before")), (vec![(judge.account.clone(), second.clone(), true)], vec![(other.account.clone(), second.clone(), true)]), "{third}");
}

/// Of two seals that differ in one sentence of the summary that sentence is shown, as it was and
/// as it is, though no file reads otherwise.
#[test]
fn what_was_altered_in_the_summary_is_shown_line_by_line() {
    let made = Made::new();
    let (stand, change) = (&made.stand, made.change.clone());
    made.edit("a.txt", "red", "blue");
    let first = sealed_at(&made.yes(&change, "It stuck in winter.\nNow it is red.\nIt opens."));
    let second = sealed_at(&made.yes(&change, "It stuck in winter.\nNow it is blue.\nIt opens."));
    let run = compares(stand, &second, &first, &[]);
    assert!(run.code == 0 && run.out.contains("no file reads otherwise") && run.out.contains("`+` is a line that is new"), "{run:?}");
    let rows = ["@@ -1,3 +1,3 @@", " 1\tIt stuck in winter.", "-2\tNow it is red.", "+2\tNow it is blue.", " 3\tIt opens."];
    assert!(run.out.ends_with(&format!("\n\nThe summary: 1 line new, 1 gone, 0 moved\n{}\n", rows.join("\n"))), "{}", run.out);
    let document = document_of(&compares(stand, &second, &first, &["--json"]));
    assert_eq!((&document["outcome"], &document["summary_is_the_same"], &document["files"]), (&json!("unchanged"), &json!(false), &json!([])), "{document}");
    assert_eq!((&document["summary_altered"]["rows"], &document["summary_altered"]["lines"]), (&json!(rows), &json!({"added": "1", "removed": "1", "moved": "0"})), "{document}");

    // Beside a file that was altered too it stands ahead of that; where it is the same there is none.
    made.edit("a.txt", "grey", "pink");
    let third = sealed_at(&made.yes(&change, "It stuck in winter.\nNow it is blue.\nIt opens."));
    let run = compares(stand, &third, &first, &[]);
    assert!(run.out.find("\n\nThe summary: ").unwrap() < run.out.find("\n\na.txt: ").unwrap(), "{}", run.out);
    let same = compares(stand, &third, &second, &[]);
    assert!(same.out.contains("The summary is the same, word for word.") && !same.out.contains("\nThe summary: "), "{}", same.out);
    assert_eq!(document_of(&compares(stand, &third, &second, &["--json"]))["summary_altered"], Value::Null);
}

/// Whoever hands a change in, and whoever judges it, is told ahead of the yes that its title and
/// its summary can become the message of git's commit, for good, and that a judge's reason does
/// not; and nobody is asked to name tests in it.
#[test]
fn what_becomes_the_message_in_git_is_said_before_a_yes() {
    let made = Made::new();
    let (stand, reader) = (&made.stand, agent(&made.stand, "reader"));
    made.edit("a.txt", "red", "blue");
    let sealing = ["seal", "--dry-run", "-m", "It stuck."];
    let (would, would_as_json) = (made.here(&sealing), document_of(&made.here(&[&sealing[..], &["--json"]].concat())));
    let seal = sealed_at(&made.yes(&made.change, "It stuck."));
    let (stated, stated_as_json) = states(stand, &reader, &seal);
    for text in [&would.out, &as_a_guest(stand, &[&seal]).out, &stated] {
        for words in ["The title and the summary then become the message of git's commit, for good", "The reason that a judge gives does not go into it.", "where none was, it can still come."] {
            assert_eq!(text.matches(words).count(), 1, "`{words}`: {text}");
        }
    }
    for document in [&would_as_json, &look(stand, &seal), &stated_as_json] {
        assert_eq!(document["message_in_git"], json!({"is_made_of": ["title", "summary"], "holds_the_reason_of_a_judge": false, "is_for_good": true, "is_in_git_by_now": "not_known"}), "{document}");
    }
    let help = skep(&["help", "seal"], &[], None).out;
    assert!(would.out.contains("The summary needs no list of the tests that you ran") && !would.out.contains("that the summary can say") && !help.contains("say it here"), "{help}");

    // Where no judge counts the turn is the person's: they are told that it is theirs.
    let own = |more: &[&str]| skep(&[&["change", "show", &seal, "--board", &stand.at, "--dir", s(&stand.store)], more].concat(), &[], None);
    assert!(own(&[]).out.contains("Whose turn it is: that of the person whose project it is, 1.0.1 (you).\n"), "{}", own(&[]).out);
    assert_eq!(document_of(&own(&["--json"]))["you"], json!({"account": "1.0.1", "is_your_turn": true, "your_words": []}));
}
