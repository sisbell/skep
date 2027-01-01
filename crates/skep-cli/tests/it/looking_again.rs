//! A CHANGE THAT WAS HANDED IN ONCE MORE, AS THE NEXT ONE LOOKS AT IT: WHAT WAS ASKED FOR at an
//! earlier seal, told at the newer one to the judge, the maker, a stranger and a guest, by
//! `skep change show` and by `skep judge`, in a project that names no judge and in one that
//! does (CHANGE-SETS-1238); WHOSE TURN IT IS after each word, and what the maker's own
//! commands say of it (CHANGE-SETS-1048); WHAT A NEWER SEAL ALTERS, file by file, with what
//! the maker did told apart from what came from the project (CHANGE-SETS-1112), and every
//! other way to compare a seal refused; and A LONG LINE of somebody's words, broken between
//! two of them.

use serde_json::{json, Value};
use skep_client::board::frames::{self, T_ACCEPTED, T_ASKED, T_SEALED_FOR};
use skep_client::board::Answer;
use skep_client::change::judges::{Judges, PATH};
use skep_client::tree::names::Entry;
use skep_client::tree::read::Reader;

use crate::change::{asked, begun, new, publishes};
use crate::common::{s, skep, Passing, Run};
use crate::handing_in::sealed_at;
use crate::import::{document_of, op_of, typed, Stand};
use crate::judging::{agent, digest_in, judged, look, Agent};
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
    assert_eq!(causes(&now), ["no_judge", "build_lands_nothing"], "it keeps nothing out");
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
    let told = format!("  - {} asks for another seal, with something altered, at position ", reader.account);
    let of_it = format!(", by the link {link}. That was of an earlier seal, {first}. That word does NOT count, and keeps nothing out: ");
    for text in [as_a_guest(stand, &[&second]).out, reader.runs(stand, &["change", "show", &second]).out, by(&stand.store, "1"), by(&stand.dir.path().join("theirs"), "702"), states(stand, &reader, &second).0, states(stand, &other, &second).0] {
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

/// The yes to a further seal is to the words on the last one too, which its statement tells:
/// one that comes, or that another takes the place of, between the statement and the yes has
/// nothing go out, and the statement is said anew with it. The line whose seal went out finds
/// it all the same, whatever was edited and said since.
#[test]
fn a_word_on_the_last_seal_that_comes_or_goes_voids_the_yes_to_the_next() {
    let made = Made::new();
    let (stand, change) = (&made.stand, made.change.clone());
    let reader = agent(stand, "reader");
    made.edit("a.txt", "red", "blue");
    let first = sealed_at(&made.yes(&change, "It stuck."));
    made.edit("a.txt", "grey", "pink");
    let digest = || digest_in(&document_of(&made.here(&["seal", "--dry-run", "-m", "It stuck.", "--json"])));
    let seals = |digest: &str| made.here(&["seal", "-m", "It stuck.", &format!("--yes={digest}")]);
    let told = |run: &Run, what: &str| {
        let heard = format!("The last seal of this change, {first}, was judged: {} {what}", reader.account);
        assert!(run.code == 3 && run.out.contains(&heard) && run.err.contains("is that of another statement") && run.err.contains("Nothing was written."), "{what}: {run:?}");
        assert_eq!(look(stand, &first)["causes"].as_array().unwrap().iter().filter(|cause| cause["is"] == "newer_seal").count(), 0, "nothing went out");
    };

    let with_none = digest();
    assert_eq!(digest(), with_none);
    says(stand, &reader, &first, "--ask", WHY);
    told(&seals(&with_none), "asks for another seal");
    let asked = digest();
    assert!(asked != with_none && asked == digest());
    // Another word in its place: the asking is gone.
    says(stand, &reader, &first, "--accept", "It does.");
    told(&seals(&asked), "");
    let accepted = digest();
    assert!(accepted != asked && accepted != with_none);

    let second = sealed_at(&seals(&accepted));
    made.edit("a.txt", "pink", "green");
    says(stand, &reader, &first, "--ask", "Once more.");
    says(stand, &reader, &second, "--ask", WHY);
    let again = seals(&accepted);
    assert!(again.code == 0 && again.out == format!("stands {second}\n"), "{again:?}");
    // What was never said yes to finds nothing, and waits.
    let other = seals(&asked);
    assert!(other.code == 3 && other.out.contains(&format!("The last seal of this change, {second}, was judged")), "{other:?}");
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
    let empty = Judges::default().text();
    let folder = stand.folder("project", &[("a.txt", A.as_bytes()), (PATH, empty.as_bytes())]);
    let project = publishes(&stand.at, &stand.store, &[s(&folder)]);
    let made = Made { stand, folder, project, change: String::new() };
    let stand = &made.stand;
    // No build lands a change: the record of the state is read here as that of a landing, and
    // the person has said yes to what it names as sealed for it.
    let record = stand.asked(|board, token| {
        let state = Reader::new(board, Some(token)).current(&made.project).unwrap().acted.snapshot;
        let answer = asked(board, Some(token), &frames::read_link(&[&state]));
        answer["links"][0]["link"]["slots"][0][0]["start"].as_str().unwrap_or_else(|| panic!("{answer}")).to_string()
    });
    let version = stand.asked(|board, token| {
        let found = Reader::new(board, Some(token)).current(&made.project).unwrap();
        let Some(Entry::File(file)) = found.state.names().at("a.txt") else { panic!("no such file") };
        file.version.clone().unwrap()
    });
    let person = Hand::of(stand, &stand.store, 1, "1.0.1");
    person.says(&words_of(stand, &made.project, "a.txt", 1, 3), &[&version], T_ACCEPTED);
    person.says(&(record.clone(), 1), &[&version], T_SEALED_FOR);
    let names = Judges { judges: vec![judge.account.clone()], ..Judges::default() }.text();
    made.lands(PATH, &empty, &[Of::New(&names)]);
    let (board, _) = stand.past_the_door();
    let document = record.split(".0.1.").next().unwrap().to_string();
    stand.under(move |_, body| {
        let sent = String::from_utf8_lossy(body);
        if !op_of(body).starts_with("retrieve") || !sent.contains(&format!("{document}.")) && !sent.contains(&format!("\"{document}\"")) {
            return Passing::On;
        }
        let Ok(Answer::Document(answer)) = board.op(None, &serde_json::from_slice(body).unwrap()) else { return Passing::On };
        let answer = answer.to_string();
        // What else is asked with it may be for its own account alone.
        if answer.contains("first_import") { Passing::Answered(200, answer.replace("first_import", "landing")) } else { Passing::On }
    });

    let change = begun(&new(stand, &["--hidden", "-m", "Mend the door", "--tree", &made.project]));
    let made = Made { change: change.clone(), ..made };
    let stand = &made.stand;
    made.edit("a.txt", "red", "blue");
    let first = sealed_at(&made.yes(&change, "It stuck."));
    assert_eq!(look(stand, &first)["turn"], json!({"is": "judge", "accounts": [judge.account]}));
    says(stand, &other, &first, "--ask", "Not by me.");
    let now = look(stand, &first);
    assert_eq!((&now["turn"]["is"], causes(&now)), (&json!("judge"), vec!["no_yes_of_a_judge", "build_lands_nothing"]), "{now}");
    says(stand, &judge, &first, "--ask", WHY);
    let now = look(stand, &first);
    assert_eq!((&now["turn"], causes(&now)), (&json!({"is": "maker", "accounts": ["1.0.1"]}), vec!["asked", "no_yes_of_a_judge", "build_lands_nothing"]));
    let heard = made.on(&change, &["diff"]).err;
    assert!(heard.contains(&format!("{} asks for another seal, with something altered (that word counts)", judge.account)) && heard.contains(&format!("{} asks for another seal, with something altered (that word does not count)", other.account)), "{heard}");

    made.edit("a.txt", "grey", "pink");
    let second = sealed_at(&made.yes(&change, "It stuck."));
    let now = look(stand, &second);
    assert_eq!((&now["turn"]["is"], causes(&now)), (&json!("judge"), vec!["no_yes_of_a_judge", "build_lands_nothing"]));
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
