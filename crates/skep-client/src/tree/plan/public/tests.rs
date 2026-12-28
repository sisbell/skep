//! The clauses of a published commit's plan, each where it has something to say
//! and where it has nothing, and what its digest stands for.

use super::*;
use crate::allow::Lines;
use crate::tree::home::Came;
use crate::tree::plan::tests::{binary, committed, file, left, link, listed, read_back, source, told_of, Asked, AFTERNOON, COMMIT};
use crate::tree::plan::{Ground, Named, Told};
use crate::tree::read::Reached;
use crate::tree::source::class::{IgnoredBy, Rule};
use crate::tree::source::tests::excluding;
use crate::tree::source::Source;

/// The account the plans are made for.
const ACCOUNT: &str = "1.1.0.7";

/// Another commit than the one that the plans are of.
const ANOTHER: &str = "89abcdef0123456789abcdef0123456789abcdef";

/// All that a plan asks, answered: a board that everyone reaches, an account with
/// an anchor and no project, a repository with one branch and no remote.
fn publishing() -> Publishing {
    Publishing { venue: Ok(Venue::Served), anchored: Ok(true), others: Ok(Vec::new()), look: Ok(None), branches: Ok(Branches { has_a_remote: false, own: Some("refs/heads/main".to_string()), remote: None }) }
}

/// The ground of a plan that `publishing` is told of.
fn ground(publishing: Publishing) -> Ground {
    Ground {
        board: Some(Named { origin: "http://127.0.0.1:4000".to_string(), chain: Some("ab".repeat(32)) }),
        readers: Ok(Vec::new()),
        trees: Ok(Vec::new()),
        publishing: Some(publishing),
        ..Ground::nothing("unasked")
    }
}

fn told() -> Told {
    Told { account: Ok(ACCOUNT.to_string()), trusts_its_machine: Ok(false), ..told_of(1_000, 1_000) }
}

/// What the plans are asked with, but for what a case makes otherwise.
fn asked(publishing: Publishing) -> Asked {
    Asked { told: told(), ground: ground(publishing), ..Asked::default() }
}

/// A commit named by `named_by`, under `reference` or none.
fn of(named_by: NamedBy, reference: Option<&str>) -> Committed {
    Committed { named_by, reference: reference.map(|reference| reference.as_bytes().to_vec()), ..committed() }
}

fn two_files() -> Vec<Entry> {
    vec![file("a.txt", b"one\n"), file("src/b.rs", b"two\n")]
}

fn main() -> Source {
    source(Origin::Commit(committed()), two_files())
}

fn by_its_id(entries: Vec<Entry>) -> Source {
    source(Origin::Commit(of(NamedBy::Id, None)), entries)
}

/// The lines of the choice.
fn choice(plan: &Plan) -> Vec<String> {
    plan.choice().expect("a commit to be published")
}

/// Returns the one line of the choice that holds `part`.
fn line(plan: &Plan, part: &str) -> String {
    let mut holding: Vec<String> = choice(plan).into_iter().filter(|line| line.contains(part)).collect();
    assert_eq!(holding.len(), 1, "`{part}` in one line: {holding:#?} of {:#?}", choice(plan));
    holding.remove(0)
}

fn silent(plan: &Plan, part: &str) {
    assert!(choice(plan).iter().all(|line| !line.contains(part)), "`{part}` is said in {:#?}", choice(plan));
}

#[test]
fn who_can_read_it_is_told_by_where_the_board_stands() {
    let said = |venue| line(&asked(Publishing { venue, ..publishing() }).plan(main()), "it can never be taken back");
    assert!(said(Ok(Venue::Served)).starts_with("Published: anyone can read it, with an account on this board or with none"));
    let alone = said(Ok(Venue::Notebook { on_a_network: false }));
    assert!(alone.contains("this device alone") && alone.contains("never part of the public world") && !alone.contains("anyone"), "{alone}");
    let bound = said(Ok(Venue::Notebook { on_a_network: true }));
    assert!(bound.contains("each device on the network that its owner bound it to") && !bound.contains("this device alone"), "{bound}");
    let unknown = said(Err("it gave no answer".to_string()));
    assert!(unknown.contains("anyone who can reach this board") && unknown.contains("it gave no answer"), "{unknown}");
}

/// The files with their addresses are rows above; the counts stand by the yes.
#[test]
fn the_files_are_counted_by_folder_and_the_largest_named() {
    let entries = vec![file("a.txt", b"one\n"), file("lib/x/y.rs", b"three and more\n"), file("src/b.rs", b"two\n"), file("src/c.rs", b"four or so\n")];
    let plan = asked(publishing()).plan(source(Origin::Commit(committed()), entries));
    let counted = line(&plan, "It publishes");
    assert!(counted.starts_with("It publishes 4 files: 1 at its root, 1 in lib/, 2 in src/. The largest: lib/x/y.rs ("), "{counted}");
}

#[test]
fn e_mail_addresses_are_counted_where_they_stand_and_said_of_what_was_not_searched() {
    let none = asked(publishing()).plan(main());
    silent(&none, "e-mail address");
    let utf16: Vec<u8> = [0xff, 0xfe].into_iter().chain("b@example.org\n".encode_utf16().flat_map(u16::to_le_bytes)).collect();
    let entries = vec![file("a.txt", b"write to a@example.org or b@example.org\n"), binary("pic.png", 40, 1), file("wide.txt", &utf16), file("z.txt", b"c@example.org\n")];
    let plan = asked(publishing()).plan(source(Origin::Commit(committed()), entries));
    assert_eq!(line(&plan, "stand in these files"), "3 e-mail addresses stand in these files, and will be published as they stand. In: a.txt (2), z.txt (1).");
    assert_eq!(line(&plan, "Not searched"), "Not searched for e-mail addresses: the files sent by upload; and the files in UTF-16, wide.txt.");
    let rows = plan.rows();
    for (path, behind) in [("a.txt", "(2 e-mail addresses)"), ("z.txt", "(1 e-mail address)"), ("pic.png", "(not searched for e-mail addresses)"), ("wide.txt", "(not searched for e-mail addresses)")] {
        assert!(rows.iter().any(|row| row.contains(path) && row.ends_with(behind)), "{path}: {rows:#?}");
    }
}

/// A name that holds one is told with the act that keeps it out, and that act
/// spells no address itself. A slash is a byte of a name like another, so a
/// folder's name can be a part of what is told.
#[test]
fn an_e_mail_address_in_a_name_is_told_with_what_keeps_it_out() {
    silent(&asked(publishing()).plan(main()), "The e-mail address");
    let entries = vec![file("mail/a@example.org/x.txt", b"one\n"), link("to", b"../b@example.org")];
    let from = source(Origin::Commit(of(NamedBy::Branch, Some("refs/heads/c@example.org"))), entries);
    let plan = Asked { label: b"d@example.org".to_vec(), ..asked(publishing()) }.plan(from);
    let path = line(&plan, "The e-mail address mail/a@example.org");
    assert!(path.contains("the path mail/a@example.org/x.txt") && path.contains("`--exclude '/mail/*@*/x.txt'`. It takes no other file that comes in."), "{path}");
    assert!(line(&plan, "The e-mail address ../b@example.org").contains("what the symlink to points to"));
    assert!(line(&plan, "The e-mail address refs/heads/c@example.org").contains(&format!("`--git {COMMIT}`, with no `--ref`")));
    assert!(line(&plan, "The e-mail address d@example.org").contains("`--name` gives it another"));
}

/// THE PATTERN THAT KEEPS AN ADDRESS OUT LEAVES THE REST IN: it takes the names beside
/// that one that have an `@` too, which are told, and nothing else. It is put to the
/// matcher that an import goes by.
#[test]
fn what_keeps_an_address_out_takes_no_more_than_it_says() {
    let paths = ["README.md", "a@example.org", "assets/icon.png", "assets/icon@2x.png", "assets/icon@3x.png", "assets/sub/icon@2x.png", "b/<c@example.org>.txt", "one a@example.org two b@example.org.txt", "src/lib.rs"];
    let entries: Vec<Entry> = paths.iter().map(|path| file(path, path.as_bytes())).collect();
    let plan = asked(publishing()).plan(source(Origin::Commit(committed()), entries));
    let mut told = 0;
    for (path, pattern, others) in [
        ("a@example.org", "/*@*", vec!["one a@example.org two b@example.org.txt"]),
        ("assets/icon@2x.png", "/assets/*@*", vec!["assets/icon@3x.png"]),
        ("assets/sub/icon@2x.png", "/assets/sub/*@*", vec![]),
        ("b/<c@example.org>.txt", "/b/<*>.txt", vec![]),
        ("one a@example.org two b@example.org.txt", "/one *@* two *@*", vec![]),
    ] {
        assert_eq!(pattern_without_addresses(path.as_bytes()), pattern.as_bytes(), "{path}");
        assert!(find(pattern.as_bytes()).is_empty(), "{pattern} spells none");
        let mut taken = plan.taken_by(pattern.as_bytes());
        taken.retain(|taken| *taken != path);
        assert_eq!(taken, others, "{path}, by {pattern}");
        for line in choice(&plan).into_iter().filter(|line| line.contains(&format!("stands in the path {path}. "))) {
            told += 1;
            let says = match &others[..] {
                [] => "It takes no other file that comes in.".to_string(),
                others => format!("It leaves out {} file more with it: {}.", others.len(), others.join(", ")),
            };
            assert!(line.contains(&format!("--exclude '{pattern}'`. {says}")), "{line}");
        }
    }
    assert_eq!(told, 6, "each address by itself");
}

/// Either way the line that makes the other stands beside it, and each names the
/// commit by its id.
#[test]
fn a_project_that_follows_a_branch_says_what_that_brings_and_the_other_way() {
    let plan = asked(publishing()).plan(main());
    assert!(line(&plan, "This project will follow refs/heads/main").contains("chooses what each sync publishes in your name"));
    line(&plan, "only when somebody runs `skep sync`, which this build does not have yet");
    assert!(line(&plan, "no change can be begun in it in skep").contains("which this build does not have yet"));
    line(&plan, "With each later commit go public");
    let other = line(&plan, "The other project, which follows no branch");
    assert!(other.contains(&format!("--git {COMMIT} --published")) && !other.contains("--ref"), "{other}");
    for part in ["pushed", "will follow no branch", "names no judge"] {
        silent(&plan, part);
    }

    let branches = |remote: Option<&str>| Branches { has_a_remote: true, own: Some("refs/heads/main".to_string()), remote: remote.map(str::to_string) };
    let plan = asked(Publishing { branches: Ok(branches(Some("refs/remotes/origin/main"))), ..publishing() }).plan(main());
    let pushed = line(&plan, "pushed or not");
    assert!(pushed.contains("To follow only what is pushed") && pushed.contains("--ref refs/remotes/origin/main"), "{pushed}");
    let plan = asked(Publishing { branches: Ok(branches(None)), ..publishing() }).plan(main());
    assert!(line(&plan, "pushed or not").contains("push this commit first"));
    // A remote's own branch holds what is pushed alone.
    let plan = asked(Publishing { branches: Ok(branches(Some("refs/remotes/origin/main"))), ..publishing() }).plan(source(Origin::Commit(of(NamedBy::Branch, Some("refs/remotes/origin/main"))), two_files()));
    silent(&plan, "pushed or not");
}

#[test]
fn a_project_that_follows_none_says_what_keeps_it_from_one() {
    for (named_by, why) in [
        (NamedBy::Id, "since the commit was named by its id"),
        (NamedBy::Tag, "since the commit was named by a tag"),
        (NamedBy::Head, "since HEAD is on no branch"),
        (NamedBy::Expression, "since the commit was named by an expression"),
    ] {
        let plan = asked(publishing()).plan(source(Origin::Commit(of(named_by, None)), two_files()));
        line(&plan, &format!("This project will follow no branch, {why}"));
        line(&plan, "No edit made in skep to one of these files is published by itself");
        line(&plan, "This project names no judge yet");
        let other = line(&plan, "The other project, which follows a branch");
        assert!(other.contains(&format!("--git {COMMIT}")) && other.contains("--ref refs/heads/main"), "{other}");
        for part in ["skep sync`, which", "With each later commit"] {
            silent(&plan, part);
        }
    }
    let plan = asked(Publishing { branches: Ok(Branches::default()), ..publishing() }).plan(by_its_id(two_files()));
    assert!(line(&plan, "The other project, which follows a branch").contains("none here does"));
}

/// The other project is made under the options and the name that this line gave.
#[test]
fn the_line_of_the_other_project_keeps_what_this_one_was_given() {
    let asked = Asked { rule: excluding(&["*.log"]), label: b"named".to_vec(), named: true, ..asked(publishing()) };
    let other = line(&asked.plan(main()), "The other project, which follows no branch");
    assert!(other.contains("--exclude '*.log'") && other.contains("--name named"), "{other}");
}

#[test]
fn what_was_left_out_can_be_guessed_at_and_an_ignore_files_lines_go_out() {
    let plan = asked(publishing()).plan(main());
    silent(&plan, "try guesses");
    silent(&plan, "Every line of");
    assert!(!line(&plan, "The record will say").contains("left out"));

    let ignored = IgnoredBy { file: b".skepignore".to_vec(), line: 1, pattern: b"*.key".to_vec() };
    let mut from = source(Origin::Commit(Committed { skepignore: true, ..committed() }), vec![file(".skepignore", b"*.key\n"), file("a.txt", b"one\n")]);
    from.left_out = vec![left(b"my.key", Why::Ignored(ignored))];
    let plan = asked(publishing()).plan(from);
    assert!(line(&plan, "try guesses").contains(COMMIT));
    line(&plan, "Every line of .skepignore goes public with it");
    assert!(line(&plan, "The record will say").contains("that files were left out by an ignore file, without their names or their number"));
    assert!(choice(&plan).iter().all(|line| !line.contains("my.key")), "the name stands in its own row alone");
}

#[test]
fn a_lost_key_is_told_where_the_account_has_no_anchor() {
    let said = |anchored| asked(Publishing { anchored, ..publishing() }).plan(main());
    silent(&said(Ok(true)), "anchor");
    assert!(line(&said(Ok(false)), "has no anchor").contains(ACCOUNT));
    assert!(line(&said(Err("it was not read".to_string())), "an anchor").contains("it was not read"));
}

/// What stands beside this import and may be it, each with what goes on with it.
#[test]
fn each_project_that_may_be_this_one_is_told_by_what_it_is() {
    let plan = asked(publishing()).plan(main());
    for part in ["Your published project", "stopped with words", "empty page of yours", "gave up", "off your list", "does not read"] {
        silent(&plan, part);
    }
    let whole = || Came::Finished { snapshot: "1.1.0.7.0.9.0.2.9".to_string(), at: Some(70) };
    let other = |name: Option<&str>, came: Came, stands: Stands, commit: Option<&str>, held_here: bool| Other { listed: listed(9, true, name, came), stands, commit: commit.map(str::to_string), held_here };
    let said = |other: Other| asked(Publishing { others: Ok(vec![other]), ..publishing() }).plan(main());
    let gives_up = "`skep import --abandon --tree 1.1.0.7.0.9`";

    let plan = said(other(Some("mine"), whole(), Stands::Whole, Some(COMMIT), true));
    let first = line(&plan, "Your published project mine (1.1.0.7.0.9)");
    assert!(first.contains("`skep sync 1.1.0.7.0.9`, which this build does not have yet") && first.contains("publishes every word again"), "{first}");
    assert_eq!(choice(&plan)[0], first, "it stands ahead of everything else");
    let stopped = |held| line(&said(other(Some("mine"), Came::Short(Reached::Label), Stands::Stopped, Some(ANOTHER), held)), "stopped with words of it public");
    assert!(stopped(true).contains(&format!("--git {ANOTHER} --continue")) && stopped(true).contains(gives_up), "{}", stopped(true));
    assert!(stopped(false).contains("in a clone that holds that commit") && stopped(false).contains(gives_up), "{}", stopped(false));
    let empty = line(&said(other(None, Came::Short(Reached::Tree), Stands::Empty, None, false)), "An empty page of yours");
    assert!(empty.contains("No import goes on with it") && empty.contains(gives_up), "{empty}");
    assert!(line(&said(other(Some("mine"), Came::Short(Reached::Label), Stands::GivenUp, Some(COMMIT), true)), "You gave up the import of mine").contains("no import goes on with it"));
    line(&said(other(None, Came::Short(Reached::Tree), Stands::GivenUp, None, false)), "was given up before it had a name");
    assert!(line(&said(other(Some("mine"), whole(), Stands::OffTheList, Some(COMMIT), true)), "you took it off your list").contains("makes a new project beside it"));
    assert!(line(&said(other(Some("mine"), whole(), Stands::Unread("no JSON".to_string()), None, false)), "does not read").contains("no JSON"));
    let unread = asked(Publishing { others: Err("a read failed".to_string()), ..publishing() }).plan(main());
    assert!(line(&unread, "is of this repository already is not known").contains("a read failed"));
}

#[test]
fn a_look_of_the_account_is_told_with_what_is_not_as_in_it() {
    let look = |of| BesideLook { listed: listed(4, false, Some("made"), Came::Finished { snapshot: "1.1.0.7.0.4.0.2.9".to_string(), at: Some(70) }), of };
    let said = |of| asked(Publishing { look: Ok(Some(look(of))), ..publishing() }).plan(main());
    let paths = |paths: &[&str]| paths.iter().map(ToString::to_string).collect::<Vec<String>>();
    silent(&asked(publishing()).plan(main()), "look stays");
    let same = said(LookOf::Same { come: paths(&["n.txt"]), changed: Vec::new(), gone: paths(&["o.txt", "p.txt"]) });
    let told = line(&same, "Your newest look of 2026-12-24, 1.1.0.7.0.4");
    assert!(told.ends_with("is of this commit. Since then have come: n.txt; gone: o.txt, p.txt."), "{told}");
    line(&same, "the links made on it stay on it");
    assert!(line(&said(LookOf::Same { come: Vec::new(), changed: Vec::new(), gone: Vec::new() }), "Your newest look").contains("nothing has come, changed or gone"));
    assert!(line(&said(LookOf::Another(ANOTHER.to_string())), "Your newest look").contains(&format!("another commit, {ANOTHER}")));
}

/// What every plan of a commit says of the time after the yes; and the private
/// way, last.
#[test]
fn what_a_stop_leaves_and_how_a_file_is_taken_out_are_told_and_the_private_way_last() {
    let plan = asked(publishing()).plan(main());
    line(&plan, "One state comes in, and no history");
    assert!(line(&plan, "A stop leaves public what was published by then").contains(&format!("--git {COMMIT} --continue")));
    line(&plan, "an empty page may stay listed as a project");
    let follows = line(&plan, "To take a wrong file out later");
    assert!(follows.contains("on the branch") && follows.contains("does not have that act yet") && follows.contains("stays readable"), "{follows}");
    let none = line(&asked(publishing()).plan(by_its_id(two_files())), "To take a wrong file out later");
    assert!(none.contains(&format!("--git {COMMIT} --exclude <the file> --replace")) && none.contains("stays readable"), "{none}");
    assert!(choice(&plan).last().expect("lines").starts_with("What can be done instead: `--private`"), "{:?}", choice(&plan).last());
}

/// A plan has every line of its choice once, on the screen and in the document.
#[test]
fn no_line_of_the_choice_is_said_twice() {
    let plan = asked(publishing()).plan(main());
    let rows = plan.rows();
    for line in choice(&plan) {
        assert_eq!(rows.iter().filter(|row| **row == line).count(), 1, "{line}\nof {rows:#?}");
    }
}

/// The document gives a program each thing by itself.
#[test]
fn the_document_has_what_a_program_decides_by() {
    let plan = asked(Publishing { anchored: Ok(false), ..publishing() }).plan(source(Origin::Commit(committed()), vec![file("a.txt", b"a@example.org\n"), binary("pic.png", 40, 1)]));
    let said = plan.document();
    assert_eq!((&said["venue"], &said["anchored"], &said["follows"], &said["trees"], &said["look"]), (&json!("served"), &json!(false), &json!("refs/heads/main"), &json!([]), &Value::Null), "{said}");
    assert_eq!(said["folders"], json!({"": 2}));
    assert_eq!((&said["digest"], &said["no_digest"]), (&json!(plan.digest().expect("a digest")), &Value::Null));
    let counts: Vec<&Value> = said["files"].as_array().expect("files").iter().map(|file| &file["e_mail_addresses"]).collect();
    assert_eq!(counts, [&json!(1), &Value::Null], "of one that was not searched, none");
}

// ── the digest ────────────────────────────────────────────────────────────

/// Each thing that the yes is given to gives another digest once it is another,
/// also where nothing of the count or the size moved; what only says how far a run
/// beside it has come, or how much room there is, gives the same.
#[test]
fn a_digest_stands_for_all_that_the_yes_is_given_to() {
    let digest = |plan: &Plan| plan.digest().expect("a digest");
    let first = digest(&asked(publishing()).plan(main()));
    assert_eq!(first, digest(&asked(publishing()).plan(main())), "of the same plan the same");
    let with = |entries| digest(&asked(publishing()).plan(source(Origin::Commit(committed()), entries)));

    let mut run = file("a.txt", b"one\n");
    if let Content::File { executable, .. } = &mut run.content {
        *executable = true;
    }
    let mut others: Vec<(&str, String)> = vec![
        ("a byte at the same length", with(vec![file("a.txt", b"onf\n"), file("src/b.rs", b"two\n")])),
        ("a mode", with(vec![run, file("src/b.rs", b"two\n")])),
        ("a path", with(vec![file("a.txu", b"one\n"), file("src/b.rs", b"two\n")])),
        ("a file more", with(vec![file("a.txt", b"one\n"), file("b", b""), file("src/b.rs", b"two\n")])),
        ("a symlink", with(vec![link("a.txt", b"one\n"), file("src/b.rs", b"two\n")])),
        ("its target", with(vec![link("a.txt", b"onf\n"), file("src/b.rs", b"two\n")])),
        ("bytes moved into the next name", with(vec![file("a.txt", b"on"), file("e\nsrc/b.rs", b"two\n")])),
        ("the branch", digest(&asked(publishing()).plan(by_its_id(two_files())))),
        ("the commit", digest(&asked(publishing()).plan(source(Origin::Commit(Committed { commit: ANOTHER.to_string(), ..committed() }), two_files())))),
        ("git's version", digest(&asked(publishing()).plan(source(Origin::Commit(Committed { git_version: Some("2.55.0".to_string()), ..committed() }), two_files())))),
        ("the name", digest(&Asked { label: b"madf".to_vec(), ..asked(publishing()) }.plan(main()))),
        ("a pattern", digest(&Asked { rule: excluding(&["*.log"]), ..asked(publishing()) }.plan(main()))),
        ("a file taken a byte at a time", digest(&Asked { rule: Rule::new(Vec::new(), vec![b"a.txt".to_vec()], 80).expect("a rule"), ..asked(publishing()) }.plan(main()))),
        ("the build", digest(&Asked { built_from: Some("0123456789ab"), ..asked(publishing()) }.plan(main()))),
        ("the account", digest(&Asked { told: Told { account: Ok("1.1.0.8".to_string()), ..told() }, ..asked(publishing()) }.plan(main()))),
        ("the bound on a part", digest(&Asked { told: Told { account: Ok(ACCOUNT.to_string()), ..told_of(999, 1_000) }, ..asked(publishing()) }.plan(main()))),
    ];
    let board = |origin: &str, chain: String| {
        let ground = Ground { board: Some(Named { origin: origin.to_string(), chain: Some(chain) }), ..ground(publishing()) };
        digest(&Asked { ground, ..asked(publishing()) }.plan(main()))
    };
    others.push(("the board", board("http://127.0.0.1:4000", "cd".repeat(32))));
    others.push(("a copy of the board", board("http://127.0.0.1:4001", "ab".repeat(32))));
    let beside = |stands: Stands, commit: &str, name: &str| {
        let other = Other { listed: listed(9, true, Some(name), Came::Short(Reached::Label)), stands, commit: Some(commit.to_string()), held_here: true };
        digest(&asked(Publishing { others: Ok(vec![other]), ..publishing() }).plan(main()))
    };
    others.push(("a project beside it", beside(Stands::Stopped, COMMIT, "mine")));
    others.push(("that it was given up", beside(Stands::GivenUp, COMMIT, "mine")));
    others.push(("that it is whole", beside(Stands::Whole, COMMIT, "mine")));
    others.push(("of what it is", beside(Stands::Whole, ANOTHER, "mine")));
    others.push(("what it is called", beside(Stands::Whole, COMMIT, "minf")));
    let look = |of| BesideLook { listed: listed(4, false, Some("made"), Came::Short(Reached::Label)), of };
    others.push(("a look", digest(&asked(Publishing { look: Ok(Some(look(LookOf::Another(ANOTHER.to_string())))), ..publishing() }).plan(main()))));
    let gone = LookOf::Same { come: Vec::new(), changed: Vec::new(), gone: vec!["o".to_string()] };
    let changed = LookOf::Same { come: Vec::new(), changed: vec!["o".to_string()], gone: Vec::new() };
    others.push(("what is gone since the look", digest(&asked(Publishing { look: Ok(Some(look(gone))), ..publishing() }).plan(main()))));
    others.push(("what changed since the look", digest(&asked(Publishing { look: Ok(Some(look(changed))), ..publishing() }).plan(main()))));

    let mut seen = BTreeMap::from([(first.clone(), "the plan")]);
    for (what, digest) in others {
        assert_eq!(digest.len(), 64);
        let same = seen.insert(digest, what);
        assert!(same.is_none(), "{what} gives the digest of {same:?}");
    }

    // How far a run beside it has come, and when it wrote last.
    let run = |came: Came, at: u64| {
        let mut listed = listed(9, true, Some("mine"), came);
        listed.newest = Some(crate::tree::home::Moment { at, time: Some(AFTERNOON + at) });
        let other = Other { listed, stands: Stands::Stopped, commit: Some(COMMIT.to_string()), held_here: true };
        digest(&asked(Publishing { others: Ok(vec![other]), ..publishing() }).plan(main()))
    };
    assert_eq!(run(Came::Short(Reached::Label), 50), run(Came::Short(Reached::Names), 90));
    let room = Told { deposits: Err("unasked".to_string()), uploads: Ok(false), ..told() };
    assert_eq!(first, digest(&Asked { told: room, ..asked(publishing()) }.plan(main())), "what room there is");
}

/// What could not be asked, and a stop by the check for secrets, leave a plan with
/// no digest and with the reason.
#[test]
fn a_plan_that_lacks_an_answer_or_holds_a_secret_has_no_digest() {
    let why = |plan: &Plan| {
        let lacks = plan.digest().expect_err("no digest").join("; ");
        let said = plan.document();
        assert!(said["digest"].is_null() && said["no_digest"].is_array(), "{said}");
        lacks
    };
    let failed = || "a read failed".to_string();
    assert!(why(&asked(Publishing { others: Err(failed()), ..publishing() }).plan(main())).contains("which projects of yours stand is not known: a read failed"));
    assert!(why(&asked(Publishing { look: Err(failed()), ..publishing() }).plan(main())).contains("which looks of yours"));
    assert!(why(&Asked { told: Told { account: Err(failed()), ..told() }, ..asked(publishing()) }.plan(main())).contains("the account is not known"));
    assert!(why(&Asked { told: Told { bound: Err(failed()), ..told() }, ..asked(publishing()) }.plan(main())).contains("the board's bound"));
    let ground_of = |board| Ground { board, ..ground(publishing()) };
    assert!(why(&Asked { ground: ground_of(None), ..asked(publishing()) }.plan(main())).contains("which board"));
    assert!(why(&Asked { ground: ground_of(Some(Named { origin: "http://127.0.0.1:4000".to_string(), chain: None })), ..asked(publishing()) }.plan(main())).contains("which board"));

    let secret = crate::leak_gate::tests::throwaway_key(crate::leak_gate::tests::KEYS[2]);
    let entry = || file("a.txt", secret.as_bytes());
    let plan = asked(publishing()).plan(source(Origin::Commit(committed()), vec![entry()]));
    assert!(why(&plan).contains("the check for secrets stops this import"));
    let unread = Asked { lines: || Lines::not_read("they did not come"), ..asked(publishing()) }.plan(source(Origin::Commit(committed()), vec![entry()]));
    assert!(why(&unread).contains("were not read"));

    // Nor is one given for what the act would refuse.
    assert_eq!(why(&asked(publishing()).plan(source(Origin::Commit(committed()), Vec::new()))), "no file comes in");
    let closed = Asked { told: Told { uploads: Ok(false), ..told() }, ..asked(publishing()) };
    assert!(why(&closed.plan(source(Origin::Commit(committed()), vec![binary("pic.png", 40, 1)]))).contains("takes no uploads"));
    assert!(closed.plan(main()).digest().is_ok(), "no file here needs one");

    // Of a folder, and of a look, none is given either.
    let private = Asked { published: false, ..asked(publishing()) }.plan(main());
    assert!(private.digest().is_err() && private.choice().is_none());
}

/// Where the project's name comes from does not matter, and what it is does.
#[test]
fn a_statement_says_nothing_that_the_choice_does_not() {
    let plan = asked(publishing()).plan(main());
    assert_eq!(read_back(&plan.statement)["published"], json!(true));
    assert!(line(&plan, "The record will say").contains(&format!("the commit, {COMMIT}, its branch, refs/heads/main, and git's version, 2.54.0")));
}
