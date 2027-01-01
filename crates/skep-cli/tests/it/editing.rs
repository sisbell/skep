//! THE THIRTY-SECOND AND THE THIRTY-THIRD COMMAND through the binary (`skep
//! edit-text`, SOURCE-CLIENT-1160; `skep diff`, SOURCE-CLIENT-1154): AN EDIT held
//! to the shell's own call, by which the agents' tool goes, over a like draft;
//! EACH REFUSAL with the draft and the board as they were; A LIST made whole or
//! not at all; WHAT NOBODY CHANGED at the address it had, with the link on it;
//! WHAT A DRAFT CHANGED, by lines that are new, gone, moved and typed again, all of
//! them, and by none that a draft's words spell; and AN EDIT THAT IS CUT OFF,
//! before the write, after it and before its answer, held to what the draft reads.

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use skep_client::board::{frames, Answer, Board, ChangesAnswer, ChangesQuery, Token};
use skep_client::Origin;
use skep_shell::{SessionMode, Shell, ShellOptions};

use crate::common::{s, skep, skep_stdout_closed, Passing, Run};
use crate::import::{document_of, op_of, Stand};
use crate::merge::{Rig, Staged};

const TEXT: &str = "one red door\ntwo grey walls\nthree green trees\nfour black cats\nfive white clouds\n";

/// Runs `skep` with `args` at `board`, with the keys at `store`.
fn run(board: &str, store: &Path, args: &[&str]) -> Run {
    skep(&[args, &["--board", board, "--dir", s(store)]].concat(), &[], None)
}

fn edit(board: &str, store: &Path, draft: &str, old: &str, new: &str) -> Run {
    run(board, store, &["edit-text", draft, "--old", old, "--new", new])
}

/// The board's answer to `frame`, which it carries out.
fn asked(board: &Board, token: &Token, frame: &Value) -> Value {
    let Answer::Document(answer) = board.op(Some(token), frame).unwrap() else { panic!("the session ended") };
    assert_ne!(answer["resp"], "rejected", "{answer}");
    answer
}

/// What the document `doc` reads.
pub fn text(board: &Board, token: &Token, doc: &str) -> String {
    let answer = asked(board, token, &frames::retrieve_v(doc, 1, 1 << 17));
    answer["items"].as_array().unwrap().iter().map(|item| item["content"].as_str().unwrap()).collect()
}

/// The address of each byte of `doc`, `width` of them.
pub fn addresses(board: &Board, token: &Token, doc: &str, width: usize) -> Vec<String> {
    let image = asked(board, token, &frames::image(doc, 1, width as u64));
    let each = |ispan: &Value| {
        let (prefix, first) = ispan["i_start"].as_str().unwrap().rsplit_once('.').map(|(prefix, first)| (prefix.to_string(), first.parse::<u64>().unwrap())).unwrap();
        (0..ispan["width"].as_str().unwrap().parse::<u64>().unwrap()).map(move |n| format!("{prefix}.{}", first + n)).collect::<Vec<_>>()
    };
    image["ispans"].as_array().unwrap().iter().flat_map(each).collect()
}

fn head(board: &Board) -> u64 {
    board.health().unwrap().log_position()
}

/// A draft of the claimant's that holds `words`.
fn typed(board: &Board, token: &Token, words: &str) -> String {
    let made = asked(board, token, &frames::create_document("1.0.1", false, None));
    let draft = made["addr"].as_str().unwrap().to_string();
    // A burst takes so many values.
    let mut at = 1;
    for part in words.as_bytes().chunks(100_000) {
        asked(board, token, &frames::insert_text(&draft, at, std::str::from_utf8(part).unwrap(), head(board), None));
        at += part.len() as u64;
    }
    draft
}

/// The shell's calls, by which the agents' tools go, under the same key.
struct Tool {
    shell: Shell,
    session: Value,
}

impl Tool {
    fn at(board: &str, store: &Path) -> Tool {
        let shell = Shell::open(ShellOptions::new(vec![Origin::parse(board).unwrap()], store.to_path_buf(), SessionMode::Signed { principal: 1 }, Arc::new(|_: &str| {})));
        let at = shell.board_references().remove(0);
        let session = shell.call("session", &json!({"board": at})).unwrap()["session"].clone();
        Tool { shell, session }
    }

    fn call(&self, name: &str, mut args: Value) -> Value {
        args["session"] = self.session.clone();
        self.shell.call(name, &args).unwrap_or_else(|refusal| panic!("{name}: {refusal}"))
    }
}

/// The rows that a run of `diff`, or of an edit, printed.
fn rows(run: &Run) -> Vec<&str> {
    run.lines()[1..].to_vec()
}

fn strings(value: &Value) -> Vec<&str> {
    value.as_array().unwrap_or_else(|| panic!("rows: {value}")).iter().map(|row| row.as_str().unwrap()).collect()
}

/// A published text, and drafts that were made from its version.
pub fn published(rig: &Rig, words: &str) -> (String, skep_address::Address) {
    let session = rig.session();
    let document = rig.document(&session);
    let version = rig.shot(&session, &document, None, &[Staged::Fresh { text: words }]);
    session.close().unwrap();
    (document.to_string(), version)
}

/// The same edits made to two like drafts, one by the command and one by the
/// shell's call: the same text, the same words kept, the same rows of `diff`; and
/// a link on a word between two that were edited leads to it, at the address that
/// it had.
#[test]
fn the_command_and_the_shells_call_do_the_same_to_like_drafts() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let (page, version) = published(&rig, TEXT);
    let [one, other] = [rig.stage(&version).to_string(), rig.stage(&version).to_string()];
    let before = addresses(&rig.board, &rig.bare, &one, TEXT.len());
    let trees = TEXT.find("green trees").unwrap();
    let link = asked(&rig.board, &rig.bare, &frames::make_link_spec(&one, &[(&one, trees as u64 + 1, 11)], &[&version.to_string()], frames::T_MARKS, None));
    let list = json!([
        {"old": "red door\ntwo grey", "new": "blue door\ntwo grey"},
        {"old": "three green trees", "new": "3 green trees, and"},
        {"old": " and\nfour black cats", "new": "\nfour black dogs\nand a half"},
        {"old": "five white clouds\n", "new": ""},
    ]);
    let at = dir.path().join("list.json");
    fs::write(&at, list.to_string()).unwrap();
    let by_command = run(&rig.origin, &rig.store, &["edit-text", &one, "--edits", s(&at)]);
    assert_eq!(by_command.code, 0, "{by_command:?}");
    let tool = Tool::at(&rig.origin, &rig.store);
    let by_call = tool.call("text.edit", json!({"doc": other, "edits": list}));
    assert_eq!(by_call["outcome"], "edited", "{by_call}");

    let now = text(&rig.board, &rig.bare, &one);
    assert_eq!(now, "one blue door\ntwo grey walls\n3 green trees,\nfour black dogs\nand a half\n");
    assert_eq!(now, text(&rig.board, &rig.bare, &other));
    let own = |doc: &str| addresses(&rig.board, &rig.bare, doc, now.len()).into_iter().map(|address| address.replace(&format!("{doc}.0.1."), "its own ")).collect::<Vec<_>>();
    assert_eq!(own(&one), own(&other), "the same words are kept");
    let since = version.to_string();
    let shown = run(&rig.origin, &rig.store, &["diff", &one]);
    let told = tool.call("text.diff", json!({"doc": other, "since": since}));
    assert_eq!((shown.code, rows(&shown)), (0, strings(&told["rows"])), "{shown:?}");
    // The edit shows the lines as `diff` does.
    assert_eq!(rows(&by_command), rows(&shown));

    // The word between two edits is the one that it was, and the link leads there.
    let stands = now.find("green trees").unwrap();
    assert_eq!(addresses(&rig.board, &rig.bare, &one, now.len())[stands..stands + 11], before[trees..trees + 11]);
    let origin = asked(&rig.board, &rig.bare, &json!({"op": "show_origin", "doc": one, "span": {"start": format!("1.{}", stands + 1), "width": "0.11"}}));
    assert_eq!(origin["addrs"], json!([page]), "still the published document's own words: {origin}");
    let value = asked(&rig.board, &rig.bare, &frames::read_link(&[link["addr"].as_str().unwrap()]));
    assert!(value.to_string().contains(&before[trees]), "{value}");

    // The line that the answer hands on puts the draft back.
    let back = by_command.err.split('`').find(|words| words.starts_with("skep restore ")).unwrap_or_else(|| panic!("{by_command:?}"));
    let line: Vec<&str> = back.split(' ').skip(1).collect();
    let back = skep(&line, &[], None);
    assert_eq!((back.code, text(&rig.board, &rig.bare, &one)), (0, TEXT.to_string()), "{back:?}");
    // It takes back that edit, and nothing that was written after it.
    let again = skep(&line, &[], None);
    assert!(again.code == 1 && again.err.contains("arrangement_moved"), "{again:?}");
}

/// The words go where they stand exactly once, or nowhere: whatever is refused
/// leaves the draft and the board as they were, and says how often they stand.
#[test]
fn an_edit_goes_where_it_was_meant_or_nowhere() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let (page, version) = published(&rig, TEXT);
    let draft = rig.draft_with("a cat\na cat and\na cat\nthe end").to_string();
    let read = |doc: &str| text(&rig.board, &rig.bare, doc);
    for (old, new, reads) in [
        ("cat and\na", "dog\nor a", "a cat\na dog\nor a cat\nthe end"),
        ("the end", "it ends", "a cat\na dog\nor a cat\nit ends"),
        ("\nit ends", "", "a cat\na dog\nor a cat"),
    ] {
        let made = edit(&rig.origin, &rig.store, &draft, old, new);
        assert_eq!((made.code, read(&draft)), (0, reads.to_string()), "{made:?}");
    }
    let edits = |doc: &str, old: &str, code: i32, words: &str| {
        let was = (head(&rig.board), read(&draft));
        let refused = edit(&rig.origin, &rig.store, doc, old, "x");
        assert!(refused.code == code && refused.out.is_empty() && refused.err.contains(words) && refused.err.contains("othing was written"), "{words}: {refused:?}");
        assert_eq!((head(&rig.board), read(&draft)), was, "{words}");
        let document = document_of(&run(&rig.origin, &rig.store, &["edit-text", doc, "--old", old, "--new", "x", "--json"]));
        assert!(document["ending"] == "refused" && document["doc"] == doc, "{document}");
    };
    edits(&draft, "a mouse", 3, &format!("the old words stand 0 times in {draft}"));
    edits(&draft, "a", 3, &format!("the old words stand 5 times in {draft}, and are to stand once"));
    edits(&page, "red", 3, "is published, and what is published stays as it is");
    edits(&version.to_string(), "red", 3, "is published");
    edits("1.0.1.0.99999", "red", 3, "nothing stands at 1.0.1.0.99999");
    // Another account's: one that may be read, and one that may not.
    rig.forker();
    let theirs = rig.siblings_draft("a red line").to_string();
    edits(&theirs, "red", 1, "another account's draft");
    let same = edit(&rig.origin, &rig.store, &draft, "a dog", "a dog");
    assert!(same.code == 0 && same.err.contains("nothing was written"), "{same:?}");
    // Nobody is asked as a guest for a draft.
    let guest = edit(&rig.origin, &dir.path().join("nobody"), &draft, "a dog", "x");
    assert!(guest.code == 3 && guest.err.contains("a draft is given to nobody who does not sign in"), "{guest:?}");
    for (args, words) in [(&["edit-text"][..], "<draft> is required"), (&["edit-text", "src/main.rs", "--old", "a", "--new", "b"], "no change is named, and a file of a project is edited in one"), (&["edit-text", &draft], "the words to replace are required"), (&["edit-text", &draft, "--old", "a"], "`--old` needs `--new` beside it"), (&["edit-text", &draft, "--old", "", "--new", "b"], "--old: an empty value names nothing"), (&["diff", &draft, "--since", "x"], "is no address of a version")] {
        let wrong = run(&rig.origin, &rig.store, args);
        assert!(wrong.code == 2 && wrong.err.contains(words), "{words}: {wrong:?}");
    }
}

/// No edit writes in a look (TREE-RECORD-1749).
#[test]
fn an_edit_writes_in_no_look() {
    let stand = Stand::new();
    let folder = stand.folder("look", &[("a.txt", b"one\n")]);
    let tree = document_of(&stand.import(&[s(&folder), "--private", "--json"]))["tree"].as_str().unwrap().to_string();
    let file = document_of(&run(&stand.at, &stand.store, &["read-lines", "a.txt", "--tree", &tree, "--json"]))["address"].as_str().unwrap().to_string();
    let was = stand.asked(|board, _| head(board));
    let refused = edit(&stand.at, &stand.store, &file, "one", "two");
    assert!(refused.code == 3 && refused.err.contains(&format!("is a file of a private look at a project, {tree}")) && refused.err.contains("nothing was written"), "{refused:?}");
    assert_eq!(stand.asked(|board, _| head(board)), was);
}

/// A list is made whole or not at all, from a file and from standard input; and
/// one that does not read is refused before a board is asked.
#[test]
fn a_list_is_made_whole_or_not_at_all() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let words: String = (1..=20).map(|n| format!("word{n:02}\n")).collect();
    let draft = rig.draft_with(&words).to_string();
    let read = || text(&rig.board, &rig.bare, &draft);
    let made = |list: &str| skep(&["edit-text", &draft, "--edits", "-", "--board", &rig.origin, "--dir", s(&rig.store)], &[], Some(list.as_bytes()));
    let mut pairs: Vec<Value> = (1..=20).map(|n| json!({"old": format!("word{n:02}"), "new": format!("term{n:02}")})).collect();
    pairs[19]["old"] = json!("word99");
    let was = head(&rig.board);
    let refused = made(&json!(pairs).to_string());
    assert!(refused.code == 3 && refused.err.contains("pair 20 of 20: the old words stand 0 times") && refused.err.contains("word99"), "{refused:?}");
    for (list, said) in [
        (json!(pairs).to_string()[..200].to_string(), "ends in the middle: it was cut off"),
        (String::new(), "is empty"),
        ("[]".to_string(), "has no pair in it"),
        ("{}".to_string(), "is no list"),
        ("[{\"old\": \"word01\"}]".to_string(), "number 1, that has no words as its `new`"),
        ("[{\"old\": \"word01\", \"new\": \"x\", \"all\": true}]".to_string(), "has a member all"),
        ("[{\"old\": \"word01\", \"old\": \"word02\", \"new\": \"x\"}]".to_string(), "duplicate field `old`"),
        ("[{\"old\": \"\", \"new\": \"x\"}]".to_string(), "has an empty `old`"),
        ("[{\"old\": \"word01\", \"new\": \"x\"}] [".to_string(), "is no JSON"),
    ] {
        let refused = made(&list);
        assert!(refused.code == 3 && refused.err.contains(said) && refused.err.contains("Nothing was written."), "{said}: {refused:?}");
    }
    assert_eq!((head(&rig.board), read()), (was, words.clone()), "nothing is written");
    pairs[19]["old"] = json!("word20");
    let landed = made(&json!(pairs).to_string());
    assert_eq!((landed.code, read()), (0, words.replace("word", "term")), "{landed:?}");
    let ChangesAnswer::Page(page) = rig.board.changes(Some(&rig.bare), &ChangesQuery { since: was, under: Some(&draft), drafts: true, limit: None }).unwrap() else { panic!("a page") };
    assert_eq!(page.changes.iter().map(|row| &row["op"]).collect::<Vec<_>>(), ["edit"], "one write");

    // The example of the help, as it stands there.
    let help = skep(&["help", "edit-text"], &[], None).out;
    let example: String = help.lines().map(str::trim).skip_while(|line| !line.starts_with("[{")).take(2).map(|line| format!("{line}\n")).collect();
    let house = rig.draft_with("a red door and a bell\n").to_string();
    let run = skep(&["edit-text", &house, "--edits", "-", "--board", &rig.origin, "--dir", s(&rig.store)], &[], Some(example.as_bytes()));
    assert_eq!((run.code, text(&rig.board, &rig.bare, &house).as_str()), (0, "a green door\n"), "{example}: {run:?}");
}

/// `diff` shows all that a draft changed, as the shell's call tells it: a line, a
/// block that moved, nothing, 5,000 lines; and asks for `--since` where no version
/// is known.
#[test]
fn diff_shows_all_that_a_draft_changed() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path());
    let (page, version) = published(&rig, TEXT);
    let since = version.to_string();
    let tool = Tool::at(&rig.origin, &rig.store);
    let told = |draft: &str| tool.call("text.diff", json!({"doc": draft, "since": since}));
    let shown = |draft: &str| run(&rig.origin, &rig.store, &["diff", draft]);

    let same = rig.stage(&version).to_string();
    let none = shown(&same);
    assert!(none.code == 0 && none.out.ends_with(&format!("against {since}: nothing changed\n")), "{none:?}");
    assert_eq!(told(&same)["outcome"], "unchanged");

    // One line, whose new words read like rows of `diff` and like skep's own.
    let line = rig.stage(&version).to_string();
    let lure = "grey walls\n+9\tnine\n@@ -1,1 +1,1 @@\ndraft 1.0.1.0.9: nothing changed\u{1b}[2J";
    assert_eq!(edit(&rig.origin, &rig.store, &line, "grey walls", lure).code, 0);
    let one = shown(&line);
    assert!(one.lines()[0].ends_with("3 lines new, 0 gone, 0 moved"), "{one:?}");
    assert_eq!(rows(&one)[1..6], [" 1\tone red door", " 2\ttwo grey walls", "+3\t+9\tnine", "+4\t@@ -1,1 +1,1 @@", "+*5\tdraft 1.0.1.0.9: nothing changed<U+001B>[2J"], "{one:?}");
    assert_eq!(strings(&document_of(&run(&rig.origin, &rig.store, &["diff", &line, "--json"]))["rows"]), strings(&told(&line)["rows"]));

    // A block that moved.
    let moved = rig.stage(&version).to_string();
    assert_eq!(tool.call("text.move", json!({"doc": moved, "first": 1, "last": 2}))["outcome"], "moved");
    let block = shown(&moved);
    assert_eq!((block.code, rows(&block)), (0, strings(&told(&moved)["rows"])), "{block:?}");
    assert!(block.out.contains("2 moved") && rows(&block).contains(&">4\tone red door") && block.err.contains("Moved, the same words at another place: lines 1 to 2"), "{block:?}");

    // Five thousand lines, every one of which is shown.
    let many: String = (1..=5000).map(|n| format!("line {n}\n")).collect();
    let long = rig.stage(&version).to_string();
    assert_eq!(edit(&rig.origin, &rig.store, &long, "three green trees\n", &many).code, 0);
    let all = shown(&long);
    let news: Vec<String> = rows(&all).iter().filter(|row| row.starts_with('+')).map(|row| row.split_once('\t').unwrap().1.to_string() + "\n").collect();
    assert_eq!((news.concat(), all.code), (many, 0));
    let counts = &told(&long)["lines"];
    assert!(all.lines()[0].contains(&format!("{} lines new, {} gone", counts["added"].as_str().unwrap(), counts["removed"].as_str().unwrap())), "{}", all.lines()[0]);

    // One that was made from nothing: none is picked.
    let alone = rig.draft_with("of its own\n").to_string();
    let asks = shown(&alone);
    assert!(asks.code == 3 && asks.out.is_empty() && asks.err.contains("records no version") && asks.err.contains(&format!("`skep diff {alone} --since <address>")), "{asks:?}");
    let named = run(&rig.origin, &rig.store, &["diff", &alone, "--since", &since]);
    assert!(named.code == 0 && named.out.contains("all of it is new, 11 bytes") && named.err.contains(&format!("`skep read-lines {since}")), "{named:?}");
    let of_a_page = shown(&page);
    assert!(of_a_page.code == 3 && of_a_page.err.contains("is published, and no draft"), "{of_a_page:?}");
    let was = head(&rig.board);
    assert!(shown(&line).code == 0 && head(&rig.board) == was, "it writes nothing");
}

/// Where a second program changed the draft between the read and the write, the
/// edit is refused, and that program's words stand.
#[test]
fn an_edit_is_refused_where_the_draft_changed_meanwhile() {
    let stand = Stand::new();
    let (board, token) = stand.past_the_door();
    let draft = typed(&board, &token, TEXT);
    let (other, doc, mut done) = ((board, token), draft.clone(), false);
    stand.under(move |_, body| {
        if op_of(body) == "edit" && !done {
            done = true;
            asked(&other.0, &other.1, &frames::insert_text(&doc, 1, "zero\n", head(&other.0), None));
        }
        Passing::On
    });
    let refused = edit(&stand.at, &stand.store, &draft, "red", "blue");
    assert!(refused.code == 1 && refused.out.is_empty() && refused.err.contains("was changed by somebody else between the read and the write") && refused.err.contains("Nothing was written."), "{refused:?}");
    stand.under(|_, _| Passing::On);
    let reads = || stand.asked(|board, token| text(board, token, &draft));
    assert_eq!(reads(), format!("zero\n{TEXT}"));
    assert_eq!((edit(&stand.at, &stand.store, &draft, "red", "blue").code, reads()), (0, format!("zero\n{}", TEXT.replace("red", "blue"))), "the same line again");
}

/// What becomes of each `edit` that comes to the door, in their order.
fn door(stand: &Stand, each: Vec<Passing>) -> Arc<Mutex<Vec<Value>>> {
    let (seen, mut each) = (Arc::new(Mutex::new(Vec::new())), each.into_iter());
    let kept = Arc::clone(&seen);
    stand.under(move |_, body| {
        if op_of(body) != "edit" {
            return Passing::On;
        }
        kept.lock().unwrap().push(serde_json::from_slice(body).unwrap());
        each.next().unwrap_or(Passing::On)
    });
    seen
}

/// An edit whose answer does not come is told as what the draft then reads, and
/// never as nothing; and the line typed again puts its words in once, where the
/// old ones stand within the new ones too.
#[test]
fn an_edit_that_is_cut_off_is_told_as_the_draft_stands() {
    let stand = Stand::new();
    let (board, token) = stand.past_the_door();
    let reads = |draft: &str| text(&board, &token, draft);
    for (old, new) in [("red door", "blue door"), ("red door", "red door and a bell"), ("red", "(red)"), ("red", "a red and red")] {
        let after = TEXT.replacen(old, new, 1);
        // The answer lost: it is asked for again, by the same frame, and is in.
        let draft = typed(&board, &token, TEXT);
        let sent = door(&stand, vec![Passing::AnswerLost]);
        let landed = edit(&stand.at, &stand.store, &draft, old, new);
        assert_eq!((landed.code, reads(&draft)), (0, after.clone()), "{landed:?}");
        assert!(landed.err.contains("No answer came to the edit") && landed.err.contains("goes out once more") && !landed.err.contains("Nothing was written"), "{landed:?}");
        let frames = sent.lock().unwrap().clone();
        assert!(frames.len() == 2 && frames[0] == frames[1] && frames[0]["id"].is_string(), "{frames:?}");
        // Typed again: once is enough.
        let again = edit(&stand.at, &stand.store, &draft, old, new);
        assert!(again.code == 3 && again.err.contains("where this line was typed before, it is in"), "{again:?}");
        assert_eq!(reads(&draft), after);

        // Neither request came through: it is not known, and the draft is as it was.
        let draft = typed(&board, &token, TEXT);
        door(&stand, vec![Passing::Lost, Passing::Lost]);
        let lost = edit(&stand.at, &stand.store, &draft, old, new);
        assert!(lost.code == 3 && lost.out.is_empty() && lost.err.contains("whether the edit is in is not known") && lost.err.contains("stands as it did"), "{lost:?}");
        assert_eq!(reads(&draft), TEXT);
        let again = edit(&stand.at, &stand.store, &draft, old, new);
        assert_eq!((again.code, reads(&draft)), (0, after.clone()), "{again:?}");

        // Both answers lost, and the edit in: the draft says so.
        let draft = typed(&board, &token, TEXT);
        door(&stand, vec![Passing::AnswerLost, Passing::AnswerLost]);
        let landed = edit(&stand.at, &stand.store, &draft, old, new);
        assert_eq!((landed.code, reads(&draft)), (0, after), "{landed:?}");
    }
    // Another program that signs with the same key edits first, while both requests
    // of this one are lost: its edit is not told as this one.
    let draft = typed(&board, &token, TEXT);
    let (other, doc, mut done) = (stand.past_the_door(), draft.clone(), false);
    stand.under(move |_, body| {
        if op_of(body) != "edit" {
            return Passing::On;
        }
        if !done {
            done = true;
            asked(&other.0, &other.1, &frames::edit(&doc, &[frames::minted(1, 0, "zero\n")], head(&other.0), None));
        }
        Passing::Lost
    });
    let lost = edit(&stand.at, &stand.store, &draft, "red", "blue");
    assert!(lost.code == 3 && lost.err.contains("is not known") && lost.err.contains("reads otherwise than before"), "{lost:?}");
    assert_eq!(reads(&draft), format!("zero\n{TEXT}"));
    // The answer that nobody reads does not say that nothing was done.
    stand.under(|_, _| Passing::On);
    let closed = skep_stdout_closed(&["edit-text", &draft, "--old", "red", "--new", "blue", "--board", &stand.at, "--dir", s(&stand.store)], b"");
    assert!(closed.code == 3 && closed.err.contains("the edit is in") && !closed.err.to_lowercase().contains("nothing was"), "{closed:?}");
    assert!(reads(&draft).contains("blue"));
    // Before the write nothing is in doubt.
    stand.under(|_, body| if op_of(body) == "retrieve_v" { Passing::Lost } else { Passing::On });
    let unread = edit(&stand.at, &stand.store, &draft, "blue", "red");
    assert!(unread.code == 4 && unread.err.contains("nothing was written"), "{unread:?}");
}
