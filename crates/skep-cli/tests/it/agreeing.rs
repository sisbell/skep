//! NOTHING GOES PUBLIC OR TO A READER WITHOUT ITS STATEMENT SAID AND A YES TO IT
//! (CLIENT-2978, SOURCE-CLIENT-1291): at `share` and at `merge --publish`, and what `seal`
//! says on the run that acts. A LINE WITH NO YES says what it would do, on which board and
//! under which account, gives a digest and writes nothing; THE YES does just that, and
//! the statement stands ahead of the write; ANOTHER STATEMENT'S YES is none, that of a line
//! from before a share was taken back among them, and that of the same line at a copy of
//! the board; WHAT CHANGED MEANWHILE is seen before the write, or by the board at the write,
//! and nothing is written; WHAT IS PUBLIC ALREADY is found by the line that was cut off; and
//! IN A PROJECT'S FOLDER each command goes by that project's board, whatever a variable says.

use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use skep_client::board::{acked_addr, acked_at, frames, Board, Token};

use crate::change::publishes;
use crate::common::{digest_in, s, skep, skep_in, Passing, Run};
use crate::import::{op_of, Stand};
use crate::merge::{Rig, Staged};
use crate::publish::at_a_terminal;
use crate::sealing::Made;

const READER: &str = "1.0.1.1";

/// The one document that a run printed, however it ended.
#[track_caller]
fn answer(run: &Run) -> Value {
    assert_eq!(run.out.lines().count(), 1, "one document: {run:?}");
    serde_json::from_str(&run.out).unwrap_or_else(|e| panic!("{e}: {run:?}"))
}

/// The digest of a run that waits for a yes, and has written nothing.
#[track_caller]
fn waits(run: &Run) -> String {
    let digest = digest_in(run).unwrap_or_else(|| panic!("no digest: {run:?}"));
    assert!(digest.len() == 64 && run.err.contains(&format!("`--yes={digest}`, on the same line")), "{run:?}");
    assert_eq!(answer(run)["next"], Value::Null, "no next command: {run:?}");
    digest
}

/// `skep <args>` at `stand`, as it is typed.
fn at(stand: &Stand, args: &[&str]) -> Run {
    skep(&[args, &["--board", &stand.at, "--dir", s(&stand.store)]].concat(), &[], None)
}

fn head(stand: &Stand) -> u64 {
    stand.past_the_door().0.health().unwrap().log_position()
}

fn acked(board: &Board, token: &Token, frame: Value) -> Value {
    Rig::acked(board.op(Some(token), &frame))
}

/// A private draft that says `words`.
fn draft(stand: &Stand, words: &str) -> String {
    let (board, token) = stand.past_the_door();
    let made = acked(&board, &token, json!({"op": "create_new_document", "account": "1.0.1"}));
    let draft = acked_addr(&made).unwrap().to_string();
    types(&board, &token, &draft, words);
    draft
}

/// Types `words` at the start of `draft`: the position.
fn types(board: &Board, token: &Token, draft: &str, words: &str) -> u64 {
    types_at(board, token, draft, 1, words)
}

/// Types `words` at `position` of `draft`: the board's position.
fn types_at(board: &Board, token: &Token, draft: &str, position: u64, words: &str) -> u64 {
    let as_of = board.health().unwrap().log_position();
    acked_at(&acked(board, token, json!({"op": "insert", "doc": draft, "at": {"subspace": "1", "ordinal": position.to_string()}, "values": [words], "as_of": as_of}))).unwrap()
}

/// Asserts that the statement's `opening` stands on stderr ahead of `behind`.
#[track_caller]
fn ahead(run: &Run, opening: &str, behind: &str) {
    let find = |words: &str| run.err.find(words).unwrap_or_else(|| panic!("`{words}`: {}", run.err));
    assert!(find(opening) < find(behind), "{}", run.err);
}

// ── share ─────────────────────────────────────────────────────────────────

/// EACH FORM OF A SHARE says in the first sentence of its statement what is opened, to
/// whom, on which board and until when, and writes nothing until the digest of that is on
/// the line; then the statement stands ahead of the write, and the answer gives the line
/// that takes it back, with no yes on it. A bare yes, and the yes to any other statement,
/// write nothing.
#[test]
fn a_share_waits_for_a_yes_to_just_that() {
    let stand = Stand::new();
    let (one, other) = (draft(&stand, "one"), draft(&stand, "other"));
    let forms = [
        (vec!["--doc", one.as_str(), "--to", READER], format!("This opens the draft {one} (first line: \"one\"), with all of its past and whatever is written in it later, to {READER} (no key name: it has no key of its own), on the board {}, until you take it back.", stand.at)),
        (vec!["--doc", other.as_str(), "--to", READER], format!("This opens the draft {other} ")),
        (vec!["--doc", one.as_str(), "--privash"], format!("This opens the draft {one} (first line: \"one\"), with all of its past and whatever is written in it later, to every account on the board {}, those that join later among them and never a guest, until you take it back.", stand.at)),
        (vec!["--whole-account", "--to", READER], format!("This opens everything of yours under 1.0.1, each draft that you have there now and each that you write there later, with all of its past, to {READER} (no key name: it has no key of its own), on the board {}, until you take it back.", stand.at)),
    ];
    let before = head(&stand);
    let line = |form: &[&str], yes: &[&str]| at(&stand, &[&["share"], form, yes].concat());
    let digests: Vec<String> = forms
        .iter()
        .map(|(form, opens)| {
            let run = line(form, &[]);
            let digest = waits(&run);
            let said = answer(&run);
            assert!(said["statement"][0].as_str().unwrap().starts_with(opens), "{said}");
            assert_eq!((&said["board"], &said["account"], &said["outcome"]), (&json!(stand.at), &json!("1.0.1"), &json!("refused")));
            assert!(run.err.contains(opens.as_str()) && run.err.contains("Your account 1.0.1 shares it, and that stays on the public record"), "{}", run.err);
            assert!(run.err.contains("puts the statement to that person first"), "{}", run.err);
            assert_eq!(waits(&line(form, &[])), digest, "the same statement, the same digest");
            digest
        })
        .collect();
    for (k, (form, _)) in forms.iter().enumerate() {
        assert_eq!(line(form, &["--yes"]).code, 2, "a bare yes names no statement");
        for (_, another) in digests.iter().enumerate().filter(|(other, _)| *other != k) {
            let run = line(form, &[&format!("--yes={another}")]);
            assert_eq!((waits(&run), answer(&run)["outcome"].as_str()), (digests[k].clone(), Some("restated")), "{run:?}");
        }
    }
    assert_eq!(head(&stand), before, "nothing was written");
    // A write elsewhere, and in the draft itself, is none of the statement's.
    let (board, token) = stand.past_the_door();
    types(&board, &token, &one, "more ");
    for (k, ((form, opens), digest)) in forms.iter().zip(&digests).enumerate() {
        let mut digest = digest.clone();
        // The two last open again what was taken back here ahead of them, and say so.
        if k >= 2 {
            let run = line(form, &[&format!("--yes={digest}")]);
            assert_eq!(answer(&run)["outcome"], json!("restated"), "{run:?}");
            assert!(run.err.contains("before, by taking back"), "{}", run.err);
            digest = waits(&run);
        }
        let run = line(form, &[&format!("--yes={digest}")]);
        let shared = answer(&run);
        assert_eq!((run.code, &shared["outcome"]), (0, &json!("done")), "{run:?}");
        ahead(&run, opens.split(" (first line").next().unwrap(), if form.contains(&"--privash") { "the draft is now privashed" } else { "shared: " });
        let back = shared["take_back"].as_str().unwrap();
        assert!(run.err.contains(back) && !back.contains("--yes"), "{}", run.err);
        let undone = skep(&back.split(' ').skip(1).collect::<Vec<_>>(), &[], None);
        assert_eq!((undone.code, &answer(&undone)["revokes"]), (0, &shared["at"]), "{undone:?}");
    }
}

/// A SHARE THAT WAS TAKEN BACK is opened again by no line from before: the
/// statement names the withdrawal, so the digest is another's. So it goes at each turn.
/// While the share stands the same line finds it, whatever yes is on it.
#[test]
fn a_line_from_before_a_share_was_taken_back_opens_nothing() {
    let stand = Stand::new();
    let doc = draft(&stand, "one");
    let line = |yes: &str| at(&stand, &["share", "--doc", &doc, "--to", READER, &format!("--yes={yes}")]);
    let mut old: Vec<String> = Vec::new();
    for _ in 0..3 {
        let digest = waits(&at(&stand, &["share", "--doc", &doc, "--to", READER]));
        assert!(!old.contains(&digest));
        old.push(digest.clone());
        let grant = answer(&line(&digest))["at"].as_str().expect("the grant").to_string();
        for yes in &old {
            let found = line(yes);
            assert_eq!((found.code, &answer(&found)["outcome"], &answer(&found)["at"]), (0, &json!("unchanged"), &json!(grant)), "{found:?}");
        }
        let taken = answer(&at(&stand, &["share", "--revoke", &grant]))["at"].as_str().expect("the withdrawal").to_string();
        let before = head(&stand);
        for yes in &old {
            let run = line(yes);
            assert_eq!((run.code, &answer(&run)["outcome"], &answer(&run)["follows"]), (3, &json!("restated"), &json!(taken)), "{run:?}");
            assert!(run.err.contains(&format!("You took this same share back before, by the record {taken}")), "{}", run.err);
        }
        assert_eq!(head(&stand), before, "nothing was written");
    }
}

/// WHAT WOULD BE REFUSED is refused before the statement (PUB-3025), so no digest is given
/// for it.
#[test]
fn a_share_that_would_be_refused_has_no_statement() {
    let stand = Stand::new();
    let doc = draft(&stand, "one");
    let before = head(&stand);
    for (form, why) in [
        (&["--doc", doc.as_str(), "--to", "1.0.9"][..], "not_an_account"),
        (&["--doc", &doc, "--to", "1.0.1"], "to_yourself"),
        // The board says this one, and the others are skep's own to say.
        (&["--doc", "1.0.1.0.999", "--to", READER], "doc_not_registered"),
        (&["--doc", "1.0.1.0.1", "--privash"], "not_a_draft"),
        (&["--doc", "1.0.1.0.1", "--to", READER], "not_a_draft"),
    ] {
        let run = at(&stand, &[&["share"], form].concat());
        assert!(run.code == if why == "doc_not_registered" { 1 } else { 3 } && run.out.is_empty() && run.err.contains(why) && !run.err.contains("This opens"), "{run:?}");
    }
    assert_eq!(head(&stand), before);
}

/// THE SHARE IS WRITTEN OVER THE STATE THAT ITS STATEMENT NAMED (PUB-3030), and
/// what is told is what stands once its key was read again (PUB-3032): another of
/// the owner's devices shares the same and takes it back between the statement and the
/// write, or shares it as the write is on its way, or has taken it back by then.
#[test]
fn a_share_that_was_overtaken_says_what_stands() {
    // Behind the statement: the state of the key is read once more, and is another.
    let stand = Stand::new();
    let doc = draft(&stand, "one");
    let digest = waits(&at(&stand, &["share", "--doc", &doc, "--to", READER]));
    let is_a_read_of_the_key = |body: &[u8]| op_of(body) == "issued_grants";
    let by_another = |stand: &Stand, takes_back: bool| {
        let past = crate::common::origin(stand._daemon.port());
        let (store, doc) = (stand.store.clone(), doc.clone());
        move || {
            let line = |args: &[&str]| skep(&[args, &["--board", &past, "--dir", s(&store), "--principal", "1", "--key", s(&key_of(&store))]].concat(), &[], None);
            let first = line(&["share", "--doc", &doc, "--to", READER]);
            let shared = line(&["share", "--doc", &doc, "--to", READER, &format!("--yes={}", digest_in(&first).unwrap_or_else(|| panic!("{first:?}")))]);
            let grant = answer(&shared)["at"].as_str().unwrap_or_else(|| panic!("{shared:?}")).to_string();
            if takes_back {
                assert_eq!(line(&["share", "--revoke", &grant]).code, 0);
            }
            grant
        }
    };
    let (reads, other) = (Arc::new(AtomicUsize::new(0)), by_another(&stand, true));
    let counted = Arc::clone(&reads);
    stand.under(move |_, body| {
        // The first read is the statement's, and the second the one behind the yes.
        if is_a_read_of_the_key(body) && counted.fetch_add(1, Ordering::SeqCst) == 1 {
            other();
        }
        Passing::On
    });
    let run = at(&stand, &["share", "--doc", &doc, "--to", READER, &format!("--yes={digest}")]);
    stand.under(|_, _| Passing::On);
    assert!(reads.load(Ordering::SeqCst) >= 2, "the premise");
    assert_eq!((run.code, &answer(&run)["outcome"]), (3, &json!("restated")), "{run:?}");
    assert!(run.err.contains("You took this same share back before") && !run.err.contains("\nshared: "), "{}", run.err);

    // As the write is on its way.
    for takes_back in [false, true] {
        let digest = waits(&at(&stand, &["share", "--doc", &doc, "--to", READER]));
        let (other, stood) = (by_another(&stand, takes_back), Arc::new(std::sync::Mutex::new(String::new())));
        let kept = Arc::clone(&stood);
        let mut done = false;
        stand.under(move |_, body| {
            if op_of(body) == "make_link" && !std::mem::replace(&mut done, true) {
                *kept.lock().unwrap() = other();
            }
            Passing::On
        });
        let run = at(&stand, &["share", "--doc", &doc, "--to", READER, &format!("--yes={digest}")]);
        stand.under(|_, _| Passing::On);
        let (told, stood) = (answer(&run), stood.lock().unwrap().clone());
        if takes_back {
            assert_eq!((run.code, &told["opens"], &told["outcome"]), (3, &json!(false), &json!("refused")), "{run:?}");
            assert!(run.err.contains("nothing is opened by this") && !run.err.contains("from now on"), "{}", run.err);
        } else {
            assert_eq!((run.code, &told["at"]), (0, &json!(stood)), "the grant that stands is the one named: {run:?}");
            assert!(told["counts_for_nothing"].is_string() && run.err.contains(&format!("the grant is {stood}")), "{run:?}");
            // And that one takes it back.
            let back = told["take_back"].as_str().unwrap().split(' ').skip(1).collect::<Vec<_>>().join(" ");
            assert_eq!(skep(&back.split(' ').collect::<Vec<_>>(), &[], None).code, 0);
        }
    }
}

/// The one key file of `store`.
fn key_of(store: &std::path::Path) -> std::path::PathBuf {
    fs::read_dir(store.join("keys")).unwrap().map(|entry| entry.unwrap().path()).find(|path| path.is_file()).expect("a key")
}

/// A REVOKE says of its one grant that it opens nothing more, and names each other grant
/// over the same draft by which the reader reads on, also where it was revoked before; and
/// that this reader, whose account stands beneath the giver's, reads with none. It asks
/// nothing, at a terminal too.
#[test]
fn a_revoke_names_what_still_lets_the_reader_in() {
    let stand = Stand::new();
    let doc = draft(&stand, "one");
    let shares = |form: &[&str]| {
        let line = [&["share", "--doc", &doc], form].concat();
        let digest = waits(&at(&stand, &line));
        answer(&at(&stand, &[&line[..], &[&format!("--yes={digest}")]].concat()))["at"].as_str().unwrap().to_string()
    };
    let (to_one, to_all) = (shares(&["--to", READER]), shares(&["--privash"]));
    for again in [false, true] {
        let run = at(&stand, &["share", "--revoke", &to_one]);
        assert_eq!((run.code, &answer(&run)["still_open_by"]), (0, &json!([to_all, "tree"])), "{run:?}");
        assert!(run.err.contains(&format!("another grant stands: {to_all}, by which every account on this board reads {doc}")), "{}", run.err);
        assert!(run.err.contains(&format!("{READER} still reads it with no share")) && !run.err.contains("no further"), "{}", run.err);
        assert_eq!(run.err.contains("opens nothing from now on"), !again, "{}", run.err);
    }
    let (code, out, seen) = at_a_terminal(&stand, &["share", "--revoke", &to_all], "");
    assert!(code == 0 && !seen.contains("CONFIRM") && !seen.contains("another grant stands") && seen.contains("Every account above or beneath yours still reads it"), "{seen}");
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["still_open_by"], json!(["tree"]));
}

/// AT A TERMINAL the address is typed under the statement; three slips end the run, which
/// does not say that `no` was typed.
#[test]
fn at_a_terminal_a_share_is_agreed_to_by_the_address() {
    let stand = Stand::new();
    let doc = draft(&stand, "one");
    let before = head(&stand);
    let (code, out, seen) = at_a_terminal(&stand, &["share", "--doc", &doc, "--to", READER], "a\nb\nc\n");
    assert!(code == 3 && out.is_empty() && seen.contains("no yes was given: three answers were typed") && !seen.contains("the typed answer was `no`"), "{seen}");
    assert_eq!(head(&stand), before);
    let (code, _, seen) = at_a_terminal(&stand, &["share", "--doc", &doc, "--to", READER], &format!("{READER}\n"));
    assert!(code == 0 && seen.find("This opens the draft") < seen.find("shared: "), "{seen}");
}

// ── the board ─────────────────────────────────────────────────────────────

/// IN A PROJECT'S FOLDER each of the four that act by an address goes by the folder's board
/// and person, and tells a variable that names others, or a line that does; and a digest
/// that was given at the one board is no yes at another that has the same addresses.
#[test]
fn in_a_projects_folder_the_board_is_the_folders() {
    let here = Stand::of_its_own();
    let there = here.another();
    let folder = here.folder("project", &[("a.txt", b"one\n")]);
    publishes(&here.at, &here.store, &[s(&folder)]);
    let folder_of_there = there.folder("project", &[("a.txt", b"one\n")]);
    publishes(&there.at, &there.store, &[s(&folder_of_there)]);
    let (ours, theirs) = (draft(&here, "one"), draft(&there, "one"));
    assert_eq!(ours, theirs, "the premise: the same address on both");
    let kind = ours.clone();
    let version = |stand: &Stand| {
        let rig = Rig::over(stand);
        let session = rig.session();
        let (d, _, _, daughter) = rig.race(&session);
        session.close().unwrap();
        (d.to_string(), daughter.to_string())
    };
    let ((d, daughter), same) = (version(&here), version(&there));
    assert_eq!((&d, &daughter), (&same.0, &same.1));
    let first = head(&here);
    let (board, token) = here.past_the_door();
    let seen = types(&board, &token, &ours, "two ");
    let env = [("SKEP_BOARD", there.at.as_str()), ("SKEP_PRINCIPAL", "7"), ("SKEP_KEYSTORE", s(&here.store))];
    let typed = |args: &[&str]| skep_in(&folder, args, &env, None);
    let is_of_here = |run: &Run| {
        assert!(run.err.contains("SKEP_BOARD names another board than this folder does") && run.err.contains("SKEP_PRINCIPAL names another principal than this folder does"), "{}", run.err);
        assert!(run.err.contains(&format!(", on the board {}; this folder's record names that principal", here.at)), "{}", run.err);
    };
    let others = head(&there);
    let share = ["share", "--doc", ours.as_str(), "--to", READER];
    let shown = typed(&share);
    is_of_here(&shown);
    assert_eq!(answer(&shown)["board"], json!(here.at));
    let digest = format!("--yes={}", waits(&shown));
    // The line names the other board, and goes there: that is told, and the yes is none.
    let elsewhere = typed(&[&share[..], &["--board", &there.at, "--principal", "1", &digest]].concat());
    assert_eq!((elsewhere.code, &answer(&elsewhere)["outcome"], &answer(&elsewhere)["board"]), (3, &json!("restated"), &json!(there.at)), "{elsewhere:?}");
    assert!(elsewhere.err.contains("This line names another board, and goes by the line"), "{}", elsewhere.err);
    assert_eq!(typed(&[&share[..], &[&digest]].concat()).code, 0);

    let merge = ["merge", "--doc", d.as_str(), "--alternative", &daughter, "--kind", &kind, "--publish"];
    let shown = typed(&merge);
    is_of_here(&shown);
    assert!(answer(&shown)["statement"][0].as_str().unwrap().contains(&format!("on the board {}, under the account 1.0.1", here.at)), "{shown:?}");
    let digest = format!("--yes={}", waits(&shown));
    let elsewhere = typed(&[&merge[..], &["--board", &there.at, "--principal", "1", &digest]].concat());
    assert_eq!((elsewhere.code, &answer(&elsewhere)["outcome"]), (3, &json!("restated")), "{elsewhere:?}");
    assert_eq!(head(&there), others, "nothing was written there");
    assert_eq!(typed(&[&merge[..], &[&digest]].concat()).code, 0);

    let restored = typed(&["restore", &ours, "--at", &first.to_string(), "--as-of", &seen.to_string()]);
    is_of_here(&restored);
    assert_eq!(restored.code, 0, "{restored:?}");
    let allowed = typed(&["allow", "--undo", &ours]);
    is_of_here(&allowed);
    assert_eq!(head(&there), others, "nor was anything by any of the four");
}

/// A BOARD THAT THE FOLDER'S RECORD ALONE NAMES, at which this store never signed in, is
/// sent nothing until the line names it (SOURCE-CLIENT-1745).
#[test]
fn a_board_that_the_folder_alone_names_is_sent_nothing() {
    let (here, mine) = (Stand::new(), Stand::of_its_own());
    let folder = here.folder("project", &[("a.txt", b"one\n")]);
    publishes(&here.at, &here.store, &[s(&folder)]);
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&asked);
    here.under(move |_, _| {
        counted.fetch_add(1, Ordering::SeqCst);
        Passing::On
    });
    for args in [&["share", "--list"][..], &["restore", "1.0.1.0.64", "--at", "3"], &["merge", "--undo", "1.0.1.0.64", "--kind", "1.0.1.0.65"], &["allow", "--undo", "1.0.1.0.64"]] {
        let run = skep_in(&folder, &[args, &["--dir", s(&mine.store)]].concat(), &[], None);
        assert!(run.code == 3 && run.out.is_empty() && run.err.contains(&format!("nothing was sent to the board {}: this folder's record alone names it", here.at)) && run.err.contains(&format!("`--board {}`", here.at)), "{run:?}");
    }
    assert_eq!(asked.load(Ordering::SeqCst), 0);
}

// ── merge ─────────────────────────────────────────────────────────────────

/// Four lines, and where the last of them starts.
const LINES: &str = "the cat sat\nand\nthen\nslept";
const LAST: u64 = 22;

/// A document with a version, a newer one, and one beside that; and what a merge record's
/// kind is.
struct Race {
    doc: String,
    head: String,
    daughter: String,
    kind: String,
    is_of_a_draft: bool,
}

impl Race {
    fn on(stand: &Stand) -> Race {
        let rig = Rig::over(stand);
        let session = rig.session();
        let (doc, _, head, daughter) = rig.race(&session);
        session.close().unwrap();
        Race { doc: doc.to_string(), head: head.to_string(), daughter: daughter.to_string(), kind: rig.draft().to_string(), is_of_a_draft: false }
    }

    /// A document of four lines whose newer version adds `big ` to the first, and a private
    /// draft of the older one in which `words` were typed before the last: so nobody has a
    /// choice to make. The `daughter` is that draft.
    fn of_a_draft(stand: &Stand, words: &str) -> Race {
        let rig = Rig::over(stand);
        let session = rig.session();
        let doc = rig.document(&session);
        let base = rig.shot(&session, &doc, None, &[Staged::Fresh { text: LINES }]);
        let head = rig.shot(&session, &doc, Some((&base, 26)), &[Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "big " }, Staged::Own { from: 5, text: &LINES[4..] }]);
        session.close().unwrap();
        let own = rig.stage(&base).to_string();
        let (board, token) = stand.past_the_door();
        types_at(&board, &token, &own, LAST, words);
        Race { doc: doc.to_string(), head: head.to_string(), daughter: own, kind: rig.draft().to_string(), is_of_a_draft: true }
    }

    /// The line that publishes the merge of the draft.
    fn line_of_the_draft(&self) -> Vec<&str> {
        vec!["merge", "--doc", &self.doc, "--draft", &self.daughter, "--kind", &self.kind, "--publish"]
    }

    fn line<'a>(&'a self, more: &[&'a str]) -> Vec<&'a str> {
        [&["merge", "--doc", &self.doc, "--alternative", &self.daughter, "--kind", &self.kind], more].concat()
    }
}

/// The versions of `doc`, and those beside each.
fn versions(stand: &Stand, doc: &str) -> Vec<String> {
    let (board, token) = stand.past_the_door();
    let stands = |at: &str| crate::change::asked(&board, Some(&token), &frames::doc_metadata(&[at.to_string()]))["docs"][0]["published"] == true;
    let mut out = Vec::new();
    for version in (1..).map(|n| format!("{doc}.{n}")).take_while(|at| stands(at)) {
        out.extend((1..).map(|n| format!("{version}.{n}")).take_while(|at| stands(at)));
        out.push(version);
    }
    out
}

/// A MERGE IS PUBLISHED BY A SECOND RUN: the first says what goes
/// public, where, under whose name and that it is for good, gives a digest and publishes
/// nothing; the digest on the line publishes just that, the statement said ahead of it. A
/// bare yes, and one where nothing is published, are no line; and what is written elsewhere
/// on the board changes nothing.
#[test]
fn a_merge_is_published_once_it_was_agreed_to() {
    let stand = Stand::new();
    let race = Race::on(&stand);
    let (before, stood) = (head(&stand), versions(&stand, &race.doc));
    let run = at(&stand, &race.line(&["--publish"]));
    let digest = waits(&run);
    let opens = format!("This publishes version 3 of {}, for good, right behind {}, on the board {}, under the account 1.0.1 (principal 1).", race.doc, race.head, stand.at);
    let said = answer(&run);
    assert!(said["statement"][0].as_str().unwrap().starts_with(&opens) && said["landed"].is_null() && said["supersedes"] == json!([race.daughter]), "{said}");
    for words in ["is public for good: anyone who can read this board can read it", "marks ", "puts the statement to that person first", "answer the question with the word `publish`"] {
        assert!(run.err.contains(words), "{words}: {}", run.err);
    }
    for (args, why) in [(&["--publish", "--yes"][..], "needs its value joined to it"), (&["--yes=ab"], "belongs to `merge --publish`"), (&["--new", "--yes=ab"], "belongs to `merge --publish`")] {
        let run = at(&stand, &race.line(args));
        assert!(run.code == 2 && run.err.contains(why), "{run:?}");
    }
    let run = at(&stand, &race.line(&["--publish", &format!("--yes={}", "ab".repeat(32))]));
    assert_eq!((waits(&run), &answer(&run)["outcome"]), (digest.clone(), &json!("restated")));
    assert_eq!((head(&stand), versions(&stand, &race.doc)), (before, stood), "nothing was published");
    draft(&stand, "written elsewhere");
    let run = at(&stand, &race.line(&["--publish", &format!("--yes={digest}")]));
    let member = format!("{}.3", race.doc);
    assert_eq!((run.code, &answer(&run)["landed"]["member"], &answer(&run)["outcome"]), (0, &json!(member), &json!("done")), "{run:?}");
    ahead(&run, &opens, &format!("published {member} at position"));
}

/// AT A TERMINAL the word is typed; and where another version came first meanwhile nothing
/// is published, the merge is composed on that one and said anew, and is published by a new
/// word.
#[test]
fn at_a_terminal_a_merge_is_said_anew_where_something_changed() {
    let stand = Stand::new();
    let race = Race::on(&stand);
    let (_, _, seen) = at_a_terminal(&stand, &race.line(&["--publish"]), "no\n");
    assert!(seen.contains("the publication was declined") && versions(&stand, &race.doc).len() == 3, "{seen}");
    let (port, store, dir) = (stand._daemon.port(), stand.store.clone(), stand.dir.path().to_path_buf());
    let again = Race { doc: race.doc.clone(), head: race.head.clone(), daughter: race.daughter.clone(), kind: race.kind.clone(), is_of_a_draft: race.is_of_a_draft };
    let mut done = false;
    stand.under(move |_, body| {
        if op_of(body) == "publish" && !std::mem::replace(&mut done, true) {
            by_another(port, &store, &dir, &again);
        }
        Passing::On
    });
    let (code, out, seen) = at_a_terminal(&stand, &race.line(&["--publish"]), "publish\npublish\n");
    assert_eq!(code, 0, "{seen}");
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["landed"]["member"], json!(format!("{}.4", race.doc)));
    let changed = seen.find("Since this was said something of it has changed, so nothing was published.").unwrap_or_else(|| panic!("{seen}"));
    assert!(seen[..changed].contains("This publishes version 3") && seen[changed..].contains("This publishes version 4"), "{seen}");
    assert_eq!(versions(&stand, &race.doc).len(), 5, "none beside the head");
}

/// Publishes the next version past the door, as `race` has it.
fn by_another(port: u16, store: &std::path::Path, dir: &std::path::Path, race: &Race) -> String {
    let rig = Rig::past(&crate::common::origin(port), store, dir);
    let session = rig.session();
    let (doc, head) = (crate::merge::addr(&race.doc), crate::merge::addr(&race.head));
    let text = if race.is_of_a_draft { LINES } else { "the cat sat" };
    let long = text.len() as u64;
    let made = rig.shot(&session, &doc, Some((&head, long + 4)), &[Staged::Own { from: 1, text: "the " }, Staged::Fresh { text: "new " }, Staged::Own { from: long + 1, text: "big " }, Staged::Own { from: 5, text: &text[4..] }]);
    session.close().unwrap();
    made.to_string()
}

/// A MERGE THAT LOSES A RACE stands nowhere (CLIENT-2504): another version lands
/// between the read of the head and the send, of a side that names no version beside the
/// head too; the board takes nothing. So it goes where the line names the older head
/// itself. The line that is given composes on the newer one, and leads to a statement.
#[test]
fn a_merge_that_another_version_came_before_stands_nowhere() {
    let stand = Stand::new();
    let race = Race::of_a_draft(&stand, "long ");
    let of_a_draft = race.line_of_the_draft();
    let digest = waits(&at(&stand, &of_a_draft));
    let (port, store, dir) = (stand._daemon.port(), stand.store.clone(), stand.dir.path().to_path_buf());
    let again = Race { doc: race.doc.clone(), head: race.head.clone(), daughter: race.daughter.clone(), kind: race.kind.clone(), is_of_a_draft: race.is_of_a_draft };
    let mut done = false;
    stand.under(move |_, body| {
        if op_of(body) == "publish" && !std::mem::replace(&mut done, true) {
            by_another(port, &store, &dir, &again);
        }
        Passing::On
    });
    let run = at(&stand, &[&of_a_draft[..], &[&format!("--yes={digest}")]].concat());
    stand.under(|_, _| Passing::On);
    let newest = format!("{}.3", race.doc);
    assert_eq!(run.code, 1, "the board refused it, and nothing was written: {run:?}");
    assert!(run.err.contains(&format!("nothing was published: {newest} was published first")), "{}", run.err);
    let stood = versions(&stand, &race.doc);
    assert!(stood.len() == 3 && stood.contains(&newest) && !stood.contains(&format!("{}.1", race.head)), "none beside the head: {stood:?}");
    // The older head on the line, and no race at all.
    for yes in [None, Some(format!("--yes={digest}"))] {
        let run = at(&stand, &[&of_a_draft[..], &["--head", &race.head], &yes.iter().map(String::as_str).collect::<Vec<_>>()].concat());
        assert!(run.code == 3 && run.out.is_empty() && run.err.contains(&format!("nothing was published: {newest} was published first")), "{run:?}");
        let on = run.err.lines().map(str::trim).find(|line| line.starts_with("skep merge ")).unwrap_or_else(|| panic!("{}", run.err)).to_string();
        assert!(on.contains(&format!("--head {newest}")) && !on.contains("--yes"), "{on}");
        waits(&skep(&on.split(' ').skip(1).collect::<Vec<_>>(), &[], None));
    }
    assert_eq!(versions(&stand, &race.doc), stood);
}

/// THE ANSWER TO THE PUBLICATION IS LOST, each time it is asked: the same line, and the
/// line that the stop gave, each find the version, name it, have its record written and end
/// 0; so they do once a further version stands, with the yes on the line and without.
#[test]
fn a_merge_whose_answer_was_lost_is_found_by_the_same_line() {
    let stand = Stand::new();
    let rig = Rig::over(&stand);
    // Of a version beside the head, and of a draft: each on a document of its own.
    let (first, second) = (Race::on(&stand), Race::of_a_draft(&stand, "long "));
    for (line, race, long) in [(first.line(&["--publish"]), &first, 11), (second.line_of_the_draft(), &second, 35)] {
        let yes = format!("--yes={}", waits(&at(&stand, &line)));
        stand.under(|_, body| if op_of(body) == "publish" { Passing::AnswerLost } else { Passing::On });
        let cut = at(&stand, &[&line[..], &[&yes]].concat());
        stand.under(|_, _| Passing::On);
        assert!(cut.code == 3 && !cut.err.contains("nothing was published"), "{cut:?}");
        let given = cut.err.lines().map(str::trim).find(|line| line.starts_with("skep merge ")).unwrap_or_else(|| panic!("{}", cut.err)).to_string();
        assert!(!given.contains("--yes"), "{given}");
        let given: Vec<&str> = given.split(' ').skip(1).collect();
        let (member, stood) = (format!("{}.3", race.doc), versions(&stand, &race.doc));
        assert!(stood.contains(&member), "the premise: it stands: {stood:?}");
        let found = |run: Run| {
            assert_eq!((run.code, &answer(&run)["landed"]["member"], &answer(&run)["outcome"]), (0, &json!(member), &json!("unchanged")), "{run:?}");
            assert!(run.err.contains("already holds this merge") && !run.err.contains("This publishes"), "{}", run.err);
            answer(&run)["landed"]["record"].as_str().expect("its record").to_string()
        };
        let record = found(at(&stand, &[&line[..], &[&yes]].concat()));
        for run in [skep(&given, &[], None), at(&stand, &line)] {
            assert_eq!(found(run), record, "one record");
        }
        // Once a further version stands.
        let session = rig.session();
        let (doc, last) = (crate::merge::addr(&race.doc), crate::merge::addr(&member));
        rig.shot(&session, &doc, Some((&last, long)), &[Staged::Fresh { text: "all new" }]);
        session.close().unwrap();
        for run in [skep(&given, &[], None), at(&stand, &line), at(&stand, &[&line[..], &[&yes]].concat())] {
            assert_eq!(found(run), record);
        }
        assert_eq!(versions(&stand, &race.doc).len(), stood.len() + 1);
    }
}

/// WHERE THE BOARD NO LONGER KEEPS WHAT THE MERGE WAS MADE OF, a merge that is public already
/// is told by its version, and that no record of it was written; a read that got no answer
/// is no such thing, and the run ends as one that did not do its work.
#[test]
fn a_merge_that_is_public_is_told_where_its_past_is_gone_and_not_where_a_read_was_lost() {
    let stand = Stand::new();
    let race = Race::of_a_draft(&stand, "long ");
    let line = race.line_of_the_draft();
    let yes = format!("--yes={}", waits(&at(&stand, &line)));
    stand.under(|_, body| if op_of(body) == "publish" { Passing::AnswerLost } else { Passing::On });
    assert_eq!(at(&stand, &[&line[..], &[&yes]].concat()).code, 3);
    let of_the_past = |met: fn() -> Passing| {
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&asked);
        stand.under(move |request, _| {
            if request.contains("/op-at") {
                counted.fetch_add(1, Ordering::SeqCst);
                return met();
            }
            Passing::On
        });
        let run = at(&stand, &[&line[..], &[&yes]].concat());
        stand.under(|_, _| Passing::On);
        assert!(asked.load(Ordering::SeqCst) > 0, "the premise: {run:?}");
        run
    };
    let member = format!("{}.3", race.doc);
    let lost = of_the_past(|| Passing::Lost);
    assert!([3, 4].contains(&lost.code) && lost.out.is_empty(), "{lost:?}");
    let gone = of_the_past(|| Passing::Answered(410, json!({"error": "history_reclaimed", "floor": 9_999_999}).to_string()));
    assert_eq!((gone.code, &answer(&gone)["landed"], &answer(&gone)["outcome"]), (0, &json!({"member": member, "record": null}), &json!("unchanged")), "{gone:?}");
    assert!(gone.err.contains(&format!("{member} already holds this merge")) && gone.err.contains("none was written"), "{}", gone.err);
    let found = at(&stand, &line);
    assert!(found.code == 0 && answer(&found)["landed"]["record"].is_string(), "{found:?}");
}

/// THE DIGEST IS OF THE WORDS THAT GO OUT: another word typed in the draft meanwhile, in the
/// place of one as long, gives another; and the statement shows them. A secret among them has
/// no digest (PUB-3006), and neither has a merge that the board would refuse for its price or
/// its owner.
#[test]
fn a_merges_digest_is_of_its_words_and_none_is_given_over_a_secret() {
    let stand = Stand::new();
    let race = Race::of_a_draft(&stand, "Ann: ");
    let own = race.daughter.as_str();
    let (board, token) = stand.past_the_door();
    let line = race.line_of_the_draft();
    let first = at(&stand, &line);
    let digest = waits(&first);
    assert!(first.err.contains(&format!("becomes public, from {own}: “Ann: ”")) && first.err.contains("5 were private until now and become public"), "{}", first.err);
    acked(&board, &token, json!({"op": "delete", "doc": own, "p": {"subspace": "1", "ordinal": LAST.to_string()}, "width": "5", "as_of": head(&stand)}));
    types_at(&board, &token, own, LAST, "Bob: ");
    let second = at(&stand, &[&line[..], &[&format!("--yes={digest}")]].concat());
    assert!(waits(&second) != digest && answer(&second)["outcome"] == "restated" && second.err.contains("“Bob: ”"), "{second:?}");
    types_at(&board, &token, own, LAST, "é漢 ");
    let third = at(&stand, &line);
    assert!(waits(&third) != waits(&second) && third.err.contains("“é漢 ”"), "each letter as it is: {}", third.err);
    let before = versions(&stand, &race.doc);
    types_at(&board, &token, own, LAST, &format!("{}\n", crate::import::a_token()));
    let stopped = at(&stand, &line);
    assert!(stopped.code == 3 && stopped.out.is_empty() && !stopped.err.contains("digest") && !stopped.err.contains("This publishes"), "{stopped:?}");
    assert_eq!(versions(&stand, &race.doc), before);
}

/// A YES THAT WAS GIVEN AT A COPY OF THE BOARD is none at the board: the chain is one, and
/// the address another.
#[test]
fn a_yes_given_at_a_copy_of_the_board_is_none_at_the_board() {
    let (board, copy) = (Stand::new(), Stand::new());
    let (one, same) = (Race::on(&board), Race::on(&copy));
    assert_eq!((&one.doc, &one.daughter, &one.kind), (&same.doc, &same.daughter, &same.kind), "the premise");
    let digest = format!("--yes={}", waits(&at(&copy, &same.line(&["--publish"]))));
    let run = at(&board, &one.line(&["--publish", &digest]));
    assert_eq!((run.code, &answer(&run)["outcome"]), (3, &json!("restated")), "{run:?}");
    let doc = draft(&board, "one");
    assert_eq!(doc, draft(&copy, "one"));
    let share = ["share", "--doc", doc.as_str(), "--to", READER];
    let digest = format!("--yes={}", waits(&at(&copy, &share)));
    assert_eq!(answer(&at(&board, &[&share[..], &[&digest]].concat()))["outcome"], json!("restated"));
}

/// A MERGE THAT WAS ONLY COMPOSED says that nothing was merged, and gives the lines that
/// land it, each of which does what is said of it.
#[test]
fn a_merge_that_landed_nothing_says_so_and_gives_the_line() {
    let stand = Stand::new();
    let race = Race::on(&stand);
    let run = at(&stand, &race.line(&[]));
    assert!(run.code == 0 && run.err.contains("nothing was merged by this"), "{run:?}");
    let next = answer(&run)["next"]["command"].as_str().expect("a next line").to_string();
    assert!(run.err.contains(&next) && next.ends_with(" --publish"), "{next}");
    waits(&skep(&next.split(' ').skip(1).collect::<Vec<_>>(), &[], None));
    let into = run.err.lines().map(str::trim).find(|line| line.starts_with("skep merge ") && line.ends_with(" --new")).expect("the other line");
    let landed = skep(&into.split(' ').skip(1).collect::<Vec<_>>(), &[], None);
    assert!(landed.code == 0 && answer(&landed)["landed"]["draft"].is_string(), "{landed:?}");
}

// ── seal ──────────────────────────────────────────────────────────────────

/// A SEAL'S STATEMENT is said on the run that acts too, by a program's yes, ahead of the
/// publication, and names the board; and an agent is told whom to ask first, and
/// that skep itself ran nothing.
#[test]
fn a_seal_says_its_statement_on_the_run_that_acts() {
    let made = Made::new();
    made.edit("a.txt", "red", "vermilion");
    let line = |yes: &[&str]| made.here(&[&["seal", "-m", "It stuck in winter."], yes].concat());
    let shown = line(&[]);
    assert!(shown.code == 3 && shown.out.contains(&format!("  board:    {}\n", made.stand.at)) && shown.err.contains("puts the statement to that person first"), "{shown:?}");
    let digest = shown.err.split("`--yes=").nth(1).and_then(|rest| rest.split('`').next()).expect("a digest").to_string();
    let sealed = line(&[&format!("--yes={digest}")]);
    assert_eq!(sealed.code, 0, "{sealed:?}");
    ahead(&sealed, "What `skep seal` would make public", "is handed in. Its seal is");
    for words in [format!("  board:    {}", made.stand.at), format!("The digest of this statement: {digest}"), "skep itself ran nothing over it".to_string()] {
        assert!(sealed.err.contains(&words), "{words}: {}", sealed.err);
    }
    // Found by the same yes, nothing is shown, and nothing says that it was.
    let again = line(&[&format!("--yes={digest}")]);
    assert!(again.code == 0 && !again.err.contains("What `skep seal` would") && !again.err.contains("that the statement of this line named"), "{again:?}");
}
