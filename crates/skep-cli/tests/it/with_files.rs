//! A CHANGE WITH NEW AND GONE FILES, HANDED IN by `skep seal` (CHANGE-SETS-1019,
//! CHANGE-SETS-1196, CODE-ORGANIZATION-1149): WHAT IS SAID before the yes, each new file as
//! new and each gone one as gone; NOTHING OF IT PUBLIC before that, and afterwards the whole
//! change, put together by somebody with no account and by no code of skep's; EACH WRITE
//! STOPPED; A FILE THAT COMES IN OR GOES between the statement and the yes; WHO TYPED each
//! stretch; WHAT IS IN NO SEAL since; EACH COMMAND THAT CANNOT TAKE SUCH A SEAL IN yet, by
//! name; THE FOLDER beside it; A SECRET in one, or in its path; THE LIST OF WHO JUDGES, brought
//! in; and A TEXT BENEATH that is another than the maker's, of a seal of either form.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{json, Value};
use skep_client::board::frames;
use skep_client::board::Answer;
use skep_client::change::document::{Added, Document};
use skep_client::change::foreseen::{foresee, Asked};
use skep_client::change::read;
use skep_client::change::sealing::{hand_in_altered, Alter, Step, Why};
use skep_client::leak_gate::OwnSecrets;
use skep_client::tree::known::sha256;
use skep_client::tree::read::Reader;

use crate::change::{asked, head, lines_of};
use crate::common::{s, skep, Passing, Run};
use crate::handing_in::{as_a_guest, news, public, sealed_at, second_program, with_the_key};
use crate::import::{a_token, document_of, op_of, put, typed, Stand};
use crate::publish::at_a_terminal;
use crate::sealing::Made;

const SAYS: &str = "It stuck in winter.";
const NEW: &str = "fn main() {\n    first();\n    last();\n}\n";

#[track_caller]
fn says(run: &Run, code: i32, words: &[&str]) {
    assert_eq!(run.code, code, "{run:?}");
    let all = format!("{}\n{}", run.out, run.err);
    for words in words {
        assert!(all.contains(words), "`{words}`: {run:?}");
    }
}

fn seals(made: &Made, more: &[&str]) -> Run {
    made.here(&[&["seal", "-m", SAYS], more].concat())
}

#[track_caller]
fn foretold(made: &Made) -> Value {
    document_of(&seals(made, &["--dry-run", "--json"]))
}

#[track_caller]
fn handed_in(made: &Made) -> String {
    let digest = foretold(made)["digest"].as_str().expect("a digest").to_string();
    sealed_at(&seals(made, &[&format!("--yes={digest}")]))
}

fn shown(stand: &Stand, seal: &str) -> Run {
    crate::showing::as_a_guest(stand, &[seal])
}

/// A change that edits a.txt, brings in new.rs, of which a line was typed in skep since, and an
/// empty file, and takes out src/c.txt and a picture.
fn one_of_each() -> Made {
    let made = Made::new();
    made.edit("a.txt", "red", "blue");
    for (path, text) in [("new.rs", NEW), ("deep/empty", "")] {
        put(&made.folder, path, text.as_bytes());
    }
    says(&made.here(&["import", "new.rs", "deep/empty"]), 0, &[]);
    made.edit("new.rs", "first();", "quincunx();");
    says(&made.here(&["rm", "src/c.txt", "logo.png"]), 0, &[]);
    made
}

/// The statement of the seal `seal` as the board has it, and each file that it gives, put
/// together by the README alone: with no account, and none of skep's code for it. A gone one
/// has no bytes.
fn put_together(stand: &Stand, seal: &str) -> (Value, BTreeMap<String, Option<Vec<u8>>>) {
    stand.asked(|board, _| {
        // Each position of an address, as the board gives it.
        let values = |address: &str| -> Vec<Vec<u8>> {
            let placed: u64 = asked(board, None, &frames::doc_metadata(&[address]))["docs"][0]["placed"].as_str().unwrap().parse().unwrap();
            let items = asked(board, None, &frames::retrieve_v(address, 1, placed.max(1)))["items"].as_array().unwrap().clone();
            items.iter().flat_map(|item| match (&item["atom"], &item["content"]) {
                (Value::String(atom), _) => vec![atom.clone().into_bytes()],
                (_, Value::String(text)) => text.bytes().map(|byte| vec![byte]).collect(),
                _ => panic!("{item}"),
            }).collect()
        };
        let page = values(seal);
        let statement: Value = serde_json::from_slice(&page[0]).unwrap();
        let hex = |bytes: &[u8]| sha256(bytes).iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let mut files = BTreeMap::new();
        for file in statement["files"].as_array().unwrap() {
            let beneath = file["version"].as_str().filter(|_| file["is"] == "edited").map(|version| values(version).concat()).unwrap_or_default();
            if file["is"] == "edited" {
                assert_eq!(file["sha256_before"], hex(&beneath), "{file}");
            }
            let bytes = (file["is"] != "gone").then(|| {
                let bytes: Vec<u8> = file["parts"].as_array().unwrap().iter().flat_map(|part| {
                    let (at, width) = (part[1].as_u64().unwrap() as usize - 1, part[2].as_u64().unwrap() as usize);
                    match part[0].as_str().unwrap() {
                        "kept" => beneath[at..at + width].to_vec(),
                        "new" | "imported" => page[at..at + width].concat(),
                        other => panic!("{other}"),
                    }
                }).collect();
                assert_eq!(file["sha256_after"], hex(&bytes), "{file}");
                bytes
            });
            files.insert(file["path"].as_str().unwrap().to_string(), bytes);
        }
        (statement, files)
    })
}

/// The stretches of the new words of `path`, each with the kind that the seal gives it.
fn told_of(statement: &Value, stand: &Stand, seal: &str, path: &str) -> Vec<(String, String)> {
    let file = statement["files"].as_array().unwrap().iter().find(|file| file["path"] == path).unwrap().clone();
    stand.asked(|board, _| {
        file["parts"].as_array().unwrap().iter().filter(|part| part[0] != "kept").map(|part| {
            let words = asked(board, None, &frames::retrieve_v(seal, part[1].as_u64().unwrap(), part[2].as_u64().unwrap()));
            (part[0].as_str().unwrap().to_string(), words["items"].as_array().unwrap().iter().map(|item| item["content"].as_str().unwrap()).collect())
        }).collect()
    })
}

/// Each new file is named as new and each gone one as gone, with its lines or with what it was;
/// what no build does with the change yet stands with what speaks against a seal; and until the
/// yes nobody finds any of it. Afterwards somebody with no account puts the whole change
/// together, by the README alone: byte for byte as the maker's export has it, with who typed
/// each stretch. Of what the change had edited in a file before it took that out nothing is told,
/// and no private draft is named.
#[test]
fn a_change_with_new_and_gone_files_is_handed_in_whole() {
    let made = Made::new();
    let stand = &made.stand;
    made.edit("src/c.txt", "second", "hidden");
    made.edit("a.txt", "red", "blue");
    put(&made.folder, "new.rs", NEW.as_bytes());
    put(&made.folder, "deep/empty", b"");
    put(&made.folder, "let/go.txt", b"gone again\n");
    says(&made.here(&["import", "new.rs", "deep/empty", "let/go.txt"]), 0, &["All of the change is private still", "`skep seal` hands it in with that, and this build of skep cannot show, judge or land such a change yet"]);
    says(&made.here(&["rm", "let/go.txt"]), 0, &[]);
    made.edit("new.rs", "first();", "quincunx();");
    says(&made.here(&["rm", "src/c.txt", "logo.png"]), 0, &["which is private"]);
    let before = public(stand);

    let told = seals(&made, &["--dry-run"]);
    says(&told, 0, &[
        "    a.txt: 1 line comes in, 1 out, none moves\n",
        "    new.rs: NEW, brought in by the change. 4 lines come in\n",
        "    deep/empty: NEW, brought in by the change. It is empty\n",
        "    src/c.txt: GONE, taken out of the project. 3 lines go out\n",
        "    logo.png: GONE, taken out of the project. no text, 6 bytes, which have no lines to count\n",
        "THIS BUILD OF SKEP CANNOT SHOW, JUDGE OR LAND THE CHANGE YET once it is handed in, since it brings in deep/empty, new.rs, and it takes out logo.png, src/c.txt.",
        "shows it to nobody",
    ]);
    let at = |words: &str| told.out.find(words).unwrap_or_else(|| panic!("{words}: {told:?}"));
    let against = at("What speaks against a seal now:");
    assert!(at("THIS BUILD OF SKEP") > against && !told.out.contains("tells everybody"), "{told:?}");
    // The file that the change let go of is no part of it, and is a new one in the folder.
    assert!(at("New in this folder, and not in the change, so it would not go out: let/go.txt.") > against && !told.out[..against].contains("let/go.txt"), "{told:?}");
    let document = foretold(&made);
    let what: Vec<(&str, &str)> = document["files"].as_array().unwrap().iter().map(|file| (file["path"].as_str().unwrap(), file["is"].as_str().unwrap())).collect();
    assert_eq!(what, [("a.txt", "edited"), ("deep/empty", "new"), ("logo.png", "gone"), ("new.rs", "new"), ("src/c.txt", "gone")]);
    assert_eq!((&document["files"][2]["lines"], &document["files"][3]["lines"]["in"], &document["files"][4]["lines"]["out"]), (&Value::Null, &json!(4), &json!(3)));
    assert_eq!(news(stand, &before), BTreeMap::new());

    let digest = document["digest"].as_str().unwrap();
    let run = seals(&made, &[&format!("--yes={digest}")]);
    let seal = sealed_at(&run);
    says(&run, 0, &["what the change does to 1 file, 2 new files, with their paths and all their words, that 2 files go out of the project", "No build of skep shows what this seal does yet"]);
    assert!(!run.err.contains("private still, all") && !run.err.contains("tells everybody") && !run.err.contains("in no seal, and private"), "{run:?}");

    let (statement, files) = put_together(stand, &seal);
    assert_eq!((&statement["schema"], &statement["exclude"], &statement["per_byte"]), (&json!(2), &json!([]), &json!([])));
    says(&made.here(&["export"]), 0, &[]);
    for (path, bytes) in &files {
        assert_eq!(fs::read(made.folder.join(path)).ok(), *bytes, "{path}");
    }
    assert_eq!(files.keys().map(String::as_str).collect::<Vec<_>>(), ["a.txt", "deep/empty", "logo.png", "new.rs", "src/c.txt"]);
    let kind = |kind: &str, words: &str| (kind.to_string(), words.to_string());
    assert_eq!(told_of(&statement, stand, &seal, "new.rs"), [kind("imported", "fn main() {\n    "), kind("new", "quincunx"), kind("imported", "();\n    last();\n}\n")]);
    let (gone, c) = (&statement["files"][4], "first\nsecond\nthird\n");
    assert_eq!((&gone["is"], &gone["sha256_before"]), (&json!("gone"), &json!(sha256(c.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect::<String>())));
    let all = format!("{:?}", news(stand, &before));
    let kept = stand.asked(|board, token| read(&Reader::new(board, Some(token)), &made.change).unwrap());
    let private: Vec<String> = kept.document().drafts().map(|own| own.draft).chain(kept.document().removed.iter().filter_map(|own| own.draft.clone())).chain(kept.document().title.document()).chain([made.change.clone()]).collect();
    for hidden in private.iter().map(|draft| format!("{draft}.")).chain(["hidden", "let/go", "gone again"].map(str::to_string)) {
        assert!(!all.contains(&hidden), "`{hidden}`: {all}");
    }
    assert_eq!(news(stand, &before).keys().filter(|at| at.split('.').count() == 5).count(), 2, "the change's page, and the one for the maker's links: {all}");

    // The same line again finds it, and nothing of it is called edited since.
    let again = seals(&made, &[]);
    says(&again, 0, &[&format!("stands {seal}")]);
    assert!(!again.err.contains("in no seal"), "{again:?}");
}

/// A change of one new file alone, one of one gone file alone, and one of a hundred new files
/// each go out in one publication.
#[test]
fn a_change_of_new_files_alone_or_of_a_gone_one_alone_goes_out_too() {
    let hundred: Vec<String> = (0..100).map(|n| format!("many/{n:03}.txt")).collect();
    for (brings, goes) in [(vec!["new.txt".to_string()], None), (vec![], Some("logo.png")), (hundred, None)] {
        let made = Made::new();
        brings.iter().for_each(|path| put(&made.folder, path, format!("the words of {path}\n").as_bytes()));
        if !brings.is_empty() {
            says(&made.here(&[vec!["import"], brings.iter().map(String::as_str).collect()].concat()), 0, &[]);
        }
        if let Some(path) = goes {
            says(&made.here(&["rm", path]), 0, &[]);
        }
        let seal = handed_in(&made);
        let (_, files) = put_together(&made.stand, &seal);
        assert_eq!(files.len(), brings.len() + goes.iter().len());
        assert!(files.iter().all(|(path, bytes)| *bytes == brings.contains(path).then(|| format!("the words of {path}\n").into_bytes())), "{files:?}");
    }
}

/// What an import typed stays told as imported in each later seal, and what was typed in skep
/// as typed, also where a line is edited between the two; and each answer after a seal says
/// what is in none: a new file that stands as it was sealed is not among it.
#[test]
fn each_later_seal_tells_who_typed_what_and_what_is_in_none_is_named() {
    let made = one_of_each();
    let stand = &made.stand;
    let first = handed_in(&made);
    made.edit("new.rs", "last();", "last(1);");
    put(&made.folder, "more.txt", b"more\n");
    says(&made.here(&["import", "more.txt"]), 0, &["What the change was handed in with is public", "What this line did is private, until the change is handed in again."]);
    says(&made.here(&["rm", "deep/empty"]), 0, &["What a seal of the change says of it stays public all the same."]);
    // The project's own file is put back, as the folder has it.
    says(&made.here(&["import", "src/c.txt"]), 0, &[]);
    says(&made.here(&["rm", "src/b.txt"]), 0, &[]);
    let digest = foretold(&made)["digest"].as_str().unwrap().to_string();
    let second = sealed_at(&seals(&made, &[&format!("--yes={digest}")]));
    let (statement, files) = put_together(stand, &second);
    assert_eq!(files.iter().map(|(path, bytes)| (path.as_str(), bytes.is_some())).collect::<Vec<_>>(), [("a.txt", true), ("logo.png", false), ("more.txt", true), ("new.rs", true), ("src/b.txt", false)]);
    let kinds: Vec<(String, String)> = told_of(&statement, stand, &second, "new.rs");
    assert_eq!(kinds.iter().map(|(kind, words)| (kind.as_str(), words.as_str())).collect::<Vec<_>>(), [("imported", "fn main() {\n    "), ("new", "quincunx"), ("imported", "();\n    last("), ("new", "1"), ("imported", ");\n}\n")]);
    assert!(first != second && first.rsplit_once('.').unwrap().0 == second.rsplit_once('.').unwrap().0);

    // Each thing that is done since is told, and nothing else.
    let stood = head(stand);
    let yes = format!("--yes={digest}");
    let none = seals(&made, &[&yes]);
    says(&none, 0, &[&format!("stands {second}")]);
    assert!(!none.err.contains("in no seal"), "{none:?}");
    assert_eq!(head(stand), stood);
    made.edit("more.txt", "more", "much more");
    says(&made.here(&["rm", "new.rs", "a.txt"]), 0, &[]);
    put(&made.folder, "last.txt", b"last\n");
    says(&made.here(&["import", "last.txt", "src/b.txt"]), 0, &[]);
    let told = seals(&made, &[&yes]);
    says(&told, 0, &["Altered in the change after it was read for this seal", "more.txt (line 1", "new.rs (a new file in this seal, which the change brings in no more)", "a.txt (taken out of the project by the change)", "last.txt (brought in as a new file; line 1)", "src/b.txt (put back: the change does nothing to it any more, and this seal does)"]);
    assert!(!told.err.contains("logo.png ("), "{told:?}");
}

/// The program is stopped at each write of a first seal and of a further one, its answer is
/// lost, and the board halts: each time the whole seal stands or nothing of it, and the same
/// line ends with one.
#[test]
fn a_stop_at_any_write_leaves_the_whole_seal_with_its_files_or_none() {
    use crate::handing_in::{meets, Met};
    let stops: Vec<(usize, Met, bool)> = [Met::Lost, Met::AnswerLost, Met::Halted, Met::HaltedAfter].into_iter().flat_map(|met| (0..5).map(move |n| (n, met, false)).chain((0..2).map(move |n| (n, met, true)))).collect();
    let one = |(n, met, further): (usize, Met, bool)| {
        let what = format!("write {n}, {met:?}, further {further}");
        let made = Made::new();
        let stand = &made.stand;
        if further {
            made.edit("a.txt", "red", "blue");
            handed_in(&made);
        }
        put(&made.folder, "new.rs", NEW.as_bytes());
        says(&made.here(&["import", "new.rs"]), 0, &[]);
        says(&made.here(&["rm", "logo.png"]), 0, &[]);
        let (yes, before) = (format!("--yes={}", foretold(&made)["digest"].as_str().unwrap()), public(stand));
        meets(stand, n, met);
        let stopped = seals(&made, &[&yes]);
        stand.under(|_, _| Passing::On);
        let has = |words: &str| news(stand, &before).values().filter(|text| text.contains(words)).count();
        let stands = has("fn main()");
        assert!(stands <= 1 && (stands == 1) == (has("logo.png") == 1) && (stands == 1) == (has("new.rs") == 1), "{what}: {stopped:?}");
        // Typed again, in a session of its own.
        let again = seals(&made, &[&yes]);
        assert!(again.code == 0 && (again.out.starts_with("stands ") == (stands == 1)), "{what}: {again:?}");
        assert!(!again.err.contains("in no seal"), "{what}: {again:?}");
        let seal = again.out.trim_end().rsplit_once(' ').unwrap().1.to_string();
        let (_, files) = put_together(stand, &seal);
        assert_eq!((files["new.rs"].as_deref(), &files["logo.png"]), (Some(NEW.as_bytes()), &None), "{what}");
        assert_eq!((has("fn main()"), has("\\\"type\\\":\\\"seal\\\"")), (1, 1), "{what}");
        assert_eq!(as_a_guest(stand, &made.project).0.version, seal, "{what}");
    };
    for some in stops.chunks(4) {
        std::thread::scope(|scope| some.iter().for_each(|stop| drop(scope.spawn(|| one(*stop)))));
    }
}

/// A file that a second program brings in, or takes out, between the statement and the word
/// that is typed behind it lets nothing go out: it is said anew, with what has changed.
#[test]
fn a_file_that_comes_in_or_goes_before_the_yes_makes_it_void() {
    for (act, named) in [(vec!["import", "late.txt"], "late.txt is brought in now, and was not"), (vec!["rm", "src/c.txt"], "src/c.txt is taken out now, and was not"), (vec!["rm", "new.rs"], "new.rs is brought in no more")] {
        let made = Made::new();
        let (stand, change) = (&made.stand, made.change.clone());
        made.edit("a.txt", "red", "blue");
        put(&made.folder, "new.rs", NEW.as_bytes());
        says(&made.here(&["import", "new.rs"]), 0, &[]);
        put(&made.folder, "late.txt", b"late\n");
        let before = public(stand);
        let path = if act[0] == "import" { made.folder.join(act[1]).to_str().unwrap().to_string() } else { act[1].to_string() };
        let (second, looks, other) = (second_program(stand), AtomicUsize::new(0), change.clone());
        let verb = act[0].to_string();
        // The door is asked the price once for each statement, and then once more how the change
        // stands. Behind that the other program acts, as soon as the word has the change read anew.
        let acted = AtomicUsize::new(0);
        stand.under(move |_, body| {
            let op = op_of(body);
            if op == "publish_cost" {
                looks.fetch_add(1, Ordering::SeqCst);
            } else if looks.load(Ordering::SeqCst) == 1 && op == "doc_metadata" && String::from_utf8_lossy(body).contains(&format!("\"{other}\"")) && acted.fetch_add(1, Ordering::SeqCst) == 1 {
                let run = second(&[&verb, &path, "--change", &other]);
                assert_eq!(run.code, 0, "{run:?}");
            }
            Passing::On
        });
        let (code, out, seen) = at_a_terminal(stand, &["seal", "-m", SAYS, "--change", &change], "seal\nno\n");
        stand.under(|_, _| Passing::On);
        assert!(code == 3 && out.is_empty() && seen.contains("Since this was said something of it has changed, so nothing was handed in") && seen.contains(named), "{named}: {seen}");
        assert_eq!(news(stand, &before), BTreeMap::new(), "{named}");
    }
}

/// No command that goes by a seal's files takes such a one in: each names every new and gone
/// file, writes nothing, shows nothing of the change and makes no digest. A change of edits
/// alone beside it is shown as ever, and the maker goes on in theirs.
#[test]
fn each_command_that_goes_by_a_seal_stops_at_such_a_one_by_name() {
    let made = one_of_each();
    let stand = &made.stand;
    let seal = handed_in(&made);
    made.edit("a.txt", "grey", "pink");
    let second = handed_in(&made);
    let stood = head(stand);
    let (settings, into) = (["--board", stand.at.as_str(), "--dir", s(&stand.store)], stand.dir.path().join("out"));
    let (read, page) = (format!("--read={}", "0a".repeat(32)), seal.rsplit_once('.').unwrap().0);
    let lines: [&[&str]; 9] = [
        &["change", "show", &seal],
        &["change", "show", page],
        &["change", "show", &made.change],
        &["export", "--seal", &seal, s(&into)],
        &["judge", &seal, "--accept", "-m", "Good.", &read],
        &["land", &seal],
        &["land", &seal, "--dry-run"],
        &["diff", &second, "--since", &seal],
        &["diff", &seal],
    ];
    for line in lines {
        let run = skep(&[line, &settings].concat(), &[], None);
        says(&run, 3, &["it brings in deep/empty, new.rs, and it takes out logo.png, src/c.txt", "was written by skep-client", "A later build can"]);
        let all = format!("{}{}", run.out, run.err);
        assert!(!all.contains("Mend the door") && !all.contains("quincunx") && !all.contains("--read=<digest>"), "{line:?}: {run:?}");
        assert_eq!(all.contains("not yet: "), line[0] == "land", "{line:?}: {run:?}");
    }
    let document = document_of(&skep(&[&["change", "show", &seal, "--json"][..], &settings].concat(), &[], None));
    assert_eq!((&document["is"], &document["brings_in"], &document["takes_out"]), (&json!("files_come_or_go"), &json!(["deep/empty", "new.rs"]), &json!(["logo.png", "src/c.txt"])));
    assert!(head(stand) == stood && !into.exists());

    // The maker goes on.
    for line in [&["diff"][..], &["list-tree"], &["read-lines", "new.rs"], &["change", "mend"], &["change", "update"], &["export"]] {
        says(&made.here(line), 0, &[]);
    }
    // Another change of the project is shown as before.
    let other = crate::change::begun(&crate::change::new(stand, &["--hidden", "-m", "Another", "--tree", &made.project]));
    says(&made.on(&other, &["edit-text", "src/b.txt", "--old", "beta", "--new", "delta"]), 0, &[]);
    let run = made.yes(&other, "Another's.");
    says(&shown(stand, &sealed_at(&run)), 0, &["Another's.", "delta"]);
}

/// What a statement says of the folder: each new file there with a line that brings it in, or
/// why `import` would refuse it, the rest by their number; each that the change brings in and
/// the folder lacks or has otherwise; and each that it takes out and the folder has. What an
/// ignore file leaves out is not named, and none of it makes the digest another. The line that
/// is given brings the files in.
#[test]
fn the_folder_is_held_to_a_change_with_new_and_gone_files() {
    let made = one_of_each();
    let level = made.folder.clone();
    says(&made.here(&["export"]), 0, &[]);
    let digest = foretold(&made)["digest"].clone();
    let all_level = seals(&made, &["--dry-run"]);
    for words in ["New in this folder", "Brought in by the change, and", "Taken out by the change, and", "Deleted by hand"] {
        assert!(!all_level.out.contains(words), "{words}: {all_level:?}");
    }

    put(&level, ".skepignore", b"build/\n");
    (0..3000).for_each(|n| put(&level, &format!("build/{n}"), b"x"));
    for path in ["fresh one.txt", "sub/two.txt"] {
        put(&level, path, b"new here\n");
    }
    put(&level, "run.sh", b"#!/bin/sh\n");
    fs::set_permissions(level.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    put(&level, "shot.png", b"\x89PNG\0\0\0");
    put(&level, "token.txt", format!("{}\n", a_token()).as_bytes());
    symlink("a.txt", level.join("a link")).unwrap();
    put(&level, "src/c.txt", b"back\n");
    put(&level, "new.rs", NEW.replace("last", "LAST").as_bytes());
    fs::remove_file(level.join("deep/empty")).unwrap();
    let told = seals(&made, &["--dry-run"]);
    says(&told, 0, &[
        "New in this folder, and not in the change, so it would not go out: .skepignore, 'fresh one.txt', sub/two.txt. What brings them in: `skep import .skepignore 'fresh one.txt' sub/two.txt --change ",
        "'a link' (it is a symlink, or leads through one)",
        "run.sh (it may be run, and this build cannot bring that in with it)",
        "shot.png (it is no text)",
        "token.txt (what looks like a secret stands in it)",
        "Brought in by the change, and edited by hand in this folder since, which is not in the change, so it would not go out: new.rs.",
        "Brought in by the change, and deleted by hand in this folder since, so it goes out though it is not here: deep/empty.",
        "Taken out by the change, and in this folder still, so what was tested here had it: src/c.txt.",
    ]);
    assert!(!told.out.contains("build/") && !told.out.contains(&a_token()) && !told.out.contains("Deleted by hand in this folder, and not taken out"), "{told:?}");
    let document = foretold(&made);
    assert_eq!((&document["digest"], &document["folder"]["still_has_the_gone"], &document["folder"]["lacks_the_new"][0]["deleted_by_hand"]), (&digest, &json!(["src/c.txt"]), &json!(true)));

    let line = lines_of(&told.out).into_iter().find(|line| line.starts_with("skep import .skepignore")).expect("a line");
    let run = typed(&line, &made.folder, &[]);
    says(&run, 0, &["done: 3 new files came into the change"]);
    (0..25).for_each(|n| put(&level, &format!("many/{n:02}.txt"), b"m\n"));
    let told = seals(&made, &["--dry-run"]);
    says(&told, 0, &["'a link' (", "many/18.txt", "And 9 more files are new in this folder and not in the change"]);
    assert!(!told.out.contains("many/19.txt"), "{told:?}");

    // One that the change let go of is a new file again, and no file of the project's.
    says(&made.here(&["rm", "fresh one.txt", "sub/two.txt"]), 0, &[]);
    fs::remove_file(level.join("sub/two.txt")).unwrap();
    (0..25).for_each(|n| fs::remove_file(level.join(format!("many/{n:02}.txt"))).unwrap());
    let told = seals(&made, &["--dry-run"]);
    says(&told, 0, &["so it would not go out: 'fresh one.txt'. What brings it in: `skep import 'fresh one.txt' --change "]);
    assert!(!told.out.contains("sub/two.txt"), "{told:?}");

    // Edited in the change alone, and typed in no folder at all.
    says(&made.here(&["export"]), 0, &[]);
    made.edit("new.rs", "main", "other");
    says(&seals(&made, &["--dry-run"]), 0, &["Edited in the change since skep last wrote it into this folder, so what was tested here is not what goes out: new.rs."]);
    says(&made.on(&made.change, &["seal", "-m", SAYS, "--dry-run"]), 0, &["No folder was looked at"]);
}

/// Writes the document of the change anew, as `alters` leaves it.
fn sets(made: &Made, alters: impl FnOnce(&mut Document)) {
    made.stand.asked(|board, token| {
        let kept = read(&Reader::new(board, Some(token)), &made.change).unwrap();
        let (stood, mut document) = (kept.document().values().len() as u64, kept.document().clone());
        alters(&mut document);
        asked(board, Some(token), &frames::edit(&made.change, &[frames::minted_atoms(1, stood, &document.values())], board.health().unwrap().log_position(), None));
    });
}

/// A secret in a new file, in its path, or half in the one of two new files and half in the
/// other that stands beside it on the page, stops the seal: it is told by its kind and its
/// place and never spelled, and nobody finds anything new. One in a file that goes stops
/// nothing, and goes out by no way.
#[test]
fn a_secret_in_a_new_file_or_in_its_path_goes_out_by_no_way() {
    let token = a_token();
    let refused = |made: &Made, before: &BTreeMap<String, String>, place: &str| {
        for more in [&["--dry-run"][..], &[], &["--json"]] {
            let run = seals(made, more);
            let all = format!("{}{}", run.out, run.err);
            assert!(run.code == 3 && all.contains(place) && all.contains("a token of GitHub's"), "{place}: {run:?}");
            assert!(!all.contains(&token) && !all.contains(&token[6..20]), "{place}: {all}");
            assert_eq!(news(&made.stand, before), BTreeMap::new(), "{place}");
        }
    };
    let made = Made::new();
    put(&made.folder, "new.rs", NEW.as_bytes());
    says(&made.here(&["import", "new.rs"]), 0, &[]);
    let before = public(&made.stand);
    made.edit("new.rs", "last();", &format!("last(\"{token}\");"));
    refused(&made, &before, "new.rs, line 3");
    // Taken out of the change again, the rest goes out.
    made.edit("new.rs", &token, "nothing");
    // A name that looks like one: `import` takes no such file, so it is entered by hand.
    let added = |document: &mut Document, path: String| document.added.iter_mut().for_each(|added: &mut Added| added.path.clone_from(&path));
    sets(&made, |document| added(document, format!("keys/{token}.rs")));
    refused(&made, &before, "the path of file 1 of the change");
    let told = seals(&made, &["--dry-run"]);
    says(&told, 3, &["file 1 (not spelled here, since what looks like a secret stands in it): NEW"]);
    sets(&made, |document| added(document, "new.rs".to_string()));

    made.edit("a.txt", "one red door", &token);
    says(&made.here(&["rm", "a.txt"]), 0, &[]);
    handed_in(&made);
    assert!(!format!("{:?}", news(&made.stand, &before)).contains(&token[6..]));
}

/// A project gets the list of who judges by a change that brings it in, and whose yes that
/// waits for is said: of the person alone where it is all that the change does. One that cannot
/// be read whole is refused ahead of any question, with what was met and the line that mends it.
#[test]
fn a_list_of_who_judges_that_comes_in_is_read_before_it_goes_out() {
    use skep_client::change::judges::PATH;
    let made = Made::new();
    let list = |more: &str| format!("{{\n  \"type\": \"judges\",\n  \"schema\": 1,\n{more}  \"judges\": [\"1.0.1.1.9\"],\n  \"auditor\": null,\n  \"person_files\": [],\n  \"person_folders\": []\n}}\n");
    put(&made.folder, PATH, list("  \"chief\": 1,\n").as_bytes());
    says(&made.here(&["import", PATH]), 0, &[]);
    let before = public(&made.stand);
    let run = seals(&made, &[]);
    says(&run, 3, &["cannot be read whole", "`chief`", "Nothing was written."]);
    let mends = run.err.split('`').find(|line| line.starts_with("skep edit-text")).expect("a line");
    assert_eq!(news(&made.stand, &before), BTreeMap::new());
    let mends = mends.replace("<words> --new <words>", "'  \"chief\": 1,\n' --new ''");
    says(&typed(&mends, &made.folder, &[]), 0, &[]);
    says(&seals(&made, &["--dry-run"]), 0, &[&format!("{PATH}: NEW"), "the person whose project it is"]);
    let seal = handed_in(&made);
    let (_, files) = put_together(&made.stand, &seal);
    assert_eq!(files[PATH].as_deref(), Some(list("").as_bytes()));
}

/// What the seal is to say of a new and of a gone file is held to the change too, ahead of
/// every write: one byte of a new file, a gone one left out, or a false SHA-256, and nothing
/// goes out, not even a page for the maker's links; the file is named.
#[test]
fn a_seal_that_lacks_a_file_or_gives_another_is_not_sent() {
    for (alter, file) in [(Alter::AByte, "new.rs"), (Alter::WithoutTheGone, "logo.png"), (Alter::Sum, "src/b.txt")] {
        let made = Made::new();
        put(&made.folder, "new.rs", NEW.as_bytes());
        says(&made.here(&["import", "new.rs"]), 0, &[]);
        says(&made.here(&["rm", "logo.png"]), 0, &[]);
        made.edit("src/b.txt", "beta\n", "");
        let (stood, before) = (head(&made.stand), public(&made.stand));
        with_the_key(&made.stand, |by, reader| {
            let kept = read(reader, &made.change).unwrap();
            let found = reader.at_address(&kept.document().state).unwrap();
            let current = found.acted.snapshot.clone();
            let asked = Asked { board: by.board, token: by.token, account: by.account, kept: &kept, found: &found, current: &current, summary: SAYS, own: &OwnSecrets::none(), commit: None };
            let foreseen = foresee(&asked, reader).unwrap();
            let stopped = hand_in_altered(by, reader, &kept, &foreseen, alter).unwrap_err();
            assert_eq!((stopped.why, stopped.step, stopped.links), (Why::Differs(file.to_string()), Step::Before, None), "{alter:?}");
        });
        assert_eq!((head(&made.stand), news(&made.stand, &before)), (stood, BTreeMap::new()), "{alter:?}");
    }
}

/// Has the door give each answer of `retrieve_v` of the address `of` as `by` leaves it.
fn lies(stand: &Stand, of: &str, by: impl Fn(String) -> String + Send + 'static) {
    let ((board, token), of) = (stand.past_the_door(), format!("\"{of}\""));
    stand.under(move |_, body| {
        if op_of(body) != "retrieve_v" || !String::from_utf8_lossy(body).contains(&of) {
            return Passing::On;
        }
        let Answer::Document(answer) = board.op(Some(&token), &serde_json::from_slice(body).unwrap()).unwrap() else { panic!("closed") };
        Passing::Answered(200, by(answer.to_string()))
    });
}

fn version_of(made: &Made, path: &str) -> String {
    made.stand.asked(|board, token| {
        let found = Reader::new(board, Some(token)).current(&made.project).unwrap();
        let Some(skep_client::tree::names::Entry::File(file)) = found.state.names().at(path) else { panic!("no such file") };
        file.version.clone().unwrap()
    })
}

/// The answer that holds the statement of a seal of edits alone, as an older build wrote it: of
/// the first form, over the same page.
pub fn in_the_first_form(answer: String) -> String {
    let mut answer: Value = serde_json::from_str(&answer).unwrap();
    for item in answer["items"].as_array_mut().into_iter().flatten() {
        let Some(mut text) = item["atom"].as_str().map(str::to_string) else { continue };
        text = text.replace(r#""schema":2"#, r#""schema":1"#).replace(r#""exclude":[],"per_byte":[],"#, "").replace(r#""is":"edited","#, "");
        for member in ["sha256_before", "sha256_after"] {
            while let Some(at) = text.find(&format!("\"{member}\"")) {
                let width = member.len() + 4 + 64 + 2;
                text.replace_range(at..at + width, "");
            }
        }
        item["atom"] = json!(text);
    }
    answer.to_string()
}

/// A board that gives every reader one wrong byte of the text beneath is found by whoever goes
/// by the seal: nothing is shown, written out, judged, landed or compared, and the file is named
/// with its side. A seal of the first form gives nothing to hold it to, which is said of it, and
/// goes through as ever.
#[test]
fn a_text_beneath_that_is_another_than_the_makers_is_found() {
    let made = Made::new();
    let stand = &made.stand;
    made.edit("a.txt", "red", "blue");
    let first = handed_in(&made);
    made.edit("src/b.txt", "beta", "delta");
    let seal = handed_in(&made);
    let honest = document_of(&crate::showing::as_a_guest(stand, &[&seal, "--json"]));
    let digest = honest["digest"].as_str().unwrap().to_string();
    let (version, stood) = (version_of(&made, "a.txt"), head(stand));
    let (settings, into, read) = (["--board", stand.at.as_str(), "--dir", s(&stand.store)], stand.dir.path().join("out"), format!("--read={digest}"));
    let lines: [&[&str]; 6] = [&["change", "show", &seal], &["export", "--seal", &seal, s(&into)], &["judge", &seal, "--accept", "-m", "Good.", &read], &["land", &seal], &["land", &seal, "--dry-run"], &["diff", &seal, "--since", &first]];
    lies(stand, &version, |answer| answer.replace("grey", "gray"));
    for line in lines {
        let run = skep(&[line, &settings].concat(), &[], None);
        says(&run, 3, &["a.txt as it was before the change", "nothing tells the two apart", "mends the second alone"]);
        assert!(!format!("{}{}", run.out, run.err).contains("gray"), "{line:?}: {run:?}");
        assert_eq!(run.err.contains("not yet: "), line[0] == "land", "{line:?}: {run:?}");
    }
    stand.under(|_, _| Passing::On);
    assert!(head(stand) == stood && !into.exists(), "nothing was written");

    // The same page under a statement of the first form.
    let ((board, token), of) = (stand.past_the_door(), [seal.clone(), version]);
    stand.under(move |_, body| {
        let text = String::from_utf8_lossy(body);
        let Some(which) = of.iter().position(|of| op_of(body) == "retrieve_v" && text.contains(&format!("\"{of}\""))) else { return Passing::On };
        let Answer::Document(answer) = board.op(Some(&token), &serde_json::from_slice(body).unwrap()).unwrap() else { panic!("closed") };
        Passing::Answered(200, if which == 0 { in_the_first_form(answer.to_string()) } else { answer.to_string().replace("grey", "gray") })
    });
    let run = shown(stand, &seal);
    says(&run, 0, &["two gray walls", "It gives no SHA-256 of its files", "does not say what an import into the change left out", "That is no fault in it"]);
    stand.under(|_, _| Passing::On);
    assert!(!shown(stand, &seal).out.contains("It gives no SHA-256"));
}

/// A seal that gives a false SHA-256, as where the board had given its maker another text, is
/// mended by the same line: with nothing edited a new one goes out, and the statement says why.
/// Over one of the first form, which gives none, nothing does; it is said what that is silent on.
#[test]
fn a_seal_with_a_false_sha256_is_replaced_and_one_with_none_is_not() {
    let made = Made::new();
    let stand = &made.stand;
    made.edit("a.txt", "one red door", "one blue gate");
    let (digest, version) = (foretold(&made)["digest"].clone(), version_of(&made, "a.txt"));
    // What the edit takes out is given otherwise, so all that is kept reads as it does.
    lies(stand, &version, |answer| answer.replace("one red door", "one rod door"));
    let other = foretold(&made)["digest"].as_str().unwrap().to_string();
    assert_ne!(json!(other), digest, "the yes is to the text beneath too");
    let first = sealed_at(&seals(&made, &[&format!("--yes={other}")]));
    stand.under(|_, _| Passing::On);
    says(&shown(stand, &first), 3, &["a.txt as it was before the change"]);
    says(&seals(&made, &["--dry-run"]), 0, &["No file was edited since the last seal of this change", "the summary is the same", "a.txt as it was before the change", "This one gives the SHA-256 of each file as it is read now"]);
    let second = handed_in(&made);
    says(&shown(stand, &second), 0, &["one blue gate"]);
    says(&seals(&made, &[]), 0, &[&format!("stands {second}"), "says all that a new one would"]);

    let stood = head(stand);
    lies(stand, &second, in_the_first_form);
    let run = seals(&made, &[]);
    says(&run, 0, &[&format!("stands {second}"), "does not say them: the SHA-256 of each file, and what an import left out", "no reason for a new seal"]);
    // With another summary a new one goes out, as ever.
    says(&made.here(&["seal", "-m", "Another.", "--dry-run"]), 0, &["New is what is said of it: the summary."]);
    stand.under(|_, _| Passing::On);
    assert_eq!(head(stand), stood);
}

/// A seal that gives a false SHA-256 of a file as it would be, over an honest board, is none
/// that anybody goes by: the file is named with that side.
#[test]
fn a_false_sha256_of_a_file_as_it_would_be_is_found() {
    let made = Made::new();
    made.edit("a.txt", "red", "blue");
    let seal = handed_in(&made);
    lies(&made.stand, &seal, |answer| {
        let at = answer.find("sha256_after").expect("the statement") + "sha256_after\\\":\\\"".len();
        let other = if answer.as_bytes()[at] == b'0' { "1" } else { "0" };
        format!("{}{other}{}", &answer[..at], &answer[at + 1..])
    });
    let run = shown(&made.stand, &seal);
    made.stand.under(|_, _| Passing::On);
    says(&run, 3, &["a.txt as the change would make it", "nothing of it is shown, and no digest is made"]);
}

/// A file that goes and another that comes can share a path: both are named, the one that goes
/// first, and whoever reads the seal gets the new one. No command makes such a change yet, so its
/// document is written by hand. Where the new one reads just as the one that goes, neither is a
/// part of the seal (CHANGE-SETS-1504), and there is nothing to hand in.
#[test]
fn a_file_that_goes_and_a_new_one_can_share_a_path() {
    for (text, is_same) in [("another third\n", false), ("first\nsecond\nthird\n", true)] {
        let made = Made::new();
        put(&made.folder, "other.txt", text.as_bytes());
        says(&made.here(&["import", "other.txt"]), 0, &[]);
        says(&made.here(&["rm", "src/c.txt"]), 0, &[]);
        sets(&made, |document| document.added[0].path = "src/c.txt".to_string());
        if is_same {
            says(&seals(&made, &["--dry-run"]), 3, &["there is nothing in it", "src/c.txt"]);
            made.edit("a.txt", "red", "blue");
            says(&seals(&made, &["--dry-run"]), 0, &["  1 file:\n", "reading as the state beneath has it, so nothing of it goes out: src/c.txt."]);
            continue;
        }
        says(&seals(&made, &["--dry-run"]), 0, &["src/c.txt: GONE", "src/c.txt: NEW"]);
        let seal = handed_in(&made);
        let (statement, _) = put_together(&made.stand, &seal);
        let files: Vec<(&str, &str)> = statement["files"].as_array().unwrap().iter().map(|file| (file["is"].as_str().unwrap(), file["path"].as_str().unwrap())).collect();
        assert_eq!(files, [("gone", "src/c.txt"), ("new", "src/c.txt")]);
        let (sealed, laid) = as_a_guest(&made.stand, &made.project);
        assert_eq!((sealed.version, laid.len(), laid[0].bytes.as_slice()), (seal.clone(), 1, text.as_bytes()));
        let digest = made.stand.asked(|board, _| {
            let mut reader = Reader::new(board, None);
            let sealed = skep_client::change::sealed::read(&reader, &seal).unwrap().unwrap();
            skep_client::change::sealed::look(&mut reader, &sealed).unwrap().unwrap().1.digest
        });
        assert_eq!(digest.len(), 64, "a digest is made of it");
    }
}
