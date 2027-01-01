//! What a look at a file says of it, and the acts that are named for a copy: the
//! parts of an export that read no board. The act over a board is in
//! `tests/it/tree/export.rs`.

use serde_json::{json, Value};

use super::disk::{One, Seen};
use super::said::Row;
use super::*;
use crate::tree::names::Symlink;
use crate::tree::source::Stat;

/// A look believes an entry whose figures are the file's own and older than the
/// moment they were looked at, and no other: a file may be written again within
/// one tick of the filesystem's clock with nothing of its figures moved.
#[test]
fn a_file_too_new_to_be_believed_is_read_again() {
    let stat = |modified, changed| Stat { size: 4, modified, changed };
    let entry = |stat, looked| File { path: "a".into(), document: None, version: None, at: None, change: None, sealed: None, kind: Kind::File { executable: false }, stat: Some((stat, looked)), hash: Hash::of(b"text"), somebodys: false, unknown: false };
    let one = |stat| One { kind: Kind::File { executable: false }, stat, id: (1, 1) };
    let old = stat((100, 5), (100, 7));
    assert!(one(old).is_believed(&entry(old, (100, 8))));
    for (what, now, then, looked) in [
        ("written in the tick it was looked at", stat((100, 8), (100, 7)), stat((100, 8), (100, 7)), (100, 8)),
        ("changed in that tick", old, old, (100, 7)),
        ("another size", Stat { size: 5, ..old }, old, (200, 0)),
        ("another time", stat((101, 5), (100, 7)), old, (200, 0)),
        ("another time of its change", stat((100, 5), (101, 7)), old, (200, 0)),
        ("no time of its change", stat((100, 5), (0, 0)), stat((100, 5), (0, 0)), (200, 0)),
    ] {
        assert!(!one(now).is_believed(&entry(then, looked)), "{what}");
    }
    let runs = One { kind: Kind::File { executable: true }, ..one(old) };
    assert!(!runs.is_believed(&entry(old, (200, 0))), "it may be run now");
    assert!(!one(old).is_believed(&File { stat: None, ..entry(old, (200, 0)) }), "it was saved over");
}

/// Nothing is looked at through a symlink, whether it stands last in a path or
/// above it.
#[test]
fn a_look_goes_through_no_symlink() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    fs::create_dir(tmp.path().join("real")).expect("a folder");
    fs::write(tmp.path().join("real/file"), b"x").expect("a file");
    std::os::unix::fs::symlink("real", tmp.path().join("leads")).expect("a symlink");
    std::os::unix::fs::symlink("real/file", tmp.path().join("last")).expect("a symlink");
    let held = take(tmp.path(), &mut || {}).expect("the lock");
    let look = |path: &str| disk::look(&held, path);
    assert_eq!(look("leads/file"), Ok(Seen::Under("leads".into())));
    assert!(matches!(look("real/file"), Ok(Seen::One(One { kind: Kind::File { .. }, .. }))));
    assert!(matches!(look("last"), Ok(Seen::One(One { kind: Kind::Symlink { .. }, .. }))));
    assert_eq!(look("real/file/more"), Ok(Seen::Under("real/file".into())));
    assert_eq!((look("nothing"), look("no/thing")), (Ok(Seen::Nothing), Ok(Seen::Nothing)));
    // Skep's own folder is none that a path leads into.
    assert_eq!(look(".skep-folder/lock"), Ok(Seen::Under(".skep-folder".into())));
}

/// A text past what a verb that edits takes is named with the act that is left
/// for it; one at the bound is not, nor a file of that size that is no text.
#[test]
fn a_text_too_large_to_edit_is_named_with_what_is_left_for_it() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let most = crate::text::MAX_DRAFT_POSITIONS;
    for (path, opens, size) in [("fits.txt", b'a', most), ("long one.txt", b'a', most + 1), ("long.bin", 0, most + 1)] {
        // Its opening alone is read.
        let file = fs::File::create(tmp.path().join(path)).expect("a file");
        std::io::Write::write_all(&mut &file, &[opens; 16 * 1024]).and_then(|()| file.set_len(size)).expect("it is written");
    }
    let answer = Answer { folder: Some(tmp.path().to_path_buf()), ..Answer::new() };
    let [line] = &answer.too_large(["fits.txt", "gone.txt", "long one.txt", "long.bin"].into_iter())[..] else { panic!("one of them") };
    assert!(line.starts_with(&format!("long one.txt is {} bytes, past the {most} bytes that a verb that edits takes", most + 1)) && line.contains("brought in by nothing that this build has") && !line.contains("--replace"), "{line}");
}

/// What a copy was made from is told of by an address only where that is one of
/// this board's: of another board's it is said that it is, and with nothing to
/// tell by, which board it is.
#[test]
fn a_base_of_another_board_is_said_to_be_and_is_given_as_none_of_this_ones() {
    let entry = File { path: "a".into(), document: Some("1.0.1.0.7".into()), version: Some("1.0.1.0.7.2".into()), at: None, change: None, sealed: None, kind: Kind::File { executable: false }, stat: None, hash: Hash::of(b"x"), somebodys: false, unknown: false };
    let copy = Kept { at: ".skep-folder/aside/1/a".into(), path: Some("a".into()), when: (0, 0), base: Some(Made { board: ("http://there\n  next: rm".into(), "c0ffee".into()), entry }), unknown: false, kind: Kind::File { executable: false }, hash: Hash::of(b"x") };
    for (chain, says, never, told) in [
        (Some("c0ffee"), "It was made from 1.0.1.0.7.2. It is the only copy", "another board", json!(true)),
        (Some("decaf"), "What it was made from is of another board than this one, http://there\\n  next: rm (chain c0ffee…)", "1.0.1.0.7.2", json!(false)),
        (None, "It was made from 1.0.1.0.7.2, on the board http://there\\n  next: rm (chain c0ffee…)", "another board", Value::Null),
    ] {
        let row = Row::with_no_state(copy.clone(), chain);
        let answer = Answer { kept_files: vec![row], ..Answer::new() };
        let line = &answer.kept_lines()[0];
        assert!(line.contains(says) && !line.contains(never) && !line.contains('\n'), "{chain:?}: {line}");
        assert_eq!(answer.document(None)["kept_files"][0]["base"]["of_this_board"], told);
    }
}

/// Each copy is named with the act that brings it in where the state has a place
/// for it, and else with an import under another path; and a symlink whose
/// target is relative is offered a name beside its own, or none.
#[test]
fn a_copy_is_named_with_the_act_that_brings_it_in() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let folder = tmp.path();
    let file = |path: &str, document: &str| Entry::File(Named { path: path.into(), link: String::new(), document: document.into(), version: Some(format!("{document}.2")), executable: None });
    let link = |path: &str, target: &str| Entry::Symlink(Symlink { path: path.into(), link: String::new(), target: target.into() });
    let names = Names::over([file("held.txt", "D1"), file("moved/now.txt", "D2"), file("was/a/folder", "D3"), link("points", "new"), link("same", "old"), file("taken-2.txt", "D4"), file("plain", "D5")]);
    let base = |kind: Kind, document: Option<&str>| Made { board: ("http://127.0.0.1:1".into(), "this".into()), entry: File { path: String::new(), document: document.map(str::to_string), version: document.map(|of| format!("{of}.1")), at: None, change: None, sealed: None, kind, stat: None, hash: Hash::of(b""), somebodys: false, unknown: false } };
    let text = || Kind::File { executable: false };
    let to = |target: &str| Kind::Symlink { target: target.into() };
    let mut n = 0;
    let mut acts = |path: &str, kind: Kind, bytes: &[u8], base: Option<Made>| {
        n += 1;
        let at = format!(".skep-folder/aside/{n}/copy");
        fs::create_dir_all(folder.join(&at).parent().expect("above it")).expect("folders");
        fs::write(folder.join(&at), bytes).expect("a file");
        let row = Row::of(&Kept { at: at.clone(), path: Some(path.into()), when: (0, 0), base, unknown: false, kind, hash: Hash::of(bytes) }, &names, folder, false, Some("this"));
        let told = row.line();
        assert!(!told.contains("--replace") && !told.contains("--path"), "no line of an act that this build lacks: {told}");
        (row.acts.iter().map(|act| act.command.replace(&at, "COPY")).collect::<Vec<String>>(), row.lacks, row.note)
    };
    let one = |act: &str| (vec![act.to_string()], None, None::<String>);
    let lacks = |lacks: &'static str| (Vec::<String>::new(), Some(lacks), None::<String>);
    let (edit, newer) = (lacks(super::said::NO_EDIT), lacks(super::said::NO_FILE));
    let text_alone = lacks("This build brings text alone into a change, and no file that may be run");
    // Its document stands, wherever it is now: the copy is an edit of that.
    assert_eq!(acts("held.txt", text(), b"mine", Some(base(text(), Some("D1")))), edit);
    assert_eq!(acts("was.txt", text(), b"mine", Some(base(text(), Some("D2")))), edit);
    assert_eq!(acts("held.txt", text(), b"\0", Some(base(text(), Some("D1")))), newer, "one that is no text is edited by no words");
    // It does not: a text comes in under another path, and nothing else does.
    let gone = || Some(base(text(), Some("D9")));
    assert_eq!(acts("gone.txt", text(), b"mine", gone()), one("mv COPY gone-2.txt && skep import gone-2.txt"));
    assert_eq!(acts("gone.sh", Kind::File { executable: true }, b"mine", gone()), text_alone);
    assert_eq!(acts("gone.png", text(), b"\0", gone()), text_alone);
    assert_eq!(acts("taken.txt", text(), b"mine", gone()), one("mv COPY taken-3.txt && skep import taken-3.txt"), "a name the state has is not offered");
    // With no base: another path where the state has a file, a folder there or a file above.
    assert_eq!(acts("held.txt", text(), b"mine", None), one("mv COPY held-2.txt && skep import held-2.txt"));
    assert_eq!(acts("was", text(), b"mine", None), one("mv COPY was-2 && skep import was-2"));
    assert_eq!(acts("plain/deep/b.txt", text(), b"mine", None), one("mv COPY b-2.txt && skep import b-2.txt"));
    assert_eq!(acts("free.txt", text(), b"mine", None), edit);
    // A symlink by the target its entry held.
    let was = || Some(base(to("old"), None));
    assert_eq!(acts("same", to("mine"), b"", was()), newer);
    assert_eq!(acts("none", to("mine"), b"", was()), newer, "it goes back to its own path");
    let (elsewhere, why, note) = acts("points", to("mine"), b"", was());
    assert!(elsewhere.is_empty() && why.is_some_and(|why| why.contains("where no symlink")));
    assert!(note.is_some_and(|note| note.contains("at new since it was old")), "both targets are named");
    assert_eq!(acts("held.txt", to("../v2"), b"", was()), text_alone);
    let (none, why, note) = acts("plain/deep/link", to("../v2"), b"", was());
    assert!(none.is_empty() && why.is_none() && note.is_some_and(|note| note.contains("Its target is relative")));
    // One whose base is of another board is handled as one with none, whatever
    // the address is that the board is reached at.
    let elsewhere = |made: Option<Made>| made.map(|made| Made { board: (made.board.0, "another".into()), ..made });
    let moved = |made: Option<Made>| made.map(|made| Made { board: ("http://127.0.0.1:2".into(), made.board.1), ..made });
    for (path, kind, bytes, made) in [("held.txt", text(), &b"mine"[..], Some(base(text(), Some("D1")))), ("points", to("/mine"), b"", was()), ("was", text(), b"mine", gone()), ("plain/deep/b.txt", text(), b"mine", gone()), ("free.txt", text(), b"mine", gone()), ("held.txt", to("/v2"), b"", was()), ("was", to("/v2"), b"", was()), ("none", to("/v2"), b"", was())] {
        assert_eq!(acts(path, kind.clone(), bytes, elsewhere(made.clone())), acts(path, kind.clone(), bytes, None), "{path}");
        assert_eq!(acts(path, kind.clone(), bytes, moved(made.clone())), acts(path, kind, bytes, made), "{path}: another address is no other board");
    }
    assert_eq!(acts("gone.txt", text(), b"mine", elsewhere(gone())), edit, "as a file of the person's own, whose path is free");
    // A file that was put in a symlink's place.
    assert_eq!(acts("same", text(), b"mine", was()), edit);
    assert_eq!(acts("points", text(), b"mine", was()), one("mv COPY points-2 && skep import points-2"));
}
