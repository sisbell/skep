//! The index of a state's names, and the words a later act may name again.

use std::collections::BTreeSet;

use super::*;
use crate::board::frames::{T_EXECUTABLE, T_PATH, T_SYMLINK};
use crate::board::LinkSpan;

/// Returns the stored span `width` wide at `start`.
fn span(start: &str, width: u64) -> LinkSpan {
    LinkSpan { start: start.to_string(), width: format!("{}{width}", "0.".repeat(start.split('.').count() - 1)) }
}

fn file(path: &str, document: &str, link: &str, executable: Option<&str>) -> Entry {
    Entry::File(File { path: path.into(), link: link.into(), document: document.into(), version: Some(format!("{document}.1")), executable: executable.map(str::to_string) })
}

#[test]
fn a_name_is_found_by_its_path_its_document_and_each_of_its_links() {
    let names = Names::over([
        file("b", "1.0.1.0.5", "1.0.1.0.9.0.2.1", Some("1.0.1.0.9.0.2.2")),
        Entry::Symlink(Symlink { path: "a".into(), link: "1.0.1.0.9.0.2.3".into(), target: b"b".to_vec() }),
    ]);
    assert_eq!((names.len(), names.is_empty()), (2, false));
    assert_eq!(names.iter().map(Entry::path).collect::<Vec<_>>(), ["a", "b"]);
    assert_eq!(names.of("1.0.1.0.5").map(|file| file.path.as_str()), Some("b"));
    assert_eq!(names.of("1.0.1.0.5.1"), None, "a version is no document");
    for (link, path) in [("1.0.1.0.9.0.2.1", "b"), ("1.0.1.0.9.0.2.2", "b"), ("1.0.1.0.9.0.2.3", "a")] {
        assert_eq!(names.by_link(link).map(Entry::path), Some(path));
    }
    assert_eq!((names.at("c"), names.by_link("1.0.1.0.9.0.2.4")), (None, None));
    assert!(Names::default().is_empty());
}

/// A sealed change says of each of its files whether it may be run, whatever the state
/// has, and of no other.
#[test]
fn a_sealed_change_gives_its_own_files_their_modes() {
    const SEAL: &str = "1.0.1.0.72.1";
    let (made, kept) = (Some("1.0.1.0.9.0.2.2"), Some("1.0.1.0.9.0.2.4"));
    let names = Names::over([file("a", "1.0.1.0.5", "1.0.1.0.9.0.2.1", made), file("b", "1.0.1.0.6", "1.0.1.0.9.0.2.3", None), file("c", "1.0.1.0.7", "1.0.1.0.9.0.2.5", kept), file("d", "1.0.1.0.8", "1.0.1.0.9.0.2.6", kept)]);
    let names = names.with_modes(&[("a", false), ("b", true), ("c", true)].map(|(path, may_run)| (path.to_string(), may_run)).into(), SEAL);
    let modes: Vec<Option<&str>> = names.iter().map(|entry| if let Entry::File(file) = entry { file.executable.as_deref() } else { None }).collect();
    assert_eq!(modes, [None, Some(SEAL), kept, kept]);
}

#[test]
fn only_words_in_an_honored_record_are_offered_again() {
    let link = |from: Vec<LinkSpan>, to: Vec<LinkSpan>, ty: &str| LinkValue { from, to, ty: vec![span(ty, 1)], at: Some(1), time: None, retracted_at: None };
    let to_file = || vec![span("1.0.1.0.5", 1)];
    let (stopped, honored_one, two) = ("1.0.1.0.20.0.1.4", "1.0.1.0.21.0.1.7", "1.0.1.0.22.0.1.2");
    let links = [
        ("l1", link(vec![span(stopped, 5)], to_file(), T_PATH), &b"a.txt"[..]),
        ("l2", link(vec![span(honored_one, 1), span(stopped, 4)], to_file(), T_PATH), b"a.txt"),
        ("l3", link(vec![], to_file(), T_EXECUTABLE), b""),
        ("l4", link(vec![span(honored_one, 5)], to_file(), T_PATH), b"a.txt"),
        ("l5", link(vec![span(two, 5)], to_file(), T_PATH), b"a.txt"),
        ("l6", link(vec![span(two, 1)], vec![span(two, 2)], T_SYMLINK), b"z"),
    ];
    let offered = |text: &[u8], honored: &[&str]| {
        let honored: BTreeSet<String> = honored.iter().map(|record| record.to_string()).collect();
        reusable(text, links.iter().map(|(address, value, text)| (*address, value, *text)), &honored)
    };
    let both = ["1.0.1.0.21", "1.0.1.0.22"];
    let first = offered(b"a.txt", &both).unwrap();
    assert_eq!((first.link.as_str(), first.record.as_str()), ("l4", "1.0.1.0.21"), "the first whose words lie whole in an honored record");
    assert_eq!(first.words, [StoredIspan { chain: "1.0.1.0.21.0.1".into(), first: 7, width: 5 }]);
    assert_eq!(offered(b"a.txt", &["1.0.1.0.22"]).map(|words| words.link), Some("l5".into()));
    assert_eq!(offered(b"z", &both).map(|words| words.link), Some("l6".into()), "a symlink's own path too");
    assert_eq!(offered(b"a.txt", &[]), None);
    assert_eq!(offered(b"", &both), None);
    assert_eq!(offered(b"b.txt", &both), None);
}
