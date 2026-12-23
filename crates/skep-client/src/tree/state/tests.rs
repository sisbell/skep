//! A state built from data and broken one way at a time; the fold of a chain;
//! and what two states differ by. No board is asked: the walk is handed the
//! links it names.

use std::collections::BTreeMap;

use super::*;
use crate::board::frames::{T_EXECUTABLE, T_PATH, T_SNAPSHOT, T_SYMLINK};

const TREE: &str = "1.0.1.0.9";

/// Returns the stored span `width` wide at `start`.
fn span(start: &str, width: u64) -> LinkSpan {
    LinkSpan { start: start.to_string(), width: format!("{}{width}", "0.".repeat(start.split('.').count() - 1)) }
}

/// Returns the document of file `k`, and its version `v`.
fn file(k: u32) -> String {
    format!("1.0.1.0.{}", 100 + k)
}

fn version(k: u32, v: u32) -> String {
    format!("{}.{v}", file(k))
}

/// Returns the address of link `n` of the tree.
fn at(n: u32) -> String {
    format!("{TREE}.0.2.{n}")
}

/// A tree as data: its links by address, its files' versions, and the words
/// of its names.
#[derive(Clone)]
struct Given {
    tree: Tree,
    links: BTreeMap<String, LinkValue>,
    members: BTreeMap<String, Member>,
    texts: BTreeMap<String, Text>,
}

impl Given {
    /// Returns an empty published tree.
    fn new() -> Given {
        Given { tree: Tree { address: TREE.into(), owner: "1.0.1".into(), published: true }, links: BTreeMap::new(), members: BTreeMap::new(), texts: BTreeMap::new() }
    }

    fn put(&mut self, n: u32, from: Vec<LinkSpan>, to: Vec<LinkSpan>, ty: &str) -> &mut Given {
        self.links.insert(at(n), LinkValue { from, to, ty: vec![span(ty, 1)], at: Some(u64::from(n)), retracted_at: None });
        self
    }

    /// Puts a path link at `n`: file `k` is called `text`.
    fn path(&mut self, n: u32, text: &str, k: u32) -> &mut Given {
        self.texts.insert(at(n), Text { name: text.into(), target: Vec::new() });
        self.put(n, vec![span("1.0.1.0.8.0.1.1", 5)], vec![span(&file(k), 1)], T_PATH)
    }

    fn executable(&mut self, n: u32, k: u32) -> &mut Given {
        self.put(n, vec![], vec![span(&file(k), 1)], T_EXECUTABLE)
    }

    fn symlink(&mut self, n: u32, text: &str, target: &[u8]) -> &mut Given {
        self.texts.insert(at(n), Text { name: text.into(), target: target.to_vec() });
        self.put(n, vec![span("1.0.1.0.8.0.1.1", 5)], vec![span("1.0.1.0.8.0.1.9", 5)], T_SYMLINK)
    }

    fn piece(&mut self, n: u32, names: &[String]) -> &mut Given {
        self.put(n, vec![], names.iter().map(|name| span(name, 1)).collect(), T_PIECE)
    }

    fn snapshot(&mut self, n: u32, names: &[String]) -> &mut Given {
        self.put(n, vec![], names.iter().map(|name| span(name, 1)).collect(), T_SNAPSHOT)
    }

    /// Puts version `v` of file `k`, minted at `at`.
    fn minted(&mut self, k: u32, v: u32, at: u64) -> &mut Given {
        self.members.insert(version(k, v), Member { document: file(k), published: true, at: Some(at) });
        self
    }

    /// Reads the state the link at `n` names.
    fn read(&self, n: u32) -> Result<State, Fault> {
        let read = |addresses: &[String]| Ok::<_, ()>(addresses.iter().map(|address| self.links.get(address).cloned()).collect());
        match walk(&self.tree, &at(n), &self.links[&at(n)], 1 << 20, read) {
            Ok(walked) => check(walked, &self.members, &self.texts),
            Err(Stopped::Fault(fault)) => Err(fault),
            Err(stopped) => panic!("{stopped:?}"),
        }
    }
}

/// Returns a well-formed state at link 50: two files, one of them
/// executable, and a symlink, in a piece at 20 and one at 21.
fn whole() -> Given {
    let mut given = Given::new();
    given.minted(1, 1, 5).minted(2, 3, 6);
    given.path(10, "a.txt", 1).path(11, "bin/run", 2).executable(12, 2).symlink(13, "latest", b"../a.txt");
    given.piece(20, &[version(1, 1), at(10), at(13)]).piece(21, &[version(2, 3), at(11), at(12)]);
    given.snapshot(50, &[at(20), at(21)]);
    given
}

#[test]
fn a_well_formed_state_holds_each_file_with_its_version_name_and_mode() {
    let state = whole().read(50).unwrap();
    assert_eq!((state.snapshot(), state.at(), state.pins(), state.named()), (at(50).as_str(), Some(50), true, 8));
    let paths: Vec<&str> = state.names().iter().map(Entry::path).collect();
    assert_eq!(paths, ["a.txt", "bin/run", "latest"]);
    let Some(Entry::File(run)) = state.names().at("bin/run") else { panic!("a file") };
    assert_eq!(*run, File { path: "bin/run".into(), link: at(11), document: file(2), version: Some(version(2, 3)), executable: Some(at(12)) });
    let Some(Entry::Symlink(latest)) = state.names().at("latest") else { panic!("a symlink") };
    assert_eq!((latest.target.as_slice(), &latest.link), (&b"../a.txt"[..], &at(13)));
}

#[test]
fn a_state_broken_in_one_way_is_refused_by_that_way() {
    type Case<'c> = (&'c str, &'c dyn Fn(&mut Given), Fault);
    let stray = |address: String| Fault::Stray { address };
    let regular = "1.1.0.1.0.1.0.3.27.2.2";
    let parent = "1.1.0.1.0.1.0.3.27";
    let to_file = || vec![span(&file(1), 1)];
    let elsewhere = "1.0.1.0.90.0.2.4".to_string();
    let cases: &[Case<'_>] = &[
        // What a state may name, and in which shape.
        ("a link of the mode regular", &|g| { g.put(14, vec![], to_file(), regular).piece(20, &[version(1, 1), at(10), at(13), at(14)]); }, stray(at(14))),
        ("a link typed at a parent", &|g| { g.put(14, vec![span("1.0.1.0.8.0.1.1", 5)], to_file(), parent).piece(20, &[version(1, 1), at(10), at(13), at(14)]); }, stray(at(14))),
        ("a path to two documents", &|g| { g.put(10, vec![span("1.0.1.0.8.0.1.1", 5)], vec![span(&file(1), 1), span(&file(3), 1)], T_PATH); }, stray(at(10))),
        ("an address nothing is at", &|g| { g.links.remove(&at(13)); }, stray(at(13))),
        ("a document named bare", &|g| { g.piece(20, &[version(1, 1), at(10), at(13), file(3)]).members.insert(file(3), Member { document: file(3), published: true, at: Some(5) }); }, stray(file(3))),
        ("a version no document has", &|g| { g.piece(20, &[version(1, 1), at(10), at(13), version(3, 1)]); }, stray(version(3, 1))),
        ("an account", &|g| { g.piece(20, &[version(1, 1), at(10), at(13), "1.0.1".into()]); }, stray("1.0.1".into())),
        // One version and one path a document.
        ("two versions of one document", &|g| { g.minted(1, 2, 7).piece(20, &[version(1, 1), version(1, 2), at(10), at(13)]); }, Fault::TwoVersions { document: file(1), versions: [version(1, 1), version(1, 2)] }),
        ("two paths to one document", &|g| { g.path(14, "c.txt", 1).piece(20, &[version(1, 1), at(10), at(13), at(14)]); }, Fault::TwoPaths { document: file(1), links: [at(10), at(14)] }),
        ("a version with no path", &|g| { g.piece(20, &[version(1, 1), at(13)]); }, Fault::NoPath { address: version(1, 1) }),
        ("a path with no version", &|g| { g.piece(20, &[at(10), at(13)]); }, Fault::NoVersion { link: at(10), document: file(1) }),
        // The names among themselves.
        ("a symlink at a file's path", &|g| { g.symlink(13, "a.txt", b"x"); }, Fault::Alike { path: "a.txt".into(), links: [at(10), at(13)] }),
        ("a name that is another's folder", &|g| { g.path(10, "bin", 1); }, Fault::Inside { path: "bin/run".into(), folder: "bin".into() }),
        ("a name two folders inside another", &|g| { g.symlink(13, "bin/run/deep/er", b"x"); }, Fault::Inside { path: "bin/run/deep/er".into(), folder: "bin/run".into() }),
        // `bin-x` stands between the two in byte order.
        ("a folder's name with another between them", &|g| { g.path(10, "bin", 1).symlink(13, "bin-x", b"x"); }, Fault::Inside { path: "bin/run".into(), folder: "bin".into() }),
        // Where a link stands.
        ("a link of another home", &|g| { g.piece(20, &[version(1, 1), at(10), elsewhere.clone()]); }, Fault::Elsewhere { address: elsewhere.clone(), named_by: at(20) }),
        ("a link above the one that names it", &|g| { g.symlink(30, "latest", b"x").piece(20, &[version(1, 1), at(10), at(30)]); }, Fault::NotBelow { address: at(30), named_by: at(20) }),
        ("a piece that names itself", &|g| { g.piece(20, &[version(1, 1), at(10), at(20)]); }, Fault::NotBelow { address: at(20), named_by: at(20) }),
        // When a version was minted.
        ("a version minted after the snapshot", &|g| { g.minted(1, 1, 51); }, Fault::Future { address: version(1, 1), at: 51, snapshot_at: 50 }),
        // The mode.
        ("an executable link with no version", &|g| { g.executable(12, 3); }, Fault::NoFile { link: at(12), document: file(3) }),
        ("two executable links for one document", &|g| { g.executable(14, 2).piece(21, &[version(2, 3), at(11), at(12), at(14)]); }, Fault::TwoExecutables { document: file(2), links: [at(12), at(14)] }),
        // Whose the words are.
        ("a version of a private document", &|g| g.members.get_mut(&version(2, 3)).unwrap().published = false, Fault::Private { address: version(2, 3) }),
    ];
    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|(case, change, fault)| {
            let mut given = whole();
            change(&mut given);
            let read = given.read(50);
            (read.as_ref().err() != Some(fault)).then(|| format!("{case}: {}", read.map_or_else(|other| format!("{other:?}"), |_| "read as a state".into())))
        })
        .collect();
    assert!(wrong.is_empty(), "{} of {} broken states are not refused by their own fault:\n{}", wrong.len(), cases.len(), wrong.join("\n"));
    assert!(whole().minted(1, 1, 50).read(50).is_ok(), "minted by the snapshot's own commit");
}

#[test]
fn a_position_the_board_does_not_give_is_refused_by_name() {
    let mut given = whole();
    given.members.get_mut(&version(1, 1)).unwrap().at = None;
    assert_eq!(given.read(50), Err(Fault::Undated { address: version(1, 1) }));
    let mut given = whole();
    given.links.get_mut(&at(50)).unwrap().at = None;
    assert_eq!(given.read(50), Err(Fault::Undated { address: at(50) }));
}

#[test]
fn a_state_with_several_faults_gives_the_first_in_the_order_told() {
    // Each change breaks one thing more, and each is told before the ones
    // made ahead of it.
    let mut given = whole();
    given.path(10, "bin", 1);
    assert!(matches!(given.read(50), Err(Fault::Inside { .. })));
    given.symlink(13, "bin", b"x");
    assert!(matches!(given.read(50), Err(Fault::Alike { .. })));
    given.path(11, "../run", 2);
    assert!(matches!(given.read(50), Err(Fault::Name { .. })));
    given.executable(12, 3);
    assert!(matches!(given.read(50), Err(Fault::NoFile { .. })));
    given.minted(1, 2, 7).piece(20, &[version(1, 1), version(1, 2), at(10), at(13)]);
    assert!(matches!(given.read(50), Err(Fault::TwoVersions { .. })));
    given.minted(1, 2, 70);
    assert!(matches!(given.read(50), Err(Fault::Future { .. })));
    given.links.remove(&at(13));
    assert_eq!(given.read(50), Err(Fault::Stray { address: at(13) }));
    given.snapshot(50, &[at(20), at(21), at(60)]);
    assert!(matches!(given.read(50), Err(Fault::NotBelow { .. })));
}

#[test]
fn a_private_trees_state_names_documents_and_no_version() {
    let mut given = Given::new();
    given.tree.published = false;
    given.path(10, "a.txt", 1).members.insert(file(1), Member { document: file(1), published: false, at: Some(4) });
    given.snapshot(50, &[file(1), at(10)]);
    let state = given.read(50).unwrap();
    assert!(!state.pins());
    assert_eq!(state.names().of(&file(1)).map(|file| (&file.path[..], &file.version)), Some(("a.txt", &None)));

    given.minted(1, 1, 5).snapshot(50, &[version(1, 1), at(10)]);
    assert_eq!(given.read(50), Err(Fault::Stray { address: version(1, 1) }));
}

#[test]
fn a_name_git_would_not_check_out_makes_a_state_refused_with_its_path() {
    use NameFault::*;
    let form = |name: &[u8], symlink: bool| {
        let mut given = whole();
        if symlink {
            given.symlink(13, "", b"x").texts.get_mut(&at(13)).unwrap().name = name.to_vec();
        } else {
            given.path(10, "", 1).texts.get_mut(&at(10)).unwrap().name = name.to_vec();
        }
        match given.read(50) {
            Ok(_) => None,
            Err(Fault::Name { link, path, form }) => {
                assert_eq!((link, path.as_slice()), (at(if symlink { 13 } else { 10 }), name));
                Some(form)
            }
            Err(fault) => panic!("{fault:?} of {name:?}"),
        }
    };
    let refused: [(&[u8], NameFault); 35] = [
        (b"", Empty), (b"a//b", EmptyPart), (b"/a", EmptyPart), (b"a/", EmptyPart), (b"/", EmptyPart),
        (b".", DotPart), (b"..", DotPart), (b"a/./b", DotPart), (b"a/../../b", DotPart),
        (b"a\0b", Nul), (b"a\xffb", NotUtf8), (b"\xc3", NotUtf8),
        (b".git", GitFolder), (b".GIT", GitFolder), (b".gIt/config", GitFolder), (b"a/.git/hooks/post-commit", GitFolder),
        (b"git~1", GitFolder), (b"GIT~1/x", GitFolder), (b"a/git~1 ", GitFolder),
        ("\u{200c}.git".as_bytes(), GitFolder), (".g\u{200d}it".as_bytes(), GitFolder), (".git\u{feff}".as_bytes(), GitFolder), (".GI\u{206a}T/x".as_bytes(), GitFolder),
        (b".git.", GitFolder), (b".git ", GitFolder), (b".git . ./x", GitFolder), (b".git...", GitFolder),
        (b".git::$INDEX_ALLOCATION", GitFolder), (b".git:x", GitFolder), (b"git~1::$DATA/x", GitFolder),
        (b".git\\config", GitFolder), (b"a\\.git\\config", GitFolder), (b"a\\git~1", GitFolder), (b"a/b\\.git.", GitFolder), (b"\\\\.git", GitFolder),
    ];
    for (name, fault) in refused {
        assert_eq!(form(name, false), Some(fault), "{}", name.escape_ascii());
        assert_eq!(form(name, true), Some(fault), "{}, a symlink", name.escape_ascii());
    }
    let passed: [&[u8]; 19] = [
        b".gitignore", b"c.git", b"git~10x", b"git~2", b"git~", b".gitmodules", b"x/.gitattributes", b"...", b"..x", b".g", b".gitx", b".git-x", b"a:b",
        b"a\\b", "\u{e9}t\u{e9}/\u{200d}".as_bytes(), b" ", b"\xf0\x9f\x8c\xb3",
        // A backslash that opens a part: git reads no name past it.
        b"\\.git", b"a/\\git~1",
    ];
    for name in passed {
        assert_eq!(form(name, false), None, "{}", name.escape_ascii());
    }
    for name in [&b".gitmodules"[..], b".GITMODULES", b"x/.gitmodules", b".gitmodules .", b"gitmod~1", b"GITMOD~4 ", b"gi7eba~1", b"gi7eb~12", b".gitmodules::$DATA", ".git\u{200c}modules".as_bytes(), b"a\\.gitmodules"] {
        assert_eq!(form(name, true), Some(Gitmodules), "{}", name.escape_ascii());
    }
    for name in [&b".gitmodulesx"[..], b"gitmod~5", b"gitmodules", b"gi7eba~0", b"gi7ebb~1"] {
        assert_eq!(form(name, true), None, "{}", name.escape_ascii());
    }

    // A target is no name: what a name may not be, a target may.
    let mut given = whole();
    for target in [&b"../../.bashrc"[..], b"/etc/x", b".git", b"", b"\xff"] {
        given.symlink(13, "latest", target);
        assert!(given.read(50).is_ok(), "{}", target.escape_ascii());
    }
}

// ── the walk ──────────────────────────────────────────────────────────────

#[test]
fn a_walk_asks_for_each_link_once_a_level_at_a_time_and_counts_each_naming() {
    let mut given = whole();
    // The piece at 20 is named by the snapshot and by the piece at 22, which
    // names a version again.
    given.piece(22, &[at(20), version(1, 1)]).snapshot(50, &[at(22), at(20), at(21)]);
    let mut asked: Vec<Vec<String>> = Vec::new();
    let mut budgeted = |budget: u64| {
        asked.clear();
        let walked = walk(&given.tree, &at(50), &given.links[&at(50)], budget, |addresses| {
            asked.push(addresses.to_vec());
            Ok::<_, ()>(addresses.iter().map(|address| given.links.get(address).cloned()).collect())
        });
        (walked.map(|walked| (walked.named, walked.documents.len(), walked.links.len())), asked.clone())
    };
    let levels = vec![vec![at(20), at(21), at(22)], vec![at(10), at(11), at(12), at(13)]];
    assert_eq!(budgeted(11), (Ok((11, 2, 4)), levels.clone()));
    let (stopped, read) = budgeted(10);
    assert_eq!(stopped, Err(Stopped::PastBudget { named: 11, budget: 10 }));
    assert_eq!(read, levels[..1], "what a refused level names is not read");
}

// ── a chain ───────────────────────────────────────────────────────────────

#[test]
fn of_two_links_on_one_predecessor_the_first_by_address_is_honored() {
    let fold = |links: &[(&'static str, Option<&'static str>)]| honored(links.iter().copied());
    assert_eq!(fold(&[]), Vec::<&str>::new());
    assert_eq!(fold(&[("a", None), ("b", None)]), ["a"], "two first ones");
    assert_eq!(fold(&[("a", None), ("b", Some("a")), ("c", Some("a"))]), ["a", "b"], "two on one");
    assert_eq!(fold(&[("a", None), ("b", Some("a")), ("c", Some("a")), ("d", Some("c"))]), ["a", "b"], "one on the loser");
    assert_eq!(fold(&[("a", None), ("b", Some("a")), ("c", Some("a")), ("d", Some("c")), ("e", Some("b"))]), ["a", "b", "e"], "and the chain goes on from the winner");
    assert_eq!(fold(&[("a", Some("x")), ("b", Some("a"))]), Vec::<&str>::new(), "none follows nothing");
}

#[test]
fn addresses_stand_in_the_order_they_are_minted() {
    let mut addresses = [at(10), at(9), at(100), version(1, 2), version(1, 10), file(1)].map(InOrder).to_vec();
    addresses.sort();
    let sorted: Vec<String> = addresses.into_iter().map(|address| address.0).collect();
    assert_eq!(sorted, [at(9), at(10), at(100), file(1), version(1, 2), version(1, 10)]);
}

// ── what two states differ by ─────────────────────────────────────────────

/// Returns three folders of two files each, a piece a folder, at 50.
fn folders() -> Given {
    let mut given = Given::new();
    for (k, folder) in ["a", "b", "c"].into_iter().enumerate() {
        let k = k as u32;
        let (one, two) = (2 * k + 1, 2 * k + 2);
        given.minted(one, 1, 5).minted(two, 1, 5);
        given.path(10 + one, &format!("{folder}/one"), one).path(10 + two, &format!("{folder}/two"), two);
        given.piece(20 + k, &[version(one, 1), version(two, 1), at(10 + one), at(10 + two)]);
    }
    given.snapshot(50, &[at(20), at(21), at(22)]);
    given
}

#[test]
fn two_states_differ_only_beneath_the_pieces_they_do_not_share() {
    let mut given = folders();
    given.minted(3, 2, 52).piece(60, &[version(3, 2), version(4, 1), at(13), at(14)]).snapshot(61, &[at(20), at(60), at(22)]);
    let (before, after) = (given.read(50).unwrap(), given.read(61).unwrap());
    let changed = before.difference(&after);
    assert_eq!((changed.added.len(), changed.removed.len(), changed.changed.len()), (0, 0, 1));
    let change = &changed.changed[0];
    assert_eq!((change.after.path(), change.renamed(), change.rewritten(), change.mode_changed()), ("b/one", false, true, false));
    assert_eq!(before.beneath(&after).len(), 4, "the two folders both name are passed over");
    assert!(before.difference(&before).is_empty());

    // A file gone, one new, one renamed, one made executable.
    given.minted(7, 1, 62).path(63, "c/three", 7).path(64, "c/deux", 6).executable(65, 1);
    given.piece(66, &[version(1, 1), version(2, 1), at(11), at(12), at(65)]).piece(67, &[version(6, 1), version(7, 1), at(63), at(64)]).snapshot(68, &[at(66), at(60), at(67)]);
    let last = given.read(68).unwrap();
    let changed = after.difference(&last);
    let paths = |entries: &[Entry]| entries.iter().map(|entry| entry.path().to_string()).collect::<Vec<_>>();
    assert_eq!((paths(&changed.added), paths(&changed.removed)), (vec!["c/three".to_string()], vec!["c/one".to_string()]));
    let told: Vec<_> = changed.changed.iter().map(|change| (change.before.path(), change.after.path(), change.renamed(), change.rewritten(), change.mode_changed())).collect();
    assert_eq!(told, [("a/one", "a/one", false, false, true), ("c/two", "c/deux", true, false, false)]);
}

#[test]
fn one_content_under_two_addresses_is_no_difference() {
    let mut given = folders();
    // The folder b written again as it was, whole, and then in two pieces
    // with a name link written again.
    given.piece(60, &[version(3, 1), version(4, 1), at(13), at(14)]).snapshot(61, &[at(20), at(60), at(22)]);
    given.path(62, "b/two", 4).piece(63, &[version(3, 1), at(13)]).piece(64, &[version(4, 1), at(62)]).snapshot(65, &[at(20), at(22), at(63), at(64)]);
    let first = given.read(50).unwrap();
    for later in [61, 65] {
        assert_eq!(first.difference(&given.read(later).unwrap()), Difference::default(), "{later}");
    }

    // A symlink is what stands at its path.
    given.symlink(70, "z", b"a/one").snapshot(71, &[at(20), at(21), at(22), at(70)]);
    given.symlink(72, "z", b"a/one").snapshot(73, &[at(20), at(21), at(22), at(72)]);
    given.symlink(74, "z", b"a/two").snapshot(75, &[at(20), at(21), at(22), at(74)]);
    let (one, again, other) = (given.read(71).unwrap(), given.read(73).unwrap(), given.read(75).unwrap());
    assert!(one.difference(&again).is_empty());
    let changed = one.difference(&other);
    assert_eq!((changed.changed.len(), changed.changed[0].rewritten(), changed.changed[0].renamed()), (1, true, false));
    assert_eq!(first.difference(&one).added.len(), 1);
}
