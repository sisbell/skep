//! The claims of a plan: over sources made by hand, and over folders and
//! repositories of a test's own where what stands on the disk is the claim.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::addresses::{find, Addresses};
use super::editions::{Edition, EditionBound, PathWords};
use super::public::Publishing;
use super::statement::UNTOLD;
use super::uploads::{PastLimit, Room, Uploads};
use super::{plan, Bounds, Ground, Named, Past, Plan, Terms, Told, BESIDE};
use crate::board::LinkSpan;
use crate::hex;
use crate::address::parse_address;
use crate::allow::Lines;
use crate::leak_gate::{none_found, LIST, LOOKED_FOR, NO_SECRETS, VERSION};
use crate::media::upload::{Deposit, Deposits, LimitSource, Upload, UploadId};
use crate::share::Grantee;
use crate::tree::home::{Came, Listed, Moment};
use crate::tree::read::Reached;
use crate::tree::source::class::{Form, Format, IgnoredBy, LeftOut, Reading, Rule, Why};
use crate::tree::source::commit::{Branches, Committed, NamedBy};
use crate::tree::source::folder::{self, By, Folder, Head, Key, Listing, WorkTree};
use crate::tree::source::tests::{away_from_the_machine_in, bytes, commit_all, excluding, folder_of, git, no_rule, paths, put, put_all, repository, why};
use crate::tree::source::{commit, Content, Entry, Idle, Origin, Source, Unreached};
use crate::tree::typed::{Besides, Settings, Typed};
use crate::tree::state::{NameFault, Tree};

/// The commit the made sources name.
pub(super) const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

/// The reason the made plans ask nothing of a board.
pub(super) const NO_BOARD: &str = "no board was named";

// ── A SOURCE MADE BY HAND ─────────────────────────────────────────────────

/// A file that holds `bytes`, going by the upload where they are a binary's.
pub(super) fn file(path: &str, bytes: &[u8]) -> Entry {
    let reading = Reading::of(bytes, bytes.len() as u64, Some(Format::Sha1), false, NO_SECRETS.beside(None), false).expect("bytes are read").expect("whole");
    Entry { path: path.to_string(), id: reading.id.clone(), content: Content::File { executable: false, upload: reading.form == Form::Binary, reading }, seen: None }
}

/// What one reading of a text gives.
fn reading_of(bytes: &[u8]) -> Reading {
    let Content::File { reading, .. } = file("a", bytes).content else { unreachable!("it is a file") };
    reading
}

/// A binary of `size` bytes, each its last byte `last`.
pub(super) fn binary(path: &str, size: usize, last: u8) -> Entry {
    let mut held = vec![0; size];
    held[size - 1] = last;
    file(path, &held)
}

/// A symlink to `target`.
pub(super) fn link(path: &str, target: &[u8]) -> Entry {
    Entry { path: path.to_string(), id: None, content: Content::Symlink { target: target.to_vec() }, seen: None }
}

/// A path left out.
pub(super) fn left(path: &[u8], why: Why) -> LeftOut {
    LeftOut { path: path.to_vec(), folder: false, why }
}

/// A plain folder.
pub(super) fn plain() -> Folder {
    Folder { real: "/somewhere/made".into(), key: Key::of(b"/somewhere/made"), nested: Vec::new(), taken_back: Vec::new(), came: Default::default(), by: By::ItsFiles }
}

/// A clean checkout of a commit, whole.
pub(super) fn head() -> Head {
    Head { commit: COMMIT.to_string(), reference: Some(b"refs/heads/main".to_vec()), whole: true, ..Head::default() }
}

/// Paths that a folder's lists tell of, each by itself.
fn listing(paths: &[&str]) -> Listing {
    Listing { every: bytes(paths), named: bytes(paths) }
}

/// The working tree at the root of a repository, standing so to its commit.
pub(super) fn work_tree(head: Option<Head>) -> Folder {
    let tree = WorkTree { root: "/somewhere/made".into(), prefix: Vec::new(), git_version: Some("2.54.0".to_string()), absent: Listing::default(), sparse: Listing::default(), head };
    Folder { by: By::Git(tree), ..plain() }
}

/// A commit read under a branch.
pub(super) fn committed() -> Committed {
    Committed { root: "/somewhere/made".into(), commit: COMMIT.to_string(), reference: Some(b"refs/heads/main".to_vec()), named_by: NamedBy::Branch, git_version: Some("2.54.0".to_string()), skepignore: false, gitignore: false }
}

/// These files, from `origin`.
pub(super) fn source(origin: Origin, entries: Vec<Entry>) -> Source {
    Source { entries, left_out: Vec::new(), capped: Vec::new(), idle: Idle::default(), format: Some(Format::Sha1), origin }
}

/// These files, from a plain folder.
fn of_a_folder(entries: Vec<Entry>) -> Source {
    source(Origin::Folder(plain()), entries)
}

/// What a plan is asked with beside its source.
pub(super) struct Asked {
    pub(super) published: bool,
    pub(super) rule: Rule,
    pub(super) label: Vec<u8>,
    pub(super) named: bool,
    pub(super) told: Told,
    pub(super) ground: Ground,
    pub(super) lines: fn() -> Lines,
    pub(super) before: BTreeMap<String, LinkSpan>,
    pub(super) bounds: Bounds,
    pub(super) built_from: Option<&'static str>,
}

impl Default for Asked {
    fn default() -> Asked {
        Asked { published: true, rule: no_rule(), label: b"made".to_vec(), named: false, told: Told::nothing(NO_BOARD), ground: Ground::nothing(NO_BOARD), lines: Lines::none, before: BTreeMap::new(), bounds: Bounds::default(), built_from: None }
    }
}

impl Asked {
    /// Plans `source`. A published plan that is told of no projects is told that no board
    /// was named.
    fn of(&self, source: Source) -> Result<Plan, Past> {
        let mut ground = self.ground.clone();
        if self.published && ground.publishing.is_none() {
            ground.publishing = Some(Publishing::nothing(NO_BOARD, Ok(Branches::default())));
        }
        // A variable names the board, so most lines do not.
        let settings = Settings { besides: Besides { board: Some("http://127.0.0.1:4000".to_string()), ..Besides::default() }, ..Settings::default() };
        let typed = match &source.origin {
            Origin::Folder(folder) => Typed::over(&folder.real, None, settings),
            Origin::Commit(read) => Typed::over(&read.root, Some(&read.commit), settings),
        };
        plan(source, &Terms { published: self.published, rule: &self.rule, label: &self.label, ground: &ground, typed: &typed, commit: self.built_from, own: NO_SECRETS.beside(None), lines: &self.lines, named: self.named }, self.told.clone(), &self.before, &self.bounds)
    }

    /// Plans `source`, which passes no bound.
    pub(super) fn plan(&self, source: Source) -> Plan {
        self.of(source).expect("no bound is passed")
    }
}

/// What a board of this bound told, one that takes uploads.
pub(super) fn told_of(positions: u64, units: u64) -> Told {
    Told { uploads: Ok(true), bound: Ok(EditionBound { positions, units }), ..Told::nothing(NO_BOARD) }
}

/// An account's figures, with a lease on each of `leased`.
fn deposits(base: u64, pending: u64, per_account: Option<u64>, leased: &[&Entry]) -> Deposits {
    let deposits = leased.iter().map(|entry| {
        let Content::File { reading, .. } = &entry.content else { panic!("a file is leased") };
        Deposit { designation: skep_cell::DESIGNATION.to_string(), hash: reading.cell.hash, size: reading.cell.size, expires: u64::MAX, lapsed: false }
    });
    Deposits { base, pending, per_account, limit: LimitSource::Default, deposits: deposits.collect(), uploads: Vec::new() }
}

/// The hash and the size of a file.
fn cell_of(entry: &Entry) -> ([u8; 32], u64) {
    let Content::File { reading, .. } = &entry.content else { panic!("a file has a cell") };
    (reading.cell.hash, reading.cell.size)
}

/// Reads a statement as any reader of JSON does.
pub(super) fn read_back(statement: &str) -> Value {
    serde_json::from_str(statement).expect("a statement is JSON")
}

/// Asserts that a plan says `line`.
pub(super) fn says(plan: &Plan, line: &str) {
    let said = plan.said();
    assert!(said.iter().any(|said| said == line), "`{line}` is not said in:\n{}", said.join("\n"));
    assert!(plan.rows().iter().any(|row| row == line), "`{line}` is no row");
}

// ── the statement ─────────────────────────────────────────────────────────

/// The end of each pinned statement: the crate that wrote it, and the commit it
/// was built from.
fn by(commit: &str) -> String {
    format!(r#""authors_recorded":false,"by":"skep-client {} ({commit})"}}"#, env!("CARGO_PKG_VERSION"))
}

#[test]
fn a_statement_is_these_bytes() {
    let files = || vec![file("a.txt", b"one\n")];
    let rule = Rule::new(vec![b"*.log".to_vec(), b"caf\xe9".to_vec()], vec![b"b.bin".to_vec()], 67_108_864).expect("patterns");

    let mut of_folder = of_a_folder(files());
    of_folder.left_out = vec![left(b"x.log", Why::Excluded { pattern: b"*.log".to_vec() }), left(b"y", Why::Gitlink), left(b"z.log", Why::Excluded { pattern: b"*.log".to_vec() })];
    let folder = Asked { published: false, rule: rule.clone(), ..Asked::default() }.plan(of_folder.clone());
    assert_eq!(
        folder.statement,
        r#"{"type":"snapshot","act":"first_import","source":"folder","folder_name":"made","folder_path_sha256":"9b1dae104016590d985757dd0e631f5525997808a79a197cfa18963f99367d31","base":null,"published":false,"exclude":["*.log",{"exclude_hex":"636166e9"}],"per_byte":["b.bin"],"default_grain":"byte","binary_first_bytes":8000,"utf16_mark_is_text":true,"per_file_cap":67108864,"not_utf8_change":"one_change","utf16_change":"whole_units","left_out":["kind","exclude"],"#
            .to_string()
            + &by("of no commit")
    );
    // What everyone reads says that it was a folder, and neither which nor where
    // (TREE-RECORD-1771).
    let published = Asked { rule, ..Asked::default() }.plan(of_folder);
    let named = r#""folder_name":"made","folder_path_sha256":"9b1dae104016590d985757dd0e631f5525997808a79a197cfa18963f99367d31","#;
    assert_eq!(published.statement, folder.statement.replace(named, "").replace(r#""published":false"#, r#""published":true"#));

    let of_commit = Asked { published: false, told: told_of(1_048_576, 131_072), built_from: Some("0123456789ab"), ..Asked::default() }.plan(source(Origin::Commit(committed()), files()));
    let rest = r#""default_grain":"byte","binary_first_bytes":8000,"utf16_mark_is_text":true,"per_file_cap":67108864,"not_utf8_change":"one_change","utf16_change":"whole_units","left_out":[],"object_format":"sha1","git_version":"2.54.0","#;
    let named = r#""commit":"0123456789abcdef0123456789abcdef01234567","ref":"refs/heads/main","start":{"state":"0123456789abcdef0123456789abcdef01234567"},"base":null,"#;
    assert_eq!(
        of_commit.statement,
        format!(r#"{{"type":"snapshot","act":"first_import","source":"git",{named}"published":false,"exclude":[],"per_byte":[],{rest}"position_budget":1048576,"unit_budget":131072,{}"#, by("commit 0123456789ab"))
    );

    let clean = Asked::default().plan(source(Origin::Folder(work_tree(Some(head()))), files()));
    assert_eq!(
        clean.statement,
        format!(
            r#"{{"type":"snapshot","act":"first_import","source":"folder",{named}"published":true,"exclude":[],"per_byte":[],{rest}{}"#,
            by("of no commit")
        )
    );

    // Of what is left out it says by which parts of the rule, and of a board's
    // uploads nothing.
    for plan in [folder, published, of_commit, clean] {
        let statement = read_back(&plan.statement);
        assert!(statement["per_file_cap"].is_u64() && statement.get("no_uploads").is_none() && statement["left_out"].is_array(), "{statement}");
    }
}

#[test]
fn no_path_of_the_machine_and_no_name_left_out_stands_in_a_statement() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    let folder = tmp.path().join("made");
    put_all(&folder, &[("a.txt", "one\n"), (".gitignore", "private-*\n"), ("private-notes", "two\n")]);
    symlink(&folder, tmp.path().join("other")).expect("a link to it");

    let real = fs::canonicalize(&folder).expect("it stands");
    let real = real.to_str().expect("text");
    let of = |path: &Path| Asked { published: false, ..Asked::default() }.plan(folder::read(path, &no_rule()).expect("a folder reads"));
    let public = Asked { label: b"called".to_vec(), named: true, ..Asked::default() }.plan(folder::read(&folder, &no_rule()).expect("a folder reads"));
    for unsaid in [real, "made", "private", &hex::encode(&Sha256::digest(real))] {
        assert!(!public.statement.contains(unsaid), "{unsaid} stands in {}", public.statement);
    }
    let plans = [of(&folder), of(&tmp.path().join("other")), of(&tmp.path().join("made/"))];
    for plan in &plans {
        assert_eq!(plan.statement, plans[0].statement);
        let statement = read_back(&plan.statement);
        assert_eq!(statement["folder_name"], "made");
        assert_eq!(statement["folder_path_sha256"], hex::encode(&Sha256::digest(real)));
        assert_eq!(statement["left_out"], json!(["ignore"]));
        for unsaid in [real, tmp.path().to_str().expect("text"), "private", "other"] {
            assert!(!plan.statement.contains(unsaid), "{unsaid} stands in {}", plan.statement);
        }
        assert!(plan.rows().iter().any(|row| row.contains("private-notes")), "the person is told the name");
    }
}

#[test]
fn a_folders_name_that_is_not_utf_8_stands_as_its_bytes() {
    let made = Folder { key: Key::of(b"/somewhere/caf\xe9"), ..plain() };
    let plan = Asked { published: false, ..Asked::default() }.plan(source(Origin::Folder(made), Vec::new()));
    let statement = read_back(&plan.statement);
    assert_eq!((&statement["folder_name_hex"], statement.get("folder_name")), (&json!("636166e9"), None));
    says(&plan, "This folder's name is not UTF-8, and the record holds it in hexadecimal: 636166e9.");
    assert!(!plan.rows().join("\n").contains('\u{fffd}'));
}

/// The rule a statement states, as another reader makes it.
fn rule_stated(statement: &Value) -> Rule {
    let list = |name: &str| -> Vec<Vec<u8>> {
        let values = statement[name].as_array().expect("a list");
        values.iter().map(|value| value.as_str().map_or_else(|| hex::decode(value[format!("{name}_hex")].as_str().expect("its twin")).expect("hex"), |text| text.as_bytes().to_vec())).collect()
    };
    Rule::new(list("exclude"), list("per_byte"), statement["per_file_cap"].as_u64().expect("a cap")).expect("patterns")
}

#[test]
fn a_statement_alone_gives_the_rule_that_leaves_out_and_classes_the_same() {
    let tmp = tempfile::tempdir().expect("a temp dir");
    put_all(tmp.path(), &[("a.txt", "one\n"), ("b.log", "two\n"), ("keep.log", "three\n"), ("caf\u{e9}", "four\n")]);
    for (name, size) in [("small.bin", 20), ("large.bin", 30), ("named.bin", 40)] {
        put(tmp.path(), name, vec![0; size]);
    }
    let rule = Rule::new(vec![b"*.log".to_vec(), b"!keep.log".to_vec(), "caf\u{e9}".as_bytes().to_vec(), b"\xe9".to_vec()], vec![b"named.bin".to_vec()], 29).expect("patterns");
    let read = |rule: &Rule| folder::read(tmp.path(), rule).expect("a folder reads");
    let first = read(&rule);
    assert_eq!(paths(&first), ["a.txt", "keep.log", "named.bin", "small.bin"]);
    assert_eq!(why(&first, "large.bin"), &Why::PastCap { size: 30, cap: 29 });
    let plan = Asked { rule, ..Asked::default() }.plan(first.clone());
    let stated = rule_stated(&read_back(&plan.statement));
    assert_eq!(read(&stated), first);
}

#[test]
fn a_clean_checkout_of_a_whole_repository_alone_names_its_commit() {
    away_from_the_machine_in(module_path!(), "a_clean_checkout_of_a_whole_repository_alone_names_its_commit", || {
        /// What is done to a clean checkout, and the folder of it then read.
        type Case = (&'static str, fn(&Path), &'static str);
        let cases: [Case; 6] = [
            ("clean", |_| {}, ""),
            ("an edit", |at| put(at, "a.txt", "two\n"), ""),
            ("a mode", |at| fs::set_permissions(at.join("a.txt"), fs::Permissions::from_mode(0o755)).expect("a mode"), ""),
            ("an edit git is told not to show", |at| {
                git(at, &["update-index", "--assume-unchanged", "a.txt"]);
                put(at, "a.txt", "two\n");
            }, ""),
            ("a folder beneath the root", |_| {}, "folder"),
            ("a sparse checkout", |at| {
                git(at, &["update-index", "--skip-worktree", "folder/b.txt"]);
                fs::remove_file(at.join("folder/b.txt")).expect("it is taken away");
            }, ""),
        ];
        for (what, done, folder) in cases {
            let tmp = repository();
            put_all(tmp.path(), &[("a.txt", "one\n"), ("folder/b.txt", "one\n")]);
            let commit = commit_all(tmp.path());
            done(tmp.path());
            let plan = Asked::default().plan(folder::read(&tmp.path().join(folder), &no_rule()).expect("a folder reads"));
            let statement = read_back(&plan.statement);
            let named = ["commit", "ref", "start"].map(|member| statement.get(member).cloned());
            let is = if what == "clean" { [Some(json!(commit)), Some(json!("refs/heads/main")), Some(json!({"state": commit}))] } else { [None, None, None] };
            assert_eq!(named, is, "{what}");
            assert_eq!(statement["source"], "folder", "{what}");
        }
    });
}

// ── the words, and the editions ───────────────────────────────────────────

#[test]
fn a_records_words_stand_in_one_order_and_none_twice() {
    let files = || vec![file("a", b"one\ntwo\n"), binary("b", 9, 1), link("c", b"a"), file("d", b"last")];
    let at = |plan: &Plan| -> Vec<(PathWords, std::ops::Range<u64>)> { plan.words.entries.iter().map(|words| (words.path.clone(), words.content.clone())).collect() };
    let asked = Asked { told: told_of(1_000, 1_000), ..Asked::default() };
    let plan = asked.plan(of_a_folder(files()));
    // The statement at 0; `made`, `a`, `b`, `c`, `d` and the target `a`, each
    // with a break after it; then the words, a cell in the second file's place.
    assert_eq!(plan.words.label, 1..5);
    let here = |from: u64| PathWords::Here(from..from + 1);
    assert_eq!(at(&plan), [(here(6), 16..24), (here(8), 24..25), (here(10), 14..15), (here(12), 25..29)]);
    assert_eq!(plan.words.positions, 29);
    let units = |plan: &Plan| plan.editions.as_ref().expect("a board gave its bound").iter().map(|edition| (edition.positions.clone(), edition.units)).collect::<Vec<_>>();
    // The statement, the run up to the cell, the cell, and the run after it.
    assert_eq!(units(&plan), [(0..29, 4)]);

    let stands = LinkSpan { start: "1.1.0.7.0.2.0.1.40".to_string(), width: "0.0.0.0.0.0.0.0.1".to_string() };
    let before = Asked { before: BTreeMap::from([("b".to_string(), stands.clone())]), ..asked };
    let plan = before.plan(of_a_folder(files()));
    assert_eq!(at(&plan), [(here(6), 14..22), (PathWords::Published(stands), 22..23), (here(8), 12..13), (here(10), 23..27)]);
    assert_eq!(units(&plan), [(0..27, 4)]);
}

/// Asserts that a plan's editions hold all its words in order, each within
/// the bounds; answers where each ends.
fn cut_within(plan: &Plan, bound: EditionBound, body: u64) -> Vec<u64> {
    let editions = plan.editions.as_ref().expect("a board gave its bound");
    let mut from = 0;
    for Edition { positions, units, body: weight } in editions {
        assert_eq!(positions.start, from);
        assert!(positions.end - from <= bound.positions && *units <= bound.units && *weight <= body, "{positions:?}, {units} units, {weight} bytes");
        from = positions.end;
    }
    assert_eq!(from, plan.words.positions);
    editions.iter().map(|edition| edition.positions.end).collect()
}

#[test]
fn every_edition_ends_at_a_line_within_every_bound() {
    let cut = |entries: Vec<Entry>, positions: u64, units: u64| {
        let plan = Asked { told: told_of(positions, units), ..Asked::default() }.plan(of_a_folder(entries));
        cut_within(&plan, EditionBound { positions, units }, u64::MAX)
    };
    let lines = || vec![file("f", b"aaaa\nbbbb\ncccc\ndd"), file("g", b"ee\n")];
    // The statement, the label and two paths are positions 0 to 10; the lines
    // of `f` end at 15, 20, 25 and 27, and that of `g` at 30.
    assert_eq!(cut(lines(), 1_000, 1_000), [30]);
    assert_eq!(cut(lines(), 12, 1_000), [10, 20, 30]);
    assert_eq!(cut(lines(), 16, 1_000), [15, 30]);
    // The texts after the statement are cut as the words are.
    assert_eq!(cut(lines(), 6, 1_000), [6, 10, 15, 20, 25, 30]);
    // One line past the bound, and it alone, is cut at it.
    let long = || vec![file("f", b"aa\nbbbbbbbbbbbbbbbbbbbbbbbbb\ncc\n")];
    assert_eq!(cut(long(), 10, 1_000), [8, 11, 21, 31, 40]);
    // An atom is a unit, and so is each run of bytes between two.
    let cells = || vec![binary("a", 9, 1), binary("b", 9, 2), file("c", b"x\n"), binary("d", 9, 3)];
    assert_eq!(cut(cells(), 1_000, 1_000), [19]);
    assert_eq!(cut(cells(), 1_000, 2), [14, 16, 19]);
}

#[test]
fn an_edition_is_held_to_the_bytes_of_its_body() {
    let text = "nine more\n".repeat(400);
    let bounds = Bounds { body: BESIDE + 1_500, ..Bounds::default() };
    let bound = EditionBound { positions: 1_048_576, units: 131_072 };
    let plan = Asked { told: told_of(bound.positions, bound.units), bounds, ..Asked::default() }.plan(of_a_folder(vec![file("a", text.as_bytes()), binary("b", 9, 1)]));
    let ends = cut_within(&plan, bound, 1_500);
    // A byte of a text is five of a body: thirty lines an edition, and after
    // the statement as many as leave it its own.
    let first = ends[0];
    assert!(first > 8 && first * 5 + plan.statement.len() as u64 <= 1_500, "{first}");
    assert!(ends[1..].windows(2).take(11).all(|pair| pair[1] - pair[0] == 300), "{ends:?}");
}

#[test]
fn a_statement_no_request_could_carry_is_refused_with_its_size() {
    let of = |pattern: Vec<u8>, origin: Origin| {
        let rule = Rule::new(vec![pattern], Vec::new(), 1).expect("a pattern");
        Asked { rule, ..Asked::default() }.of(source(origin, Vec::new()))
    };
    let folder = || Origin::Folder(plain());
    assert!(of(vec![b'a'; 8_000_000], folder()).is_ok());
    let refused = of(vec![b'a'; 8_400_000], Origin::Commit(committed())).expect_err("past what a request leaves it");
    let Past::Statement { commit: Some(commit), count, bound: 8_387_584 } = &refused else { panic!("{refused:?}") };
    assert!(commit == COMMIT && *count > 8_400_000, "{refused:?}");
    assert!(refused.to_string().contains(&count.to_string()) && refused.to_string().contains(COMMIT), "{refused}");
    // A quotation mark is one byte of the pattern, two of the statement and
    // four of the request.
    assert!(of(vec![b'"'; 2_000_000], folder()).is_ok());
    assert!(matches!(of(vec![b'"'; 2_200_000], folder()), Err(Past::Statement { commit: None, .. })));
}

// ── the bounds ────────────────────────────────────────────────────────────

#[test]
fn a_plan_past_a_bound_is_refused_with_the_bound_and_the_count() {
    assert_eq!(
        Bounds::default(),
        Bounds { addresses: 1_048_576, name_positions: 67_108_864, name_bytes: 67_108_864, version_runs: 262_144, request_runs: 65_536, body: 8_388_608 }
    );
    let files = || of_a_folder(vec![file("long", b"aaaaaaaaaa\nbbbbbbbbbb\ncccccccccc\n"), link("name", b"target")]);
    let of = |bounds: Bounds| Asked { told: told_of(12, 1_000), bounds, ..Asked::default() }.of(files());
    let wide = Bounds::default();
    // The version, its path link and the symlink, and the piece of the names.
    let (addresses, names, runs) = (4, 4 + 4 + 6, 3);
    let path = || "long".to_string();
    let cases = [
        (Bounds { addresses, ..wide }, Bounds { addresses: addresses - 1, ..wide }, Past::Addresses { count: addresses, bound: addresses - 1 }),
        (Bounds { name_positions: names, ..wide }, Bounds { name_positions: names - 1, ..wide }, Past::NamePositions { count: names, bound: names - 1 }),
        (Bounds { name_bytes: names, ..wide }, Bounds { name_bytes: names - 1, ..wide }, Past::NameBytes { count: names, bound: names - 1 }),
        (Bounds { version_runs: runs, ..wide }, Bounds { version_runs: runs - 1, ..wide }, Past::VersionRuns { path: path(), count: runs, bound: runs - 1 }),
        (Bounds { request_runs: runs, ..wide }, Bounds { request_runs: runs - 1, ..wide }, Past::RequestRuns { path: path(), count: runs, bound: runs - 1 }),
    ];
    for (at, past, refusal) in cases {
        assert_eq!(of(at).map(drop), Ok(()), "{refusal}");
        assert_eq!(of(past).map(drop), Err(refusal.clone()));
        let (Past::Addresses { count, bound } | Past::NamePositions { count, bound } | Past::NameBytes { count, bound } | Past::VersionRuns { count, bound, .. } | Past::RequestRuns { count, bound, .. }) = &refusal else {
            panic!("{refusal:?}")
        };
        let said = refusal.to_string();
        assert!(said.contains(&count.to_string()) && said.contains(&bound.to_string()), "{said}");
    }
}

// ── the uploads ───────────────────────────────────────────────────────────

#[test]
fn uploads_are_summed_once_a_content_and_held_to_the_accounts_limit() {
    let sent = binary("sent", 50, 7);
    let files = |size: usize| vec![binary("a", size, 1), binary("again", size, 1), file("text", b"words\n"), sent.clone()];
    let none = BTreeSet::new();
    let to_send = || vec!["a".to_string(), "again".to_string()];
    let of = |size: usize, limit: Option<u64>| Uploads::of(&files(size), Some(&deposits(300, 200, limit, &[&sent])), &none);
    let is = |sum: u64, room: Room| Ok(Uploads { files: 3, contents: 2, sum, held: 50, placed: 0, to_send: to_send(), room });
    assert_eq!(of(400, Some(1_000)), is(400, Room::Left(100)));
    assert_eq!(of(500, Some(1_000)), is(500, Room::Left(0)));
    // Between the room and the limit it turns on what the account's own cells
    // name; past the limit nothing makes it fit.
    assert_eq!(of(501, Some(1_000)), is(501, Room::Doubtful(500)));
    assert_eq!(of(800, Some(1_000)), is(800, Room::Doubtful(500)));
    assert_eq!(of(801, Some(1_000)), Err(PastLimit { sum: 801, pending: 200, limit: 1_000 }));
    assert_eq!(of(5_000, None), is(5_000, Room::NoLimit));
    let every = || [to_send(), vec!["sent".to_string()]].concat();
    assert_eq!(Uploads::of(&files(400), None, &none), Ok(Uploads { files: 3, contents: 2, sum: 450, held: 0, placed: 0, to_send: every(), room: Room::NotAsked }));

    // What a record of this source names already asks for no room and is not
    // sent, though the account could hold no more of it.
    let stored = BTreeSet::from([cell_of(&files(400)[0])]);
    let full = deposits(300, 700, Some(1_000), &[&sent]);
    assert_eq!(Uploads::of(&files(400), Some(&full), &stored), Ok(Uploads { files: 3, contents: 2, sum: 0, held: 50, placed: 400, to_send: Vec::new(), room: Room::Left(0) }));

    let planned = |size: usize, limit: Option<u64>| {
        let told = Told { deposits: Ok(deposits(300, 200, limit, &[&sent])), account: Ok("1.1.0.7".to_string()), ..told_of(1_000, 1_000) };
        Asked { told, ..Asked::default() }.of(of_a_folder(files(size)))
    };
    let fits = planned(400, Some(1_000)).expect("it fits");
    says(&fits, "3 files, 450 bytes, go by upload. They are kept for as long as this board stands, and counted as long against 1.1.0.7, which has at least 100 bytes left after them.");
    says(&fits, "Of that, 50 bytes are on this board already, and would not be sent again.");
    says(&fits, "That is the most it can come to: a file the account's own records name already adds nothing.");
    let may_not = planned(600, Some(1_000)).expect("it may fit");
    says(&may_not, "They may not fit: 600 bytes would be sent, and 1.1.0.7 has 500 bytes left. That is the most it can come to, since a file the account's own records name already adds nothing, and which of these are such files is not known.");
    says(&planned(5_000, None).expect("no limit"), "3 files, 5050 bytes, go by upload. They are kept for as long as this board stands, and counted as long against 1.1.0.7, which has no limit.");
    let refused = planned(801, Some(1_000)).expect_err("past the limit");
    assert_eq!(refused, Past::Limit(PastLimit { sum: 801, pending: 200, limit: 1_000 }));
    assert_eq!(refused.to_string(), "the files that go by upload come to 801 bytes, and with the 200 bytes this account has sent and not yet placed that is past the 1000 it may use: `--exclude` leaves files out");
}

/// A plan leaves no file out for a board's sake: it names each that is still to
/// be sent, by which whoever makes the act stops (TREE-RECORD-1084). A board
/// that did not say is told as one that did not.
#[test]
fn a_plan_names_what_is_still_to_be_sent_and_leaves_none_of_it_out() {
    let per_byte = |path: &str| {
        let mut entry = binary(path, 9, 3);
        if let Content::File { upload, .. } = &mut entry.content {
            *upload = false;
        }
        entry
    };
    let files = || of_a_folder(vec![file("a.txt", b"one\n"), binary("b.bin", 20, 1), per_byte("c.bin")]);
    for uploads in [Ok(true), Ok(false), Err("the board did not answer".to_string())] {
        let unsaid = uploads.is_err();
        let plan = Asked { published: false, told: Told { uploads, ..Told::nothing(NO_BOARD) }, ..Asked::default() }.plan(files());
        assert_eq!((paths(&plan.source), &plan.uploads.to_send), (vec!["a.txt", "b.bin", "c.bin"], &vec!["b.bin".to_string()]));
        let line = "Whether this board takes uploads is not known: the board did not answer. On one that takes none, an import that has such a file to send is refused.";
        assert_eq!(plan.said().iter().any(|said| said == line), unsaid);
    }
}

// ── the check for secrets ─────────────────────────────────────────────────

/// A token of a service's, put together as the test runs.
fn a_token() -> String {
    ["gh", "p_", &"a1B2c3".repeat(6)].concat()
}

/// What a plan tells of the check, with the lines ahead of it left out.
fn of_the_check(plan: &Plan) -> Vec<String> {
    let said = plan.said();
    let opens = ["The check for secrets", "None of the kinds of secret", "STOPPED by the check for secrets"];
    let from = said.iter().position(|line| opens.iter().any(|opens| line.starts_with(opens))).unwrap_or_else(|| panic!("the check is told: {said:?}"));
    said[from..].to_vec()
}

/// EACH SECRET IS A LINE OF ITS OWN, by its place and its kind, at a private
/// import and at a published one; the first goes on, and the second is one the
/// check stops: its rows say so in short, and what can be done stands in the refusal,
/// once. A file that is no text is looked through by its bytes as they
/// stand, one that goes by the upload too, and is named as not looked into; a
/// file made to hold keys is known by its name. What is taken for no secret is
/// told by nothing.
#[test]
fn each_secret_found_is_a_line_by_its_place_and_its_kind() {
    let token = a_token();
    let packed = |inside: &str| [b"\x89PNG\0\0", inside.as_bytes()].concat();
    let files = || of_a_folder(vec![file("a.txt", format!("one\ntwo {token}\n").as_bytes()), file("key.p12", b"a word\n"), file("logo.png", &packed("nothing")), file("shot.png", &packed(&token)), file("z.txt", b"one\n")]);
    let found = ["  a.txt, line 2: a token of GitHub's", "  key.p12: a file made to hold keys", "  shot.png, line 1: a token of GitHub's"];
    let judged = format!("Judged by the list {LIST} of skep {VERSION}.");
    let packed = "Not looked into, since they are not text: logo.png, shot.png. Their bytes were looked through as they stand, and nothing that is packed in them was.";
    for published in [true, false] {
        let plan = Asked { published, ..Asked::default() }.plan(files());
        let said = of_the_check(&plan);
        assert_eq!(said[1..4], found, "{said:?}");
        assert!(said[said.len() - 2..].iter().any(|line| line == packed), "{said:?}");
        // The private way brings the secret in too, which nothing takes off the board.
        assert_eq!(said.last().is_some_and(|line| line.starts_with("What can be done instead: `--private`") && line.ends_with("stays on this board for good, private.")), published, "{said:?}");
        assert_eq!((plan.stops(), said.iter().any(|line| line.contains("goes on"))), (published, !published), "{said:?}");
        let refusal = plan.met();
        assert_eq!(refusal[1..4], found, "{refusal:?}");
        assert!(refusal.contains(&judged), "{refusal:?}");
        // What can be done is said once: in the refusal alone, where there is one.
        let with_acts = if published { &refusal } else { &said };
        assert_eq!(said.iter().any(|line| line.starts_with("  1. ")), !published, "{said:?}");
        let acts: &[&str] = if published {
            &["  1. make the secret useless where it was issued", "  2. take it out of the file, and type the same line again", "  3. leave those files out: `skep import /somewhere/made --published --exclude /a.txt --exclude /key.p12 --exclude /shot.png`. The import then goes on without them", "  4. or let that exact value pass"]
        } else {
            &["  1. make the secret useless where it was issued", "  2. take the secret out of the files, or leave the file out with `--exclude`", "  3. or let that exact value pass"]
        };
        for act in acts {
            assert!(with_acts.iter().any(|line| line.starts_with(act)), "{act}: {with_acts:?}");
        }
        assert!(with_acts.iter().any(|line| line.contains("or let that exact value pass") && line.contains("by `skep allow /somewhere/made/a.txt`")), "{with_acts:?}");
        assert!(!with_acts.iter().any(|line| line.starts_with(&format!("  {}. ", acts.len() + 1))), "no act more: {with_acts:?}");
        // The document has the same, a member for each.
        let document = plan.document();
        assert_eq!(
            document["matches"],
            json!([
                {"path": "a.txt", "line": 2, "commit": null, "kind": "a token of GitHub's"},
                {"path": "key.p12", "line": null, "commit": null, "kind": "a file made to hold keys"},
                {"path": "shot.png", "line": 1, "commit": null, "kind": "a token of GitHub's"},
            ])
        );
        assert_eq!((&document["not_judged"], &document["not_looked_into"]), (&json!([]), &json!(["logo.png", "shot.png"])));
        for told in [plan.rows().join("\n"), plan.before_the_act().join("\n"), document.to_string(), format!("{plan:?}")] {
            assert!(!told.contains(&token), "no word of it: {told}");
        }
    }

    // With none: the kinds that were looked for, and never that there is none.
    let plan = Asked::default().plan(of_a_folder(vec![file("a.txt", b"one\n")]));
    let said = of_the_check(&plan);
    assert!(!plan.stops() && LOOKED_FOR.iter().all(|kind| said[0].contains(kind)) && said[0].contains(LIST), "{said:?}");
    let told = said.join(" ").to_lowercase();
    assert!(["no secret", "is clean", "are clean", "is safe"].iter().all(|claim| !told.contains(claim)), "{said:?}");
}

/// WHAT IS NO TEXT OF A FILE IS LOOKED THROUGH TOO: a path, a symlink's
/// target, the tree's name, the branch's, a pattern of `--exclude` and a path
/// of `--per-byte`. Each is told by what it is, since to spell it would tell
/// the secret; and it is struck out of every line, row and member that names
/// it. A path left out is told by nothing.
#[test]
fn a_secret_in_a_name_is_told_by_what_the_name_is_and_spelled_nowhere() {
    let token = a_token();
    let on = |origin: Origin, entries: Vec<Entry>, asked: Asked| {
        let plan = asked.plan(source(origin, entries));
        for told in [plan.rows().join("\n"), plan.said().join("\n"), plan.before_the_act().join("\n"), plan.sentence(), plan.document().to_string()] {
            assert!(!told.contains(&token), "no word of it: {told}");
        }
        plan.matches.iter().map(ToString::to_string).collect::<Vec<String>>()
    };
    let folder = || Origin::Folder(plain());
    let text = |path: &str| file(path, b"one\n");
    let kind = "a token of GitHub's";
    let whole = format!("src/{token}/b.txt");
    assert_eq!(on(folder(), vec![text("a.txt"), text(&whole)], Asked::default()), [format!("the path of file 2 of those that come in: {kind}")]);
    // What such a file holds is told by its place in the list too.
    let twice = file(&whole, format!("{token}\n").as_bytes());
    assert_eq!(on(folder(), vec![twice], Asked::default()), [format!("the path of file 1 of those that come in: {kind}"), format!("file 1 of those that come in, whose path is not spelled here, line 1: {kind}")]);
    assert_eq!(on(folder(), vec![link("here", format!("/x/{token}").as_bytes())], Asked::default()), [format!("the target of the symlink here: {kind}")]);
    assert_eq!(on(folder(), vec![text("a.txt")], Asked { label: token.clone().into_bytes(), ..Asked::default() }), [format!("the tree's name: {kind}")]);
    let branch = Committed { reference: Some(format!("refs/heads/{token}").into_bytes()), ..committed() };
    assert_eq!(on(Origin::Commit(branch), vec![text("a.txt")], Asked::default()), [format!("the branch's name: {kind}")]);
    let named = Folder { key: Key { name: token.clone().into_bytes(), ..plain().key }, ..plain() };
    assert_eq!(on(Origin::Folder(named), vec![text("a.txt")], Asked { label: token.clone().into_bytes(), ..Asked::default() }), [format!("the folder's name: {kind}")], "told once where the tree has the folder's name");
    assert_eq!(on(folder(), vec![text("a.txt")], Asked { rule: excluding(&["*.log", &token]), ..Asked::default() }), [format!("`--exclude` pattern 2: {kind}")]);
    let per_byte = Rule::new(Vec::new(), vec![token.clone().into_bytes()], 80).expect("no pattern");
    assert_eq!(on(folder(), vec![text("a.txt")], Asked { rule: per_byte, ..Asked::default() }), [format!("path 1 that `--per-byte` names: {kind}")]);

    // A path left out, by a pattern that holds nothing.
    let mut left_a_file_out = of_a_folder(vec![text("a.txt")]);
    left_a_file_out.left_out = vec![left(b"key.p12", Why::Excluded { pattern: b"*.p12".to_vec() })];
    let plan = Asked { rule: excluding(&["*.p12"]), ..Asked::default() }.plan(left_a_file_out);
    assert_eq!((plan.matches.len(), plan.stops()), (0, false), "{:?}", plan.matches);

    // At a commit each file's match names it; and a working folder's own
    // files of settings are known by their names there alone.
    let of = |origin: Origin| Asked::default().plan(source(origin, vec![file(".env", format!("A={token}\n").as_bytes())])).matches.iter().map(ToString::to_string).collect::<Vec<String>>();
    assert_eq!(of(Origin::Commit(committed())), [format!(".env, line 1, at commit {COMMIT}: {kind}")]);
    assert_eq!(of(folder()), [".env: a file made to hold keys".to_string(), format!(".env, line 1: {kind}")]);
}

/// THE LINE TO TYPE finds the file from wherever it is typed: by its whole path in
/// a folder, whatever its name holds, and from the root of its repository in a
/// commit; the folder itself where a path is not spelled as it stands; and none is
/// given where it would spell a secret. Of the tree's own name, which stands in nothing
/// that `skep allow` looks through, no such way is told at all.
#[test]
fn the_line_that_lets_a_value_pass_can_be_typed_anywhere() {
    let holds = format!("one {}\n", a_token());
    let line = |origin: Origin, path: &str| {
        let plan = Asked::default().plan(source(origin, vec![file(path, holds.as_bytes())]));
        let said = plan.found().into_iter().find(|line| line.contains("let that exact value pass")).expect("the act");
        said.split('`').nth(1).expect("a line").to_string()
    };
    let folder = || Origin::Folder(plain());
    assert_eq!(line(folder(), "src/a.txt"), "skep allow /somewhere/made/src/a.txt");
    assert_eq!(line(folder(), "it's here.txt"), r"skep allow '/somewhere/made/it'\''s here.txt'");
    assert_eq!(line(folder(), "-n"), "skep allow /somewhere/made/-n");
    assert_eq!(line(folder(), "a\u{7}.txt"), "skep allow /somewhere/made");
    let root = committed().root.display().to_string();
    assert_eq!(line(Origin::Commit(committed()), "src/a.txt"), format!("cd {root} && skep allow src/a.txt --git {COMMIT}"));
    assert_eq!(line(Origin::Commit(committed()), "-n"), format!("cd {root} && skep allow ./-n --git {COMMIT}"));
    // A path that holds the value, and what a symlink points to, are found by what
    // holds them; the tree's own name by nothing.
    let line_of = |entries: Vec<Entry>, asked: Asked| {
        let said = asked.plan(source(folder(), entries)).found().into_iter().find(|line| line.contains("let that exact value pass")).expect("the act");
        said.split('`').nth(1).expect("a line").to_string()
    };
    assert_eq!(line_of(vec![file(&format!("{}.txt", a_token()), b"plain\n")], Asked::default()), "skep allow /somewhere/made");
    assert_eq!(line_of(vec![link("here", format!("/x/{}", a_token()).as_bytes())], Asked::default()), "skep allow /somewhere/made");
    let named = Asked { label: a_token().into_bytes(), ..Asked::default() }.plan(source(folder(), vec![file("a.txt", b"plain\n")])).found();
    assert!(named.iter().any(|line| line.contains("the tree's name")) && named.iter().all(|line| !line.contains("skep allow <") && !line.contains("let that exact value pass")), "{named:?}");
    let named = Folder { real: format!("/x/{}", a_token()).into(), key: Key { name: a_token().into_bytes(), ..plain().key }, ..plain() };
    assert_eq!(line(Origin::Folder(named), "a.txt"), "skep allow <the draft, the file or the folder it stands in>");
}

/// WHO CAN READ A PRIVATE LOOK is told by what the board says of itself: while
/// it trusts its machine, anything running there is named among the readers,
/// ahead of whoever runs the board; where it does not, no machine is named; and
/// where whether it does is not known, that is said so.
#[test]
fn the_line_of_a_private_import_names_the_boards_machine_by_what_the_board_says() {
    for (says_so, machine) in [
        (Ok(true), ", anything running on the machine this board runs on"),
        (Ok(false), ""),
        (Err("the board does not say".to_string()), ", anything running on the machine this board runs on, where the board trusts that machine,"),
    ] {
        let told = Told { trusts_its_machine: says_so.clone(), ..Told::nothing(NO_BOARD) };
        let plan = Asked { published: false, told, ..Asked::default() }.plan(of_a_folder(vec![file("a.txt", b"one\n")]));
        let said = plan.said();
        let line = said.iter().find(|line| line.starts_with("A private look")).expect("the line");
        let readers = format!("you, your agents, the accounts above and beneath yours, anyone you ever grant it{machine} and whoever runs this board");
        assert_eq!(super::said::who_reads(says_so.ok()), readers);
        assert!(line.contains(&format!("{readers} can read it. Everyone else can see how many documents it makes and that they are yours, and nothing of their words. What it brings in")), "{line}");
    }
}

/// NO FINGERPRINT OF WHAT HOLDS A SECRET is told, git's own id of it among
/// them, in a file's bytes, its path or a symlink's target (TREE-RECORD-1955);
/// of any other file the document gives git's id. And no path left out spells
/// one.
#[test]
fn no_id_is_told_of_a_file_that_holds_a_secret() {
    let token = a_token();
    let mut of_folder = source(Origin::Folder(work_tree(Some(head()))), vec![file("a.txt", b"one\n"), file("b.txt", format!("{token}\n").as_bytes()), file("key.p12", b"a word\n"), file(&format!("z{token}"), b"two\n")]);
    of_folder.left_out = vec![left(format!("out/{token}.log").as_bytes(), Why::Git)];
    let ids: Vec<String> = of_folder.entries.iter().map(|entry| entry.id.clone().expect("git stands around it")).collect();
    let plan = Asked { published: false, ..Asked::default() }.plan(of_folder);
    let document = plan.document();
    let told: Vec<&Value> = document["files"].as_array().expect("rows").iter().map(|row| &row["id"]).collect();
    assert_eq!(told, [&json!(ids[0]), &Value::Null, &Value::Null, &Value::Null]);
    for text in [document.to_string(), plan.rows().join("\n"), plan.before_the_act().join("\n")] {
        assert!(!text.contains(&token) && ids[1..].iter().all(|id| !text.contains(id)), "{text}");
    }
}

// ── the addresses ─────────────────────────────────────────────────────────

#[test]
fn an_address_is_a_name_and_a_host_by_their_bytes() {
    /// A text, and the addresses in it.
    type Case = (&'static [u8], &'static [&'static [u8]]);
    const JOERG: &[u8] = "jörg@bücher.example".as_bytes();
    let cases: [Case; 20] = [
        (b"write to ann@example.org.", &[b"ann@example.org"]),
        (b"(ann.b+c@mail.example.org)", &[b"ann.b+c@mail.example.org"]),
        (b"ann@localhost", &[]),
        (b"<ann@localhost>", &[b"ann@localhost"]),
        (b"Ann <ann@example.org>", &[b"ann@example.org"]),
        (b"<ann b@localhost>", &[]),
        (b"<@localhost> <ann@>", &[]),
        (b"\"ann b\"@example.org", &[]),
        (b"ann at example dot org", &[]),
        (b"j\xf6rg@b\xfccher.example", &[b"j\xf6rg@b\xfccher.example"]),
        (JOERG, &[JOERG]),
        // The host goes as far as its last label that opens as one may.
        (b"ann@example.org.2", &[b"ann@example.org"]),
        (b"ann@example.-x", &[]),
        (b"ann@10.0.0.1", &[]),
        (b"ann@3x.example", &[b"ann@3x.example"]),
        (b"ann@example..org", &[]),
        // Two that share bytes are one.
        (b"ann@b.example@c.example", &[b"ann@b.example@c.example"]),
        (b"a@b.example,c@d.example", &[b"a@b.example", b"c@d.example"]),
        (b"@example.org", &[]),
        (b"`ann@example.org`", &[b"ann@example.org"]),
    ];
    for (text, addresses) in cases {
        let found: Vec<&[u8]> = find(text).into_iter().map(|at| &text[at]).collect();
        assert_eq!(found, addresses, "{}", text.escape_ascii());
        // The bytes are told the same however they come.
        for at in 0..text.len() {
            let mut parts = Addresses::default();
            parts.take(&text[..at]);
            parts.take(&text[at..]);
            assert_eq!(parts.count(), addresses.len() as u64, "{} cut at {at}", text.escape_ascii());
        }
    }
}

#[test]
fn addresses_are_counted_over_the_texts_alone() {
    let mut held = vec![0];
    held.extend_from_slice(b" bob@example.org ");
    let files = || of_a_folder(vec![file("a.txt", b"ann@example.org and bob@example.org\n"), file("b.bin", &held)]);
    let plan = Asked::default().plan(files());
    assert_eq!(plan.addresses, 2);
    says(&plan, "2 e-mail addresses stand in these files, and will be published as they stand. In: a.txt (2).");
    says(&plan, "Not searched for e-mail addresses: the files sent by upload.");
    let private = Asked { published: false, ..Asked::default() }.plan(files());
    assert!(!private.rows().join("\n").contains("e-mail"), "a private tree publishes none");
}

// ── what it says ──────────────────────────────────────────────────────────

#[test]
fn the_lines_said_before_an_import_are_these() {
    let mut of_folder = of_a_folder(vec![file("a.txt", b"ann@example.org bob@example.org\n"), binary("b.bin", 20, 1), binary("c.bin", 30, 1)]);
    of_folder.left_out = vec![left(b"x.log", Why::Excluded { pattern: b"*.log".to_vec() }), left(b"y.log", Why::Excluded { pattern: b"*.log".to_vec() })];
    let told = Told { deposits: Ok(deposits(0, 0, Some(1_000), &[])), account: Ok("1.1.0.7".to_string()), ..told_of(1_000, 1_000) };
    let published = Asked { rule: excluding(&["*.log", "draft/"]), told, ..Asked::default() }.plan(of_folder.clone());
    says(&published, "Published: anyone who can reach this board can read it, with an account there or with none, and it can never be taken back. Whether it is a notebook, which this device alone may reach, is not known: no board was named.");
    says(
        &published,
        "The record will say, to every reader and for good: that the files came from a folder, without where it stands; what the project is called, which is this folder's own name where `--name` gives no other; the patterns you left files out by, *.log, draft/, and a pattern can itself give a file's name; that files were left out by your patterns, without their names or their number; and which build of skep wrote it.",
    );
    says(&published, "2 files, 50 bytes, go by upload. They are kept for as long as this board stands, and counted as long against 1.1.0.7, which has at least 950 bytes left after them.");
    // How many addresses the board keeps for it stands in the document alone: a
    // person takes it for the count of e-mail addresses.
    assert!(!published.rows().join("\n").contains("in memory") && published.document()["addresses"] == json!(published.division.addresses()));
    says(&published, "2 e-mail addresses stand in these files, and will be published as they stand. In: a.txt (2).");

    let private = Asked { published: false, ..Asked::default() }.plan(of_folder);
    says(
        &private,
        "A private look, for reading and not for work: you, your agents, the accounts above and beneath yours, anyone you ever grant it, anything running on the machine this board runs on, where the board trusts that machine, and whoever runs this board can read it. Everyone else can see how many documents it makes and that they are yours, and nothing of their words. What it brings in stays on this board for good. It keeps no history. A dry run shows first what would come in.",
    );
    says(&private, "To show it to one other person takes a grant of your whole account, with every draft written there later, or a grant for each document of the look, one by one. Each grant is a public record, for good.");
    assert!(!private.rows().join("\n").contains("every reader"), "a private record tells no reader but these");

    // Each edit is named among a hundred conversions, which are counted.
    let converted: Vec<String> = (0..100).map(|k| format!("c{k:03}")).collect();
    let converted: Vec<&str> = converted.iter().map(String::as_str).collect();
    let changed = [&["a.txt", "e.txt", "f.ipynb", "g.key"][..], &converted].concat();
    let differs = Head {
        whole: false,
        changed: bytes(&changed),
        edited: listing(&["e.txt"]),
        converted: listing(&converted),
        hidden: listing(&["a.txt"]),
        filtered: listing(&["f.ipynb"]),
        hidden_filtered: listing(&["g.key"]),
        new: Listing { every: bytes(&["new.txt", "notes/one", "notes/two"]), named: bytes(&["new.txt", "notes/"]) },
        lacks: listing(&["gone.txt"]),
        for_a_submodule: listing(&["vendor/x"]),
        unasked: vec![(b"odd".to_vec(), "fatal: no such file\n".to_string())],
        ..head()
    };
    let mut stands = work_tree(Some(differs));
    if let By::Git(tree) = &mut stands.by {
        tree.absent = listing(&["staged.txt"]);
    }
    // What is to be published names each by itself; a look, a folder of nothing else as one.
    for (published, come, new) in [(true, "be published", "notes/one, notes/two"), (false, "come in", "notes/")] {
        let checkout = Asked { published, ..Asked::default() }.plan(source(Origin::Folder(stands.clone()), vec![file("a.txt", b"one\n")]));
        says(&checkout, &format!("104 files differ from commit {COMMIT}. Edited here, 1 of them: e.txt. Not in it at all, 3 files: new.txt, {new}. In it, and not in this folder: gone.txt. Tracked by git, and in neither: staged.txt."));
        says(&checkout, &format!("100 of them differ only because git converted them at checkout. The converted bytes would {come}; `--git HEAD` brings in the commit as git stores it."));
        says(&checkout, "Edited here, and git was told not to show it: a.txt.");
        says(&checkout, &format!("Nobody knows whether a filter alone made these differ or an edit did, since skep runs no filter that the repository names: f.ipynb. Their bytes as they stand here would {come}, any secret that the filter keeps out of git among them; `--git HEAD` brings in what git stores of them."));
        says(&checkout, "Differs here, and git was told not to show it; whether it is an edit is not known: g.key.");
        says(&checkout, "odd differs, and git did not say what it would store of it, so whether it was edited is not known: Fatal: no such file.");
        says(&checkout, "The commit has a submodule where these stand, and they come in: vendor/x.");
    }

    let looks = || Asked { published: false, ..Asked::default() };
    let of_commit = looks().plan(source(Origin::Commit(Committed { skepignore: true, gitignore: true, ..committed() }), vec![file("a.txt", b"one\n")]));
    // Said ahead of every row.
    assert_eq!(
        of_commit.rows()[..3],
        [
            format!("Commit {COMMIT}, under refs/heads/main, comes in as git stores it, with nothing of a working tree."),
            "It comes in whole, from the root of the repository at /somewhere/made.".to_string(),
            "It was read by the `.skepignore` files that it holds; its `.gitignore` files and git's other lists leave nothing out of a commit, which holds what git was told to keep.".to_string(),
        ]
    );
    let detached = looks().plan(source(Origin::Commit(Committed { reference: None, ..committed() }), Vec::new()));
    assert_eq!(detached.rows()[0], format!("Commit {COMMIT} comes in as git stores it, with nothing of a working tree."));
}

/// The clause stands wherever the record names a commit, whatever is left out.
#[test]
fn a_plan_says_what_commit_its_record_names_and_who_can_move_the_branch() {
    let files = || vec![file("a.txt", b"one\n")];
    let follows = "This project will follow refs/heads/main. Whoever can write to that branch, an agent of yours among them, then chooses what each sync publishes in your name, for good, with only the check for secrets between. No limit you set on what an agent publishes holds back what it puts there.";
    let named = format!("the commit, {COMMIT}, its branch, refs/heads/main, and git's version, 2.54.0");
    let opens = "The record will say, to every reader and for good:";

    let of_commit = Asked::default().plan(source(Origin::Commit(committed()), files()));
    let built = "and which build of skep wrote it";
    let folder = "that the files came from a folder, without where it stands; what the project is called, which is this folder's own name where `--name` gives no other";
    says(&of_commit, &format!("{opens} {named}; {built}."));
    says(&of_commit, follows);
    let clean = Asked::default().plan(source(Origin::Folder(work_tree(Some(head()))), files()));
    says(&clean, &format!("{opens} {folder}; {named}; {built}."));
    says(&clean, follows);

    // A tag is no branch, and an edited folder is no commit.
    let tagged = Asked::default().plan(source(Origin::Commit(Committed { reference: None, ..committed() }), files()));
    says(&tagged, &format!("{opens} the commit, {COMMIT}, and git's version, 2.54.0; {built}."));
    let edited = Asked::default().plan(source(Origin::Folder(work_tree(Some(Head { whole: false, ..head() }))), files()));
    says(&edited, &format!("{opens} {folder}; {built}."));
    let bare = Asked::default().plan(source(Origin::Commit(Committed { reference: None, git_version: None, ..committed() }), files()));
    says(&bare, &format!("{opens} the commit, {COMMIT}; {built}."));
    let private = Asked { published: false, ..Asked::default() }.plan(source(Origin::Commit(committed()), files()));
    for plan in [tagged, edited, bare, private] {
        assert!(!plan.rows().join("\n").contains("will follow refs"), "it follows no branch: {:?}", plan.said());
    }
}

#[test]
fn an_exclude_that_matches_nothing_is_said() {
    let mut of_folder = of_a_folder(vec![file("d/a.txt", b"one\n")]);
    of_folder.left_out = vec![left(b"x.log", Why::Excluded { pattern: b"*.log".to_vec() }), LeftOut { path: b"target".to_vec(), folder: true, why: Why::Ignored(IgnoredBy { file: b".gitignore".to_vec(), line: 1, pattern: b"target".to_vec() }) }];
    let plan = Asked { rule: excluding(&["*.log", "*.kye", "target/", "d", "!a.txt", "!b.txt", "a.txt/"]), ..Asked::default() }.plan(of_folder);
    assert_eq!(plan.exclude_unmet, bytes(&["*.kye", "!b.txt", "a.txt/"]));
    says(&plan, "`--exclude *.kye` matches nothing here, so it leaves nothing out. The record will hold it all the same.");
}

/// Each member with what a line tells of it, over the two sources whose
/// statements hold every member between them.
///
#[test]
fn each_member_of_a_statement_is_told_or_named_as_untold() {
    let left_out = || vec![left(b"x.log", Why::Excluded { pattern: b"*.log".to_vec() })];
    let rule = || Rule::new(vec![b"*.log".to_vec()], vec![b"a.txt".to_vec()], 80).expect("a pattern");
    let told_by = |plan: &Plan, member: &str| {
        let statement = read_back(&plan.statement);
        let text = |value: &Value| value.as_str().expect("text").to_string();
        let words = match member {
            "source" if statement[member] == "folder" => "that the files came from a folder".to_string(),
            "source" => "comes in as git stores it".to_string(),
            "commit" => format!("the commit, {}", text(&statement[member])),
            "ref" => format!("its branch, {}", text(&statement[member])),
            "git_version" => format!("git's version, {}", text(&statement[member])),
            "exclude" => format!("the patterns you left files out by, {}", text(&statement[member][0])),
            "published" => "Published: anyone who can reach this board can read it".to_string(),
            "left_out" => "that files were left out by your patterns, without their names or their number".to_string(),
            "authors_recorded" => "The record says that it names no authors".to_string(),
            "by" => "which build of skep wrote it".to_string(),
            _ => return false,
        };
        plan.said().iter().any(|line| line.contains(&words))
    };
    let mut seen = BTreeMap::new();
    for origin in [Origin::Commit(committed()), Origin::Folder(work_tree(Some(head())))] {
        let mut of = source(origin, vec![file("a.txt", b"one\n")]);
        of.left_out = left_out();
        let plan = Asked { rule: rule(), told: told_of(1_000, 1_000), ..Asked::default() }.plan(of);
        let Value::Object(members) = read_back(&plan.statement) else { panic!("a statement is an object") };
        for member in members.keys() {
            assert_ne!(told_by(&plan, member), UNTOLD.contains(&&member[..]), "`{member}` is told by a line or named among the untold, and never both:\n{}", plan.said().join("\n"));
            seen.insert(member.clone(), ());
        }
    }
    assert!(UNTOLD.iter().all(|member| seen.contains_key(*member)), "a member that no statement holds is on the list: {UNTOLD:?}");
}

/// What Git LFS stores in the place of a file.
fn pointer(path: &str) -> Entry {
    let pointer = format!("version https://git-lfs.github.com/spec/v1\noid sha256:{}\nsize 12345\n", "0a".repeat(32));
    file(path, pointer.as_bytes())
}

#[test]
fn a_plan_tells_each_thing_a_person_may_not_expect() {
    let ignored = |file: &[u8], line, pattern: &[u8]| IgnoredBy { file: file.to_vec(), line, pattern: pattern.to_vec() };
    let made = Folder { nested: bytes(&["vendor/lib"]), taken_back: bytes(&["gen/one", "gen/two", "kept.o"]), by: By::ItsFilesIgnored { root: "/somewhere".into(), line: ignored(b".gitignore", 4, b"/made") }, ..plain() };
    let run = Entry { content: Content::File { executable: true, upload: false, reading: reading_of(b"two\n") }, ..file("run", b"two\n") };
    let mut of_folder = source(Origin::Folder(made), vec![file("cafe\u{301}.txt", b"one\n"), pointer("films/a.mov"), pointer("films/b.mov"), link("here", b"cafe"), run, file("tools/venv/lib/x.py", b"x\n")]);
    of_folder.idle = Idle {
        unmet: vec![ignored(b".skepignore", 2, b"Docs/Internal/")],
        unreached: vec![Unreached { line: ignored(b".skepignore", 3, b"!target/kept"), beneath: Some(b"target".to_vec()) }, Unreached { line: ignored(b".skepignore", 5, b"!none"), beneath: None }],
    };
    of_folder.left_out = vec![
        LeftOut { path: b".skep-folder".to_vec(), folder: true, why: Why::Skeps },
        LeftOut { path: b"home/.skep".to_vec(), folder: true, why: Why::KeyStore },
        left(b"d/.DS_Store", Why::Finders),
        left(b"caf\xe9", Why::Name(NameFault::NotUtf8)),
        left(b"film", Why::PastCap { size: 90, cap: 80 }),
        LeftOut { path: b"target".to_vec(), folder: true, why: Why::Ignored(ignored(b".gitignore", 1, b"target/")) },
        left(b"tools/.gitignore", Why::Excluded { pattern: b"/tools/.gitignore".to_vec() }),
        left(b"tools/venv/pyvenv.cfg", Why::Ignored(ignored(b".gitignore", 2, b"*.cfg"))),
    ];
    let rule = Rule::new(vec![b"/tools/.gitignore".to_vec()], vec![b"gone.bin".to_vec(), b"film".to_vec()], 80).expect("a pattern");
    let plan = Asked { published: false, rule: rule.clone(), ..Asked::default() }.plan(of_folder.clone());
    let published = Asked { rule, ..Asked::default() }.plan(of_folder.clone());
    let rows = plan.rows();
    for (at, row) in [
        "text      100644             4  cafe\u{301}.txt",
        "text      100644           130  films/a.mov",
        "text      100644           130  films/b.mov",
        "symlink   120000             4  here -> cafe",
        "text      100755             4  run",
        "text      100644             2  tools/venv/lib/x.py",
        "left out  -        .skep-folder/  is skep's own folder",
        "left out  path     home/.skep/  is called as the folder is that a person's keys stand in, and nothing under that name comes in",
        "left out  kind     d/.DS_Store  is Finder's own file, which a Mac puts into a folder by itself and which may name what stands there",
        r"left out  path     caf\xe9  its name is not UTF-8",
        "left out  binary   film  is a binary of 90 bytes, past the 80 one file may have",
        "left out  ignore   target/  .gitignore:1: target/",
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(rows[at], row);
    }
    for line in [
        "Git ignores /somewhere/made, by .gitignore:4: /made, and tracks nothing in it, so it was read as a folder in no repository, by the `.gitignore` and `.skepignore` files in it and each `.skepignore` above it in the repository at /somewhere. No `.gitignore` above it was gone by. None of git's other lists was gone by, your own git settings among them: a file that they alone leave out comes in.",
        "vendor/lib is a git repository of its own, and git was not asked about it: its files come in by the ignore files in it. A file that only its `info/exclude` or your own git settings leave out comes in too.",
        "Brought back in by a `!` line of a `.skepignore`, past an ignore file: gen/one, gen/two, kept.o.",
        "Pointers of Git LFS stand here in the place of files, and come in, and not the files: films/.",
        "tools/venv/ is a Python environment, which a tool made, and 1 file of it comes in. An `--exclude`, or a line of an ignore file, leaves it out.",
        ".skepignore:2: Docs/Internal/ matches nothing here, so it leaves nothing out.",
        ".skepignore:3: !target/kept takes back nothing beneath target, which is left out whole.",
        ".skepignore:5: !none takes back nothing here.",
        "`--exclude /tools/.gitignore` takes tools/.gitignore, whose lines were gone by all the same. The tree will lack it, so in a folder that an export writes its lines keep nothing out.",
        "Not in Unicode's NFC form, so that a name typed the same may not find it: cafe\u{301}.txt (cafe\\u{301}.txt).",
        "`--per-byte` names gone.bin, and no such file is here. The record will hold that name all the same.",
        "`--per-byte` names film, which is left out. The record will not hold that name.",
        "Whether a tree of yours holds these files already is not known: no board was named.",
        "Whether unfinished uploads stand in this account is not known: no board was named.",
        &super::said::sentence(&none_found()),
    ] {
        says(&plan, line);
        if !line.starts_with("Whether a tree of yours") {
            says(&published, line);
        }
    }
    for line in ["In how many parts its record goes out is not known: no board was named.", "That is no promise for the act: the files, and what is looked for, can change before it."] {
        says(&published, line);
    }
    // Skep's own folder is in no count, and a folder that has the key store's name is.
    assert_eq!(published.sentence(), "Nothing was written: this import would bring in 6 files, 274 bytes, as a published tree called made, and leave out 7 paths.");
    for unsaid in ["target", "film", ".skep-folder\"", "vendor", "caf"] {
        assert!(!plan.statement.contains(unsaid) && !published.statement.contains(unsaid), "{unsaid} stands in {}", plan.statement);
    }

    let part = |head: Option<Head>| {
        let mut folder = work_tree(head);
        let By::Git(tree) = &mut folder.by else { unreachable!("it is git's") };
        (tree.prefix, tree.absent, tree.sparse) = (b"part".to_vec(), listing(&["gone"]), listing(&["far/away"]));
        folder.real = "/somewhere/made/part".into();
        Asked::default().plan(source(Origin::Folder(folder), Vec::new()))
    };
    let unborn = part(None);
    says(&unborn, "/somewhere/made/part was read by git's own set: its `.gitignore` files, its `info/exclude` and your own git settings, and by the `.skepignore` files.");
    says(&unborn, "/somewhere/made/part is a part of the git repository at /somewhere/made: only what stands in it comes in.");
    says(&unborn, "There is no commit yet in this repository.");
    says(&unborn, "Tracked by git, and not in this folder: gone.");
    says(&unborn, "In git, and not checked out here: far/away.");
    let plain = Asked::default().plan(of_a_folder(Vec::new()));
    says(&plain, "/somewhere/made is in no git repository, and was read by the `.gitignore` and `.skepignore` files in it. None of git's other lists was gone by, your own git settings among them: a file that they alone leave out comes in.");
}

/// 2026-12-24 17:31 in UTC, in milliseconds since the Unix epoch.
pub(super) const AFTERNOON: u64 = 1_798_133_460_000;

/// A tree of the account `1.1.0.7`, minted at `AFTERNOON`.
pub(super) fn listed(document: u64, published: bool, label: Option<&str>, came: Came) -> Listed {
    let tree = Tree { address: format!("1.1.0.7.0.{document}"), owner: "1.1.0.7".to_string(), published };
    let label = label.map(|label| label.as_bytes().to_vec());
    Listed { tree, label, title: Vec::new(), came, from: Vec::new(), record: None, first: None, started: Some(Moment { at: 40, time: Some(AFTERNOON) }), newest: None }
}

#[test]
fn the_plan_of_an_act_says_the_board_the_readers_and_what_stands() {
    let open = |n: u8, offset| Upload { id: UploadId::parse(&format!("{n:032x}")).expect("an identifier"), offset, length: 2_000, expires: AFTERNOON + 86_400_000 };
    let account = Deposits { uploads: vec![open(1, 1), open(2, 900)], ..deposits(0, 0, Some(1_000), &[]) };
    let state = |at| Came::Finished { snapshot: format!("1.1.0.7.0.4.0.2.{at}"), at: Some(at) };
    let look = listed(4, false, Some("made"), state(61));
    let ground = Ground {
        board: Some(Named { origin: "http://127.0.0.1:4000".to_string(), reached_at: "http://127.0.0.1:4000".to_string(), chain: Some("ab".repeat(32)) }),
        readers: Ok(vec![Grantee::Account(parse_address("1.1.0.9").expect("an address")), Grantee::Privashed]),
        trees: Ok(vec![listed(6, false, None, Came::Short(Reached::Tree)), listed(8, true, Some("theirs"), state(70)), look.clone()]),
        unread: vec![(listed(9, false, Some("odd"), state(80)), "its statement is no JSON object".to_string())],
        stored: BTreeSet::new(),
        older_look: Some(look),
        publishing: None,
    };
    let asked = |published, ground: &Ground| {
        let told = Told { deposits: Ok(account.clone()), account: Ok("1.1.0.7".to_string()), ..told_of(1_000, 1_000) };
        Asked { published, told, ground: ground.clone(), ..Asked::default() }.plan(source(Origin::Commit(committed()), vec![file("a.txt", b"one\n")]))
    };
    let plan = asked(false, &ground);
    for line in [
        "This writes to http://127.0.0.1:4000, as 1.1.0.7.",
        "1.1.0.9, every account on this board hold a grant of this whole account and can read the look from its first word. What was read by then no end of the grant takes back, so this import waits for a yes. To let nothing of it be read so, end the grant first: `skep share --list` names it, and `skep share --revoke <the grant>` ends it.",
        "Your look of 2026-12-24, 1.1.0.7.0.4, stays on this board for good and counts against 1.1.0.7.",
        "A tree of yours with no name, 1.1.0.7.0.6, was made on 2026-12-24 at 17:31 UTC, and its import stopped before it was named after its files, or still goes on, so it may be one of these. What came in until then is not known from here, and no import goes on with it. To give it up: `skep import --abandon --tree 1.1.0.7.0.6`.",
        "2 unfinished uploads stand in this account:",
        "1 byte of 2000 bytes, lapses on 2026-12-25",
        "900 bytes of 2000 bytes, lapses on 2026-12-25",
        "A tree of yours called odd, 1.1.0.7.0.9, made on 2026-12-24 at 17:31 UTC, has a record that does not read, so it may be of these files too: its statement is no JSON object.",
    ] {
        says(&plan, line);
    }
    says(&plan, &format!("If it stops after its first write, a private tree with no state stays on this board, with what came in until then: `skep import /somewhere/made --git {COMMIT} --continue` goes on with it, by this commit's id, and `skep import /somewhere/made --git {COMMIT} --abandon` gives it up."));
    says(&plan, &format!("theirs already holds commit {COMMIT} of this repository. To bring it up to date: `skep sync 1.1.0.7.0.8`, which this build does not have yet."));

    let document = plan.document();
    let moment = json!({"position": 40, "time": AFTERNOON});
    let row = json!({
        "tree": "1.1.0.7.0.4", "label": "made", "published": false, "reached": "finished", "record": null,
        "snapshot": {"address": "1.1.0.7.0.4.0.2.61", "position": 61}, "started": moment, "newest_write": null,
    });
    assert_eq!(document["board"], json!({"origin": "http://127.0.0.1:4000", "chain": "ab".repeat(32)}));
    assert_eq!((&document["account"], &document["readers"], &document["older_look"]), (&json!("1.1.0.7"), &json!(["1.1.0.9", "privashed"]), &row));
    assert_eq!((document["trees"].as_array().map(Vec::len), &document["trees"][2]), (Some(3), &row));
    let unnamed = json!({"tree": "1.1.0.7.0.6", "label": null, "published": false, "reached": "tree", "record": null, "snapshot": null, "started": moment, "newest_write": null});
    assert_eq!(document["trees"][0], unnamed);
    let expires = AFTERNOON + 86_400_000;
    assert_eq!(document["uploads"]["open"], json!([{"length": 2_000, "offset": 1, "expires": expires}, {"length": 2_000, "offset": 900, "expires": expires}]));
    assert_eq!(document["not_asked"], json!({}));

    // Who reads a published tree, and what a stop leaves of a private one, are
    // no part of a published plan.
    let published = asked(true, &ground);
    assert!(!published.said().iter().any(|line| line.contains("grant of this whole") || line.contains("--continue` goes on with it, by")), "{:?}", published.said());

    let everyone = asked(false, &Ground { readers: Ok(vec![Grantee::Privashed]), ..ground.clone() });
    says(&everyone, "Every account on this board holds a grant of this whole account and can read the look from its first word. What was read by then no end of the grant takes back, so this import waits for a yes. To let nothing of it be read so, end the grant first: `skep share --list` names it, and `skep share --revoke <the grant>` ends it.");
    // One above this account and one beneath it read it anyway, so nothing is asked
    // (TREE-RECORD-1967); and each other one makes another yes.
    let read_by = |readers: &[&str]| asked(false, &Ground { readers: Ok(readers.iter().map(|reader| Grantee::Account(parse_address(reader).expect("an address"))).collect()), ..ground.clone() });
    for kin in [&["1.1.0.7.3"][..], &["1.1"], &["1.1.0.7.3", "1.1"]] {
        assert!(read_by(kin).read_at_once_by().is_empty() && read_by(kin).digest().is_err(), "{kin:?}");
    }
    let one = read_by(&["1.1.0.7.3", "1.1.0.9"]);
    assert_eq!(one.read_at_once_by().len(), 1);
    assert_eq!(one.digest(), read_by(&["1.1.0.7.3", "1.1.0.9"]).digest());
    assert_ne!(one.digest(), read_by(&["1.1.0.9", "1.1.0.70"]).digest(), "another account holds one too");
    assert_eq!(one.document()["digest"], json!(one.digest().expect("a digest")));

    // Nothing is said of what does not stand.
    let bare = asked(false, &Ground { readers: Ok(Vec::new()), trees: Ok(Vec::new()), older_look: None, ..ground });
    assert!(!bare.said().iter().any(|line| line.contains("grant of this whole") || line.contains("Your look") || line.contains("already holds")), "{:?}", bare.said());
    let unasked = Asked { published: false, ..Asked::default() }.plan(of_a_folder(Vec::new()));
    says(&unasked, "Who holds a grant of the whole account, and so can read the look from its first word, is not known: no board was named.");
}

#[test]
fn a_time_is_shown_by_its_day_and_its_minute_in_utc() {
    for (time, shown) in [
        (0, "1970-01-01 at 00:00 UTC"),
        (951_782_399_999, "2000-02-28 at 23:59 UTC"),
        (951_782_400_000, "2000-02-29 at 00:00 UTC"),
        (951_868_800_000, "2000-03-01 at 00:00 UTC"),
        (AFTERNOON, "2026-12-24 at 17:31 UTC"),
        (1_798_761_599_999, "2026-12-31 at 23:59 UTC"),
        (4_107_542_400_000, "2100-03-01 at 00:00 UTC"),
    ] {
        assert_eq!(super::said::clock(time), shown);
        assert_eq!(super::said::day(time), shown[..10]);
    }
}

#[test]
fn a_plan_over_a_repository_says_how_it_stands_to_its_commit() {
    away_from_the_machine_in(module_path!(), "a_plan_over_a_repository_says_how_it_stands_to_its_commit", || {
        let tmp = repository();
        let of = || Asked::default().plan(folder::read(tmp.path(), &no_rule()).expect("a folder reads"));
        put_all(tmp.path(), &[("a.txt", "one\n"), (".skepignore", "a.txt\n")]);
        says(&of(), "There is no commit yet in this repository.");
        let commit = commit_all(tmp.path());
        put_all(tmp.path(), &[("new.txt", "two\n"), ("notes/one", "1\n"), ("notes/two", "2\n")]);
        says(&of(), &format!("0 files differ from commit {commit}. Not in it at all, 3 files: new.txt, notes/one, notes/two."));

        let read = commit::read(tmp.path(), "HEAD", &no_rule()).expect("a commit reads");
        let plan = Asked { published: false, ..Asked::default() }.plan(read);
        assert_eq!(plan.rows()[1], format!("It comes in whole, from the root of the repository at {}.", fs::canonicalize(tmp.path()).expect("it stands").display()));
        assert_eq!(plan.rows()[2], "It was read by the `.skepignore` files that it holds; git's other lists leave nothing out of a commit, which holds what git was told to keep.");
        assert_eq!((paths(&plan.source), &plan.source.left_out[0].path[..]), (vec![".skepignore"], &b"a.txt"[..]), "its own list is gone by, as a folder's is");
    });
}

#[test]
fn the_document_holds_every_row_and_line() {
    let mut of_folder = of_a_folder(vec![file("a.txt", b"one\n"), binary("b.bin", 20, 1), link("here", b"\xe9")]);
    of_folder.left_out = vec![left(b"caf\xe9", Why::Name(NameFault::NotUtf8)), LeftOut { path: b"target".to_vec(), folder: true, why: Why::Git }];
    let plan = Asked { published: false, told: told_of(1_000, 1_000), ..Asked::default() }.plan(of_folder);
    assert_eq!(folder_of(&plan.source).key.name, b"made");
    let document = plan.document();
    assert_eq!(document["sentence"], json!(plan.sentence()));
    assert_eq!(document["said"], json!(plan.said()));
    assert_eq!(document["statement"], read_back(&plan.statement));
    let id = |n: usize| plan.source.entries[n].id.clone();
    assert_eq!(
        document["files"],
        json!([
            {"path": "a.txt", "mode": "100644", "bytes": 4, "id": id(0), "upload": false},
            {"path": "b.bin", "mode": "100644", "bytes": 20, "id": id(1), "upload": true},
            {"path": "here", "mode": "120000", "bytes": 1, "id": id(2), "target_hex": "e9"},
        ])
    );
    assert_eq!(
        document["left_out_paths"],
        json!([
            {"path_hex": "636166e9", "folder": false, "arm": "path", "why": "its name is not UTF-8"},
            {"path": "target", "folder": true, "arm": "ignore", "why": "git's own ignore rules leave it out"},
        ])
    );
    assert_eq!((&document["label"], &document["bytes"], &document["editions"], &document["positions"]), (&json!("made"), &json!(25), &Value::Null, &json!(plan.words.positions)));
    assert_eq!(document["addresses"], json!(plan.division.addresses()));
    assert_eq!(document["uploads"], json!({"files": 1, "bytes": 20, "held": 0, "placed": 0, "to_send": ["b.bin"], "room": "not_asked", "left": null, "open": null}));
    assert_eq!(document["not_asked"], json!({"room": NO_BOARD, "readers": NO_BOARD, "trees": NO_BOARD, "account": NO_BOARD}));
    assert_eq!((document.get("git"), &document["account"]), (None, &Value::Null));

    let differs = Head { whole: false, changed: bytes(&["a"]), edited: listing(&["a"]), new: Listing { every: bytes(&["d/b", "d/c"]), named: bytes(&["d/"]) }, ..head() };
    let checkout = Asked { published: false, ..Asked::default() }.plan(source(Origin::Folder(work_tree(Some(differs))), Vec::new())).document();
    assert_eq!(
        checkout["git"],
        json!({"root": "/somewhere/made", "folder": "", "absent": [], "not_checked_out": [], "commit": COMMIT, "ref": "refs/heads/main", "changed": ["a"], "edited": ["a"], "converted": [], "hidden": [], "filtered": [], "hidden_filtered": [], "in_place_of_a_submodule": [], "lacks": [], "not_known": [], "new_files": 2, "new_paths": ["d/b", "d/c"]})
    );
    assert_eq!(checkout["not_asked"], json!({"uploads": NO_BOARD, "editions": NO_BOARD, "room": NO_BOARD, "readers": NO_BOARD, "trees": NO_BOARD, "account": NO_BOARD}));
    assert_eq!(checkout["editions"], Value::Null);
}
