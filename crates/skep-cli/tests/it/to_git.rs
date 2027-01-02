//! LANDINGS PUT INTO GIT, by the thirty-seventh command (`skep to-git`): WHAT A COMMIT HOLDS,
//! held to git's own listing and to an export, with who stands in it and its words; TYPED
//! AGAIN, AND STOPPED at every git that it starts; EACH REFUSAL, with the repository the
//! same before and after; WHOSE CHANGE IT IS, where somebody else made it; and NO HOOK run,
//! one that is a file and one that a setting names.
//!
//! A landing is composed here ([`lands`]), since most of these are such as `skep land` makes
//! none of, with new files among them, and sent straight to the board, over a project that
//! `skep import --git` brought in and seals that `skep seal` made.

use std::collections::BTreeMap;
use std::fs;
use std::num::NonZeroU64;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use skep_address::{Address, Nat, Span, Tumbler};
use skep_client::address::parse_address;
use skep_client::board::frames::{self, T_ACCEPTED, T_PATH, T_PIECE, T_SEALED_FOR, T_SNAPSHOT};
use skep_client::board::acked_addr;
use skep_client::ceremony::deposit::next_content_ordinal;
use skep_client::change::judges::{Judges, PATH};
use skep_client::change::sealed;
use skep_client::sign::{sig_hex, Signer};
use skep_client::store::FileStore;
use skep_client::tree::known::sha256;
use skep_client::tree::landed::{BaseHeld, Beneath, FileLanded, FileNow, Landed};
use skep_client::tree::names::Entry;
use skep_client::tree::read::Reader;
use skep_identity::{entry_body_land, entry_frame, unit_span, DocTerm, LandedEnd, LandedLink, Landing, LinkHome, MadeDocument, NextVersion, ShotBase, ShotSegmentPiece};

use crate::change::{asked, begun, publishes};
use crate::common::{s, skep, skep_in, Run};
use crate::handing_in::sealed_at;
use crate::import::{committed, document_of, git, Stand, NO_GIT_SETTINGS};
use crate::judging::{agent, digest_in, look, Agent};
use crate::landed::says_yes;
use crate::showing::{words_of, Hand};

// ── A LANDING, COMPOSED HERE ──────────────────────────────────────────────

fn of(address: &str) -> Address {
    parse_address(address).unwrap()
}

/// What a landing does: each path with its new text, or `None` where it is taken out.
type Files<'f> = &'f [(&'f str, Option<&'f str>)];

fn width(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).expect("some words")
}

/// The span of `n` words from `start` on.
fn words(start: &str, n: u64) -> Span {
    let start = of(start).tumbler().clone();
    let zeros = std::iter::repeat_n(Nat::from(0u32), start.len() - 1);
    Span::new(start, Tumbler::new(zeros.chain([Nat::from(n)]).collect::<Vec<_>>()).unwrap()).unwrap()
}

/// The statement of a record as the board stores it: its first value, ahead of its words.
fn statement_of(reader: &mut Reader<'_>, state: &str) -> Vec<u8> {
    let record = reader.made(state).unwrap().record.unwrap();
    let skep_client::tree::read::FileRead::Whole(bytes) = reader.text_at(&record, 1 << 20).unwrap().came.read else { panic!("the record") };
    let mut values = serde_json::Deserializer::from_slice(&bytes).into_iter::<Value>();
    values.next().unwrap().unwrap();
    bytes[..values.byte_offset()].to_vec()
}

/// Lands `files` over the current state of `project` by the claimant's own hand, as the
/// landing of `seal`, `alter` changing what its record says: the new state.
#[track_caller]
fn lands_saying(stand: &Stand, project: &str, seal: &str, files: Files<'_>, alter: impl FnOnce(&mut Landed)) -> String {
    lands_stating(stand, project, seal, files, alter, |statement| statement)
}

/// The same, `restates` giving the bytes of the record's statement in the place of those
/// that its members are spelled by.
#[track_caller]
fn lands_stating(stand: &Stand, project: &str, seal: &str, files: Files<'_>, alter: impl FnOnce(&mut Landed), restates: impl FnOnce(String) -> String) -> String {
    let (board, token) = stand.past_the_door();
    let store = FileStore::open(&stand.store);
    let key = store.device_keys().unwrap().remove(0);
    let signer = store.load(&store.key_path(&key.fingerprint)).unwrap().signer();

    // The new words and the new names go out first, in a project of their own.
    let mut reader = Reader::new(&board, Some(&token));
    let found = reader.current(project).unwrap();
    let names = found.state.names();
    let base = found.acted.snapshot.clone();
    let texts: Vec<(&str, &str)> = files.iter().filter_map(|(path, text)| Some((*path, (*text)?))).collect();
    let mut source: Vec<(String, Vec<u8>)> = vec![("other".to_string(), b"none of them\n".to_vec())];
    for (k, (path, text)) in texts.iter().enumerate() {
        source.push((format!("text-{k}"), text.as_bytes().to_vec()));
        source.push((format!("path-{k}"), path.as_bytes().to_vec()));
    }
    let source: Vec<(&str, &[u8])> = source.iter().map(|(name, bytes)| (name.as_str(), &bytes[..])).collect();
    let folder = stand.folder(&format!("words-of-{}", base.replace('.', "-")), &source);
    let published = publishes(&stand.at, &stand.store, &[s(&folder)]);
    let at = |name: String, n: usize| words_of(stand, &published, &name, 1, n as u64).0;

    let sealed = sealed::read(&reader, seal).unwrap().unwrap();
    let digest = sealed::look(&mut reader, &sealed).unwrap().unwrap().1.digest;
    let before = statement_of(&mut reader, &base);
    let options: Value = serde_json::from_slice(&before).unwrap();
    let runs = |path: &str| matches!(names.at(path), Some(Entry::File(file)) if file.executable.is_some());
    let mut landed = Landed {
        base: base.clone(),
        base_statement: Some(sha256(&before)),
        base_held: BaseHeld::Kept,
        read: std::array::from_fn(|k| u8::from_str_radix(&digest[2 * k..2 * k + 2], 16).unwrap()),
        read_at: found.state.at().unwrap(),
        files: files.iter().map(|(path, text)| FileLanded { path: path.to_string(), now: text.map(|text| FileNow { executable: runs(path), sha256: sha256(text.as_bytes()) }), beneath: Some(if names.at(path).is_some() { Beneath::Signed } else { Beneath::None }) }).collect(),
        exclude: options["exclude"].as_array().into_iter().flatten().map(|pattern| pattern.as_str().unwrap().as_bytes().to_vec()).collect(),
        per_byte: Vec::new(),
        per_file_cap: options["per_file_cap"].as_u64(),
        by: "a test".to_string(),
    };
    landed.files.sort_by(|one, other| one.path.cmp(&other.path));
    alter(&mut landed);
    let statement = restates(String::from_utf8(landed.bytes()).unwrap()).into_bytes();

    let why = "landed";
    let draft = acked_addr(&asked(&board, Some(&token), &json!({"op": "create_new_document", "account": "1.0.1"}))).unwrap().to_string();
    let typed = |frame: &dyn Fn(u64, u64) -> Value| {
        let (ordinal, as_of) = next_content_ordinal(&board, Some(&token), &draft).unwrap();
        asked(&board, Some(&token), &frame(ordinal, as_of));
    };
    typed(&|ordinal, as_of| frames::insert_plain_atom(&draft, ordinal, std::str::from_utf8(&statement).unwrap(), as_of, None));
    typed(&|ordinal, as_of| frames::insert_text(&draft, ordinal, why, as_of, None));
    let record = 1 + why.len() as u64;

    // The parts, and beside each link what is signed of it.
    let mut parts = vec![json!({"make": "record", "draft": draft, "ispans": [frames::shot_ispan(&draft, &format!("{draft}.0.1.1"), record)]})];
    let (mut versions, mut new) = (Vec::new(), Vec::new());
    for (k, (path, text)) in texts.iter().enumerate() {
        let (start, n) = (at(format!("text-{k}"), text.len()), text.len() as u64);
        let origin = skep_client::address::document_of(&start).unwrap();
        let ispans = vec![frames::shot_ispan(&origin, &start, n)];
        match names.at(path) {
            Some(Entry::File(file)) => {
                let (version, extent) = (file.version.clone().unwrap(), reader.bytes(&found, path, 1 << 20).unwrap().bytes.len() as u64);
                versions.push((parts.len(), file.document.clone(), version.clone(), extent, of(&start), n));
                parts.push(json!({"make": "version", "doc": file.document, "base": version, "base_extent": extent.to_string(), "stretches": [{"start": "1", "width": extent.to_string(), "count": "1"}], "ispans": ispans}));
            }
            _ => {
                new.push((parts.len(), at(format!("path-{k}"), path.len()), path.len() as u64, of(&start), n));
                parts.push(json!({"make": "file", "ispans": ispans}));
            }
        }
    }
    let home = LinkHome::Standing(of(project));
    let link = |from: Value, to: Value, ty: &str| json!({"make": "link", "home": project, "from": from, "to": to, "ty": {"addrs": [ty]}});
    let first_link = parts.len();
    for (part, start, n, ..) in &new {
        parts.push(link(frames::spans_end(&[frames::end_span(start, *n)]), json!({"addrs": [{"document": part}]}), T_PATH));
    }
    // One piece names the whole of the new state.
    let gone = |path: &str| files.iter().any(|(own, text)| *own == path && text.is_none());
    let (mut piece, mut kept) = (Vec::new(), Vec::new());
    for entry in names.iter().filter(|entry| !gone(entry.path())) {
        match entry {
            Entry::Symlink(symlink) => kept.push(symlink.link.clone()),
            Entry::File(file) => {
                match versions.iter().find(|(_, document, ..)| *document == file.document) {
                    Some((part, document, ..)) => piece.push((json!({"part": part}), LandedEnd::NextVersion(of(document)))),
                    None => kept.push(file.version.clone().unwrap()),
                }
                kept.push(file.link.clone());
                kept.extend(file.executable.clone());
            }
        }
    }
    let spans: Vec<Span> = kept.iter().map(|address| unit_span(&of(address))).collect();
    piece.extend(kept.iter().zip(&spans).map(|(address, span)| (json!(address), LandedEnd::Span(span))));
    for (k, (part, ..)) in new.iter().enumerate() {
        piece.push((json!({"part": part}), LandedEnd::FirstVersion(k as u64 + 2)));
        piece.push((json!({"part": first_link + k}), LandedEnd::Link { home: home.clone(), number: k as u64 + 1 }));
    }
    let n = new.len() as u64;
    let (to, signed_to): (Vec<Value>, Vec<LandedEnd<'_>>) = piece.into_iter().unzip();
    parts.push(link(json!({"addrs": []}), json!({"addrs": to}), T_PIECE));
    let own = json!({"words": {"part": 0, "spans": [{"ordinal": "1", "width": record.to_string()}]}});
    let mut snapshot = link(own, json!({"addrs": [{"part": parts.len() - 1}]}), T_SNAPSHOT);
    snapshot["replaces"] = json!(base);
    parts.push(snapshot);
    parts.push(link(json!({"words": {"part": 0, "spans": [{"ordinal": "1", "width": "1"}]}}), json!({"addrs": [seal]}), T_SEALED_FOR));

    let types = [T_PATH, T_PIECE, T_SNAPSHOT, T_SEALED_FOR, seal].map(|address| unit_span(&of(address)));
    let paths: Vec<Span> = new.iter().map(|(_, start, n, ..)| words(start, *n)).collect();
    let of_record = |width| vec![LandedEnd::Words { document: 1, ordinal: 1, width }];
    let replaced = of(&base);
    let landed_link = |ty: usize, from, to, replaces: Option<&Address>| LandedLink { home: home.clone(), ty: vec![LandedEnd::Span(&types[ty])], from, to, replaces: replaces.cloned() };
    let mut links: Vec<LandedLink<'_>> = paths.iter().enumerate().map(|(k, path)| landed_link(0, vec![LandedEnd::Span(path)], vec![LandedEnd::Document(k as u64 + 2)], None)).collect();
    links.push(landed_link(1, Vec::new(), signed_to, None));
    links.push(landed_link(2, of_record(record), vec![LandedEnd::Link { home: home.clone(), number: n + 1 }], Some(&replaced)));
    links.push(landed_link(3, of_record(1), vec![LandedEnd::Span(&types[4])], None));
    let values: Vec<&[u8]> = std::iter::once(&statement[..]).chain(why.as_bytes().chunks(1)).collect();
    let bases: Vec<Address> = versions.iter().map(|(_, _, version, ..)| of(version)).collect();
    let tree = of(project);
    let landing = Landing {
        tree: &tree,
        account: of("1.0.1"),
        documents: std::iter::once(MadeDocument { first_version: Some(values.into_iter().map(ShotSegmentPiece::Value).collect()) }).chain(new.iter().map(|(.., start, n)| MadeDocument { first_version: Some(vec![ShotSegmentPiece::Window { start, width: width(*n) }]) })).collect(),
        versions: versions.iter().zip(&bases).map(|((_, document, _, extent, start, n), base)| NextVersion { file: of(document), base: ShotBase { member: base, extent: *extent }, pieces: vec![ShotSegmentPiece::Window { start, width: width(*n) }, ShotSegmentPiece::Stretch { start: 1, width: *extent }] }).collect(),
        links,
    };
    let body = entry_body_land(&landing, usize::MAX).expect("the signed body");
    let alg = Signer::public_key(&signer).alg();
    let bytes = entry_frame(alg, board.board_term().unwrap().unwrap(), &of("1.0.1"), DocTerm::One(&tree), &body);
    let frame = json!({"op": "land", "tree": project, "parts": parts, "attest": {"alg": alg, "sig": sig_hex(&Signer::sign(&signer, &bytes))}});
    acked_addr(&asked(&board, Some(&token), &frame)).expect("the new state").to_string()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[track_caller]
fn lands(stand: &Stand, project: &str, seal: &str, files: Files<'_>) -> String {
    lands_saying(stand, project, seal, files, |_| {})
}

// ── A PROJECT IN GIT AND ON A BOARD ───────────────────────────────────────

const A: &str = "one red door\ntwo grey walls\n";
fn door(colour: &str) -> String {
    format!("one {colour} door\ntwo grey walls\n")
}

const B: &str = "alpha\nbeta\n";

/// A repository, and the project that its first commit was brought in as.
pub struct Both {
    pub stand: Stand,
    pub repo: PathBuf,
    pub project: String,
    /// The commit that the project came from.
    first: String,
}

impl Both {
    /// The files of it: a text, one in a folder, one that may be run, a symlink, and what
    /// the import leaves out, a folder of it and a submodule.
    pub fn new() -> Both {
        Both::with(&[], |_| {})
    }

    /// The same with `more` files, and with what `sets` does to the repository ahead of its
    /// first commit.
    fn with(more: &[(&str, &[u8])], sets: impl FnOnce(&Path)) -> Both {
        let stand = Stand::new();
        let repo = stand.folder("repo", &[("a.txt", A.as_bytes()), ("src/b.txt", B.as_bytes()), ("run.sh", b"#!/bin/sh\n"), ("vendor/x/big.txt", b"theirs\n"), ("vendor/keep.txt", b"theirs too\n")]);
        more.iter().for_each(|(path, bytes)| fs::write(repo.join(path), bytes).unwrap());
        sets(&repo);
        fs::set_permissions(repo.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("a.txt", repo.join("link")).unwrap();
        committed(&repo);
        let digits = git(&repo, &["rev-parse", "HEAD"]).len();
        git(&repo, &["update-index", "--add", "--cacheinfo", &format!("160000,{},sub", "1".repeat(digits))]);
        git(&repo, &["commit", "-q", "-m", "a submodule"]);
        let first = git(&repo, &["rev-parse", "HEAD"]);
        git(&repo, &["config", "user.name", "The Owner"]);
        git(&repo, &["config", "user.email", "owner@example.invalid"]);
        let project = publishes(&stand.at, &stand.store, &[s(&repo), "--git", &first, "--exclude", "vendor/"]);
        git(&repo, &["branch", "landings", &first]);
        Both { stand, repo, project, first }
    }

    /// Seals a change of `a.txt` that `by` makes, the claimant where that is `None`.
    #[track_caller]
    fn sealed(&self, by: Option<&Agent>, title: &str, summary: &str, old: &str, new: &str) -> String {
        self.sealed_of(by, title, summary, &[("a.txt", old, new)])
    }

    /// The same of a change that alters several files, each given with the words that go and
    /// those that come.
    #[track_caller]
    fn sealed_of(&self, by: Option<&Agent>, title: &str, summary: &str, edits: &[(&str, &str, &str)]) -> String {
        let run = |args: &[&str]| match by {
            Some(agent) => agent.runs(&self.stand, args),
            None => skep(&[args, &["--board", &self.stand.at, "--dir", s(&self.stand.store)]].concat(), &[], None),
        };
        let change = begun(&run(&["change", "new", "--hidden", "-m", title, "--tree", &self.project]));
        for (path, old, new) in edits {
            let edited = run(&["edit-text", path, "--old", old, "--new", new, "--change", &change]);
            assert_eq!(edited.code, 0, "{edited:?}");
        }
        let told = document_of(&run(&["seal", "-m", summary, "--change", &change, "--dry-run", "--json"]));
        sealed_at(&run(&["seal", "-m", summary, "--change", &change, &format!("--yes={}", told["digest"].as_str().unwrap_or_else(|| panic!("{told}")))]))
    }

    fn typed(&self, what: &str, args: &[&str]) -> Run {
        self.typed_in(&self.repo, what, args)
    }

    fn typed_in(&self, folder: &Path, what: &str, args: &[&str]) -> Run {
        skep_in(folder, &[&["to-git", what], args, &["--board", &self.stand.at, "--dir", s(&self.stand.store)]].concat(), &NO_GIT_SETTINGS, None)
    }

    fn goes(&self) -> Run {
        self.typed(&self.project, &["--branch", "landings"])
    }

    fn tip(&self, branch: &str) -> String {
        git(&self.repo, &["rev-parse", &format!("refs/heads/{branch}")])
    }

    /// Seals and lands one change of `a.txt`, which reads `one <old> door` by then.
    #[track_caller]
    pub fn lands_one(&self, title: &str, old: &str, new: &str) -> String {
        let seal = self.sealed(None, title, "So.", old, new);
        lands(&self.stand, &self.project, &seal, &[("a.txt", Some(&door(new)))])
    }

    /// Asserts that the line is refused with each of `words` said, and that the repository
    /// is as it was.
    #[track_caller]
    fn refuses(&self, branch: &str, words: &[&str]) -> Run {
        let before = self.all();
        let run = self.typed(&self.project, &["--branch", branch]);
        assert!(run.code == 3 && run.out.is_empty() && run.err.contains("refused: nothing was put into git: "), "{run:?}");
        for said in words {
            assert!(run.err.contains(said), "`{said}` is not said: {}", run.err);
        }
        assert_eq!(self.all(), before, "a refusal writes nothing");
        // A program is told by one word which refusal it is.
        let told: Value = serde_json::from_str(&self.typed(&self.project, &["--branch", branch, "--json"]).out).unwrap();
        assert!(told["outcome"] == "refused" && told["ending"] == "refused" && told["is"].is_string(), "{told}");
        run
    }

    /// Runs the one git line in `run` that opens with `opens`, in `folder`, by a shell.
    #[track_caller]
    fn does(&self, folder: &Path, run: &Run, opens: &str) {
        let line = run.err.split('`').find(|line| line.starts_with(opens)).unwrap_or_else(|| panic!("no `{opens}`: {}", run.err));
        let out = std::process::Command::new("sh").args(["-c", line]).current_dir(folder).envs(NO_GIT_SETTINGS).output().unwrap();
        assert!(out.status.success(), "{line}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// A further working tree of the repository, on `branch`.
    fn beside(&self, name: &str, branch: &str) -> PathBuf {
        let at = self.stand.dir.path().join(name);
        git(&self.repo, &["worktree", "add", "-q", s(&at), branch]);
        at
    }

    fn gives_back(&self, at: &Path) {
        git(&self.repo, &["worktree", "remove", "--force", s(at)]);
    }

    /// Everything of the repository: each file with its bytes, the folder's among them.
    fn all(&self) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
        crate::common::tree(&self.repo)
    }

    /// A project whose list of judges names nobody that there is, and the landing that puts
    /// `judge` there, with a line of `a.txt`, on the claimant's yes: it, and the new state.
    fn with_a_judge(named: &str) -> (Both, Agent, String) {
        let list = |judge: &str| Judges { judges: vec![judge.to_string()], ..Judges::default() }.text();
        let both = Both::with(&[(PATH, list("1.0.1.1.9").as_bytes())], |_| {});
        let judge = agent(&both.stand, named);
        let seal = both.sealed_of(None, "Say who judges", "One judge.", &[("a.txt", "red", "blue"), (PATH, "1.0.1.1.9", &judge.account)]);
        says_yes(&both.stand, &seal, &digest_in(&look(&both.stand, &seal)));
        let state = lands(&both.stand, &both.project, &seal, &[("a.txt", Some(&door("blue"))), (PATH, Some(&list(&judge.account)))]);
        (both, judge, state)
    }

    fn agent_accepts(&self, agent: &Agent, seal: &str) {
        let hand = Hand::of(&self.stand, &agent.store, agent.principal.parse().unwrap(), &agent.account);
        hand.says(&words_of(&self.stand, &self.project, "a.txt", 1, 3), &[seal], T_ACCEPTED);
    }

    /// Holds the commit `id` to an export of `state`: git finds no difference between the
    /// two folders but what the import left out.
    #[track_caller]
    fn is_as_exported(&self, id: &str, state: &str) {
        let (out, checked) = (self.stand.dir.path().join(format!("out-{id}")), self.stand.dir.path().join(format!("checked-{id}")));
        let export = self.stand.export(&[&self.project, s(&out), "--at", state]);
        assert_eq!(export.code, 0, "{export:?}");
        fs::create_dir(&checked).unwrap();
        git(&self.repo, &["--work-tree", s(&checked), "-c", "core.bare=false", "restore", "--source", id, "--worktree", "--", "."]);
        fs::remove_dir_all(checked.join("vendor")).unwrap();
        let _ = fs::remove_dir(checked.join("sub"));
        fs::remove_dir_all(out.join(".skep-folder")).unwrap();
        // It ends with 1 where they differ.
        git(self.stand.dir.path(), &["diff", "--no-index", "--exit-code", s(&out), s(&checked)]);
    }
}

/// A landing of an agent's with a judge's yes, one that brings a file in and takes one out,
/// and the one before both that names the judge: three commits by one line, in their order.
#[test]
fn each_landing_is_one_commit_with_its_files_its_author_and_its_words() {
    let (both, judge, named) = Both::with_a_judge("judge 1");
    let maker = agent(&both.stand, "fix agent 2");

    let seal = both.sealed(Some(&maker), "Mend the door for a.b@example.org", "It stuck (DOOR-7).\n\nAsk x@example.org.", "blue", "green");
    both.agent_accepts(&judge, &seal);
    let mended = lands(&both.stand, &both.project, &seal, &[("a.txt", Some("one green door\ntwo grey walls\n"))]);

    let seal = both.sealed(None, "Bring a file in", "And take one out.", "green", "white");
    let moved = lands(&both.stand, &both.project, &seal, &[("a.txt", Some("one white door\ntwo grey walls\n")), ("src/b.txt", None), ("docs/new.md", Some("new here\n"))]);

    // Hooks of both kinds, each of which would leave a file.
    let ran = both.stand.dir.path().join("a-hook-ran");
    let hook = format!("#!/bin/sh\necho \"$0\" >> '{}'\n", ran.display());
    for name in ["reference-transaction", "post-index-change", "pre-commit", "commit-msg", "post-commit", "pre-push", "post-checkout"] {
        let at = both.repo.join(".git/hooks").join(name);
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        fs::write(&at, &hook).unwrap();
        fs::set_permissions(&at, fs::Permissions::from_mode(0o755)).unwrap();
    }
    for event in ["reference-transaction", "post-index-change"] {
        git(&both.repo, &["config", &format!("hook.by-{event}.command"), &format!("echo setting >> '{}' #", ran.display())]);
        git(&both.repo, &["config", &format!("hook.by-{event}.event"), event]);
    }
    let _ = fs::remove_file(&ran);

    let before = both.all();
    let dry = both.typed(&both.project, &["--branch", "landings", "--dry-run"]);
    assert!(dry.code == 0 && dry.out.starts_with("done: 3 commits would go onto the branch landings, and nothing was written.\n"), "{dry:?}");
    assert_eq!(both.all(), before, "a dry run writes nothing");

    let refs = || git(&both.repo, &["for-each-ref"]).lines().filter(|line| !line.ends_with("refs/heads/landings")).map(str::to_string).collect::<Vec<_>>();
    let (others, status) = (refs(), git(&both.repo, &["status", "--porcelain"]));
    let _ = fs::remove_file(&ran);
    // What the environment says of an author is not gone by.
    let envs = [NO_GIT_SETTINGS.as_slice(), &[("GIT_AUTHOR_NAME", "Somebody"), ("GIT_AUTHOR_EMAIL", "x@example.org"), ("GIT_AUTHOR_DATE", "@5 +0000"), ("GIT_COMMITTER_NAME", "Somebody"), ("GIT_COMMITTER_DATE", "@5 +0000")]].concat();
    let done = skep_in(&both.repo, &["to-git", &both.project, "--branch", "landings", "--board", &both.stand.at, "--dir", s(&both.stand.store)], &envs, None);
    assert!(done.code == 0 && done.out.starts_with("done: 3 commits went onto the branch landings.\n"), "{done:?}");
    assert!(!ran.exists(), "a hook ran: {:?}", fs::read_to_string(&ran));
    assert_eq!((refs(), git(&both.repo, &["status", "--porcelain"])), (others, status), "no other branch moved, and the folder is as it was");
    for said in ["Nothing was pushed, no hook was run, and no commit is signed.", "`git merge --ff-only landings`", "Links, judgments and talk stay in skep", "You stand in them as The Owner <owner@example.invalid>"] {
        assert!(done.out.contains(said), "`{said}`: {}", done.out);
    }
    // What the dry run told is what came.
    let rows = |run: &Run| run.lines().iter().filter(|line| line.starts_with("  ")).map(|line| line.to_string()).collect::<Vec<_>>();
    assert_eq!(rows(&dry), rows(&done));

    let ids: Vec<String> = git(&both.repo, &["rev-list", "--reverse", &format!("{}..landings", both.first)]).lines().map(str::to_string).collect();
    let [one, two, three] = &ids[..] else { panic!("{ids:?}") };
    for (id, state) in [(one, &named), (two, &mended), (three, &moved)] {
        both.is_as_exported(id, state);
    }

    // The files and the modes: what differs from the first commit, and nothing else.
    let listed = |id: &str| git(&both.repo, &["ls-tree", "-r", id]).lines().map(|line| (line.split('\t').nth(1).unwrap().to_string(), line.split('\t').next().unwrap().to_string())).collect::<BTreeMap<_, _>>();
    let (was, is) = (listed(&both.first), listed(three));
    let names: Vec<&str> = is.keys().map(String::as_str).collect();
    assert_eq!(names, [PATH, "a.txt", "docs/new.md", "link", "run.sh", "sub", "vendor/keep.txt", "vendor/x/big.txt"]);
    for same in ["link", "run.sh", "sub", "vendor/keep.txt", "vendor/x/big.txt"] {
        assert_eq!(is[same], was[same]);
    }
    assert!(is["docs/new.md"].starts_with("100644 blob"), "{}", is["docs/new.md"]);

    // Who and when.
    let show = |id: &str, format: &str| git(&both.repo, &["log", "-1", &format!("--format={format}"), id]);
    for id in &ids {
        assert_eq!(show(id, "%an <%ae>|%cn <%ce>"), "The Owner <owner@example.invalid>|The Owner <owner@example.invalid>");
        assert!(show(id, "%aI") == show(id, "%cI") && !show(id, "%aI").starts_with("1970"), "{}", show(id, "%aI|%cI"));
    }
    let chain = both.stand.asked(|board, _| hex(&board.board_term().unwrap().unwrap().chain));
    let sum = |state: &str| both.stand.asked(|board, token| hex(&sha256(&statement_of(&mut Reader::new(board, Some(token)), state))));
    let removed = "[e-mail address removed]";
    assert_eq!(
        show(two, "%B").trim_end(),
        format!(
            "Mend the door for {removed}\n\nIt stuck (DOOR-7).\n\nAsk {removed}.\n\nCo-Authored-By: fix agent 2 ({})\nSkep-Accepted-By: judge 1 ({})\nSkep-State: {chain} {mended} {}",
            maker.account,
            judge.account,
            sum(&mended)
        )
    );
    assert!(show(one, "%B").contains("\nSkep-Accepted-By: not found, of any judge\nSkep-Accepted-By: The Owner, the author (1.0.1)\nSkep-State: "), "{}", show(one, "%B"));
    assert!(show(three, "%B").contains("\n\nSkep-Accepted-By: not found, of any judge\nSkep-State: "), "{}", show(three, "%B"));
    assert!(done.out.contains(&format!("The landing {moved} lacked a yes that it needed: that of a judge.")), "{}", done.out);
    assert_eq!(show(three, "%(trailers:key=Skep-State,valueonly)").trim(), format!("{chain} {moved} {}", sum(&moved)));
    assert_eq!(done.out.matches("  signed  ").count(), 3, "{}", done.out);

    // Typed again, and up to an older one.
    let after = both.all();
    for (what, holds) in [(&both.project, three), (&moved, three), (&named, one)] {
        let again = both.typed(what, &["--branch", "landings"]);
        assert!(again.code == 0 && again.out.starts_with(&format!("unchanged: {holds} on the branch landings holds ")), "{again:?}");
    }
    assert_eq!(both.all(), after);

    // Another branch from the same commit gets none of its own: it is brought up to this one.
    git(&both.repo, &["branch", "second", &both.first]);
    let second = both.typed(&both.project, &["--branch", "second"]);
    assert!(second.code == 3 && second.err.contains("`git fetch . refs/heads/landings:refs/heads/second`"), "{second:?}");
    // In a clone that never saw them, the same commits come to be.
    let clone = both.stand.dir.path().join("clone");
    git(&both.repo, &["clone", "-q", "--single-branch", "--branch", "main", s(&both.repo), s(&clone)]);
    for (name, value) in [("user.name", "The Owner"), ("user.email", "owner@example.invalid")] {
        git(&clone, &["config", name, value]);
    }
    git(&clone, &["branch", "landings", &both.first]);
    let there = both.typed_in(&clone, &mended, &["--branch", "landings", "--json"]);
    let told: Value = serde_json::from_str(&there.out).unwrap_or_else(|e| panic!("{e}: {there:?}"));
    assert_eq!((&told["outcome"], &told["after"], told["commits"].as_array().map(Vec::len), &told["next"]["command"]), (&json!("done"), &json!(two), Some(2), &json!("git merge --ff-only landings")));
    git(&clone, &["merge", "-q", "--ff-only", "landings"]);
    // The hooks were there to be run: any other git runs them.
    git(&both.repo, &["update-ref", "refs/heads/loud", &both.first]);
    assert!(ran.exists());
    assert_eq!(fs::read_to_string(clone.join("a.txt")).unwrap(), "one green door\ntwo grey walls\n");
}

/// The branch is somebody's, or is not there, or what goes into a commit is lacking: each is
/// refused with the way past it, and the folder's own edits stay.
#[test]
fn what_cannot_take_a_landing_is_refused_and_nothing_is_written() {
    let both = Both::new();
    let landing = both.lands_one("Paint the door", "red", "blue");
    fs::write(both.repo.join("a.txt"), "an edit that no commit has\n").unwrap();

    let no_branch = both.typed(&both.project, &[]);
    assert!(no_branch.code == 2 && no_branch.err.contains("no branch is named"), "{no_branch:?}");
    for wrong in ["1.0.1", "a.txt", "1.0.1.0.64.1"] {
        assert_eq!(both.typed(wrong, &["--branch", "landings"]).code, 2, "{wrong}");
    }

    both.refuses("main", &["the branch main is checked out in ", "`git merge --ff-only main-from-skep`"]);
    let at = both.beside("elsewhere", "landings");
    both.refuses("landings", &["the branch landings is checked out in ", s(&at)]);
    // A rebase has the branch on no folder, and holds it all the same.
    fs::write(at.join("mine.txt"), "mine\n").unwrap();
    git(&at, &["add", "mine.txt"]);
    git(&at, &["commit", "-q", "-m", "mine"]);
    git(&both.repo, &["branch", "other", &both.first]);
    let rebase = std::process::Command::new("git").arg("-C").arg(&at).args(["rebase", "-q", "--exec", "false", "--force-rebase", &both.first]).envs(NO_GIT_SETTINGS).output().unwrap();
    assert!(!rebase.status.success());
    both.refuses("landings", &["the branch landings is held by a rebase that is not finished, in "]);
    git(&at, &["rebase", "--abort"]);
    both.gives_back(&at);
    git(&both.repo, &["branch", "-f", "landings", &both.first]);

    let lock = both.repo.join(".git/refs/heads/landings.lock");
    fs::write(&lock, "").unwrap();
    both.refuses("landings", &["is locked, by ", "refs/heads/landings.lock", "only once no git is at work"]);
    fs::remove_file(&lock).unwrap();

    git(&both.repo, &["symbolic-ref", "refs/heads/alias", "refs/heads/landings"]);
    both.refuses("alias", &["the branch alias is another name of refs/heads/landings"]);
    for wrong in ["a..b", "-d", "@{-1}"] {
        let run = both.typed(&both.project, &[&format!("--branch={wrong}")]);
        assert!(run.code == 2 || (run.code == 3 && run.err.contains("for the name of no branch")), "{run:?}");
    }

    // A name that only the environment gives is none.
    for key in ["user.name", "user.email"] {
        let value = git(&both.repo, &["config", key]);
        git(&both.repo, &["config", "--unset", key]);
        both.refuses("landings", &[&format!("no file of git's settings gives `{key}`"), &format!("`git config {key} <yours>`")]);
        let envs = [NO_GIT_SETTINGS.as_slice(), &[("GIT_CONFIG_COUNT", "1"), ("GIT_CONFIG_KEY_0", key), ("GIT_CONFIG_VALUE_0", "x"), ("GIT_AUTHOR_NAME", "x"), ("GIT_AUTHOR_EMAIL", "x"), ("EMAIL", "x")]].concat();
        let run = skep_in(&both.repo, &["to-git", &both.project, "--branch", "landings", "--board", &both.stand.at, "--dir", s(&both.stand.store)], &envs, None);
        assert!(run.code == 3 && run.err.contains(&format!("gives `{key}`")), "{run:?}");
        git(&both.repo, &["config", key, &value]);
    }

    // Another project's repository, one that lacks the commit, and no repository at all.
    let other = both.stand.folder("another", &[("x.txt", b"x\n")]);
    committed(&other);
    git(&other, &["branch", "landings"]);
    let shallow = both.stand.dir.path().join("shallow");
    git(&both.repo, &["update-ref", "refs/heads/later", &git(&both.repo, &["commit-tree", &format!("{}^{{tree}}", both.first), "-p", &both.first, "-m", "later"])]);
    git(&both.repo, &["clone", "-q", "--depth", "1", "--branch", "later", &format!("file://{}", s(&both.repo)), s(&shallow)]);
    git(&shallow, &["branch", "landings"]);
    for folder in [&other, &shallow] {
        let before = crate::common::tree(folder);
        let run = both.typed_in(folder, &both.project, &["--branch", "landings"]);
        assert!(run.code == 3 && run.err.contains("it is another project's, or a clone that was not brought up") && run.err.contains("`git fetch --unshallow`"), "{run:?}");
        assert_eq!(crate::common::tree(folder), before);
    }
    let plain = both.stand.folder("plain", &[]);
    let none = both.typed_in(&plain, &both.project, &["--branch", "landings"]);
    assert!(none.code == 3 && none.err.contains("no git repository stands at ") && !none.err.contains("--git"), "{none:?}");

    // No such branch: the line that is given begins it, and the landing goes in.
    let run = both.refuses("fresh", &["no branch is called fresh", &format!("`git branch fresh {}`", both.first)]);
    both.does(&both.repo, &run, "git branch fresh");
    let line = run.err.split('`').find(|line| line.starts_with("skep to-git ")).unwrap();
    let done = crate::import::typed(line, &both.repo, &NO_GIT_SETTINGS);
    assert!(done.code == 0 && done.out.contains(&landing), "{done:?}");
    assert_eq!(fs::read_to_string(both.repo.join("a.txt")).unwrap(), "an edit that no commit has\n");
}

/// Somebody committed to the branch by hand. No landing is laid over their work, and each
/// way that is given leads back to a branch that takes landings.
#[test]
fn over_a_commit_by_hand_no_landing_goes_and_each_way_given_leads_on() {
    let both = Both::new();
    both.lands_one("Paint the door", "red", "blue");
    assert_eq!(both.goes().code, 0);
    let held = both.tip("landings");
    let later = both.lands_one("Paint it again", "blue", "green");

    // One more file, by hand.
    let at = both.beside("by-hand", "landings");
    fs::write(at.join("mine.txt"), "mine\n").unwrap();
    git(&at, &["add", "mine.txt"]);
    git(&at, &["commit", "-q", "-m", "by hand"]);
    let by_hand = git(&at, &["rev-parse", "HEAD"]);
    git(&at, &["switch", "-q", "--detach"]);
    let run = both.refuses("landings", &[&format!("stands at {by_hand}, which holds no state"), &format!("`git branch landings-from-skep {held}`"), &by_hand, "`git revert`", "has no command that brings such a commit into a project"]);

    // The other branch takes it.
    both.does(&both.repo, &run, "git branch landings-from-skep");
    let done = both.typed(&both.project, &["--branch", "landings-from-skep"]);
    assert!(done.code == 0 && done.out.contains(&later), "{done:?}");
    git(&both.repo, &["branch", "-q", "-D", "landings-from-skep"]);

    // Reverted, the files are a state's again, and one git line says so.
    git(&at, &["switch", "-q", "landings"]);
    git(&at, &["revert", "--no-edit", "HEAD"]);
    git(&at, &["switch", "-q", "--detach"]);
    let run = both.refuses("landings", &["It holds the very files of the project's state "]);
    both.does(&both.repo, &run, "git update-ref refs/heads/landings");
    let done = both.goes();
    assert!(done.code == 0 && done.out.starts_with("done: 1 commit went"), "{done:?}");
    let last = both.tip("landings");

    // Changed afterwards, it holds no state though its last line says so. With other words
    // alone it does, and a line behind the last one, a sign-off say, is nothing.
    git(&at, &["switch", "-q", "landings"]);
    git(&at, &["commit", "-q", "--amend", "--no-edit", "--signoff", "--trailer", "Reviewed-by: somebody"]);
    git(&at, &["switch", "-q", "--detach"]);
    let again = both.goes();
    assert!(again.code == 0 && again.out.starts_with("unchanged: "), "{again:?}");
    git(&at, &["switch", "-q", "landings"]);
    fs::write(at.join("a.txt"), "another\n").unwrap();
    git(&at, &["commit", "-q", "-a", "--amend", "--no-edit"]);
    git(&at, &["switch", "-q", "--detach"]);
    both.refuses("landings", &["which holds no state"]);

    // Taken back by git and the landing not in again: it is picked, and not made anew.
    git(&both.repo, &["branch", "-f", "landings", &last]);
    git(&at, &["switch", "-q", "landings"]);
    git(&at, &["revert", "--no-edit", "HEAD"]);
    git(&at, &["commit", "-q", "--amend", "-m", "back", "-m", &git(&both.repo, &["log", "-1", "--format=%(trailers:key=Skep-State)", &held])]);
    git(&at, &["switch", "-q", "--detach"]);
    both.refuses("landings", &[&format!("`git cherry-pick {last}`")]);

    // What another build, or another board, wrote.
    let commit = |line: &str| {
        let id = git(&both.repo, &["commit-tree", &format!("{last}^{{tree}}"), "-p", &last, "-m", "x", "-m", line]);
        git(&both.repo, &["branch", "-f", "landings", &id]);
    };
    commit("Skep-State: of a later form");
    both.refuses("landings", &["in a form that this build of skep does not know, `of a later form`"]);
    commit(&format!("Skep-State: {} {later}", "0".repeat(64)));
    both.refuses("landings", &["names a state of another board, ", "put back to an older copy"]);
    // On another branch such a line stops nothing, and is said.
    git(&both.repo, &["branch", "-f", "odd", "landings"]);
    commit("Skep-State: of a later form");
    git(&both.repo, &["branch", "-f", "odd", "landings"]);
    git(&both.repo, &["branch", "-f", "landings", &last]);
    let run = both.goes();
    assert!(run.code == 0 && run.out.contains("on another branch, names a state in a form"), "{run:?}");
}

/// A change of somebody whose account was given to them: they are its author, by an address
/// that the repository's settings give, and the project's owner committed it. With no
/// address nothing is made.
#[test]
fn of_somebody_elses_change_they_are_the_author() {
    let both = Both::new();
    let store = both.stand.dir.path().join("theirs");
    let hand = Hand::given_away(&both.stand, &store);
    let them = Agent { store, principal: "702".to_string(), account: hand.account.clone() };
    let bound = skep(&["bind", "--help"], &[], None);
    assert_eq!(bound.code, 0);
    let seal = both.sealed(Some(&them), "Paint the door", "Theirs.", "red", "blue");
    lands(&both.stand, &both.project, &seal, &[("a.txt", Some(&door("blue")))]);

    let chain = both.stand.asked(|board, _| hex(&board.board_term().unwrap().unwrap().chain));
    let key = format!("skep.{chain}.1.0.1.2.authorEmail");
    both.refuses("landings", &["is another party (1.0.1.2)'s, who then stands as its author", "none is guessed", &format!("`git config {key} <theirs>`")]);
    git(&both.repo, &["config", &key, "them@example.invalid"]);
    git(&both.repo, &["config", "skep.coAuthorEmail", "agents@example.invalid"]);
    let done = both.goes();
    assert!(done.code == 0 && done.out.contains("is another party (1.0.1.2) <them@example.invalid>, whose address is from "), "{done:?}");
    let show = |format: &str| git(&both.repo, &["log", "-1", &format!("--format={format}"), "landings"]);
    assert_eq!(show("%an <%ae>|%cn <%ce>"), "another party (1.0.1.2) <them@example.invalid>|The Owner <owner@example.invalid>");
    assert!(!show("%B").contains("Co-Authored-By"), "{}", show("%B"));

    // An agent of the owner's is named with the one address that is set.
    let maker = agent(&both.stand, "fix agent 2");
    let seal = both.sealed(Some(&maker), "Paint it again", "Mine.", "blue", "green");
    lands(&both.stand, &both.project, &seal, &[("a.txt", Some(&door("green")))]);
    assert_eq!(both.goes().code, 0);
    assert_eq!(show("%an|%(trailers:key=Co-Authored-By,valueonly)").trim(), format!("The Owner|fix agent 2 ({}) <agents@example.invalid>", maker.account));
}

/// A landing whose record says otherwise than was done goes into no commit under anybody's
/// name. Alone it is refused; beneath a later one it is passed over, and that is said.
#[test]
fn a_landing_that_its_record_does_not_fit_gets_no_commit() {
    let both = Both::new();
    let good = both.lands_one("Paint the door", "red", "blue");
    let seal = both.sealed(None, "Say one thing", "And do another.", "blue", "green");
    let bad = lands_saying(&both.stand, &both.project, &seal, &[("a.txt", Some(&door("green")))], |landed| landed.files[0].now.as_mut().unwrap().sha256 = [7; 32]);
    both.refuses("landings", &[&format!("no commit can be made of the state {bad}"), "its file a.txt has other bytes than the record says", &format!("`skep to-git {good} --branch landings --board {} --dir {}`", both.stand.at, s(&both.stand.store))]);
    let run = both.typed(&good, &["--branch", "landings"]);
    assert!(run.code == 0 && run.out.contains("done: 1 commit went"), "{run:?}");

    let mended = both.lands_one("Mend it", "green", "white");
    let run = both.goes();
    assert!(run.code == 0 && run.out.contains(&format!("The state {bad} was passed over")), "{run:?}");
    let message = git(&both.repo, &["log", "-1", "--format=%B", "landings"]);
    assert!(message.contains(&format!("The state {bad} of the project, which the account 1.0.1 made by a landing, has no")) && message.contains(&format!(" {mended} ")), "{message}");
    both.is_as_exported(&both.tip("landings"), &mended);
    assert!(both.goes().out.starts_with("unchanged: "));

    // One that changes a file which its record does not name.
    let seal = both.sealed(None, "Say nothing of it", "So.", "white", "black");
    let unsaid = lands_saying(&both.stand, &both.project, &seal, &[("a.txt", Some(&door("black"))), ("src/b.txt", None)], |landed| landed.files.retain(|file| file.path == "a.txt"));
    both.refuses("landings", &[&format!("no commit can be made of the state {unsaid}"), "its src/b.txt is another than before, and the landing's record does not name it"]);
}

/// What the import left out stays in git, but where a landing puts a file in its place; and
/// that is said. Once such a file is taken out nothing stands there.
#[test]
fn what_was_left_out_gives_way_to_a_landed_file_and_does_not_come_back() {
    let both = Both::new();
    let seal = both.sealed(None, "Bring ours in", "So.", "red", "blue");
    let put = lands(&both.stand, &both.project, &seal, &[("a.txt", Some(&door("blue"))), ("vendor/keep.txt", Some("ours\n")), ("sub/inner.txt", Some("in the place of it\n"))]);
    let seal = both.sealed(None, "Take ours out", "So.", "blue", "green");
    let taken = lands(&both.stand, &both.project, &seal, &[("a.txt", Some(&door("green"))), ("vendor/keep.txt", None)]);
    let run = both.goes();
    assert_eq!(run.code, 0, "{run:?}");
    for path in ["vendor/keep.txt", "sub"] {
        assert!(run.out.contains(&format!("{path} was in git alone, left out as the project was brought in. It gave way to a file that the landing {put} brought.")), "{}", run.out);
    }
    let names = |id: &str| git(&both.repo, &["ls-tree", "-r", "--name-only", id]).lines().map(str::to_string).collect::<Vec<_>>();
    assert_eq!(names("landings~1"), ["a.txt", "link", "run.sh", "src/b.txt", "sub/inner.txt", "vendor/keep.txt", "vendor/x/big.txt"]);
    assert_eq!(git(&both.repo, &["show", "landings~1:vendor/keep.txt"]), "ours");
    assert_eq!(names("landings"), ["a.txt", "link", "run.sh", "src/b.txt", "sub/inner.txt", "vendor/x/big.txt"]);
    both.is_as_exported(&both.tip("landings"), &taken);
}

/// A repository of the longer ids, whose attributes name a filter and another end of line: no
/// program of its is started, and each file goes in as it is stored.
#[test]
fn a_filter_is_not_started_and_the_bytes_go_in_as_they_are() {
    let ran = tempfile::tempdir().unwrap();
    let mark = ran.path().join("ran");
    let both = Both::with(&[(".gitattributes", b"*.txt filter=own diff=own\nsrc/* text eol=crlf\n"), ("big.bin", b"version https://git-lfs.github.com/spec/v1\noid sha256:aa\nsize 1\n")], |repo| {
        git(repo, &["init", "-q", "-b", "main", "--object-format=sha256"]);
        for (key, line) in [("filter.own.clean", "cat; echo clean"), ("filter.own.smudge", "cat; echo smudge"), ("diff.own.textconv", "cat; echo textconv"), ("core.fsmonitor", "true; echo monitor"), ("gpg.program", "echo gpg"), ("core.sshCommand", "echo ssh"), ("diff.external", "echo external")] {
            git(repo, &["config", key, &format!("{line} >> '{}'", mark.display())]);
        }
        for (key, value) in [("commit.gpgSign", "true"), ("log.showSignature", "true"), ("i18n.commitEncoding", "ISO-8859-1"), ("i18n.logOutputEncoding", "ISO-8859-1"), ("trailer.separators", "#"), ("core.autocrlf", "true")] {
            git(repo, &["config", key, value]);
        }
        // The suite's own commits are signed by nobody.
        git(repo, &["config", "commit.gpgSign", "false"]);
    });
    assert_eq!(both.first.len(), 64);
    git(&both.repo, &["config", "commit.gpgSign", "true"]);
    let seal = both.sealed(None, "Grüße an die Tür", "So.", "red", "blue");
    lands(&both.stand, &both.project, &seal, &[("a.txt", Some(&door("blue"))), ("src/win.txt", Some("one\r\ntwo\n"))]);
    let _ = fs::remove_file(&mark);
    let run = both.goes();
    assert_eq!(run.code, 0, "{run:?}");
    assert!(both.goes().out.starts_with("unchanged: "));
    assert!(!mark.exists(), "{:?}", fs::read_to_string(&mark));
    let raw = |what: &str| std::process::Command::new("git").arg("-C").arg(&both.repo).args(["cat-file", "-p", what]).output().unwrap().stdout;
    assert_eq!((raw("landings:src/win.txt"), raw("landings:a.txt")), (b"one\r\ntwo\n".to_vec(), door("blue").into_bytes()));
    let commit = String::from_utf8(raw("landings")).unwrap();
    assert!(commit.contains("\n\nGrüße an die Tür\n\n") && !commit.contains("gpgsig") && !commit.contains("\nencoding "), "{commit}");
}

/// A run that is killed at any git that it starts, before that git and behind it, leaves the
/// branch where it was or where it was to come, and nothing else of the repository moved; and
/// the same line then does the rest, and makes the very commits that an undisturbed run does.
#[test]
fn a_run_that_is_stopped_anywhere_is_ended_by_the_same_line() {
    let both = Both::new();
    both.lands_one("Paint the door", "red", "blue");
    both.lands_one("Paint it again", "blue", "green");
    let tools = both.stand.folder("tools", &[]);
    let real = String::from_utf8(std::process::Command::new("sh").args(["-c", "command -v git"]).output().unwrap().stdout).unwrap().trim().to_string();
    // It counts the gits of a run, and at the one that is named it ends the run that started it.
    let script = format!("#!/bin/sh\nn=$(($(cat \"$COUNT\" 2>/dev/null || echo 0) + 1)); echo $n > \"$COUNT\"\n[ \"$n\" = \"$AHEAD\" ] && kill -9 $PPID && exit 1\nif [ \"$n\" = \"$BEHIND\" ]; then '{real}' \"$@\"; kill -9 $PPID; exit 1; fi\nexec '{real}' \"$@\"\n");
    fs::write(tools.join("git"), script).unwrap();
    fs::set_permissions(tools.join("git"), fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", s(&tools), std::env::var("PATH").unwrap());
    let run_in = |repo: &Path, name: &str, ahead: &str, behind: &str| {
        let count = both.stand.dir.path().join(format!("count-{name}"));
        let _ = fs::remove_file(&count);
        let envs = [NO_GIT_SETTINGS.as_slice(), &[("PATH", path.as_str()), ("COUNT", s(&count)), ("AHEAD", ahead), ("BEHIND", behind)]].concat();
        let run = skep_in(repo, &["to-git", &both.project, "--branch", "landings", "--board", &both.stand.at, "--dir", s(&both.stand.store)], &envs, None);
        (run, fs::read_to_string(&count).unwrap_or_default().trim().parse::<usize>().unwrap_or(0))
    };
    let copy = |name: &str| {
        let at = both.stand.dir.path().join(name);
        assert!(std::process::Command::new("cp").args(["-R", s(&both.repo), s(&at)]).status().unwrap().success());
        at
    };
    let whole = copy("whole");
    let (run, gits) = run_in(&whole, "whole", "", "");
    assert_eq!(run.code, 0, "{run:?}");
    let end = git(&whole, &["rev-parse", "landings"]);
    assert!(gits > 20, "{gits}");

    let refs = |repo: &Path| git(repo, &["for-each-ref"]).lines().filter(|line| !line.ends_with("/landings")).map(str::to_string).collect::<Vec<_>>();
    let seen = |repo: &Path| (refs(repo), git(repo, &["status", "--porcelain"]));
    let (others, next) = (seen(&both.repo), std::sync::atomic::AtomicUsize::new(0));
    let (mut early, mut late) = (0, 0);
    let results: Vec<(usize, bool)> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    let mut came = Vec::new();
                    loop {
                        let k = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if k >= 2 * gits {
                            return came;
                        }
                        let (n, name) = ((k / 2 + 1).to_string(), format!("stopped-{k}"));
                        let repo = copy(&name);
                        let (run, _) = if k % 2 == 0 { run_in(&repo, &name, &n, "") } else { run_in(&repo, &name, "", &n) };
                        assert_ne!(run.code, 0, "{k}: {run:?}");
                        let at = git(&repo, &["rev-parse", "landings"]);
                        assert!(at == both.first || at == end, "{k}: {at}");
                        assert_eq!(seen(&repo), others, "{k}");
                        let (again, _) = run_in(&repo, &name, "", "");
                        assert_eq!((again.code, git(&repo, &["rev-parse", "landings"])), (0, end.clone()), "{k}: {again:?}");
                        git(&repo, &["fsck", "--strict", "--no-dangling"]);
                        fs::remove_dir_all(&repo).unwrap();
                        came.push((k, at == end));
                    }
                })
            })
            .collect();
        workers.into_iter().flat_map(|worker| worker.join().unwrap()).collect()
    });
    results.iter().for_each(|(_, is_late)| if *is_late { late += 1 } else { early += 1 });
    assert!(results.len() == 2 * gits && early > 20, "{early} {late}");
}

/// A merge that keeps a landing's files stands for it, so the branch goes on behind it. Two
/// branches that each got a commit of one landing are told apart, and the commit that
/// neither holds is not made a second time.
#[test]
fn a_merge_goes_on_and_two_commits_of_one_landing_are_told() {
    let both = Both::new();
    let first = both.lands_one("Paint the door", "red", "blue");
    assert_eq!(both.goes().code, 0);
    let theirs = both.tip("landings");
    // A merge of a side that changed nothing.
    let side = git(&both.repo, &["commit-tree", &format!("{}^{{tree}}", both.first), "-p", &both.first, "-m", "aside"]);
    let merge = git(&both.repo, &["commit-tree", &format!("{theirs}^{{tree}}"), "-p", &side, "-p", &theirs, "-m", "both"]);
    git(&both.repo, &["branch", "-f", "landings", &merge]);
    let again = both.goes();
    assert!(again.code == 0 && again.out.starts_with(&format!("unchanged: {theirs} ")), "{again:?}");
    let second = both.lands_one("Paint it again", "blue", "green");
    let run = both.goes();
    assert!(run.code == 0 && run.out.contains(&second), "{run:?}");
    assert_eq!(git(&both.repo, &["rev-parse", "landings~1"]), merge);

    // Another name in the settings makes another commit of the same landing, where nobody
    // sees the first.
    let clone = both.stand.dir.path().join("clone");
    git(&both.repo, &["clone", "-q", "--single-branch", "--branch", "main", s(&both.repo), s(&clone)]);
    git(&clone, &["config", "user.name", "Another Name"]);
    git(&clone, &["config", "user.email", "owner@example.invalid"]);
    git(&clone, &["branch", "landings", &both.first]);
    assert_eq!(both.typed_in(&clone, &first, &["--branch", "landings"]).code, 0);
    git(&clone, &["fetch", "-q", "origin", "landings:refs/remotes/origin/landings"]);
    let run = both.typed_in(&clone, &first, &["--branch", "landings"]);
    assert!(run.code == 0 && run.out.starts_with("unchanged: ") && run.out.contains(&format!("The landing {first} has two commits: ")), "{run:?}");
    let run = both.typed_in(&clone, &both.project, &["--branch", "landings"]);
    assert!(run.code == 3 && run.err.contains("The two have parted: `git merge refs/remotes/origin/landings`"), "{run:?}");
}

/// Several at one branch at once make one commit of each landing; and where somebody else
/// moves the branch between the look and the move, theirs stays and nothing is laid over it.
#[test]
fn two_at_once_make_one_commit_and_a_branch_that_was_moved_is_left() {
    let both = Both::new();
    both.lands_one("Paint the door", "red", "blue");
    let runs: Vec<Run> = std::thread::scope(|scope| {
        let all: Vec<_> = (0..4).map(|_| scope.spawn(|| both.goes())).collect();
        all.into_iter().map(|run| run.join().unwrap()).collect()
    });
    let went = runs.iter().filter(|run| run.out.starts_with("done: ")).count();
    assert_eq!(went, 1, "{runs:?}");
    // One that met the other's lock says so, and wrote nothing.
    assert!(runs.iter().all(|run| run.code == 0 || (run.code == 3 && (run.err.contains("locked") || run.err.contains("lock the branch")))), "{runs:?}");
    assert_eq!(git(&both.repo, &["rev-list", "--count", &format!("{}..landings", both.first)]), "1");
    assert!(both.goes().out.starts_with("unchanged: "));

    both.lands_one("Paint it again", "blue", "green");
    let tools = both.stand.folder("tools", &[]);
    let real = String::from_utf8(std::process::Command::new("sh").args(["-c", "command -v git"]).output().unwrap().stdout).unwrap().trim().to_string();
    let theirs = git(&both.repo, &["commit-tree", "landings^{tree}", "-p", "landings", "-m", "theirs"]);
    let run_with = |does: &str| {
        fs::write(tools.join("git"), format!("#!/bin/sh\ncase \"$*\" in *' update-ref '*) {does};; esac\nexec '{real}' \"$@\"\n")).unwrap();
        fs::set_permissions(tools.join("git"), fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!("{}:{}", s(&tools), std::env::var("PATH").unwrap());
        skep_in(&both.repo, &["to-git", &both.project, "--branch", "landings", "--board", &both.stand.at, "--dir", s(&both.stand.store)], &[NO_GIT_SETTINGS.as_slice(), &[("PATH", path.as_str())]].concat(), None)
    };
    let was = both.tip("landings");
    // Checked out meanwhile, it is left as well: the look under the lock finds it.
    let at = both.stand.dir.path().join("meanwhile");
    let run = run_with(&format!("'{real}' -C '{}' worktree add -q '{}' landings", s(&both.repo), s(&at)));
    assert!(run.code == 3 && run.err.contains("is checked out in ") && both.tip("landings") == was, "{run:?}");
    both.gives_back(&at);
    let run = run_with(&format!("'{real}' -C '{}' update-ref refs/heads/landings {theirs}", s(&both.repo)));
    assert!(run.code == 3 && run.err.contains("was moved by somebody else while this ran"), "{run:?}");
    assert_eq!(both.tip("landings"), theirs);
}

/// A bare repository has its branch checked out nowhere, and takes landings; names that a
/// shell or git would read otherwise go in as they are; and with the board out of reach
/// nothing is written and the line ends with 4.
#[test]
fn a_bare_repository_takes_files_of_any_name() {
    let both = Both::new();
    let odd = ["-n", "a b/c'd\".txt", "gr\u{fc}n/\u{65e5}.txt", "#x", ":(top)y", "tab\\t"];
    let seal = both.sealed(None, "Bring odd names in", "So.", "red", "blue");
    let files: Vec<(&str, Option<&str>)> = std::iter::once(("a.txt", Some("one blue door\ntwo grey walls\n"))).chain(odd.iter().map(|path| (*path, Some("x\n")))).collect();
    lands(&both.stand, &both.project, &seal, &files);
    let bare = both.stand.dir.path().join("bare repository \"quoted\"");
    git(&both.repo, &["clone", "-q", "--bare", s(&both.repo), s(&bare)]);
    for (name, value) in [("user.name", "J\u{fc}rgen"), ("user.email", "owner@example.invalid")] {
        git(&bare, &["config", name, value]);
    }
    let run = both.typed_in(&bare, &both.project, &["--branch", "main"]);
    assert!(run.code == 0 && run.out.starts_with("done: 1 commit went"), "{run:?}");
    let listed = git(&bare, &["ls-tree", "-r", "-z", "--name-only", "main"]);
    assert!(odd.iter().all(|path| listed.split('\0').any(|name| name == *path)), "{listed:?}");
    assert_eq!(git(&bare, &["log", "-1", "--format=%an", "main"]), "J\u{fc}rgen");

    let before = both.all();
    let away = skep_in(&both.repo, &["to-git", &both.project, "--branch", "landings", "--board", "http://127.0.0.1:1", "--dir", s(&both.stand.store)], &NO_GIT_SETTINGS, None);
    assert_eq!((away.code, both.all()), (4, before), "{away:?}");
}

/// Where it could not be determined who judges, no commit says that no judge's yes was found:
/// nothing is written, and the landings before go in.
#[test]
fn a_judge_who_could_not_be_told_is_not_said_to_be_lacking() {
    let (both, judge, named) = Both::with_a_judge("judge 1");
    let seal = both.sealed(None, "Mend the door", "So.", "blue", "green");
    both.agent_accepts(&judge, &seal);
    // Its record gives another one before it than stands there.
    let state = lands_saying(&both.stand, &both.project, &seal, &[("a.txt", Some(&door("green")))], |landed| landed.base_statement = Some([7; 32]));
    both.refuses("landings", &[&format!("whose accept the change that made the state {state} needed is not known"), "could not be determined"]);
    let run = both.typed(&named, &["--branch", "landings"]);
    assert!(run.code == 0 && run.out.starts_with("done: 1 commit went"), "{run:?}");
}

/// A state that an undo made, one of an act that this build does not know, and a landing of a
/// later form stop the run, and none is passed over; the landings before it go in by the line
/// that names the last of them.
#[test]
fn a_state_that_this_build_cannot_go_by_stops_the_run() {
    let one = &|(was, is, said): (&str, &str, &str)| {
        let both = Both::new();
        let landing = both.lands_one("Paint the door", "red", "blue");
        let seal = both.sealed(None, "Take it back", "So.", "blue", "red");
        let state = lands_stating(&both.stand, &both.project, &seal, &[("a.txt", Some(&door("red")))], |_| {}, |statement| statement.replacen(was, is, 1));
        let run = both.refuses("landings", &[&state, said]);
        assert!(!said.contains("undo") || run.err.contains(&format!("that is {landing}, named in the project's place")), "{run:?}");
        let run = both.typed(&landing, &["--branch", "landings"]);
        assert!(run.code == 0 && run.out.starts_with("done: 1 commit went"), "{run:?}");
    };
    std::thread::scope(|scope| {
        for case in [(r#""act":"landing""#, r#""act":"undo""#, "was made by an undo"), (r#""act":"landing""#, r#""act":"graft""#, "names an act that this build of skep does not know, `graft`"), (r#""schema":1"#, r#""schema":2"#, "is of a later form, 2")] {
            scope.spawn(move || one(case));
        }
    });
}

/// A landing whose seal names a new and a gone file is put into no commit yet: both are named,
/// and nothing is written. The landings before it go in once the line stops short of it.
#[test]
fn a_landing_of_a_seal_with_new_and_gone_files_is_named_and_makes_no_commit() {
    let both = Both::new();
    let before = both.lands_one("Mend the door", "red", "blue");
    let loose = both.stand.folder("loose", &[("brought.txt", b"brought\n")]);
    let run = |args: &[&str]| skep_in(&loose, &[args, &["--board", &both.stand.at, "--dir", s(&both.stand.store)]].concat(), &[], None);
    let change = begun(&run(&["change", "new", "--hidden", "-m", "Bring it", "--tree", &both.project]));
    for args in [["import", "brought.txt"], ["rm", "src/b.txt"]] {
        let did = run(&[&args[..], &["--change", &change]].concat());
        assert_eq!(did.code, 0, "{did:?}");
    }
    let seals = |more: &str| run(&["seal", "-m", "So.", "--change", &change, more, "--json"]);
    let digest = document_of(&seals("--dry-run"))["digest"].as_str().unwrap().to_string();
    let seal = document_of(&seals(&format!("--yes={digest}")))["seal"].as_str().unwrap().to_string();
    lands(&both.stand, &both.project, &seal, &[("brought.txt", Some("brought\n")), ("src/b.txt", None)]);
    both.refuses("landings", &[&seal, "it brings in brought.txt, and it takes out src/b.txt", "cannot take that into a commit yet"]);
    let upto = both.typed(&before, &["--branch", "landings"]);
    assert_eq!(upto.code, 0, "{upto:?}");
}
