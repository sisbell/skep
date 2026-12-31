//! THE DEV BINARY's FENCE: `skep-dev seed` driven through argv against a
//! board the suite spawns in-process and claims as `cli.rs`'s boards are
//! claimed (the scripted person behind `test-hooks`, the SUITE's
//! dev-dependency, never the tool's), over a CORPUS the suite builds under
//! the system temp dir — a git repository of a few `.md` files with cites
//! among them (one with a section, one to a file outside the set, one file
//! holding a `## 1.2` heading), `git init`, one commit — at `--documents 12
//! --versions 4 --drafts 3`, so the three version arms, the window, the
//! ghost and the second account all land on one small board.
//!
//! F1 a guest reads every edition byte-exact; F2 every link resolves at both
//! ends — the type, the cite's span, the cited edition — the sectioned cite
//! lands on the document holding the section, and the ghost answers
//! `doc_not_registered`; F3 the versions differ exactly as each rotated arm
//! says, `compare` answers the predicted pairs, the bare address floats, and
//! the removed arm's link floats; F4 the drafts answer the claimant and are
//! withheld from a guest, the windowed ispan is withheld to the width and read
//! by the claimant, and the second account's draft is withheld from the
//! claimant too; F5 a second run adds nothing and says so, and a run cut
//! short at its fifth document resumes and lands what a one-shot run lands,
//! the two runs naming the write the cut left in flight, the resume cutting
//! away the torn last line a stop inside the manifest's own write leaves;
//! F8 an unclaimed board and a stranger's board halt before any write, and
//! the agent space holds no document after a run. The manifest's bytes are
//! pinned beside F5: an empty file and one holding a torn header alone are
//! written from the first byte, a failed write's partial bytes are cut back
//! at the next record, and every line is the compact JSON of one value —
//! the header and the first two items byte for byte. Beside them, the seed's
//! own lines: each stall said as it is met and at most once per ten seconds
//! after, the session's key, the frames and positions of the run; the
//! failures a board's or a volume's state makes — the closing history read
//! answered busy, a write answered `poisoned` named in flight, a manifest
//! write refused showing the lines the next run needs; and the
//! insert frame the seed shares with the search budgets, one size. F6, the
//! `--bin skep` build yielding one binary, is the gate's and the lane's by
//! hand; F7 the budgets suite's; F9 `tidy`'s.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use skep_client::address::parse_address;
use skep_client::board::{acked_addr, frames, Answer, Board, Opened, Scope, SessionBody, Token};
use skep_client::ceremony::claim::{self, ClaimOutcome, NotebookOptions};
use skep_client::ceremony::handshake::{handshake, Site};
use skep_client::dial::PlainHttp;
use skep_client::person::scripted::{Script, Scripted};
use skep_client::sheet::Label;
use skep_client::sign::{sig_hex, Signer};
use skep_client::store::{FileStore, KeyStore};
use skep_client::Origin;
use skep_corpus::{Corpus, Cut};
use skep_identity::{entry_body_empty, entry_frame, ContentFreeOp, DocTerm, Fingerprint};
use skepd::{embed, AuthOptions, MediaOptions, Skepd, DEFAULT_WORKERS};
use tempfile::TempDir;

#[cfg(unix)]
use crate::common::under_a_file_size_limit;
use crate::common::{nth_document, origin, s, scrub, spawn, Run};

/// The citation type every link is typed, as the tool spells it.
const CITATION_TYPE: &str = "1.1.0.1.0.1.0.3.13";

/// The suite's counts: twelve editions, a version every fourth document
/// (documents 1, 5 and 9 — the three arms; `--versions 4` in
/// [`seed_args`]), three drafts.
const DOCUMENTS: usize = 12;
const DRAFTS: usize = 3;

/// The sentence the changed arm writes, as the tool spells it.
const CHANGED: &str = "This sentence stands changed in the second version.";

// ── THE CORPUS ─────────────────────────────────────────────────────────────

/// One paragraph of deterministic prose, about 450 bytes, with `cite` set
/// in its middle sentence where one is given.
fn paragraph(file: &str, i: usize, cite: Option<&str>) -> String {
    let mut p = format!("Paragraph {i} of {file} opens here.");
    let fill = [
        " The board holds prose for the page to read.",
        " A guest meets every edition as published.",
        " The claimant alone reads a draft.",
    ];
    let mut k = 0;
    while p.len() < 200 {
        p.push_str(fill[k % 3]);
        k += 1;
    }
    if let Some(c) = cite {
        p.push_str(&format!(" See `{c}` for the words this paragraph leans on."));
    }
    while p.len() < 450 {
        p.push_str(fill[k % 3]);
        k += 1;
    }
    p
}

/// A file of `n` paragraphs, `cite_at(i)` naming the cite paragraph `i`
/// carries, and `heading_at` the index that is the `## 1.2` heading.
fn prose(
    file: &str,
    n: usize,
    cite_at: impl Fn(usize) -> Option<&'static str>,
    heading_at: Option<usize>,
) -> String {
    (0..n)
        .map(|i| {
            if heading_at == Some(i) {
                "## 1.2 The second section".to_string()
            } else {
                paragraph(file, i, cite_at(i))
            }
        })
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// The suite's corpus: README with a cite into the set and one to a file
/// that does not exist; `a.md` with the `## 1.2` heading and cites by
/// basename, by path and by section into itself; `b.md` citing the section
/// and the outside name; `ux/c.md`, long enough for the drafts; a bundle
/// and an image the tier excludes.
fn corpus_files() -> Vec<(&'static str, String)> {
    vec![
        (
            "README.md",
            prose(
                "README",
                4,
                |i| match i {
                    0 => Some("_designs/a.md"),
                    2 => Some("nowhere.md"),
                    _ => None,
                },
                None,
            ),
        ),
        (
            "_designs/a.md",
            prose(
                "a",
                40,
                |i| {
                    if i == 10 {
                        Some("a.md §1.2")
                    } else if i % 3 == 1 {
                        Some("b.md")
                    } else if i % 5 == 2 {
                        Some("README.md")
                    } else {
                        None
                    }
                },
                Some(30),
            ),
        ),
        (
            "_designs/b.md",
            prose(
                "b",
                40,
                |i| {
                    if i == 20 {
                        Some("nowhere.md")
                    } else if i % 3 == 1 {
                        Some("a.md §1.2")
                    } else if i % 4 == 2 {
                        Some("_designs/a.md")
                    } else {
                        None
                    }
                },
                None,
            ),
        ),
        ("_context.all.md", "an excluded bundle".to_string()),
        (
            "ux/c.md",
            prose(
                "c",
                120,
                |i| {
                    if i % 3 == 1 {
                        Some("b.md")
                    } else if i % 7 == 3 {
                        Some("README.md")
                    } else {
                        None
                    }
                },
                None,
            ),
        ),
    ]
}

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args([
            "-c",
            "user.name=skep",
            "-c",
            "user.email=skep@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("git runs");
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// The corpus committed under `dir/repo`: the repository's path, the
/// commit, and the cut the tool will make of it.
fn repository(dir: &Path) -> (PathBuf, String, Cut) {
    let repo = dir.join("repo");
    for (path, text) in corpus_files() {
        let at = repo.join(path);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(&at, text).unwrap();
    }
    std::fs::write(repo.join("ux/shot.PNG"), [0x89, b'P', b'N', b'G']).unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "the corpus"]);
    let head = git(&repo, &["rev-parse", "HEAD"]);
    let cut = Corpus::open(&repo, &head)
        .unwrap()
        .cut_sourced(DOCUMENTS + DRAFTS + 1)
        .expect("the corpus holds the shapes");
    (repo, head, cut)
}

// ── THE BOARD ──────────────────────────────────────────────────────────────

/// A claimed board through the LIBRARY, as `ceremonies.rs` claims one: the
/// store holds the device key, whose fingerprint is answered, and the
/// account's line.
fn claim_board(board_origin: &str, store: &Path, anchors: &Path) -> Fingerprint {
    let board = Board::new(Origin::parse(board_origin).unwrap(), PlainHttp::new());
    let store = FileStore::open(store);
    let fp = store.generate(Some(Label::new("notebook").unwrap())).unwrap().0;
    let mut person = Scripted::new(vec![Script::LabelDefault, Script::LabelDefault]);
    let opts = NotebookOptions {
        principal: None,
        display_name: Some("a name".into()),
        anchor_out: vec![anchors.join("a"), anchors.join("b")],
        paper: false,
        host_name: "testhost".into(),
        date: "2026-10-10".into(),
    };
    let ClaimOutcome::Ours(_) = claim::notebook(&board, &store, &mut person, &opts)
        .unwrap_or_else(|h| panic!("{h}\n{}", person.transcript.join("\n")))
    else {
        panic!("a stranger's board")
    };
    fp
}

/// A document minted PUBLISHED into the claimant's account by a hand that is
/// not the tool's: a content session under the store's device key `fp`, the
/// mint attested over its parent account as a publish-class write on a
/// claimed board is (wire.md §Namespace, `create_new_document`). The minted
/// address.
fn mint_published_as_the_claimant(board: &Board, store: &Path, fp: &Fingerprint) -> String {
    let file_store = FileStore::open(store);
    let device = file_store.load(&file_store.key_path(fp)).expect("the device key").signer();
    let session = handshake(board, Scope::Content, &device, 1, Site::Session).expect("a content session");
    let term = board.board_term().expect("the board term read").expect("H.1 stands on a claimed board");
    let (alg, account) = (Signer::public_key(&device).alg(), parse_address("1.0.1").expect("an address"));
    let body = entry_body_empty(ContentFreeOp::CreateNewDocument);
    let signed = entry_frame(alg, term, &account, DocTerm::One(&account), &body);
    let mut frame = serde_json::json!({"op": "create_new_document", "account": "1.0.1", "published": true});
    frame["attest"] = serde_json::json!({"alg": alg, "sig": sig_hex(&Signer::sign(&device, &signed))});
    let Answer::Document(v) = session.op(&frame).expect("the exchange") else { panic!("closed") };
    acked_addr(&v).unwrap_or_else(|| panic!("a minted address: {v}")).to_string()
}

/// The built `skep-dev` with `args`, its environment cleared of the
/// settings a developer's shell may hold ([`scrub`]), stdin closed, stdout
/// and stderr piped.
fn dev_command(args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_skep-dev"));
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    scrub(&mut cmd);
    cmd
}

/// The built `skep-dev` run with `args` ([`dev_command`]).
fn skep_dev(args: &[&str]) -> Run {
    let out = dev_command(args).output().expect("spawn skep-dev");
    Run {
        code: out.status.code().unwrap_or(-1),
        out: String::from_utf8_lossy(&out.stdout).to_string(),
        err: String::from_utf8_lossy(&out.stderr).to_string(),
    }
}

/// [`skep_dev`], its stderr read as the run says it: each line handed to
/// `on_line` the moment it is said — so a test holds the board in a state
/// until the run is seen to meet it, and lets it go there.
fn skep_dev_watching(args: &[&str], mut on_line: impl FnMut(&str)) -> Run {
    let mut child = dev_command(args).spawn().expect("spawn skep-dev");
    let mut stdout = child.stdout.take().expect("stdout piped");
    let out = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stdout.read_to_string(&mut text);
        text
    });
    let mut reader = BufReader::new(child.stderr.take().expect("stderr piped"));
    let (mut err, mut line) = (String::new(), String::new());
    while let Ok(n @ 1..) = reader.read_line(&mut line) {
        let _ = n;
        on_line(&line);
        err.push_str(&line);
        line.clear();
    }
    let status = child.wait().expect("wait");
    Run { code: status.code().unwrap_or(-1), out: out.join().expect("stdout read"), err }
}

/// `seed`'s argv against `board` from `store` over `repo` at `pin`.
fn seed_args<'a>(board: &'a str, store: &'a str, repo: &'a str, pin: &'a str) -> Vec<&'a str> {
    vec![
        "seed",
        "--board",
        board,
        "--dir",
        store,
        "--repo",
        repo,
        "--pin",
        pin,
        "--documents",
        "12",
        "--versions",
        "4",
        "--drafts",
        "3",
    ]
}

fn board_at(origin: &str) -> Board {
    Board::new(Origin::parse(origin).unwrap(), PlainHttp::new())
}

fn bare(board: &Board, principal: u64) -> Token {
    match board.session_open(SessionBody::Bare { principal }).expect("bare session") {
        Opened::Token(t) => t,
        other => panic!("the bare bind answered {other:?}"),
    }
}

fn guest(board: &Board, frame: &Value) -> Value {
    board.guest(frame).expect("the exchange")
}

/// A document's whole content as a `project`'s `region`: one content span
/// from the first position, past any this suite seeds, which the board
/// clips to what the document arranges.
fn whole_content() -> Value {
    serde_json::json!([{"start": "1.1", "width": "0.16777216"}])
}

fn under(board: &Board, token: &Token, frame: &Value) -> Value {
    match board.op(Some(token), frame).expect("the exchange") {
        Answer::Document(v) => v,
        Answer::Closed => panic!("closed"),
    }
}

fn log_position(board: &Board) -> u64 {
    board.health().expect("health").log_position()
}

/// One item of a delivery: text, or a withheld ispan.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    Text(Vec<u8>),
    Withheld { width: u64, origin: String },
}

/// A `delivery`'s items.
fn items(v: &Value) -> Vec<Item> {
    assert_eq!(v["resp"].as_str(), Some("delivery"), "{v}");
    v["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| {
            if let Some(text) = item["content"].as_str() {
                Item::Text(text.as_bytes().to_vec())
            } else if let Some(h) = item["hex"].as_str() {
                Item::Text(
                    (0..h.len() / 2)
                        .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
                        .collect(),
                )
            } else if let Some(w) = item.get("withheld") {
                Item::Withheld {
                    width: w["width"].as_str().unwrap().parse().unwrap(),
                    origin: w["origin"].as_str().unwrap().to_string(),
                }
            } else {
                panic!("an item of another kind: {item}")
            }
        })
        .collect()
}

/// The bytes of a delivery holding text alone.
fn text_of(v: &Value) -> Vec<u8> {
    items(v)
        .into_iter()
        .flat_map(|i| match i {
            Item::Text(b) => b,
            other => panic!("not text: {other:?}"),
        })
        .collect()
}

/// The content extent `retrieve_doc_v_span_set` answers for `doc`.
fn extent(board: &Board, doc: &str) -> u64 {
    let v = guest(board, &frames::span_set(doc));
    assert_eq!(v["resp"].as_str(), Some("span_set"), "{v}");
    v["set"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["start"].as_str() == Some("1.1"))
        .map(|s| s["width"].as_str().unwrap().strip_prefix("0.").unwrap().parse().unwrap())
        .unwrap_or(0)
}

/// `retrieve_v` over the whole extent of `doc`, token-free.
fn read_guest(board: &Board, doc: &str) -> Value {
    let n = extent(board, doc);
    guest(board, &frames::retrieve_v(doc, 1, n.max(1)))
}

/// `retrieve_v` over the whole extent of `doc` under `token`.
fn read_as(board: &Board, token: &Token, doc: &str) -> Value {
    let n = extent(board, doc);
    under(board, token, &frames::retrieve_v(doc, 1, n.max(1)))
}

/// The `rejected` document's code, where the answer is one.
/// The one entry of a list answer of one — a `read_link`'s or a
/// `doc_metadata`'s — as the read of the one address answers it.
fn sole(v: &Value) -> Value {
    skep_client::board::sole_entry(v).cloned().unwrap_or_else(|| panic!("a list answer of one: {v}"))
}

fn rejected(v: &Value) -> Option<&str> {
    (v["resp"].as_str() == Some("rejected")).then(|| v["code"].as_str()).flatten()
}

/// The cites of `bytes` as the tool finds them: a backticked token on one
/// line whose first word ends in `.md`, alone or with `§` and a section —
/// `(offset inside the ticks, length, path, section)`.
fn cites(bytes: &[u8]) -> Vec<(usize, usize, String, Option<String>)> {
    let text = std::str::from_utf8(bytes).unwrap();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(rel) = text[i..].find('`') {
        let open = i + rel;
        let Some(rel_close) = text[open + 1..].find(['`', '\n']) else { break };
        let close = open + 1 + rel_close;
        i = close + 1;
        if &text[close..=close] == "\n" {
            continue;
        }
        let token = &text[open + 1..close];
        let (path, rest) = token.split_once(' ').map_or((token, ""), |(p, r)| (p, r.trim()));
        if !path.ends_with(".md") || path.len() <= 3 {
            continue;
        }
        let section = if rest.is_empty() {
            None
        } else {
            rest.strip_prefix('§').map(|s| s.trim().to_string())
        };
        if !rest.is_empty() && section.is_none() {
            continue;
        }
        out.push((open + 1, token.len(), path.to_string(), section));
    }
    out
}

/// The manifest's lines whose id ends in `:link:<n>`, in order.
fn manifest_links(path: &str) -> Vec<Value> {
    std::fs::read_to_string(path)
        .expect("the manifest")
        .lines()
        .skip(1)
        .map(|l| serde_json::from_str::<Value>(l).expect("a JSON line"))
        .filter(|v| v["id"].as_str().is_some_and(|id| id.contains(":link:")))
        .collect()
}

fn manifest_item(path: &str, id: &str) -> Value {
    std::fs::read_to_string(path)
        .expect("the manifest")
        .lines()
        .skip(1)
        .map(|l| serde_json::from_str::<Value>(l).expect("a JSON line"))
        .find(|v| v["id"].as_str() == Some(id))
        .unwrap_or_else(|| panic!("no `{id}` in the manifest"))
}

/// `H.1`'s chain of `board`, lowercase hex, as the manifest's name spells it.
fn chain_of(board: &Board) -> String {
    board.board_term().unwrap().unwrap().chain.iter().map(|b| format!("{b:02x}")).collect()
}

/// The manifest's path beside the suite's store under `dir`, as the tool
/// spells it: `store-seed/<chain>.jsonl`.
fn manifest_at(dir: &Path, board: &Board) -> PathBuf {
    dir.join("store-seed").join(format!("{}.jsonl", chain_of(board)))
}

/// The header line the tool writes for the suite's seed ([`seed_args`]) of
/// the board at `board_origin` whose chain is `chain`, over `pin`, byte for
/// byte: the seed's key as one line of compact JSON, its members in sorted
/// order — the bytes a second run is keyed by.
fn expected_header(board_origin: &str, chain: &str, pin: &str) -> String {
    format!(
        "{{\"account\":\"1.0.1\",\"board\":\"{board_origin}\",\"chain\":\"{chain}\",\"cut\":\"cut-v1\",\"documents\":12,\
         \"drafts\":3,\"from\":null,\"kind\":\"seed\",\"pin\":\"{pin}\",\"principal\":1,\"tool\":\"skep-dev seed\",\"versions\":4}}"
    )
}

/// The lines the manifest holds past its header at a run's end, as the
/// run says it: `manifest: … now holds N lines, …`.
fn held_now(run: &Run) -> usize {
    run.err
        .lines()
        .filter(|l| l.starts_with("manifest: "))
        .find_map(|l| l.split(" now holds ").nth(1))
        .and_then(|rest| rest.split(' ').next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("the run says what the manifest holds: {}", run.err))
}

/// The members of a seed's JSON that name what landed — equal across a
/// one-shot run, its idempotent second run and a resumed run.
fn shape(v: &Value) -> Value {
    serde_json::json!({
        "staging": v["staging"], "editions": v["editions"], "links": v["links"], "versions": v["versions"],
        "drafts": v["drafts"], "window": v["window"], "second_account": v["second_account"], "corpus": v["corpus"],
        "account": v["account"], "principal": v["principal"],
    })
}

/// The expected shape of the suite's seed on a fresh board: doc 1 at
/// `1.0.1.0.1`, the staging draft the claimant's second document, the
/// editions its third to fourteenth, the drafts its fifteenth to
/// seventeenth, the second account `1.0.2`.
fn assert_expected_shape(v: &Value, cut: &Cut) {
    assert_eq!(v["tool"], "skep-dev seed");
    assert_eq!(v["account"], "1.0.1");
    assert_eq!(v["principal"], 1);
    assert_eq!(v["staging"]["drafts"], serde_json::json!([nth_document("1.0.1", 2)]));
    assert_eq!(v["editions"]["count"], 12);
    assert_eq!(v["editions"]["first"], nth_document("1.0.1", 3));
    assert_eq!(v["editions"]["last"], nth_document("1.0.1", 14));
    assert_eq!(v["editions"]["members"], 15);
    let planted: usize =
        cut.documents.iter().take(DOCUMENTS).map(|s| cites(&s.document.bytes).len()).sum();
    let outside: usize = cut
        .documents
        .iter()
        .take(DOCUMENTS)
        .map(|s| cites(&s.document.bytes).iter().filter(|c| c.2 == "nowhere.md").count())
        .sum();
    assert!(
        planted > 10 && outside >= 2,
        "the corpus plants cites: {planted} in the set, {outside} outside"
    );
    assert_eq!(
        v["links"]["count"], planted,
        "every cite inside the set lands, duplicates included"
    );
    assert_eq!(v["links"]["type"], CITATION_TYPE);
    assert_eq!(v["links"]["outside"]["rule"], "ghost");
    assert_eq!(v["links"]["outside"]["count"], outside);
    assert_eq!(
        v["links"]["outside"]["ghosts"].as_object().unwrap().len(),
        1,
        "one ghost per distinct outside name"
    );
    assert_eq!(
        v["links"]["first"], format!("{}.0.2.1", nth_document("1.0.1", 3)),
        "the first link is homed in the first edition's link subspace"
    );
    assert_eq!(v["versions"]["count"], 3);
    assert_eq!(v["versions"]["rule"], "every 4th");
    assert_eq!(
        v["versions"]["members"],
        serde_json::json!([
            format!("{}.2", nth_document("1.0.1", 3)),
            format!("{}.2", nth_document("1.0.1", 7)),
            format!("{}.2", nth_document("1.0.1", 11))
        ])
    );
    assert_eq!(v["versions"]["arms"], serde_json::json!(["appended", "removed", "changed"]));
    assert_eq!(
        v["drafts"]["addresses"],
        serde_json::json!([
            nth_document("1.0.1", 15),
            nth_document("1.0.1", 16),
            nth_document("1.0.1", 17)
        ])
    );
    assert_eq!(
        v["window"],
        serde_json::json!({
            "edition": nth_document("1.0.1", 3),
            "member": format!("{}.2", nth_document("1.0.1", 3)),
            "draft": nth_document("1.0.1", 15),
            "width": 240
        })
    );
    assert_eq!(
        v["second_account"],
        serde_json::json!({
            "account": "1.0.2",
            "principal": 2,
            "home": "1.0.2.0.1",
            "draft": nth_document("1.0.2", 2)
        })
    );
    assert_eq!(v["corpus"]["cut"], "cut-v1");
    assert_eq!(v["corpus"]["documents"], 12);
    assert_eq!(
        v["corpus"]["bytes"],
        cut.documents.iter().take(DOCUMENTS).map(|s| s.document.bytes.len() as u64).sum::<u64>()
    );
}

fn parse_json(run: &Run) -> Value {
    assert_eq!(run.code, 0, "{run:?}");
    let lines: Vec<&str> = run.out.lines().collect();
    assert_eq!(lines.len(), 1, "one JSON object on stdout: {}", run.out);
    serde_json::from_str(lines[0]).unwrap_or_else(|e| panic!("{e}: {}", run.out))
}

// ── THE FENCE ──────────────────────────────────────────────────────────────

/// F8's refusals ahead of the seed, then the seed and F1–F5 over it.
#[test]
fn the_seed_lands_every_shape_and_a_guest_reads_them() {
    let dir: TempDir = tempfile::tempdir().unwrap();
    let (repo, pin, cut) = repository(dir.path());
    let sd = spawn(&dir.path().join("board"), true);
    let board_origin = origin(sd.port());
    let board = board_at(&board_origin);
    let store = dir.path().join("store");
    let args = seed_args(&board_origin, s(&store), s(&repo), &pin);

    // F8: an UNCLAIMED board halts before any write, the face naming the act.
    let before = log_position(&board);
    let r = skep_dev(&args);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.err.contains("claim first") && r.err.contains("`skep claim --board"), "{}", r.err);
    assert!(r.out.is_empty(), "a halt carries no data: {}", r.out);
    assert_eq!(log_position(&board), before, "nothing was written");

    claim_board(&board_origin, &store, &dir.path().join("anchors"));

    // F8: a STRANGER's store — a key, no binding — halts before any write.
    let stranger = dir.path().join("stranger");
    FileStore::open(&stranger).generate(Some(Label::new("other").unwrap())).unwrap();
    let before = log_position(&board);
    let mut stranger_args = seed_args(&board_origin, s(&stranger), s(&repo), &pin);
    stranger_args.extend(["--principal", "1"]);
    let r = skep_dev(&stranger_args);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.err.contains("claimed by 1.0.1; no key in this store is bound to it"), "{}", r.err);
    assert_eq!(log_position(&board), before, "nothing was written");

    // THE SEED — its object printed, so a `--no-capture` run shows it whole —
    // against a board whose write permits the suite holds until the seed says
    // its first stall, and holds again once the editions have landed until
    // it says the next: each stall said as it is met and at most once per ten
    // seconds after, naming its write, and the retries counted.
    let before = log_position(&board);
    let mut held: Vec<_> = std::iter::from_fn(|| sd.daemon().try_hold_write_permit()).collect();
    let width = held.len();
    assert!(width > 0, "the suite holds the board's write permits");
    let stall = "the board answered `write_busy` to `";
    let mut stage = 0;
    let r = skep_dev_watching(&args, |line| match stage {
        0 if line.contains(stall) => {
            held.clear();
            stage = 1;
        }
        1 if line.contains("editions: 12 of 12 landed") => {
            // Every permit again, the one a write in progress holds among
            // them once its commit lets it go: the seed's next write meets
            // the pool full.
            while held.len() < width {
                match sd.daemon().try_hold_write_permit() {
                    Some(permit) => held.push(permit),
                    None => std::thread::yield_now(),
                }
            }
            stage = 2;
        }
        2 if line.contains(stall) => {
            held.clear();
            stage = 3;
        }
        _ => {}
    });
    drop(held);
    println!("skep-dev seed answered: {}", r.out.trim_end());
    assert_eq!(stage, 3, "both stalls met and let go: {}", r.err);
    let v = parse_json(&r);
    assert_expected_shape(&v, &cut);
    assert_eq!(v["already_seeded"], false);
    let stalls: Vec<&str> = r.err.lines().filter(|l| l.contains(stall)).collect();
    assert_eq!(stalls.len(), 2, "each stall said as it is met, at most once per ten seconds: {}", r.err);
    assert!(
        stalls[0].starts_with(
            "the board answered `write_busy` to `create_new_document` (envelope id `staging:mint`), "
        ),
        "the first stall names the seed's first write: {}",
        stalls[0]
    );
    let so_far = |line: &str| -> u64 {
        line.split("retries so far: write_busy ")
            .nth(1)
            .and_then(|rest| rest.split(',').next())
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("the run's retries so far: {line}"))
    };
    assert!(
        so_far(stalls[1]) > so_far(stalls[0]),
        "the stall met again later in the run is said again, its count the run's: {stalls:?}"
    );
    assert!(
        v["retries"]["write_busy"].as_u64().is_some_and(|n| n >= so_far(stalls[1])),
        "the retries counted: {v}"
    );
    assert_eq!(v["positions"]["before"], before);
    assert!(v["positions"]["after"].as_u64().unwrap() > before);
    assert!(r.err.contains(&format!("mode CLAIMED-PERMISSIVE at {board_origin} (")), "{}", r.err);
    assert!(
        r.err.contains(&format!("landed since this run read position {before} — its writes and any other writer's; its next open replays them")),
        "the reopen warning, joined to the run's position: {}",
        r.err
    );
    let retried: u64 = ["write_busy", "durability", "board_unavailable"]
        .iter()
        .map(|token| v["retries"][token].as_u64().unwrap())
        .sum();
    assert!(
        r.err.contains(&format!(
            "frames: {} writes sent, {retried} of them retries",
            v["frames"]["writes"]
        )),
        "the frames sent and their retries: {}",
        r.err
    );
    assert_eq!(v["frames"]["writes"].as_u64().map(|n| n > 0), Some(true), "{v}");
    // The session's line names the key whose fingerprint the board testifies
    // every write of the seed by (AUTH-4.48): the claimant's device key.
    let claimant_key = FileStore::open(&store)
        .list()
        .unwrap()
        .into_iter()
        .find(|k| !k.anchor)
        .expect("the claimant's device key")
        .fingerprint;
    assert!(
        r.err.contains(&format!(
            "session: CONTENT scope for principal 1 at account 1.0.1, opened by key {claimant_key} (label notebook)"
        )),
        "the session's line: {}",
        r.err
    );
    assert!(
        r.err.contains(
            "a new seed of this board; each write is recorded there after the board's ack"
        ),
        "the manifest's line: {}",
        r.err
    );
    // Each phase said as it ends — the editions' last progress line among
    // them, though twelve is no hundred.
    let links_line = format!(
        "links: {} in all, {} of them naming files outside the set (ghosts: 1)",
        v["links"]["count"], v["links"]["outside"]["count"]
    );
    let versions_line = format!(
        "versions: 3 in all, the window — 240 positions of {} — in {}.2",
        nth_document("1.0.1", 15),
        nth_document("1.0.1", 3)
    );
    let second_account_line = format!(
        "second account: 1.0.2, principal 2, its home 1.0.2.0.1 and one draft {}",
        nth_document("1.0.2", 2)
    );
    for phase in [
        "editions: 12 of 12 landed",
        links_line.as_str(),
        versions_line.as_str(),
        "drafts: 3 in all",
        second_account_line.as_str(),
    ] {
        assert!(r.err.contains(phase), "the phase's line `{phase}`: {}", r.err);
    }
    let manifest = v["manifest"].as_str().unwrap().to_string();
    assert!(
        manifest.ends_with(&format!(
            "store-seed/{}.jsonl",
            board
                .board_term()
                .unwrap()
                .unwrap()
                .chain
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )),
        "{manifest}"
    );
    let claimant = bare(&board, 1);

    // F1: a guest reads every edition byte-exact — the birth member where
    // the document has a second version, the bare address else.
    let editions: Vec<String> = (0..DOCUMENTS).map(|i| nth_document("1.0.1", i as u64 + 3)).collect();
    let versioned = [0usize, 4, 8];
    for (i, e) in editions.iter().enumerate() {
        let want = &cut.documents[i].document.bytes;
        let addr = if versioned.contains(&i) { format!("{e}.1") } else { e.clone() };
        assert_eq!(extent(&board, &addr) as usize, want.len(), "{addr}");
        assert_eq!(text_of(&read_guest(&board, &addr)), *want, "{addr} byte-exact for a guest");
    }

    // F2: every link resolves at both ends.
    let links = manifest_links(&manifest);
    assert_eq!(links.len(), v["links"]["count"].as_u64().unwrap() as usize);
    let ghost =
        v["links"]["outside"]["ghosts"]["nowhere.md"].as_str().expect("the ghost").to_string();
    assert!(
        ghost.starts_with("1.0.1.0.")
            && ghost.rsplit('.').next().unwrap().parse::<u64>().unwrap() > 1_000_000,
        "a ghost past the account's last mint: {ghost}"
    );
    let section_document = cut
        .documents
        .iter()
        .take(DOCUMENTS)
        .position(|s| {
            s.paragraphs.iter().any(|p| {
                p.file == "_designs/a.md" && p.heading.as_deref() == Some("1.2 The second section")
            })
        })
        .expect("the heading is in the cut");
    let first_of_a = cut
        .documents
        .iter()
        .take(DOCUMENTS)
        .position(|s| s.paragraphs.iter().any(|p| p.file == "_designs/a.md"))
        .unwrap();
    assert_ne!(section_document, first_of_a, "the section's document is not the file's first");
    let (mut sectioned, mut ghosts) = (0, 0);
    for link in &links {
        let a = link["addr"].as_str().unwrap();
        let home = link["home"].as_str().unwrap();
        let to = link["to"].as_str().unwrap();
        let (ordinal, width) =
            (link["from"]["ordinal"].as_u64().unwrap(), link["from"]["width"].as_u64().unwrap());
        let answer = guest(&board, &frames::read_link(&[a]));
        assert_eq!(answer["resp"].as_str(), Some("link_value"), "{answer}");
        let value = sole(&answer);
        let ty = &value["link"]["slots"][2];
        assert_eq!(
            ty,
            &serde_json::json!([{"start": CITATION_TYPE, "width": "0.0.0.0.0.0.0.0.1"}]),
            "the citation type: {value}"
        );
        let follow = guest(&board, &serde_json::json!({"op": "follow_link", "a": a, "slot": 1}));
        let spans = follow["result"]["ok"].as_array().unwrap_or_else(|| panic!("{follow}"));
        assert_eq!(spans.len(), 1, "{follow}");
        assert_eq!(
            spans[0]["start"],
            format!("{home}.0.1.{ordinal}"),
            "the from-end is the cite's own span"
        );
        assert_eq!(
            spans[0]["width"].as_str().unwrap().rsplit('.').next().unwrap(),
            width.to_string()
        );
        let doc_index = editions.iter().position(|e| e == home).unwrap();
        let bytes = &cut.documents[doc_index].document.bytes;
        let token = &bytes[ordinal as usize - 1..(ordinal + width - 1) as usize];
        assert_eq!(
            std::str::from_utf8(token).unwrap(),
            link["cite"].as_str().unwrap().to_string()
                + &link["section"].as_str().map(|s| format!(" §{s}")).unwrap_or_default(),
            "the span is the cite's token"
        );
        if link["cite"] == "nowhere.md" {
            ghosts += 1;
            assert_eq!(to, ghost);
            let meta = sole(&guest(&board, &frames::doc_metadata(&[to])));
            assert_eq!(meta["code"].as_str(), Some("doc_not_registered"), "in its entry's place: {meta}");
            continue;
        }
        if link["cite"] == "a.md" && link["section"] == "1.2" {
            sectioned += 1;
            assert_eq!(
                to, editions[section_document],
                "the sectioned cite lands on the document holding the section"
            );
        }
        let projected =
            guest(&board, &serde_json::json!({"op": "project", "a": a, "slot": 2, "d": to, "region": whole_content()}));
        assert_eq!(projected["resp"].as_str(), Some("span_set"), "{projected}");
        assert!(
            !projected["set"].as_array().unwrap().is_empty(),
            "the to-end projects into the cited edition: {projected}"
        );
    }
    assert!(sectioned >= 1 && ghosts >= 2, "{sectioned} sectioned cites, {ghosts} ghosts");

    // F3: the versions.
    let compare = |a: &str, na: u64, b: &str, nb: u64| -> Vec<(u64, u64, u64)> {
        let v = guest(
            &board,
            &frames::compare(&[frames::region(a, 1, na)], &[frames::region(b, 1, nb)]),
        );
        assert_eq!(v["resp"].as_str(), Some("compare"), "{v}");
        v["pairs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                (
                    p["u1"]["ordinal"].as_str().unwrap().parse().unwrap(),
                    p["u2"]["ordinal"].as_str().unwrap().parse().unwrap(),
                    p["width"].as_str().unwrap().parse().unwrap(),
                )
            })
            .collect()
    };
    // (a) APPENDED, with the window, on the first edition.
    let e = &editions[0];
    let one = &cut.documents[0].document.bytes;
    let n = one.len() as u64;
    let next = &cut.documents[1].paragraphs[0];
    let appended =
        [b"\n\n".as_slice(), &cut.documents[1].document.bytes[next.offset..next.offset + next.len]]
            .concat();
    let m = appended.len() as u64;
    let head = read_guest(&board, e);
    let two = read_guest(&board, &format!("{e}.2"));
    assert_eq!(head, two, "the bare address floats to E.2");
    assert_eq!(extent(&board, e), n + 240 + m);
    let got = items(&two);
    let (mut text, mut withheld) = (Vec::new(), Vec::new());
    for item in got {
        match item {
            Item::Text(b) => text.push(b),
            w => withheld.push(w),
        }
    }
    assert_eq!(
        withheld,
        vec![Item::Withheld { width: 240, origin: nth_document("1.0.1", 15) }],
        "the windowed ispan is withheld from a guest to the width, naming its origin"
    );
    assert_eq!(
        text.concat(),
        [one.as_slice(), &appended].concat(),
        "the edition's own run and the appended paragraph"
    );
    let mine = text_of(&read_as(&board, &claimant, &format!("{e}.2")));
    assert_eq!(
        mine,
        [one.as_slice(), &cut.documents[12].document.bytes[..240], &appended].concat(),
        "the claimant reads the window's bytes"
    );
    assert_eq!(
        compare(&format!("{e}.1"), n, &format!("{e}.2"), n + 240 + m),
        vec![(1, 1, n)],
        "E.1 whole in E.2"
    );
    // (b) REMOVED on the fifth: shorter by one paragraph that holds a cite,
    // and the link in it floats.
    let e = &editions[4];
    let five = &cut.documents[4].document.bytes;
    let n = five.len() as u64;
    let dropped = manifest_item(&manifest, "cut-00005:version:shot");
    assert_eq!(dropped["arm"], "removed");
    let (off, len) = (
        dropped["dropped"]["offset"].as_u64().unwrap() as usize,
        dropped["dropped"]["len"].as_u64().unwrap() as usize,
    );
    assert!(len > 0 && off + len <= five.len());
    let two = text_of(&read_guest(&board, &format!("{e}.2")));
    assert_eq!(
        two,
        [&five[..off], &five[off + len..]].concat(),
        "E.2 is E.1 minus the dropped paragraph"
    );
    assert_eq!(text_of(&read_guest(&board, e)), two, "the bare address floats");
    let in_dropped: Vec<&Value> = links
        .iter()
        .filter(|l| {
            l["home"].as_str() == Some(e)
                && (l["from"]["ordinal"].as_u64().unwrap() as usize - 1) >= off
                && (l["from"]["ordinal"].as_u64().unwrap() as usize - 1) < off + len
        })
        .collect();
    assert!(!in_dropped.is_empty(), "the dropped paragraph holds a cite");
    for l in &in_dropped {
        let projected =
            guest(&board, &serde_json::json!({"op": "project", "a": l["addr"], "slot": 1, "d": e, "region": whole_content()}));
        assert_eq!(projected["resp"].as_str(), Some("span_set"), "{projected}");
        assert!(
            projected["set"].as_array().unwrap().is_empty(),
            "the link's from-end floats: {projected}"
        );
    }
    let kept: Vec<&Value> = links
        .iter()
        .filter(|l| l["home"].as_str() == Some(e) && !in_dropped.contains(&*l))
        .collect();
    for l in kept {
        let projected =
            guest(&board, &serde_json::json!({"op": "project", "a": l["addr"], "slot": 1, "d": e, "region": whole_content()}));
        assert!(
            !projected["set"].as_array().unwrap().is_empty(),
            "a link outside the dropped paragraph stands: {projected}"
        );
    }
    let mut want = Vec::new();
    if off > 0 {
        want.push((1, 1, off as u64));
    }
    if off + len < five.len() {
        want.push(((off + len + 1) as u64, (off + 1) as u64, (five.len() - off - len) as u64));
    }
    assert_eq!(
        compare(&format!("{e}.1"), n, &format!("{e}.2"), two.len() as u64),
        want,
        "the kept runs correspond"
    );
    // (c) CHANGED on the ninth: one sentence replaced between two reference runs.
    let e = &editions[8];
    let nine = &cut.documents[8].document.bytes;
    let n = nine.len() as u64;
    let changed = manifest_item(&manifest, "cut-00009:version:shot");
    assert_eq!(changed["arm"], "changed");
    assert_eq!(changed["with"], CHANGED);
    let (a, len) = (
        changed["replaced"]["offset"].as_u64().unwrap() as usize,
        changed["replaced"]["len"].as_u64().unwrap() as usize,
    );
    assert!(
        a > 0 && len > 0 && a + len < nine.len(),
        "a sentence inside the document: {a}+{len} of {}",
        nine.len()
    );
    assert!(nine[a + len - 1] == b'.', "the replaced stretch ends at a sentence's period");
    let two = text_of(&read_guest(&board, &format!("{e}.2")));
    assert_eq!(
        two,
        [&nine[..a], CHANGED.as_bytes(), &nine[a + len..]].concat(),
        "E.2 is E.1 with the sentence changed"
    );
    assert_eq!(
        compare(&format!("{e}.1"), n, &format!("{e}.2"), two.len() as u64),
        vec![
            (1, 1, a as u64),
            ((a + len + 1) as u64, (a + CHANGED.len() + 1) as u64, (nine.len() - a - len) as u64)
        ]
    );

    // F4: the drafts answer the claimant and are withheld from a guest; the
    // second account's draft is withheld from the claimant too.
    for (j, draft) in [15, 16, 17].map(|k| nth_document("1.0.1", k)).iter().enumerate() {
        let want = &cut.documents[DOCUMENTS + j].document.bytes;
        let mine = under(&board, &claimant, &frames::retrieve_v(draft, 1, want.len() as u64));
        assert_eq!(text_of(&mine), *want, "{draft} for the claimant");
        let theirs = guest(&board, &frames::retrieve_v(draft, 1, want.len() as u64));
        assert_eq!(rejected(&theirs), Some("withheld"), "{theirs}");
        assert_eq!(theirs["site"]["addr"], *draft, "{theirs}");
    }
    let second_draft: &str = &nth_document("1.0.2", 2);
    let want = &cut.documents[DOCUMENTS + DRAFTS].document.bytes;
    let refused = under(&board, &claimant, &frames::retrieve_v(second_draft, 1, want.len() as u64));
    assert_eq!(
        rejected(&refused),
        Some("withheld"),
        "the claimant cannot read the second account's draft: {refused}"
    );
    assert_eq!(refused["site"]["addr"], second_draft);
    let second = bare(&board, 2);
    assert_eq!(
        text_of(&under(&board, &second, &frames::retrieve_v(second_draft, 1, want.len() as u64))),
        *want,
        "its own principal reads it"
    );
    let home = sole(&guest(&board, &frames::doc_metadata(&["1.0.2.0.1"])));
    assert_eq!(
        (home["published"].as_bool(), home["owner"].as_str()),
        (Some(true), Some("1.0.2")),
        "{home}"
    );

    // F8: the agent space holds no document after the run.
    let agent = sole(&guest(&board, &frames::doc_metadata(&[&nth_document("1.0.1.1", 2)])));
    assert_eq!(agent["code"].as_str(), Some("doc_not_registered"), "{agent}");

    // F5: a second run adds nothing and says so — on stderr as it opens the
    // manifest, and in the object.
    let before = log_position(&board);
    let r = skep_dev(&args);
    let again = parse_json(&r);
    assert_eq!(again["already_seeded"], true);
    assert!(
        r.err.contains("records every write of this seed (")
            && r.err.contains("): this run writes nothing"),
        "{}",
        r.err
    );
    assert!(
        r.err.contains("lines, 0 of them recorded by this run")
            && r.err.contains("frames: 0 writes sent, 0 of them retries")
            && r.err.contains(&format!("0 of them landed since this run read position {before}")),
        "the run's figures say it wrote nothing: {}",
        r.err
    );
    assert_eq!(log_position(&board), before, "no write");
    assert_eq!(again["positions"]["before"], before);
    assert_eq!(again["positions"]["after"], before);
    assert_eq!(shape(&again), shape(&v), "the same object");

    // The closing `/chain?at=0` read answered `503 history_busy` — every
    // reconstruction permit held — is a halt saying the board was busy and
    // took nothing, never a wire the tool does not speak; every write
    // recorded, the run after it writes nothing and reads the floor again.
    let held: Vec<_> =
        std::iter::from_fn(|| sd.daemon().try_hold_reconstruction_permit()).collect();
    assert!(!held.is_empty(), "the suite holds the board's reconstruction permits");
    let r = skep_dev(&args);
    drop(held);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.out.is_empty(), "no object on a halt: {}", r.out);
    assert!(
        r.err.contains("/chain?at=0 answered 503 history_busy")
            && r.err.contains("the board was busy reading history")
            && r.err.contains("act: run again: the manifest holds every write"),
        "{}",
        r.err
    );
    assert!(!r.err.contains("not speaking the wire"), "{}", r.err);
    assert_eq!(log_position(&board), before, "no write");
    let r = skep_dev(&args);
    assert_eq!(
        parse_json(&r)["already_seeded"],
        true,
        "the run after it reads the floor: {}",
        r.err
    );

    // Another seed of this board is refused: the manifest's key.
    let mut other = args.clone();
    assert_eq!(other[10], "12");
    other[10] = "11";
    let r = skep_dev(&other);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(
        r.err.contains("records another seed of this board")
            && r.err.contains("documents: 12 recorded, 11 asked"),
        "{}",
        r.err
    );
    assert_eq!(log_position(&board), before, "no write");
}

/// A daemon over `dir`, CLAIMED-PERMISSIVE, accepting signed sessions at its
/// own origin and at each of `also` — a proxy's — as `common::spawn` spawns
/// one at its own alone: the daemon's own start (`skepd::embed`), the port
/// bound first and named in the origin, then the wait for its cell index.
fn spawn_also_at(dir: &Path, also: &[String]) -> Skepd {
    let configured = |port: u16| {
        let mut opts = AuthOptions::default();
        opts.local_trust = true;
        opts.configured = std::iter::once(origin(port))
            .chain(also.iter().cloned())
            .map(|o| skepd::Origin::parse(&o).expect("a canonical origin"))
            .collect();
        opts
    };
    crate::common::seeded::lay(dir);
    let sd = embed(dir, 0, configured, MediaOptions::default(), DEFAULT_WORKERS)
        .unwrap_or_else(|e| panic!("daemon start at {}: {e}", dir.display()));
    sd.wait_for_the_index(Duration::from_secs(60)).unwrap_or_else(|e| panic!("{e}"));
    sd
}

/// A proxy in front of the daemon that pipes every request whole until, while
/// `armed`, one whose body holds `cut_at`: that one it drops unforwarded —
/// the connection closed, the daemon never sees it — and every connection
/// after, until the test disarms it and clears `tripped`. Its listener is
/// bound ahead of the daemon, so the daemon can be configured for its origin.
fn cutting_proxy(
    listener: TcpListener,
    upstream: u16,
    cut_at: &'static str,
    armed: Arc<AtomicBool>,
    tripped: Arc<AtomicBool>,
) {
    std::thread::spawn(move || {
        for client in listener.incoming() {
            let Ok(mut client) = client else { continue };
            if tripped.load(Ordering::SeqCst) {
                let _ = client.shutdown(Shutdown::Both);
                continue;
            }
            let (mut seen, mut buf) = (Vec::new(), [0u8; 8192]);
            let body_at = loop {
                if let Some(head_len) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(head_len + 4);
                }
                match client.read(&mut buf) {
                    Ok(n @ 1..) => seen.extend_from_slice(&buf[..n]),
                    _ => break None,
                }
            };
            let Some(body_at) = body_at else { continue };
            let head = String::from_utf8_lossy(&seen[..body_at]).into_owned();
            let declared: usize = head
                .lines()
                .find_map(|l| {
                    l.split_once(':')
                        .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, n)| n.trim().parse().ok())
                })
                .unwrap_or(0);
            while seen.len() < body_at + declared {
                match client.read(&mut buf) {
                    Ok(n @ 1..) => seen.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            if armed.load(Ordering::SeqCst)
                && String::from_utf8_lossy(&seen[body_at..]).contains(cut_at)
            {
                tripped.store(true, Ordering::SeqCst);
                let _ = client.shutdown(Shutdown::Both);
                continue;
            }
            let Ok(mut server) = TcpStream::connect(("127.0.0.1", upstream)) else { continue };
            if server.write_all(&seen).is_err() {
                continue;
            }
            let _ = server.shutdown(Shutdown::Write);
            let _ = std::io::copy(&mut server, &mut client);
            let _ = client.shutdown(Shutdown::Write);
        }
    });
}

/// F5: a run cut short at its fifth document — the connection dropped at
/// the first write naming it — stops with transport's exit, its manifest
/// holding the four documents landed; the next run resumes at the fifth and
/// lands what a one-shot run lands, and a third adds nothing. Between the
/// first two, the manifest is given the torn last line a stop inside its own
/// write leaves — a kill mid-record, a write cut short at a full volume —
/// which the resume cuts away before its first record, so the third run
/// reads every line whole. The board is claimed and seeded THROUGH the
/// proxy, whose origin the daemon is configured for and the store's binding
/// names.
#[test]
fn a_run_cut_short_resumes_and_lands_what_a_one_shot_run_lands() {
    let dir: TempDir = tempfile::tempdir().unwrap();
    let (repo, pin, cut) = repository(dir.path());
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("the proxy's port");
    let proxied = origin(listener.local_addr().unwrap().port());
    let sd = spawn_also_at(&dir.path().join("board"), std::slice::from_ref(&proxied));
    let armed = Arc::new(AtomicBool::new(true));
    let tripped = Arc::new(AtomicBool::new(false));
    cutting_proxy(
        listener,
        sd.port(),
        "\"id\":\"cut-00005:draft\"",
        Arc::clone(&armed),
        Arc::clone(&tripped),
    );
    let board = board_at(&origin(sd.port()));
    let store = dir.path().join("store");
    claim_board(&proxied, &store, &dir.path().join("anchors"));

    let args = seed_args(&proxied, s(&store), s(&repo), &pin);
    let r = skep_dev(&args);
    assert_eq!(r.code, 4, "transport's exit when the connection is dropped: {r:?}");
    assert!(r.out.is_empty(), "no JSON on a failed run: {}", r.out);
    assert!(r.err.contains("a new seed of this board"), "the manifest's line: {}", r.err);
    assert!(
        r.err.contains("\n  act: ") && r.err.contains("read back what"),
        "the transport halt's act: the write may stand, read it back: {}",
        r.err
    );
    // The write the dropped connection carried, named ahead of the halt —
    // the envelope id the resume's line names again.
    assert!(
        r.err.contains(
            "the run stopped with the write `cut-00005:draft` in flight — sent, its answer never read — so it may stand on the board \
             unrecorded, and the next run makes it again"
        ),
        "the write in flight named: {}",
        r.err
    );
    let chain: String =
        board.board_term().unwrap().unwrap().chain.iter().map(|b| format!("{b:02x}")).collect();
    let manifest = dir.path().join("store-seed").join(format!("{chain}.jsonl"));
    let text = std::fs::read_to_string(&manifest).expect("the manifest holds what landed");
    let ids: Vec<String> = text
        .lines()
        .skip(1)
        .map(|l| serde_json::from_str::<Value>(l).unwrap()["id"].as_str().unwrap().to_string())
        .collect();
    assert!(
        ids.contains(&"cut-00004:shot".to_string())
            && !ids.iter().any(|id| id.starts_with("cut-00005")),
        "four documents landed and recorded: {ids:?}"
    );
    assert_eq!(
        ids.len(),
        1 + 4 * 3,
        "the staging draft and four documents' three writes each: {ids:?}"
    );
    // The torn last line a stop inside the manifest's own write leaves.
    std::fs::OpenOptions::new()
        .append(true)
        .open(&manifest)
        .and_then(|mut file| file.write_all(b"{\"id\":\"cut-00005:dr"))
        .expect("a torn last line appended");

    armed.store(false, Ordering::SeqCst);
    tripped.store(false, Ordering::SeqCst);
    let r = skep_dev(&args);
    let v = parse_json(&r);
    assert_eq!(v["already_seeded"], false);
    let text = std::fs::read_to_string(&manifest).expect("the manifest");
    assert!(text.ends_with('\n'), "the manifest ends on a whole line");
    let unread: Vec<&str> =
        text.lines().filter(|l| serde_json::from_str::<Value>(l).is_err()).collect();
    assert!(unread.is_empty(), "the torn line cut away, never written onto: {unread:?}");
    assert_eq!(
        text.matches("\"id\":\"cut-00005:draft\"").count(),
        1,
        "the resumed write recorded on a line of its own"
    );
    assert_expected_shape(&v, &cut);
    assert!(r.err.contains("mode CLAIMED-PERMISSIVE"), "{}", r.err);
    // The resume says what it resumes after, and the one write it cannot see:
    // the one the stopped run had in flight, made again under a new session.
    assert!(
        r.err.contains("holds 13 lines of this seed: the run resumes after them")
            && r.err.contains("it is made again here, and a mint or a shot then lands twice"),
        "the manifest's line at a resume: {}",
        r.err
    );
    assert_eq!(
        r.err.matches("resuming at `").count(),
        1,
        "the first write the manifest does not hold, named once: {}",
        r.err
    );
    assert!(
        r.err.contains(
            "resuming at `cut-00005:draft`, the first write of this seed the manifest does not hold"
        ),
        "the resume names the write the stopped run had in flight: {}",
        r.err
    );
    for i in 0..DOCUMENTS {
        let want = &cut.documents[i].document.bytes;
        let e = format!("{}.1", nth_document("1.0.1", i as u64 + 3));
        assert_eq!(text_of(&read_guest(&board, &e)), *want, "{e} byte-exact after the resume");
    }
    let before = log_position(&board);
    let r = skep_dev(&args);
    let again = parse_json(&r);
    assert_eq!(again["already_seeded"], true);
    assert!(r.err.contains("records every write of this seed"), "{}", r.err);
    assert_eq!(log_position(&board), before);
    assert_eq!(shape(&again), shape(&v));
}

/// A MANIFEST WRITE REFUSED SHOWS ITS LINES, AND THE RUN AFTER IT RESUMES
/// EXACT (`Manifest::record`): under a file-size limit of nothing the
/// manifest's own write is refused — as at a volume with no room left —
/// after the board acked the write it records, and the run halts naming
/// the manifest and showing the lines it would have appended, whole: the
/// header and the staging draft's mint. Added by hand, as the halt's act
/// says, they let the next run resume after them and land exactly what a
/// one-shot run lands. (A limit of nothing, since macOS checks the limit
/// against a freshly opened append descriptor's own offset; the torn line a
/// write cut partway leaves is the cut-short run's cell.)
#[cfg(unix)]
#[test]
fn a_manifest_write_refused_shows_its_lines_and_the_run_after_resumes_exact() {
    let dir: TempDir = tempfile::tempdir().unwrap();
    let (repo, pin, cut) = repository(dir.path());
    let sd = spawn(&dir.path().join("board"), true);
    let board_origin = origin(sd.port());
    let board = board_at(&board_origin);
    let store = dir.path().join("store");
    claim_board(&board_origin, &store, &dir.path().join("anchors"));
    let args = seed_args(&board_origin, s(&store), s(&repo), &pin);
    let out = under_a_file_size_limit(env!("CARGO_BIN_EXE_skep-dev"), &args, 0)
        .output()
        .expect("the seed under a file-size limit");
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(3), "{err}");
    assert!(out.stdout.is_empty(), "no object on a halt");
    assert!(
        err.contains("could not be written")
            && err.contains("the write `staging:mint` LANDED on the board and is not recorded")
            && err.contains("the lines this run would have appended:")
            && err.contains("the run cuts any partial last line away"),
        "{err}"
    );
    let shown: Vec<&str> =
        err.lines().filter_map(|l| l.strip_prefix("    ")).filter(|l| l.starts_with('{')).collect();
    let parsed: Vec<Value> =
        shown.iter().map(|l| serde_json::from_str(l).expect("a line shown whole")).collect();
    let named: Vec<(Option<&str>, Option<&str>)> =
        parsed.iter().map(|v| (v["kind"].as_str(), v["id"].as_str())).collect();
    assert_eq!(
        named,
        [(Some("seed"), None), (None, Some("staging:mint"))],
        "the header and the write's own line, shown whole: {err}"
    );
    // The act's exact path: the lines shown, in place of any partial last
    // line.
    let chain: String =
        board.board_term().unwrap().unwrap().chain.iter().map(|b| format!("{b:02x}")).collect();
    let manifest = dir.path().join("store-seed").join(format!("{chain}.jsonl"));
    let text = std::fs::read_to_string(&manifest).unwrap_or_default();
    let mut whole = text[..text.rfind('\n').map_or(0, |i| i + 1)].to_string();
    for line in &shown {
        whole.push_str(line);
        whole.push('\n');
    }
    std::fs::write(&manifest, whole).unwrap();
    let r = skep_dev(&args);
    let v = parse_json(&r);
    assert_eq!(v["already_seeded"], false);
    assert_expected_shape(&v, &cut);
    assert!(r.err.contains("the run resumes after them"), "{}", r.err);
}

/// A BOARD HOLDING A DOCUMENT PAST DOC 1 AND NO MANIFEST LINE IS REFUSED
/// (the record's §5.1 arm (c), the probe of the board alone): the claimant's
/// account already holds its second document — published here, so a guest
/// reads its state — and no manifest stands beside the store. The run does
/// not guess what another hand landed: it reads the account's second
/// document, finds it registered and halts by the probe's own words, naming
/// the document and the manifest, with nothing written to the board and no
/// manifest made. The probe reads the document where the board's counter
/// puts an account's second one, past the reserved block of well-known
/// slots: aimed at a number of that block it would read an empty slot on
/// this board and a fresh one alike, pass, and seed over what stands here.
#[test]
fn a_board_holding_a_document_past_doc_1_and_no_manifest_is_refused_by_the_probe() {
    let dir: TempDir = tempfile::tempdir().unwrap();
    let (repo, pin, _cut) = repository(dir.path());
    let sd = spawn(&dir.path().join("board"), true);
    let board_origin = origin(sd.port());
    let board = board_at(&board_origin);
    let store = dir.path().join("store");
    let fp = claim_board(&board_origin, &store, &dir.path().join("anchors"));
    // Another hand's write: the claimant's second document, born published.
    let second = nth_document("1.0.1", 2);
    assert_eq!(
        mint_published_as_the_claimant(&board, &store, &fp),
        second,
        "the account's second document"
    );
    let manifest = manifest_at(dir.path(), &board);
    let args = seed_args(&board_origin, s(&store), s(&repo), &pin);
    let before = log_position(&board);
    let r = skep_dev(&args);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.out.is_empty(), "a halt carries no data: {}", r.out);
    assert!(
        r.err.contains("this board holds documents past doc 1, and no manifest records a seed"),
        "{}",
        r.err
    );
    assert!(
        r.err.contains(&format!("{second} is registered")) && r.err.contains("does not exist"),
        "the halt names the document it read and the manifest it did not find: {}",
        r.err
    );
    assert_eq!(log_position(&board), before, "the refused burst wrote to the board");
    assert!(!manifest.exists(), "the refused burst made a manifest");
    let third = sole(&guest(&board, &frames::doc_metadata(&[&nth_document("1.0.1", 3)])));
    assert_eq!(third["code"].as_str(), Some("doc_not_registered"), "the run minted nothing: {third}");
}

/// …AND SO IS A BOARD HOLDING A SEED'S OWN FIRST WRITE: the run before,
/// refused its manifest's own write, left the board holding the staging
/// draft — the account's second document, PRIVATE — and no line recording
/// it. A run that meets that board with a manifest holding no complete
/// line, or with none at all, reads the same document and goes no further:
/// it ends without an object, with nothing written to the board and the
/// manifest left as it stood. A private document answers the probe's
/// token-free read `withheld`, so this run ends on the board's refusal of
/// that read where the published document above ends on the probe's halt.
#[cfg(unix)]
#[test]
fn a_board_holding_a_seeds_first_write_and_no_manifest_line_is_seeded_no_further() {
    let dir: TempDir = tempfile::tempdir().unwrap();
    let (repo, pin, _cut) = repository(dir.path());
    let sd = spawn(&dir.path().join("board"), true);
    let board_origin = origin(sd.port());
    let board = board_at(&board_origin);
    let store = dir.path().join("store");
    claim_board(&board_origin, &store, &dir.path().join("anchors"));
    let args = seed_args(&board_origin, s(&store), s(&repo), &pin);
    // The run stopped inside its first write: the staging draft landed on
    // the board, and the manifest records nothing.
    let out = under_a_file_size_limit(env!("CARGO_BIN_EXE_skep-dev"), &args, 0)
        .output()
        .expect("the seed under a file-size limit");
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(3), "{err}");
    assert!(
        err.contains("the write `staging:mint` LANDED on the board and is not recorded"),
        "{err}"
    );
    let second = nth_document("1.0.1", 2);
    let landed = sole(&guest(&board, &frames::doc_metadata(&[&second])));
    assert_eq!(
        landed["code"].as_str(),
        Some("withheld"),
        "the staging draft stands at the account's second document, private: {landed}"
    );
    let manifest = manifest_at(dir.path(), &board);
    for state in ["as the stopped run left it", "holding a torn header", "removed"] {
        match state {
            "holding a torn header" => {
                let header = expected_header(&board_origin, &chain_of(&board), &pin);
                std::fs::write(&manifest, &header.as_bytes()[..header.len() / 2]).unwrap();
            }
            "removed" if manifest.exists() => std::fs::remove_file(&manifest).unwrap(),
            _ => {}
        }
        let found = manifest.exists().then(|| std::fs::read(&manifest).unwrap());
        let before = log_position(&board);
        let r = skep_dev(&args);
        assert_ne!(r.code, 0, "{state}: the run went on over a board it did not seed: {r:?}");
        assert!(r.out.is_empty(), "{state}: a run that stops carries no data: {}", r.out);
        assert!(
            r.err.contains("doc_metadata"),
            "{state}: the run ends at its one read of the board: {}",
            r.err
        );
        assert_eq!(log_position(&board), before, "{state}: the stopped run wrote to the board");
        assert_eq!(
            manifest.exists().then(|| std::fs::read(&manifest).unwrap()),
            found,
            "{state}: the stopped run left the manifest as it stood"
        );
    }
    let third = sole(&guest(&board, &frames::doc_metadata(&[&nth_document("1.0.1", 3)])));
    assert_eq!(third["code"].as_str(), Some("doc_not_registered"), "no run minted past the draft: {third}");
}

/// AN EMPTY MANIFEST FILE AND ONE HOLDING A TORN HEADER ALONE are each a
/// new seed's (`Manifest::open`): what a run killed inside its first write
/// leaves — nothing, or the header's first bytes with no newline — holds
/// no complete line, so on a fresh board the run says a new seed, its first
/// record cuts the torn bytes away and writes from the first byte
/// (`Manifest::record`), and the manifest after it is byte for byte a run
/// with no file's: the header and the staging draft's mint as its first
/// two lines, the first document's insert the third, each line the compact
/// JSON of one value ending in a newline, one per write recorded.
#[test]
fn an_empty_manifest_and_a_torn_header_are_written_from_the_first_byte() {
    for torn in [false, true] {
        let dir: TempDir = tempfile::tempdir().unwrap();
        let (repo, pin, cut) = repository(dir.path());
        let sd = spawn(&dir.path().join("board"), true);
        let board_origin = origin(sd.port());
        let board = board_at(&board_origin);
        let store = dir.path().join("store");
        claim_board(&board_origin, &store, &dir.path().join("anchors"));
        let manifest = manifest_at(dir.path(), &board);
        let header = expected_header(&board_origin, &chain_of(&board), &pin);
        let staged: &[u8] = if torn { &header.as_bytes()[..header.len() / 2] } else { b"" };
        std::fs::create_dir_all(manifest.parent().unwrap()).unwrap();
        std::fs::write(&manifest, staged).unwrap();
        let args = seed_args(&board_origin, s(&store), s(&repo), &pin);
        let r = skep_dev(&args);
        let v = parse_json(&r);
        assert_eq!(v["already_seeded"], false, "torn {torn}");
        assert!(
            r.err.contains("a new seed of this board"),
            "torn {torn}: a file holding no complete line is a new seed's: {}",
            r.err
        );
        assert_expected_shape(&v, &cut);
        let text = std::fs::read_to_string(&manifest).unwrap();
        let first_item = format!("{{\"addr\":\"{}\",\"id\":\"staging:mint\"}}", nth_document("1.0.1", 2));
        let second_item = format!(
            "{{\"at\":1,\"id\":\"cut-00001:draft\",\"len\":{}}}",
            cut.documents[0].document.bytes.len()
        );
        assert!(
            text.starts_with(&format!("{header}\n{first_item}\n{second_item}\n")),
            "torn {torn}: the header and the first items from the first byte, the torn bytes cut away:\n{}",
            &text[..text.len().min(700)]
        );
        assert!(text.ends_with('\n'), "torn {torn}: the manifest ends on a whole line");
        for line in text.lines() {
            let value: Value =
                serde_json::from_str(line).unwrap_or_else(|e| panic!("torn {torn}: `{line}`: {e}"));
            assert_eq!(
                line,
                value.to_string(),
                "torn {torn}: each line is the compact JSON of one value"
            );
        }
        assert_eq!(
            text.lines().count(),
            1 + held_now(&r),
            "torn {torn}: the header and one line per write recorded: {}",
            r.err
        );
    }
}

/// A FAILED WRITE's PARTIAL BYTES ARE CUT BACK AT THE NEXT RECORD
/// (`Manifest::record`): a manifest ending in the first bytes of a line —
/// what a write refused part-way, or a kill between the write and its
/// sync, leaves — is read to its whole lines, the partial line no line
/// (`Manifest::open`), and the next run's first record cuts those bytes
/// off before it appends, so the line it records stands whole where the
/// partial one stood and the bytes before it are unchanged: the manifest
/// is byte for byte the one-shot run's again, and the run after it reads
/// every line whole and writes nothing. The line cut is the seed's last
/// record, the second account's, whose every write stands recorded — so
/// the resume records it again and sends the board nothing.
#[test]
fn a_failed_writes_partial_bytes_are_cut_back_at_the_next_record() {
    let dir: TempDir = tempfile::tempdir().unwrap();
    let (repo, pin, cut) = repository(dir.path());
    let sd = spawn(&dir.path().join("board"), true);
    let board_origin = origin(sd.port());
    let board = board_at(&board_origin);
    let store = dir.path().join("store");
    claim_board(&board_origin, &store, &dir.path().join("anchors"));
    let args = seed_args(&board_origin, s(&store), s(&repo), &pin);
    let r = skep_dev(&args);
    let v = parse_json(&r);
    assert_expected_shape(&v, &cut);
    let manifest = manifest_at(dir.path(), &board);
    let whole = std::fs::read(&manifest).unwrap();
    let held = held_now(&r);
    assert_eq!(
        whole.iter().filter(|&&b| b == b'\n').count(),
        1 + held,
        "the header and one line per write recorded, each ending in a newline"
    );
    // The last line, the seed's last record, cut to its first bytes: what
    // a write of it refused part-way leaves.
    let last_at = whole[..whole.len() - 1].iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    let last = std::str::from_utf8(&whole[last_at..]).unwrap();
    assert!(
        last.contains("\"id\":\"account\""),
        "the last line is the second account's step: {last}"
    );
    let partial = &whole[..last_at + last.len() / 2];
    std::fs::write(&manifest, partial).unwrap();
    let before = log_position(&board);
    let r = skep_dev(&args);
    let again = parse_json(&r);
    assert_eq!(again["already_seeded"], false, "the last record made again: {}", r.err);
    assert!(
        r.err.contains(&format!(
            "holds {} lines of this seed: the run resumes after them",
            held - 1
        )),
        "the partial line is no line: {}",
        r.err
    );
    assert!(
        !r.err.contains("resuming at `"),
        "every write stands recorded, so the board is sent nothing: {}",
        r.err
    );
    assert_eq!(log_position(&board), before, "no write");
    assert_eq!(shape(&again), shape(&v), "the same object");
    assert_eq!(
        std::fs::read(&manifest).unwrap(),
        whole,
        "the partial bytes cut back and the line recorded whole where they stood: the manifest is the one-shot run's, byte for byte"
    );
    let r = skep_dev(&args);
    assert_eq!(parse_json(&r)["already_seeded"], true);
    assert!(
        r.err.contains(&format!(
            "records every write of this seed ({held} lines): this run writes nothing"
        )),
        "the run after reads every line whole: {}",
        r.err
    );
}

/// A WRITE ANSWERED `poisoned` IS NAMED IN FLIGHT (`Unsettled::Poisoned`;
/// wire.md §Rejection codes): the daemon's durability barrier and the
/// truncation that would repair it both armed to fail, the seed's first
/// write halts the kernel and is answered `poisoned` — exit 3, its act the
/// restart with room before it — and the run names that write as in flight,
/// its frames the restart may land: never "no frame of it in flight", which
/// would read the resume that makes it again as a clean one.
#[test]
fn a_write_answered_poisoned_is_named_in_flight() {
    use skepd::Step;
    use std::io::ErrorKind;

    let dir: TempDir = tempfile::tempdir().unwrap();
    let (repo, pin, _) = repository(dir.path());
    let sd = spawn(&dir.path().join("board"), true);
    let board_origin = origin(sd.port());
    let store = dir.path().join("store");
    claim_board(&board_origin, &store, &dir.path().join("anchors"));
    sd.daemon().fail_the_next_checkpoint_step(Step::JournalBarrier, ErrorKind::StorageFull);
    sd.daemon().fail_the_next_checkpoint_step(Step::JournalRepair, ErrorKind::StorageFull);
    let r = skep_dev(&seed_args(&board_origin, s(&store), s(&repo), &pin));
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.out.is_empty(), "no object on a refusal: {}", r.out);
    assert!(
        r.err.contains(
            "the run stopped with the write `staging:mint` in flight — sent and answered `poisoned`, whose frames the board's \
             restart may land"
        ),
        "{}",
        r.err
    );
    assert!(
        r.err.contains(
            "the board has halted its writes: poisoned (op create_new_document)\n  act: the board refuses every write until its daemon restarts"
        ),
        "{}",
        r.err
    );
    // The run after it meets the halt at its own check, before any write,
    // and its act puts the room ahead of the restart: a daemon restarted at
    // a full volume does not open.
    let r = skep_dev(&seed_args(&board_origin, s(&store), s(&repo), &pin));
    assert_eq!(r.code, 3, "{r:?}");
    assert!(
        r.err.contains("this board has stopped accepting writes")
            && r.err.contains("where it names a full volume, make room first — a daemon restarted at a full volume does not open"),
        "{}",
        r.err
    );
}

/// The dev binary's grammar through argv: `--help` is DATA naming the verb,
/// an unknown verb is exit 2 with the help beneath, a count that is no count
/// is exit 2 before any socket, and a repository that is no directory is
/// exit 2 before the board is dialed.
#[test]
fn help_is_data_and_a_refused_command_line_is_exit_2_before_any_socket() {
    let r = skep_dev(&["--help"]);
    assert_eq!(r.code, 0, "{r:?}");
    assert!(
        r.err.is_empty()
            && r.out.starts_with("usage: skep-dev <command> [flags]\n")
            && r.out.contains("\n  seed "),
        "{r:?}"
    );
    let r = skep_dev(&["frob"]);
    assert_eq!(r.code, 2);
    assert!(
        r.err
            .starts_with("skep-dev: unknown command `frob`\n\nusage: skep-dev <command> [flags]\n"),
        "{}",
        r.err
    );
    assert!(r.out.is_empty());
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let r = skep_dev(&[
        "seed",
        "--board",
        "http://127.0.0.1:1",
        "--dir",
        s(&store),
        "--repo",
        "/",
        "--documents",
        "0",
    ]);
    assert_eq!(r.code, 2, "{r:?}");
    assert!(r.err.contains("--documents: '0' is not a count of at least one"), "{}", r.err);
    let r = skep_dev(&[
        "seed",
        "--board",
        "http://127.0.0.1:1",
        "--dir",
        s(&store),
        "--repo",
        "/no/such/repository",
    ]);
    assert_eq!(r.code, 2, "{r:?}");
    assert!(r.err.contains("is not a directory"), "{}", r.err);
    let r = skep_dev(&["seed", "--repo", "/"]);
    assert_eq!(r.code, 2, "{r:?}");
    assert!(r.err.contains("--board (or SKEP_BOARD) is required"), "{}", r.err);
    let r = skep_dev(&["seed", "--board", "http://127.0.0.1:1", "--repo", "/"]);
    assert_eq!(r.code, 2, "{r:?}");
    assert!(
        r.err.contains("--dir (or SKEP_KEYSTORE) is required"),
        "no HOME, no default store: {}",
        r.err
    );
    // A directory that is no repository, or a pin it does not hold: a halt,
    // ahead of any socket — the board above answers nobody.
    let r = skep_dev(&[
        "seed",
        "--board",
        "http://127.0.0.1:1",
        "--dir",
        s(&store),
        "--repo",
        s(dir.path()),
        "--pin",
        "abcdef0",
    ]);
    assert_eq!(r.code, 3, "{r:?}");
    assert!(r.err.contains("the corpus cannot be read at abcdef0"), "{}", r.err);
}

/// THE SEED's INSERT FRAME IS THE BUDGETS': `src/dev/board.rs`'s
/// `INSERT_CHUNK` is the search budgets' own (`skep-search`'s
/// `tests/it/budgets/board.rs`), read off both sources — a frame size
/// moved in one and not the other fails here, the two harnesses then
/// sending the daemon frames of two sizes for one corpus.
#[test]
fn the_seeds_insert_frame_is_the_budgets() {
    let definition = |path: &str| -> String {
        let at = Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
        let text = std::fs::read_to_string(&at).unwrap_or_else(|e| panic!("{}: {e}", at.display()));
        text.lines()
            .find(|l| l.starts_with("pub const INSERT_CHUNK"))
            .unwrap_or_else(|| panic!("{} defines INSERT_CHUNK", at.display()))
            .to_string()
    };
    assert_eq!(
        definition("src/dev/board.rs"),
        definition("../skep-search/tests/it/budgets/board.rs")
    );
}
