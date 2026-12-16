//! `skep/RUNBOOK.md` is tested where it quotes the binary: the lines of the
//! open's report it lists are read at test RUNTIME from the repo root — a
//! changed sentence needs no rebuild — and judged against the words and the
//! class word the binary writes, which the child-process suite (`open.rs`)
//! pins on the stream itself. This pins that the runbook quotes them as
//! written, in the form `wire_doc.rs` pins the wire document.
//!
//! The setup a kept notebook runs under is pinned the same way, read at
//! runtime: §3 step 2's command and the blob store it keeps on the data
//! directory's volume, §7's synced-folder sentence, and §9's two service
//! units and its Windows question. The units are WORDS here — no test
//! loads one. So are the figures the binary's constants supply, read
//! through those constants, §3 step 2's variables, read off the binary's
//! own help, §2's line for the journal damage a history read meets and step
//! 5's endings of an attest cut, §1's line for a write refused for a cause
//! but room, its floor's line for a free space unread, its lines for a
//! deposit's file unread and step 3's line for a pass that failed, and §1
//! step 8's standing clauses. Every loopback
//! origin §3 and §9 dial is held to the daemon's default port, read through
//! its constant.
//!
//! The file is held to its form too, each check reading its text at test
//! runtime: its headings, in order; a bound on its size; no prose sentence
//! past thirty words, a code span counted as one; and every citation of one
//! of its sections and steps, across the workspace and in the file itself,
//! naming a section, a step and an item it has.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use skep_util::notice::Class;
use skepd::DEFAULT_PORT;

fn runbook_md() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../RUNBOOK.md");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

/// The text between `from` and the first of `until` after it, searched from
/// the first occurrence of `after` (`""` is the top) — the lines KEPT, since
/// a claim here is on the line a quoted sentence stands on, where
/// `wire_doc.rs`'s `prose` collapses them.
fn passage(after: &str, from: &str, until: &[&str]) -> String {
    let text = runbook_md();
    let base = text.find(after).unwrap_or_else(|| panic!("RUNBOOK.md no longer carries {after:?}"));
    let text = &text[base..];
    let start = text.find(from).unwrap_or_else(|| panic!("RUNBOOK.md no longer carries {from:?}"));
    let rest = &text[start + from.len()..];
    let end = until.iter().filter_map(|u| rest.find(u)).min().unwrap_or(rest.len());
    rest[..end].to_string()
}

/// The body of the first fenced block in `text`, its fences' lines dropped,
/// and the text after its closing fence.
fn fenced(text: &str) -> (&str, &str) {
    let open = text.find("```").unwrap_or_else(|| panic!("no fenced block in:\n{text}"));
    let body = &text[open..];
    let body = &body[body.find('\n').expect("the opening fence's line ends") + 1..];
    let close = body.find("```").unwrap_or_else(|| panic!("an unclosed fence in:\n{text}"));
    (&body[..close], &body[close + 3..])
}

/// `text` with every whitespace run collapsed, so a re-wrap of a paragraph
/// moves no pin — `wire_doc.rs`'s `prose`, for a passage already cut.
fn collapsed(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The port of every `127.0.0.1:` origin or address in `text`, in order.
///
/// Each is the digits that follow the colon. `readme_doc.rs` reads the
/// README's recipe through it too.
pub(crate) fn loopback_ports(text: &str) -> Vec<String> {
    text.match_indices("127.0.0.1:")
        .map(|(at, m)| text[at + m.len()..].chars().take_while(char::is_ascii_digit).collect())
        .collect()
}

/// §9 RUNNING IT AS A SERVICE, the subsection headed `heading`: from it to
/// the next subsection or section.
fn service(heading: &str) -> String {
    passage("\n## 9. Running it as a service", heading, &["\n### ", "\n## "])
}

/// §3 START, STEP 3's LIST — THE OPEN's LINES AS THE BINARY WRITES THEM:
/// the list carries the tail cut's line, `open: journal tail cut (`, after
/// the stray `checkpoint.tmp`'s and before the media limits', where the open
/// says it, with the inventory's `journal.tail_cut` beside it, and its second
/// arm — a tail holding intact frames, under `failure:` — after it; the
/// beginning's line, after the recovery's landing it qualifies; the open's
/// two warnings, the skipped base's and the runs passed over below the start
/// point after it, under `warning (at open):`; the blob store's line for the
/// leftover files its open could not remove, in the words `server.rs`'s
/// `LeftoversLine` writes, under `failure:`, after the blob logs' lines and
/// before the media limits'; and each line the binary classes that the list
/// once quoted bare — the stray `checkpoint.tmp`'s and the media limits'
/// under `open:`, the first head's and the cell index's landing under
/// `landing:`, the pruner's refused thread under `failure:` — opens with the
/// class word the door spells, read off the door's own type, so a word
/// spelled another way here fails.
#[test]
fn runbook_lists_the_tail_cut_and_classes_the_opens_lines() {
    let list = passage(
        "\n## 3. Start",
        "the daemon writes them:",
        &["\n4. **Read the one line on stdout**"],
    );
    let at = |phrase: &str| {
        list.find(phrase).unwrap_or_else(|| panic!("step 3's list quotes {phrase:?}:\n{list}"))
    };
    assert!(
        at("checkpoint.tmp found (") < at("open: journal tail cut ("),
        "the tail cut's line follows the stray `checkpoint.tmp`'s"
    );
    assert!(
        at("open: journal tail cut (") < at("media limits:"),
        "the tail cut's line precedes the media limits'"
    );
    assert!(
        list.contains("`journal.tail_cut`"),
        "the tail cut's item names the inventory's figure"
    );
    let classed = |phrase: &str, class: Class| {
        let line = list
            .lines()
            .find(|l| l.contains(phrase))
            .unwrap_or_else(|| panic!("step 3's list quotes {phrase:?}:\n{list}"));
        assert!(
            line.trim_start().starts_with(&format!("{class}: ")),
            "the quoted line opens with `{class}: `, the class the binary writes it under: {line:?}"
        );
    };
    classed("checkpoint.tmp found (", Class::Open);
    classed("journal tail cut (", Class::Open);
    // The three checkpoint settings in force, after the directory's line
    // and before the recovery's landing, where the open says them — the
    // words the unit suite pins at the default settings (`server/tests.rs`).
    classed("checkpoint settings: a checkpoint every {n} commits", Class::Open);
    assert!(
        at("open: data-dir {path}") < at("checkpoint settings: a checkpoint every {n} commits")
            && at("checkpoint settings: a checkpoint every {n} commits")
                < at("open: recovered from "),
        "the settings' line follows the directory's and precedes the recovery's landing"
    );
    assert!(
        list.contains(
            "open: checkpoint settings: a checkpoint every {n} commits (--checkpoint-every), {k} \
             retained (--retain-checkpoints), the journal reclaimed below the oldest retained \
             checkpoint (--reclaim-journal below-oldest-checkpoint); read at this start alone, \
             each the default where neither its flag nor its variable was given"
        ) && collapsed(&list)
            .contains("`the journal kept whole, never reclaimed (--reclaim-journal never)`"),
        "step 3 quotes the settings' line and its other arm:\n{list}"
    );
    // …and the tail cut's second arm, quoted after the first: a cut that
    // may have taken an acknowledged write is the failure it is.
    classed("of its frames intact on disk", Class::Failure);
    assert!(
        at("open: journal tail cut (") < at("of its frames intact on disk"),
        "the tail cut's two arms, the report's own first"
    );
    // The open's warnings, each under the class the binary writes it with:
    // a skipped base, then the corrupt runs passed over below the start point.
    {
        use skep_util::notice::Moment;
        classed("and was SKIPPED —", Class::Warning(Moment::AtOpen));
        classed("and was PASSED OVER —", Class::Warning(Moment::AtOpen));
    }
    assert!(
        at("and was SKIPPED —") < at("and was PASSED OVER —"),
        "the runs passed over follow the skipped bases, as the open says them"
    );
    // The beginning, quoted with the recovery's landing it follows.
    classed("no journal stood in the data directory:", Class::Open);
    assert!(
        at("open: recovered from ") < at("no journal stood in the data directory:"),
        "the beginning follows the landing it qualifies"
    );
    // What the blob store's open could not remove: after the logs' lines,
    // before the media limits', in the binary's words.
    let leftovers = "blob store: the open could not remove every leftover file:";
    classed(leftovers, Class::Failure);
    assert!(
        at("was absent beside a standing store") < at(leftovers) && at(leftovers) < at("media limits:"),
        "the leftovers' line follows the blob logs' lines and precedes the media limits'"
    );
    assert!(
        list.contains(
            "failure: blob store: the open could not remove every leftover file: {cause}; {k} of \
             the {m} it found stand ({e} expired partials, {o} orphan partials, {a} asides), and \
             the board serves; once that cause is cleared, the pruner's next pass removes the \
             expired partials and the next open the rest"
        ),
        "step 3 quotes the leftovers' line as the binary writes it:\n{list}"
    );
    classed("media limits:", Class::Open);
    // The volume's free space, after the media limits' line that names the
    // floor it is read beside.
    classed("the volume's free space at start:", Class::Open);
    assert!(
        at("media limits:") < at("the volume's free space at start:"),
        "the volume's line follows the floor's"
    );
    classed("H.1 written at open", Class::Landing);
    classed("pruner: the OS refused its thread (", Class::Failure);
    classed("cell index rebuilt at open:", Class::Landing);
    // …its two durations in whole milliseconds, the stream's one spelling of
    // a duration, as the walk's landing line writes them.
    assert!(
        list.contains("halt marks, {ms} ms ({ms} ms past the prefix test)"),
        "the walk's landing quotes its durations in milliseconds:\n{list}"
    );
    // The walk's two failures, each under the class the binary writes it
    // with: its thread refused, naming the OS's words, and its catch.
    classed(
        "cell index: the OS refused the rebuild's thread ({error}); the walk runs at open",
        Class::Failure,
    );
    classed("cell index: the walk failed (", Class::Failure);
    // The blocked list's absence, a line of the report like the rest.
    classed("no --blocked-prefixes (or SKEPD_BLOCKED_PREFIXES):", Class::Open);
    // The link-type registry's seed: its `open:` line where it wrote, after
    // the kept files' listing and before the first head's landing, and the
    // seed's own failure line after it — neither the compiled check's
    // `registry seeding:` refusal, which ends the start.
    classed("link-type registry 1.1.0.1.0.1: {written} of {total} types written", Class::Open);
    classed("link-type registry: the {op} for the type {address} ({name}) was refused", Class::Failure);
    assert!(
        at("kept files beside the journal and the logs:") < at("link-type registry 1.1.0.1.0.1:"),
        "the seed's line follows the kept files' listing"
    );
    assert!(
        at("link-type registry 1.1.0.1.0.1:") < at("link-type registry: the {op} for the type"),
        "the seed's failure line follows its open line"
    );
    assert!(
        at("link-type registry: the {op} for the type") < at("H.1 written at open"),
        "the seed's lines precede the first head's landing"
    );
}

/// §3 START, STEP 3's LEAD — EVERY LINE OF THE OPEN CARRIES A CLASS WORD: the
/// lead names each class the open's lines are written under, read off the
/// door's own type as the list's pin reads them.
#[test]
fn runbook_says_every_line_of_the_open_carries_a_class_word() {
    use skep_util::notice::Moment;

    let lead = collapsed(&passage(
        "\n## 3. Start",
        "3. **Read the open's report**",
        &["the daemon writes them:"],
    ));
    for class in [
        Class::Open,
        Class::Warning(Moment::AtOpen),
        Class::Warning(Moment::AtStart),
        Class::Failure,
        Class::Landing,
    ] {
        assert!(lead.contains(&format!("`{class}:`")), "step 3's lead names `{class}:`: {lead}");
    }
}

/// §3 START's BUILD NOTE — THE `client` FEATURE's BULLET says what the page
/// at `GET /` is: the guest reader (`docs/wire.md` §The other endpoints).
#[test]
fn runbook_says_the_client_feature_serves_the_guest_reader() {
    let bullet = passage("\n## 3. Start", "- `client`, off by default:", &["\n   - `test-hooks`"]);
    assert!(
        bullet.contains("guest reader"),
        "the `client` bullet names the guest reader: {bullet}"
    );
}

/// §3 START, STEP 2 — A KEPT NOTEBOOK STARTS CLOSED: the command passes the
/// loopback origin a signed session binds to (AUTH-4.7: configure what the
/// board is actually reachable at) and turns local trust off, the daemon's
/// own Phase A default (AUTH-1.45) left as it is; and the text beneath names
/// the notebook's place in each platform's data directory.
#[test]
fn runbook_starts_a_kept_notebook_with_its_origin_and_local_trust_off() {
    let step = passage("\n## 3. Start", "2. **Run it**", &["\n3. **Read the open's report**"]);
    let (command, beneath) = fenced(&step);
    for flag in [format!("--origin http://127.0.0.1:{DEFAULT_PORT}"), "--no-local-trust".into()] {
        assert!(command.contains(&flag), "step 2's command passes {flag}:\n{command}");
    }
    let beneath = collapsed(beneath);
    for place in [
        "`~/Library/Application Support/skep/board/`",
        "`$XDG_DATA_HOME/skep/board/`",
        "`%LOCALAPPDATA%\\skep\\board\\`",
    ] {
        assert!(beneath.contains(place), "the text beneath names {place}: {beneath}");
    }
}

/// Checks that §3 step 2 keeps the blob store on the data directory's volume.
///
/// The step says the directory is one volume with the store inside it (M-I5
/// (e)), and that the store's directory — named through the constant the
/// gate opens it at — never moves to another disk behind a symbolic link or
/// a mount, which the daemon opens the store through and serves over: a
/// snapshot then holds none of the pictures' files, and the free space the
/// lines report is the other disk's. Room is the volume grown or the whole
/// directory moved; and §1 step 2, where an operator at the floor looks for
/// room, points there.
#[test]
fn runbook_keeps_the_blob_store_on_the_data_directorys_volume() {
    use skepd::STORE_DIR;

    let step =
        collapsed(&passage("\n## 3. Start", "2. **Run it**", &["\n3. **Read the open's report**"]));
    for fact in [
        format!("The directory is one volume, the blob store inside it at `{STORE_DIR}/`"),
        format!("Never move `{STORE_DIR}/` to another disk behind a symbolic link or a mount"),
        "daemon opens the store through either and serves on".to_string(),
        "holds none of the pictures' files".to_string(),
        "landing report is the other disk's".to_string(),
        "grow the volume, or move the whole directory to a larger one".to_string(),
    ] {
        assert!(step.contains(&fact), "§3 step 2 says {fact:?}: {step}");
    }
    let room = collapsed(&passage(
        "\n## 1. The full volume",
        "2. **Make room first.**",
        &["3. **At the floor"],
    ));
    let pointer = format!(
        "Nor move `{STORE_DIR}/` to another disk behind a symbolic link or a mount to make room \
         (Start, step 2)"
    );
    assert!(room.contains(&pointer), "§1 step 2 points to the store's volume: {room}");
}

/// §7 BACK UP, STEP 1 — NOTHING OF THE BOARD UNDER A SYNCED FOLDER: the
/// step names the key store and the anchor files beside the data
/// directory, since a synced journal is two daemons on one journal with no
/// lock between them, and a synced key store a copied device key.
#[test]
fn runbook_keeps_the_directory_the_keys_and_the_anchors_out_of_synced_folders() {
    let step = collapsed(&passage(
        "\n## 7. Back up",
        "1. **Take one moment's copy",
        &["\n2. **Prove the copy"],
    ));
    for named in ["synced folder", "the data directory", "the key store", "anchor files"] {
        assert!(step.contains(named), "Back up's first step names {named:?}: {step}");
    }
}

/// §9 RUNNING IT AS A SERVICE — THE TWO UNITS: each runs the daemon as the
/// person with the origin passed and local trust off, under a closed
/// umask. The plist's arguments are read in order off its
/// `ProgramArguments` array, where each flag and its value are strings of
/// their own; the systemd unit's off its `ExecStart` line, and its
/// settings as the lines they are.
#[test]
fn runbook_carries_a_launchd_agent_and_a_systemd_user_unit_closed() {
    let agent = service("### 9.1 macOS");
    let (plist, _) = fenced(&agent);
    let array = plist
        .split("<key>ProgramArguments</key>")
        .nth(1)
        .and_then(|rest| rest.split("</array>").next())
        .unwrap_or_else(|| panic!("the plist carries its ProgramArguments array:\n{plist}"));
    let args: Vec<&str> = array
        .split("<string>")
        .skip(1)
        .map(|s| s.split("</string>").next().expect("a string closes"))
        .collect();
    let args = args.join(" ");
    for arg in [
        "--data-dir /Users/USERNAME/Library/Application Support/skep/board".into(),
        format!("--port {DEFAULT_PORT}"),
        format!("--origin http://127.0.0.1:{DEFAULT_PORT}"),
        "--no-local-trust".into(),
    ] {
        assert!(args.contains(&arg), "the agent passes {arg}: {args}");
    }
    assert!(plist.contains("<string>io.skep.skepd</string>"), "the agent's label:\n{plist}");
    let umask = plist
        .lines()
        .find(|l| l.contains("<key>Umask</key>"))
        .unwrap_or_else(|| panic!("the agent sets a umask:\n{plist}"));
    assert!(umask.contains("<integer>63</integer>"), "the agent's umask is 0o077, decimal 63: {umask}");

    let linux = service("### 9.2 Linux");
    let (unit, _) = fenced(&linux);
    let exec = unit
        .lines()
        .find(|l| l.starts_with("ExecStart="))
        .unwrap_or_else(|| panic!("the unit carries its ExecStart line:\n{unit}"));
    for arg in [
        "--data-dir %h/.local/share/skep/board".into(),
        format!("--port {DEFAULT_PORT}"),
        format!("--origin http://127.0.0.1:{DEFAULT_PORT}"),
        "--no-local-trust".into(),
    ] {
        assert!(exec.contains(&arg), "the unit's ExecStart passes {arg}: {exec}");
    }
    // Exit 2 is a command line the daemon cannot read, which no restart
    // mends: the unit stops on it, failed, rather than looping.
    for line in [
        "UMask=0077",
        "Restart=on-failure",
        "RestartPreventExitStatus=2",
        "KillSignal=SIGTERM",
    ] {
        assert!(unit.lines().any(|l| l.trim() == line), "the unit sets {line}:\n{unit}");
    }
}

/// Checks that the runbook dials the daemon where it listens.
///
/// §3 step 2 starts the notebook with no `--port`, so at the daemon's
/// default; step 7 names the board to `skep claim` exactly as step 2's
/// `--origin` does, since the key store binds by origin; and §9's units run
/// the same notebook as a service, its port and origin passed together. So
/// every loopback origin §3 and §9 name is at `skepd::DEFAULT_PORT`: a
/// default moved in the binary and not here fails here, where the recipe
/// would otherwise configure an origin at a port its daemon is not bound to
/// and claim at an address nothing answers.
#[test]
fn runbook_dials_the_daemon_at_its_default_port() {
    for heading in ["\n## 3. Start", "\n## 9. Running it as a service"] {
        let ports = loopback_ports(&passage("", heading, &["\n## "]));
        assert!(!ports.is_empty(), "{heading:?} dials the daemon");
        assert!(
            ports.iter().all(|p| *p == DEFAULT_PORT.to_string()),
            "{heading:?} dials {ports:?}, not the daemon's default {DEFAULT_PORT}"
        );
    }
}

/// Checks that the runbook quotes the figures the constants supply.
///
/// The figures are §3 step 2's port — its default, and the one the origin
/// paragraph names beside it — and its worker count, the default and the
/// minimum, which moves by itself with the permit pools; and the default
/// per-account limit's share and floor where §1 step 2 and §3 step 3's
/// media line name them. Each is read here through the library's own
/// constant and never a literal, as the binary's help renders it, so a
/// figure that moves fails here rather than leaving the runbook naming the
/// old one. Beside the worker count, what each worker can hold: one frame
/// body at the frame routes' cap, parsed whole at about twenty times its
/// size, the multiple `skep_core::limits::MAX_REQUEST_BODY`'s own card
/// prices.
#[test]
fn runbook_quotes_the_figures_the_constants_supply() {
    use skep_core::limits::MAX_REQUEST_BODY;
    use skepd::{DEFAULT_LIMIT_FLOOR_BYTES, DEFAULT_LIMIT_SHARE, DEFAULT_WORKERS, MIN_WORKERS};

    /// The JSON tree's multiple over the body it is parsed from.
    ///
    /// `MAX_REQUEST_BODY`'s card gives it: "roughly twenty times its size in
    /// transient heap".
    const TREE_PER_BODY_BYTE: usize = 20;
    let mib = |bytes: usize| bytes / (1024 * 1024);
    let text = collapsed(&runbook_md());
    for figure in [
        format!("Default {DEFAULT_PORT}; `0` picks a free port."),
        format!(
            "the loopback address at the daemon's port, {DEFAULT_PORT} unless `--port` names \
             another"
        ),
        format!("request threads. Default {DEFAULT_WORKERS}, minimum {MIN_WORKERS}."),
        format!(
            "Each worker can hold one request body of up to {} MiB on `/op` and `/op-at`",
            mib(MAX_REQUEST_BODY)
        ),
        format!(
            "about {} MiB of transient memory per worker reading a body at the cap",
            mib(TREE_PER_BODY_BYTE * MAX_REQUEST_BODY)
        ),
        format!(
            "the default per-account limit, one part in {DEFAULT_LIMIT_SHARE} of the volume's \
             capacity"
        ),
        format!(
            "(one part in {DEFAULT_LIMIT_SHARE} of the volume's capacity of {{bytes}} bytes, \
             never below {DEFAULT_LIMIT_FLOOR_BYTES} bytes)"
        ),
    ] {
        assert!(text.contains(&figure), "RUNBOOK.md quotes the constants' figure {figure:?}");
    }
}

/// Checks that §3 step 2 names every variable the binary reads.
///
/// The names are the ones the binary's own `--help` prints, which the
/// binary's unit suite holds to the parse's list; and the step says that a
/// `SKEPD_` name the daemon does not read is refused at start, so a reader
/// of the runbook learns that a misspelled variable never passes as unset.
#[test]
fn runbook_names_every_variable_the_daemon_reads_and_refuses_any_other() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_skepd"))
        .arg("--help")
        .env_clear()
        .output()
        .expect("run --help");
    assert!(out.status.success(), "--help exits 0: {out:?}");
    let help = String::from_utf8(out.stdout).expect("UTF-8 help");
    let step = passage("\n## 3. Start", "2. **Run it**", &["\n3. **Read the open's report**"]);
    let mut named = 0;
    for (at, _) in help.match_indices("SKEPD_") {
        let rest = &help[at..];
        let end = rest.find(|c: char| !(c.is_ascii_uppercase() || c == '_')).unwrap_or(rest.len());
        let name = &rest[..end];
        if name.len() > "SKEPD_".len() {
            assert!(step.contains(name), "RUNBOOK §3 step 2 names {name}:\n{step}");
            named += 1;
        }
    }
    assert!(named > 0, "the help names its variables: {help}");
    assert!(
        collapsed(&step).contains("A `SKEPD_` variable the daemon does not read is refused at start"),
        "…and the refusal of any other: {step}"
    );
}

/// §3 START, STEP 2 — THE REGISTRY ROOT STARTS UNDER `never` ALONE
/// (REG-3.15): the `--reclaim-journal` entry and the `--node-prefix` entry
/// each say board `1.1` keeps its journal from genesis and is refused under
/// any other word, exit 2, before the data directory is touched, and each
/// quotes the refusal as the binary writes it off a terminal — the words
/// rendered through the library's own refusal and the prefix through its
/// constant, never a literal here.
#[test]
fn runbook_says_the_registry_root_starts_under_never_alone_and_quotes_its_refusal() {
    use skepd::{JournalReclamation, NodePrefix, REGISTRY_ROOT_PREFIX};

    let root: NodePrefix = REGISTRY_ROOT_PREFIX.parse().expect("the registry root's prefix");
    let words = JournalReclamation::BelowOldestCheckpoint
        .refuse_a_reclaiming_root(Some(&root))
        .expect_err("the registry root under the reclaiming word");
    let line = format!("skepd: {words}; skepd --help prints the usage");
    let refused = "refused, exit 2, before the data directory is touched:";
    for (entry, rules) in [
        (
            "- `--reclaim-journal <POLICY>`",
            vec![
                format!(
                    "Board `{REGISTRY_ROOT_PREFIX}`, the registry root, keeps its journal from \
                     genesis and starts under `never` alone"
                ),
                format!(
                    "start with `--node-prefix {REGISTRY_ROOT_PREFIX}` under the default or any \
                     other word is {refused}"
                ),
            ],
        ),
        (
            "- `--node-prefix <PREFIX>`",
            vec![format!(
                "A daemon started at `{REGISTRY_ROOT_PREFIX}` is the registry root, the \
                 registry's own board, by that prefix alone"
            )],
        ),
    ] {
        let text = passage("\n## 3. Start", entry, &["\n   - `"]);
        let prose = collapsed(&text);
        for rule in rules {
            assert!(prose.contains(&rule), "the entry {entry} says {rule:?}:\n{text}");
        }
        assert!(
            prose.contains("keeps its journal from genesis") && prose.contains(refused),
            "the entry {entry} says the root keeps its journal and the start is refused:\n{text}"
        );
        let (quoted, _) = fenced(&text);
        assert_eq!(quoted.trim(), line, "the entry {entry} quotes the refusal as written");
    }
}

/// §2 RESTORE's LEAD AND §1 STEP 8 — THE JOURNAL DAMAGE A HISTORY READ MEETS
/// (RUNBOOK §2): the lead quotes the line the daemon says once, under
/// `failure:`, with its wait for a checkpoint above damage at rest, and the
/// steps it asks before a restart; where no copy holds the file whole, it
/// keeps the daemon serving until a checkpoint lands above the damage, which
/// an open from it passes over (`history.rs` holds the binary to it), and
/// says where an I/O failure is not passed over; and the standing line's
/// list carries its clause by the damage's site, and the kernel's poison by
/// the position its halt line named.
#[test]
fn runbook_says_the_journal_damage_a_history_read_meets_and_its_standing_clause() {
    let lead = passage(
        "\n## 2. Restore",
        "**A history read can find the damage first**",
        &["**Read the refusal before you restore.**"],
    );
    let (line, after) = fenced(&lead);
    let opening = format!("{}: history: journal corrupt at rest;", Class::Failure);
    assert!(
        line.trim_start().starts_with(&opening),
        "the lead quotes the damage's line under its class word: {line}"
    );
    assert!(
        line.contains(
            "where no copy holds that file whole, keep the board serving and do not restart it \
             until the next checkpoint lands"
        ),
        "the quoted line carries the wait for a checkpoint: {line}"
    );
    let after = collapsed(after);
    assert!(after.contains("before a restart, not after it"), "{after}");
    for fact in [
        "Keep the daemon serving until the next checkpoint lands",
        "an open from it passes the damage over, loses nothing",
        "An I/O failure is never passed over in a file the open reads",
    ] {
        assert!(after.contains(fact), "the lead says {fact:?}: {after}");
    }
    let list = passage("\n## 1. The full volume", "8. **Watch between the lines.**", &["\n## 2."]);
    let damage = "a history read found the journal unreadable at position {position}";
    assert!(
        list.lines().any(|l| l.trim() == damage),
        "the standing line's list carries the damage's clause, by its site: {list}"
    );
    assert!(
        list.lines().any(|l| l.trim() == "the kernel is poisoned since position {position}"),
        "the standing line's list carries the poison's clause, by its position: {list}"
    );
}

/// Checks that §2 step 5 quotes each ending of an attest cut.
///
/// The step quotes the rebuilt ending first, as the binary writes it —
/// `changes/mirror.rs` holds the binary to the words — then the two
/// no-signature endings, said in place of any other, as skep-core's attest
/// suite holds the binary to them, and says that where the journal refused
/// the rebuild beside one, the refusal's own line gives its cost; then it
/// quotes the lost ending, the clause naming what `commits.log` records
/// there in each of its forms, the whole lines a damaged line's cut takes
/// with it, and the begun-afresh line, whose absence means the store held no
/// signature below the floor.
#[test]
fn runbook_quotes_each_ending_of_an_attest_cut() {
    let step = collapsed(&passage(
        "\n## 2. Restore",
        "5. **Read the open's report**",
        &["\n6. **Put back one deposited file**"],
    ));
    for fact in [
        "failure: feed-attest.log: trust ends at position {last} (byte {n} of {length}); the {k} \
         bytes after it are cut; every cut line lies above the reclaim floor at position {floor} \
         and is rebuilt from the journal",
        "comes in place of any other, when the cut took no signature",
        "failure: feed-attest.log: trust ends at position {last} (byte {n} of {length}); the {k} \
         bytes after it are cut; they held an open's fence line alone, and the cut took no \
         signature",
        "failure: feed-attest.log: trust ends at position {last} (byte {n} of {length}); the {k} \
         bytes after it are cut; the board is unclaimed, and the cut took no signature",
        "Where the journal refused the rebuild beside it, the refusal's own line, below, says \
         what that refusal costs",
        "the lines between position {edge} and the reclaim floor at position {floor} are LOST \
         unless the board directory's backup is restored",
        "`; commits.log records {n} attested commits there, positions {first}–{last}`",
        "`; commits.log cannot tell which commits there were attested, positions \
         {first}–{last}`",
        "`; commits.log records {n} attested commits there, positions {first}–{last}, and cannot \
         tell for positions {first}–{last}`",
        "`; the cut took {n} whole lines with it, positions {first}–{last}`",
        "every signature this board kept between position {edge} and position {floor} is LOST \
         unless the board directory's backup is restored",
        "Without that line, the store held no signature below the floor",
    ] {
        assert!(step.contains(fact), "§2 step 5 says {fact:?}: {step}");
    }
}

/// Checks that §1 step 8 says what ends each standing clause.
///
/// The step's fence is the binary's own standing line, every clause in its
/// order (`server/tests.rs` holds the two together); beneath it, the step
/// says what ends each, and that the two states costing every write its
/// testimony while they stand — `commits.log`'s stop and the feed walk's
/// death — are ended by a restart soon.
#[test]
fn runbook_says_what_ends_each_standing_clause() {
    let step = passage(
        "\n## 1. The full volume",
        "8. **Watch between the lines.**",
        &["\n## 2."],
    );
    let (_, after) = fenced(&step);
    let after = collapsed(after);
    for fact in [
        "What ends each:",
        "Restart soon where the file is `commits.log`: every write after its stop is held in \
         memory alone",
        "the feed walk's thread: a restart soon",
        "`503 index_failed` until it",
        "`CLAIMED-PERMISSIVE`: a restart with `--no-local-trust`",
    ] {
        assert!(after.contains(fact), "step 8 says {fact:?}: {after}");
    }
}

/// Checks that §3 step 6 says a `/health` that hangs waits on the volume.
///
/// A device that stops answering holds the probe; the step says so, the
/// line the stream says once the probes have taken every worker, and that a
/// restart does not help while the device does not answer.
#[test]
fn runbook_says_a_health_probe_that_hangs_waits_on_the_volume() {
    let step = collapsed(&passage(
        "\n## 3. Start",
        "6. **Check from outside**",
        &["\n7. **Claim it, the first time.**"],
    ));
    for fact in [
        "A `/health` that does not answer once the open is done points to the volume",
        "says `failure: the worker pool is saturated`, and nothing of why",
        "A restart does not help while the device does not answer",
    ] {
        assert!(step.contains(fact), "§3 step 6 says {fact:?}: {step}");
    }
}

/// Checks that §4 step 3 says the binary's own end runs the orderly stop.
///
/// The binary asks for no stop, but `Skepd::wait` drops the server once the
/// last worker has ended, and the drop runs the library's stop: the pruner's
/// pass, a checkpoint in flight and the change feed's walk are let finish
/// before the last line, and one that hangs holds the process with no exit
/// for a unit to restart on. The step says the daemon lets what still runs
/// finish, what a hang there costs, and what to do then.
#[test]
fn runbook_says_the_binarys_end_runs_the_orderly_stop() {
    let step =
        collapsed(&passage("\n## 4. Stop", "3. **Know how it ends on its own.**", &["\n## 5."]));
    for fact in [
        "the daemon lets what still runs finish",
        "holds the process there, with no exit for a unit to restart on",
        "`every worker thread has ended` never comes",
        "Send it a signal (step 1) and start it again",
    ] {
        assert!(step.contains(fact), "§4 step 3 says {fact:?}: {step}");
    }
}

/// Checks that §1 says a write refused for a cause but room has its line.
///
/// Step 1 says such a write is refused `durability` and said by its own
/// line, which it quotes as the binary writes it — `volume.rs` holds the
/// binary to the words — and names the quota and the device and where the
/// cause is read; the landing that ends a refused stretch is quoted too;
/// step 5 acts on the line.
#[test]
fn runbook_says_a_write_refused_for_a_cause_but_room_is_said_by_its_own_line() {
    let step = collapsed(&passage(
        "\n## 1. The full volume",
        "1. **Tell the two states apart.**",
        &["2. **Make room first.**"],
    ));
    for fact in [
        "A write can be refused for a cause other than room, and it is said by its own line",
        "failure: a write was refused durability at position {position} ({detail}): no write \
         lands until its cause clears; reads serve; check the volume, its device and the board \
         user's quota — the next write succeeds by itself once the cause clears; a restart \
         before then runs its open into the same cause, and where the open refuses, reads stop \
         with it",
        "landing: writes land again at position {position}, {n} refused over {ms} ms since \
         position {position}",
        "`Disk quota exceeded`",
        "`Input/output error`",
        "`writes.halted` stays `false`",
    ] {
        assert!(step.contains(fact), "§1 step 1 says {fact:?}: {step}");
    }
    let acts = collapsed(&passage(
        "\n## 1. The full volume",
        "5. **Then act on the line you saw.**",
        &["6. **Know what the floor keeps meanwhile.**"],
    ));
    assert!(acts.contains("A write refused `durability` for a cause but room"), "{acts}");
}

/// Checks that §1 says the floor binds on a free space the host will not read.
///
/// Step 1 quotes the floor's line for a refused read as the binary writes it
/// — `skep-media`'s `gate/tests.rs` pins the words, and `blob_routes.rs` the
/// line a refused read says — and names the store's account the cause is,
/// that room and the pruner's pass clear nothing, and the mount before any
/// restart; step 5 acts on the line, step 8 gives the standing clause's
/// unread form, and §3 step 3's item 9 the open's (`server/tests.rs` pins
/// both).
#[test]
fn runbook_says_the_floor_binds_on_a_free_space_unread_and_names_its_cause() {
    let step = collapsed(&passage(
        "\n## 1. The full volume",
        "1. **Tell the two states apart.**",
        &["2. **Make room first.**"],
    ));
    for fact in [
        "failure: deposits refused at the floor: the volume's free space is unread ({cause}), so \
         the floor in force {floor} admits no deposit; every write but a deposit serves; the act: \
         check the volume's mount, its device and the data directory's permissions, as the cause \
         names; room on the volume clears nothing",
        "`blobs/: statvfs: {error}`",
        "Room clears nothing here, and neither does the pruner's pass",
        "mount it again before any restart",
    ] {
        assert!(step.contains(fact), "§1 step 1 says {fact:?}: {step}");
    }
    let acts = collapsed(&passage(
        "\n## 1. The full volume",
        "5. **Then act on the line you saw.**",
        &["6. **Know what the floor keeps meanwhile.**"],
    ));
    assert!(acts.contains("The floor's line with the free space unread"), "{acts}");
    let watch = passage("\n## 1. The full volume", "8. **Watch between the lines.**", &["\n## 2."]);
    let (_, after) = fenced(&watch);
    assert!(
        collapsed(after).contains("`deposits refused at the floor (free space unread: {cause})`"),
        "§1 step 8 gives the floor clause's unread form: {after}"
    );
    let open = collapsed(&passage(
        "\n## 3. Start",
        "the daemon writes them:",
        &["\n4. **Read the one line on stdout**"],
    ));
    assert!(
        open.contains(
            "`open: the volume's free space at start: unread ({cause}): every deposit is refused \
             until the read answers; every other write serves`"
        ),
        "§3 step 3 quotes the open's unread form: {open}"
    );
}

/// Checks that §1 says a deposit's file the store cannot read, and its end.
///
/// Step 1 quotes the episode's two lines — `skep-media`'s `gate/tests.rs`
/// holds the quotes to the gate's own values, and `blob_routes.rs` the lines
/// a served daemon says — and names the store's account the cause is, the
/// read that reads what the daemon reads, what is not lost, and the pull that
/// puts a lost file back; step 5 acts on the line; and step 8 says what ends
/// the standing clause, whose fence `server/tests.rs` holds.
#[test]
fn runbook_says_a_deposits_file_unread_and_what_ends_it() {
    let step = collapsed(&passage(
        "\n## 1. The full volume",
        "1. **Tell the two states apart.**",
        &["2. **Make room first.**"],
    ));
    for fact in [
        "A deposit's file the store cannot read is said by its own line too",
        "`blobs/blake3/{hex}: stat: {error}`",
        "nothing is removed for it",
        "`stat` run on that file, as the board's user, reads what the daemon reads",
        "the pull with `--hash` (Restore, step 6)",
    ] {
        assert!(step.contains(fact), "§1 step 1 says {fact:?}: {step}");
    }
    let acts = collapsed(&passage(
        "\n## 1. The full volume",
        "5. **Then act on the line you saw.**",
        &["6. **Know what the floor keeps meanwhile.**"],
    ));
    assert!(acts.contains("A deposit's file unread: clear the cause it names"), "{acts}");
    let watch = passage("\n## 1. The full volume", "8. **Watch between the lines.**", &["\n## 2."]);
    let (_, after) = fenced(&watch);
    assert!(
        collapsed(after)
            .contains("a deposit's file unread: the cause it names, cleared, or the file put back"),
        "§1 step 8 says what ends the unread deposit's clause: {after}"
    );
}

/// Checks that §1 step 3 quotes the failed pass's line and what it leaves.
///
/// The line is the pass's one rendering — `skep-media`'s `pruner.rs` pins
/// its words, and this crate's `pruner.rs` the line said — so step 3 quotes
/// it under the class the binary writes it with, each failure counted, the
/// figures and the logs' sizes those of line 34's quote beside it, without
/// the resident set's reading. It names each step by the words the binary
/// gives it (`PassStep`'s own `Display`), the count read beside the figures,
/// the halts unread, a stopped log sent to step 5, and a partial the OS will
/// not remove, which goes at the first pass after its cause is cleared and
/// which the next open leaves and says.
#[test]
fn runbook_quotes_the_failed_pass_and_what_each_failure_leaves() {
    use skep_media::pruner::PassStep;

    let step = passage(
        "\n## 1. The full volume",
        "3. **At the floor, run the pruner's pass early.**",
        &["4. **When the volume is full"],
    );
    let (landing, after) = fenced(&step);
    let (failure, rest) = fenced(after);
    let figures = landing
        .trim()
        .strip_prefix(&format!("{}: pruner: ", Class::Landing))
        .and_then(|line| line.split_once("; the pass took {ms} ms;"))
        .map(|(figures, _)| figures)
        .unwrap_or_else(|| panic!("§1 step 3 quotes line 34: {landing}"));
    assert_eq!(
        failure.trim(),
        format!(
            "{}: pruner: the pass failed: {{step}}: {{cause}} — the first of {{n}} failures; \
             {figures}; the pass took {{ms}} ms",
            Class::Failure
        ),
        "§1 step 3 quotes line 35 as line 34's figures, the counted failure ahead of them"
    );
    let prose = collapsed(rest);
    for step in [PassStep::ExpiredPartials, PassStep::Halts, PassStep::UnreferencedFiles] {
        assert!(prose.contains(&format!("`{step}`")), "§1 step 3 names `{step}`: {prose}");
    }
    for fact in [
        "every removal failing, with nothing removed, is the directory or the device; one \
         failing is one file",
        "`the unlink pass halted: the halts are unread, so no file is judged`",
        "a cause that names a stopped log as step 5 says",
        "`a partial in blobs/{designation}/: remove: {error}`",
        "goes at the first pass after its cause is cleared",
        "A restart neither clears it nor is needed: the next open leaves it too, says so",
    ] {
        assert!(prose.contains(fact), "§1 step 3 says {fact:?}: {prose}");
    }
}

/// §9.3 WINDOWS — A QUESTION: the daemon does not build for Windows, so the
/// subsection names the platform in its body, beside what settles it.
#[test]
fn runbook_leaves_windows_a_question() {
    let windows = service("### 9.3 Windows");
    assert!(windows.contains("Windows"), "§9.3 names the platform: {windows}");
}

/// Checks that §3 step 8's two list files open a daemon as written.
///
/// The step gives the empty list a board that may need a takedown starts on
/// and an issue that blocks one account, each in the forms the step states
/// (AUTH-4.70). Both are read off the step's own fences, written to a file
/// and handed to the library's open as `--blocked-prefixes` hands it, so a
/// file the step shows that the daemon would refuse fails here. The step
/// says what a change costs — the path read at start alone, the rename the
/// next request installs, the directory a container mounts — and quotes the
/// reissue's landing and its refusal as the binary writes them
/// (`auth_wire/blocked_prefixes.rs` holds the binary to the words).
#[test]
fn runbook_step_8s_list_files_open_a_daemon_and_it_says_what_a_change_costs() {
    let step = passage("\n## 3. Start", "8. **Block or lift a prefix.**", &["\n## 4."]);
    let (empty, rest) = fenced(&step);
    let (blocking, _) = fenced(rest);
    for (file, body) in [("empty", empty), ("blocking", blocking)] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let list = tmp.path().join("blocked.json");
        std::fs::write(&list, body).expect("write the step's file");
        let mut opts = skepd::AuthOptions::default();
        opts.blocked_supply_path = Some(list);
        if let Err(e) = skepd::Daemon::open_with(tmp.path().join("board"), opts) {
            panic!("§3 step 8's {file} list opens a daemon: {e}\n{body}");
        }
    }
    let step = collapsed(&step);
    for fact in [
        "`SKEPD_BLOCKED_PREFIXES` names is read at start alone",
        "`operator` and every `record` are in the registry's global form",
        "`binding_writer` and every `prefix` are in this board's local form",
        "mount the directory that holds the file, never the file itself",
        "The next request installs the new list",
        "landing: blocked-prefix list (reissued, {path}):",
        "failure: blocked-prefix list: reissue REFUSED — {error}; the list in force stands until a \
         restart, and the next start REFUSES until a valid list stands at {path}: an empty \
         \"entries\" lifts every block, an absent file lifts none",
        "every block with the empty list, never by deleting the file",
    ] {
        assert!(step.contains(fact), "§3 step 8 says {fact:?}: {step}");
    }
}

/// Checks that the cadences the runbook names are the core's constants'.
///
/// The standing line comes once an hour, and the panic hook's rate is the
/// same hour (`STANDING_INTERVAL`); the open's bare classification and the
/// feed walk say their progress every 1,000 positions or boundaries or ten
/// seconds, whichever first (`FEED_WALK_PROGRESS_BOUNDARIES`,
/// `FEED_WALK_PROGRESS_INTERVAL`). A count is read through its constant; a
/// figure the runbook spells in words is asserted beside the constant it
/// spells. So a cadence that moves fails here rather than leaving the
/// runbook naming the old one.
#[test]
fn runbook_names_the_cadences_the_cores_constants_set() {
    use std::time::Duration;

    use skep_core::limits::{
        FEED_WALK_PROGRESS_BOUNDARIES, FEED_WALK_PROGRESS_INTERVAL, STANDING_INTERVAL,
    };

    assert_eq!(STANDING_INTERVAL, Duration::from_secs(3600), "the runbook's \"once an hour\"");
    assert_eq!(FEED_WALK_PROGRESS_INTERVAL, Duration::from_secs(10), "its \"ten seconds\"");
    // A count as the runbook writes one, its thousands grouped.
    let grouped = |n: u64| {
        let digits = n.to_string();
        let mut out = String::new();
        for (i, c) in digits.chars().enumerate() {
            if i > 0 && (digits.len() - i).is_multiple_of(3) {
                out.push(',');
            }
            out.push(c);
        }
        out
    };
    let every = grouped(FEED_WALK_PROGRESS_BOUNDARIES);
    let text = collapsed(&runbook_md());
    for figure in [
        "And once an hour, while any bad state stands, the daemon writes one `standing:` line"
            .to_string(),
        "the panics after it there, on any thread, are counted and said within the hour"
            .to_string(),
        format!("a line every {every} positions or ten seconds, whichever comes first"),
        format!("`progress:` line every {every} boundaries or ten seconds, whichever comes first"),
    ] {
        assert!(text.contains(&figure), "RUNBOOK.md names the cadence {figure:?}");
    }
}

/// Checks that §8 begins a mirror at any age and names the one refusal.
///
/// The change feed is kept whole from genesis, so §8 tells an operator a
/// mirror reads `GET /changes` from position 0 on a board of any age. It
/// names the one board that refuses a mirror from genesis, whose feed
/// opened with a hole, and the act: begin at `floor − 1`.
#[test]
fn runbook_begins_a_mirror_at_any_age() {
    let mirror = collapsed(&passage("\n## 8. The cold mirror", "", &["\n## 9."]));
    for fact in [
        "Begin a mirror at any age.",
        "reads `GET /changes` from position 0 and nothing else",
        "kept whole from genesis",
        "a mirror begun today reads the rows a mirror begun on the board's first day read",
        "The one board that refuses a mirror from genesis",
        "begin the mirror at `floor − 1`",
    ] {
        assert!(mirror.contains(fact), "§8 says {fact:?}: {mirror}");
    }
}

/// Checks that Back up and Restore carry the settings a copy does not.
///
/// §7 step 1 says the directory holds the board's state and none of its
/// settings, and names what to keep beside each copy, the blocked-prefix
/// file among them; §2 step 3 starts the restored board under them, says
/// what each blocked-list outcome costs, and reads the open's items 13 to
/// 16 against the board's last report.
#[test]
fn runbook_keeps_the_settings_and_the_blocked_list_beside_each_copy() {
    let backup = collapsed(&passage(
        "\n## 7. Back up",
        "1. **Take one moment's copy",
        &["2. **Prove the copy"],
    ));
    for fact in [
        "It holds the board's state and none of its settings",
        "a copy of the file `--blocked-prefixes` names",
    ] {
        assert!(backup.contains(fact), "§7 step 1 says {fact:?}: {backup}");
    }
    let restore = collapsed(&passage(
        "\n## 2. Restore",
        "3. **Replace the data directory whole",
        &["4. **Start only once"],
    ));
    for fact in [
        "The directory holds none of the board's settings",
        "with the flag kept and its file absent the start is refused, exit 1",
        "every standing takedown lapses",
        "Read the open's items 13 to 16 (Start, step 3)",
    ] {
        assert!(restore.contains(fact), "§2 step 3 says {fact:?}: {restore}");
    }
}

/// The file's name, as its form's checks name it.
const NAME: &str = "RUNBOOK.md";

/// The most words a prose sentence of the file may hold, a code span
/// counted as one.
const MOST_WORDS: usize = 30;

/// The words of a line after its list marker, `- ` or digits then `. `, or
/// `None` where it opens no list item.
fn list_item(trimmed: &str) -> Option<&str> {
    if let Some(rest) = trimmed.strip_prefix("- ") {
        return Some(rest);
    }
    let digits = trimmed.chars().take_while(char::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    trimmed[digits..].strip_prefix(". ")
}

/// The file's prose, unit by unit: a paragraph or a list item, its marker
/// taken off and its lines joined by a space, with the number of each line
/// and the offset at which that line's text starts. A unit ends at a blank
/// line, a heading, a fence and the next item's opening. A heading and the
/// lines inside a fence are not prose.
fn units(text: &str) -> Vec<(Vec<(usize, usize)>, String)> {
    let mut found: Vec<(Vec<(usize, usize)>, String)> = Vec::new();
    let (mut open, mut fenced) = (false, false);
    for (at, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            fenced = !fenced;
            open = false;
            continue;
        }
        if fenced || trimmed.is_empty() || trimmed.starts_with('#') {
            open = false;
            continue;
        }
        let (opens, words) = match list_item(trimmed) {
            Some(words) => (true, words),
            None => (false, trimmed),
        };
        if !open || opens {
            found.push((Vec::new(), String::new()));
            open = true;
        }
        let (starts, joined) = found.last_mut().expect("a unit is open");
        if !joined.is_empty() {
            joined.push(' ');
        }
        starts.push((at + 1, joined.len()));
        joined.push_str(words);
    }
    found
}

/// The sentences of a unit, each with its offset in the unit. A sentence ends
/// after `.`, `!` or `?` where white space follows, then at most one of
/// `` ` ``, `"`, `“`, `(` and `*`, then a capital letter.
fn sentences(unit: &str) -> Vec<(usize, &str)> {
    let chars: Vec<(usize, char)> = unit.char_indices().collect();
    let (mut found, mut from) = (Vec::new(), 0);
    for (at, &(offset, stop)) in chars.iter().enumerate() {
        if !matches!(stop, '.' | '!' | '?') {
            continue;
        }
        let next = chars[at + 1..].iter().position(|(_, c)| !c.is_whitespace()).map(|n| at + 1 + n);
        let Some(next) = next.filter(|next| *next > at + 1) else { continue };
        let opener = matches!(chars[next].1, '`' | '"' | '“' | '(' | '*');
        let capital = chars.get(if opener { next + 1 } else { next }).map(|(_, c)| *c);
        if capital.is_some_and(|c| c.is_ascii_uppercase()) {
            found.push((from, &unit[from..offset + stop.len_utf8()]));
            from = chars[next].0;
        }
    }
    found.push((from, &unit[from..]));
    found
}

/// A sentence's words: its white-space tokens, each code span counted as one.
fn words(sentence: &str) -> usize {
    let (mut spanless, mut rest) = (String::new(), sentence);
    while let Some(open) = rest.find('`') {
        let Some(close) = rest[open + 1..].find('`') else { break };
        spanless.push_str(&rest[..open]);
        spanless.push('X');
        rest = &rest[open + 1 + close + 1..];
    }
    spanless.push_str(rest);
    spanless.split_whitespace().count()
}

#[test]
fn no_sentence_runs_past_thirty_words() {
    // A sentence of thirty words, one of them a code span of several, is
    // within the bound, and one word more is past it.
    let thirty: Vec<String> = (1..=29).map(|n| format!("w{n}")).collect();
    let within = format!("{} `a span of five words`.", thirty.join(" "));
    assert_eq!(words(&within), 30, "{within}");
    assert_eq!(words(&format!("w0 {within}")), 31, "one word more");
    // A sentence ends at a stop, white space, then a capital, a code span's
    // or a bracket's opening before it allowed; not at a stop before a small
    // letter, nor at one a bold title's closing marks follow.
    let control = "**A title.** It holds. `Code` opens. a small one. (See) it. Yes! `{k}` counts.";
    let split: Vec<&str> = sentences(control).into_iter().map(|(_, sentence)| sentence).collect();
    assert_eq!(
        split,
        ["**A title.** It holds.", "`Code` opens. a small one.", "(See) it.", "Yes! `{k}` counts."],
        "the reader splits sentences where they end"
    );
    // A unit is a paragraph or an item over its wrapped lines, its marker off;
    // headings and fenced lines are no prose.
    let control = "# Title\n\nOne\ntwo.\n\n1. **Do.** It\n   wraps.\n   - An item.\n\n   ```\n   Not. Prose.\n   ```\n## 2.";
    let joined: Vec<String> = units(control).into_iter().map(|(_, unit)| unit).collect();
    assert_eq!(joined, ["One two.", "**Do.** It wraps.", "An item."], "the units of the file");

    let text = runbook_md();
    let (mut read, mut long) = (0, Vec::new());
    for (starts, unit) in units(&text) {
        for (offset, sentence) in sentences(&unit) {
            read += 1;
            let counted = words(sentence);
            if counted > MOST_WORDS {
                let line = starts
                    .iter()
                    .rev()
                    .find(|(_, start)| *start <= offset)
                    .map_or(starts[0].0, |(line, _)| *line);
                long.push(format!("{NAME}:{line}: a sentence of {counted} words: {sentence}"));
            }
        }
    }
    assert!(read > 0, "this check read no sentence in {NAME}: the form it reads has moved");
    assert!(
        long.is_empty(),
        "no prose sentence in {NAME} runs past {MOST_WORDS} words, a code span counted as one: say one \
         fact a sentence, or a list as bullets:\n{}",
        long.join("\n")
    );
}

/// The file's headings, in order: its title, its ten sections and the four
/// parts of §9.
const SECTIONS: [&str; 15] = [
    "# Running a board",
    "## 1. The full volume",
    "## 2. Restore",
    "## 3. Start",
    "## 4. Stop",
    "## 5. Restart",
    "## 6. Upgrade",
    "## 7. Back up",
    "## 8. The cold mirror",
    "## 9. Running it as a service",
    "### 9.1 macOS: a launchd agent",
    "### 9.2 Linux: a systemd user unit",
    "### 9.3 Windows",
    "### 9.4 A registry's unattended hand, in a container",
    "## 10. Hosting boards for other people: the provisioning service",
];

/// The most bytes the file may hold: room for its steps and the lines it
/// quotes, and none for an account of how the daemon works.
const BOUND: usize = 163_840;

/// The lines of `text` that open with `#`, outside fences.
fn headings(text: &str) -> Vec<&str> {
    let mut fenced = false;
    let mut found = Vec::new();
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
        } else if !fenced && line.starts_with('#') {
            found.push(line);
        }
    }
    found
}

#[test]
fn the_file_keeps_its_sections_in_order() {
    let control = "# Title\n\n```\n# a comment in a unit\n```\n\n## 1. One\n### 1.1 Part";
    assert_eq!(
        headings(control),
        ["# Title", "## 1. One", "### 1.1 Part"],
        "a fenced line is no heading"
    );
    assert_eq!(
        headings(&runbook_md()),
        SECTIONS,
        "{NAME}'s headings are these, in this order, and no other: a step goes under the section it \
         serves, and a citation names the section by its number"
    );
}

#[test]
fn the_file_stays_within_its_bound() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(NAME);
    let size = std::fs::read(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
        .len();
    assert!(size > 0, "{NAME} is empty");
    assert!(
        size <= BOUND,
        "{NAME} is {size} bytes, past its bound of {BOUND}: it holds steps and quoted lines, and how the \
         daemon works goes in the crate's own docs"
    );
}

/// The file's outline: each section by its number, `n` for a `## n.`
/// section and `n.m` for a `### n.m` part, with its title; and under each,
/// its steps, the items numbered at the margin, each with its items, those
/// numbered three spaces in. Fenced lines are no outline.
struct Outline {
    titles: Vec<(String, String)>,
    steps: BTreeMap<String, BTreeMap<usize, BTreeSet<usize>>>,
}

/// The number a line opens with, digits then `. `, and what follows it.
fn numbered(line: &str) -> Option<usize> {
    let digits = line.chars().take_while(char::is_ascii_digit).count();
    (digits > 0 && line[digits..].starts_with(". ")).then(|| line[..digits].parse().ok()).flatten()
}

/// A heading's section number, its trailing `.` off, and its title.
fn section_of(line: &str) -> Option<(String, String)> {
    let heading = line.strip_prefix("## ").or_else(|| line.strip_prefix("### "))?;
    let (number, title) = heading.split_once(' ')?;
    Some((number.trim_end_matches('.').to_string(), title.to_string()))
}

fn outline(text: &str) -> Outline {
    let mut outline = Outline { titles: Vec::new(), steps: BTreeMap::new() };
    let (mut section, mut step, mut fenced) = (None, None, false);
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        if let Some((number, title)) = section_of(line) {
            outline.titles.push((title, number.clone()));
            outline.steps.insert(number.clone(), BTreeMap::new());
            (section, step) = (Some(number), None);
            continue;
        }
        let Some(steps) = section.as_ref().and_then(|number| outline.steps.get_mut(number)) else {
            continue;
        };
        if let Some(n) = numbered(line) {
            steps.insert(n, BTreeSet::new());
            step = Some(n);
        } else if let (Some(item), Some(n)) = (line.strip_prefix("   ").and_then(numbered), step) {
            steps.entry(n).or_default().insert(item);
        }
    }
    outline
}

/// One citation of the file: a section's number, the steps it names under
/// it, and the item it names under its one step.
#[derive(Debug, PartialEq)]
struct Cited {
    section: String,
    steps: Vec<usize>,
    item: Option<usize>,
}

impl Cited {
    fn shown(&self) -> String {
        let mut shown = format!("§{}", self.section);
        match self.steps.as_slice() {
            [] => {}
            [step] => shown.push_str(&format!(" step {step}")),
            steps => {
                let steps: Vec<String> = steps.iter().map(ToString::to_string).collect();
                shown.push_str(&format!(" steps {}", steps.join(" and ")));
            }
        }
        if let Some(item) = self.item {
            shown.push_str(&format!(" item {item}"));
        }
        shown
    }
}

/// The digits `text` opens with, as a number, and what follows them.
fn leading_number(text: &str) -> Option<(usize, &str)> {
    let digits = text.chars().take_while(char::is_ascii_digit).count();
    Some((text[..digits].parse().ok()?, &text[digits..]))
}

/// The steps and the item named after a section: `step m` or `steps m and
/// k`, a comma before it allowed, then `item i`, a comma before it allowed.
fn steps_cited(section: &str, rest: &str) -> Cited {
    let mut cited = Cited { section: section.to_string(), steps: Vec::new(), item: None };
    let rest = rest.strip_prefix(',').unwrap_or(rest).trim_start();
    let Some(mut rest) = rest.strip_prefix("steps ").or_else(|| rest.strip_prefix("step ")) else {
        return cited;
    };
    while let Some((step, after)) = leading_number(rest.trim_start()) {
        cited.steps.push(step);
        rest = after;
        let joined =
            [", and ", " and ", ", ", " to "].iter().find_map(|joint| rest.strip_prefix(joint));
        match joined.filter(|after| after.trim_start().starts_with(|c: char| c.is_ascii_digit())) {
            Some(after) => rest = after,
            None => break,
        }
    }
    let rest = rest.strip_prefix(',').unwrap_or(rest).trim_start();
    cited.item = rest.strip_prefix("item ").and_then(leading_number).map(|(item, _)| item);
    cited
}

/// A section's number after its `§`, one space allowed: `n` or `n.m`.
fn section_number(text: &str) -> Option<(String, &str)> {
    let text = text.strip_prefix(' ').unwrap_or(text);
    let (_, after) = leading_number(text)?;
    let end = match after.strip_prefix('.').and_then(leading_number) {
        Some((_, rest)) => text.len() - rest.len(),
        None => text.len() - after.len(),
    };
    Some((text[..end].to_string(), &text[end..]))
}

/// The citation that follows the file's name in `rest`, if one does: an
/// optional `.md`, closing backtick and Markdown link's target, then a comma
/// or a colon, then `§` and a section's number, or a section's title.
fn after_name(rest: &str, titles: &[(String, String)]) -> Option<Cited> {
    let rest = rest.strip_prefix(".md").unwrap_or(rest);
    let rest = rest.strip_prefix('`').unwrap_or(rest);
    let rest = match rest.strip_prefix("](") {
        Some(target) => &target[target.find(')')? + 1..],
        None => rest,
    };
    let rest = rest.strip_prefix([',', ':']).unwrap_or(rest).trim_start();
    if let Some(after) = rest.strip_prefix('§') {
        let (section, after) = section_number(after)?;
        return Some(steps_cited(&section, after));
    }
    titles.iter().find_map(|(title, number)| {
        let after = rest.strip_prefix(title.as_str())?;
        (after.is_empty() || after.starts_with([' ', ',', ';', '.', ')']))
            .then(|| steps_cited(number, after))
    })
}

/// Each citation that follows the file's name, `RUNBOOK`, in `text`, with
/// its line: the name's line read on into the next, past a string's `\` and
/// the next line's comment leader, so a citation that wraps is read whole.
fn cited_after_the_name(text: &str, titles: &[(String, String)]) -> Vec<(usize, Cited)> {
    let word = NAME.trim_end_matches(".md");
    let lines: Vec<&str> = text.lines().collect();
    let mut found = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        for (start, _) in line.match_indices(word) {
            let rest = line[start + word.len()..].trim_end();
            let rest = rest.strip_suffix('\\').unwrap_or(rest);
            let next = lines.get(at + 1).map_or("", |next| unled(next));
            let window = format!("{rest} {next}");
            let window = window.split_whitespace().collect::<Vec<_>>().join(" ");
            if let Some(cited) = after_name(&window, titles) {
                found.push((at + 1, cited));
            }
        }
    }
    found
}

/// A line with a comment's leader, `//!`, `///`, `//` or `#`, and the space
/// before and after it, taken off.
fn unled(line: &str) -> &str {
    let line = line.trim_start();
    ["//!", "///", "//", "#"]
        .iter()
        .find_map(|leader| line.strip_prefix(leader))
        .map_or(line, str::trim_start)
}

/// Each citation the file's own prose makes, with its line: `(Title, step
/// m)`, `(step m)` of the section it stands in, and `§n step m`, outside
/// fences, each read on into the next line. A `§` right after the file's
/// name is [`cited_after_the_name`]'s.
fn cited_within(text: &str, titles: &[(String, String)]) -> Vec<(usize, Cited)> {
    let lines: Vec<&str> = text.lines().collect();
    let (mut found, mut section, mut fenced) = (Vec::new(), String::new(), false);
    for (at, line) in lines.iter().enumerate() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        if let Some((number, _)) = section_of(line) {
            section = number;
            continue;
        }
        let window = format!("{line} {}", lines.get(at + 1).map_or("", |next| next.trim()));
        for (open, _) in line.match_indices('(') {
            let rest = &window[open + 1..];
            if rest.starts_with("step ") || rest.starts_with("steps ") {
                found.push((at + 1, steps_cited(&section, rest)));
                continue;
            }
            let titled = titles.iter().find_map(|(title, number)| {
                let after = rest.strip_prefix(title.as_str())?;
                after.starts_with([',', ')']).then(|| steps_cited(number, after))
            });
            found.extend(titled.map(|cited| (at + 1, cited)));
        }
        for (mark, _) in line.match_indices('§') {
            let before = line[..mark].trim_end().trim_end_matches(['`', ',']);
            if before.ends_with(NAME.trim_end_matches(".md")) || before.ends_with(NAME) {
                continue;
            }
            if let Some((number, after)) = section_number(&window[mark + '§'.len_utf8()..]) {
                found.push((at + 1, steps_cited(&number, after)));
            }
        }
    }
    found
}

/// Whether the file has the section a citation names, each step it names
/// under that section, and the item it names under its one step.
fn resolves(outline: &Outline, cited: &Cited) -> bool {
    let Some(steps) = outline.steps.get(&cited.section) else { return false };
    if !cited.steps.iter().all(|step| steps.contains_key(step)) {
        return false;
    }
    match (cited.item, cited.steps.as_slice()) {
        (None, _) => true,
        (Some(item), [step]) => steps[step].contains(&item),
        (Some(_), _) => false,
    }
}

/// Each file a citation of the file may stand in: every `.rs` and `.md`
/// file, and every file under `deploy/` and `scripts/`, outside the build's
/// `target/` and any hidden folder.
fn cited_from(root: &Path, dir: &Path, files: &mut Vec<PathBuf>) {
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|e| panic!("cannot list {}: {e}", dir.display()));
    for entry in entries {
        let entry = entry.expect("a directory entry");
        let (path, name) = (entry.path(), entry.file_name().to_string_lossy().into_owned());
        if path.is_dir() {
            if !name.starts_with('.') && name != "target" {
                cited_from(root, &path, files);
            }
        } else if path.extension().is_some_and(|ext| ext == "rs" || ext == "md")
            || path
                .strip_prefix(root)
                .is_ok_and(|at| at.starts_with("deploy") || at.starts_with("scripts"))
        {
            files.push(path);
        }
    }
}

#[test]
fn every_citation_names_a_step_the_file_has() {
    // The outline reads the sections, the steps at the margin and their
    // items, and no fenced line.
    let control = "# T\n\n## 1. One\n\n1. **A.** (step 2) and (Two, step 1, item 1)\n   1. first\n   2. \
                   second\n2. **B.** As §2 step 1\n   says.\n\n```\n3. (step 9)\n```\n\n## 2. Two\n\n1. **C.** \
                   (steps 1 and 2)\n\n### 2.1 Part\n\n1. **D.**\n";
    let control_outline = outline(control);
    let titles: Vec<(&str, &str)> = control_outline
        .titles
        .iter()
        .map(|(title, number)| (title.as_str(), number.as_str()))
        .collect();
    assert_eq!(
        titles,
        [("One", "1"), ("Two", "2"), ("Part", "2.1")],
        "the sections and their titles"
    );
    let steps: Vec<(&str, Vec<(usize, Vec<usize>)>)> = control_outline
        .steps
        .iter()
        .map(|(section, steps)| {
            (
                section.as_str(),
                steps
                    .iter()
                    .map(|(step, items)| (*step, items.iter().copied().collect()))
                    .collect(),
            )
        })
        .collect();
    assert_eq!(
        steps,
        [
            ("1", vec![(1, vec![1, 2]), (2, vec![])]),
            ("2", vec![(1, vec![])]),
            ("2.1", vec![(1, vec![])])
        ],
        "the steps and their items"
    );
    // The file's own prose cites a step of its section, a titled one and a
    // numbered one, each across a line, and nothing in a fence; one of them
    // names a step the section lacks.
    let within: Vec<(usize, String, bool)> = cited_within(control, &control_outline.titles)
        .into_iter()
        .map(|(line, cited)| (line, cited.shown(), resolves(&control_outline, &cited)))
        .collect();
    assert_eq!(
        within,
        [
            (5, "§1 step 2".to_string(), true),
            (5, "§2 step 1 item 1".to_string(), false),
            (8, "§2 step 1".to_string(), true),
            (17, "§2 steps 1 and 2".to_string(), false),
        ],
        "the citations the file's prose makes"
    );
    // After the file's name, each form a citation takes is read, across a
    // comment leader and a string's `\`; and a mention that cites nothing
    // reads nothing.
    let titles = [("Start".to_string(), "3".to_string())];
    for (text, shown) in [
        (format!("(`{NAME}` §10 step 13)"), "§10 step 13"),
        (format!("{NAME} §1, steps 4 and 5"), "§1 steps 4 and 5"),
        (format!("[{NAME}]({NAME}): Start, step 2, and §9"), "§3 step 2"),
        (format!("spent ({NAME} §10\n# step 9)"), "§10 step 9"),
        (format!("is then down ({NAME} \\\n     §1, steps 4 and 5);"), "§1 steps 4 and 5"),
        (format!("repairing nothing ({NAME} Start step 3 item 2;"), "§3 step 3 item 2"),
        (format!("that\n//! port as {NAME}\n//! §10 name it"), "§10"),
        (format!("where {NAME} §9.2's unit"), "§9.2"),
    ] {
        let found: Vec<String> =
            cited_after_the_name(&text, &titles).iter().map(|(_, cited)| cited.shown()).collect();
        assert_eq!(found, [shown], "the reader reads one citation in {text:?}");
    }
    for text in
        [format!("{NAME} no longer carries it"), format!("{NAME}'s steps"), "§4 step 2".to_string()]
    {
        assert!(
            cited_after_the_name(&text, &titles).is_empty(),
            "{text:?} cites nothing of the file"
        );
    }

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let outline = outline(&runbook_md());
    let mut files = Vec::new();
    cited_from(&root, &root, &mut files);
    files.sort();
    let mut read: Vec<(String, usize, Cited)> = Vec::new();
    for file in &files {
        let bytes =
            std::fs::read(file).unwrap_or_else(|e| panic!("cannot read {}: {e}", file.display()));
        let text = String::from_utf8_lossy(&bytes);
        let shown = file.strip_prefix(&root).unwrap_or(file).display().to_string();
        let mut cited = cited_after_the_name(&text, &outline.titles);
        if shown == NAME {
            cited.extend(cited_within(&text, &outline.titles));
        }
        read.extend(cited.into_iter().map(|(line, cited)| (shown.clone(), line, cited)));
    }
    // Known citations the reader must find where they stand, the wrapped
    // ones among them: a reader gone blind fails here, not as a clean tree.
    for (file, shown) in [
        ("crates/skep-provision/README.md", "§10 step 13"),
        ("crates/skep-provision/README.md", "§10 step 14"),
        ("crates/skep-provision/src/docker/tests.rs", "§10 step 13"),
        ("crates/skep-provision/src/docker/tests.rs", "§10"),
        ("deploy/skep-provision.service", "§10 step 9"),
        ("scripts/release-pack.sh", "§3 step 1"),
        ("crates/skep-cli/src/shared.rs", "§1 steps 4 and 5"),
        ("README.md", "§3"),
        ("scripts/docker-smoke.sh", "§3 step 3 item 2"),
        (NAME, "§10 step 11"),
        (NAME, "§3 step 3 item 8"),
    ] {
        assert!(
            read.iter().any(|(at, _, cited)| at == file && cited.shown() == shown),
            "the reader no longer reads `{shown}` in {file}: the forms it reads have moved, or the citation has"
        );
    }
    let stale: Vec<String> = read
        .iter()
        .filter(|(_, _, cited)| !resolves(&outline, cited))
        .map(|(file, line, cited)| format!("{file}:{line}: {}", cited.shown()))
        .collect();
    assert!(
        stale.is_empty(),
        "a citation names a section, step or item {NAME} does not have: point it at the step that holds \
         the act, or renumber nothing:\n{}",
        stale.join("\n")
    );
}
