//! THE ARRANGEMENT, CHECKED: what `src/ceremony.rs` and `src/person.rs`
//! promise about where code lives, read off the crate's own source.
//!
//! THE CEREMONY'S LAYERS. Every in-crate module a `src/` file names in code
//! — the leading module segments of each `crate::…`, `super::…` and
//! `self::…` path, a brace group's members each read joined to the path
//! before it — keeps `ceremony`'s rule: outside `ceremony/` a file names no
//! ceremony module, the ceremonies standing on top of the crate; inside it a
//! COMPOSITION names no walk, and a WALK names no walk but its own — its
//! child modules (`claim::hosted`, `recover::loss`) naming their parent
//! included. What two walks share is a composition's. Exempt: `ceremony.rs`
//! naming its own children (the tree itself, not an import); comments, doc
//! links included; and tests — a `tests.rs` file, or everything from an
//! inline `mod tests {` on. A module under `ceremony/` in neither row of
//! [`WALKS`] and [`COMPOSITIONS`] fails until it is placed, and placing it
//! is the decision those two rows record.
//!
//! THE SCRIPTED PERSON, GATED: `person::scripted` compiles only under the
//! `test-hooks` feature (or `test`) — the second test below.
//!
//! THE SEARCH HALF, GATED: `search` compiles only under the `search` feature
//! — OFF by default, so the default build exports no feed consumer and
//! `client.md` §1.1's fence holds of it as written — the third test below.
//!
//! THE MERGE, GATED: `merge` compiles only under the `merge` feature — OFF
//! by default, so the default build holds no merge — the fourth test below;
//! and `history`, the restore over the merge's reader, under the same
//! feature — the fifth.
//!
//! THE TEST TRUST ROOT, GATED: the one judge of a server's certificate
//! beside the platform's trust store, `dial.rs`'s `test_root`, compiles only
//! under `tls` and `test-hooks` together, and no manifest turns `test-hooks`
//! on for a build that ships — so no shipped dialer can trust a root the
//! platform does not — the sixth test below.
//!
//! ONE EXCHANGE, SAID ONCE: `dial.rs`'s `tls` arm has one list of the key
//! exchanges taken and one of the versions, each of one member, and one place
//! where a configuration begins; no other code of the workspace names the TLS
//! library or another, and the dialer reads no variable — so there is no way
//! round it — the seventh test below.
//!
//! THE APPROVAL'S HOLD, GATED: the console's one test seam, the hold inside
//! an approval that a suite sends a signal at (`ceremony/console.rs`'s
//! `hooks`), compiles only under `test-hooks`, its module and its one call
//! each under the gate, and nothing else names it — the eighth test below.
//!
//! THE RESTORE OVER THE MERGE, ONE WAY: no file of `merge` names `history`
//! in code, so what the two share — the reader, the records' read, the
//! mapping of an image and the spelling and the judgement of the one write
//! — is the merge's, which `history` names through `merge/shared.rs` — the
//! ninth test below.
//!
//! THE FILE TREE, GATED: `meta` and `tree` compile only under the `tree`
//! feature — OFF by default and turned on by no other feature, so the
//! default build reads no project's names and no file — the tenth test
//! below.
//!
//! THE FORMS UNDER THE TREE, ONE WAY: no file of `meta` names `tree` in
//! code, so the links that say what a file is called stand without a
//! snapshot, a piece or a state, for an arrangement that has none — the
//! eleventh test below.
//!
//! ONE START OF GIT: no code of the crate starts a process, so a project's
//! files are read through `skep-git` alone, whose start is the one that lets
//! no variable of the machine's change git's answer and fetches nothing.

use std::path::{Path, PathBuf};

/// The walks, one gesture each.
const WALKS: &[&str] = &["accept", "claim", "console", "enroll", "handoff", "hire", "recover", "retire", "rotate"];

/// The compositions every walk runs over.
const COMPOSITIONS: &[&str] =
    &["allow_line", "backup", "deposit", "enumerate", "first_session", "handshake", "import", "line", "payload", "policy", "preview", "reads", "registration", "registry_record", "standing", "trail"];

#[test]
fn a_walk_names_no_other_walk_and_a_composition_names_none() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    files.sort();
    let modules: Vec<String> = files.iter().map(|f| module_of(&src, f)).collect();
    for row in WALKS.iter().chain(COMPOSITIONS) {
        assert!(
            modules.iter().any(|m| *m == format!("ceremony::{row}")),
            "row `{row}` names no module under src/ceremony/: drop it"
        );
    }
    let mut faults = Vec::new();
    for (file, module) in files.iter().zip(&modules) {
        if file.file_name().is_some_and(|n| n == "tests.rs") {
            continue;
        }
        let path = file.strip_prefix(&src).unwrap().display().to_string();
        let from = place(module);
        match from {
            Place::Root => continue, // the tree itself
            Place::Under(row) if !WALKS.contains(&row) && !COMPOSITIONS.contains(&row) => {
                faults.push(format!(
                    "src/{path}: `{module}` is in neither row: place it among WALKS or COMPOSITIONS"
                ));
                continue;
            }
            _ => {}
        }
        let text = std::fs::read_to_string(file).unwrap();
        let code: Vec<(usize, &str)> = code_lines(&text).collect();
        for (n, named_path) in named_paths(&code) {
            let Some(target) = resolve(module, &named_path) else { continue };
            let at = format!("src/{path}:{n}");
            match (from, place(&target)) {
                (_, Place::Outside) => {}
                (Place::Outside, _) => {
                    faults.push(format!("{at}: `{module}` names `{target}` — nothing outside `ceremony` names it"))
                }
                (Place::Under(own), Place::Under(named)) if named != own && WALKS.contains(&named) => {
                    let who = if WALKS.contains(&own) { "a walk names another walk" } else { "a composition names a walk" };
                    faults.push(format!("{at}: `{module}` names `{target}` — {who}"));
                }
                _ => {}
            }
        }
    }
    assert!(faults.is_empty(), "the ceremony's layers; these lines cross them:\n{}", faults.join("\n"));
}

/// THE SCRIPTED PERSON, GATED: `person::scripted`, the test double of the
/// `Person` seam, compiles only under `test-hooks` (or `test`), gated on its
/// `mod` line in `src/person.rs`. `Cargo.toml`'s `test-hooks` card promises
/// a build that compiles no test compiles none of it; the gate's
/// `--features acting` check proves the library COMPILES without the
/// feature, never that the module is not in it — a dropped gate still
/// compiles, and ships, with every other test green.
#[test]
fn the_scripted_person_compiles_only_under_test_hooks() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    assert!(src.join("person/scripted.rs").is_file(), "src/person/scripted.rs: the module this check reads has moved");
    let text = std::fs::read_to_string(src.join("person.rs")).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.trim().ends_with("mod scripted;"))
        .expect("src/person.rs declares `mod scripted;`: the declaration this check reads has moved");
    let gated = lines[..at].iter().rev().take_while(|l| l.trim_start().starts_with("#[")).any(|l| is_gate(l.trim()));
    assert!(gated, "src/person.rs:{}: `{}` compiles without `test-hooks`", at + 1, lines[at].trim());
}

/// THE SEARCH HALF, GATED (`client.md` §1.1, §4e; the `search` feature's
/// card in `Cargo.toml`): `pub mod search;` in `src/lib.rs` is gated on the
/// `search` feature, which the manifest leaves OFF by default, so the
/// default build of the library exports no `search` module — no feed
/// consumer, no content read — and the shell turns it on as it turns `tls`
/// on. The gate's `--no-default-features` and `--features acting` checks
/// prove the library COMPILES without it; this test proves the module is
/// not IN it.
#[test]
fn the_search_module_compiles_only_under_the_search_feature_which_is_off_by_default() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(root.join("src/search.rs").is_file(), "src/search.rs: the module this check reads has moved");
    let text = std::fs::read_to_string(root.join("src/lib.rs")).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.trim() == "pub mod search;")
        .expect("src/lib.rs declares `pub mod search;`: the declaration this check reads has moved");
    let gate = lines[..at].iter().rev().take_while(|l| l.trim_start().starts_with("#[")).find(|l| l.contains(r#"feature = "search""#) && l.trim().starts_with("#[cfg(") && !l.contains("not("));
    assert!(gate.is_some(), "src/lib.rs:{}: `pub mod search;` compiles without the `search` feature", at + 1);
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let default = manifest.lines().find(|l| l.trim_start().starts_with("default =")).expect("a `default` feature line");
    assert!(!default.contains("search"), "Cargo.toml: `search` is on by default: {default}");
    assert!(manifest.lines().any(|l| l.trim_start().starts_with("search = [") && l.contains("\"acting\"") && l.contains("dep:skep-search")), "Cargo.toml: the `search` feature implies `acting` and turns the optional skep-search on");
    let search_dep = manifest.lines().find(|l| l.trim_start().starts_with("skep-search = {") && l.contains("optional = true")).expect("skep-search is an OPTIONAL normal dependency");
    let _ = search_dep;
}

/// THE MERGE, GATED (the design's merge record §7; the `merge` feature's
/// card in `Cargo.toml`): `pub mod merge;` in `src/lib.rs` is gated on the
/// `merge` feature, which the manifest leaves OFF by default and which
/// implies `acting`, so the default build of the library exports no `merge`
/// module — no composition, no gap report — and the editor's shell turns it
/// on as it turns `search` on. The gate's `--no-default-features` and
/// `--features acting` checks prove the library COMPILES without it; this
/// test proves the module is not IN it.
#[test]
fn the_merge_module_compiles_only_under_the_merge_feature_which_is_off_by_default() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(root.join("src/merge.rs").is_file(), "src/merge.rs: the module this check reads has moved");
    let text = std::fs::read_to_string(root.join("src/lib.rs")).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.trim() == "pub mod merge;")
        .expect("src/lib.rs declares `pub mod merge;`: the declaration this check reads has moved");
    let gate = lines[..at].iter().rev().take_while(|l| l.trim_start().starts_with("#[")).find(|l| l.contains(r#"feature = "merge""#) && l.trim().starts_with("#[cfg(") && !l.contains("not("));
    assert!(gate.is_some(), "src/lib.rs:{}: `pub mod merge;` compiles without the `merge` feature", at + 1);
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let default = manifest.lines().find(|l| l.trim_start().starts_with("default =")).expect("a `default` feature line");
    assert!(!default.contains("merge"), "Cargo.toml: `merge` is on by default: {default}");
    assert!(manifest.lines().any(|l| l.trim_start().starts_with("merge = [") && l.contains("\"acting\"")), "Cargo.toml: the `merge` feature implies `acting`");
}

/// THE RESTORE, GATED WITH THE MERGE (`client.md` §4b.1's `history.restore`
/// row; B3-S7): `pub mod history;` in `src/lib.rs` is gated on the `merge`
/// feature, whose reader and one write it rides, so the default build of the
/// library exports no restore either.
#[test]
fn the_history_module_compiles_only_under_the_merge_feature() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(root.join("src/history.rs").is_file(), "src/history.rs: the module this check reads has moved");
    let text = std::fs::read_to_string(root.join("src/lib.rs")).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.trim() == "pub mod history;")
        .expect("src/lib.rs declares `pub mod history;`: the declaration this check reads has moved");
    let gate = lines[..at].iter().rev().take_while(|l| l.trim_start().starts_with("#[")).find(|l| l.contains(r#"feature = "merge""#) && l.trim().starts_with("#[cfg(") && !l.contains("not("));
    assert!(gate.is_some(), "src/lib.rs:{}: `pub mod history;` compiles without the `merge` feature", at + 1);
}

/// Checks that no shipped build can trust a root the platform does not.
///
/// The dialer judges a server's certificate by the platform's trust store.
/// The one other judge is the test trust root, `dial.rs`'s `test_root`
/// module inside its `tls` arm: a suite hands a dialer one certificate and
/// that dialer trusts it alone. This holds the seam to `test-hooks`
/// (SP-28), in four parts.
///
/// 1. The module is gated on its `mod` line, inside the `tls`-gated arm.
/// 2. Every code line of `src/dial.rs` outside the module that names it —
///    the field that holds a root, that field's one initializer, the
///    handshake's choice of judge — stands directly under a gate: on
///    `test-hooks` inside the arm, on `tls` and `test-hooks` together
///    outside it.
/// 3. No code line under `src/` outside the module names a root store or a
///    certificate verifier of the crate's own: the platform's verifier is
///    reached through `rustls-platform-verifier` alone.
/// 4. `Cargo.toml` leaves `test-hooks` off by default and lets no other
///    feature turn it on, and every workspace manifest that names
///    `skep-client` with `test-hooks` does so under `[dev-dependencies]`,
///    which a build that compiles no test never reads.
///
/// The gate's `--features` checks prove the library and the `skep` binary
/// compile without the seam; this proves the seam is not in them. Each part
/// asserts it found the lines it reads (SP-29).
#[test]
fn the_test_trust_root_compiles_only_under_tls_and_test_hooks() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(root.join("src/dial.rs")).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let attributes_above = |at: usize| lines[..at].iter().rev().take_while(|l| l.trim_start().starts_with("#[")).map(|l| l.trim()).collect::<Vec<_>>();
    let on_test_hooks = |a: &str| a == r#"#[cfg(feature = "test-hooks")]"# || a == r#"#[cfg(all(feature = "tls", feature = "test-hooks"))]"#;
    let on_both = |a: &str| a == r#"#[cfg(all(feature = "tls", feature = "test-hooks"))]"#;

    // 1 — the arm, and the module inside it.
    let arm = lines
        .iter()
        .position(|l| *l == "mod tls {")
        .filter(|at| attributes_above(*at) == [r#"#[cfg(feature = "tls")]"#])
        .expect("src/dial.rs opens its `tls` arm with `#[cfg(feature = \"tls\")] mod tls {`: the arm this check reads has moved");
    let arm_end = arm + lines[arm..].iter().position(|l| *l == "}").expect("the `tls` arm closes");
    let module = lines
        .iter()
        .position(|l| l.trim().ends_with("mod test_root {"))
        .expect("src/dial.rs declares `mod test_root {`: the module this check reads has moved");
    let indent = &lines[module][..lines[module].len() - lines[module].trim_start().len()];
    let module_end = module + lines[module..].iter().position(|l| *l == format!("{indent}}}")).expect("the `test_root` module closes");
    assert!(arm < module && module_end < arm_end, "src/dial.rs:{}: `mod test_root` stands outside the `tls` arm", module + 1);
    assert!(
        attributes_above(module).iter().any(|a| on_test_hooks(a)),
        "src/dial.rs:{}: `{}` compiles without `test-hooks`",
        module + 1,
        lines[module].trim()
    );

    // 2 — the lines outside the module that name it.
    let names_the_seam = |l: &str| ["test_root", "TestRoot"].iter().any(|name| l.contains(name));
    let mut outside = 0;
    for (n, line) in code_lines(&text).filter(|(n, _)| !(module + 1..=module_end + 1).contains(n)) {
        if !names_the_seam(line) {
            continue;
        }
        outside += 1;
        let in_the_arm = (arm + 1..=arm_end + 1).contains(&n);
        let gated = attributes_above(n - 1).iter().any(|a| if in_the_arm { on_test_hooks(a) } else { on_both(a) });
        assert!(gated, "src/dial.rs:{n}: `{}` names the test trust root and compiles without `test-hooks`", line.trim());
    }
    assert_eq!(outside, 3, "src/dial.rs names the test trust root outside its module on {outside} lines: the field, its one initializer and the handshake's choice are the three this check knows");

    // 3 — no root store and no verifier of the crate's own, anywhere else.
    let judges = ["RootCertStore", "with_root_certificates", "dangerous()", "with_custom_certificate_verifier", "ServerCertVerifier", "new_with_extra_roots", "add_parsable_certificates"];
    assert!(
        lines[module..=module_end].iter().any(|l| l.contains("RootCertStore")),
        "the `test_root` module no longer builds its root store: the names this check refuses elsewhere have moved"
    );
    let src = root.join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let mut faults = Vec::new();
    for file in &files {
        let source = std::fs::read_to_string(file).unwrap();
        let is_dial = file == &src.join("dial.rs");
        for (n, line) in code_lines(&source) {
            if is_dial && (module + 1..=module_end + 1).contains(&n) {
                continue;
            }
            if let Some(judge) = judges.iter().find(|judge| line.contains(**judge)) {
                faults.push(format!("{}:{n}: `{judge}`", file.strip_prefix(root).unwrap().display()));
            }
        }
    }
    assert!(faults.is_empty(), "a certificate's judge beside the platform's, outside the test trust root:\n{}", faults.join("\n"));

    // 4 — the manifests.
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let feature_lines: Vec<&str> = manifest
        .lines()
        .skip_while(|l| l.trim() != "[features]")
        .skip(1)
        .take_while(|l| !l.starts_with('['))
        .filter(|l| !l.trim_start().starts_with('#') && l.contains(" = ["))
        .collect();
    assert!(feature_lines.iter().any(|l| l.starts_with("test-hooks = [")), "Cargo.toml no longer declares `test-hooks`");
    assert!(feature_lines.iter().any(|l| l.starts_with("default = [")), "Cargo.toml no longer declares `default`");
    for line in &feature_lines {
        assert!(
            line.starts_with("test-hooks = [") || !line.contains("test-hooks"),
            "Cargo.toml: a feature other than `test-hooks` turns it on: {line}"
        );
    }
    let crates = root.parent().expect("the workspace's crates directory");
    let (mut dev_lines, mut shipped) = (0, Vec::new());
    for entry in std::fs::read_dir(crates).unwrap() {
        let path = entry.unwrap().path().join("Cargo.toml");
        let Ok(manifest) = std::fs::read_to_string(&path) else { continue };
        let mut table = "";
        for line in manifest.lines() {
            let line = line.trim();
            if line.starts_with('[') {
                table = line;
            } else if !line.starts_with('#') && line.contains("skep-client") && line.contains("test-hooks") {
                if table == "[dev-dependencies]" {
                    dev_lines += 1;
                } else {
                    shipped.push(format!("{} {table}: {line}", path.strip_prefix(crates).unwrap().display()));
                }
            }
        }
    }
    assert!(dev_lines >= 2, "{dev_lines} `[dev-dependencies]` lines name `skep-client` with `test-hooks`: this crate's own and a suite's are the least this check reads");
    assert!(shipped.is_empty(), "a build that ships turns `skep-client`'s `test-hooks` on:\n{}", shipped.join("\n"));
}

/// Checks that the exchanges a connection may be made by are said in one place.
///
/// The dialer's `tls` arm holds `EXCHANGES`, X25519 with ML-KEM-768 alone, and
/// `VERSIONS`, TLS 1.3 alone, and one line each at which a configuration is
/// begun, its exchanges are set and its versions are set. Each is counted, so a
/// second configuration, a fallback or a wider list is a red test. No other
/// code line under any crate's `src/` names the TLS library, or another one, the
/// dialer reads no variable, and the workspace's manifest asks for neither
/// TLS 1.2 nor a second provider. Each part finds the lines that it reads
/// (SP-29).
#[test]
fn the_key_exchanges_taken_are_said_in_one_place_and_nothing_goes_round_it() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dial = root.join("src/dial.rs");
    let text = std::fs::read_to_string(&dial).unwrap();
    let naming = |what: &str| code_lines(&text).filter(|(_, l)| l.contains(what)).map(|(_, l)| l.trim().to_string()).collect::<Vec<_>>();
    assert_eq!(naming("kx_group::"), ["const EXCHANGES: [&dyn SupportedKxGroup; 1] = [aws_lc_rs::kx_group::X25519MLKEM768];"]);
    assert_eq!(naming("rustls::version::"), ["const VERSIONS: [&SupportedProtocolVersion; 1] = [&rustls::version::TLS13];"]);
    for once in ["kx_groups", "default_provider()", "ClientConfig::builder", "with_protocol_versions("] {
        assert_eq!(naming(once).len(), 1, "src/dial.rs: `{once}` stands once, where a configuration begins: {:?}", naming(once));
    }
    assert_eq!(naming("EXCHANGES").len(), 2, "the list, and its one reader: {:?}", naming("EXCHANGES"));
    assert_eq!(naming("VERSIONS").len(), 2, "the list, and its one reader: {:?}", naming("VERSIONS"));
    for never in ["with_safe_default_protocol_versions", "install_default", "get_default", "TLS12", "env::", "option_env!"] {
        assert_eq!(naming(never), Vec::<String>::new(), "src/dial.rs: a way round the one exchange");
    }

    let crates = root.parent().expect("the workspace's crates directory");
    let (mut read, mut faults) = (0, Vec::new());
    for entry in std::fs::read_dir(crates).unwrap() {
        let src = entry.unwrap().path().join("src");
        let mut files = Vec::new();
        if src.is_dir() {
            rust_files(&src, &mut files);
        }
        for file in files.iter().filter(|file| **file != dial) {
            read += 1;
            let source = std::fs::read_to_string(file).unwrap();
            for (n, line) in code_lines(&source) {
                if ["rustls::", "aws_lc_rs", "native_tls", "openssl::", "reqwest::", "ureq::", "hyper::"].iter().any(|tls| line.contains(tls)) {
                    faults.push(format!("{}:{n}: `{}`", file.display(), line.trim()));
                }
            }
        }
    }
    assert!(read > 100, "the workspace's sources have moved: {read} files read");
    assert!(faults.is_empty(), "a TLS library named beside the one dialer:\n{}", faults.join("\n"));

    let manifest = std::fs::read_to_string(crates.parent().expect("the workspace").join("Cargo.toml")).unwrap();
    let asked: Vec<&str> = manifest.lines().filter(|l| l.starts_with("rustls = ")).collect();
    assert_eq!(asked, [r#"rustls = { version = "0.23", default-features = false, features = ["aws_lc_rs", "std"] }"#]);
}

/// Checks that the hold inside an approval compiles only under `test-hooks`.
///
/// The console's one test seam is `ceremony/console.rs`'s `hooks` module: a
/// suite stops an approval between its mint and its binding through the
/// variable `SKEP_TEST_HOLD_APPROVAL`, to send the process a signal there.
/// A shipped console that read the variable could be held by its
/// environment, so this holds the seam to `test-hooks` (SP-28), in three
/// parts, and fails where it finds neither the module nor the call (SP-29).
///
/// 1. The module is gated on its `mod` line.
/// 2. Its one call, in `ceremony/console/answer.rs`, stands directly under
///    a gate.
/// 3. No other code line under `src/` names the hold or its variable.
#[test]
fn the_approvals_hold_compiles_only_under_test_hooks() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let directly_gated = |lines: &[&str], at: usize| lines[..at].iter().rev().take_while(|l| l.trim_start().starts_with("#[")).any(|l| is_gate(l.trim()));
    let console = std::fs::read_to_string(src.join("ceremony/console.rs")).unwrap();
    let lines: Vec<&str> = console.lines().collect();
    let module = lines
        .iter()
        .position(|l| l.trim() == "pub(crate) mod hooks {")
        .expect("src/ceremony/console.rs declares `pub(crate) mod hooks {`: the module this check reads has moved");
    let end = module + lines[module..].iter().position(|l| *l == "}").expect("the module closes at a `}` in the first column");
    assert!(directly_gated(&lines, module), "src/ceremony/console.rs:{}: the approval's hold compiles without `test-hooks`", module + 1);

    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let (mut calls, mut faults) = (0usize, Vec::new());
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap();
        let shown = file.strip_prefix(&src).unwrap().display().to_string();
        let lines: Vec<&str> = text.lines().collect();
        for (n, line) in lines.iter().enumerate() {
            let code = line.split(" //").next().unwrap_or(line);
            let names = code.contains("hold_after_the_mint") || code.contains("SKEP_TEST_HOLD_APPROVAL");
            if !names || line.trim_start().starts_with("//") || (shown == "ceremony/console.rs" && (module..=end).contains(&n)) {
                continue;
            }
            if shown == "ceremony/console/answer.rs" && code.trim() == "super::hooks::hold_after_the_mint();" && directly_gated(&lines, n) {
                calls += 1;
            } else {
                faults.push(format!("src/{shown}:{}: `{}` names the approval's hold outside a `test-hooks` gate", n + 1, line.trim()));
            }
        }
    }
    assert!(faults.is_empty(), "the approval's hold is a test seam (SP-28):\n{}", faults.join("\n"));
    assert_eq!(calls, 1, "the hold is called once, under its gate, in src/ceremony/console/answer.rs: the call this check reads has moved");
}

/// Checks that no file of `merge` names `history` in code.
///
/// The restore rides the merge (`src/merge/shared.rs`, the one list of what
/// it takes), so an item both need is the merge's and `history` re-exports
/// it; an import the other way would make the two one cycle. Comments are
/// exempt, doc links included, and so are the merge's own suites.
#[test]
fn no_file_of_the_merge_names_the_history_module() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    assert!(src.join("history.rs").is_file(), "src/history.rs: the module this check reads has moved");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    files.sort();
    let (mut read, mut faults) = (0, Vec::new());
    for file in &files {
        let module = module_of(&src, file);
        let of_the_merge = module == "merge" || module.starts_with("merge::");
        if !of_the_merge || module == "merge::tests" || module.starts_with("merge::tests::") {
            continue;
        }
        read += 1;
        let text = std::fs::read_to_string(file).unwrap();
        let code: Vec<(usize, &str)> = code_lines(&text).collect();
        for (n, named_path) in named_paths(&code) {
            let Some(target) = resolve(&module, &named_path) else { continue };
            if target == "history" || target.starts_with("history::") {
                let path = file.strip_prefix(&src).unwrap().display();
                faults.push(format!("src/{path}:{n}: `{module}` names `{target}`"));
            }
        }
    }
    assert!(read > 0, "src/merge.rs and src/merge/: the files this check reads have moved");
    assert!(faults.is_empty(), "the restore rides the merge, never the merge the restore; these lines name `history`:\n{}", faults.join("\n"));
}

/// Checks that `change`, `media`, `meta` and `tree` compile only under the `tree`
/// feature, which nothing turns on by default.
///
/// The library's default build reads no content but credential records
/// (`src/lib.rs`), and these four read a project's names and its files. Each
/// stands behind the feature on its own `mod` line. The manifest leaves the
/// feature out of `default` and out of every other feature, so an embedder
/// gets them by its name alone; it implies `acting`, whose signed body a
/// link's form gives. The gate's `--features tree` check proves that the
/// library compiles with it alone; this one that a build without it holds
/// none of the four.
#[test]
fn the_tree_meta_media_and_change_modules_compile_only_under_the_tree_feature_which_is_off_by_default() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(root.join("src/lib.rs")).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    for module in ["change", "media", "meta", "tree"] {
        assert!(root.join(format!("src/{module}.rs")).is_file(), "src/{module}.rs: the module this check reads has moved");
        let declared = format!("pub mod {module};");
        let at = lines.iter().position(|l| l.trim() == declared).unwrap_or_else(|| panic!("src/lib.rs declares `{declared}`: the declaration this check reads has moved"));
        let gate = lines[..at].iter().rev().take_while(|l| l.trim_start().starts_with("#[")).find(|l| l.trim() == r#"#[cfg(feature = "tree")]"#);
        assert!(gate.is_some(), "src/lib.rs:{}: `{declared}` compiles without the `tree` feature", at + 1);
    }
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let features: Vec<&str> = manifest.lines().skip_while(|l| l.trim() != "[features]").skip(1).take_while(|l| !l.starts_with('[')).filter(|l| !l.trim_start().starts_with('#')).collect();
    let tree = features.iter().find(|l| l.starts_with("tree = [")).expect("Cargo.toml declares the `tree` feature: the line this check reads has moved");
    assert!(tree.contains("\"acting\""), "Cargo.toml: the `tree` feature implies `acting`: {tree}");
    assert!(features.iter().any(|l| l.starts_with("default =")), "a `default` feature line");
    let on: Vec<&&str> = features.iter().filter(|l| !l.starts_with("tree =") && l.contains("\"tree\"")).collect();
    assert!(on.is_empty(), "Cargo.toml: another feature turns `tree` on: {on:?}");
}

/// Checks that every signer of the shipped crates is the one that checks
/// itself (SIGNED-OPS-1845).
///
/// A caller holds a [`Signer`](skep_client::sign::Signer), and a type of
/// another make could sign unchecked behind it. So the types that are one,
/// over every crate's `src`, its test files aside, are counted: the hybrid
/// signer, whose `sign` is its own, and a box and a reference, which forward
/// to what they hold.
#[test]
fn every_signer_is_the_hybrid_signer_or_a_pointer_to_one() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for krate in std::fs::read_dir(&crates).unwrap() {
        let src = krate.unwrap().path().join("src");
        if src.is_dir() {
            rust_files(&src, &mut files);
        }
    }
    let mut found = Vec::new();
    for file in files.iter().filter(|f| !f.ends_with("tests.rs") && !f.components().any(|c| c.as_os_str() == "tests")) {
        let text = std::fs::read_to_string(file).unwrap();
        let mut signs_for = None;
        for (_, line) in code_lines(&text) {
            if line.starts_with("impl") {
                signs_for = line.split_once("Signer for ").map(|(_, of)| of.trim_end_matches(" {").to_string());
            } else if let (Some(of), true) = (&signs_for, line.contains("sign(self, payload)") || line.contains(".sign(payload)")) {
                found.push(format!("{of}: {}", line.trim()));
            }
        }
        let implemented = code_lines(&text).filter(|(_, line)| line.starts_with("impl") && line.contains("Signer for ")).count();
        assert!(implemented == 0 || file.ends_with("skep-client/src/sign.rs"), "{} makes a signer of its own", file.display());
        assert!(implemented == 0 || implemented == found.len(), "{}: a signer that forwards to none: {found:?}", file.display());
    }
    assert_eq!(found, ["HybridSigner: HybridSigner::sign(self, payload)", "Box<S>: (**self).sign(payload)", "&S: (**self).sign(payload)"]);
}

/// Checks that every client that publishes links the parser of a cell and the
/// matcher of the check for secrets, and every client that signs what the signs
/// of a line are made by, that one built without the `tree` feature
/// links nothing else of a stored file, and that no client links a crate of
/// the daemon's.
///
/// `skep-cell`, the parser the daemon reads a cell by too, `regex` and `blake3`
/// are optional, and `acting` alone names them: what publishes asks the check
/// first, which has to know a cell and the fingerprint an owner's line is made
/// of, and a build that only reads links none of them. So it is with `scrypt`,
/// `hmac` and `sha2`, by which a line is answered (`ceremony::line`). What reads and keeps a
/// project's files, `skep-git`, `sha1`, `unicode-normalization` and `rustix`,
/// are optional too, and the `tree` feature alone names them. None of the crates the daemon
/// keeps its stores and its world in is a dependency at all: the parser
/// stands beneath them, so taking it takes none of them.
#[test]
fn every_client_that_publishes_links_the_cells_parser_and_none_links_the_daemon() {
    let manifest = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    let table = |name: &str| manifest.lines().skip_while(|l| l.trim() != name).skip(1).take_while(|l| !l.starts_with('[')).filter(|l| !l.trim_start().starts_with('#') && l.contains('=')).collect::<Vec<_>>();
    let named = |line: &str| line.split(['=', '.']).next().unwrap().trim().to_string();
    let (features, dependencies) = (table("[features]"), table("[dependencies]"));
    let acting = ["skep-cell", "regex", "blake3", "scrypt", "hmac", "sha2"].map(|own| (own, &["acting"][..]));
    let tree = ["skep-git", "sha1", "unicode-normalization", "rustix"].map(|own| (own, &["tree"][..]));
    for (own, by) in acting.into_iter().chain(tree) {
        let line = dependencies.iter().find(|line| named(line) == own).unwrap_or_else(|| panic!("Cargo.toml: no dependency on `{own}`: the line this check reads has moved"));
        assert!(line.contains("optional = true"), "Cargo.toml: `{own}` is linked by every build: {line}");
        let naming: Vec<String> = features.iter().filter(|line| line.contains(&format!("{own}\""))).map(|line| named(line)).collect();
        assert_eq!(naming, by, "Cargo.toml: the features that turn `{own}` on");
    }
    let daemons = ["skepd", "skep-core", "skep-media", "skep-blobs", "skep-engine", "skep-febe", "skep-kernel", "skep-namespace", "skep-content", "skep-arrangement", "skep-links", "skep-retrieval", "skep-discovery", "skep-coordination"];
    let linked: Vec<String> = dependencies.iter().map(|line| named(line)).filter(|name| daemons.contains(&name.as_str())).collect();
    assert!(linked.is_empty(), "Cargo.toml: the client links the daemon's own: {linked:?}");
}

/// Checks that no build of the daemon holds the check for secrets.
///
/// It judges on the machine an act is made from, and the board asks nothing of
/// it. The library that holds it is reached from no crate the daemon links:
/// each manifest is read, the daemon's first and then each crate of the
/// workspace that one names in turn, and none has the library among its
/// `[dependencies]`. The daemon's own suite takes it, which shows that the
/// reader finds it where it stands.
#[test]
fn no_crate_that_the_daemon_links_holds_the_check_for_secrets() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("the crates' folder").to_path_buf();
    let named_in = |name: &str, table: &str| -> Vec<String> {
        let manifest = std::fs::read_to_string(crates.join(name).join("Cargo.toml")).unwrap();
        let lines = manifest.lines().skip_while(|l| l.trim() != table).skip(1).take_while(|l| !l.starts_with('['));
        lines.filter(|l| !l.trim_start().starts_with('#') && l.contains('=')).map(|l| l.split(['=', '.']).next().unwrap().trim().to_string()).collect()
    };
    assert!(named_in("skepd", "[dev-dependencies]").iter().any(|name| name == "skep-client"), "crates/skepd/Cargo.toml: the daemon's suite takes the client: the line this check reads has moved");
    let (mut linked, mut to_read) = (Vec::new(), vec!["skepd".to_string()]);
    while let Some(name) = to_read.pop() {
        for named in named_in(&name, "[dependencies]") {
            assert_ne!(named, "skep-client", "crates/{name}/Cargo.toml: the daemon would link the check for secrets");
            if named.starts_with("skep-") && !linked.contains(&named) {
                linked.push(named.clone());
                to_read.push(named);
            }
        }
    }
    assert!(linked.len() > 5, "the daemon links crates of this workspace, and this check read none: {linked:?}");
}

/// Checks that the notice of what is taken from others goes out with the
/// binaries.
///
/// The forms of the services' tokens are another project's work, and its
/// license asks that its copyright line and its permission notice stand in
/// every copy. The archive a person downloads is one.
#[test]
fn the_notice_of_what_is_taken_from_others_goes_out_beside_the_binaries() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let notice = std::fs::read_to_string(root.join("THIRD-PARTY.md")).unwrap();
    for held in ["gitleaks", "v8.30.1", "112", "Copyright (c) 2019 Zachary Rice", "The above copyright notice and this permission notice shall be included in all\ncopies or substantial portions of the Software.", "WITHOUT WARRANTY OF ANY KIND"] {
        assert!(notice.contains(held), "THIRD-PARTY.md holds no {held:?}");
    }
    let script = std::fs::read_to_string(root.join("../../scripts/release-pack.sh")).unwrap();
    let copied = script.lines().find(|l| l.starts_with("cp LICENSE-MIT ")).expect("scripts/release-pack.sh copies the licences: the line this check reads has moved");
    assert!(copied.contains("crates/skep-client/THIRD-PARTY.md"), "scripts/release-pack.sh packs the licences without the notice: {copied}");
}

/// Checks that no file of `media` names `tree` in code.
///
/// A file a board keeps whole is no part of a file tree: a caller that places
/// a picture takes `media` alone, and an import the other way would make the
/// two one cycle, the tree's reader fetching by it. Comments are exempt, doc
/// links included.
#[test]
fn no_file_of_the_media_module_names_the_tree_module() {
    let (read, paths, faults) = naming_the_tree("media");
    assert!(read > 0 && paths > 0, "src/media.rs and src/media/: the files this check reads have moved, or it no longer reads the paths they name");
    assert!(faults.is_empty(), "a stored file knows nothing of a tree; these lines name `tree`:\n{}", faults.join("\n"));
}

/// Reads every file of the module `of`, and returns how many there are, how
/// many in-crate paths their code names, and each line that names `tree`.
fn naming_the_tree(of: &str) -> (usize, usize, Vec<String>) {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    assert!(src.join("tree.rs").is_file(), "src/tree.rs: the module this check reads has moved");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    files.sort();
    let (mut read, mut paths, mut faults) = (0, 0, Vec::new());
    for file in &files {
        let module = module_of(&src, file);
        if module != of && !module.starts_with(&format!("{of}::")) {
            continue;
        }
        read += 1;
        let text = std::fs::read_to_string(file).unwrap();
        let code: Vec<(usize, &str)> = code_lines(&text).collect();
        for (n, named_path) in named_paths(&code) {
            let Some(target) = resolve(&module, &named_path) else { continue };
            paths += 1;
            if target == "tree" || target.starts_with("tree::") {
                let path = file.strip_prefix(&src).unwrap().display();
                faults.push(format!("src/{path}:{n}: `{module}` names `{target}`"));
            }
        }
    }
    (read, paths, faults)
}

/// Checks that no file of `meta` names `tree` in code.
///
/// What a snapshot is, and that a state is made of links, is the tree's to
/// know (LINK-TYPES-1290): an arrangement that holds the same links and no
/// snapshot takes `meta` alone, and an import the other way would make the
/// two one cycle. Comments are exempt, doc links included. The module's own
/// tests are not: what they need of a tree is a tree's to test.
#[test]
fn no_file_of_the_meta_module_names_the_tree_module() {
    let (read, paths, faults) = naming_the_tree("meta");
    assert!(read > 0 && paths > 0, "src/meta.rs and src/meta/: the files this check reads have moved, or it no longer reads the paths they name");
    assert!(faults.is_empty(), "the forms of the name links know nothing of a state; these lines name `tree`:\n{}", faults.join("\n"));
}

/// Checks that no code of the crate starts a process of its own.
///
/// `skep-git` holds the one start of git (TREE-RECORD-1094): it clears what the
/// environment would change in an answer and lets git fetch nothing. A git
/// started beside it would have neither, and its answers would look the same.
/// The scan is shown to see a start: it is put to that crate's root, which
/// holds the one there is. A `tests.rs` file is exempt, since a test starts
/// git to make its repository and a child of its own to run in.
#[test]
fn no_code_of_the_crate_starts_a_git_of_its_own() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let starts = |file: &Path| -> Vec<usize> {
        let text = std::fs::read_to_string(file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
        code_lines(&text).filter(|(_, line)| line.contains("Command::new") || line.contains("process::Command")).map(|(n, _)| n).collect()
    };
    let runner = starts(&root.join("../skep-git/src/lib.rs"));
    assert_eq!(runner.len(), 1, "crates/skep-git/src/lib.rs: the one start of git this scan must find, and no other: lines {runner:?}");
    let src = root.join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    files.retain(|file| file.file_name().is_some_and(|name| name != "tests.rs"));
    assert!(files.iter().any(|file| file.ends_with("tree/source/folder.rs")), "src/tree/source/folder.rs: the reader of a folder has moved");
    let faults: Vec<String> = files.iter().flat_map(|file| starts(file).into_iter().map(|n| format!("src/{}:{n}", file.strip_prefix(&src).unwrap().display())).collect::<Vec<_>>()).collect();
    assert!(faults.is_empty(), "git is started by `skep-git` alone; these lines start a process:\n{}", faults.join("\n"));
}

/// Where a module stands against the ceremony.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place<'a> {
    /// Outside `ceremony`.
    Outside,
    /// `ceremony` itself.
    Root,
    /// Under `ceremony`, in the subtree of this child.
    Under(&'a str),
}

fn place(module: &str) -> Place<'_> {
    match module.strip_prefix("ceremony") {
        Some("") => Place::Root,
        Some(rest) => match rest.strip_prefix("::") {
            Some(rest) => Place::Under(rest.split("::").next().unwrap_or(rest)),
            None => Place::Outside,
        },
        None => Place::Outside,
    }
}

/// One path as written in `module`, resolved to the in-crate module it
/// names: `crate::` starts at the root, `self::` at `module`, each `super::`
/// one step up; the leading lowercase segments after that name the module.
/// A lowercase item riding along (`ceremony::payload::payload_text`) is
/// harmless — a place reads the first segments alone. `None` for a path
/// outside this crate.
fn resolve(module: &str, named_path: &str) -> Option<String> {
    let mut segments = named_path.split("::").filter(|s| !s.is_empty()).peekable();
    let mut base: Vec<&str> = match segments.next() {
        Some("crate") => Vec::new(),
        Some("self") => module.split("::").collect(),
        Some("super") => {
            let mut up: Vec<&str> = module.split("::").collect();
            up.pop();
            up
        }
        _ => return None,
    };
    while segments.peek() == Some(&"super") {
        segments.next();
        base.pop();
    }
    base.extend(segments.take_while(|s| s.starts_with(|c: char| c.is_ascii_lowercase())));
    Some(base.join("::"))
}

/// Every in-crate path the code names, with the line it starts on: each
/// `crate::…`, `super::…` and `self::…` token — a maximal run of identifier
/// characters and `:` — and, where one ends at a brace group (`use
/// crate::ceremony::{deposit::DepositKind, claim::hosted};`, on one line or across
/// several), each member of the group joined to it, a nested group's
/// likewise. The token alone is not enough there: `crate::` names no module
/// and `super::` only the parent, so a group would hide every module its
/// members name.
fn named_paths(code: &[(usize, &str)]) -> Vec<(usize, String)> {
    // One text, and each byte's line, so a group may span lines.
    let mut text = String::new();
    let mut line_of = Vec::new();
    for &(n, line) in code {
        text.push_str(line);
        text.push('\n');
        line_of.resize(text.len(), n);
    }
    let is_path = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b':';
    let bytes = text.as_bytes();
    let mut paths = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !is_path(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_path(bytes[i]) {
            i += 1;
        }
        let token = &text[start..i];
        if !["crate::", "super::", "self::"].iter().any(|root| token.starts_with(root)) {
            continue;
        }
        let after = text[i..].trim_start();
        if token.ends_with("::") && after.starts_with('{') {
            let (members, end) = brace_group(&text, text.len() - after.len());
            paths.extend(members.into_iter().map(|m| (line_of[start], format!("{token}{m}"))));
            i = end;
        } else {
            paths.push((line_of[start], token.to_string()));
        }
    }
    paths
}

/// The members of the brace group whose `{` is at byte `open` of `text`, each
/// expanded to a path ([`expand_member`]), and the byte just past its `}`.
fn brace_group(text: &str, open: usize) -> (Vec<String>, usize) {
    let mut depth = 0;
    let mut close = text.len();
    for (j, b) in text.bytes().enumerate().skip(open) {
        match b {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    close = j;
                    break;
                }
            }
            _ => {}
        }
    }
    let inner = &text[open + 1..close];
    let (mut members, mut depth, mut from) = (Vec::new(), 0, 0);
    for (j, c) in inner.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            ',' if depth == 0 => {
                members.extend(expand_member(&inner[from..j]));
                from = j + 1;
            }
            _ => {}
        }
    }
    members.extend(expand_member(&inner[from..]));
    (members, (close + 1).min(text.len()))
}

/// One member of a brace group as the paths it names: `a::b` itself, `a::{b,
/// c}` as `a::b` and `a::c`, `x as y` as `x`, and an empty member — a
/// trailing comma — as none.
fn expand_member(member: &str) -> Vec<String> {
    let member = member.trim();
    match member.find('{') {
        Some(k) => {
            let prefix = member[..k].trim_end();
            brace_group(member, k).0.into_iter().map(|m| format!("{prefix}{m}")).collect()
        }
        None => match member.split(" as ").next().unwrap_or("").trim() {
            "" => Vec::new(),
            path => vec![path.to_string()],
        },
    }
}

/// A `cfg` attribute that confines what it gates to test builds: the
/// `test-hooks` feature, or `test` itself.
fn is_gate(attribute: &str) -> bool {
    attribute.starts_with("#[cfg(")
        && !attribute.contains("not(")
        && (attribute.contains(r#"feature = "test-hooks""#) || attribute == "#[cfg(test)]")
}

/// A file's code lines, numbered from 1: comment lines dropped (a doc link
/// is no import), a trailing ` //` comment cut, and nothing from an inline
/// `mod tests {` on.
fn code_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .take_while(|(_, line)| line.trim() != "mod tests {")
        .filter(|(_, line)| !line.trim_start().starts_with("//"))
        .map(|(i, line)| (i + 1, line.split(" //").next().unwrap_or(line)))
}

/// `src/ceremony/claim/hosted.rs` → `ceremony::claim::hosted`;
/// `src/ceremony.rs` → `ceremony`.
fn module_of(src: &Path, file: &Path) -> String {
    let relative = file.strip_prefix(src).unwrap().with_extension("");
    let mut segments: Vec<String> = relative.iter().map(|s| s.to_string_lossy().into_owned()).collect();
    if segments.len() > 1 && segments.last().is_some_and(|s| s == "mod") {
        segments.pop();
    }
    segments.join("::")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}
