//! The crate's outer boundary, which the compiler holds none of: AUTH-2.2's
//! "the one crate that links the signature libraries", read off the
//! workspace's resolved graph; the one way a signature leaves the crate,
//! behind its check, read off the source; the verify-only build a daemon links
//! (AUTH-2.89, I1: "skepd's source has no signing capability"), read off
//! this crate's manifest; every crate a verify runs, read off the lock at
//! the version it is held at; and the test hooks, as the one list
//! `src/hooks.rs` keeps names them, read off the source's `TEST HOOK`
//! markers.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// THE ONE CRATE THAT LINKS WHAT MAKES A SIGNATURE, read off the workspace's
/// resolved graph: every package `Cargo.lock` lists as depending on
/// `ed25519-dalek`, `ml-dsa`, `fn-dsa` or the tests' `fips204` —
/// dev-dependencies included, since the lock does not tell them apart —
/// is this crate and no other. So no crate makes a signature by itself, past
/// the signer's check. Other crates' suites reach Ed25519 through
/// this crate's hooks instead (`src/hooks.rs` names them), so a manifest that
/// names a library again lands in the lock and fails here, the way
/// `cargo tree -i ed25519-dalek --workspace` would show it.
#[test]
fn the_signature_libraries_are_linked_by_this_crate_alone() {
    let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"))
        .expect("the workspace's Cargo.lock");
    for library in ["ed25519-dalek", "ml-dsa", "fn-dsa", "fips204"] {
        let names_it = |line: &str| {
            // A dependency entry is `"name"` or `"name version"` when more
            // than one version of it is resolved.
            let entry = line.trim().trim_end_matches(',').trim_matches('"');
            entry.split(' ').next() == Some(library)
        };
        let dependents: Vec<&str> = lock
            .split("[[package]]")
            .skip(1)
            .filter(|package| package.lines().any(names_it))
            .map(|package| {
                package
                    .lines()
                    .find_map(|line| line.strip_prefix("name = \"")?.strip_suffix('"'))
                    .expect("every package in the lock has a name")
            })
            .collect();
        assert_eq!(dependents, ["skep-signature"], "the packages the lock resolves {library} for");
    }
}

/// EVERY SIGNATURE PASSES THE CHECK (SIGNED-OPS-1845), read off the source:
/// the calls under `src/` that make a signature or a part of one, each with
/// the function it stands in, are these and no others. The blob is made in
/// `make`, which `sign_drawing` alone calls, once, with the verify behind it
/// and the hand-over behind that; `sign` and the hook `sign_with_rng` answer
/// what it answers. The one signature that nothing checks is the test hook's
/// bare Ed25519 half, which is no blob and is in no shipped build. A second
/// way out of the crate is a call this list does not have.
#[test]
fn every_blob_leaves_the_crate_through_the_check() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let mut calls = Vec::new();
    let mut hands_on = String::new();
    for file in files.iter().filter(|file| !file.ends_with("tests.rs")) {
        let text = std::fs::read_to_string(file).expect("a source file");
        let name = file.file_name().expect("a name").to_str().expect("UTF-8");
        let mut within = "";
        for line in text.lines().take_while(|line| line.trim() != "mod tests {") {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            if let Some((_, declared)) = code.split_once("fn ").filter(|(before, _)| {
                before.is_empty() || before.starts_with("pub")
            }) {
                within = declared.split(['(', '<']).next().expect("a name");
            }
            if within == "sign_drawing" {
                hands_on.push_str(code);
            }
            for call in [".sign(", ".sign_into(", ".try_sign", ".sign_drawing(", ".make("] {
                for _ in code.matches(call) {
                    calls.push(format!("{name} {within}{call}"));
                }
            }
        }
    }
    calls.sort();
    assert_eq!(
        calls,
        [
            "hooks.rs sign.sign(",
            "signer.rs make.sign(",
            "signer.rs make.sign_into(",
            "signer.rs sign.sign_drawing(",
            "signer.rs sign_drawing.make(",
            "signer.rs sign_into.sign(",
            "signer.rs sign_into.sign(",
            "signer.rs sign_with_rng.sign_drawing(",
        ],
        "the calls that make a signature, each with the function it stands in"
    );
    let at = |what: &str| hands_on.find(what).unwrap_or_else(|| panic!("no `{what}`: {hands_on}"));
    assert!(
        at("self.make(") < at("if verify(self.tag(), &self.public, msg, &blob).is_err()")
            && at("if verify(") < at("std::mem::take(&mut *blob)"),
        "the blob is made, checked and then handed on: {hands_on}"
    );
}

/// THE VERIFY-ONLY BUILD (AUTH-2.89, I1), read off the manifest's own text
/// as skep-registry's `the_dependencies_are_skep_address_and_serde_json`
/// reads its own: no dependency table but `[dependencies]` and
/// `[dev-dependencies]`, so none arrives under a target or build table; the
/// dependencies every build links are the four the verify reads —
/// skep-identity's syntax and the three signature libraries — by name;
/// every other dependency is the manifest's "OPTIONAL, enabled by `sign`
/// alone — the verify links none of them"; and of them all one is a skep
/// crate, `skep-identity` (the manifest's card, the README). The compiler
/// holds none of it: a signer library made
/// non-optional still builds, and the gate's no-feature check still passes.
#[test]
fn the_verify_only_build_links_the_verifys_four_and_no_signer_library() {
    let manifest =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
            .expect("the manifest");
    let (mut table, mut dependency_tables) = ("", BTreeSet::new());
    let (mut every_build, mut optional, mut sign) =
        (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for line in manifest.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            table = line;
            if line.contains("dependencies") {
                dependency_tables.insert(line);
            }
        } else if table == "[features]" && line.starts_with("sign = [") {
            sign.extend(line.split('"').filter_map(|item| item.strip_prefix("dep:")));
        } else if table == "[dependencies]" {
            let Some(name) = dependency_named(line) else { continue };
            if line.contains("optional = true") {
                optional.insert(name);
            } else {
                every_build.insert(name);
            }
        }
    }
    let allowed = BTreeSet::from(["[dependencies]", "[dev-dependencies]"]);
    assert!(
        dependency_tables.is_subset(&allowed),
        "Cargo.toml's dependency tables: {dependency_tables:?}"
    );
    assert_eq!(
        every_build,
        BTreeSet::from(["ed25519-dalek", "fn-dsa", "ml-dsa", "skep-identity"]),
        "the dependencies every build links: the verify's four"
    );
    assert!(!sign.is_empty(), "the `sign` feature's line was read");
    assert_eq!(optional, sign, "every other dependency is optional and turned on by `sign` alone");
    let skep: Vec<&str> =
        every_build.iter().chain(&optional).copied().filter(|n| n.starts_with("skep-")).collect();
    assert_eq!(skep, ["skep-identity"], "the one skep crate this crate names");
}

/// Every crate with a part in whether a signature verifies, at its one version.
///
/// Each stands with the versions `Cargo.lock` resolves it at beneath the
/// three libraries the verify links: those three first, then what each runs
/// on. A crate two of them run on, at a version each, stands once with both.
const HELD: [(&str, &[&str]); 28] = [
    // Tag 1's post-quantum half: `ml-dsa`; its polynomials and their packing;
    // the comparisons its bounds are checked by; its hash.
    ("ml-dsa", &["0.1.3"]),
    ("module-lattice", &["0.2.7"]),
    ("ctutils", &["0.4.9"]),
    ("cmov", &["0.5.4"]),
    ("shake", &["0.1.0"]),
    ("keccak", &["0.2.2"]),
    ("sponge-cursor", &["0.1.0"]),
    ("hybrid-array", &["0.4.15"]),
    ("num-traits", &["0.2.19"]),
    // Both tags' Ed25519 half: `ed25519-dalek`; the curve, with its field
    // backends and the macro that builds one per processor; the signature's
    // encoding; its hash.
    ("ed25519-dalek", &["2.2.0"]),
    ("curve25519-dalek", &["4.1.3"]),
    ("curve25519-dalek-derive", &["0.1.1"]),
    ("fiat-crypto", &["0.2.9"]),
    ("ed25519", &["2.2.3"]),
    ("subtle", &["2.6.1"]),
    ("sha2", &["0.10.9"]),
    ("generic-array", &["0.14.7"]),
    // Tag 3's post-quantum half: `fn-dsa` and the four crates that are its
    // code, which the facade asks for as `0.4`.
    ("fn-dsa", &["0.4.0"]),
    ("fn-dsa-comm", &["0.4.0"]),
    ("fn-dsa-kgen", &["0.4.0"]),
    ("fn-dsa-sign", &["0.4.0"]),
    ("fn-dsa-vrfy", &["0.4.0"]),
    // What more than one of them runs on: the hashes' frame and its buffer
    // (`shake` asks for the second `block-buffer` only as an option no build
    // turns on), the widths and bounds as types, and the choice of a backend
    // by the processor.
    ("digest", &["0.10.7", "0.11.3"]),
    ("block-buffer", &["0.10.4", "0.12.3"]),
    ("typenum", &["1.20.1"]),
    ("cpufeatures", &["0.2.17", "0.3.1"]),
    // The traits and types that the hashes and the verifiers are written
    // against.
    ("crypto-common", &["0.1.7", "0.2.2"]),
    ("signature", &["2.2.0", "3.0.0"]),
];

/// Every other crate the lock lists beneath those libraries, by name alone.
///
/// None has a part in whether a signature verifies, so each may move.
const NO_PART: [&str; 23] = [
    // Overwrites a dropped key.
    "zeroize",
    "zeroize_derive",
    // Draws for a signer or a keygen.
    "getrandom",
    "rand_core",
    "wasi",
    // Key files and certificates, which no build here reads.
    "base64ct",
    "const-oid",
    "der",
    "pkcs8",
    "spki",
    "serde",
    "serde_core",
    "serde_derive",
    // The build's own: what writes a derive, asks which compiler this is, or
    // picks a line by the target; and the system's calls.
    "autocfg",
    "cfg-if",
    "libc",
    "proc-macro2",
    "quote",
    "rustc_version",
    "semver",
    "syn",
    "unicode-ident",
    "version_check",
];

/// THE PINS REACH EVERY CRATE A VERIFY RUNS, read off `Cargo.lock`: the
/// manifest pins `ml-dsa` and `fn-dsa` exactly and holds nothing beneath
/// them, and `ed25519-dalek` only within `2`, so a `cargo update` moves the
/// rest by itself. Every crate the lock lists beneath the three libraries is
/// in [`HELD`] at the versions the lock has, or in [`NO_PART`]; and each row
/// of either is still there. A move that changes a key or a signature fails
/// a golden; one that changes only what verifies can fail nothing but this.
///
/// A red here is no verdict on the move, it asks for one: the crate's root
/// doc says when a moved library is a new tag, and what to run first.
#[test]
fn every_crate_a_verify_runs_is_held_at_the_version_the_lock_has() {
    let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"))
        .expect("the workspace's Cargo.lock");
    let faults = held_faults(&lock);
    assert!(faults.is_empty(), "{}", faults.join("\n"));
}

/// THE HOLD NAMES WHAT MOVED: a lock with one held crate at another version
/// has one fault, which names that crate and the version, for each version
/// [`HELD`] lists; and a lock that lists a crate neither table knows beneath
/// `ml-dsa` has one that names it. Without this a walk that lost its way
/// down the lock would pass every lock.
#[test]
fn a_held_crate_moved_in_the_lock_is_named() {
    let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"))
        .expect("the workspace's Cargo.lock");
    for (name, versions) in HELD {
        for version in versions {
            let entry = format!("name = \"{name}\"\nversion = \"{version}\"\n");
            assert_eq!(lock.matches(&entry).count(), 1, "the premise: one `{name}` {version}");
            // The entry, and each dependency line that tells it from another
            // version of the same crate.
            let moved = lock
                .replace(&entry, &format!("name = \"{name}\"\nversion = \"99.0.0\"\n"))
                .replace(&format!("\"{name} {version}\""), &format!("\"{name} 99.0.0\""));
            let faults = held_faults(&moved);
            assert!(
                faults.len() == 1
                    && faults[0].starts_with(&format!("`{name}` "))
                    && faults[0].contains("99.0.0"),
                "`{name}` {version} moved: {faults:?}"
            );
        }
    }
    let brought = lock.replace(" \"module-lattice\",\n", " \"module-lattice\",\n \"brought\",\n")
        + "\n[[package]]\nname = \"brought\"\nversion = \"1.0.0\"\n";
    let faults = held_faults(&brought);
    assert!(faults.len() == 1 && faults[0].starts_with("`brought` "), "{faults:?}");
}

/// What `lock` lists beneath the verify's three libraries, against [`HELD`]
/// and [`NO_PART`]: one line for each crate that differs, its name first.
fn held_faults(lock: &str) -> Vec<String> {
    let beneath = beneath_the_verify(lock);
    let mut faults = Vec::new();
    for (name, held) in HELD {
        let found: Vec<&str> = beneath.get(name).into_iter().flatten().copied().collect();
        if found != held {
            faults.push(format!(
                "`{name}` has a part in whether a signature verifies: the lock has it at \
                 {found:?}, and it is held at {held:?}. The crate's root doc says when a moved \
                 library is a new tag; `cargo update -p {name} --precise <version>` moves it back"
            ));
        }
    }
    for name in NO_PART {
        if !beneath.contains_key(name) {
            faults.push(format!("`{name}` is in `NO_PART`, and the lock has none beneath a verify"));
        }
    }
    for (name, versions) in &beneath {
        if !NO_PART.contains(name) && !HELD.iter().any(|(held, _)| held == name) {
            faults.push(format!(
                "`{name}` {versions:?} stands beneath a verify, and neither `HELD` nor `NO_PART` \
                 says whether it has a part in what verifies"
            ));
        }
    }
    faults
}

/// Every crate `lock` lists beneath `ml-dsa`, `ed25519-dalek` and `fn-dsa`,
/// those three among them, with the versions it lists.
///
/// The lock tells no feature and no target apart, so what only another
/// target or an unused option asks for is here too.
fn beneath_the_verify(lock: &str) -> BTreeMap<&str, BTreeSet<&str>> {
    fn quoted<'l>(package: &'l str, key: &str) -> Option<&'l str> {
        package.lines().find_map(|line| line.strip_prefix(key)?.strip_suffix('"'))
    }
    let packages: Vec<(&str, &str, Vec<&str>)> = lock
        .split("[[package]]")
        .skip(1)
        .map(|package| {
            let dependencies = package
                .lines()
                .filter_map(|line| line.strip_prefix(" \"")?.strip_suffix("\","))
                .collect();
            let name = quoted(package, "name = \"").expect("every package has a name");
            let version = quoted(package, "version = \"").expect("every package has a version");
            (name, version, dependencies)
        })
        .collect();
    let mut beneath: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut asked = vec!["ml-dsa", "ed25519-dalek", "fn-dsa"];
    while let Some(dependency) = asked.pop() {
        // `name`, or `name version` where the lock has more than one of it.
        let mut words = dependency.split(' ');
        let (named, at) = (words.next(), words.next());
        for (name, version, dependencies) in &packages {
            if named == Some(name)
                && at.is_none_or(|at| at == *version)
                && beneath.entry(name).or_default().insert(version)
            {
                asked.extend(dependencies);
            }
        }
    }
    beneath
}

/// The dependency a manifest line names, where it names one: the key ahead
/// of `=`, cut at its first dot (`sha2.workspace = true`).
fn dependency_named(line: &str) -> Option<&str> {
    let (key, _) = line.split_once('=')?;
    let name = key.split('.').next()?.trim().trim_matches('"');
    let is_name = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    (!name.is_empty() && name.chars().all(is_name)).then_some(name)
}

/// THE ONE LIST OF TEST HOOKS: `src/hooks.rs`'s module doc links every item
/// this crate documents as a test hook — a doc line opening `TEST HOOK`, the
/// marker skepd's `every_test_hook_compiles_only_under_test_hooks` reads to
/// hold each one under the gate — and links nothing else. The doc build
/// holds each link to a live item; this holds the list to the markers both
/// ways, so a hook added without its entry, or an entry left for an item no
/// longer marked, fails here — and the crate's other docs point at the list
/// rather than restate it.
#[test]
fn hooks_rs_lists_every_test_hook_and_nothing_else() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let mut marked = BTreeSet::new();
    for file in &files {
        let text = std::fs::read_to_string(file).expect("a source file");
        let lines: Vec<&str> = text.lines().collect();
        // As skepd's check reads them: a file's markers end where its inline
        // test module begins.
        let end = lines.iter().position(|l| l.trim() == "mod tests {").unwrap_or(lines.len());
        for (i, line) in lines[..end].iter().enumerate() {
            if !line.trim_start().starts_with("/// TEST HOOK") {
                continue;
            }
            let item = lines[i..]
                .iter()
                .map(|l| l.trim_start())
                .find(|l| !l.starts_with("///") && !l.starts_with("#["))
                .expect("a marked doc documents an item");
            let names = names_declared(item);
            assert!(!names.is_empty(), "{}: no name read off `{item}`", file.display());
            marked.extend(names.into_iter().map(String::from));
        }
    }
    assert!(!marked.is_empty(), "no `TEST HOOK` marker under src/: the markers have moved");
    let hooks_rs = std::fs::read_to_string(src.join("hooks.rs")).expect("src/hooks.rs");
    let list: Vec<&str> = hooks_rs.lines().map_while(|l| l.strip_prefix("//!")).collect();
    let listed: BTreeSet<String> = list
        .join(" ")
        .split("[`")
        .skip(1)
        .filter_map(|link| link.split_once("`]"))
        .map(|(target, _)| target.rsplit("::").next().unwrap_or(target).to_string())
        .collect();
    assert_eq!(listed, marked, "src/hooks.rs's list, against the items marked `TEST HOOK`");
}

/// The names one item line declares: each name a `pub use` brings in, or
/// the name after the `fn`, `struct`, `enum`, `trait`, `type` or `const`
/// keyword.
fn names_declared(item: &str) -> Vec<&str> {
    if let Some(path) = item.strip_prefix("pub use ") {
        let path = path.trim_end_matches(';');
        let group = match path.split_once('{') {
            Some((_, group)) => group.trim_end_matches('}'),
            None => path.rsplit("::").next().unwrap_or(path),
        };
        return group.split(',').map(str::trim).filter(|name| !name.is_empty()).collect();
    }
    let mut tokens = item.split_whitespace();
    let keywords = ["fn", "struct", "enum", "trait", "type", "const"];
    let Some(name) = tokens.find(|t| keywords.contains(t)).and_then(|_| tokens.next()) else {
        return Vec::new();
    };
    let end = name.find(|c: char| !(c.is_alphanumeric() || c == '_')).unwrap_or(name.len());
    vec![&name[..end]]
}

/// Every `.rs` file under `dir`, at any depth.
fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("a source directory") {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}
