//! The workspace's map of its layout, held to what it is: `ARCHITECTURE.md`
//! says what skep is, gives each crate one line in the order the crates
//! depend in, names the layers of the crates that have them, and states the
//! rules of layout. What a crate does and how it does it is said in the
//! crate's own docs, never there. Each test holds one part of that, reading
//! the file at test runtime from the repository's root, so a changed
//! sentence needs no rebuild: its four sections, in order; one line in its
//! code map for each folder under `crates/`; no source path; a bound on its
//! size; every citation of one of its sections, under `crates/` and in the
//! root's guides, naming a section it has; and every crate depending only on
//! crates its code map lists above it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The file's name, spelled once: the control inputs below build their
/// citations from it, so this file's own text cites no section.
const NAME: &str = "ARCHITECTURE.md";

/// The file's sections, in order.
const SECTIONS: [&str; 4] =
    ["Bird's-eye view", "Code map", "Rules that hold across files", "Where the reasons live"];

/// The most bytes the file may hold: room for a map of the layout, and
/// none for a second account of the crates.
const BOUND: usize = 12_288;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &Path) -> String {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    String::from_utf8_lossy(&bytes).into_owned()
}

fn architecture_md() -> String {
    read(&root().join(NAME))
}

/// The folders under `crates/`, one for each crate, sorted.
fn crate_folders() -> Vec<String> {
    let dir = root().join("crates");
    let entries = std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("cannot list {}: {e}", dir.display()));
    let mut names: Vec<String> = entries
        .map(|entry| entry.expect("an entry of crates/"))
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// The crate a code-map line names: a line that opens `- `, a name in
/// backticks and ` —`.
fn map_line(line: &str) -> Option<&str> {
    let (name, after) = line.strip_prefix("- `")?.split_once('`')?;
    after.starts_with(" —").then_some(name)
}

/// Each crate the file gives a line, in the file's order, with the section
/// its line stands in.
fn map_lines(text: &str) -> Vec<(&str, &str)> {
    let mut section = "";
    let mut lines = Vec::new();
    for line in text.lines() {
        if let Some(heading) = line.strip_prefix("## ") {
            section = heading;
        } else if let Some(name) = map_line(line) {
            lines.push((name, section));
        }
    }
    lines
}

#[test]
fn the_file_keeps_its_four_sections_in_order() {
    let text = architecture_md();
    let found: Vec<&str> = text.lines().filter(|line| line.starts_with("##")).collect();
    let wanted: Vec<String> = SECTIONS.iter().map(|section| format!("## {section}")).collect();
    assert_eq!(
        found, wanted,
        "{NAME}'s headings below its title are these four, in this order, and no other: a section of \
         its own for a crate, a feature or a module is the crate's own docs' to hold"
    );
}

#[test]
fn the_code_map_names_each_crate_once_and_no_other() {
    let text = architecture_md();
    let folders = crate_folders();
    assert!(!folders.is_empty(), "this check read no folder under crates/");
    let lines = map_lines(&text);
    let outside: Vec<_> = lines.iter().filter(|(_, section)| *section != "Code map").collect();
    assert!(outside.is_empty(), "a crate's line stands outside {NAME}'s code map: {outside:?}");
    let mut counts: BTreeMap<&str, usize> = folders.iter().map(|folder| (folder.as_str(), 0)).collect();
    let mut strangers = Vec::new();
    for (name, _) in &lines {
        match counts.get_mut(name) {
            Some(count) => *count += 1,
            None => strangers.push(*name),
        }
    }
    let missing: Vec<_> = counts.iter().filter(|(_, count)| **count == 0).map(|(name, _)| *name).collect();
    let twice: Vec<_> = counts.iter().filter(|(_, count)| **count > 1).map(|(name, _)| *name).collect();
    assert!(
        missing.is_empty() && twice.is_empty() && strangers.is_empty(),
        "{NAME}'s code map gives each folder under crates/ one line, `- `name` — what it owns`, and no \
         other crate one: no line for {missing:?}; more than one for {twice:?}; a line for {strangers:?}, \
         which no folder under crates/ is"
    );
}

#[test]
fn no_source_path_stands_in_the_file() {
    let text = architecture_md();
    let (mut spans, mut paths) = (0, Vec::new());
    // A span may wrap, so each paragraph is read joined; a paragraph's last,
    // unclosed backtick opens no span.
    for paragraph in text.split("\n\n") {
        let joined = paragraph.lines().map(str::trim).collect::<Vec<_>>().join(" ");
        let pieces: Vec<&str> = joined.split('`').collect();
        for (at, span) in pieces.iter().enumerate().skip(1).step_by(2) {
            if at + 1 < pieces.len() {
                spans += 1;
                if span.ends_with(".rs") || span.contains("src/") {
                    paths.push(span.to_string());
                }
            }
        }
    }
    assert!(spans > 0, "this check read no backticked span in {NAME}: the form it reads has moved");
    assert!(
        paths.is_empty(),
        "{NAME} names no file inside a crate: a module and its files are the crate's own docs' to \
         name: {paths:?}"
    );
}

#[test]
fn the_file_stays_within_its_bound() {
    let path = root().join(NAME);
    let size = std::fs::read(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display())).len();
    assert!(size > 0, "{NAME} is empty");
    assert!(
        size <= BOUND,
        "{NAME} is {size} bytes, past its bound of {BOUND}: it is a map of the layout, and what a crate \
         does or how goes in the crate's own docs"
    );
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

/// Each citation of one of the file's sections in `text`: its line's number
/// and the words after its `§`, with the line after them joined on. A
/// citation is the file's name, in backticks, bare or as a Markdown link's
/// text; then an optional comma; then `§`, on the same line or on the next
/// after its comment leader; then the section's words.
fn citations(text: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut found = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        for (start, _) in line.match_indices(NAME) {
            let mut rest = &line[start + NAME.len()..];
            rest = rest.strip_prefix('`').unwrap_or(rest);
            if let Some(target) = rest.strip_prefix("](") {
                let Some(end) = target.find(')') else { continue };
                rest = &target[end + 1..];
            }
            let rest = rest.strip_prefix(',').unwrap_or(rest).trim_start();
            let (words, next) = match rest.strip_prefix('§') {
                Some(words) => (words, at + 1),
                None if rest.is_empty() => {
                    match lines.get(at + 1).and_then(|line| unled(line).strip_prefix('§')) {
                        Some(words) => (words, at + 2),
                        None => continue,
                    }
                }
                None => continue,
            };
            let mut words = words.to_string();
            if let Some(line) = lines.get(next) {
                words.push(' ');
                words.push_str(unled(line));
            }
            found.push((at + 1, words));
        }
    }
    found
}

/// Whether cited words name one of `sections`: they begin with its name, or
/// with a leading part of it at least one whole word long (`§Rules,`).
fn names_a_section(words: &str, sections: &[&str]) -> bool {
    let Some(first) = words.split_whitespace().next() else { return false };
    let first = first.trim_end_matches(|c: char| !c.is_alphanumeric());
    sections.iter().any(|section| section.split_whitespace().next() == Some(first))
}

/// Each file a citation of a section may stand in: every `.rs`, `.md` and
/// `.toml` file under `dir`.
fn cited_from(dir: &Path, files: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("cannot list {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            cited_from(&path, files);
        } else if path.extension().is_some_and(|ext| ext == "rs" || ext == "md" || ext == "toml") {
            files.push(path);
        }
    }
}

#[test]
fn every_citation_names_a_section_the_file_has() {
    // The reader sees each form a citation takes, and a section the file
    // lacks is told from one it has.
    let forms = [
        (format!("`{NAME}` §The daemon, and the tidy suite checks"), "The daemon,"),
        (format!("// across them are in the workspace's {NAME}, §The kernel."), "The kernel."),
        (format!("# ({NAME} §The support crate); the parse of a line"), "The support crate);"),
        (format!("that hold across its files, in the workspace's `{NAME}` §The blob\nstore."), "The blob store."),
        (format!("//! and `{NAME}`\n//! §The provisioning service draws them."), "The provisioning service"),
        (format!("[{NAME}](../../{NAME}), §The operation surface."), "The operation surface."),
    ];
    for (text, words) in &forms {
        let found = citations(text);
        assert!(
            found.len() == 1 && found[0].1.starts_with(words),
            "the reader reads one citation of `{words}` in {text:?}: {found:?}"
        );
        assert!(!names_a_section(&found[0].1, &SECTIONS), "`{words}` names no section of the file");
    }
    let held = citations(&format!("arm (`{NAME}`\n  §Rules, \"The PUT takes no `Serial`\"), and"));
    assert!(held.len() == 1 && names_a_section(&held[0].1, &SECTIONS), "`§Rules,` names a section: {held:?}");

    let root = root();
    let sections: Vec<String> =
        architecture_md().lines().filter_map(|line| line.strip_prefix("## ")).map(str::to_string).collect();
    let sections: Vec<&str> = sections.iter().map(String::as_str).collect();
    let mut files = Vec::new();
    cited_from(&root.join("crates"), &mut files);
    for entry in std::fs::read_dir(&root).expect("the repository's root") {
        let path = entry.expect("a root entry").path();
        if path.extension().is_some_and(|ext| ext == "md") && !path.ends_with(NAME) {
            files.push(path);
        }
    }
    files.sort();
    let (mut cited, mut stale) = (0, Vec::new());
    for file in &files {
        for (line, words) in citations(&read(file)) {
            cited += 1;
            if !names_a_section(&words, &sections) {
                let shown = file.strip_prefix(&root).unwrap_or(file).display();
                stale.push(format!("{shown}:{line}: §{}", words.trim()));
            }
        }
    }
    assert!(cited > 0, "this check read no citation of {NAME} in the tree: the forms it reads have moved");
    assert!(
        stale.is_empty(),
        "a citation names a section {NAME} does not have ({sections:?}): point it at the text that \
         states what it cites, or drop it:\n{}",
        stale.join("\n")
    );
}

/// Whether a manifest's table holds dependencies a build links: its normal
/// or its build dependencies, for every target or for one.
fn linked_table(table: &str) -> bool {
    let kind = match table.strip_prefix("target.") {
        Some(rest) => match rest.rsplit_once('.') {
            Some((_, kind)) => kind,
            None => return false,
        },
        None => table,
    };
    kind == "dependencies" || kind == "build-dependencies"
}

/// The package a dependency's entry names: its `package =`, or its key,
/// cut at its first dot (`serde_json.workspace = true`).
fn package_named(line: &str) -> Option<String> {
    let (key, value) = line.split_once('=')?;
    let renamed = value.match_indices("package").find_map(|(at, word)| {
        let name = value[at + word.len()..].trim_start().strip_prefix('=')?.trim_start().strip_prefix('"')?;
        name.split_once('"').map(|(name, _)| name.to_string())
    });
    if renamed.is_some() {
        return renamed;
    }
    let name = key.split('.').next()?.trim().trim_matches('"');
    let is_name = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    (!name.is_empty() && name.chars().all(is_name)).then(|| name.to_string())
}

/// The packages a manifest's normal and build dependencies name, in its
/// order: each entry of `[dependencies]`, `[build-dependencies]` and their
/// `[target.….…]` twins, an optional one among them, by its key or its
/// `package =`; and each dependency given a table of its own
/// (`[dependencies.name]`). Read off the manifest's text line by line.
fn dependencies(manifest: &str) -> Vec<String> {
    enum Table {
        Linked,
        Own(usize),
        Other,
    }
    let (mut table, mut names) = (Table::Other, Vec::new());
    for line in manifest.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if let Some(header) = line.strip_prefix('[') {
            let header = header.trim_end_matches(']').trim();
            table = if linked_table(header) {
                Table::Linked
            } else {
                match header.rsplit_once('.') {
                    Some((head, key)) if linked_table(head) => {
                        names.push(key.trim_matches('"').to_string());
                        Table::Own(names.len() - 1)
                    }
                    _ => Table::Other,
                }
            };
            continue;
        }
        match table {
            Table::Linked => names.extend(package_named(line)),
            Table::Own(at) => {
                if line.split_once('=').is_some_and(|(key, _)| key.trim() == "package") {
                    if let Some(name) = package_named(&format!("_ = {{ {line} }}")) {
                        names[at] = name;
                    }
                }
            }
            Table::Other => {}
        }
    }
    names
}

#[test]
fn every_crate_depends_only_on_crates_listed_above_it() {
    // The reader sees each form a linked dependency takes, and no other.
    let control = r#"
[package]
name = "skep-x"
[dependencies]
skep-address = { path = "../skep-address" }
serde_json.workspace = true
skep-search = { path = "../skep-search", optional = true }
alias = { package = "skep-identity", path = "../skep-identity" }
[dependencies.skep-registry]
path = "../skep-registry"
[dependencies.renamed]
package = "skep-signature"
[build-dependencies]
skep-util = { path = "../skep-util" }
[target.'cfg(unix)'.dependencies]
skep-http = { path = "../skep-http" }
[target.'cfg(unix)'.dev-dependencies]
skep-engine = { path = "../skep-engine" }
[dev-dependencies]
skepd = { path = "../skepd" }
"#;
    assert_eq!(
        dependencies(control),
        [
            "skep-address",
            "serde_json",
            "skep-search",
            "skep-identity",
            "skep-registry",
            "skep-signature",
            "skep-util",
            "skep-http"
        ],
        "the manifest reader reads every linked dependency's form, and no dev-dependency"
    );

    let text = architecture_md();
    let order: BTreeMap<&str, usize> =
        map_lines(&text).into_iter().enumerate().map(|(at, (name, _))| (name, at)).collect();
    let folders = crate_folders();
    let (mut edges, mut faults) = (0, Vec::new());
    for depender in &folders {
        let manifest = read(&root().join("crates").join(depender).join("Cargo.toml"));
        for dependency in dependencies(&manifest) {
            if !folders.contains(&dependency) {
                continue;
            }
            edges += 1;
            match (order.get(depender.as_str()), order.get(dependency.as_str())) {
                (Some(below), Some(above)) if above < below => {}
                (Some(_), Some(_)) => faults.push(format!(
                    "`{depender}` depends on `{dependency}`, which the code map lists below it"
                )),
                _ => faults.push(format!(
                    "`{depender}` depends on `{dependency}`, and the code map does not list both"
                )),
            }
        }
    }
    assert!(edges > 0, "this check read no crate's dependency on another crate of the workspace");
    assert!(
        faults.is_empty(),
        "{NAME}'s code map lists each crate below every crate its build links (dev-dependencies \
         apart): move a line, never the rule:\n{}",
        faults.join("\n")
    );
}
