//! THE ARRANGEMENT, CHECKED: what the crate root, `src/main.rs`, says about
//! where this crate's code lives, read off its own source.
//!
//! THE TREE. Every file under `src/`, and under the test target's
//! `tests/it/`, is a module its parent declares — the compiler never reads
//! a file no `mod` names, and no build says so, so an undeclared command
//! file is a command never built and an undeclared suite a suite never run.
//! The crate has TWO ROOTS ([`ROOTS`]): `src/main.rs`, the `skep` binary's,
//! and `src/dev/main.rs`, the `skep-dev` binary's — a subdirectory holding a
//! `main.rs` is a second binary's tree, rooted there, whose files that root
//! declares. Each root declares its modules in dependency order, each with
//! its map line, a `//` comment directly above it (an attribute line between
//! them, a `#[path]` or a lint allowance, is neither); every `crate::…` path
//! a module's files name in code names that module or one declared above it
//! in that root — never one below, and never an item through the root, which
//! hides the module it reaches. A module the dev root declares by `#[path]`
//! from the `skep` root's files is the same module in both trees, placed by
//! its path. A command file names its parent through `super::`, which is
//! the tree itself and not an edge between modules.
//!
//! NO WRITE PANICS. std's `print!`, `println!`, `eprint!` and `eprintln!`
//! panic on a write their stream refuses — a reader gone, a disk full —
//! and a panic is exit 101, which §2.3 does not have; so none stands under
//! `src/`, and every write is an `io::Write` call whose failure its writer
//! answers.
//!
//! STDOUT CARRIES DATA (§2.4). Every `stdout(` handle under `src/` sits in
//! one of the [`STDOUT_WRITERS`]: `shows_the_data`, which asks whether it is a
//! terminal and writes nothing; and `data` and `data_verbatim`, which every
//! command's DATA and the dev binary's one JSON object go through, `--help`'s
//! text among it, and which answer a write stdout refuses with a halt. What
//! reaches stdout is then audited at their call sites alone.
//!
//! STDERR CARRIES TALK, INERT. Every `stderr(` handle under `src/` sits in
//! one of the [`STDERR_WRITERS`]: `write_inert`, which every line and prompt
//! passes — `talk`'s, every statement, prompt heading, command's TALK and
//! halt, and `show`'s, a prompt's text and the sheet's box — rendering it
//! inert (AUTH-5.2's `render_inert`, line by line) before stderr is handed
//! a byte; `clear`, the dismissal's escape, a constant; and
//! `has_terminal`, which writes nothing. Both writers drop a write stderr
//! refuses. So no byte a board, a reply or a file chose reaches the
//! terminal as a command.
//!
//! A PROMPT HOLDS STDIN FOR ONE LINE. Every touch of stdin under `src/` — a
//! `stdin(` handle — sits in one of the [`STDIN_READERS`]: `answer`, the one
//! reader every prompt goes through, locking stdin for its one line alone;
//! `has_terminal`, which reads nothing; the whole reads of a `-`
//! argument, `read_payload`'s, `edit-text --edits -`'s and `session --close
//! -`'s; and the dev
//! provider's `watch_stdin`, which reads stdin to its end for the one stop
//! the verb has. So no prompt holds stdin while a payload or a token is
//! read.
//!
//! THE SETTINGS ARE `args.rs`'s (§9 item 21). Every `SKEP_*` variable is
//! named in code in `src/args.rs` alone — `merge`'s `SKEP_MERGE_KIND`,
//! `resolve`'s `SKEP_ROOT_HINT` and the dev binary's `SKEP_SEARCH_CORPUS`
//! included — so no command and no verb reads a setting around the
//! precedence a flag holds over its variable.
//!
//! EVERY VARIABLE READ IS TABLED. Every variable the source reads at run
//! time — a `SKEP_*` setting, a `std::env::var("…")` or `var_os("…")`, the
//! system temp dir's `TMPDIR` through `temp_dir()` — is a row of the
//! crate's README §Settings, so the source reads no variable an operator
//! cannot find there, its default and where it is read beside it.
//!
//! ONLY `main` ENDS THE PROCESS (§2.3). Every `exit(` and `abort(` under
//! `src/` sits in a root's `main`, which exits with `finish`'s rendering of
//! the command's answer — so no command picks a code of its own, nor ends
//! the run before its stop's block is said.
//!
//! A LINE FILE IS READ AND APPENDED THROUGH THE SUPPORT CRATE's MODULE. The
//! dev manifest is the one line file this crate writes, and it takes
//! `skep_util::file` for its read and its append — the one tail rule the
//! client's and the shell's files keep, under which a torn last line is cut
//! off at the next append — so no code line under `src/` opens a file
//! `append(true)` or `create_new(true)`, a raw append no tail rule governs.
//!
//! NO LINE NAMES A RULE. What a person reads names no rule of the design by
//! its id, no section of a design and no document of the makers: whoever
//! stands at the line can look none of them up. So no string literal of
//! product code under `src/`, nor under `skep-client`'s, whose words this
//! binary prints, holds one ([`cited`]), and no page of the help does; the
//! code names its rule in a comment. The one literal that may is a statement's rule, an id and
//! nothing else where a statement takes its rule ([`is_a_statements_rule`]):
//! it is carried for the code and never said.
//!
//! Each scan asserts that it found what it allows — an edge between
//! modules, a write in each writer, a touch in each reader, an end in each
//! `main`, the eight variables in `src/args.rs`, the variables read beside
//! them — or, where it allows nothing, that it reads the forms it refuses
//! (the line-file scan, that it read the dev manifest and found it naming
//! the module), so a scan gone blind fails rather than passing a clean
//! tree. Comments are not code, and neither is anything from an inline
//! `mod tests {` on.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::common::VARIABLES;

/// The two roots under `src/`: the `skep` binary's and the `skep-dev`
/// binary's, each a `[[bin]]` of the manifest.
const ROOTS: &[&str] = &["src/main.rs", "src/dev/main.rs"];

/// The functions that may take a stdout handle: a file under `src/` and the
/// column-0 function in it.
const STDOUT_WRITERS: &[(&str, &str)] = &[("shared.rs", "data"), ("shared.rs", "data_verbatim"), ("terminal.rs", "shows_the_data")];

/// The functions that may take a stderr handle: a file under `src/` and
/// the column-0 function in it.
const STDERR_WRITERS: &[(&str, &str)] = &[("terminal.rs", "has_terminal"), ("terminal.rs", "write_inert"), ("terminal.rs", "clear")];

/// The functions that may touch stdin: a file under `src/` and the
/// column-0 function in it.
const STDIN_READERS: &[(&str, &str)] = &[("terminal.rs", "has_terminal"), ("terminal.rs", "answer"), ("commands.rs", "read_payload"), ("commands/edit_text.rs", "read_list"), ("commands/session.rs", "session"), ("dev/serve.rs", "watch_stdin")];

/// The functions that may end the process: a file under `src/` and the
/// column-0 function in it — each root's `main`.
const EXITERS: &[(&str, &str)] = &[("main.rs", "main"), ("dev/main.rs", "main")];

#[test]
fn every_file_is_declared_and_every_root_declaration_says_what_it_holds() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut faults = undeclared_files(crate_dir, "src", "main");
    faults.extend(undeclared_files(crate_dir, "tests/it", "main"));
    for root in ROOTS {
        let text = read(&crate_dir.join(root));
        let lines: Vec<&str> = text.lines().collect();
        let mut declared = 0;
        for (i, line) in lines.iter().enumerate() {
            let Some(name) = declared_module(line.trim()) else { continue };
            declared += 1;
            let above = lines[..i].iter().rev().map(|l| l.trim()).find(|l| !l.starts_with("#["));
            if !above.is_some_and(|l| l.starts_with("// ")) {
                faults.push(format!("{root}:{}: `mod {name};` has no map line — a `//` comment directly above it saying what the module holds", i + 1));
            }
        }
        assert!(declared > 1, "{root} declares its modules as `mod name;` lines");
    }
    assert!(faults.is_empty(), "the module tree does not hold:\n{}", faults.join("\n"));
}

#[test]
fn every_module_names_only_itself_and_modules_declared_above_it() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let src = crate_dir.join("src");
    let (mut faults, mut edges) = (Vec::new(), 0);
    for root in ROOTS {
        let modules = modules_of(&crate_dir.join(root));
        assert!(modules.len() > 1, "{root} declares its modules as `mod name;` lines");
        let rank: HashMap<&str, usize> =
            modules.iter().enumerate().map(|(i, (m, _))| (m.as_str(), i)).collect();
        for (own, (module, file)) in modules.iter().enumerate() {
            let mut files = vec![file.clone()];
            rust_files(&file.with_extension(""), &mut files);
            for file in files {
                let text = read(&file);
                let shown = file.strip_prefix(&src).expect("under src").display().to_string();
                for (n, named) in crate_paths(&text) {
                    match rank.get(named.as_str()) {
                        Some(&r) if r > own => faults.push(format!("src/{shown}:{n}: `crate::{named}` is declared below `{module}` in {root}")),
                        Some(&r) => edges += usize::from(r < own),
                        None => faults.push(format!("src/{shown}:{n}: `crate::{named}` goes through the root {root} — name the item by its home module")),
                    }
                }
            }
        }
    }
    assert!(edges > 0, "this check read no path between modules at all: the forms it reads have moved");
    assert!(
        faults.is_empty(),
        "a module names one declared below it, or an item through the root — move the item, reorder the root, or name the \
         item's home module:\n{}",
        faults.join("\n")
    );
}

#[test]
fn no_stream_is_written_by_a_print_macro() {
    for (sample, prints) in [("    eprintln!(\"{x}\");", true), ("    print!(\"{HELP}\");", true), ("    let _ = writeln!(out, \"{x}\");", false)] {
        assert_eq!(print_macro(sample), prints, "the scan reads the forms it refuses: `{sample}`");
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    assert!(!files.is_empty(), "this check read no file under src/");
    let mut faults = Vec::new();
    for file in &files {
        let text = read(file);
        let shown = file.strip_prefix(&src).expect("under src").display().to_string();
        faults.extend(code_lines(&text).filter(|(_, code)| print_macro(code)).map(|(n, code)| format!("src/{shown}:{n}: `{}`", code.trim())));
    }
    assert!(
        faults.is_empty(),
        "a print macro panics on a write its stream refuses, an exit 101 §2.3 does not have: write DATA through `data` or \
         `data_verbatim` and TALK through `talk`:\n{}",
        faults.join("\n")
    );
}

/// The words that look like a rule's id and are none: each names a standard,
/// or opens a key of another maker's that the check for secrets looks for.
const NO_RULE: &[&str] = &["UTF-", "SHA-", "ML-DSA-", "AES-", "AGE-SECRET-KEY-"];

/// The makers' own documents, by the names a text would give them.
const DOCUMENTS: &[&str] = &["client.md", "wire.md", "search.md", "RUNBOOK", "PATTERNS.md", "ARCHITECTURE.md", "DOCTRINE"];

#[test]
fn no_text_for_a_person_names_a_rule_a_section_or_a_document_of_the_makers() {
    let samples = [
        ("the name is permanent (AUTH-5.42)", Some("AUTH-5.42")),
        ("an anchor session is needed (AUTH-3.20/3.22)", Some("AUTH-3.20")),
        ("AUTH-5.67: a mis-pathed file is a halt", Some("AUTH-5.67")),
        ("outside AUTH-1.24's domain", Some("AUTH-1.24")),
        ("[PUB-1965] published", Some("PUB-1965")),
        ("as SOURCE-CLIENT-1213 has it.", Some("SOURCE-CLIENT-1213")),
        ("the giver's beat (AUTH RES-65)", Some("RES-65")),
        ("held by B3-S7", Some("B3-S7")),
        ("the answer is yours (P25):", Some("P25")),
        ("I3 bars it, and S3 is owed", Some("I3")),
        ("read at the terminal (§2.4)", Some("§")),
        ("asked again (client.md)", Some("client.md")),
        ("(wire.md, the codes)", Some("wire.md")),
        ("make room (RUNBOOK, step 4)", Some("RUNBOOK")),
        ("as decision 9 says", Some("decision 9")),
        ("text is UTF-8, never UTF-16, under SHA-256 and ML-DSA-65", None),
        ("a decision is yours; board 1.0.1 at H.1, exit 3, --port 8642", None),
        ("SKEP_BOARD names X-Skep, <U+001B>, 0-9A-Z and README.md", None),
        ("a key opens with A3-[A-Z0-9]{6} or AGE-SECRET-KEY-1", None),
    ];
    for (text, names) in samples {
        assert_eq!(cited(text).as_deref(), names, "the scan reads the forms it refuses, and those alone: `{text}`");
    }
    let sample = "/// A doc (AUTH-1.1).\nfn f(c: char) -> &'static str {\n    // AUTH-1.2: \"quoted\".\n    if c == '\"' { return r#\"raw \"AUTH-1.3\"\"#; }\n    \"split AUTH-\\\n     1.4 \\\" on\"\n}\n\
                  #[cfg(test)]\nfn t() {\n    g(\"AUTH-1.5\");\n}\nconst A: &str = \"AUTH-1.6\";\nmod tests {\n    \"AUTH-1.7\"\n}\n";
    let read_there: Vec<(usize, Option<String>)> = literals(sample).into_iter().map(|l| (l.line, cited(&l.text))).collect();
    assert_eq!(
        read_there,
        [(4, Some("AUTH-1.3".to_string())), (5, Some("AUTH-1.4".to_string())), (12, Some("AUTH-1.6".to_string()))],
        "the scan reads every literal of product code, whole, and no comment and no test"
    );
    for (before, text, rule) in [
        ("person.say(Public(Statement { rule: ", "AUTH-5.42", true),
        ("say(\n        person,\n        ", "AUTH-5.58 step 2 (disavowal)", true),
        ("say(person, ", "§4.1 S3", true),
        ("say(person, ", "AUTH-5.42: the label is permanent", false),
        ("say(person, \"AUTH-5.42\", ", "AUTH-5.42", false),
        ("Halt::face(state, ", "AUTH-5.55 step 2", false),
    ] {
        assert_eq!(is_a_statements_rule(before, text), rule, "a statement's rule is an id alone, where a statement takes it: `{before}` `{text}`");
    }

    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("the crates' directory");
    let (mut faults, mut rules) = (Vec::new(), 0);
    for name in ["skep-cli", "skep-client"] {
        let mut files = Vec::new();
        rust_files(&crates.join(name).join("src"), &mut files);
        assert!(!files.is_empty(), "this check read no file under {name}/src");
        for file in files.iter().filter(|file| !is_test_file(file)) {
            let text = read(file);
            let shown = file.strip_prefix(crates).expect("under the crates").display().to_string();
            for literal in literals(&text) {
                let Some(id) = cited(&literal.text) else { continue };
                if is_a_statements_rule(&text[..literal.start], &literal.text) {
                    rules += 1;
                } else {
                    faults.push(format!("{shown}:{}: `{id}` in \"{}\"", literal.line, literal.text.chars().take(120).collect::<String>()));
                }
            }
        }
    }
    // The pages of the help, which are texts of their own.
    let mut pages = 0;
    for page in std::fs::read_dir(crates.join("skep-cli/src/args/help")).expect("the help's pages") {
        let page = page.expect("a readable entry").path();
        let name = page.file_name().expect("a name").to_string_lossy().into_owned();
        pages += 1;
        faults.extend(read(&page).lines().enumerate().filter_map(|(n, line)| cited(line).map(|id| format!("skep-cli/src/args/help/{name}:{}: `{id}` in \"{line}\"", n + 1))));
    }
    assert!(pages > 30, "this check read {pages} pages of the help: they have moved");
    assert!(rules > 100, "this check read {rules} rules of statements: the forms it reads have moved");
    assert!(
        faults.is_empty(),
        "a person can look up no rule, no section and no document of the makers: say the thing in plain words, and name the rule in a \
         comment beside it:\n{}",
        faults.join("\n")
    );
}

#[test]
fn stdout_is_written_by_the_two_writers_alone() {
    confined(
        writes_stdout,
        STDOUT_WRITERS,
        "writes to stdout",
        "stdout carries DATA alone (§2.4): write through `data` or `data_verbatim`, and talk through `talk` or the terminal's prompts",
    );
}

#[test]
fn stderr_is_written_inert_by_write_inert_and_clear_alone() {
    confined(
        writes_stderr,
        STDERR_WRITERS,
        "takes a stderr handle",
        "what reaches the terminal is inert: say a line through `talk` and show a prompt or the sheet through `show`, each passing \
         `write_inert`, which renders it by `render_inert`; `clear` alone writes an escape, a constant",
    );
}

#[test]
fn stdin_is_read_by_answer_and_the_dash_arguments_alone() {
    confined(
        touches_stdin,
        STDIN_READERS,
        "touches stdin",
        "every prompt is read through `terminal::answer`, which locks stdin for its one line alone, a `-` argument is read \
         whole by `read_payload`, `edit-text`'s `read_list` or `session --close -`, and the dev provider's `watch_stdin` reads stdin to its end for its stop",
    );
}

#[test]
fn the_process_is_ended_by_main_alone() {
    let samples = [("    std::process::exit(3);", true), ("        Ok(Parsed::Help) => exit(code),", true), ("    process::abort();", true), ("    talk(h.exit_code());", false)];
    for (sample, ends) in samples {
        assert_eq!(ends_the_process(sample), ends, "the scan reads the forms it refuses: `{sample}`");
    }
    confined(
        ends_the_process,
        EXITERS,
        "ends the process",
        "only a root's `main` ends the process, with `finish`'s rendering of the command's answer (§2.3): answer a `Stop` with `?` instead",
    );
}

/// A line file is read and appended through the support crate's module,
/// `skep_util::file`: no code line under `src/` opens a file `append(true)`
/// or `create_new(true)` — a raw append, which no tail rule governs — and
/// since nothing is allowed, the control is the file's own: the scan read
/// the dev manifest, the line file this check exists for, and it names the
/// module.
#[test]
fn a_line_file_is_read_and_appended_through_the_support_crates_module() {
    let samples = [
        ("    let mut file = OpenOptions::new().create(true).append(true).open(&self.path)?;", true),
        ("        .create_new(true)", true),
        ("    Appender::open(&self.path, 0o666)?.append(text.as_bytes(), OnTail::Cut, Fsync::Data)", false),
    ];
    for (sample, appends) in samples {
        assert_eq!(appends_raw(sample), appends, "the scan reads the forms it refuses: `{sample}`");
    }
    confined(
        appends_raw,
        &[],
        "appends to a file raw",
        "a line file is read and appended through `skep_util::file`, the one tail rule the client's and the shell's files keep \
         — never by an `append(true)` or a `create_new(true)` of its own, which cuts no torn last line",
    );
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let manifest = src.join("dev").join("manifest.rs");
    assert!(
        files.contains(&manifest),
        "src/dev/manifest.rs: the dev manifest, the line file this check exists for, is nowhere this scan reads: the file has moved"
    );
    assert!(
        code_lines(&read(&manifest)).any(|(_, code)| code.contains("skep_util::file")),
        "src/dev/manifest.rs names `skep_util::file` nowhere in code: the manifest's read and append have left the module"
    );
}

/// Asserts that every code line under `src/` that `hits` matches sits in
/// one of `allowed` — a file under `src/` and the column-0 function in it —
/// and that each of `allowed` holds such a line, so a scan gone blind fails
/// rather than passing a clean tree; `does` says what a matched line does,
/// `rule` what a stray one breaks.
fn confined(hits: fn(&str) -> bool, allowed: &[(&str, &str)], does: &str, rule: &str) {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let (mut faults, mut found) = (Vec::new(), Vec::new());
    for file in &files {
        let text = read(file);
        let shown = file.strip_prefix(&src).expect("under src").display().to_string();
        let mut within: Option<String> = None;
        for (n, code) in code_lines(&text) {
            if let Some(name) = column_0_function(code) {
                within = Some(name);
            } else if code == "}" {
                within = None;
            }
            if !hits(code) {
                continue;
            }
            match within.as_deref() {
                Some(f) if allowed.contains(&(shown.as_str(), f)) => found.push((shown.clone(), f.to_string())),
                _ => faults.push(format!("src/{shown}:{n}: `{}` {does}", code.trim())),
            }
        }
    }
    for (file, f) in allowed {
        assert!(
            found.iter().any(|(fl, fu)| fl == file && fu == f),
            "src/{file}: `{f}` {does} nowhere this scan reads: the function or the forms the scan reads have moved"
        );
    }
    assert!(faults.is_empty(), "{rule}:\n{}", faults.join("\n"));
}

#[test]
fn every_skep_variable_is_named_in_args_alone() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let (mut faults, mut found) = (Vec::new(), Vec::new());
    for file in &files {
        let text = read(file);
        let shown = file.strip_prefix(&src).expect("under src").display().to_string();
        for (n, code) in code_lines(&text) {
            // A compile-time read — `env!`, `option_env!` — is the BUILD's
            // variable, never a setting the program reads: `SKEP_GIT_SHA`,
            // the commit the version line carries, is no flag's variable.
            if code.contains("env!(") {
                continue;
            }
            for (i, _) in code.match_indices("\"SKEP_") {
                let name: String = code[i + 1..].chars().take_while(|c| c.is_ascii_uppercase() || *c == '_').collect();
                if shown == "args.rs" {
                    found.push(name);
                } else {
                    faults.push(format!("src/{shown}:{n}: `{name}` is a setting — read it in src/args.rs, beside its flag"));
                }
            }
        }
    }
    found.sort();
    found.dedup();
    assert_eq!(found, VARIABLES, "src/args.rs names §9 item 21's five variables, merge's one, resolve's one and the dev binary's one: the scan reads them as `\"SKEP_…\"` literals");
    assert!(faults.is_empty(), "the settings are src/args.rs's (§9 item 21):\n{}", faults.join("\n"));
}

#[test]
fn every_variable_the_source_reads_is_a_row_of_the_readmes_settings() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let src = crate_dir.join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let mut found: Vec<(String, String)> = Vec::new();
    for file in &files {
        let text = read(file);
        let shown = file.strip_prefix(&src).expect("under src").display().to_string();
        for (n, code) in code_lines(&text) {
            // A compile-time read is the build's, tabled beside the table.
            if code.contains("env!(") {
                continue;
            }
            // Each form, and how far past its match the name begins: a
            // `"SKEP_…"` literal just inside its quote, a variable a read
            // names just past the read's opening quote.
            for (needle, skip) in [
                ("\"SKEP_", 1),
                ("env::var(\"", "env::var(\"".len()),
                ("env::var_os(\"", "env::var_os(\"".len()),
            ] {
                for (i, _) in code.match_indices(needle) {
                    let name: String = code[i + skip..]
                        .chars()
                        .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
                        .collect();
                    found.push((name, format!("src/{shown}:{n}")));
                }
            }
            if names(code, "temp_dir(") {
                found.push(("TMPDIR".to_string(), format!("src/{shown}:{n}")));
            }
        }
    }
    for name in VARIABLES.iter().chain(&["COMPUTERNAME", "HOSTNAME", "TMPDIR"]) {
        assert!(
            found.iter().any(|(f, _)| f == name),
            "the scan reads `{name}`: the forms it reads have moved"
        );
    }
    let readme = read(&crate_dir.join("README.md"));
    let settings =
        readme.split("\n## Settings\n").nth(1).expect("the README has a Settings section");
    let settings = settings.split("\n## ").next().unwrap_or(settings);
    let rows: Vec<&str> = settings.lines().filter(|l| l.starts_with("| ")).collect();
    assert!(rows.len() > 20, "the scan reads the README's settings tables: {} rows", rows.len());
    let faults: Vec<String> = found
        .iter()
        .filter(|(name, _)| !rows.iter().any(|r| r.contains(&format!("`{name}`"))))
        .map(|(name, at)| format!("{at}: `{name}` is read and is no row of the README's Settings"))
        .collect();
    assert!(faults.is_empty(), "every variable the programs read is tabled, its default and where it is read beside it:\n{}", faults.join("\n"));
}

/// One string literal of a file's product code.
struct Literal {
    /// The line its opening quote stands in, from 1.
    line: usize,
    /// Where the literal begins in the file, its opening quote or its `r`.
    start: usize,
    /// Its text: a line the source breaks by a `\\` is one line, and every
    /// other escape stands as it is written.
    text: String,
}

/// The string literals of a file's product code, in order: no comment is
/// read, no `#[cfg(test)]` item, and nothing from an inline `mod tests {` on.
fn literals(text: &str) -> Vec<Literal> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(c) = text[i..].chars().next() {
        let rest = &text[i..];
        let begins_a_line = text[..i].rsplit('\n').next().is_some_and(|before| before.trim().is_empty());
        if rest.starts_with("//") {
            i += rest.find('\n').unwrap_or(rest.len());
        } else if rest.starts_with("/*") {
            i += rest.find("*/").map_or(rest.len(), |end| end + 2);
        } else if begins_a_line && rest.starts_with("mod tests {") {
            break;
        } else if begins_a_line && rest.starts_with("#[cfg(test)]") {
            i += test_item(text, i);
        } else if let Some((opening, closing)) = raw_quotes(&text[..i], rest) {
            let body = &rest[opening..];
            let end = body.find(&closing).expect("a raw string closes");
            out.push(Literal { line: line_of(text, i), start: i, text: body[..end].to_string() });
            i += opening + end + closing.len();
        } else if c == '"' {
            let mut end = 1;
            while !rest[end..].starts_with('"') {
                let step = rest[end..].chars().next().expect("a string closes");
                end += step.len_utf8();
                if step == '\\' {
                    end += rest[end..].chars().next().expect("an escape has its character").len_utf8();
                }
            }
            out.push(Literal { line: line_of(text, i), start: i, text: unbroken(&rest[1..end]) });
            i += end + 1;
        } else if c == '\'' {
            i += char_literal(rest).unwrap_or(1);
        } else {
            i += c.len_utf8();
        }
    }
    out
}

/// The length of a raw string's opening and the text that closes it, where
/// `rest` opens one that no identifier before it runs into.
fn raw_quotes(before: &str, rest: &str) -> Option<(usize, String)> {
    let after = rest.strip_prefix('r')?;
    let hashes = after.len() - after.trim_start_matches('#').len();
    let opens = after[hashes..].starts_with('"') && (!before.ends_with(is_ident_char) || before.ends_with('b'));
    opens.then(|| (hashes + 2, format!("\"{}", "#".repeat(hashes))))
}

/// The length of the character literal that opens `rest`, or `None` where
/// its quote opens a lifetime.
fn char_literal(rest: &str) -> Option<usize> {
    let inner = &rest[1..];
    let first = inner.chars().next()?;
    if first == '\\' {
        let escaped = 1 + inner[1..].chars().next()?.len_utf8();
        return inner[escaped..].find('\'').map(|end| 1 + escaped + end + 1);
    }
    inner[first.len_utf8()..].starts_with('\'').then(|| 1 + first.len_utf8() + 1)
}

/// The length of the `#[cfg(test)]` item that begins at `start`: up to its
/// closing `}` at its own indent, or to the `;` of an item of one line.
fn test_item(text: &str, start: usize) -> usize {
    let indent = start - text[..start].rfind('\n').map_or(0, |n| n + 1);
    let mut length = 0;
    for (n, line) in text[start..].split_inclusive('\n').enumerate() {
        length += line.len();
        let own_indent = line.len() - line.trim_start().len() == if n == 0 { 0 } else { indent };
        if n > 0 && own_indent && (line.trim_start().starts_with('}') || line.trim_end().ends_with(';')) {
            break;
        }
    }
    length
}

/// A literal's text with each line the source breaks by a `\\` joined again.
fn unbroken(text: &str) -> String {
    let mut parts = text.split("\\\n");
    let mut out = parts.next().unwrap_or("").to_string();
    for part in parts {
        out.push_str(part.trim_start());
    }
    out
}

/// The line of `text` that the byte `at` stands in, from 1.
fn line_of(text: &str, at: usize) -> usize {
    text[..at].matches('\n').count() + 1
}

/// The first rule's id, section or document of the makers that `text` names:
/// an id of any family (`AUTH-5.42`, `SOURCE-CLIENT-1213`, `RES-65`,
/// `B3-S7`), a letter and a number (`P25`, `I3`), a `§`, a `decision 9`, or
/// one of the [`DOCUMENTS`].
fn cited(text: &str) -> Option<String> {
    let words = text.split(|c: char| !(is_ident_char(c) || c == '.' || c == '-')).map(|word| word.trim_end_matches('.'));
    words
        .clone()
        .find(|word| is_a_rules_id(word))
        .map(str::to_string)
        .or_else(|| text.contains('§').then(|| "§".to_string()))
        .or_else(|| DOCUMENTS.iter().find(|document| text.contains(**document)).map(|document| document.to_string()))
        .or_else(|| words.clone().zip(words.skip(1)).find(|(word, number)| word.eq_ignore_ascii_case("decision") && number.starts_with(|c: char| c.is_ascii_digit())).map(|(word, number)| format!("{word} {number}")))
}

/// Whether `word` has the form of a rule's id: a capital and one to three
/// figures, or capitals, then the parts between its dashes, the last a
/// number, which may have points and a letter at its end.
fn is_a_rules_id(word: &str) -> bool {
    if NO_RULE.iter().any(|standard| word.starts_with(standard)) {
        return false;
    }
    let capitals = |part: &str| !part.is_empty() && part.chars().all(|c| c.is_ascii_uppercase());
    let figures = |part: &str| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit());
    let letter_and_number = |part: &str| part.len() <= 4 && part.starts_with(|c: char| c.is_ascii_uppercase()) && figures(&part[1..]);
    let Some((family, number)) = word.rsplit_once('-') else { return letter_and_number(word) };
    let numbered = number.trim_start_matches(|c: char| c.is_ascii_uppercase()).trim_end_matches(|c: char| c.is_ascii_lowercase());
    let mut parts = family.split('-');
    let first = parts.next().unwrap_or("");
    (first.len() > 1 && (capitals(first) || letter_and_number(first))) && parts.all(capitals) && numbered.split('.').all(figures)
}

/// Whether the literal `text`, after the code `before` it, is the rule of a
/// statement: an id and nothing else but its own step or clause, where a
/// `Statement` takes its `rule` — in the struct, in the client's `say` and
/// `destroy`, which hand it on, and in its table of the hire's statements.
fn is_a_statements_rule(before: &str, text: &str) -> bool {
    let id_alone = (text.starts_with('§') || cited(text.split(' ').next().unwrap_or("")).is_some() || text.starts_with("AUTH RES-"))
        && text.len() < 48
        && text.chars().all(|c| c.is_ascii_alphanumeric() || " .,-()§".contains(c));
    let before = before.trim_end();
    let call = &before[before.rfind([';', '{', '}']).map_or(0, |n| n + 1)..];
    let in_the_hires_table = before.rfind("\npub const HIRE_COPY: ").is_some_and(|n| !before[n..].contains("\n];")) && before.ends_with('(');
    let takes_a_rule = before.ends_with("rule:")
        || call.rsplit_once("say(").is_some_and(|(_, given)| given.trim() == "person,")
        || call.rsplit_once("destroy(person,").is_some_and(|(_, given)| given.ends_with(',') && given.matches(',').count() >= 2)
        || in_the_hires_table;
    id_alone && takes_a_rule
}

/// Whether `file` holds tests alone: a module's own `tests.rs`, or a file of
/// a `tests` directory.
fn is_test_file(file: &Path) -> bool {
    file.ends_with("tests.rs") || file.components().any(|part| part.as_os_str() == "tests")
}

/// Whether `code` names one of std's print macros, each a whole word: an
/// `eprint!` is never read as the `print!` it ends with.
fn print_macro(code: &str) -> bool {
    ["print!", "println!", "eprint!", "eprintln!"].iter().any(|needle| names(code, needle))
}

/// Whether `code` writes to stdout: a `stdout(` handle, the print macros
/// being refused outright.
fn writes_stdout(code: &str) -> bool {
    names(code, "stdout(")
}

/// Whether `code` writes to stderr: a `stderr(` handle.
fn writes_stderr(code: &str) -> bool {
    names(code, "stderr(")
}

/// Whether `code` touches stdin: a `stdin(` handle.
fn touches_stdin(code: &str) -> bool {
    names(code, "stdin(")
}

/// Whether `code` ends the process: an `exit(` or an `abort(`, bare or
/// through a path — never an `exit_code(`, which names the code and ends
/// nothing.
fn ends_the_process(code: &str) -> bool {
    names(code, "exit(") || names(code, "abort(")
}

/// Whether `code` appends to a file raw: an `append(true)` or a
/// `create_new(true)` on a file's open options, each read after its `.`.
fn appends_raw(code: &str) -> bool {
    names(code, "append(true)") || names(code, "create_new(true)")
}

/// Whether `code` holds `needle` as a whole word — no identifier character
/// directly before it.
fn names(code: &str, needle: &str) -> bool {
    code.match_indices(needle).any(|(i, _)| !code[..i].ends_with(is_ident_char))
}

/// The function a column-0 `fn` line opens — with or without a visibility —
/// or `None` for any other line.
fn column_0_function(code: &str) -> Option<String> {
    let item = match code.strip_prefix("pub") {
        Some(rest) => rest.split_once(' ').map_or("", |(_, item)| item),
        None => code,
    };
    let rest = item.strip_prefix("fn ")?;
    Some(rest.chars().take_while(|c| is_ident_char(*c)).collect())
}

fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The module a line declares — `mod key;`, with or without a visibility —
/// or `None` for any other line, an inline `mod x {` included.
fn declared_module(line: &str) -> Option<&str> {
    let item = match line.strip_prefix("pub") {
        Some(rest) => rest.split_once(' ').map_or("", |(_, item)| item),
        None => line,
    };
    item.strip_prefix("mod ")?.strip_suffix(';')
}

/// The modules a root declares, in order, each with the file that holds it:
/// the `#[path = "…"]` attribute directly above a `mod name;` line places
/// it, else `name.rs` beside the root.
fn modules_of(root: &Path) -> Vec<(String, PathBuf)> {
    let dir = root.parent().expect("a root has a directory");
    let text = read(root);
    let mut out = Vec::new();
    let mut placed: Option<PathBuf> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(path) =
            line.strip_prefix("#[path = \"").and_then(|rest| rest.strip_suffix("\"]"))
        {
            // Joined lexically — `src/dev/../args.rs` is `src/args.rs` — so
            // the file is named as the tree names it.
            let mut joined = dir.to_path_buf();
            for part in Path::new(path).components() {
                match part {
                    std::path::Component::ParentDir => {
                        joined.pop();
                    }
                    std::path::Component::CurDir => {}
                    other => joined.push(other),
                }
            }
            placed = Some(joined);
            continue;
        }
        if let Some(name) = declared_module(line) {
            let file = placed.take().unwrap_or_else(|| dir.join(format!("{name}.rs")));
            out.push((name.to_string(), file));
        } else if !line.starts_with("#[") {
            placed = None;
        }
    }
    out
}

/// Every file under the crate's `tree` that its parent does not declare, as
/// a fault naming both — the compiler never reads such a file, and no build
/// says so. `root` is the stem of the tree's root file: `main` for `src/`
/// and for the test target's `tests/it/` alike.
fn undeclared_files(crate_dir: &Path, tree: &str, root: &str) -> Vec<String> {
    let dir = crate_dir.join(tree);
    let shown = |path: &Path| path.strip_prefix(crate_dir).expect("under the crate").display().to_string();
    let mut files = Vec::new();
    rust_files(&dir, &mut files);
    let (mut faults, mut held) = (Vec::new(), 0);
    for file in &files {
        let Some((parent, name)) = declared_by(&dir, root, file) else { continue };
        held += 1;
        let parent_text = std::fs::read_to_string(&parent).unwrap_or_default();
        if !parent_text.lines().any(|line| declared_module(line.trim()) == Some(name.as_str())) {
            faults.push(format!("{}: {} declares no `mod {name};` — the compiler never reads this file", shown(file), shown(&parent)));
        }
    }
    assert!(held > 0, "{tree}: this check held no file to its parent — the layout it reads has moved");
    faults
}

/// The file that must declare `file`, and the name it must declare it by, in
/// the tree at `dir` whose root file's stem is `root` — or `None` for the
/// root itself. A file directly in the tree is declared by the root under its
/// stem: `src/main.rs` declares `args` for `src/args.rs`. A file in a
/// subdirectory is declared by the module that directory is named for, `x.rs`
/// beside it or `x/mod.rs` inside it: `src/commands/bind.rs` is `bind` to
/// `src/commands.rs`. A subdirectory holding a `main.rs` is a SECOND
/// BINARY's tree, rooted there: `src/dev/main.rs` is a root the manifest's
/// `[[bin]]` names, and `src/dev/seed.rs` is `seed` to it.
fn declared_by(dir: &Path, root: &str, file: &Path) -> Option<(PathBuf, String)> {
    let relative = file.strip_prefix(dir).ok()?;
    let mut parts: Vec<String> = relative.iter().map(|part| part.to_string_lossy().into_owned()).collect();
    if let Some(first) = parts.first() {
        let sub = dir.join(first);
        if parts.len() > 1 && sub.join("main.rs").is_file() {
            return declared_by(&sub, "main", file);
        }
    }
    let last = parts.pop()?;
    let name = match last.strip_suffix(".rs")? {
        stem if stem == root && parts.is_empty() => return None,
        "mod" => parts.pop()?,
        stem => stem.to_string(),
    };
    let parent = match parts.split_last() {
        None => dir.join(format!("{root}.rs")),
        Some((sub, above)) => {
            let base = above.iter().fold(dir.to_path_buf(), |path, part| path.join(part));
            let flat = base.join(format!("{sub}.rs"));
            if flat.exists() {
                flat
            } else {
                base.join(sub).join("mod.rs")
            }
        }
    };
    Some((parent, name))
}

/// The first segment of every `crate::…` path in code ([`code_lines`]), with
/// its line. A brace group directly after `crate::` would hide the modules
/// its members name, so it is read as a segment of its own and refused.
fn crate_paths(text: &str) -> Vec<(usize, String)> {
    let mut named = Vec::new();
    for (n, code) in code_lines(text) {
        for (i, _) in code.match_indices("crate::") {
            let after = &code[i + "crate::".len()..];
            let segment: String = if after.starts_with('{') { "{…}".to_string() } else { after.chars().take_while(|c| is_ident_char(*c)).collect() };
            named.push((n, segment));
        }
    }
    named
}

/// A file's code lines, numbered from 1: a comment line is not code, a
/// trailing ` //` comment is cut, and nothing from an inline `mod tests {`
/// on is read.
fn code_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .take_while(|(_, line)| line.trim() != "mod tests {")
        .filter(|(_, line)| !line.trim_start().starts_with("//"))
        .map(|(i, line)| (i + 1, line.split(" //").next().unwrap_or(line)))
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Every `.rs` file under `dir`, recursively, in order; nothing when `dir`
/// is absent.
fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<PathBuf> = entries.map(|e| e.expect("a readable entry").path()).collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}
