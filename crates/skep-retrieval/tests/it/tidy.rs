//! THE MODULE MAP, CHECKED: `src/lib.rs` declares this crate's modules in
//! dependency order, each with a line saying what it holds and each naming
//! in code only the modules above it, and this is that sentence as tests —
//! together with three rules no compiler error reports: one about M4, one
//! about the budgets, and one about which of M5's reads a query may ask.
//!
//! The tree's shape: every file under `src/`, and under the test target's
//! `tests/it/`, is a module its parent declares — the compiler never reads
//! a file no `mod` names, and no build says so, so an undeclared suite file
//! is a suite that never runs — and every `src/` declaration but a `tests`
//! module carries its map line, a `//` comment directly above it.
//!
//! Every `crate::…` path a module's files name in code — its tests included,
//! comments and doc links not — names that module or one declared above it.
//! A path through the root's re-exports (`crate::MAX_COMPARE_PAIRS`) hides
//! the module it reaches, so it is refused: code names an item by its home
//! module (`crate::budget::MAX_COMPARE_PAIRS`). A module's children name
//! their parent through `super::`, which is the tree itself and not an edge
//! between modules. The check counts the paths it reads between modules, so
//! a check gone blind fails rather than passing a clean tree.
//!
//! The M4 rule is held over every code line under `src/`, tests included:
//! only `query/retrieve.rs`, RETRIEVEV's file and the line read's, names the
//! content store. The scan also asserts
//! that it found the site the rule allows, so a scan that matches nothing
//! fails rather than passing a clean tree.
//!
//! The budget rule is held the same way: every count is taken through
//! `budget.rs`'s `Count`, so no code line under `src/` but `budget.rs`
//! compares anything to a `MAX_` budget — the guard a producer would otherwise
//! spell by hand. That scan too asserts it read the budgets' uses, and that it
//! still recognizes the guards it exists to refuse.
//!
//! The read rule is held the same way: no code line under `src/` asks M5 an
//! eager read — every query that resolves a span pulls `iter_resolve`, and
//! FINDDOCSCONTAINING's filter asks `arranges_any` — because the eager twins
//! answer the same and materialize what the lazy ones hold back. That scan
//! asserts it found each lazy read where it belongs.
//!
//! And the walk rule: each file of a budgeted query admits one walk's price
//! for each walk it pulls.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[test]
fn every_file_is_declared_and_every_declaration_says_what_it_holds() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut faults = undeclared_files(crate_dir, "src", "lib");
    faults.extend(undeclared_files(crate_dir, "tests/it", "main"));
    let src = crate_dir.join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    for file in &files {
        let path = file.strip_prefix(&src).expect("under src").display();
        let text = std::fs::read_to_string(file).expect("a source file is readable");
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let Some(name) = declared_module(line.trim()) else {
                continue;
            };
            if name == "tests" {
                continue;
            }
            let above = lines[..i]
                .iter()
                .rev()
                .map(|l| l.trim())
                .find(|l| !l.starts_with("#["));
            if !above.is_some_and(|l| l.starts_with("// ")) {
                faults.push(format!(
                    "src/{path}:{}: `mod {name};` has no map line — a `//` comment directly \
                     above it saying what the module holds",
                    i + 1
                ));
            }
        }
    }
    assert!(
        faults.is_empty(),
        "the module tree does not hold:\n{}",
        faults.join("\n")
    );
}

#[test]
fn every_module_names_only_itself_and_modules_declared_above_it() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let lib = std::fs::read_to_string(src.join("lib.rs")).expect("src/lib.rs is readable");
    let order: Vec<&str> = lib
        .lines()
        .filter_map(|l| declared_module(l.trim()))
        .collect();
    assert!(
        order.len() > 1,
        "src/lib.rs declares its modules as `mod name;` lines"
    );
    let rank: HashMap<&str, usize> = order.iter().enumerate().map(|(i, m)| (*m, i)).collect();

    let (mut faults, mut edges) = (Vec::new(), 0);
    for (own_rank, module) in order.iter().enumerate() {
        let mut files = vec![src.join(format!("{module}.rs"))];
        rust_files(&src.join(module), &mut files);
        for file in files {
            let text = std::fs::read_to_string(&file).expect("a module file is readable");
            let shown = file.strip_prefix(&src).expect("under src").display();
            for named in crate_paths(&text) {
                match rank.get(named.as_str()) {
                    Some(&r) if r > own_rank => faults.push(format!(
                        "{shown}: `crate::{named}` is declared below `{module}`"
                    )),
                    Some(&r) => edges += usize::from(r < own_rank),
                    None => faults.push(format!(
                        "{shown}: `crate::{named}` goes through the root's re-exports — name \
                         the item by its home module"
                    )),
                }
            }
        }
    }
    assert!(
        edges > 0,
        "this check read no path between modules at all: the forms it reads have moved"
    );
    assert!(
        faults.is_empty(),
        "a module names one declared below it, or an item through the root — move the item, \
         reorder src/lib.rs, or name the item's home module:\n{}",
        faults.join("\n")
    );
}

/// RETRIEVEV and the line read alone open M4: `HasContent` bounds the impl
/// block they share and nothing else, so the other six operations are
/// value-blind by construction rather than by a rule their cards ask a
/// maintainer to keep. The compiler keeps that only for as long as no second
/// bound names the trait, and it accepts a second as readily as the first, so
/// the rule is held here: no file under `src/` but `query/retrieve.rs` names
/// the content store — `HasContent`, the accessor that reaches it, or
/// `ContentStore`, the store itself.
#[test]
fn only_retrieve_names_the_content_store() {
    let (retrieve, elsewhere): (Vec<_>, Vec<_>) = scan(names_the_content_store)
        .into_iter()
        .partition(|(file, _)| file == Path::new("query/retrieve.rs"));
    assert!(
        elsewhere.is_empty(),
        "only `query/retrieve.rs` names the content store; the other six operations answer \
         without reading a value, under `RetrievalWorld` alone:\n{}",
        render(&elsewhere)
    );
    assert!(
        !retrieve.is_empty(),
        "RETRIEVEV's and the line read's impl block names it, so a scan that finds nothing \
         there is broken"
    );
}

/// Whether `code` names `HasContent` or `ContentStore` as a whole identifier.
fn names_the_content_store(code: &str) -> bool {
    ["HasContent", "ContentStore"].iter().any(|word| {
        code.match_indices(word).any(|(i, _)| {
            let (before, after) = (&code[..i], &code[i + word.len()..]);
            !before.ends_with(is_ident_char) && !after.starts_with(is_ident_char)
        })
    })
}

fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Every count is taken through `budget.rs`'s `Count`, which admits exactly a
/// budget and refuses a batch that would exceed it before it lands. No compiler
/// error reports a producer that spells that boundary itself — a length
/// compared to a budget by hand — so no code line under `src/` but
/// `budget.rs` compares anything to a `MAX_` budget. The scan asserts it read
/// the budgets' uses and that it still recognizes the two guards this crate's
/// producers have spelled by hand, so a scan gone blind fails rather than
/// passing a clean tree.
#[test]
fn only_budget_compares_a_count_to_a_budget() {
    assert!(
        compares("if out.len() >= MAX_COMPARE_PAIRS {")
            && compares("if coverage_spans.len() == MAX_FIND_COVERAGE_SPANS {"),
        "`compares` no longer recognizes a budget guard spelled by hand"
    );
    let uses: Vec<_> = scan(|code| code.contains("MAX_"))
        .into_iter()
        .filter(|(file, _)| file != Path::new("budget.rs"))
        .collect();
    assert!(
        !uses.is_empty(),
        "the operations name the budgets they count against, so a scan that finds no use is broken"
    );
    let compared: Vec<_> = uses
        .into_iter()
        .filter(|(_, code)| compares(code))
        .collect();
    assert!(
        compared.is_empty(),
        "only `budget.rs` compares a count to a budget; a producer admits through its \
         `Count`:\n{}",
        render(&compared)
    );
}

/// Whether `code` compares one value to another.
fn compares(code: &str) -> bool {
    [">=", "<=", "==", "!=", " > ", " < "]
        .iter()
        .any(|op| code.contains(op))
}

/// Every query that resolves a span holds what it counts or keeps and never
/// the span's whole resolution, because each asks M5 its LAZY read:
/// `query/compare.rs`, `query/find.rs` and `query/retrieve.rs` pull
/// `iter_resolve` an ispan at a time and count each ispan against their budgets
/// as it arrives, so an over-budget request stops its walk at the budget
/// (`MAX_COMPARE_OPERAND_BLOCKS`' and `MAX_DELIVERY_ITEMS`' cards);
/// `query/origin.rs` pulls it the same way and keeps each ispan's origin, so
/// SHOWORIGIN holds its answer and the ispan in hand rather than the span's
/// whole resolution; and `query/find.rs` asks `arranges_any` whether a
/// footprint is empty rather than building one (the COST paragraph of
/// `find_docs_containing`).
/// M5 publishes the eager twin of each — `resolve`, `project` — and they
/// answer exactly the same, so no behavioural test can tell a query that
/// stops from one that materializes a document's every ispan and is refused
/// afterwards. No code line under `src/` calls an eager read, and the scan
/// asserts it found each lazy one where it belongs, so a scan gone blind
/// fails rather than passing a clean tree.
#[test]
fn every_query_asks_m5_only_its_lazy_reads() {
    assert!(
        calls("for ispan in m5.resolve(&surface, span) {", "resolve")
            && calls("!M5State::project(m5, d, &coverage).is_empty()", "project")
            && !calls("for ispan in m5.iter_resolve(&surface, span) {", "resolve"),
        "`calls` no longer tells a call of an eager read from the lazy one named after it"
    );
    let eager = scan(|code| ["resolve", "project"].iter().any(|read| calls(code, read)));
    assert!(
        eager.is_empty(),
        "a query asks M5 an eager read, which materializes what its budget exists to stop \
         or what its answer never needs:\n{}",
        render(&eager)
    );
    for (file, read) in [
        ("query/compare.rs", "iter_resolve"),
        ("query/find.rs", "iter_resolve"),
        ("query/retrieve.rs", "iter_resolve"),
        ("query/origin.rs", "iter_resolve"),
        ("query/find.rs", "arranges_any"),
    ] {
        assert!(
            scan(|code| calls(code, read))
                .iter()
                .any(|(hit, _)| hit == Path::new(file)),
            "{file} asks M5 `{read}`, so a scan that finds no such call there is broken"
        );
    }
}

/// The line read admits its walk's price, and no span's resolution is
/// priced.
///
/// The line read holds the walk it asks of M5 — every content ispan of its
/// surface — to the walk budget: it admits `walk_price` against its count
/// before `iter_resolve` pulls the first ispan. Its price is its surface's ispan
/// count, which no fixture takes to the budget, so no behavioural test
/// tells a line read that prices its walk from one that does not, and the
/// pairing is held here: `query/retrieve.rs` pulls two walks, RETRIEVEV's
/// spans and the line read's extent, and admits one price. RETRIEVEV,
/// COMPARE and FINDDOCSCONTAINING resolve spans, which M5 reaches by a
/// descent, and admit none: their own budgets count what a resolution
/// yields. `query/origin.rs` pulls SHOWORIGIN's walk, which carries no
/// budget, and is not among them.
#[test]
fn the_line_read_admits_its_walks_price_and_no_spans_resolution_is_priced() {
    for (file, walks, priced) in [
        ("query/compare.rs", 1, 0),
        ("query/find.rs", 1, 0),
        ("query/retrieve.rs", 2, 1),
    ] {
        let in_file = |pred: &dyn Fn(&str) -> bool| {
            scan(pred)
                .iter()
                .filter(|(hit, _)| hit == Path::new(file))
                .count()
        };
        assert_eq!(
            in_file(&|code| calls(code, "iter_resolve")),
            walks,
            "{file} pulls {walks} walk(s), so a scan that finds another number is broken"
        );
        assert_eq!(
            in_file(&|code| code.contains(".admit(walk_price(")),
            priced,
            "{file} admits {priced} walk price(s) against the walk budget"
        );
    }
}

/// Whether `code` calls `read` as a whole identifier — `m5.resolve(` or
/// `M5State::resolve(`, never the longer `iter_resolve(` named after it.
fn calls(code: &str, read: &str) -> bool {
    code.match_indices(read).any(|(i, _)| {
        !code[..i].ends_with(is_ident_char) && code[i + read.len()..].starts_with('(')
    })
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

/// Every file under the crate's `tree` that its parent does not declare, as
/// a fault naming both — the compiler never reads such a file, and no build
/// says so. `root` is the stem of the tree's root file: `lib` for `src/`,
/// `main` for the test target's `tests/it/`.
fn undeclared_files(crate_dir: &Path, tree: &str, root: &str) -> Vec<String> {
    let dir = crate_dir.join(tree);
    let shown = |path: &Path| {
        path.strip_prefix(crate_dir)
            .expect("under the crate")
            .display()
            .to_string()
    };
    let mut files = Vec::new();
    rust_files(&dir, &mut files);
    let (mut faults, mut held) = (Vec::new(), 0);
    for file in &files {
        let Some((parent, name)) = declared_by(&dir, root, file) else {
            continue;
        };
        held += 1;
        let parent_text = std::fs::read_to_string(&parent).unwrap_or_default();
        if !parent_text
            .lines()
            .any(|line| declared_module(line.trim()) == Some(name.as_str()))
        {
            faults.push(format!(
                "{}: {} declares no `mod {name};` — the compiler never reads this file",
                shown(file),
                shown(&parent)
            ));
        }
    }
    assert!(
        held > 0,
        "{tree}: this check held no file to its parent — the layout it reads has moved"
    );
    faults
}

/// The file that must declare `file`, and the name it must declare it by, in
/// the tree at `dir` whose root file's stem is `root` — or `None` for the
/// root itself. A file directly in the tree is declared by the root under its
/// stem: `lib.rs` declares `budget` for `src/budget.rs`, and `main.rs`
/// declares `find` for `tests/it/find.rs`. A file in a subdirectory is
/// declared by the module that directory is named for, `x.rs` beside it or
/// `x/mod.rs` inside it: `src/query/find.rs` is `find` to `src/query.rs`.
fn declared_by(dir: &Path, root: &str, file: &Path) -> Option<(PathBuf, String)> {
    let relative = file.strip_prefix(dir).ok()?;
    let mut parts: Vec<String> = relative
        .iter()
        .map(|part| part.to_string_lossy().into_owned())
        .collect();
    let last = parts.pop()?;
    let name = match last.strip_suffix(".rs")? {
        stem if stem == root && parts.is_empty() => return None,
        "mod" => parts.pop()?,
        stem => stem.to_string(),
    };
    let parent = match parts.split_last() {
        None => dir.join(format!("{root}.rs")),
        Some((sub, above)) => {
            let base = above
                .iter()
                .fold(dir.to_path_buf(), |path, part| path.join(part));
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

/// The first segment of every `crate::…` path in code ([`code_lines`]). A
/// brace group directly after `crate::` is refused rather than half-read:
/// this crate names one module per path.
fn crate_paths(text: &str) -> Vec<String> {
    let mut named = Vec::new();
    for code in code_lines(text) {
        for (i, _) in code.match_indices("crate::") {
            let after = &code[i + "crate::".len()..];
            assert!(!after.starts_with('{'), "a `crate::{{…}}` group: {code}");
            let segment: String = after
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            named.push(segment);
        }
    }
    named
}

/// Every code line under `src/` that `pred` holds of, with its file's path
/// relative to `src/`.
fn scan(pred: impl Fn(&str) -> bool) -> Vec<(PathBuf, String)> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let mut hits = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("a source file is readable");
        let path = file.strip_prefix(&src).expect("under src").to_path_buf();
        for code in code_lines(&text).filter(|code| pred(code)) {
            hits.push((path.clone(), code.trim().to_string()));
        }
    }
    hits
}

/// The code of `text`, line by line: a comment line is not code, and neither
/// is a line's trailing comment.
fn code_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .map(|line| {
            line.split(" //")
                .next()
                .expect("split yields a first piece")
        })
}

/// Scan hits, one line each, for an assertion message.
fn render(hits: &[(PathBuf, String)]) -> String {
    let lines: Vec<String> = hits
        .iter()
        .map(|(file, code)| format!("{}: {code}", file.display()))
        .collect();
    lines.join("\n")
}

/// Every `.rs` file under `dir`, recursively; nothing when `dir` is absent.
fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = entries
        .map(|e| e.expect("a readable entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}
