//! The rules of mechanism, held to their form: `PATTERNS.md` gives each rule
//! one bullet, which says what must hold and then carries a **Holds it**, a
//! **Checked by** and a **Closed** line. Each test holds one part of that,
//! reading the file at test runtime from the repository's root, so a changed
//! sentence needs no rebuild.
//!
//! - Every rule carries its three lines, once each and in that order. A
//!   pointer, a number whose rule was merged into another, carries none and
//!   names a rule that stands.
//! - Every module, path and feature a **Holds it** line names outside
//!   parentheses stands in the tree. The functions, types and files inside a
//!   module that a line names in parentheses are not read.
//! - No sentence of the file runs past thirty words, a code span counted as
//!   one. Every paragraph, list item and line is read, the rules' three lines
//!   among them; a heading is not.
//!
//! No test pins a rule's words, a count of rules or the file's size.

use std::path::{Path, PathBuf};

/// The file's name, spelled once.
const NAME: &str = "PATTERNS.md";

/// A rule number's prefix, spelled once: a rule's bullet opens at the margin
/// with `- **` and this, and the control inputs below build their rules from
/// it.
const PREFIX: &str = "SP-";

/// The three lines a rule carries, in the order it carries them.
const LINES: [&str; 3] = ["**Holds it:**", "**Checked by:**", "**Closed:**"];

/// The most words a sentence may hold, a code span counted as one.
const MOST_WORDS: usize = 30;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &Path) -> String {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    String::from_utf8_lossy(&bytes).into_owned()
}

fn patterns_md() -> String {
    read(&root().join(NAME))
}

/// One bullet that opens with `- **` and [`PREFIX`].
struct Rule<'a> {
    /// Its number as the file spells it: `SP-3`.
    id: String,
    /// Whether it is a pointer: its bold closes after its number, with no
    /// title, as a number merged into another rule's is written.
    pointer: bool,
    /// The number of its first line, from one.
    first: usize,
    /// Its lines, the first among them: every line after the first that is
    /// indented, and a blank line where an indented line follows it.
    lines: Vec<&'a str>,
}

/// Each rule of `text`, in the file's order.
fn rules(text: &str) -> Vec<Rule<'_>> {
    let lines: Vec<&str> = text.lines().collect();
    let opening = format!("- **{PREFIX}");
    let mut found = Vec::new();
    let mut at = 0;
    while at < lines.len() {
        let Some(rest) = lines[at].strip_prefix(opening.as_str()) else {
            at += 1;
            continue;
        };
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        let pointer = rest[digits.len()..].starts_with("**");
        let mut end = at + 1;
        while end < lines.len() {
            let next = lines[end..].iter().position(|line| !line.trim().is_empty()).map(|skip| end + skip);
            match next {
                Some(next) if lines[next].starts_with(' ') => end = next + 1,
                _ => break,
            }
        }
        found.push(Rule { id: format!("{PREFIX}{digits}"), pointer, first: at + 1, lines: lines[at..end].to_vec() });
        at = end;
    }
    found
}

/// What is wrong with a rule's three lines, if anything: each of [`LINES`]
/// opens one line of the rule, once, after the one before it. A pointer's
/// fault is a line of the three, which a pointer does not carry.
fn line_fault(rule: &Rule<'_>) -> Option<String> {
    let opened = |lead: &str| -> Vec<usize> {
        let lines = rule.lines.iter().enumerate();
        lines.filter(|(_, line)| line.trim_start().starts_with(lead)).map(|(index, _)| index).collect()
    };
    let found: Vec<Vec<usize>> = LINES.iter().map(|lead| opened(lead)).collect();
    if rule.pointer {
        let leads = LINES.iter().zip(&found);
        let carried: Vec<&str> = leads.filter(|(_, at)| !at.is_empty()).map(|(lead, _)| *lead).collect();
        return (!carried.is_empty()).then(|| format!("a pointer carries {carried:?}, which only a rule carries"));
    }
    let counts: Vec<usize> = found.iter().map(Vec::len).collect();
    if counts != [1, 1, 1] {
        let said: Vec<String> = LINES.iter().zip(&counts).map(|(lead, n)| format!("{lead} {n}")).collect();
        return Some(format!("its lines are not one each: {}", said.join(", ")));
    }
    (!(found[0][0] < found[1][0] && found[1][0] < found[2][0]))
        .then(|| format!("its lines do not stand in the order {LINES:?}"))
}

/// The numbers a pointer names: every [`PREFIX`] and digits in its text
/// after its own number.
fn pointed_at(rule: &Rule<'_>) -> Vec<String> {
    let text = rule.lines.join(" ");
    let own = format!("{}**", rule.id);
    let after = text.split_once(&own).map_or("", |(_, after)| after);
    let mut named = Vec::new();
    for (at, _) in after.match_indices(PREFIX) {
        let digits: String = after[at + PREFIX.len()..].chars().take_while(char::is_ascii_digit).collect();
        if !digits.is_empty() {
            named.push(format!("{PREFIX}{digits}"));
        }
    }
    named
}

#[test]
fn every_rule_carries_its_three_lines_once_each_in_order() {
    // The reader sees a rule, a rule over nested lines and blank ones, a
    // pointer, and each way a rule's lines can be wrong.
    let control = "\
# Head

- **#1 A rule.** What must hold.
  **Holds it:** `a`.
  **Checked by:** `t`.
  **Closed:** none yet.
- **#2 A rule with a list.** What must hold:
  - one case.

  **Holds it:**
  - `a`.

  **Checked by:** `t`.
  **Closed:** #1.
- **#3** merged into #1.
- **#4 A rule short a line.** What must hold.
  **Holds it:** `a`.
  **Closed:** none yet.
- **#5 A rule out of order.** What must hold.
  **Checked by:** `t`.
  **Holds it:** `a`.
  **Closed:** none yet.
- **#6** merged into #1.
  **Closed:** none yet.

## A section after
"
    .replace("**#", &format!("**{PREFIX}"))
    .replace("into #", &format!("into {PREFIX}"));
    let read = rules(&control);
    let ids: Vec<&str> = read.iter().map(|rule| rule.id.as_str()).collect();
    let wanted: Vec<String> = (1..=6).map(|n| format!("{PREFIX}{n}")).collect();
    assert_eq!(ids, wanted, "the reader reads each bullet that opens - **{PREFIX}");
    let pointers: Vec<bool> = read.iter().map(|rule| rule.pointer).collect();
    assert_eq!(pointers, [false, false, true, false, false, true], "a bold that closes on the number is a pointer");
    assert_eq!(read[1].lines.len(), 8, "a rule runs on over its nested lines and the blank lines inside it");
    assert_eq!(read[5].lines.len(), 2, "a rule ends where a line at the margin follows a blank one");
    let faults: Vec<bool> = read.iter().map(|rule| line_fault(rule).is_some()).collect();
    assert_eq!(faults, [false, false, false, true, true, true], "the reader tells a rule's three lines from a fault");
    assert_eq!(pointed_at(&read[2]), [wanted[0].clone()], "a pointer names the rule it was merged into");

    let text = patterns_md();
    let read = rules(&text);
    let held: Vec<&Rule<'_>> = read.iter().filter(|rule| !rule.pointer).collect();
    assert!(!held.is_empty(), "this check read no rule in {NAME}: the form it reads a rule's bullet by has moved");
    let mut faults: Vec<String> = held
        .iter()
        .filter_map(|rule| line_fault(rule).map(|fault| format!("{NAME}:{}: {}: {fault}", rule.first, rule.id)))
        .collect();
    for pointer in read.iter().filter(|rule| rule.pointer) {
        if let Some(fault) = line_fault(pointer) {
            faults.push(format!("{NAME}:{}: {}: {fault}", pointer.first, pointer.id));
        }
        let named = pointed_at(pointer);
        if named.is_empty() || !named.iter().all(|id| held.iter().any(|rule| rule.id == *id)) {
            faults.push(format!(
                "{NAME}:{}: {} is a pointer and names no rule the file holds: {named:?}",
                pointer.first, pointer.id
            ));
        }
    }
    assert!(
        faults.is_empty(),
        "each rule in {NAME} says what must hold, then carries a {}, a {} and a {} line, once each and in \
         that order:\n{}",
        LINES[0],
        LINES[1],
        LINES[2],
        faults.join("\n")
    );
}

/// The text of a rule's **Holds it** line: from the line it opens to the
/// line the next of the three opens, nested lines among them, joined.
fn holds_it(rule: &Rule<'_>) -> String {
    let mut taken = Vec::new();
    let mut inside = false;
    for line in &rule.lines {
        let trimmed = line.trim();
        if trimmed.starts_with(LINES[0]) {
            inside = true;
        } else if LINES[1..].iter().any(|lead| trimmed.starts_with(lead)) {
            inside = false;
        }
        if inside && !trimmed.is_empty() {
            taken.push(trimmed);
        }
    }
    taken.join(" ")
}

/// Every code span of `text` that stands outside parentheses. A
/// parenthesis inside a code span is the span's own; a last, unclosed
/// backtick opens no span.
fn named(text: &str) -> Vec<String> {
    let pieces: Vec<&str> = text.split('`').collect();
    let mut depth: i32 = 0;
    let mut spans = Vec::new();
    for (at, piece) in pieces.iter().enumerate() {
        let is_span = at % 2 == 1 && at + 1 < pieces.len();
        if is_span {
            if depth == 0 {
                spans.push(piece.to_string());
            }
            continue;
        }
        for c in piece.chars() {
            match c {
                '(' => depth += 1,
                ')' => depth = (depth - 1).max(0),
                _ => {}
            }
        }
    }
    spans
}

/// The features the workspace's manifests declare: every key of every
/// crate's `[features]` table.
fn features() -> Vec<String> {
    let dir = root().join("crates");
    let entries = std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("cannot list {}: {e}", dir.display()));
    let mut found = Vec::new();
    for entry in entries {
        let manifest = entry.expect("an entry of crates/").path().join("Cargo.toml");
        if !manifest.is_file() {
            continue;
        }
        let mut inside = false;
        for line in read(&manifest).lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.starts_with('[') {
                inside = line == "[features]";
            } else if let Some((key, _)) = line.split_once('=').filter(|_| inside) {
                found.push(key.trim().trim_matches('"').to_string());
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

/// Whether a name a **Holds it** line gives stands in the tree under
/// `root`. A name with a `/` is a path from the root, a file or a folder. A
/// name whose first part, `_` read as `-`, is a folder under `crates/` is a
/// crate or a module path: a crate is its `src/lib.rs` or `src/main.rs`, and
/// a module its file under `src/`, `name.rs` or `name/mod.rs`. Any other
/// name is a feature one of `features` declares.
fn stands(name: &str, root: &Path, features: &[String]) -> bool {
    if name.contains('/') {
        return root.join(name).exists();
    }
    let mut parts = name.split("::");
    let first = parts.next().unwrap_or("");
    let folder = root.join("crates").join(first.replace('_', "-"));
    if !first.is_empty() && folder.is_dir() {
        let modules: Vec<&str> = parts.collect();
        let src = folder.join("src");
        let Some((last, above)) = modules.split_last() else {
            return src.join("lib.rs").is_file() || src.join("main.rs").is_file();
        };
        let dir = above.iter().fold(src, |dir, part| dir.join(part));
        return dir.join(format!("{last}.rs")).is_file() || dir.join(last).join("mod.rs").is_file();
    }
    !name.contains("::") && features.iter().any(|feature| feature == name)
}

#[test]
fn every_module_a_holds_it_line_names_stands_in_the_tree() {
    // The reader takes each name outside parentheses, at any depth of them,
    // and none inside; and it tells a name that stands from one that does
    // not, in each form a line gives.
    let control = "**Holds it:** `skep_util::file` (`publish`, `write_once` (`inner`); a `(` and \
                   `x` after it), `skepd::server`, `crates/skep-util` and the `test-hooks` feature; \
                   `skepd` (`main`) and a last `unclosed";
    assert_eq!(
        named(control),
        ["skep_util::file", "skepd::server", "crates/skep-util", "test-hooks", "skepd"],
        "the reader reads the names outside parentheses"
    );
    let root = root();
    let features = features();
    let standing = ["skep_util::file", "skepd", "skepd::server", "skepd::server::scan", "crates/skep-util", "test-hooks"];
    for name in standing {
        assert!(stands(name, &root, &features), "`{name}` stands in the tree");
    }
    let absent = ["skep_util::nowhere", "skepd::server::nowhere", "nowhere::file", "crates/skep-nowhere", "no-such-feature"];
    for name in absent {
        assert!(!stands(name, &root, &features), "`{name}` stands nowhere in the tree");
    }

    let text = patterns_md();
    let (mut read, mut absent) = (0, Vec::new());
    for rule in rules(&text).iter().filter(|rule| !rule.pointer) {
        for name in named(&holds_it(rule)) {
            read += 1;
            if !stands(&name, &root, &features) {
                absent.push(format!("{}: `{name}`", rule.id));
            }
        }
    }
    assert!(read > 0, "this check read no name on a {} line in {NAME}: the form it reads has moved", LINES[0]);
    assert!(
        absent.is_empty(),
        "each name a {} line in {NAME} gives outside parentheses is a crate or a module path \
         (`skep_util::file`), a path from the repository's root, or a feature a crate declares; \
         these stand nowhere in the tree:\n{}",
        LINES[0],
        absent.join("\n")
    );
}

/// Whether a line is a Markdown heading: one to six `#` at the margin, then
/// a space.
fn heading(line: &str) -> bool {
    let hashes = line.chars().take_while(|c| *c == '#').count();
    (1..=6).contains(&hashes) && line[hashes..].starts_with(' ')
}

/// Whether a line, its indent taken off, opens a list item: `- `, or digits
/// then `. `.
fn list_item(trimmed: &str) -> bool {
    let digits = trimmed.chars().take_while(char::is_ascii_digit).count();
    trimmed.starts_with("- ") || (digits > 0 && trimmed[digits..].starts_with(". "))
}

/// The file's prose, block by block, each with the number of each of its
/// lines and the offset at which that line's text starts in the block's
/// joined text. A block is a paragraph, a list item or one of a rule's
/// [`LINES`] with the lines that follow it, joined by spaces; it ends at a
/// blank line, a heading, a fence or the next block's opening. A heading and
/// the lines inside a fence are not prose.
fn blocks(text: &str) -> Vec<(Vec<(usize, usize)>, String)> {
    let mut found: Vec<(Vec<(usize, usize)>, String)> = Vec::new();
    let mut open = false;
    let mut fenced = false;
    for (at, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            fenced = !fenced;
            open = false;
            continue;
        }
        if fenced || trimmed.is_empty() || heading(line) {
            open = false;
            continue;
        }
        let opens = list_item(trimmed) || LINES.iter().any(|lead| trimmed.starts_with(lead));
        if !open || opens {
            found.push((Vec::new(), String::new()));
            open = true;
        }
        let (starts, joined) = found.last_mut().expect("a block is open");
        if !joined.is_empty() {
            joined.push(' ');
        }
        starts.push((at + 1, joined.len()));
        joined.push_str(trimmed);
    }
    found
}

/// One word of a block: its text, a code span kept whole, and the offset in
/// the block at which it starts.
struct Word {
    text: String,
    at: usize,
}

/// The words of a block, split at white space outside code spans. A code
/// span and what is glued to it are one word; a `*` outside a span is a
/// mark, not text; a last, unclosed backtick opens no span.
fn words(block: &str) -> Vec<Word> {
    let ticks = block.matches('`').count();
    let last_tick = if ticks % 2 == 1 { block.rfind('`') } else { None };
    let mut found: Vec<Word> = Vec::new();
    let (mut current, mut start, mut in_code) = (String::new(), 0, false);
    for (at, c) in block.char_indices() {
        if c == '`' && Some(at) != last_tick {
            in_code = !in_code;
        } else if !in_code && c.is_whitespace() {
            if !current.is_empty() {
                found.push(Word { text: std::mem::take(&mut current), at: start });
            }
            continue;
        } else if !in_code && c == '*' {
            continue;
        }
        if current.is_empty() {
            start = at;
        }
        current.push(c);
    }
    if !current.is_empty() {
        found.push(Word { text: current, at: start });
    }
    found
}

/// Whether a word counts: it holds a letter or a digit, or is a code span.
fn counts(word: &str) -> bool {
    word.contains('`') || word.chars().any(char::is_alphanumeric)
}

/// Whether a word closes a sentence: it ends in `.`, `!` or `?`, outside a
/// code span, with only closing quotes or brackets after it.
fn closes(word: &str) -> bool {
    let bare = word.trim_end_matches([')', ']', '"', '\'', '»', '”', '’']);
    bare.ends_with(['.', '!', '?'])
}

/// Whether a word opens a sentence: past any opening quote or bracket, a
/// capital letter or a code span.
fn opens(word: &str) -> bool {
    let bare = word.trim_start_matches(['(', '[', '"', '\'', '«', '“', '‘']);
    bare.starts_with('`') || bare.chars().next().is_some_and(char::is_uppercase)
}

/// The sentences of a block: each its offset in the block, its counted
/// words, and its text. A sentence ends at a word that [`closes`] one where
/// the next word [`opens`] one, and at the block's end.
fn sentences(block: &str) -> Vec<(usize, usize, String)> {
    let words = words(block);
    let mut found = Vec::new();
    let mut from = 0;
    for at in 0..words.len() {
        let last = at + 1 == words.len();
        if last || (closes(&words[at].text) && opens(&words[at + 1].text)) {
            let taken = &words[from..=at];
            let counted = taken.iter().filter(|word| counts(&word.text)).count();
            let text = taken.iter().map(|word| word.text.as_str()).collect::<Vec<_>>().join(" ");
            found.push((taken[0].at, counted, text));
            from = at + 1;
        }
    }
    found
}

#[test]
fn no_sentence_runs_past_thirty_words() {
    // A sentence of thirty words, one of them a code span of several, is
    // within the bound, and one word more is past it.
    let thirty: Vec<String> = (1..=29).map(|n| format!("w{n}")).collect();
    let within = format!("{} `a span of five words`.", thirty.join(" "));
    let past = format!("w0 {within}");
    assert_eq!(sentences(&within).iter().map(|s| s.1).collect::<Vec<_>>(), [30], "{within}");
    assert_eq!(sentences(&past).iter().map(|s| s.1).collect::<Vec<_>>(), [31], "{past}");
    // A sentence ends at a stop before a capital or a code span, a bold mark
    // between them, and not at a stop inside a span or before a small letter.
    let control = "- **SP-1 A title.** It holds. `x.y` is a name, ends. here (`a.` b) and \"quoted.\" `z` \
                   opens? Yes! A — b";
    let split: Vec<String> = sentences(control).into_iter().map(|s| s.2).collect();
    assert_eq!(
        split,
        [
            "- SP-1 A title.",
            "It holds.",
            "`x.y` is a name, ends. here (`a.` b) and \"quoted.\"",
            "`z` opens?",
            "Yes!",
            "A — b"
        ],
        "the reader splits sentences where they end"
    );
    assert_eq!(sentences("a — b").iter().map(|s| s.1).collect::<Vec<_>>(), [2], "a dash is no word");
    // A block runs over its wrapped lines and ends at a blank line, a
    // heading, a list item and each of a rule's lines.
    let control =
        "# Title\n\nOne\ntwo.\n- An item\n  wrapped.\n  **Holds it:** `a`.\n  1. First\n  2. second.\n\n## Section\n#9 three.";
    let joined: Vec<String> = blocks(control).into_iter().map(|block| block.1).collect();
    assert_eq!(
        joined,
        ["One two.", "- An item wrapped.", "**Holds it:** `a`.", "1. First", "2. second.", "#9 three."],
        "the blocks of the file"
    );

    let text = patterns_md();
    let rules = rules(&text);
    let within_a_rule = |line: usize| {
        rules.iter().find(|rule| rule.first <= line && line < rule.first + rule.lines.len()).map(|rule| rule.id.clone())
    };
    let sections: Vec<(usize, &str)> = text
        .lines()
        .enumerate()
        .filter_map(|(at, line)| line.strip_prefix("## ").map(|title| (at + 1, title)))
        .collect();
    let section_of = |line: usize| {
        let above = sections.iter().rev().find(|(at, _)| *at < line);
        above.map_or_else(|| "the head".to_string(), |(_, title)| format!("§{title}"))
    };
    let (mut read, mut in_rules, mut long) = (0, 0, Vec::new());
    for (starts, block) in blocks(&text) {
        for (offset, counted, sentence) in sentences(&block) {
            let line = starts.iter().rev().find(|(_, start)| *start <= offset).map_or(starts[0].0, |(line, _)| *line);
            read += 1;
            let place = match within_a_rule(line) {
                Some(id) => {
                    in_rules += 1;
                    id
                }
                None => section_of(line),
            };
            if counted > MOST_WORDS {
                long.push(format!("{NAME}:{line}: {place}: {counted} words: {sentence}"));
            }
        }
    }
    assert!(read > 0, "this check read no sentence in {NAME}");
    assert!(in_rules > 0, "this check read no sentence inside a rule of {NAME}: the form it reads a rule by has moved");
    assert!(
        long.is_empty(),
        "no sentence in {NAME} runs past {MOST_WORDS} words, a code span counted as one: say each of \
         these as shorter sentences, or a list as bullets:\n{}",
        long.join("\n")
    );
}
