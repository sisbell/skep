//! The dev arm's script (`client.md` §4b.3, §4b.5): the file a run names.
//!
//! It is parsed into the answers the dev arm gives the secret and consent
//! moments of a ceremony, one per moment in order — the transport reads the
//! file and hands the answers in as
//! [`ArmConfig::Script`](crate::ArmConfig::Script).
//!
//! **The script's grammar.** One answer per line, `#` opening a comment:
//!
//! ```text
//! confirm yes | confirm no          a typed confirmation: the row, or `no`
//! typed <text>                      a typed confirmation answered in text
//! retype sheet [n] | wrong | declined   the re-type: off the n-th sheet shown
//!                                   (0 where absent), a wrong hex, declined
//! destination <path>                one anchor file's directory
//! import file <path> | sheet [n] | typed <hex> <prefix> | neither
//! kept | placed                     the kept-or-placed answer
//! abandon                           the person leaves at this moment
//! ```
//!
//! **A line may hold a seed**, whatever the grammar makes of it: a mistyped
//! `import typed` is a refused line or another form's, and a seed can be
//! pasted anywhere. So a refused line is named by its number alone, and an
//! answer's `Debug` shows no text, no path and no prefix typed (CLIENT-1332;
//! SP-15).

use std::fmt;
use std::path::PathBuf;

/// One scripted answer.
///
/// Its `Debug` shows what was typed as `…` — a confirmation's text, a path,
/// which a seed can be typed for, an import's seed and its prefix, which a
/// line that swaps the two or drops a word puts in each other's place — so no
/// `Talk` line that names an answer carries a seed.
#[derive(Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Answer {
    /// `confirm yes` or `confirm no`: a typed confirmation, the row or `no`.
    Confirm(bool),
    /// `typed <text>`: a typed confirmation answered in text.
    Typed(String),
    /// `retype sheet [n]`: the re-type off the n-th sheet shown.
    RetypeSheet(usize),
    /// `retype wrong`: the re-type answered with a wrong hex.
    RetypeWrong,
    /// `retype declined`: the re-type declined.
    RetypeDeclined,
    /// `destination <path>`: one anchor file's directory.
    Destination(PathBuf),
    /// `import file <path>`: the anchor import from the file at `<path>`.
    ImportFile(PathBuf),
    /// `import sheet [n]`: the anchor import off the n-th sheet shown.
    ImportSheet(usize),
    /// `import typed <hex> <prefix>`: the anchor import typed in.
    ImportTyped { seed_hex: String, fingerprint_prefix: String },
    /// `import neither`: the anchor import answered with neither.
    ImportNeither,
    /// `kept`: the kept-or-placed answer, kept.
    Kept,
    /// `placed`: the kept-or-placed answer, placed.
    Placed,
    /// `abandon`: the person leaves at this moment.
    Abandon,
}

impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Answer::Confirm(yes) => f.debug_tuple("Confirm").field(yes).finish(),
            Answer::Typed(_) => f.write_str("Typed(…)"),
            Answer::RetypeSheet(n) => f.debug_tuple("RetypeSheet").field(n).finish(),
            Answer::RetypeWrong => f.write_str("RetypeWrong"),
            Answer::RetypeDeclined => f.write_str("RetypeDeclined"),
            Answer::Destination(_) => f.write_str("Destination(…)"),
            Answer::ImportFile(_) => f.write_str("ImportFile(…)"),
            Answer::ImportSheet(n) => f.debug_tuple("ImportSheet").field(n).finish(),
            Answer::ImportTyped { .. } => f.write_str("ImportTyped(…)"),
            Answer::ImportNeither => f.write_str("ImportNeither"),
            Answer::Kept => f.write_str("Kept"),
            Answer::Placed => f.write_str("Placed"),
            Answer::Abandon => f.write_str("Abandon"),
        }
    }
}

/// A script line the grammar refuses, by its number.
///
/// No word of the line is carried, since any of them may be a seed's: what
/// makes the line one the grammar refuses may be the very word that would
/// have said so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptError {
    /// The line's number, counted from 1.
    pub line: usize,
}

impl fmt::Display for ScriptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "script line {} is no answer the grammar knows; the line is not shown, since it may hold a seed", self.line)
    }
}

impl std::error::Error for ScriptError {}

/// Parses the script's text into its answers, in order.
///
/// # Errors
///
/// Returns the first line the grammar refuses, by its number
/// ([`ScriptError`]).
pub fn parse(text: &str) -> Result<Vec<Answer>, ScriptError> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        let refused = || ScriptError { line: i + 1 };
        let index = |w: Option<&&str>| -> Result<usize, ScriptError> {
            match w {
                None => Ok(0),
                Some(n) => n.parse().map_err(|_| refused()),
            }
        };
        let answer = match words.as_slice() {
            ["confirm", "yes"] => Answer::Confirm(true),
            ["confirm", "no"] => Answer::Confirm(false),
            ["typed", rest @ ..] if !rest.is_empty() => Answer::Typed(rest.join(" ")),
            ["retype", "sheet", rest @ ..] if rest.len() <= 1 => Answer::RetypeSheet(index(rest.first())?),
            ["retype", "wrong"] => Answer::RetypeWrong,
            ["retype", "declined"] => Answer::RetypeDeclined,
            ["destination", path] => Answer::Destination(PathBuf::from(path)),
            ["import", "file", path] => Answer::ImportFile(PathBuf::from(path)),
            ["import", "sheet", rest @ ..] if rest.len() <= 1 => Answer::ImportSheet(index(rest.first())?),
            ["import", "typed", seed_hex, prefix] => Answer::ImportTyped { seed_hex: (*seed_hex).to_string(), fingerprint_prefix: (*prefix).to_string() },
            ["import", "neither"] => Answer::ImportNeither,
            ["kept"] => Answer::Kept,
            ["placed"] => Answer::Placed,
            ["abandon"] => Answer::Abandon,
            _ => return Err(refused()),
        };
        out.push(answer);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks that every form parses and a line of no form is refused.
    ///
    /// A comment and a blank line are skipped, and the refused line is named
    /// by its number alone.
    #[test]
    fn the_script_grammar_parses_every_form_and_refuses_the_rest() {
        let text = "# a comment\n\nconfirm yes\nconfirm no\ntyped a wrong row\nretype sheet\nretype sheet 1\nretype wrong\nretype declined\ndestination /tmp/a\nimport file /tmp/k\nimport sheet\nimport typed 00ff abcd\nimport neither\nkept\nplaced\nabandon\n";
        let answers = parse(text).unwrap();
        assert_eq!(answers.len(), 15);
        assert_eq!(answers[2], Answer::Typed("a wrong row".into()));
        assert_eq!(answers[4], Answer::RetypeSheet(1));
        assert_eq!(answers[10], Answer::ImportTyped { seed_hex: "00ff".into(), fingerprint_prefix: "abcd".into() });
        let e = parse("confirm yes\nconfirm maybe\n").unwrap_err();
        assert_eq!(e, ScriptError { line: 2 });
        assert!(e.to_string().contains("line 2") && !e.to_string().contains("maybe"), "{e}");
    }

    /// Checks that the grammar refuses every near miss of its fixed forms.
    ///
    /// It is the law over the fixed forms: each form parses as written, and
    /// refuses with a word past its own and with one short of it — a form's
    /// argument missing, a sheet's index joined by another word — every
    /// refusal naming its line (the mutants that read a form's first words
    /// and drop the rest, or take a sheet's index from a longer tail, read a
    /// line the grammar never wrote).
    #[test]
    fn the_grammar_refuses_every_near_miss() {
        let forms = [
            "confirm yes",
            "confirm no",
            "retype sheet",
            "retype sheet 1",
            "retype wrong",
            "retype declined",
            "destination /tmp/a",
            "import file /tmp/k",
            "import sheet",
            "import sheet 1",
            "import typed 00ff abcd",
            "import neither",
            "kept",
            "placed",
            "abandon",
        ];
        let refused = |line: &str| parse(line).map(drop).map_err(|e| e.line);
        for form in forms {
            assert!(parse(form).is_ok_and(|answers| answers.len() == 1), "`{form}` parses");
            assert_eq!(refused(&format!("{form} extra")), Err(1), "`{form} extra`");
        }
        for short in ["confirm", "typed", "retype", "destination", "import file", "import typed 00ff", "import"] {
            assert_eq!(refused(short), Err(1), "`{short}`");
        }
    }

    /// Checks that a typed seed prints nowhere.
    ///
    /// What was typed is in no text the script's values print: an answer's
    /// `Debug` shows a typed import, a typed confirmation and a path as `…`,
    /// whichever of the words the seed is, and every other answer as the
    /// derive would.
    #[test]
    fn a_typed_seed_prints_nowhere() {
        for line in ["import typed 5e5e5e5e abcd", "import typed abcd 5e5e5e5e", "typed 5e5e5e5e abcd"] {
            let shown = format!("{:?}", parse(line).unwrap());
            assert!(shown.contains("yped(…)") && !shown.contains("abcd") && !shown.contains("5e5e"), "{shown}");
        }
        for line in ["import file 5e5e5e5e", "destination 5e5e5e5e"] {
            let shown = format!("{:?}", parse(line).unwrap());
            assert!(shown.contains("(…)") && !shown.contains("5e5e"), "{shown}");
        }
        assert_eq!(format!("{:?}", Answer::RetypeSheet(2)), "RetypeSheet(2)", "every other answer prints as the derive would");
    }

    /// A made-up seed's sixteen groups of four hex digits, no two alike.
    const GROUPS: [&str; 16] =
        ["a1b2", "c3d4", "e5f6", "0718", "293a", "4b5c", "6d7e", "8f90", "1a2b", "3c4d", "5e6f", "7081", "92a3", "b4c5", "d6e7", "f809"];
    /// A made-up fingerprint prefix, beside that seed.
    const PREFIX: &str = "9e8d7c6b";

    /// Checks that no word of a refused line is shown, whatever it holds.
    ///
    /// A line that misspells a typed import, or loses, joins or adds a word,
    /// holds the seed as surely as the form itself, in one word or in its
    /// groups. Neither the refusal's words nor its `Debug` carries a group of
    /// it or the prefix, and each names the line by its number.
    #[test]
    fn no_part_of_a_seed_is_shown_for_a_line_that_is_refused() {
        let (whole, grouped) = (GROUPS.concat(), GROUPS.join(" "));
        for opening in ["imprt typed", "Import typed", "import tpyed", "importtyped", "import", "", "retype sheet", "import sheet", "confirm", "kept", "abandon", "import neither"] {
            for seed in [&whole, &grouped] {
                for prefix in [PREFIX, ""] {
                    let line = format!("{opening} {seed} {prefix}");
                    let e = parse(&format!("kept\n# a comment\n{line}\nplaced\n")).expect_err(&line);
                    assert_eq!(e.line, 3, "`{line}`");
                    for shown in [e.to_string(), format!("{e:?}")] {
                        assert!(shown.contains('3'), "the line's number: {shown}");
                        assert!(!GROUPS.iter().chain([&PREFIX]).any(|part| shown.contains(part)), "`{line}` is shown: {shown}");
                    }
                }
            }
        }
        // A typed import with a word too few or too many, and a confirmation
        // in text that lost its text.
        for line in [format!("import typed {whole}"), format!("import typed {grouped} {PREFIX}"), "typed".to_string()] {
            let e = parse(&line).expect_err(&line);
            assert!(!GROUPS.iter().chain([&PREFIX]).any(|part| format!("{e} {e:?}").contains(part)), "{e}");
        }
    }
}
