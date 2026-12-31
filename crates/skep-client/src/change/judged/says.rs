//! What the words of a judgment open with: its form, and the one place that spells it.
//!
//! The link of a judgment signs the address of a seal, and whoever runs the board could
//! serve another version there. So the words that a judge publishes open with a statement
//! of what was read (CHANGE-SETS-1478). It stands at the first position of their document's
//! first version, as one composite value, and the words that say why stand behind it, a byte
//! a position; the link leads from those. It is one JSON object, with no space in it and its
//! members in the order of this table; their names are for good.
//!
//! | member | JSON type | what it says |
//! |---|---|---|
//! | `type` | string | `judgment` ([`TYPE`]) |
//! | `schema` | number | the form of this statement, `1` ([`SCHEMA`]): it says too under which tag the digest is made |
//! | `says` | string | the verdict: `accepted`, `declined` or `asked` |
//! | `of` | string | the seal, by its version's address |
//! | `read` | string | the digest of what was read there, in 64 lowercase hexadecimal digits ([`digest`](crate::change::sealed::digest)) |
//! | `by` | string | the build that wrote it |
//!
//! It does not say that anybody looked (CHANGE-SETS-1102).

use serde_json::{json, Value};

use super::Verdict;
use crate::sheet::shown;

/// The word by which the first value of a document says that a judgment's words follow.
pub const TYPE: &str = "judgment";

/// The number of the one schema that this build writes and reads.
pub const SCHEMA: u64 = 1;

/// What a judgment says was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Says {
    /// The verdict.
    pub verdict: Verdict,
    /// The seal, by its version's address.
    pub of: String,
    /// The digest of what was read there.
    pub read: String,
    /// The build that wrote it.
    pub by: String,
}

/// Returns the word by which a statement gives `verdict`.
pub fn word_of(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Accepted => "accepted",
        Verdict::Declined => "declined",
        Verdict::Asked => "asked",
    }
}

/// Returns whether `text` has the form of a digest of what was read: 64 lowercase
/// hexadecimal digits.
pub fn is_a_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

impl Says {
    /// Returns the statement as the document holds it.
    pub fn value(&self) -> String {
        let Says { verdict, of, read, by } = self;
        format!(r#"{{"type":{},"schema":{SCHEMA},"says":{},"of":{},"read":{},"by":{}}}"#, json!(TYPE), json!(word_of(*verdict)), json!(of), json!(read), json!(by))
    }

    /// Reads a statement: `None` where `bytes` are none of a judgment's.
    ///
    /// # Errors
    ///
    /// What was met in it that this build does not know, as a clause.
    pub fn of(bytes: &[u8]) -> Option<Result<Says, String>> {
        let value: Value = serde_json::from_slice(bytes).ok()?;
        (value["type"] == TYPE).then(|| Says::read(&value, bytes))
    }

    fn read(value: &Value, bytes: &[u8]) -> Result<Says, String> {
        if value["schema"].as_u64() != Some(SCHEMA) {
            return Err(format!("its schema is `{}`, and this build knows {SCHEMA} alone", shown(value["schema"].to_string().chars().take(64).collect::<String>().as_bytes())));
        }
        let text = |member: &str| value[member].as_str().map(str::to_string).ok_or_else(|| format!("it gives no `{member}`"));
        let verdict = match text("says")?.as_str() {
            "accepted" => Verdict::Accepted,
            "declined" => Verdict::Declined,
            "asked" => Verdict::Asked,
            _ => return Err("it gives a verdict that this build does not know".to_string()),
        };
        let says = Says { verdict, of: text("of")?, read: text("read")?, by: text("by")? };
        // A member more, one that is given twice, or another order of them.
        if is_a_digest(&says.read) && says.value().as_bytes() == bytes { Ok(says) } else { Err("it is spelled in another way".to_string()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a_statement() -> Says {
        Says { verdict: Verdict::Asked, of: "1.0.2.0.70.2".to_string(), read: "0a".repeat(32), by: "skep-client 0.1.0 (of no commit)".to_string() }
    }

    /// The form is the README's, letter for letter, and reads back the same.
    #[test]
    fn a_statement_is_spelled_as_the_readme_shows_and_reads_back_the_same() {
        let text = a_statement().value();
        assert!(include_str!("../../../README.md").contains(&format!("```json\n{text}\n```\n")), "{text}");
        for verdict in [Verdict::Accepted, Verdict::Declined, Verdict::Asked] {
            let says = Says { verdict, ..a_statement() };
            assert_eq!(Says::of(says.value().as_bytes()), Some(Ok(says)));
        }
    }

    /// What is no judgment's is none, and what is not known in one is named.
    #[test]
    fn what_is_not_known_in_a_statement_is_named() {
        let text = a_statement().value();
        let met = |from: &str, to: &str| {
            assert!(text.contains(from), "{from}");
            Says::of(text.replacen(from, to, 1).as_bytes())
        };
        assert_eq!(met(r#""judgment""#, r#""seal""#), None);
        assert_eq!(Says::of(b"It works."), None);
        for (from, to, words) in [(r#""schema":1"#, r#""schema":2"#, "`2`"), (r#""asked""#, r#""perhaps""#, "a verdict"), (r#""of""#, r#""off""#, "`of`"), (r#""by""#, r#""more":1,"by""#, "another way"), (r#""says""#, r#""says":"accepted","says""#, "another way"), ("0a0a", "0A0a", "another way"), (r#"{"type""#, r#"{ "type""#, "another way")] {
            assert!(met(from, to).is_some_and(|read| read.is_err_and(|met| met.contains(words))), "{to}");
        }
    }
}
