//! The record of a project's judges: its path, its form, and the one place that
//! spells it.
//!
//! A project says in one file of its own whose yes lets a change in. The file
//! stands at one path, the same in every project (CHANGE-SETS-1203), so whoever
//! may read the project finds it with no search (CHANGE-SETS-1078). It is one JSON
//! object, whose members stand in this order:
//!
//! | member | JSON type | what it says |
//! |---|---|---|
//! | `type` | string | `judges` ([`TYPE`]) |
//! | `schema` | number | the form of this record, `1` ([`SCHEMA`]) |
//! | `judges` | list of strings | the account of each judge (CHANGE-SETS-1079); it may be empty |
//! | `auditor` | string or null | the auditor's account; null where the project has none |
//! | `person_files` | list of objects | each file that waits for the person's own yes too: `path`, its path, and `document`, its document's address (CHANGE-SETS-1230) |
//! | `person_folders` | list of strings | the path of each folder whose every file waits for it |
//!
//! No account is named twice, so the auditor is no judge (CHANGE-SETS-1232), and no
//! file and no folder is.
//!
//! **Read whole, or not at all** (CHANGE-SETS-1246). What a later build adds would
//! be passed over by this one, and somebody would count who should not. So
//! [`Judges::of`] gives the record whole or names what it met. Spaces and line ends
//! between the values are free, since a person edits this file by hand; all else is
//! taken only as [`Judges::text`] spells it, so a member that is given twice, of
//! which a parser keeps one unsaid, is met too. An addition is another schema.
//!
//! Whether the record counts is no question of its form: that is the module
//! [`whose`](super::whose)'s.

use std::collections::BTreeSet;
use std::fmt;

use serde_json::{json, Value};

use crate::address::{account_of, own_document};
use crate::sheet::shown;
use crate::tree::state::name_form;

/// The path of the record in every project.
pub const PATH: &str = ".skep-judges.json";

/// The `type` of the record.
pub const TYPE: &str = "judges";

/// The number of the one schema that this build writes and reads.
pub const SCHEMA: u64 = 1;

/// Whom a project names, and which files wait for the person's own yes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Judges {
    /// The account of each judge.
    pub judges: Vec<String>,
    /// The account of the auditor, where there is one.
    pub auditor: Option<String>,
    /// The files that wait for the person's own yes beside a judge's.
    pub person_files: Vec<PersonFile>,
    /// The folders whose every file does, a new one among them.
    pub person_folders: Vec<String>,
}

/// A file that waits for the person's own yes.
///
/// It is listed both ways: by its path alone a renamed file would drop off the list
/// unsaid, and by its document alone one taken out and added again would
/// (CHANGE-SETS-1230).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonFile {
    /// Its path in the project.
    pub path: String,
    /// Its document.
    pub document: String,
}

/// What was met in a record that this build does not know.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Met {
    /// It is no whole JSON object: half a file, an empty one, or other words.
    NoObject,
    /// Another `type`, as it is written; `None` where it has none.
    Type(Option<String>),
    /// Another number of its schema, as it is written; `None` where it has none.
    Schema(Option<String>),
    /// A member that is not known.
    Member(String),
    /// A member that is not there.
    Lacks(&'static str),
    /// A value that is none that its member takes.
    Value {
        /// The member.
        member: &'static str,
        /// The value, as it is written.
        value: String,
    },
    /// This account, file or folder, which stands in the record already.
    Twice(String),
    /// Members in another order, one given twice, or a word spelled by escapes.
    Spelling,
}

impl fmt::Display for Met {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let said = |text: &str| shown(text.chars().take(64).collect::<String>().as_bytes());
        match self {
            Met::NoObject => f.write_str("it is no whole JSON object"),
            Met::Type(Some(ty)) => write!(f, "its `type` is `{}`, and not `{TYPE}`", said(ty)),
            Met::Type(None) => f.write_str("it names no `type`"),
            Met::Schema(Some(schema)) => write!(f, "its `schema` is `{}`, and this build knows {SCHEMA} alone", said(schema)),
            Met::Schema(None) => f.write_str("it names no `schema`"),
            Met::Member(name) => write!(f, "it has a member `{}`, which this build does not know", said(name)),
            Met::Lacks(name) => write!(f, "it lacks the member `{name}`"),
            Met::Value { member, value } => write!(f, "its member `{member}` holds `{}`, which this build does not know", said(value)),
            Met::Twice(name) => write!(f, "it names `{}` twice", said(name)),
            Met::Spelling => f.write_str("its members stand in another order, one is given twice, or a word in it is spelled by escapes"),
        }
    }
}

impl Judges {
    /// Returns the record as the file holds it: one account, file or folder a line.
    ///
    /// **Precondition.** Its accounts, documents and paths are ones that
    /// [`Judges::of`] takes, each once: else what is returned does not read back.
    pub fn text(&self) -> String {
        let list = |values: Vec<String>| if values.is_empty() { "[]".to_string() } else { format!("[\n    {}\n  ]", values.join(",\n    ")) };
        let texts = |texts: &[String]| list(texts.iter().map(|text| json!(text).to_string()).collect());
        let files = list(self.person_files.iter().map(|file| format!(r#"{{"path": {}, "document": {}}}"#, json!(file.path), json!(file.document))).collect());
        format!(
            "{{\n  \"type\": {},\n  \"schema\": {SCHEMA},\n  \"judges\": {},\n  \"auditor\": {},\n  \"person_files\": {files},\n  \"person_folders\": {}\n}}\n",
            json!(TYPE),
            texts(&self.judges),
            json!(self.auditor),
            texts(&self.person_folders),
        )
    }

    /// Reads the record that a file of `bytes` holds.
    ///
    /// # Errors
    ///
    /// The first [`Met`]: the file as a whole, its type, its schema, its members,
    /// then their values in the order of the form, and last the spelling. The type
    /// and the schema are asked ahead of the members, since another schema says what
    /// they are.
    pub fn of(bytes: &[u8]) -> Result<Judges, Met> {
        let record: Value = serde_json::from_slice(bytes).ok().filter(Value::is_object).ok_or(Met::NoObject)?;
        match &record["type"] {
            Value::Null => return Err(Met::Type(None)),
            Value::String(ty) if ty == TYPE => {}
            Value::String(ty) => return Err(Met::Type(Some(ty.clone()))),
            ty => return Err(Met::Type(Some(ty.to_string()))),
        }
        match &record["schema"] {
            Value::Null => return Err(Met::Schema(None)),
            schema if schema.as_u64() == Some(SCHEMA) => {}
            schema => return Err(Met::Schema(Some(schema.to_string()))),
        }
        let [_, _, judges, auditor, files, folders] = members(&record, ["type", "schema", "judges", "auditor", "person_files", "person_folders"])?;
        let account = |member, value: &Value| value.as_str().filter(|text| account_of(text).as_deref() == Some(*text)).map(str::to_string).ok_or_else(|| not_known(member, value));
        let path = |member, value: &Value| value.as_str().filter(|text| name_form(text.as_bytes(), false).is_ok()).map(str::to_string).ok_or_else(|| not_known(member, value));
        let read = Judges {
            judges: list("judges", judges)?.iter().map(|value| account("judges", value)).collect::<Result<_, _>>()?,
            auditor: if auditor.is_null() { None } else { Some(account("auditor", auditor)?) },
            person_files: list("person_files", files)?
                .iter()
                .map(|file| {
                    if !file.is_object() {
                        return Err(not_known("person_files", file));
                    }
                    let [own, document] = members(file, ["path", "document"])?;
                    let address = document.as_str().filter(|text| own_document(text).as_deref() == Some(*text)).ok_or_else(|| not_known("document", document))?;
                    Ok(PersonFile { path: path("path", own)?, document: address.to_string() })
                })
                .collect::<Result<_, _>>()?,
            person_folders: list("person_folders", folders)?.iter().map(|value| path("person_folders", value)).collect::<Result<_, _>>()?,
        };
        once(read.judges.iter().chain(&read.auditor))?;
        once(read.person_files.iter().map(|file| &file.path).chain(&read.person_folders))?;
        once(read.person_files.iter().map(|file| &file.document))?;
        if tight(bytes) == tight(read.text().as_bytes()) { Ok(read) } else { Err(Met::Spelling) }
    }
}

/// Returns the members `names` of `object`, which has those alone.
fn members<'v, const N: usize>(object: &'v Value, names: [&'static str; N]) -> Result<[&'v Value; N], Met> {
    if let Some(name) = object.as_object().into_iter().flat_map(|members| members.keys()).find(|name| !names.contains(&name.as_str())) {
        return Err(Met::Member(name.clone()));
    }
    if let Some(name) = names.into_iter().find(|name| object.get(name).is_none()) {
        return Err(Met::Lacks(name));
    }
    Ok(names.map(|name| &object[name]))
}

fn list<'v>(member: &'static str, value: &'v Value) -> Result<&'v [Value], Met> {
    value.as_array().map(Vec::as_slice).ok_or_else(|| not_known(member, value))
}

fn not_known(member: &'static str, value: &Value) -> Met {
    Met::Value { member, value: value.as_str().map_or_else(|| value.to_string(), str::to_string) }
}

/// Asks that no two of `names` are the same.
fn once<'n>(names: impl IntoIterator<Item = &'n String>) -> Result<(), Met> {
    let mut met = BTreeSet::new();
    match names.into_iter().find(|name| !met.insert(name.as_str())) {
        Some(name) => Err(Met::Twice(name.clone())),
        None => Ok(()),
    }
}

/// Returns JSON without the spaces and the line ends between its values.
fn tight(json: &[u8]) -> Vec<u8> {
    let (mut within, mut escaped) = (false, false);
    let mut kept = |byte: &u8| {
        if within {
            within = escaped || *byte != b'"';
            escaped = !escaped && *byte == b'\\';
            return true;
        }
        within = *byte == b'"';
        !matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
    };
    json.iter().copied().filter(|byte| kept(byte)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a_record() -> Judges {
        Judges {
            judges: vec!["1.0.1.1.3".to_string(), "1.0.1.1.4".to_string()],
            auditor: Some("1.0.1.1.5".to_string()),
            person_files: vec![PersonFile { path: "src/keys.rs".to_string(), document: "1.0.1.0.70".to_string() }],
            person_folders: vec!["deploy".to_string()],
        }
    }

    /// The form is the README's, word for word, and what is written reads back the
    /// same, also where a list holds nothing and where a path is no plain word.
    #[test]
    fn a_record_is_spelled_as_the_readme_shows_and_reads_back_the_same() {
        let readme = include_str!("../../README.md");
        assert!(readme.contains(&format!("```json\n{}```\n", a_record().text())), "{}", a_record().text());
        assert!(readme.contains(&format!("`{PATH}`")) && readme.contains(&format!("| `schema` | number | `{SCHEMA}` |")));
        let odd = Judges { person_folders: vec!["a \"b\" \\ é".to_string(), "c  d".to_string()], ..Judges::default() };
        for record in [a_record(), Judges::default(), odd] {
            assert_eq!(Judges::of(record.text().as_bytes()), Ok(record));
        }
    }

    /// A person's own spaces and line ends change nothing.
    #[test]
    fn the_space_between_the_values_is_free() {
        let text = a_record().text();
        for spaced in [String::from_utf8(tight(text.as_bytes())).unwrap(), text.replace('\n', "\r\n\t"), format!("\n{text}\n\n")] {
            assert_eq!(Judges::of(spaced.as_bytes()), Ok(a_record()), "{spaced}");
        }
    }

    /// Half a file is no record, wherever it was cut.
    #[test]
    fn no_part_of_a_record_reads() {
        let text = a_record().text();
        for end in 0..text.trim_end().len() {
            assert_eq!(Judges::of(&text.as_bytes()[..end]), Err(Met::NoObject), "cut at {end}");
        }
        for other in [&b"[]"[..], b"\xef\xbb\xbf{}", b"\xff"] {
            assert_eq!(Judges::of(other), Err(Met::NoObject));
        }
        assert_eq!(Judges::of(format!("{text}{text}").as_bytes()), Err(Met::NoObject));
    }

    /// Whatever is not known is named, by the member and by the value.
    #[test]
    fn what_is_not_known_in_a_record_is_named() {
        let text = a_record().text();
        let met = |from: &str, to: &str| {
            assert!(text.contains(from), "{from}");
            Judges::of(text.replacen(from, to, 1).as_bytes()).unwrap_err()
        };
        let value = |member, value: &str| Met::Value { member, value: value.to_string() };
        assert_eq!(met(r#""judges","#, r#""snapshot","#), Met::Type(Some("snapshot".to_string())));
        assert_eq!(met(r#""type": "judges","#, ""), Met::Type(None));
        assert_eq!(met(r#""schema": 1"#, r#""schema": 2, "checkers": []"#), Met::Schema(Some("2".to_string())), "another schema says what its members are");
        assert_eq!(met(r#""schema": 1"#, r#""schema": "1""#), Met::Schema(Some("\"1\"".to_string())));
        assert_eq!(met(r#""schema": 1,"#, ""), Met::Schema(None));
        assert_eq!(met(r#""auditor""#, r#""checkers": [], "auditor""#), Met::Member("checkers".to_string()));
        assert_eq!(met(r#""auditor": "1.0.1.1.5","#, ""), Met::Lacks("auditor"));
        assert_eq!(met(r#""path": "src/keys.rs""#, r#""why": "keys", "path": "src/keys.rs""#), Met::Member("why".to_string()));
        assert_eq!(met(r#""path": "src/keys.rs", "#, ""), Met::Lacks("path"));
        for wrong in ["1.0.1.0.64", "1.0.1.1.03", "everybody", "1", ""] {
            assert_eq!(met("1.0.1.1.3", wrong), value("judges", wrong), "no account");
        }
        assert_eq!(met(r#""1.0.1.1.3""#, "7"), value("judges", "7"));
        assert_eq!(met(r#""1.0.1.1.5""#, r#"["1.0.1.1.5"]"#), value("auditor", r#"["1.0.1.1.5"]"#));
        assert_eq!(met("1.0.1.0.70", "1.0.1.0.70.1"), value("document", "1.0.1.0.70.1"), "a version is no document");
        assert_eq!(met("src/keys.rs", "../keys.rs"), value("path", "../keys.rs"));
        assert_eq!(met("deploy", "deploy/"), value("person_folders", "deploy/"));
        assert_eq!(met("1.0.1.1.4", "1.0.1.1.3"), Met::Twice("1.0.1.1.3".to_string()));
        assert_eq!(met("1.0.1.1.5", "1.0.1.1.3"), Met::Twice("1.0.1.1.3".to_string()), "an auditor who is a judge");
        assert_eq!(met(r#""auditor""#, r#""judges": [], "auditor""#), Met::Spelling, "a member that is given twice");
        assert_eq!(met("deploy", r"\u0064eploy"), Met::Spelling);
        // What a stranger wrote gives no line of its own.
        assert!(!met("deploy", r"a\nnext/../b").to_string().contains('\n'));
    }
}
