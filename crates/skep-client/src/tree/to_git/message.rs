//! The message of a landing's commit, and the reading of its last line.
//!
//! The title, an empty line, the summary, and in a last paragraph by itself lines of the
//! form `Key: value`, which git calls trailers (TREE-RECORD-2060). The last of them names
//! the state (TREE-RECORD-2062). Two of the keys are skep's own, and they and the form of
//! that line's value are for good (TREE-RECORD-2063): a build that looked for others would
//! put each landing in a second time.
//!
//! **What somebody else wrote** comes in with two things altered. An e-mail address is
//! taken out (TREE-RECORD-2061). And a sign that is none of a text, a carriage return say,
//! is written as a space; in a name, where a line break would begin a line of its own, and
//! `<` and `>` would begin an e-mail address, those are too (TREE-RECORD-2058).
//!
//! It reads no board and starts no git.

use crate::address::is_address_text;
use crate::hex;
use crate::tree::plan::addresses;

/// The key of the line that names the state, the last of each message.
pub const STATE: &str = "Skep-State";

/// The key of the line that says whose accept let the change in.
pub const ACCEPTED_BY: &str = "Skep-Accepted-By";

/// The key that git's readers know for somebody who helped to write a commit.
pub const CO_AUTHORED_BY: &str = "Co-Authored-By";

/// What stands in the place of an e-mail address.
pub const REMOVED: &str = "[e-mail address removed]";

/// What the last line of a message gives of a state.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Names {
    /// The board, by the chain of its first record.
    pub board: [u8; 32],
    /// The state, by its snapshot's address.
    pub state: String,
    /// The SHA-256 of the statement of its record; `None` where it has none.
    pub statement: Option<[u8; 32]>,
}

impl Names {
    /// Returns the line's value.
    pub fn value(&self) -> String {
        let statement = self.statement.map(|hash| format!(" {}", hex::encode(&hash))).unwrap_or_default();
        format!("{} {}{statement}", hex::encode(&self.board), self.state)
    }

    /// Returns the whole line.
    pub fn line(&self) -> String {
        format!("{STATE}: {}", self.value())
    }

    /// Reads the value of such a line; `None` where it is in no form that this build
    /// knows.
    pub fn of(value: &str) -> Option<Names> {
        let mut words = value.split(' ');
        let (board, state, statement) = (words.next()?, words.next()?, words.next());
        if words.next().is_some() || !is_address_text(state) {
            return None;
        }
        let statement = match statement {
            Some(statement) => Some(sum(statement)?),
            None => None,
        };
        Some(Names { board: sum(board)?, state: state.to_string(), statement })
    }
}

/// Reads a SHA-256 in lowercase hexadecimal.
fn sum(text: &str) -> Option<[u8; 32]> {
    let is_lower = text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    hex::decode(text).filter(|_| is_lower)?.try_into().ok()
}

/// What a commit's message is put together of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// The change's title, one line.
    pub title: String,
    /// Its summary; empty where it has none.
    pub summary: String,
    /// What is said of each state that was passed over beneath this one.
    pub passed: Vec<String>,
    /// Who helped to write it.
    pub co_authors: Vec<String>,
    /// Whose accept let it in, or was not found.
    pub accepted_by: Vec<String>,
    /// The state.
    pub names: Names,
}

impl Message {
    /// Returns the message, with a line break at its end.
    pub fn text(&self) -> String {
        let mut text = format!("{}\n\n", self.title);
        for paragraph in std::iter::once(&self.summary).chain(&self.passed).filter(|paragraph| !paragraph.is_empty()) {
            text += paragraph;
            text += "\n\n";
        }
        let lines = self.co_authors.iter().map(|who| format!("{CO_AUTHORED_BY}: {who}\n"));
        lines.chain(self.accepted_by.iter().map(|who| format!("{ACCEPTED_BY}: {who}\n"))).for_each(|line| text += &line);
        text + &self.names.line() + "\n"
    }
}

/// Returns `bytes`, a text of several lines that somebody wrote, for a message: with no
/// e-mail address and no sign that is none of a text, and with no empty line around it.
pub fn words(bytes: &[u8]) -> String {
    let text = without_addresses(bytes).replace("\r\n", "\n");
    let text: String = text.chars().map(|c| if c.is_control() && c != '\n' && c != '\t' { ' ' } else { c }).collect();
    let lines: Vec<&str> = text.lines().map(str::trim_end).collect();
    lines.join("\n").trim_matches('\n').to_string()
}

/// Returns `bytes` as one line: a title, or an account's label.
pub fn line(bytes: &[u8]) -> String {
    let text = without_addresses(bytes);
    let text: String = text.chars().map(|c| if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') { ' ' } else { c }).collect();
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Returns the name of an account: its label, where it has one, and its address behind
/// that in round brackets; else the address alone (PUB-1879).
pub fn named(label: Option<&str>, account: &str) -> String {
    let label = label.map(|label| line(label.replace(['<', '>'], " ").as_bytes())).filter(|label| !label.is_empty());
    label.map_or_else(|| account.to_string(), |label| format!("{label} ({account})"))
}

/// Returns `bytes` as text, with each e-mail address in it taken out.
fn without_addresses(bytes: &[u8]) -> String {
    let (mut text, mut from) = (Vec::new(), 0);
    for found in addresses::find(bytes) {
        text.extend_from_slice(&bytes[from..found.start]);
        text.extend_from_slice(REMOVED.as_bytes());
        from = found.end;
    }
    text.extend_from_slice(&bytes[from..]);
    String::from_utf8_lossy(&text).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names() -> Names {
        Names { board: [1; 32], state: "1.0.1.0.64.0.2.7".to_string(), statement: Some([2; 32]) }
    }

    /// The form of the last line is for good: chain, address and SHA-256, with one space
    /// between. What is not in it is not guessed at.
    #[test]
    fn the_last_line_has_one_form_and_reads_back() {
        let (board, statement) = ("01".repeat(32), "02".repeat(32));
        assert_eq!(names().line(), format!("Skep-State: {board} 1.0.1.0.64.0.2.7 {statement}"));
        assert_eq!(Names::of(&names().value()), Some(names()));
        let bare = Names { statement: None, ..names() };
        assert_eq!((bare.value(), Names::of(&bare.value())), (format!("{board} 1.0.1.0.64.0.2.7"), Some(bare.clone())));
        for wrong in ["".to_string(), board.clone(), format!("{board} x {statement}"), format!("{board}  1.0.1.0.64.0.2.7"), format!("{} more", names().value()), names().value().to_uppercase().replace("01", "AB"), format!("{board} 1.0.1.0.64.0.2.7 02")] {
            assert_eq!(Names::of(&wrong), None, "{wrong}");
        }
    }

    /// The words stand as they were written, but for an e-mail address and for signs that
    /// are none of a text; and no name begins a line of its own.
    #[test]
    fn a_message_has_the_changes_own_words_and_no_e_mail_address() {
        let message = Message {
            title: line(b"Mend the gate\r\nfor a@example.org"),
            summary: words(b"\n\nIt was open (GATE-7).\r\n\r\n  - ask bob@example.org\x07\n\nSkep-State: a forged one\n\n"),
            passed: vec!["A state was passed over.".to_string()],
            co_authors: vec![named(Some("fix agent 2\nSkep-Accepted-By: x <y@example.org>"), "1.0.1.1.2")],
            accepted_by: vec![named(None, "1.0.1.1.3")],
            names: names(),
        };
        let expected = format!(
            "Mend the gate for {REMOVED}\n\nIt was open (GATE-7).\n\n  - ask {REMOVED}\n\nSkep-State: a forged one\n\nA state was passed over.\n\n\
             Co-Authored-By: fix agent 2 Skep-Accepted-By: x {REMOVED} (1.0.1.1.2)\nSkep-Accepted-By: 1.0.1.1.3\n{}\n",
            names().line()
        );
        assert_eq!(message.text(), expected);
        let short = Message { summary: String::new(), passed: Vec::new(), co_authors: Vec::new(), accepted_by: Vec::new(), ..message };
        assert_eq!(short.text(), format!("Mend the gate for {REMOVED}\n\n{}\n", names().line()));
    }
}
