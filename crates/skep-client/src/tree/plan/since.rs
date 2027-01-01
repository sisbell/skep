//! What a folder is beside what a stopped import took of it.
//!
//! A run that goes on with an import holds the folder to the list that the
//! first start made, and says what came of that; so does a start that meets an
//! import which stopped (TREE-RECORD-1420, TREE-RECORD-1421, TREE-RECORD-1425,
//! TREE-RECORD-1855). This is the value, and its words.

use serde_json::{json, Value};

use super::afterwards::LANDS;
use crate::tree::source::shown;

/// What became of a file since an import took it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// It holds other bytes, has another mode, or is another thing.
    Changed,
    /// Nothing stands at its path.
    Gone,
}

impl How {
    /// Returns its word.
    pub fn word(self) -> &'static str {
        match self {
            How::Changed => "changed",
            How::Gone => "gone",
        }
    }
}

/// What a folder is beside what a stopped import took of it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Since {
    /// The files that the import still needs and that are not as they were.
    pub needed: Vec<(String, How)>,
    /// The files that it took and that stand there still, each with what leaves
    /// it out by now.
    pub left_out: Vec<(String, String)>,
    /// The files that are not as they were and whose words are in: they stop
    /// nothing.
    pub changed: Vec<(String, How)>,
    /// The files that it did not take, and leaves out.
    pub new: Vec<String>,
    /// The stored files among [`Since::changed`], which were not looked through
    /// for secrets as they came in.
    pub unseen: Vec<String>,
    /// Why the folder was not read, where it was not.
    pub unread: Option<String>,
}

impl Since {
    /// Returns every path that it tells.
    pub(in crate::tree) fn paths(&self) -> impl Iterator<Item = &String> {
        let named = self.needed.iter().chain(&self.changed).map(|(path, _)| path);
        named.chain(self.left_out.iter().map(|(path, _)| path)).chain(&self.new).chain(&self.unseen)
    }

    /// Returns whether an import can go on with the folder as it is.
    pub(in crate::tree) fn goes_on(&self) -> bool {
        self.needed.is_empty() && self.left_out.is_empty() && self.unread.is_none()
    }

    pub(in crate::tree) fn value(&self) -> Value {
        let how = |files: &[(String, How)]| files.iter().map(|(path, how)| json!({"path": path, "is": how.word()})).collect::<Vec<Value>>();
        json!({
            "needed": how(&self.needed),
            "left_out": self.left_out.iter().map(|(path, why)| json!({"path": path, "why": why})).collect::<Vec<Value>>(),
            "changed": how(&self.changed),
            "new": self.new,
            "not_looked_through": self.unseen,
            "unread": self.unread,
        })
    }

    /// Says what keeps the import from going on, a line each.
    pub(in crate::tree) fn in_the_way(&self) -> Vec<String> {
        let mut said = Vec::new();
        if let Some(why) = &self.unread {
            said.push(format!("What it still needs of this folder is not known, since the folder was not read: {why}"));
        }
        if !self.needed.is_empty() {
            said.push(format!("Still needed, and not as they were when it began: {}.", named(&self.needed)));
        }
        if !self.left_out.is_empty() {
            let named: Vec<String> = self.left_out.iter().map(|(path, why)| format!("{} ({why})", shown(path.as_bytes()))).collect();
            said.push(format!("Taken by it, and left out by now: {}.", named.join(", ")));
        }
        said
    }

    /// Says what stops nothing: what changed behind its words, and what is new.
    pub(in crate::tree) fn beside_it(&self) -> Vec<String> {
        let mut said = Vec::new();
        if !self.changed.is_empty() {
            said.push(format!("Changed or gone since their words came in, which stops nothing: {}. The look has them as they were.", named(&self.changed)));
        }
        if !self.new.is_empty() {
            said.push(format!("New since it began, and left out of it: {}.", shown_all(&self.new)));
        }
        if !self.unseen.is_empty() {
            said.push(format!("Not looked through for secrets as they came in, since they are others by now: {}.", shown_all(&self.unseen)));
        }
        said
    }

    /// Says what stops nothing at a published project: which files changed or are gone
    /// since their words are public, and which are new, each with what brings the change
    /// in afterwards (TREE-RECORD-1855, TREE-RECORD-1868).
    pub(in crate::tree) fn beside_a_project(&self, follows: bool) -> Vec<String> {
        let brings_in = if follows { "a commit of it on the branch, and then `skep sync`, which this build does not have yet.".to_string() } else { format!("a change in skep that lands. {LANDS}") };
        let mut said = Vec::new();
        if !self.changed.is_empty() {
            said.push(format!("Changed or gone since their words are public, which stops nothing: {}. The project has them as they were. What brings the change in afterwards is {brings_in}", named(&self.changed)));
        }
        if !self.new.is_empty() {
            said.push(format!("New since it began, and left out of it: {}. What brings one in afterwards is {}", shown_all(&self.new), if follows { brings_in } else { "a change in skep that lands, into which `skep import` brings it by its name: this build lands none that has a new file.".to_string() }));
        }
        if !self.unseen.is_empty() {
            said.push(format!("Not looked through for secrets again, since they are others here by now: {}. They were as they went out.", shown_all(&self.unseen)));
        }
        said
    }

    /// Says the same of a look that stands, with the act that shows the folder
    /// as it is now (TREE-RECORD-1422).
    pub(in crate::tree) fn beside_the_look(&self, begins: &str) -> Vec<String> {
        let mut said = self.beside_it();
        if !self.changed.is_empty() || !self.new.is_empty() {
            said.push(format!("To have a look with what changed and what is new, import it again: `{begins}`."));
        }
        said
    }
}

fn named(files: &[(String, How)]) -> String {
    files.iter().map(|(path, how)| format!("{} ({})", shown(path.as_bytes()), how.word())).collect::<Vec<String>>().join(", ")
}

fn shown_all(paths: &[String]) -> String {
    paths.iter().map(|path| shown(path.as_bytes())).collect::<Vec<String>>().join(", ")
}
