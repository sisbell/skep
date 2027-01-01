//! The digest that the yes to an act on a tree is given by.
//!
//! **It stands for all that the yes is given to** (TREE-RECORD-1713), and not for
//! the printed lines alone: each path with its mode, the form that it comes in as
//! and its content; the record's statement, which holds the commit, the branch and
//! the options; the label; whether the tree is published or private; the board, by its
//! chain and by the address that the plan names it at, since a copy of a board has the
//! chain of the first; the account; of a folder that is published, which one it is; at a
//! look, who holds a grant of the whole account; and each project that the plan names,
//! with what it says of it. A run that is given the digest makes its plan afresh, so
//! whatever of these is another by then gives another digest.
//!
//! A file's content stands by the hash and the size that its one reading gave, a
//! symlink's by its target's own bytes, and nothing by git's id of it
//! (TREE-RECORD-1021): two files can be made that have one.
//!
//! **What moves while a run is at work is in none of them**: how far a stopped
//! import has come, when it was written to last, and what room the account has.
//!
//! How the fields are laid out and hashed is [`crate::yes`]'s, for every act alike.

use crate::tree::home::Listed;
pub(crate) use crate::yes::Digest;

impl Digest {
    /// Takes a tree of the account's: which it is and what it is called.
    pub(in crate::tree) fn tree(&mut self, listed: &Listed) {
        self.field(&listed.tree.address);
        self.maybe(listed.label.as_ref());
    }
}

/// The act of a published import.
pub(in crate::tree) const PUBLISHES: &str = "import";

/// The act of the going on with one that stopped.
pub(in crate::tree) const GOES_ON: &str = "import --continue";

/// The act of a private import that another account would read at once.
pub(in crate::tree) const LOOKS: &str = "import --private";

/// The act of the going on with one that stopped.
pub(in crate::tree) const LOOKS_ON: &str = "import --private --continue";

/// The act of a change that is begun hidden, where another account would read
/// it at once.
pub(crate) const BEGINS_A_CHANGE: &str = "change new --hidden";

/// The act of the seal of a change.
#[cfg(feature = "merge")]
pub(crate) const SEALS: &str = "seal";

/// The same, where words on the last seal of the change are told beside it.
#[cfg(feature = "merge")]
pub(crate) const SEALS_OVER_WORDS: &str = "seal, over words";

/// The act of a word on a sealed change.
#[cfg(feature = "merge")]
pub(crate) const JUDGES: &str = "judge";

/// The act of the giving up of one.
pub(in crate::tree) const GIVES_UP: &str = "import --abandon";
