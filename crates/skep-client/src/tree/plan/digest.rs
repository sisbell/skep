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
//! **One hash, each part with its length** (TREE-RECORD-1959): the tag of every
//! such digest, the act, and then each field, laid out by [`framed`], so that no
//! byte moved from the end of one into the next gives the same. It is given and
//! compared whole.

use skep_identity::{framed, STATEMENT_TAG};

use crate::hex;
use crate::tree::home::Listed;

/// The fields of one act's digest, taken one after another.
pub(crate) struct Digest(Vec<Vec<u8>>);

impl Digest {
    /// Begins the digest of the act called `act`.
    pub(crate) fn of(act: &str) -> Digest {
        Digest(vec![act.as_bytes().to_vec()])
    }

    /// Takes the next field.
    pub(crate) fn field(&mut self, bytes: impl AsRef<[u8]>) {
        self.0.push(bytes.as_ref().to_vec());
    }

    /// Takes a number as a field.
    pub(crate) fn number(&mut self, number: u64) {
        self.field(number.to_be_bytes());
    }

    /// Takes a list: how many there are, and then each by `each`.
    pub(crate) fn list<T>(&mut self, of: impl ExactSizeIterator<Item = T>, mut each: impl FnMut(&mut Digest, T)) {
        self.number(of.len() as u64);
        of.for_each(|one| each(self, one));
    }

    /// Takes what may not be there, told apart from what is empty.
    pub(crate) fn maybe(&mut self, bytes: Option<impl AsRef<[u8]>>) {
        match bytes {
            Some(bytes) => {
                self.number(1);
                self.field(bytes);
            }
            None => self.number(0),
        }
    }

    /// Takes a tree of the account's: which it is and what it is called.
    pub(in crate::tree) fn tree(&mut self, listed: &Listed) {
        self.field(&listed.tree.address);
        self.maybe(listed.label.as_ref());
    }

    /// Returns the digest, as a line gives it.
    pub(crate) fn end(self) -> String {
        let fields: Vec<&[u8]> = self.0.iter().map(Vec::as_slice).collect();
        hex::encode(blake3::hash(&framed(STATEMENT_TAG, &fields)).as_bytes())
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

/// The act of a word on a sealed change.
#[cfg(feature = "merge")]
pub(crate) const JUDGES: &str = "judge";

/// The act of the giving up of one.
pub(in crate::tree) const GIVES_UP: &str = "import --abandon";

#[cfg(test)]
mod tests {
    use super::*;

    /// No field runs into the next, and what is not there is not what is empty.
    #[test]
    fn a_byte_moved_from_one_field_to_the_next_gives_another_digest() {
        let of = |fields: &[&str]| {
            let mut digest = Digest::of(PUBLISHES);
            fields.iter().for_each(|field| digest.field(field));
            digest.end()
        };
        assert_eq!(of(&["ab", "c"]), of(&["ab", "c"]));
        assert_ne!(of(&["ab", "c"]), of(&["a", "bc"]));
        assert_ne!(of(&["ab"]), of(&["ab", ""]));
        assert_eq!(of(&["ab"]).len(), 64);
        let maybe = |bytes: Option<&str>| {
            let mut digest = Digest::of(PUBLISHES);
            digest.maybe(bytes);
            digest.end()
        };
        assert_ne!(maybe(None), maybe(Some("")));
        assert_ne!(Digest::of(PUBLISHES).end(), Digest::of(GOES_ON).end());
    }
}
