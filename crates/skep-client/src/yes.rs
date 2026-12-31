//! The digest by which a yes names the statement that it answers (SOURCE-CLIENT-1291).
//!
//! A command that makes something public, or opens it to a reader, says first what it
//! would do, and gives a digest of that. The same line with the digest does it. So the
//! digest has to stand for all that the yes is given to, and not for the printed lines
//! alone (SOURCE-CLIENT-1616): each act says by itself what it puts in.
//!
//! **A board is taken by its chain and by its address** ([`Digest::board`]). A copy of a
//! board has the chain of the first, and a board that was set up anew at the same place
//! has its address; a yes that was given at the one is none at the other. A board that
//! nobody has claimed has no chain yet, and is told by its address alone.
//!
//! **One hash, each part with its length** (TREE-RECORD-1959): the tag of every
//! such digest, the act, and then each field, laid out by [`framed`], so that no
//! byte moved from the end of one into the next gives the same. It is given and
//! compared whole.

use skep_identity::{framed, STATEMENT_TAG};

use crate::board::Board;
use crate::halt::Halt;
use crate::hex;

/// The act of a merge that is published from the head.
#[cfg(feature = "merge")]
pub(crate) const MERGES: &str = "merge --publish";

/// The act of a share, with one account or with every one.
pub(crate) const SHARES: &str = "share";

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

    /// Takes `board`, by its chain and by the address that it is asked at.
    ///
    /// # Errors
    ///
    /// The read's of the board's head record.
    pub(crate) fn board(&mut self, board: &Board) -> Result<(), Halt> {
        self.maybe(board.board_term()?.map(|term| hex::encode(&term.chain)));
        self.field(board.dialed().to_string());
        Ok(())
    }

    /// Returns the digest, as a line gives it.
    pub(crate) fn end(self) -> String {
        let fields: Vec<&[u8]> = self.0.iter().map(Vec::as_slice).collect();
        hex::encode(blake3::hash(&framed(STATEMENT_TAG, &fields)).as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A board that was set up anew at the same address has another chain, and a copy of
    /// one another address: a yes that was given at the one is none at the other.
    #[test]
    fn a_board_is_told_by_its_chain_and_by_its_address() {
        use crate::board::fake::{self, Fake};
        use crate::board::Board;
        let of_the_chain = |chain: &'static str| {
            fake::board(&Fake::new(move |_| {
                let record = serde_json::json!({"type": "skep-head", "position": 1, "chain": chain.repeat(32)}).to_string();
                fake::json(200, serde_json::json!({"resp": "delivery", "as_of": 9, "items": [{"atom": record}]}))
            }))
        };
        let of = |board: &Board| {
            let mut digest = Digest::of(SHARES);
            digest.board(board).unwrap();
            digest.end()
        };
        let (one, anew) = (of_the_chain("00"), of_the_chain("01"));
        assert_eq!(one.dialed(), anew.dialed(), "the premise: one address");
        assert_eq!(of(&one), of(&of_the_chain("00")));
        assert_ne!(of(&one), of(&anew));
    }

    /// No field runs into the next, and what is not there is not what is empty.
    #[test]
    fn a_byte_moved_from_one_field_to_the_next_gives_another_digest() {
        let of = |fields: &[&str]| {
            let mut digest = Digest::of(SHARES);
            fields.iter().for_each(|field| digest.field(field));
            digest.end()
        };
        assert_eq!(of(&["ab", "c"]), of(&["ab", "c"]));
        assert_ne!(of(&["ab", "c"]), of(&["a", "bc"]));
        assert_ne!(of(&["ab"]), of(&["ab", ""]));
        assert_eq!(of(&["ab"]).len(), 64);
        let maybe = |bytes: Option<&str>| {
            let mut digest = Digest::of(SHARES);
            digest.maybe(bytes);
            digest.end()
        };
        assert_ne!(maybe(None), maybe(Some("")));
        assert_ne!(Digest::of(SHARES).end(), Digest::of("another act").end());
    }
}
