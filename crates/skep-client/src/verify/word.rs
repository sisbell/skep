//! The word by which an act reads, and what is told beside it.
//!
//! An act is one write that a key can sign: a publication with the links that went out
//! with it, or a link that was written alone. [`Judged`] is what the
//! [`Reader`](super::reader::Reader) says of one: under which account it stands, which
//! act it is, and one of four [`Word`]s. The fifth word of the design, disavowed, is
//! none of them: this build looks for a disavowal and reads none, so an act beside
//! which one is found is not determinable here (SIGNED-OPS-1560).
//!
//! **Everything here is a fact, and a program goes by it**: no sentence is spelled, but
//! for [`RESTS_ON`]. What a signature cannot show stands in [`Beside`] and is never left
//! out: the words say less than they seem to where a caller drops it.

use skep_identity::Fingerprint;

use crate::board::answers::LinkSpan;

/// What is said once a run beside the words that a reader gave.
///
/// It names what no reader can tell from one board's answers (SIGNED-OPS-1566).
pub const RESTS_ON: &str = "These words rest on what this board served. It could have kept back a retired key, a disavowal or a newer record, \
     given an act or a key an older position, or named another first key for the account that claimed it, and no reader could tell.";

/// What a reader says of one act.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    /// The address that was asked about.
    pub asked: String,
    /// The account under which that address stands, whose act it is or is not: whoever
    /// goes by the word goes by this account. `None` where the address names none.
    pub account: Option<String>,
    /// The act that was judged, where one was found.
    pub act: Option<Act>,
    /// The word.
    pub word: Word,
}

/// The act that a word is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Act {
    /// The version that it made, or the link: for a link that a publication wrote, the
    /// version of that publication, which is judged whole.
    pub address: String,
    /// Its position, as the board answers it.
    pub position: u64,
}

/// The word by which an act reads.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Word {
    /// It stands at or below the board's claim, where no signature was asked for: the
    /// board's operator wrote there (SIGNED-OPS-1498, SIGNED-OPS-1500).
    BeforeAttestation,
    /// Its signature verifies, by a key that counted then for the account.
    Signed(Box<Signed>),
    /// It carries no signature that a key of the account verifies.
    Unsigned(WhatWasThere),
    /// This reader could not tell. It says nothing of the author (SIGNED-OPS-1534).
    NotDeterminable(NotDeterminable),
}

/// An act whose signature verifies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    /// The account for which it was signed.
    pub account: String,
    /// The key that signed, by its fingerprint: a key, and never a person.
    pub key: Fingerprint,
    /// Whether the key was retired since.
    pub retired: Retired,
    /// What the signature covers, as it was read when it was verified. Whoever goes by
    /// the word goes by this and by no second read (SIGNED-OPS-1820).
    pub covers: Covers,
    /// What the signature does not show.
    pub beside: Beside,
}

/// Whether a key that signed was retired after the act (SIGNED-OPS-1822).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retired {
    /// No record that this reader read retires it.
    No,
    /// It was, at this position. That is no fault of the act.
    Since(u64),
    /// A record of that account was not read, so it is not known.
    NotKnown,
}

/// What a signature covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Covers {
    /// A publication.
    Publication(Publication),
    /// A link that was written alone.
    Link(LinkRead),
}

/// A publication as its signature covers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publication {
    /// The document that the version is of.
    pub document: String,
    /// The version that the publication made.
    pub version: String,
    /// Whether the document was made with it. Then the signature names the account and
    /// no document.
    pub made_the_document: bool,
    /// The version that it was made from, and how many of its places it took.
    pub base: Option<(String, u64)>,
    /// Which places of the base it replaced, each as the first, how many, and how many
    /// it put there; `None` where it is a whole page.
    pub replaced: Option<Vec<(u64, u64, u64)>>,
    /// What stands at the places that it filled, in their order. Any other place of the
    /// version is covered by no signature of this act.
    pub places: Vec<Place>,
    /// The links that went out with it, in the order in which they were signed.
    pub links: Vec<LinkRead>,
}

/// Some places in a row that a publication filled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// Words of the document itself.
    Words {
        /// The place of the first of them in the version, counted from 1.
        at: u64,
        /// The first word's address, but for its number.
        chain: String,
        /// The first word's number: each next one has the next.
        first: u64,
        /// The words, one a place. A letter is one byte of its text.
        values: Vec<Vec<u8>>,
        /// Whether this publication first brought them in, by the versions that
        /// [`Beside::before`] says were read.
        new: bool,
    },
    /// Words quoted from another document, by their addresses alone: the signature does
    /// not cover what they say.
    Quoted {
        /// The place of the first of them in the version, counted from 1.
        at: u64,
        /// The address of the first of them.
        from: String,
        /// How many there are, each at the next address.
        width: u64,
    },
}

/// A link as a signature covers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkRead {
    /// Its address, which the board gave it and no signature covers.
    pub address: String,
    /// The document or the version that it stands in.
    pub home: String,
    /// Its type, as stored.
    pub ty: Vec<LinkSpan>,
    /// What it leads from.
    pub from: Vec<LinkSpan>,
    /// What it leads to.
    pub to: Vec<LinkSpan>,
    /// The link that it replaces, where it is signed as replacing one.
    pub replaces: Option<String>,
}

/// What *signed* does not say of an act, each told or said to be unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Beside {
    /// Whether another act of the account could be served whole at this address: always,
    /// for a signature holds no address that the board gives (SIGNED-OPS-1823).
    pub at_this_address: AtThisAddress,
    /// The word of whatever first brought in the words that it quotes. `None` where it
    /// quotes none.
    pub quoted: Option<FirstWentOut>,
    /// The word of whatever first brought in the words of its own document that it kept
    /// from an older version. `None` where it kept none.
    pub kept: Option<FirstWentOut>,
    /// What was made of the versions before it.
    pub before: Before,
    /// Where its new words begin.
    pub begins: Begins,
    /// Whether some words were too many to read, so that none was held against another
    /// that the board gives under the same address.
    pub words_left_unread: bool,
}

/// What a signature says of the address at which an act is served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AtThisAddress {
    /// Nothing: another act that the account signed for the same document, or another
    /// first publication of the account, can be served here whole.
    NotSigned,
}

/// By which word an act reads that first brought some words in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FirstWentOut {
    /// Nobody looked.
    NotLookedAt,
}

/// What was made of the versions of the document that stood before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Before {
    /// There was none, or the act is a link.
    None,
    /// Only the one that it was made from was looked at, and its word was not asked.
    BaseAlone,
    /// Each was read, and the word of none was asked.
    ReadNotJudged,
}

/// Where the words begin that a publication first brought in, against the highest
/// address that its document had given before, by the versions that were read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Begins {
    /// It brought none in, or the act is a link.
    NoNewWords,
    /// At the next address.
    Next,
    /// Higher than they had to: at `at`, and `next` was free.
    Higher {
        /// The next address by what was read.
        next: String,
        /// Where they begin.
        at: String,
    },
    /// It cannot be told: the document's owner added words to a version by themselves,
    /// this one the first of them, and this reader does not judge such an addition.
    NotTold {
        /// The address of the first of them.
        addition: String,
    },
}

/// What signature an act carries that reads unsigned (SIGNED-OPS-1841).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WhatWasThere {
    /// None.
    Nothing,
    /// One whose algorithm this build knows, and that is not as long as such a one is.
    WrongWidth {
        /// The algorithm that it names.
        algorithm: String,
        /// How many bytes it has.
        bytes: usize,
        /// How many such a one has.
        expected: usize,
        /// The digest of the bytes that were put together: BLAKE3, in hex.
        digest: String,
    },
    /// One that no key of the account fits.
    FitsNoKey {
        /// The algorithm that it names.
        algorithm: String,
        /// How many keys of that algorithm counted then, each of which was tried.
        keys: usize,
        /// The digest of the bytes that were put together: BLAKE3, in hex.
        digest: String,
    },
}

/// Why this reader could not tell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotDeterminable {
    /// What stood in the way.
    pub met: Met,
    /// Whether that is this reader's own limit or the board's doing.
    pub side: Side,
    /// What can be done about it, and by whom.
    pub way_on: WayOn,
    /// Whether asking again can change the answer while nobody does anything.
    pub again: Again,
}

/// On which side a limit lies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// This reader's: a newer build or another account can read on.
    Reader,
    /// The board's.
    Board,
    /// It cannot be told.
    NotKnown,
}

/// The act that exists where an answer cannot be given, with whose it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WayOn {
    /// Whoever asks can ask once more.
    AskAgain,
    /// Whoever asks can take a newer build.
    NewerBuild,
    /// Whoever asks can ask by an account that may read every document that the act
    /// touched.
    AskByAnAccount,
    /// Whoever asks can ask for a version of the document.
    AskForAVersion,
    /// Whoever runs the board can put back what it lacks, if they kept a copy.
    OperatorRestores,
    /// Whoever runs the board can put the signature back, if they kept a copy; else only
    /// the same act, done anew by its author, can read signed.
    OperatorRestoresOrAuthorAnew,
    /// There is none.
    None,
}

/// Whether asking again can help (SIGNED-OPS-1825).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Again {
    /// It can.
    MayHelp,
    /// It cannot: the limit lasts.
    Lasts,
    /// It is not known.
    NotKnown,
}

/// What stood in the way.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Met {
    /// What was asked about is no address of a version or a link.
    NoAddress,
    /// Nothing stands at this address, for this reader.
    NothingThere(String),
    /// An act that this reader does not put together.
    NotPutTogether(Other),
    /// The row names an operation that this build does not know.
    UnknownOperation(String),
    /// The board gives no position for this version, document or link.
    NoPosition(String),
    /// No claim of the account was found that the board names as its claimant, or it
    /// names none.
    NoClaim {
        /// The account that it names.
        claimant: Option<String>,
    },
    /// The board serves no first record of its own, which every signature names.
    NoFirstRecord,
    /// The board serves no row for this position.
    NoRow(u64),
    /// The board is still making its rows again.
    RowsBeingMade,
    /// The row at this position is another act's.
    RowOfAnother(u64),
    /// The row is cut for this reader, and its signature with it.
    RowCut(u64),
    /// The board had a signature at this position and has lost it.
    SignatureLost(u64),
    /// The row lost its record, and shows this reader no signature.
    RecordLost(u64),
    /// The row lost its record, and its signature does not fit what is left of the act.
    RecordLostAndUnfit(u64),
    /// The signature in the row does not read as one.
    SignatureUnread(u64),
    /// The signature is of an algorithm that this build does not know.
    UnknownAlgorithm(String),
    /// The board does not have the terms by which this version was published.
    NoTerms(String),
    /// The terms of this version do not fit what the board serves of it.
    TermsDisagree(String),
    /// The board names this account as the owner of the document, and its address stands
    /// under another.
    OwnerElsewhere(String),
    /// The act is larger than any that a board takes.
    PastTheBound,
    /// There is more to read here than this reader reads.
    TooMuch(String),
    /// The board refuses to serve this, by this code.
    Refused {
        /// What was asked for: an address.
        what: String,
        /// The board's word.
        code: String,
    },
    /// The board keeps the words at this address from this reader.
    Withheld(String),
    /// A link that has to stand here does not, and the signature fits none of the rest.
    LinkMissing(String),
    /// The keys of this account are not known from this position on.
    KeysNotKnown {
        /// The account.
        account: String,
        /// The position.
        from: u64,
        /// The link of the record that was not read, where one was named.
        record: Option<String>,
        /// Why it was not.
        why: KeyGap,
    },
    /// New words are served out of their order: this address is the first that is not the
    /// next after the one before.
    OutOfOrder(String),
    /// New words begin at this address, and the document had given it or a higher one.
    BeginsTooLow(String),
    /// The new words of a change's seal begin higher than they have to.
    BeginsTooHigh {
        /// The next address.
        next: String,
        /// Where they begin.
        at: String,
    },
    /// The board gives two different words under this address.
    OneAddressTwoWords(String),
    /// The recorded base is not the one that the version's address stands behind.
    BaseAgainstAddress {
        /// The recorded base, where one is.
        base: Option<String>,
    },
    /// A change's seal stands over an addition, the first of which has this address, and
    /// this reader does not judge one.
    AdditionBefore(String),
    /// The link stands at the position of a publication, and is none of those that were
    /// signed with it.
    NotAmongTheSigned {
        /// The version of that publication.
        publication: String,
    },
    /// The account's first document holds these links of the disavowal's type, which this
    /// build cannot read.
    Disavowals(Vec<String>),
    /// The look for a disavowal could not be made: the board's word.
    DisavowalsNotLookedFor(String),
}

/// An act that this reader does not put together.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Other {
    /// A document, asked about by its bare address: each of its versions is an act.
    Document,
    /// A word by its own address, as one that an owner added to a document is.
    Word,
    /// A record that carries its signature in itself: one of keys, or of the registry.
    Record,
    /// A write by this operation.
    Operation(String),
}

/// Why a key record left an account's keys unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyGap {
    /// This build cannot read it.
    Unread,
    /// The board does not serve it.
    NotServed,
    /// The board gives no position for it.
    NoPosition,
}

impl Met {
    /// Returns the limit with whose it is, what can be done, and whether it lasts.
    ///
    /// `by_an_account` says whether the reader asked by one: whoever did cannot be told
    /// to.
    pub(super) fn told(self, by_an_account: bool) -> NotDeterminable {
        use {Again::*, WayOn::*};
        let elsewhere = if by_an_account { (Side::NotKnown, WayOn::None, Again::NotKnown) } else { (Side::NotKnown, AskByAnAccount, Again::NotKnown) };
        let cut = if by_an_account { (Side::NotKnown, AskByAnAccount, Again::NotKnown) } else { (Side::Reader, AskByAnAccount, Lasts) };
        let (side, way_on, again) = match &self {
            Met::NoAddress => (Side::Reader, WayOn::None, Lasts),
            Met::NotPutTogether(Other::Document) => (Side::Reader, AskForAVersion, Lasts),
            Met::NotPutTogether(_) | Met::UnknownOperation(_) | Met::UnknownAlgorithm(_) | Met::AdditionBefore(_) | Met::Disavowals(_) => (Side::Reader, NewerBuild, Lasts),
            Met::KeysNotKnown { why: KeyGap::Unread, .. } => (Side::Reader, NewerBuild, Lasts),
            Met::KeysNotKnown { why: KeyGap::NotServed, .. } => (Side::Board, OperatorRestores, Again::NotKnown),
            Met::KeysNotKnown { why: KeyGap::NoPosition, .. } | Met::NoPosition(_) | Met::NoTerms(_) => (Side::Board, WayOn::None, Lasts),
            Met::NothingThere(_) | Met::Refused { .. } | Met::Withheld(_) => elsewhere,
            Met::RowCut(_) | Met::RecordLost(_) => cut,
            Met::RowsBeingMade => (Side::Board, AskAgain, MayHelp),
            Met::NoClaim { .. } => (Side::NotKnown, WayOn::None, Again::NotKnown),
            Met::NoFirstRecord | Met::NoRow(_) => (Side::Board, OperatorRestores, Again::NotKnown),
            Met::SignatureLost(_) | Met::RecordLostAndUnfit(_) => (Side::Board, OperatorRestoresOrAuthorAnew, Lasts),
            Met::PastTheBound => (Side::Board, WayOn::None, Lasts),
            Met::TooMuch(_) => (Side::Reader, WayOn::None, Lasts),
            Met::DisavowalsNotLookedFor(_) => (Side::NotKnown, AskAgain, Again::NotKnown),
            Met::NotAmongTheSigned { .. } => (Side::NotKnown, WayOn::None, Lasts),
            Met::RowOfAnother(_)
            | Met::SignatureUnread(_)
            | Met::TermsDisagree(_)
            | Met::OwnerElsewhere(_)
            | Met::LinkMissing(_)
            | Met::OutOfOrder(_)
            | Met::BeginsTooLow(_)
            | Met::BeginsTooHigh { .. }
            | Met::OneAddressTwoWords(_)
            | Met::BaseAgainstAddress { .. } => (Side::Board, WayOn::None, Again::NotKnown),
        };
        NotDeterminable { met: self, side, way_on, again }
    }
}
