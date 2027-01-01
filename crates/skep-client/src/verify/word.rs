//! The word by which an act reads, and what is told beside it.
//!
//! An act is one write that a key can sign: a publication with the links that went out
//! with it, a link that was written alone, or a landing, the one write by which a
//! finished change becomes the next state of its project. [`Judged`] is what the
//! [`Reader`](super::reader::Reader) says of one: under which account it stands, which
//! act it is, and one of four [`Word`]s. The fifth word of the design, disavowed, is
//! none of them: this build looks for a disavowal and reads none, so an act beside
//! which one is found is not determinable here (SIGNED-OPS-1560).
//!
//! **Everything here is a fact, and a program goes by it**: no sentence is spelled, but
//! for [`RESTS_ON`], and for what stood in the way of a word, which a person is told as a
//! clause (`said`). What a signature cannot show stands in [`Beside`] and is never left
//! out: the words say less than they seem to where a caller drops it.

mod said;

use std::sync::Arc;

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
    /// version of that publication, which is judged whole; and for whatever a landing
    /// wrote, the project's new state that it made, where the board serves that.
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
#[non_exhaustive]
pub enum Covers {
    /// A publication.
    Publication(Publication),
    /// A link that was written alone.
    Link(LinkRead),
    /// A landing, whole, whichever thing of it was asked about.
    Landing {
        /// All that it wrote.
        landing: Arc<Landing>,
        /// The board's position when the keys were read by which the signature was tried:
        /// a key that was retired behind it is not told as retired.
        keys_as_of: u64,
    },
}

/// A landing as its one signature covers it, all from the one reading that was verified.
///
/// Whatever stands at the landing's position and is not in here is covered by no
/// signature (CHANGE-SETS-1413).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Landing {
    /// The project's document, for which it was signed.
    pub project: String,
    /// The project's new state: the snapshot.
    pub state: String,
    /// The state that it replaced.
    pub replaced: String,
    /// The link that says so, which the board wrote directly behind the new state.
    pub replaces: String,
    /// The documents that it made, in the order of their addresses: its record's, and the
    /// lander's document of links where it made that.
    pub documents: Vec<String>,
    /// Each version that it made, in the order of their addresses, its record's among them.
    pub versions: Vec<LandedVersion>,
    /// Every other link that it wrote, home by home in the order of their addresses. The
    /// new state's says what it replaces.
    pub links: Vec<LinkRead>,
}

/// A version that a landing made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandedVersion {
    /// The document that it is of.
    pub document: String,
    /// The version.
    pub version: String,
    /// Whether the landing made the document too.
    pub made_the_document: bool,
    /// The version that it was made over, and how many places of it that had.
    pub base: Option<(String, u64)>,
    /// Which places of the base it replaced, each as the first, how many, and how many it
    /// put there.
    pub replaced: Option<Vec<(u64, u64, u64)>>,
    /// What it put there. What it only carries on from its base is not in here, and no
    /// signature of this landing covers it.
    pub places: Vec<Place>,
    /// What the signature does not show of this version.
    pub beside: Beside,
}

impl Landing {
    /// Returns whether the landing's signature covers `address`: a document or a version
    /// that it made, or a link that it wrote.
    pub fn covers(&self, address: &str) -> bool {
        self.replaces == address || self.documents.iter().any(|document| document == address) || self.versions.iter().any(|version| version.version == address) || self.links.iter().any(|link| link.address == address)
    }

    /// Returns the version that is its record: the one that the new state leads from.
    pub fn record(&self) -> Option<&LandedVersion> {
        let state = self.links.iter().find(|link| link.address == self.state)?;
        let document = crate::address::document_of(&state.from.first()?.start)?;
        self.versions.iter().find(|version| version.made_the_document && version.document == document)
    }

    /// Returns the first value of its record, which says what it did; `None` where the
    /// record does not begin with a word of its own, or the new state leads from another
    /// word than that.
    pub fn statement(&self) -> Option<&[u8]> {
        let leads_from = &self.links.iter().find(|link| link.address == self.state)?.from.first()?.start;
        self.record()?.places.first().and_then(|place| match place {
            Place::Words { at: 1, chain, first, values, .. } if format!("{chain}.{first}") == *leads_from => values.first().map(Vec::as_slice),
            _ => None,
        })
    }

    /// Returns each link from its record that says what was sealed for it. An honest landing
    /// has one; where there are two, nobody goes by either (CHANGE-SETS-1395).
    pub fn sealed(&self) -> impl Iterator<Item = &LinkRead> {
        let record = self.record().map(|record| record.document.clone());
        let is_one = |link: &LinkRead| matches!(link.ty.as_slice(), [one] if one.start == crate::board::frames::T_SEALED_FOR && one.is_unit());
        self.links.iter().filter(move |link| is_one(link) && record.is_some() && link.from.first().and_then(|first| crate::address::document_of(&first.start)) == record)
    }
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
    /// Each act that did reads signed, for the account under which its words stand.
    Signed,
    /// One of them does not.
    NotAllSigned,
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
    /// Each was read, and each reads signed.
    EachSigned,
    /// Each was asked about, and one of them does not read signed.
    NotAllSigned,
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
    /// One over a landing, and it does not fit what the board serves of that.
    OverALanding(LandingUnfit),
}

/// The signature of a landing that reads unsigned, and what is wrong with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandingUnfit {
    /// The algorithm that the signature names.
    pub algorithm: String,
    /// How many bytes it has.
    pub bytes: usize,
    /// How many such a one has.
    pub expected: usize,
    /// How many keys of that algorithm counted then, each of which was tried; `None` where
    /// none was, since it is too long or too short or nothing could be put together.
    pub keys: Option<usize>,
    /// The digest of the bytes that were put together, BLAKE3 in hex; `None` where what
    /// stands is nothing that anybody could have signed.
    pub digest: Option<String>,
    /// What is wrong.
    pub why: WhyUnfit,
    /// Whether one of its links may have been kept back, with nothing to show it. Whoever
    /// shows the word says so too: an honest owner's landing reads so where a board hides a
    /// link of it (CHANGE-SETS-1412, SIGNED-OPS-1512).
    pub a_link_may_be_kept_back: bool,
}

/// What is wrong with a landing that reads unsigned.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WhyUnfit {
    /// The signature fits no key over what stands.
    FitsNoKey,
    /// This link is a second one that says which state was replaced.
    SecondReplaces(String),
    /// This link says which state was replaced, and does not stand directly behind the new
    /// state, or does not lead from it to one address.
    ReplacesOutOfPlace(String),
    /// Something names this, which the landing made, by an address: its signer could not
    /// have known it.
    MadeNamedByAddress(String),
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
    /// Whoever owns the project can land a change of the file, which holds it again.
    LandTheFileAgain,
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
    /// The terms of this version do not fit what the board serves of it, or an end of this
    /// link that a landing wrote is none.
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
    /// The row at this position lost its record and names no operation, though it may have
    /// kept its signature: nobody can say of what that is. A landing's row reads so.
    OperationLost(u64),
    /// No link is served that says which state the landing at this position replaced.
    NoReplaces(u64),
    /// No link is served from the record of the landing at this position to what was sealed.
    NoLinkToTheSeal(u64),
    /// This stands at the position of a landing whose signature does not spell it.
    NotOfTheLanding {
        /// The state that the landing made, where the board serves it.
        state: Option<String>,
    },
    /// This was made by a landing, by what the board serves of it, and the landing's row
    /// does not name it.
    RowLeavesOut(String),
    /// A landing's row names this, and nothing of the landing is served there.
    RowNamesToo(String),
    /// The recorded base of this version is not the one that its address stands behind.
    VersionAgainstBase {
        /// The version.
        version: String,
        /// The recorded base, where one is.
        base: Option<String>,
    },
    /// The project is private: its states name documents and no versions, and a text there
    /// can still change, so no record holds one.
    NothingPinned(String),
    /// This state is none of those that lead to the project's current one.
    NotInTheLine(String),
    /// What the board serves of this state is no state that a reader takes, or a part of it
    /// is kept back.
    StateNotRead {
        /// The state.
        state: String,
        /// Why, for a person.
        why: String,
    },
    /// No file stands at this path in the state.
    NoFile {
        /// The state.
        state: String,
        /// The path.
        path: String,
    },
    /// This link, or this version of a record, does not read *signed*, and the answer rests
    /// on it: its own word.
    NotSigned {
        /// Its address.
        address: String,
        /// The word that it has.
        word: Box<Word>,
    },
    /// The board gave this otherwise once its signature was looked at.
    ServedOtherwise(String),
    /// The record of this state does not hold, so nothing is held by it.
    RecordDoesNotHold {
        /// The state.
        state: String,
        /// Why not.
        why: RecordFault,
    },
    /// A file is not as the newest record that names its path says.
    NotAsRecorded {
        /// The path.
        path: String,
        /// The state whose record it is.
        by: String,
        /// Each thing that differs.
        differs: Vec<FileDiffers>,
    },
    /// No record names this path, and the state beneath the project's first landing has
    /// another version there, or none.
    NoRecordNames {
        /// The path.
        path: String,
        /// The state beneath the first landing.
        beneath: String,
        /// The version that stands there; `None` where no file does.
        there: Option<String>,
    },
    /// No record names this path as far back as this state, whose own record does not give
    /// the SHA-256 of the one before it. A landing that changes the file holds it again.
    BehindAnAct {
        /// The path, where one was asked about.
        path: Option<String>,
        /// The state that the act made.
        state: String,
        /// The act, as its record names it.
        act: Option<String>,
    },
    /// This state holds these paths otherwise than the one before it, and the record of the
    /// act that made it does not say so.
    Unsaid {
        /// The state.
        state: String,
        /// The paths.
        paths: Vec<String>,
    },
    /// The bytes of the file at this address did not come whole: why, for a person.
    TextNotRead {
        /// The version.
        version: String,
        /// Why.
        why: String,
    },
}

/// Why the record of a state does not hold.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordFault {
    /// Its statement has not the SHA-256 that the record after it gives.
    AnotherThanRecorded {
        /// The state whose record gives it.
        by: String,
    },
    /// The state leads from no record, and the record after it says that it has one.
    NoneThere,
    /// It says that the state beneath leads from no record, and that one does.
    SaysNoneBeneath {
        /// The state beneath.
        beneath: String,
    },
    /// Its `base` is not the state that its snapshot replaces.
    BaseIsNotTheReplaced {
        /// What the record gives.
        base: Option<String>,
        /// What the snapshot replaces.
        replaced: Option<String>,
    },
    /// No snapshot of the project stands at its address.
    NoSnapshot,
    /// Its statement does not stand in the one spelling that a record has: where it
    /// departs from it, for a person.
    Misspelt(String),
    /// It is of a form that this build does not know: this number.
    LaterForm(u64),
}

/// One thing by which a file is not as a record says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileDiffers {
    /// The SHA-256 of its bytes.
    Bytes,
    /// Whether it may be run.
    Mode,
    /// The record has the path taken out.
    TakenOut,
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
            Met::RecordDoesNotHold { why: RecordFault::LaterForm(_), .. } => (Side::Reader, NewerBuild, Lasts),
            // A board that serves something else looks the same as a lander whose record says
            // something else than was done.
            Met::RecordDoesNotHold { .. } | Met::NotAsRecorded { .. } | Met::NoRecordNames { .. } => (Side::NotKnown, WayOn::None, Again::NotKnown),
            Met::NotSigned { word, .. } => match word.as_ref() {
                Word::NotDeterminable(told) => (told.side, told.way_on, told.again),
                _ => (Side::NotKnown, WayOn::None, Lasts),
            },
            Met::BehindAnAct { .. } => (Side::NotKnown, LandTheFileAgain, Lasts),
            Met::NothingPinned(_) | Met::NoFile { .. } => (Side::Reader, WayOn::None, Lasts),
            Met::NotInTheLine(_) | Met::Unsaid { .. } | Met::TextNotRead { .. } | Met::StateNotRead { .. } => (Side::NotKnown, WayOn::None, Again::NotKnown),
            Met::KeysNotKnown { why: KeyGap::Unread, .. } => (Side::Reader, NewerBuild, Lasts),
            Met::KeysNotKnown { why: KeyGap::NotServed, .. } => (Side::Board, OperatorRestores, Again::NotKnown),
            Met::KeysNotKnown { why: KeyGap::NoPosition, .. } | Met::NoPosition(_) | Met::NoTerms(_) => (Side::Board, WayOn::None, Lasts),
            Met::NothingThere(_) | Met::Refused { .. } | Met::Withheld(_) => elsewhere,
            Met::RowCut(_) | Met::RecordLost(_) => cut,
            Met::RowsBeingMade => (Side::Board, AskAgain, MayHelp),
            Met::NoClaim { .. } => (Side::NotKnown, WayOn::None, Again::NotKnown),
            Met::NoFirstRecord | Met::NoRow(_) => (Side::Board, OperatorRestores, Again::NotKnown),
            Met::SignatureLost(_) | Met::RecordLostAndUnfit(_) | Met::OperationLost(_) => (Side::Board, OperatorRestoresOrAuthorAnew, Lasts),
            Met::PastTheBound => (Side::Board, WayOn::None, Lasts),
            Met::TooMuch(_) => (Side::Reader, WayOn::None, Lasts),
            Met::DisavowalsNotLookedFor(_) => (Side::NotKnown, AskAgain, Again::NotKnown),
            Met::NotAmongTheSigned { .. } | Met::NotOfTheLanding { .. } => (Side::NotKnown, WayOn::None, Lasts),
            Met::RowOfAnother(_)
            | Met::SignatureUnread(_)
            | Met::TermsDisagree(_)
            | Met::OwnerElsewhere(_)
            | Met::LinkMissing(_)
            | Met::OutOfOrder(_)
            | Met::BeginsTooLow(_)
            | Met::BeginsTooHigh { .. }
            | Met::OneAddressTwoWords(_)
            | Met::NoReplaces(_)
            | Met::NoLinkToTheSeal(_)
            | Met::RowLeavesOut(_)
            | Met::RowNamesToo(_)
            | Met::VersionAgainstBase { .. }
            | Met::ServedOtherwise(_)
            | Met::BaseAgainstAddress { .. } => (Side::Board, WayOn::None, Again::NotKnown),
        };
        NotDeterminable { met: self, side, way_on, again }
    }
}
