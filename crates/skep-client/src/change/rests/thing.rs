//! One thing that an answer rests on, with the word by which it reads.
//!
//! [`Thing`] names an act by its address and says which of the things it is that a landing
//! rests on ([`What`]), on which side it lies ([`Side`]), for which account it has to be
//! signed, and by which word it reads ([`Reads`]), with all that the reader of signatures
//! tells beside that word. It holds ([`Thing::holds`]) only where it reads *signed*, for that
//! account, and is what it was taken for.

use std::fmt;

use skep_identity::Fingerprint;

use crate::verify::word::{Act, Again, Beside, Covers, NotDeterminable, Retired, Signed, WhatWasThere, Word};

/// Whose act mends a thing that does not hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Side {
    /// It is the change's.
    Change,
    /// It is the state's beneath, whose owner alone can make another (CHANGE-SETS-1488).
    State,
    /// It is a word that somebody gave on a change, and its writer's.
    Word,
}

/// Which of the things it is that an answer rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum What {
    /// The seal of the change.
    Seal,
    /// An earlier version of the change's page.
    EarlierSeal,
    /// The publication in which words first went out that the change brings in, or that its
    /// page quotes.
    WordsBroughtIn,
    /// The publication in which words first went out that the change moves within a file.
    WordsMoved,
    /// A version of such a document that was made before those words went out, which alone
    /// shows that they were new there (SIGNED-OPS-1839).
    BeforeTheWords,
    /// The snapshot.
    Snapshot,
    /// The record that the snapshot names, with its statement.
    Record,
    /// A version of the record's document that was made before the statement went out.
    BeforeTheRecord,
    /// A piece.
    Piece,
    /// A link that a piece names: it gives a file its path, lets one be run, or is a symlink.
    Name,
    /// The publication in which the words of a path first went out.
    PathWords,
    /// A version of such a document that was made before those words went out.
    BeforeThePathWords,
    /// The version that holds the record of the judges.
    Judges,
    /// The publication in which words of that record first went out.
    JudgesWords,
    /// A version of such a document that was made before those words went out.
    BeforeTheJudgesWords,
    /// The link that says for which seal a landing was made.
    SealedFor,
    /// The link of a judgment.
    Judgment,
    /// The publication that holds what a judgment says was read.
    Statement,
    /// A version of such a document that was made before that went out.
    BeforeTheStatement,
}

/// The word by which a thing reads, with what is told beside it.
///
/// It is [`Word`] without what the signature covers: an answer hands that back where it is
/// gone by.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reads {
    /// It stands at or below the board's claim, where nobody was asked to sign.
    BeforeAttestation,
    /// Its signature verifies.
    Signed {
        /// The account for which it was signed.
        account: String,
        /// The key.
        key: Fingerprint,
        /// Whether that was retired since, and at which position: no fault of the act.
        retired: Retired,
        /// What the signature does not show. Where the reader of signatures leaves open what
        /// this answer looked at, it says what was found.
        beside: Box<Beside>,
    },
    /// It carries no signature that a key of the account verifies.
    Unsigned(WhatWasThere),
    /// It could not be told, which is no word against anybody.
    NotDeterminable(NotDeterminable),
}

/// Why a thing does not hold, whatever its signature says.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Amiss {
    /// It stands under this account, and not under the one whose it has to be.
    AnotherAccounts {
        /// The account; `None` where its address names none.
        under: Option<String>,
    },
    /// It is not what it was taken for: what it is instead, as a clause.
    Another(String),
    /// It has other words under this address than those that were read there.
    OtherWords {
        /// The address of the first of them.
        at: String,
    },
    /// No version of the document brought in the word at this address, by what was served.
    NowhereFirst {
        /// The address.
        at: String,
    },
    /// The state does not read as one: what is wrong with it.
    NoState(String),
}

/// One thing that an answer rests on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Thing {
    /// On which side it lies.
    pub side: Side,
    /// Which thing it is.
    pub what: What,
    /// Its address.
    pub address: String,
    /// The act that was judged, where one was found.
    pub act: Option<Act>,
    /// The account whose it has to be.
    pub of: String,
    /// The word by which it reads.
    pub reads: Reads,
    /// Why it does not hold, where its signature is not what is wrong.
    pub amiss: Option<Amiss>,
}

impl Reads {
    /// Returns how the thing at `address` reads, whose act has the word `word`. Of a version
    /// that a landing made it is told what the signature does not show of that version, and
    /// not of all that the landing made.
    pub(in crate::change) fn of(word: &Word, address: &str) -> Reads {
        let beside = |signed: &Signed| match &signed.covers {
            Covers::Landing { landing, .. } => landing.versions.iter().find(|one| one.version == address).map_or(&signed.beside, |one| &one.beside).clone(),
            _ => signed.beside.clone(),
        };
        match word {
            Word::BeforeAttestation => Reads::BeforeAttestation,
            Word::Signed(signed) => Reads::Signed { account: signed.account.clone(), key: signed.key, retired: signed.retired, beside: Box::new(beside(signed)) },
            Word::Unsigned(there) => Reads::Unsigned(there.clone()),
            Word::NotDeterminable(limit) => Reads::NotDeterminable(limit.clone()),
        }
    }

    /// Returns whether it is *signed*.
    pub fn is_signed(&self) -> bool {
        matches!(self, Reads::Signed { .. })
    }
}

impl Thing {
    /// Returns whether it reads *signed*, for the account whose it has to be, and is what it
    /// was taken for.
    pub fn holds(&self) -> bool {
        self.reads.is_signed() && self.amiss.is_none()
    }

    /// Returns whether it is only not known to hold: nothing that was read speaks against it.
    pub fn is_open(&self) -> bool {
        matches!(self.reads, Reads::NotDeterminable(_)) && matches!(self.amiss, None | Some(Amiss::NowhereFirst { .. } | Amiss::NoState(_)))
    }

    /// Returns whether what keeps it from holding can change while nobody does anything
    /// (SIGNED-OPS-1825).
    pub fn again(&self) -> Again {
        match (&self.reads, &self.amiss) {
            (_, Some(Amiss::AnotherAccounts { .. })) => Again::Lasts,
            (Reads::NotDeterminable(limit), _) => limit.again,
            (_, Some(_)) => Again::NotKnown,
            _ => Again::Lasts,
        }
    }

    /// Returns whose act mends it, as a clause (CHANGE-SETS-1289, CHANGE-SETS-1488).
    pub fn mended_by(&self) -> String {
        if self.holds() {
            return "nothing is to be mended".to_string();
        }
        if self.again() == Again::MayHelp {
            return "nobody has to act: asked again, the board can answer otherwise".to_string();
        }
        let lasts = self.again() == Again::Lasts;
        match self.what {
            What::Seal | What::EarlierSeal if lasts => "its maker begins a new change, since a further seal of this one would stand over it".to_string(),
            What::Seal | What::EarlierSeal => "whoever runs the board gives what it lacks; where it cannot, its maker begins a new change".to_string(),
            What::WordsBroughtIn | What::WordsMoved | What::BeforeTheWords => "its maker writes those words anew, and hands the change in again".to_string(),
            What::Judgment | What::Statement | What::BeforeTheStatement => format!("{} gives that word again", self.of),
            _ => format!("the account that owns the project, {}, makes a state that reads signed, as an undo can, and the change is moved there and sealed again", self.of),
        }
    }
}

impl fmt::Display for What {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            What::Seal => "the seal",
            What::EarlierSeal => "the earlier version of the change's page",
            What::WordsBroughtIn => "the publication of words that the change brings in,",
            What::WordsMoved => "the publication of words that the change moves,",
            What::BeforeTheWords => "the version before the publication of those words,",
            What::Snapshot => "the snapshot",
            What::Record => "the record of the state,",
            What::BeforeTheRecord => "the version before that record,",
            What::Piece => "the piece",
            What::Name => "the link",
            What::PathWords => "the publication of a path's words,",
            What::BeforeThePathWords => "the version before the publication of a path's words,",
            What::Judges => "the version that holds the record of the judges,",
            What::JudgesWords => "the publication of words of the record of the judges,",
            What::BeforeTheJudgesWords => "the version before the publication of those words,",
            What::SealedFor => "the link from a landing to what was sealed for it,",
            What::Judgment => "the judgment",
            What::Statement => "the publication of what a judgment says was read,",
            What::BeforeTheStatement => "the version before that publication,",
        })
    }
}

impl fmt::Display for Reads {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Reads::BeforeAttestation => f.write_str("was written before this board asked for signatures"),
            Reads::Signed { account, .. } => write!(f, "reads signed for {account}"),
            Reads::Unsigned(WhatWasThere::Nothing) => f.write_str("reads unsigned: it carries no signature"),
            Reads::Unsigned(WhatWasThere::OverALanding(unfit)) => {
                f.write_str("reads unsigned: the signature over the landing that wrote it does not fit what is served of that")?;
                // An honest owner's landing reads so too where a link of it is hidden.
                if unfit.a_link_may_be_kept_back { f.write_str(", and the board may have kept one of its links back") } else { Ok(()) }
            }
            Reads::Unsigned(_) => f.write_str("reads unsigned: no key of the account fits its signature"),
            Reads::NotDeterminable(limit) => write!(f, "could not be determined ({:?})", limit.met),
        }
    }
}

impl fmt::Display for Thing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.what, self.address, self.reads)?;
        match &self.amiss {
            None => Ok(()),
            Some(Amiss::AnotherAccounts { under: Some(under) }) => write!(f, ", and stands under {under} and not under {}", self.of),
            Some(Amiss::AnotherAccounts { under: None }) => write!(f, ", and stands under no account"),
            Some(Amiss::Another(what)) => write!(f, ", and {what}"),
            Some(Amiss::OtherWords { at }) => write!(f, ", and has another word at {at} than was read there"),
            Some(Amiss::NowhereFirst { at }) => write!(f, ", and no version brought in the word at {at}"),
            Some(Amiss::NoState(what)) => write!(f, ", and the state does not read: {what}"),
        }
    }
}
