//! A project's files on a board, read back: the tree of a file tree.
//!
//! A tree is one document that holds links alone (`tree-record.md`, *A tree
//! and its parts*). Each state of it is one snapshot link, which names the
//! state's files by version and its names by link, through piece links. Whoever
//! holds a snapshot's address asks here which files it holds, what they are
//! called, whether the state can be trusted, whether a newer one stands, and
//! what a file's bytes are. Nothing here writes: no function of this module
//! composes a snapshot or a piece, or sends a frame that changes a board.
//!
//! Its three parts, each knowing the ones before it alone:
//!
//! - [`names`]: the names of a state as a value, by path, by document and by
//!   link, and which published words a later act may name again.
//! - [`state`]: a state as a value: the walk from a snapshot through its
//!   pieces, the check that it is well formed, the fold of a chain, and the
//!   difference of two states. It reads nothing.
//! - [`read`]: the reader over a board: the finds, a file's bytes, and what
//!   is kept between reads.
//!
//! The forms of the name links themselves are [`meta`](crate::meta)'s, which
//! knows nothing of a state.
//!
//! **Two words with other senses in skep.** A *snapshot* here is a link, typed
//! `3.31.1`: one state of a file tree, written once (TREE-1004). It is not the
//! kernel's `Snapshot`, a board's whole world held at one position, nor the
//! copy of a document's arrangement a `version` call takes. A *piece* here is
//! a link too, typed `3.31.2`: a part of a state, a folder's share of it
//! (TREE-1006). It is not a publication's
//! [`Piece`](crate::publication::Piece), a run of positions of a shot, and no
//! piece of a file.
//!
//! **A private tree pins nothing.** The state of a published tree stays what
//! it is. A private tree's names documents and no versions, reads what they
//! hold now, and may lose its snapshots to its owner's retraction, so every
//! answer over one says so ([`read::Notice::PinsNothing`]).

pub mod names;
pub mod read;
pub mod state;

/// The members of a record's statement that a reader reads, and their values.
///
/// A record's first position is one JSON object that says what the act did
/// (TREE-1135). **None of these spellings is settled.** They are candidates,
/// spelled here and nowhere else, so that what writes a statement and what
/// reads one cannot differ; they must be settled before a record is
/// published, since a published statement keeps its words for good.
pub mod statement {
    /// The member that names the kind of the snapshot naming the record.
    pub const TYPE: &str = "type";
    /// The value of [`TYPE`] in every record a snapshot names (TREE-1136).
    pub const TYPE_SNAPSHOT: &str = "snapshot";
    /// The member that names the act that made the record (TREE-1137).
    pub const ACT: &str = "act";
    /// The [`ACT`] of a project's first import.
    pub const ACT_FIRST_IMPORT: &str = "first_import";
    /// The [`ACT`] of one commit of a history or a sync.
    pub const ACT_COMMIT: &str = "commit";
    /// The [`ACT`] of an import over a state that stands.
    pub const ACT_REIMPORT: &str = "reimport";
    /// The [`ACT`] of an undo.
    pub const ACT_UNDO: &str = "undo";
    /// The [`ACT`] of any other write of an earlier state forward.
    pub const ACT_FORWARD_WRITE: &str = "forward_write";
    /// The member that holds the full id of the git commit the state came
    /// from (TREE-1097, TREE-1139).
    pub const COMMIT: &str = "commit";
    /// The member that says where the tree's line of commits begins: an
    /// object of one member, [`START_HISTORY`] or [`START_STATE`]
    /// (TREE-1139).
    pub const START: &str = "start";
    /// The member of [`START`] that holds the root commit of a history
    /// imported from its beginning.
    pub const START_HISTORY: &str = "history";
    /// The member of [`START`] that holds the commit imported as a state,
    /// with nothing before it.
    pub const START_STATE: &str = "state";
}
