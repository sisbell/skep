//! A project's files on a board, brought in and read back: the tree of a file
//! tree.
//!
//! A tree is one document that holds links alone (`tree-and-states.md`, *The
//! tree*). Each state of it is one snapshot link, which names the state's
//! files by version and its names by link, through piece links. Whoever holds
//! a snapshot's address asks here which files it holds, what they are called,
//! whether the state can be trusted, whether a newer one stands, and what a
//! file's bytes are. Whoever has an account asks which trees it has; whoever
//! has a project brings it in as a private tree, publishes it, as its folder
//! stands or by a commit, or asks what an import of it would bring in; and
//! whoever wants a tree's files on a disk has a state of it written into a
//! folder, and that folder brought up to date.
//!
//! Its sixteen parts, each knowing the ones before it alone, but for one leaf of
//! the eleventh that the fourth uses:
//!
//! - [`names`]: the names of a state as a value, by path, by document and by
//!   link, and which published words a later act may name again.
//! - [`state`]: a state as a value: the walk from a snapshot through its
//!   pieces, the check that it is well formed, the fold of a chain, the
//!   difference of two states, and how a writer cuts one into pieces. It
//!   reads nothing.
//! - [`landed`]: the statement of a landing's record, spelled in its one way, and what the
//!   record of any act says of each file that it changed.
//! - [`source`]: a project's files, read from a folder or a git commit.
//! - [`typed`]: the lines that an answer gives a person to type.
//! - [`record`]: what skep keeps in a working folder, its lock, and the
//!   exchange of two files.
//! - [`folders_board`]: whether a working folder is that of the board that answers, and
//!   the refusal of one that is another's.
//! - [`read`]: the reader over a board: the finds, a file's bytes, and what
//!   is kept between reads.
//! - [`home`]: whose a tree is and what it is called, as links, and the list
//!   of an account's trees.
//! - [`snapshot`]: a state's pieces and its snapshot, as links, and a state
//!   read back before its snapshot is written.
//! - [`plan`]: what an import of a source would bring in, and make, as one
//!   value.
//! - [`allow`]: what the check for secrets finds in a folder's files or a
//!   commit's, for their owner to let one value of it past.
//! - [`export`]: a state written into a folder, and what a person changed there
//!   kept.
//! - [`known`]: what the owner's own machine last knew of a published project, kept
//!   beside their keys, and what the board shows beside it.
//! - [`import`]: the import itself, of a folder or a commit, as a private tree
//!   or a published one; the going on with one that stopped, and the giving up.
//! - [`to_git`]: the landings of a published project put into a git repository, each as
//!   one commit on a branch that is checked out nowhere.
//!
//! Beneath [`import`] stands `signed`, the signed publication of a draft's words, by
//! which a change is handed in too.
//!
//! Beneath [`record`] and [`export`] stands `dir`, a folder held open and what
//! is done in it by its handle: nothing of a working folder is changed by a path.
//!
//! The forms of the name links themselves are [`meta`](crate::meta)'s, which
//! knows nothing of a state.
//!
//! **Two words with other senses in skep.** A *snapshot* here is a link, typed
//! `3.31.1`: one state of a file tree, written once (TREE-RECORD-1184). It is
//! not the kernel's `Snapshot`, a board's whole world held at one position, nor
//! the copy of a document's arrangement a `version` call takes. A *piece* here
//! is a link too, typed `3.31.2`: a part of a state, a folder's share of it
//! (TREE-RECORD-1186). It is not a publication's
//! [`Piece`](crate::publication::Piece), a run of positions of a shot, and no
//! piece of a file.
//!
//! **A private tree pins nothing.** The state of a published tree stays what
//! it is. A private tree's names documents and no versions, reads what they
//! hold now, and may lose its snapshots to its owner's retraction, so every
//! answer over one says so ([`read::Notice::PinsNothing`]).

mod dir;
pub mod allow;
pub mod export;
pub mod folders_board;
pub mod home;
pub mod import;
pub mod known;
pub mod landed;
pub mod names;
pub mod plan;
pub mod read;
pub mod record;
pub(crate) mod signed;
pub mod snapshot;
pub mod source;
pub mod state;
pub mod to_git;
pub mod typed;

/// The members of a record's statement, and their values.
///
/// A record's first position is one JSON object that says what the act did
/// (TREE-RECORD-1720). A published statement keeps its words for good, so they
/// are spelled here and nowhere else: what writes a statement and what reads
/// one cannot differ. All stand flat, but for [`START`](statement::START),
/// which is an object.
pub mod statement {
    /// The member that names the kind of the snapshot naming the record.
    pub const TYPE: &str = "type";
    /// The value of [`TYPE`] in every record a snapshot names
    /// (TREE-RECORD-1721).
    pub const TYPE_SNAPSHOT: &str = "snapshot";
    /// The member that names the act that made the record (TREE-RECORD-1724).
    pub const ACT: &str = "act";
    /// The [`ACT`] of a project's first import.
    pub const ACT_FIRST_IMPORT: &str = "first_import";
    /// The [`ACT`] of one commit of a history or a sync.
    pub const ACT_COMMIT: &str = "commit";
    /// The [`ACT`] of an import that takes paths the tree holds already, its
    /// lines matched by comparing the two texts.
    pub const ACT_REIMPORT: &str = "reimport";
    /// The [`ACT`] of an undo.
    pub const ACT_UNDO: &str = "undo";
    /// The [`ACT`] of any other write of an earlier state forward.
    pub const ACT_FORWARD_WRITE: &str = "forward_write";
    /// The [`ACT`] of the landing of a change made in skep, a revert's among
    /// them.
    pub const ACT_LANDING: &str = "landing";
    /// The [`ACT`] of an import that adds paths to a tree that stands.
    pub const ACT_IMPORT: &str = "import";
    /// The member that holds the full id of the git commit the state came
    /// from (TREE-RECORD-1324, TREE-RECORD-1735).
    pub const COMMIT: &str = "commit";
    /// The member that says where the tree's line of commits begins: an
    /// object of one member, [`START_HISTORY`] or [`START_STATE`]
    /// (TREE-RECORD-1737).
    pub const START: &str = "start";
    /// The member of [`START`] that holds the root commit of a history
    /// imported from its beginning.
    pub const START_HISTORY: &str = "history";
    /// The member of [`START`] that holds the commit imported as a state,
    /// with nothing before it.
    pub const START_STATE: &str = "state";
    /// The member that holds the full name of the ref the commit was named
    /// through, which a sync follows (TREE-RECORD-1736).
    pub const REF: &str = "ref";
    /// The member that says what was read, [`SOURCE_FOLDER`] or
    /// [`SOURCE_GIT`].
    pub const SOURCE: &str = "source";
    /// The [`SOURCE`] that is a folder as it stood.
    pub const SOURCE_FOLDER: &str = "folder";
    /// The [`SOURCE`] that is a git commit.
    pub const SOURCE_GIT: &str = "git";
    /// The member that holds a folder's own name (TREE-RECORD-1727).
    pub const FOLDER_NAME: &str = "folder_name";
    /// The member that holds the SHA-256 of a folder's path, in lowercase
    /// hexadecimal, and never the path (TREE-RECORD-1770, TREE-RECORD-1771).
    pub const FOLDER_PATH_SHA256: &str = "folder_path_sha256";
    /// The member that holds the address of the state the act was planned
    /// over; null at a first import.
    pub const BASE: &str = "base";
    /// The member that holds the SHA-256 of the statement of the record of the state at
    /// [`BASE`], over the bytes that the board stores, in lowercase hexadecimal
    /// (CHANGE-SETS-1492).
    pub const BASE_STATEMENT_SHA256: &str = "base_statement_sha256";
    /// The member that holds the number of a landing's form (CHANGE-SETS-1499), as do all
    /// that follow as far as [`BENEATH`].
    pub const SCHEMA: &str = "schema";
    /// The member that says whether the state at [`BASE`] was held to anything that the
    /// lander's machine knew.
    pub const BASE_HELD: &str = "base_held";
    /// The member that holds the digest of what the lander read of the seal.
    pub const READ: &str = "read";
    /// The member that holds the position as of which the lander looked.
    pub const READ_AT: &str = "read_at";
    /// The member that lists each path that the act changes.
    pub const FILES: &str = "files";
    /// The member that says what was run over the change.
    pub const RAN: &str = "ran";
    /// The [`RAN`] where nothing was.
    pub const RAN_NOTHING: &str = "nothing";
    /// The member of one of [`FILES`] that holds its path.
    pub const PATH: &str = "path";
    /// The member of one of [`FILES`] that says whether it may be run.
    pub const EXECUTABLE: &str = "executable";
    /// The member of one of [`FILES`] that holds the SHA-256 of its bytes.
    pub const SHA256: &str = "sha256";
    /// The member of one of [`FILES`] that says that no file stands there afterwards.
    pub const TAKEN_OUT: &str = "taken_out";
    /// The member of one of [`FILES`] that says how the text beneath was held.
    pub const BENEATH: &str = "beneath";
    /// The member that says whether the tree is published.
    pub const PUBLISHED: &str = "published";
    /// The member that lists the patterns given to leave files out, in order
    /// (TREE-RECORD-1071).
    pub const EXCLUDE: &str = "exclude";
    /// The member that lists the binaries taken a byte a value, but for one
    /// that is left out (TREE-RECORD-1726).
    pub const PER_BYTE: &str = "per_byte";
    /// The member that gives how many of a file's first bytes a NUL makes it
    /// a binary in (TREE-RECORD-1077).
    pub const BINARY_FIRST_BYTES: &str = "binary_first_bytes";
    /// The member that says whether a UTF-16 mark makes a file text
    /// (TREE-RECORD-1078).
    pub const UTF16_MARK_IS_TEXT: &str = "utf16_mark_is_text";
    /// The member that gives the most bytes of one file by which the state's
    /// files were left out (TREE-RECORD-1091).
    pub const PER_FILE_CAP: &str = "per_file_cap";
    /// The member that names what one value of a text holds.
    pub const DEFAULT_GRAIN: &str = "default_grain";
    /// The [`DEFAULT_GRAIN`] of a byte a value (TREE-RECORD-1076).
    pub const GRAIN_BYTE: &str = "byte";
    /// The member that says how a change to bytes that are not UTF-8 is taken.
    pub const NOT_UTF8_CHANGE: &str = "not_utf8_change";
    /// The [`NOT_UTF8_CHANGE`] of one change for all of them.
    pub const ONE_CHANGE: &str = "one_change";
    /// The member that says how a change to a UTF-16 text is taken.
    pub const UTF16_CHANGE: &str = "utf16_change";
    /// The [`UTF16_CHANGE`] by whole units.
    pub const WHOLE_UNITS: &str = "whole_units";
    /// The member that says which arms of the rule left anything out: a list of
    /// those of the five words below that did, in this order, with no number
    /// and no name (TREE-RECORD-1072, TREE-RECORD-1075).
    pub const LEFT_OUT: &str = "left_out";
    /// The word of [`LEFT_OUT`] for a path's form.
    pub const LEFT_OUT_PATH: &str = "path";
    /// The word of [`LEFT_OUT`] for an entry's kind.
    pub const LEFT_OUT_KIND: &str = "kind";
    /// The word of [`LEFT_OUT`] for the patterns of [`EXCLUDE`].
    pub const LEFT_OUT_EXCLUDE: &str = "exclude";
    /// The word of [`LEFT_OUT`] for the ignore files.
    pub const LEFT_OUT_IGNORE: &str = "ignore";
    /// The word of [`LEFT_OUT`] for the binaries past the cap for one file.
    pub const LEFT_OUT_BINARY: &str = "binary";
    /// The member that names the hash a repository's ids are by, `sha1` or
    /// `sha256` (TREE-RECORD-1735).
    pub const OBJECT_FORMAT: &str = "object_format";
    /// The member that holds the version of the git that was asked.
    pub const GIT_VERSION: &str = "git_version";
    /// The member that holds the most positions of an edition, as the board
    /// answered it (TREE-RECORD-1741).
    pub const POSITION_BUDGET: &str = "position_budget";
    /// The member that holds the most units of an edition.
    pub const UNIT_BUDGET: &str = "unit_budget";
    /// The member that says whether the record names authors.
    pub const AUTHORS_RECORDED: &str = "authors_recorded";
    /// The member that names the crate that wrote the record, its version and
    /// the commit it was built from, or that no commit holds what was built
    /// (TREE-RECORD-1726).
    pub const BY: &str = "by";
    /// What stands after a member's name where its value is not UTF-8, and is
    /// given in hexadecimal (TREE-RECORD-1733).
    pub const HEX: &str = "_hex";
}
