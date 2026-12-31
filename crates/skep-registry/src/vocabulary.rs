//! The vocabulary: every link type this build names in the commons.
//!
//! Each is spelled once, in one table: each row's path under the ghost
//! home document's type
//! subspace `1.1.0.1.0.1.0.3`, its name, its purpose in a line and the shape
//! of its endsets (commons-seeding §1 to §4; commons-map, the allocation
//! ledger, where the two disagree). The daemon writes one named section and
//! one `defines` link per row into the registry document `1.1.0.1.0.1` at
//! every open — every row on a fresh board, the missing ones on an upgraded
//! or interrupted one — and a client reads a type's name by the `defines`
//! link whose `to` is the type's address, so any board answers "what is
//! `3.13` called?" to a guest.
//!
//! **What the table holds.** Every address the build pins in code — the
//! credential kinds `3.1` to `3.3`, `replaces` `3.12`, the edition class
//! `3.14`, the journal designation `3.22`, endorse `3.42`, the registry's
//! rows `3.54` to `3.59` as `rows.rs` spells them, the rail record
//! `3.60`, the steward's classification `3.61`, the two media cell kinds
//! `3.88` and `3.89`, the grant `3.90` and the consumption marker `3.91` —
//! the file-metadata family's parent `3.27` with its sub-rows `3.27.1` to
//! `3.27.3` and mode's two values, the tree designation `3.28`, and the
//! tree-state family, a file tree's states — `3.31` its parent, written by
//! nothing, with `3.31.1` snapshot and `3.31.2` piece; the core set the
//! seeding plan curates (`3.5` to `3.21` with their subtypes, `3.30`, `3.40`
//! to `3.45`, `3.50` the meta-type) with `3.4` correction in the plan's own
//! slot; `3.46` reader-state, the social extension's first, a reader's own
//! state for a mailing, with sub-rows `3.46.1` and `3.46.3` to `3.46.5`;
//! `3.70` layout, the presentation tier's first; Nelson's literary
//! set `3.100` to `3.105` — title, author, counterpart, quote, jump with its
//! one subtype modal, certification — as Literary Machines 4/52 to 4/55
//! lists them (the owner, 2026-10-21); and the link-sets rows the commons
//! seeding round pinned (the owner, 2026-10-27) — `3.23` inline, the
//! emphasis family's parent, with its seven sub-types `3.23.1` to `3.23.7`,
//! `3.24` the held removal, `3.71` read-with beside layout, and `3.102.1`
//! the correspondence record, a subtype under counterpart; `3.25`
//! marks, the link a mark of a draft carries, which the client's text
//! calls write and read; and the code-link family, the links on code held
//! in a tree (commons-map decision 11 (a)) — `3.63` its parent, written by
//! nothing, with six kinds under it, `3.63.1` fixes, `3.63.2` concerns,
//! `3.63.3` tests, `3.63.4` explains, `3.63.5` guides and `3.63.6`
//! found-while, and beside them `3.63.8` judgment, a parent of its own with
//! `3.63.8.1` accepted, `3.63.8.2` declined and `3.63.8.3` asked; `3.64`
//! allow-line, the owner's line past the check for
//! secrets, which `allow_line.rs` spells; and the own-work family, where an
//! account's own private work on a file tree stands — `3.65` its parent,
//! written by nothing, with `3.65.1` stages-for and `3.65.2` works-on; the
//! links that lead from a change — `3.66` change-link their parent, with
//! `3.66.1` for-tree; and the links that lead from the record of a landing —
//! `3.67` landing-link their parent, with `3.67.1` sealed-for.
//!
//! **What it does not.** The reserved ordinals of `3.22` to `3.29` and
//! `3.46` to `3.49`
//! beyond the built ones, `3.46.2` (reserved for `flagged`), `3.51` to
//! `3.53` (the registry-machinery reserve, unallocated), `3.87` (reserved
//! for the proxy kind), the test-only `3.90.1`, what is left of the
//! tree-state family's range `3.31` to `3.39` past its three rows, and every
//! range the map marks unallocated — nothing is named at an ordinal nobody
//! allocated.
//! Nor at the two the map allocates with their pins held (commons-map
//! decision 11 (d), (h)): `3.26` run-of, a run's record, pinned once the
//! prototype has tried a run's document, and `3.63.7` uses, the code-link
//! family's seventh kind, pinned only if a tool stores its links. Nor at the
//! kinds of `3.66` and `3.67` that no code writes yet: the comment over those
//! rows names them, and each is numbered with the code that first writes it.
//!
//! **A row says nothing that may turn out false.** A board keeps a row as it
//! was first given (LINK-TYPES-1021), whatever build serves it later. So no
//! row of a judgment or of a landing's link says that the board refuses to take
//! it back: an older build that serves the same rows does not, and in a
//! private document no build does. The rows of these kinds say instead that
//! the type stands alone in the link's type slot, which is what the board
//! knows such a link by.
//!
//! **The endsets are said by role** (the commons map's standing rule "THE
//! ENDSETS, BY ROLE" — F5, the owner 2026-10-27; the `3.27` family's rule
//! generalized): `from` holds what a link brings of its own — its text or
//! atom, or the account or prefix that speaks; `to` holds what it is about.
//! A link with one side empties the slot it has no content for: a *mark* —
//! formatting, a designation, a lifted takedown, a policy link — has an
//! empty `from` and its matter in `to`; a *saying* with no subject — an
//! endpoint, a targetless binding — has an empty `to`. The claim `3.3`
//! stands as built (`from` the claimant, `to` empty), the rule's one named
//! exception. So the heading, the paragraph family, lang, the inline family
//! and the held removal each say "from: empty; to: …", as the `3.27`
//! family already did. A board seeded under an earlier wording keeps its
//! old section text: a reopen writes only the rows it lacks.
//!
//! **The names** are the seeding plan's words where the plan has one and the
//! code's doc-comment word where the code names a type the plan does not
//! (the credential kinds, `replaces`, the designations, the records, the
//! cell kinds, the marker); where the two differ the code's wins. A name is
//! one lowercase token — letters, digits and hyphens — so the first line of
//! a section is the name and nothing else, which is what a client shows.
//!
//! **The order** is path order, ascending in the tumbler order (T1). The daemon
//! writes the sections and the links in that order with one row taken
//! ahead of the rest: the meta-type `defines` `3.50`, so its own link, typed
//! by itself, stands before any link it types.
//!
//! **The addresses** are spelled through [`commons_type`], the one spelling of
//! the type subspace in this crate: a row is an element at positive
//! ordinals, T4-valid by construction, and the registry's rows are held
//! equal to [`crate::rows()`]'s by the unit suite beside this file.

use std::sync::LazyLock;

use skep_address::Address;

use crate::rows::commons_type;

/// One type the commons names: a row of [`vocabulary`].
///
/// It is the type's address, the path the address is spelled from, the
/// name a client shows, the purpose in one line and the shape of a link of
/// the type — the four things the daemon writes into the type's section
/// ([`Definition::section`]) and nothing more. The fields are public and
/// the type is `Clone` so a suite can read a row off the table and a
/// reader can carry one; every `&'static Definition` this crate hands out
/// is one of [`vocabulary`]'s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Definition {
    /// The type's address: the ghost home document's subspace-3 element at
    /// the row's ordinals.
    pub address: Address,
    /// The row's path under `1.1.0.1.0.1.0.3`: one ordinal for a type, the
    /// type's then the subtype's for a subtype (`[14, 2]` for `3.14.2`), and
    /// one more for a row under a subtype (`[54, 1, 1]` for `3.54.1.1`).
    pub ordinals: &'static [u32],
    /// The type's name: one lowercase token.
    pub name: &'static str,
    /// What a link of the type says, in one sentence.
    pub purpose: &'static str,
    /// The shape of a link of the type: what its `from` and `to` name.
    pub endsets: &'static str,
}

impl Definition {
    /// Returns the section the daemon writes for this type.
    ///
    /// It is four lines, each ended by a newline: the name alone on the
    /// first, the type's address on the second, the purpose on the third and
    /// the endset shape on the fourth. A client that retrieves the span a
    /// `defines` link's `from` covers reads the name off the first line;
    /// the daemon finds a section a crash or a refusal left unlinked by
    /// these exact bytes, which no two rows share (the address line is the
    /// row's own).
    pub fn section(&self) -> String {
        format!("{}\n{}\n{}\n{}\n", self.name, self.address, self.purpose, self.endsets)
    }
}

/// The table's spelling of one row — what [`vocabulary`] builds a
/// [`Definition`] from.
struct Spelling {
    ordinals: &'static [u32],
    name: &'static str,
    purpose: &'static str,
    endsets: &'static str,
}

/// What each end of an accepted or a declined judgment holds: the two rows'
/// endsets, one text, since the two are read and corrected alike
/// (CHANGE-SETS-1082).
///
/// The seal is named as CHANGE-SETS-1083 has it, the words that say why as
/// CHANGE-SETS-1084, and what the judgment corrects as CHANGE-SETS-1089. A judgment of a
/// flag names the comment that tells of it beside the seal, by the comment's own link.
const OF_A_SEAL_OR_AN_ISSUE: &str =
    "from: the words that say why, by the positions at which they stand; to: what is judged, and \
     beside it each earlier judgment of the same account that this one corrects, and, where it \
     is of a flag on a sealed change, the comment that tells of the flag, each by that link's \
     own address. What is judged is, of a sealed change, the version that is the seal, by that \
     version's own address and never by the edition's; of an issue, the issue's own document, by \
     its own address and never by a version's or by words in it.";

/// The rows, in path order.
const SPELLINGS: &[Spelling] = &[
    // ── the credential kinds (AUTH-7.1 horn B) ───────────────────────────
    Spelling {
        ordinals: &[1],
        name: "enroll",
        purpose: "An enrollment record: the keys enrolled for an account, deposited into a \
                  doc 1 — the account's own for a holder's act, its delegator's for the first \
                  seeding.",
        endsets: "from: the record's positions in the home's own space; to: the subject account.",
    },
    Spelling {
        ordinals: &[2],
        name: "retire",
        purpose: "A retirement record: the keys retired from an account, deposited into the \
                  account's own doc 1 and no other.",
        endsets: "from: the record's positions in the home's own space; to: the subject account.",
    },
    Spelling {
        ordinals: &[3],
        name: "claim",
        purpose: "The board's claim: the first top-level account with a key set claims the \
                  board, once and permanently.",
        endsets: "from: the claiming account; to: empty.",
    },
    // ── the core set (commons-seeding §3); 3.4 the plan's own slot for correction ──
    Spelling {
        ordinals: &[4],
        name: "correction",
        purpose: "A correction, supplied by anyone to anything, saving a whole new alternative version (LM 4/53).",
        endsets: "from: the correction's text; to: the passage corrected.",
    },
    Spelling {
        ordinals: &[5],
        name: "comment",
        purpose: "A comment on a passage.",
        endsets: "from: the comment's text; to: the passage commented on.",
    },
    Spelling {
        ordinals: &[5, 1],
        name: "question",
        purpose: "A comment that asks a question of a passage.",
        endsets: "from: the question's text; to: the passage asked about.",
    },
    Spelling {
        ordinals: &[5, 2],
        name: "answer",
        purpose: "A comment that answers a question.",
        endsets: "from: the answer's text; to: the question answered.",
    },
    Spelling {
        ordinals: &[5, 3],
        name: "suggestion",
        purpose: "A comment that suggests a change to a passage.",
        endsets: "from: the suggestion's text; to: the passage it would change.",
    },
    Spelling {
        ordinals: &[5, 4],
        name: "note",
        purpose: "A comment that notes something about a passage.",
        endsets: "from: the note's text; to: the passage noted.",
    },
    Spelling {
        ordinals: &[5, 5],
        name: "criticism",
        purpose: "A comment that criticizes a passage.",
        endsets: "from: the criticism's text; to: the passage criticized.",
    },
    Spelling {
        ordinals: &[5, 6],
        name: "support",
        purpose: "A comment that supports a passage.",
        endsets: "from: the supporting text; to: the passage supported.",
    },
    Spelling {
        ordinals: &[5, 7],
        name: "clarification",
        purpose: "A comment that clarifies a passage.",
        endsets: "from: the clarifying text; to: the passage clarified.",
    },
    Spelling {
        ordinals: &[5, 8],
        name: "analysis",
        purpose: "A comment that analyzes a passage.",
        endsets: "from: the analysis; to: the passage analyzed.",
    },
    Spelling {
        ordinals: &[5, 9],
        name: "review",
        purpose: "A comment that reviews a passage or a document.",
        endsets: "from: the review's text; to: the passage or document reviewed.",
    },
    Spelling {
        ordinals: &[5, 10],
        name: "rebuttal",
        purpose: "A comment that rebuts a passage.",
        endsets: "from: the rebuttal's text; to: the passage rebutted.",
    },
    Spelling {
        ordinals: &[6],
        name: "footnote",
        purpose: "A footnote: a note set apart from the passage it annotates.",
        endsets: "from: the note's text; to: the passage annotated.",
    },
    Spelling {
        ordinals: &[6, 1],
        name: "end",
        purpose: "A footnote placed at the end of the text.",
        endsets: "from: the note's text; to: the passage annotated.",
    },
    Spelling {
        ordinals: &[6, 2],
        name: "margin",
        purpose: "A footnote placed in the margin beside its passage.",
        endsets: "from: the note's text; to: the passage annotated.",
    },
    Spelling {
        ordinals: &[6, 3],
        name: "popup",
        purpose: "A footnote shown on demand, over its passage.",
        endsets: "from: the note's text; to: the passage annotated.",
    },
    Spelling {
        ordinals: &[7],
        name: "memo",
        purpose: "A memo about a passage or a document.",
        endsets: "from: the memo's text; to: what the memo is about.",
    },
    Spelling {
        ordinals: &[8],
        name: "translation",
        purpose: "A translation of a passage into another language.",
        endsets: "from: the translated text; to: the original.",
    },
    Spelling {
        ordinals: &[9],
        name: "alternative",
        purpose: "An alternative to a passage: another text that stands in its place.",
        endsets: "from: the alternative text; to: the passage it stands in for.",
    },
    Spelling {
        ordinals: &[9, 1],
        name: "draft",
        purpose: "An alternative that is a draft of the passage.",
        endsets: "from: the draft's text; to: the passage drafted.",
    },
    Spelling {
        ordinals: &[9, 2],
        name: "revision",
        purpose: "An alternative that revises the passage.",
        endsets: "from: the revised text; to: the passage revised.",
    },
    Spelling {
        ordinals: &[9, 3],
        name: "branch",
        purpose: "An alternative that branches from the passage.",
        endsets: "from: the branch's text; to: the passage branched from.",
    },
    Spelling {
        ordinals: &[10],
        name: "expansion",
        purpose: "An expansion of a passage: more where the passage says less.",
        endsets: "from: the expanded text; to: the passage expanded.",
    },
    Spelling {
        ordinals: &[10, 1],
        name: "detail",
        purpose: "An expansion that gives the passage's detail.",
        endsets: "from: the detail's text; to: the passage detailed.",
    },
    Spelling {
        ordinals: &[10, 2],
        name: "definition",
        purpose: "An expansion that defines a term the passage uses.",
        endsets: "from: the definition's text; to: the term defined.",
    },
    Spelling {
        ordinals: &[10, 3],
        name: "full",
        purpose: "An expansion that gives the passage in full.",
        endsets: "from: the full text; to: the passage it fills out.",
    },
    Spelling {
        ordinals: &[10, 4],
        name: "zoom",
        purpose: "An expansion that zooms into a part of the passage.",
        endsets: "from: the zoomed text; to: the part zoomed into.",
    },
    Spelling {
        ordinals: &[11],
        name: "threading",
        purpose: "A thread: the next item of a trail through the docuverse.",
        endsets: "from: the next item; to: the item before it.",
    },
    Spelling {
        ordinals: &[12],
        name: "replaces",
        purpose: "The authority successor: a record replaces the state it names, minted \
                  beside the record in one transaction.",
        endsets: "from: the replacing record; to: the address of the state it replaces.",
    },
    Spelling {
        ordinals: &[13],
        name: "citation",
        purpose: "A citation: a passage cites another.",
        endsets: "from: the citing passage; to: the passage cited.",
    },
    Spelling {
        ordinals: &[14],
        name: "edition",
        purpose: "An edition relation: a document is an edition of another, read by the \
                  audit-view edition-claim lookup with its subtypes.",
        endsets: "from: the edition; to: the document, or a version of it, that it is an \
                  edition of.",
    },
    Spelling {
        ordinals: &[14, 1],
        name: "abridged",
        purpose: "An edition that abridges its original.",
        endsets: "from: the abridged edition; to: the document abridged.",
    },
    Spelling {
        ordinals: &[14, 2],
        name: "expanded",
        purpose: "An edition that expands its original.",
        endsets: "from: the expanded edition; to: the document expanded.",
    },
    Spelling {
        ordinals: &[14, 3],
        name: "translated",
        purpose: "An edition that translates its original.",
        endsets: "from: the translated edition; to: the document translated.",
    },
    Spelling {
        ordinals: &[14, 4],
        name: "revised",
        purpose: "An edition that revises its original.",
        endsets: "from: the revised edition; to: the document revised.",
    },
    Spelling {
        ordinals: &[14, 5],
        name: "annotated",
        purpose: "An edition that annotates its original.",
        endsets: "from: the annotated edition; to: the document annotated.",
    },
    Spelling {
        ordinals: &[15],
        name: "mail",
        purpose: "Mail: a message addressed to an account's mailbox.",
        endsets: "from: the message's text; to: the recipient's mailbox, and for a reply the \
                  letter, or the passage of it, answered.",
    },
    Spelling {
        ordinals: &[15, 1],
        name: "urgent",
        purpose: "Mail marked urgent.",
        endsets: "from: the message's text; to: the recipient's mailbox.",
    },
    Spelling {
        ordinals: &[15, 2],
        name: "invitation",
        purpose: "Mail that invites its recipient.",
        endsets: "from: the invitation's text; to: the recipient's mailbox.",
    },
    Spelling {
        ordinals: &[15, 3],
        name: "request",
        purpose: "Mail that asks something of its recipient.",
        endsets: "from: the request's text; to: the recipient's mailbox.",
    },
    Spelling {
        ordinals: &[15, 4],
        name: "broadcast",
        purpose: "Mail addressed to many mailboxes at once.",
        endsets: "from: the message's text; to: the recipients' mailboxes.",
    },
    Spelling {
        ordinals: &[16],
        name: "mention",
        purpose: "A mention of an account or a document in a passage.",
        endsets: "from: the mentioning passage; to: the account or document mentioned.",
    },
    Spelling {
        ordinals: &[17],
        name: "dedication",
        purpose: "A dedication of a work to an account.",
        endsets: "from: the dedicated work; to: the account it is dedicated to.",
    },
    Spelling {
        ordinals: &[18],
        name: "assignment",
        purpose: "An assignment of material to an account.",
        endsets: "from: the material assigned; to: the assignee account.",
    },
    Spelling {
        ordinals: &[18, 1],
        name: "review",
        purpose: "An assignment to review the material.",
        endsets: "from: the material to review; to: the reviewer's account.",
    },
    Spelling {
        ordinals: &[18, 2],
        name: "task",
        purpose: "An assignment of a task.",
        endsets: "from: the task's material; to: the account assigned.",
    },
    Spelling {
        ordinals: &[18, 3],
        name: "approval",
        purpose: "An assignment to approve the material.",
        endsets: "from: the material to approve; to: the approver's account.",
    },
    Spelling {
        ordinals: &[19],
        name: "acknowledgment",
        purpose: "An acknowledgment of an account's part in a work.",
        endsets: "from: the acknowledging passage; to: the account acknowledged.",
    },
    Spelling {
        ordinals: &[20],
        name: "heading",
        purpose: "A heading over a passage; its level rides as a parameter span.",
        endsets: "from: empty; to: the heading's text; its level a parameter span in the type slot.",
    },
    Spelling {
        ordinals: &[21],
        name: "paragraph",
        purpose: "A paragraph: a run of text classed as one unit.",
        endsets: "from: empty; to: the paragraph's text.",
    },
    Spelling {
        ordinals: &[21, 1],
        name: "numbered",
        purpose: "A numbered paragraph.",
        endsets: "from: empty; to: the paragraph's text.",
    },
    Spelling {
        ordinals: &[21, 2],
        name: "blockquote",
        purpose: "A paragraph quoted as a block.",
        endsets: "from: empty; to: the quoted text.",
    },
    Spelling {
        ordinals: &[21, 3],
        name: "code",
        purpose: "A paragraph of code, set as written.",
        endsets: "from: empty; to: the code's text.",
    },
    Spelling {
        ordinals: &[21, 4],
        name: "list",
        purpose: "A paragraph that is a list.",
        endsets: "from: empty; to: the list's text.",
    },
    Spelling {
        ordinals: &[21, 5],
        name: "note",
        purpose: "A paragraph set apart as a note.",
        endsets: "from: empty; to: the note's text.",
    },
    Spelling {
        ordinals: &[21, 6],
        name: "definition",
        purpose: "A paragraph that defines a term.",
        endsets: "from: empty; to: the definition's text.",
    },
    Spelling {
        ordinals: &[21, 7],
        name: "example",
        purpose: "A paragraph that gives an example.",
        endsets: "from: empty; to: the example's text.",
    },
    Spelling {
        ordinals: &[21, 8],
        name: "warning",
        purpose: "A paragraph set apart as a warning.",
        endsets: "from: empty; to: the warning's text.",
    },
    // ── the structural extension (3.22–3.29): the built ones — the marks
    //    among them say their endsets by role (the module doc's rule) ──────
    Spelling {
        ordinals: &[22],
        name: "journal-designation",
        purpose: "The journal designation: a typed self-link marking a document as a role's \
                  journal, the consumption journal first.",
        endsets: "from: the journal itself; to: the journal itself; homed in the journal.",
    },
    // The emphasis family (the link-sets rows, pinned 2026-10-27): the
    // catalog's `2.22 inline` restored at a new number, its seven styles the
    // sub-types — the third ruled exception to the parameters rule.
    Spelling {
        ordinals: &[23],
        name: "inline",
        purpose: "The emphasis family's parent: the catalog's inline text styles restored at a \
                  new number, each a style under this one; a link typed at the parent itself is \
                  written by nothing.",
        endsets: "from: empty; to: the span styled.",
    },
    Spelling {
        ordinals: &[23, 1],
        name: "emphasis",
        purpose: "Emphasis (italic): a one-sided mark on the span it styles.",
        endsets: "from: empty; to: the span styled.",
    },
    Spelling {
        ordinals: &[23, 2],
        name: "strong",
        purpose: "Strong (bold): the chord's type, a one-sided mark on the span it styles.",
        endsets: "from: empty; to: the span styled.",
    },
    Spelling {
        ordinals: &[23, 3],
        name: "code",
        purpose: "Inline code: a one-sided mark on the span it styles.",
        endsets: "from: empty; to: the span styled.",
    },
    Spelling {
        ordinals: &[23, 4],
        name: "mark",
        purpose: "Highlighted text: in the family and off the formatting line, offered in its \
                  set's own row.",
        endsets: "from: empty; to: the span styled.",
    },
    Spelling {
        ordinals: &[23, 5],
        name: "strikethrough",
        purpose: "Deleted or struck text: a one-sided mark on the span it styles.",
        endsets: "from: empty; to: the span styled.",
    },
    Spelling {
        ordinals: &[23, 6],
        name: "subscript",
        purpose: "Subscript: a one-sided mark on the span it styles.",
        endsets: "from: empty; to: the span styled.",
    },
    Spelling {
        ordinals: &[23, 7],
        name: "superscript",
        purpose: "Superscript: a one-sided mark on the span it styles.",
        endsets: "from: empty; to: the span styled.",
    },
    Spelling {
        ordinals: &[24],
        name: "held-removal",
        purpose: "The held removal: a published mark taken off in a draft, written at the chord \
                  and retracted at the next publication of its words, its own retraction the \
                  chord's undo; no picker lists it.",
        endsets: "from: empty; to: the published mark, by address.",
    },
    Spelling {
        ordinals: &[25],
        name: "marks",
        purpose: "A mark: a private copy holding a draft's whole content by identity, kept to \
                  diff against later; the link says what the copy is and which draft it marks.",
        endsets: "from: the mark's whole content; to: the draft; homed in the mark.",
    },
    Spelling {
        ordinals: &[27],
        name: "file-metadata",
        purpose: "The file-metadata family's parent: a tree's statements about a document — \
                  its path, its mode, a symlink — each a kind under this one, homed in the \
                  tree; a link typed at the parent itself is written by nothing.",
        endsets: "from: the name's text (text of the tree's record in a file tree, text of the \
                  tree's own document in any other tree), or empty for a bare fact; to: the \
                  document the statement is about.",
    },
    Spelling {
        ordinals: &[27, 1],
        name: "path",
        purpose: "A tree's statement of a document's path.",
        endsets: "from: the path's text (text of the tree's record in a file tree, text of the \
                  tree's own document in any other tree); to: the document.",
    },
    Spelling {
        ordinals: &[27, 2],
        name: "mode",
        purpose: "A tree's statement of a document's mode, the parent of its two values; a link typed at the parent itself is written by nothing.",
        endsets: "from: empty; to: the document.",
    },
    Spelling {
        ordinals: &[27, 2, 1],
        name: "executable",
        purpose: "The mode executable (git 100755).",
        endsets: "from: empty; to: the document.",
    },
    Spelling {
        ordinals: &[27, 2, 2],
        name: "regular",
        purpose: "The mode regular (git 100644): it undoes executable in a tree that is no file \
                  tree; a file tree writes none, its state naming the executable link or not.",
        endsets: "from: empty; to: the document.",
    },
    Spelling {
        ordinals: &[27, 3],
        name: "symlink",
        purpose: "A tree's statement that a path is a symlink to a target, both texts text of \
                  the tree's record in a file tree and text of the tree's own document in any \
                  other tree.",
        endsets: "from: the symlink's own path text; to: its target's text.",
    },
    Spelling {
        ordinals: &[28],
        name: "tree-designation",
        purpose: "The tree designation: an account's doc 1 names a file tree's home, the \
                  document that holds the tree's snapshots and its names; for file trees alone.",
        endsets: "from: the account's doc 1; to: the tree.",
    },
    // ── lang (3.30) ──────────────────────────────────────────────────────
    Spelling {
        ordinals: &[30],
        name: "lang",
        purpose: "The language of a passage; the language code rides as a parameter span.",
        endsets: "from: empty; to: the passage.",
    },
    // ── a file tree's states (3.31–3.39) ─────────────────────────────────
    Spelling {
        ordinals: &[31],
        name: "tree-state",
        purpose: "The tree-state family's parent: a file tree's states — a snapshot, and a \
                  piece of one — each a kind under this one, homed in the tree; a link typed \
                  at the parent itself is written by nothing.",
        endsets: "from and to: as the rows under it say.",
    },
    Spelling {
        ordinals: &[31, 1],
        name: "snapshot",
        purpose: "A snapshot: one state of a file tree, homed in the tree.",
        endsets: "from: the words of the record that made the state, or empty where there is \
                  none; to: what the state holds, each by address: a file's version, or in a \
                  private tree its document, a name link of the tree, a piece.",
    },
    Spelling {
        ordinals: &[31, 2],
        name: "piece",
        purpose: "A piece: a part of a file tree's state, a folder's share of it, homed in the \
                  tree.",
        endsets: "from: empty; to: what a snapshot's may name, each by address: a file's \
                  version, or in a private tree its document, a name link of the tree, a piece.",
    },
    // ── the social set (3.40–3.45) ───────────────────────────────────────
    Spelling {
        ordinals: &[40],
        name: "follow",
        purpose: "An account follows another.",
        endsets: "from: the following account; to: the account followed.",
    },
    Spelling {
        ordinals: &[41],
        name: "block",
        purpose: "An account blocks another.",
        endsets: "from: the blocking account; to: the account blocked.",
    },
    Spelling {
        ordinals: &[42],
        name: "endorse",
        purpose: "An endorsement of an account by another; the succession pair's \
                  endorsement half.",
        endsets: "from: the endorsing account; to: the account endorsed.",
    },
    Spelling {
        ordinals: &[42, 1],
        name: "expertise",
        purpose: "An endorsement of an account's expertise.",
        endsets: "from: the endorsing account; to: the account endorsed.",
    },
    Spelling {
        ordinals: &[42, 2],
        name: "trust",
        purpose: "An endorsement of trust in an account.",
        endsets: "from: the endorsing account; to: the account endorsed.",
    },
    Spelling {
        ordinals: &[42, 3],
        name: "collaboration",
        purpose: "An endorsement of an account as a collaborator.",
        endsets: "from: the endorsing account; to: the account endorsed.",
    },
    Spelling {
        ordinals: &[43],
        name: "like",
        purpose: "An account likes a passage.",
        endsets: "from: the account; to: the passage liked.",
    },
    Spelling {
        ordinals: &[44],
        name: "bookmark",
        purpose: "An account bookmarks a passage.",
        endsets: "from: the account; to: the passage bookmarked.",
    },
    Spelling {
        ordinals: &[44, 1],
        name: "reading-list",
        purpose: "A bookmark on an account's reading list.",
        endsets: "from: the account; to: the passage to read.",
    },
    Spelling {
        ordinals: &[44, 2],
        name: "reference",
        purpose: "A bookmark kept for reference.",
        endsets: "from: the account; to: the passage referred to.",
    },
    Spelling {
        ordinals: &[45],
        name: "tag",
        purpose: "An account tags a passage; the tag's word rides as a parameter span.",
        endsets: "from: the account; to: the passage tagged.",
    },
    // ── the social extension (3.46–3.49): the reader-state family; 3.46.2
    //    is kept for `flagged` and holds no row ───────────────────────────
    Spelling {
        ordinals: &[46],
        name: "reader-state",
        purpose: "A reader's own state for a mailing they received.",
        endsets: "from: the account recording it; to: the mail link.",
    },
    Spelling {
        ordinals: &[46, 1],
        name: "seen",
        purpose: "A mailing its reader has seen.",
        endsets: "from: the account recording it; to: the mail link.",
    },
    Spelling {
        ordinals: &[46, 3],
        name: "acknowledged",
        purpose: "A mailing its reader acknowledges receiving.",
        endsets: "from: the account recording it; to: the mail link.",
    },
    Spelling {
        ordinals: &[46, 4],
        name: "important",
        purpose: "A mailing its reader holds important.",
        endsets: "from: the account recording it; to: the mail link.",
    },
    Spelling {
        ordinals: &[46, 5],
        name: "spam",
        purpose: "A mailing its reader judges to be spam.",
        endsets: "from: the account recording it; to: the mail link.",
    },
    // ── the meta-type (3.50) ─────────────────────────────────────────────
    Spelling {
        ordinals: &[50],
        name: "defines",
        purpose: "The meta-type: a section of this registry defines a link type. The first \
                  type seeded, and the type of its own definition.",
        endsets: "from: the type's section in this document; to: the type's address.",
    },
    // ── the registry's rows (REG-1.14, REG-1.15), as rows.rs spells them; the
    //    registration family's names, purposes and endsets are commons-map's,
    //    word for word (REG RES-272) ─────────────────────────────────────────
    Spelling {
        ordinals: &[54],
        name: "registration",
        purpose: "The records of a board's request to join a registry; read through the rows \
                  under it; no deposit rides the kind itself.",
        endsets: "from and to: as the rows under it say.",
    },
    Spelling {
        ordinals: &[54, 1],
        name: "request",
        purpose: "A board's request to join; read through its kinds below; no deposit rides \
                  this row itself.",
        endsets: "from and to: as the rows under it say.",
    },
    Spelling {
        ordinals: &[54, 1, 1],
        name: "fresh",
        purpose: "A request from an org with no board yet: it asks for its account and its \
                  board.",
        endsets: "from: the record's atom; to: the account that writes this board's bindings.",
    },
    Spelling {
        ordinals: &[54, 1, 2],
        name: "board-carries-on",
        purpose: "A request from an org that keeps its own board: it asks for its account \
                  alone.",
        endsets: "from: the record's atom; to: the account that writes this board's bindings.",
    },
    Spelling {
        ordinals: &[54, 2],
        name: "reply",
        purpose: "The registry's answer to a request; read through its answers below; no \
                  deposit rides this row itself.",
        endsets: "from and to: as the rows under it say.",
    },
    Spelling {
        ordinals: &[54, 2, 1],
        name: "approved",
        purpose: "The request is approved: the new account's address and number.",
        endsets: "from: the record's atom; to: the request answered.",
    },
    Spelling {
        ordinals: &[54, 2, 2],
        name: "refused",
        purpose: "The request is refused for a fault in it, never a judgment of the person.",
        endsets: "from: the record's atom; to: the request answered.",
    },
    Spelling {
        ordinals: &[54, 2, 3],
        name: "denied",
        purpose: "An officer denies the request, citing a clause of the door's policy.",
        endsets: "from: the record's atom; to: the request answered.",
    },
    Spelling {
        ordinals: &[54, 3],
        name: "vouch",
        purpose: "One account speaking for an applicant.",
        endsets: "from: the record's atom; to: the account that writes this board's bindings.",
    },
    Spelling {
        ordinals: &[54, 4],
        name: "approval",
        purpose: "Ties the account a registrar made to the request it answers; a link alone.",
        endsets: "from: the genesis the approval wrote; to: the request answered.",
    },
    Spelling {
        ordinals: &[55],
        name: "binding",
        purpose: "The binding — the registration record: a registrar binds a prefix to a \
                  node account by a signed deposit into its own doc 1.",
        endsets: "from: the record's atom; to: the account bound, or empty for a targetless \
                  binding.",
    },
    Spelling {
        ordinals: &[56],
        name: "endpoint",
        purpose: "The endpoint: an org's origins, deposited signed into its node account's \
                  doc 1.",
        endsets: "from: the record's atom; to: empty.",
    },
    Spelling {
        ordinals: &[57],
        name: "takedown-record",
        purpose: "The takedown record's kind: the operator's serving-layer instrument, which \
                  reads two ways, each a row under this one; no deposit rides the kind itself.",
        endsets: "from and to: as the two rows under it state.",
    },
    Spelling {
        ordinals: &[57, 1],
        name: "takedown",
        purpose: "The takedown record's own base reading: the instrument itself.",
        endsets: "from: the record's atom; to: as the registry's rules state.",
    },
    Spelling {
        ordinals: &[57, 2],
        name: "lifted",
        purpose: "Lifted: the takedown record's reversal, a link alone.",
        endsets: "from: empty; to: the takedown record lifted.",
    },
    Spelling {
        ordinals: &[58],
        name: "policy-link",
        purpose: "The policy link's kind: the link naming an org's published policy document, \
                  and the records that ride under it, five readings each a row under this \
                  one; no deposit rides the kind itself.",
        endsets: "from and to: as the five rows under it state.",
    },
    Spelling {
        ordinals: &[58, 1],
        name: "policy",
        purpose: "The policy link's own reading: the link itself, naming the published policy \
                  document, a link alone.",
        endsets: "from: empty; to: the policy document.",
    },
    Spelling {
        ordinals: &[58, 2],
        name: "disavowal",
        purpose: "The disavowal, the one type of it: an author's in their own doc 1, or an \
                  officer's at the policy home.",
        endsets: "from: the record's atom; to: as the registry's rules state.",
    },
    Spelling {
        ordinals: &[58, 3],
        name: "expulsion-ground",
        purpose: "An expulsion's ground record.",
        endsets: "from: the record's atom; to: as the registry's rules state.",
    },
    Spelling {
        ordinals: &[58, 4],
        name: "succession-ground",
        purpose: "A succession's ground record.",
        endsets: "from: the record's atom; to: as the registry's rules state.",
    },
    Spelling {
        ordinals: &[58, 5],
        name: "succession-policy",
        purpose: "The org-chosen succession policy.",
        endsets: "from: the record's atom; to: as the registry's rules state.",
    },
    Spelling {
        ordinals: &[59],
        name: "successor-of",
        purpose: "The succession claim at the fork's seat: an account's seat passes to its \
                  successor, a link alone.",
        endsets: "from: the account whose seat passes; to: the account that succeeds it.",
    },
    // ── the agentic tier (3.60–3.69): the built ones — 3.63.7 is kept for
    //    `uses` and holds no row, and nothing stands at 3.62, 3.68, 3.69 ──
    Spelling {
        ordinals: &[60],
        name: "rail-record",
        purpose: "The rail record: the hirer's signed record naming a brief and the publish \
                  reach it grants an agent under it.",
        endsets: "from: the agent's account; to: the brief.",
    },
    Spelling {
        ordinals: &[61],
        name: "steward-classification",
        purpose: "The steward's classification: its decision about a document it serves, \
                  homed in its own published doc 1 and reversible by supersession.",
        endsets: "from: the classification's record; to: the document classified.",
    },
    // The code-link family (commons-map decision 11 (a)): the links on code
    // held in a tree, a parent written by nothing and six kinds under it in
    // the prototype's order.
    Spelling {
        ordinals: &[63],
        name: "code-link",
        purpose: "The code-link family's parent: links on code held in a tree — what an issue \
                  concerns and where it was found, what a change fixes, what a test checks, \
                  what a text explains, what guidance governs, what code uses — each a kind \
                  under this one; a link typed at the parent itself is written by nothing.",
        endsets: "from and to: as the rows under it say.",
    },
    Spelling {
        ordinals: &[63, 1],
        name: "fixes",
        purpose: "A change fixes an issue: the issue is closed while such a link to it stands.",
        endsets: "from: the link's own words (why, who) and the changed text; to: the issue.",
    },
    Spelling {
        ordinals: &[63, 2],
        name: "concerns",
        purpose: "An issue is about this code; one to a tree makes its document an issue of \
                  that tree.",
        endsets: "from: the issue's words (why, who), or its title in the one to the tree; to: \
                  the code, or the tree.",
    },
    Spelling {
        ordinals: &[63, 3],
        name: "tests",
        purpose: "A test checks this code.",
        endsets: "from: the link's own words (why, who) and the test; to: the code it checks.",
    },
    Spelling {
        ordinals: &[63, 4],
        name: "explains",
        purpose: "A text explains this code.",
        endsets: "from: the link's own words (why, who) and the text; to: the code it explains.",
    },
    Spelling {
        ordinals: &[63, 5],
        name: "guides",
        purpose: "Guidance governs a part of a tree: some lines, a file, a folder, the whole tree.",
        endsets: "from: the link's own words (why, who) and the guidance; to: what it governs.",
    },
    Spelling {
        ordinals: &[63, 6],
        name: "found-while",
        purpose: "An issue was found while this work was being done.",
        endsets: "from: the issue's words (what was being done, who); to: the work, or the tree.",
    },
    // A judgment (CHANGE-SETS-1081, CHANGE-SETS-1082): one type for a sealed
    // change and for an issue, its three values kinds beneath it
    // (LINK-TYPES-1300). A row says what the writer says, and never that it
    // counts or what it does.
    Spelling {
        ordinals: &[63, 8],
        name: "judgment",
        purpose: "The judgments' parent: what an account says of a sealed change or of an issue, \
                  and why — that it accepts it, that it declines it or, of a sealed change \
                  alone, that it asks for another seal — each a kind under this one; a judgment \
                  is typed at its kind, never at this parent.",
        endsets: "from and to: as the rows under it say.",
    },
    Spelling {
        ordinals: &[63, 8, 1],
        name: "accepted",
        purpose: "An account says that it accepts a sealed change, or an issue; this type stands \
                  alone in the link's type slot, and beside another it makes no judgment.",
        endsets: OF_A_SEAL_OR_AN_ISSUE,
    },
    Spelling {
        ordinals: &[63, 8, 2],
        name: "declined",
        purpose: "An account says that it declines a sealed change, or an issue; this type stands \
                  alone in the link's type slot, and beside another it makes no judgment.",
        endsets: OF_A_SEAL_OR_AN_ISSUE,
    },
    Spelling {
        ordinals: &[63, 8, 3],
        name: "asked",
        purpose: "An account asks for another seal of a sealed change, never of an issue; this \
                  type stands alone in the link's type slot, and beside another it makes no \
                  judgment.",
        endsets: "from: the words that say why, and what to alter, by the positions at which they \
                  stand; to: the version that is the seal judged, by that version's own address \
                  and never by the edition's, and beside it each earlier judgment of the same \
                  account that this one corrects, and, where it is of a flag on that change, \
                  the comment that tells of the flag, each by that link's own address.",
    },
    Spelling {
        ordinals: &[64],
        name: "allow-line",
        purpose: "The owner's line past the check for secrets: an account's owner lets one exact \
                  value be published, named by a keyed fingerprint and never spelled.",
        endsets: "from: the record's atom, in the account's first document; to: empty.",
    },
    // The own-work family: where an account's own work on a file tree stands,
    // as links in a private draft of its own.
    Spelling {
        ordinals: &[65],
        name: "own-work",
        purpose: "The own-work family's parent: where an account's own private work on a file \
                  tree stands — the draft it stages words in, and each change it began — each a \
                  kind under this one; a link typed at the parent itself is written by nothing.",
        endsets: "from and to: as the rows under it say.",
    },
    Spelling {
        ordinals: &[65, 1],
        name: "stages-for",
        purpose: "The private draft in which an account stages words for a file tree, homed in \
                  that draft.",
        endsets: "from: the draft, by its own address; to: the tree, by its own address.",
    },
    Spelling {
        ordinals: &[65, 2],
        name: "works-on",
        purpose: "A change of a file tree, by the private document that says what belongs to it, \
                  whatever became of the change; homed in the draft in which its maker stages \
                  words for that tree.",
        endsets: "from: the change's document, by its own address; to: the tree, by its own \
                  address.",
    },
    // The links that lead from a change (CHANGE-SETS-1185, CHANGE-SETS-1188).
    // Two kinds have no number yet, and get one with the code that first
    // writes them: `for-issue`, to an issue that the change is for, and
    // `waits-for`, to another change that it waits for.
    Spelling {
        ordinals: &[66],
        name: "change-link",
        purpose: "The change links' parent: the links that lead from a change to its project, to \
                  an issue that it is for and to another change that it waits for, these three \
                  alone, each a kind under this one; a link is typed at its kind, never at this \
                  parent.",
        endsets: "from and to: as the rows under it say.",
    },
    Spelling {
        ordinals: &[66, 1],
        name: "for-tree",
        purpose: "A change is found from its project by this link; what the change is for is read \
                  from the change itself, and never from this link.",
        endsets: "from: the change's edition, the document whose versions are its seals; to: the \
                  project, a file tree; each by its document's own address, and never by a \
                  version's or by words in it.",
    },
    // The links that lead from the record of a landing, of a change sent back
    // or of a commit that leaves a landed change out (CODE-ORGANIZATION-1207,
    // CODE-ORGANIZATION-1208). Four kinds have no number yet, and get one with
    // the code that first writes them: from a landing's record, to a landing
    // or a commit that it takes back, which leads from a commit's record too,
    // and to a link that it ends; from the record of a change sent back, to
    // what was sealed, and to a judgment that the record goes by.
    Spelling {
        ordinals: &[67],
        name: "landing-link",
        purpose: "The landing links' parent: the links that lead from the record of a landing, of \
                  a change sent back or of a commit that leaves a landed change out, each a kind \
                  under this one that says what the record was made for or goes by, and never \
                  that it was done; a link is typed at its kind, never at this parent.",
        endsets: "from and to: as the rows under it say.",
    },
    Spelling {
        ordinals: &[67, 1],
        name: "sealed-for",
        purpose: "The record of a landing names what was sealed for this landing, and never says \
                  by this link that it landed; this type stands alone in the link's type slot, \
                  and beside another it makes no landing's link.",
        endsets: "from: the first position of the landing's record, and any words in that record \
                  that say why it was made, by the positions at which they stand; to: the \
                  version that was sealed, by that version's own address and never by the \
                  edition's.",
    },
    // ── the presentation tier (3.70–3.79): layout (LM 4/54) ─────────────
    Spelling {
        ordinals: &[70],
        name: "layout",
        purpose: "Layout, typography and epigraphy instructions for showing a text — recommendations a reader may ignore (LM 4/54).",
        endsets: "from: the instructions; to: the content they are for.",
    },
    Spelling {
        ordinals: &[71],
        name: "read-with",
        purpose: "Read this document with that set: a reader's instruction, nothing the daemon \
                  checks, one per document and set — from the document to the set, against \
                  the tier's stylesheet-to-content direction.",
        endsets: "from: the document's bare address; to: the set's address.",
    },
    // ── the media range (3.80–3.89): the two cell kinds ──────────────────
    Spelling {
        ordinals: &[88],
        name: "blind-cell",
        purpose: "The blind cell's kind: the type member of a cell standing for a document \
                  whose bytes the board does not hold, a commitment in their place.",
        endsets: "none: a cell's type member, not a link's type.",
    },
    Spelling {
        ordinals: &[89],
        name: "picture-cell",
        purpose: "The picture cell's kind: the type member of a reference cell naming a \
                  picture's bytes by hash and size, which the blob store holds.",
        endsets: "none: a cell's type member, not a link's type.",
    },
    // ── the commerce range (3.90–3.99): the built ones ───────────────────
    Spelling {
        ordinals: &[90],
        name: "grant",
        purpose: "A sharing grant: a content prefix shared with an account, or with any \
                  principal.",
        endsets: "from: the content prefix shared; to: the grantee account, or empty for \
                  any principal.",
    },
    Spelling {
        ordinals: &[91],
        name: "consumption-marker",
        purpose: "The consumption marker: the owner's accepted or declined exit from an \
                  offer, the value a parameter and never a subtype.",
        endsets: "from: the value, offer_accepted or offer_declined; to: the offer link.",
    },
    // ── Nelson's literary set (3.100–3.109; LM 4/52 to 4/55) ────────────
    Spelling {
        ordinals: &[100],
        name: "title",
        purpose: "The title: a link from the title's principal appearance to the whole document (LM 4/52).",
        endsets: "from: the title's text; to: the document.",
    },
    Spelling {
        ordinals: &[101],
        name: "author",
        purpose: "The author: a link from the author's name to the whole document; made from outside a document, a claim that the author is really someone else (LM 4/52).",
        endsets: "from: the author's name; to: the document, or the passages of it the named \
                  author wrote.",
    },
    Spelling {
        ordinals: &[102],
        name: "counterpart",
        purpose: "A counterpart: correspondences between two equivalent documents, sections or passages (LM 4/53).",
        endsets: "from: the one passage; to: its counterpart.",
    },
    Spelling {
        ordinals: &[102, 1],
        name: "correspondence",
        purpose: "The correspondence record: the publish shot's own record that a draft run's \
                  identity became the member's, minted by the shot alone and homed in the \
                  draft; no picker lists it and no user act writes it.",
        endsets: "from: the run's draft-native span; to: the member's span it became, both of \
                  one width.",
    },
    Spelling {
        ordinals: &[103],
        name: "quote",
        purpose: "A quotation: a passage acknowledged as having its origin elsewhere, a bridge to the original (LM 4/53 to 4/54).",
        endsets: "from: the quotation; to: the original.",
    },
    Spelling {
        ordinals: &[104],
        name: "jump",
        purpose: "A plain jump from one place to another, followed and come back from (LM 4/54).",
        endsets: "from: the place jumped from; to: the place jumped to.",
    },
    Spelling {
        ordinals: &[104, 1],
        name: "modal",
        purpose: "A jump distinguished in some way as to type (LM 4/54).",
        endsets: "from: the place jumped from; to: the place jumped to.",
    },
    Spelling {
        ordinals: &[105],
        name: "certification",
        purpose: "A certification: a link that certifies and authenticates stored material, or an alternative version its certifier proposes (LM 4/55).",
        endsets: "from: the certifier's statement; to: the material certified.",
    },
];

/// Returns the vocabulary: every type the commons names, in path order.
///
/// It is the one table (`SPELLINGS`) read through one function, built at
/// the first read — each row's address spelled through [`commons_type`] —
/// so a reader hands back a borrow of one process-wide value and a row is
/// never rebuilt per consult. The daemon walks it at every open; a client
/// that links this crate walks it to name a type without a board.
pub fn vocabulary() -> &'static [Definition] {
    static ROWS: LazyLock<Vec<Definition>> = LazyLock::new(|| {
        SPELLINGS
            .iter()
            .map(|s| Definition {
                address: commons_type(s.ordinals),
                ordinals: s.ordinals,
                name: s.name,
                purpose: s.purpose,
                endsets: s.endsets,
            })
            .collect()
    });
    &ROWS
}

/// Returns the row whose address IS `a`, else `None` — by equality, never by
/// prefix: an address beneath a row or above one is no row of the table.
pub fn definition_at(a: &Address) -> Option<&'static Definition> {
    vocabulary().iter().find(|d| d.address == *a)
}

/// Returns the meta-type `defines`: `1.1.0.1.0.1.0.3.50`.
///
/// It is the type of every definition link the daemon writes — from a
/// type's section in the registry document to the type's address — and of
/// its own: the bootstrap row, seeded first (commons-seeding §2). Held, the
/// table's own row.
pub fn defines_type() -> &'static Address {
    static ADDR: LazyLock<&'static Address> = LazyLock::new(|| {
        &vocabulary()
            .iter()
            .find(|d| d.ordinals == [50])
            .expect("the table holds the meta-type's row")
            .address
    });
    &ADDR
}

#[cfg(test)]
mod tests;
