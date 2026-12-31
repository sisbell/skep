//! The page's declarations, generated from this crate's Rust types.
//!
//! FP-16 has it: "every value that crosses the bridge has its shape defined
//! on the Rust side and declared for the page from that definition".
//! [`declarations`] renders one TypeScript declaration file — every call's
//! input and output, every event, the refusal, the `feed` update's shape (a
//! `changes` entry's too), the index state's twelve arms, the publication
//! family's panel, inputs and outcomes, the merge family's report and
//! outcomes, the past state's and the restore's answers with the merge
//! marker each carries, and the text family's answers — from the table below,
//! which is written by hand beside the code that builds each value
//! (`shell`, `shell::publication`, `shell::merge`, `shell::history`,
//! `shell::text`, `feed`, `sessions`, `refusal`, `person`, `hold`)
//! and pinned by this module's suite: a sample of each type, built as the
//! code builds it,
//! is round-tripped through `serde_json` and its field names held equal to
//! the table's. No generator crate: the table is the one source, and a field
//! renamed in the table alone, or in the code alone, fails the pin. The
//! calls' argument objects are data beside it (`CALL_ROWS`' members), and
//! the shell's suite sends each optional member a row of one form declares,
//! in a form its type refuses, to the row itself, which must refuse it by
//! name. The event names are rendered from `events::EventName` itself, the
//! type every event carries.

use std::fmt::{self, Write};

use crate::events::EventName;

/// One field of a declared type.
///
/// It holds its name, its TypeScript type, and whether every value carries
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Field {
    /// The field's name.
    pub name: &'static str,
    /// The field's TypeScript type.
    pub ty: &'static str,
    /// Whether every value carries the field.
    pub required: bool,
}

/// A field as the declarations spell it: `name: T`, or `name?: T`.
///
/// The second form is a field a value may leave out — an interface's member
/// and a call's argument alike.
impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}: {}", self.name, if self.required { "" } else { "?" }, self.ty)
    }
}

const fn req(name: &'static str, ty: &'static str) -> Field {
    Field { name, ty, required: true }
}

const fn opt(name: &'static str, ty: &'static str) -> Field {
    Field { name, ty, required: false }
}

/// One declared type: an interface over its fields.
///
/// It comes with the line of doc the file carries above it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Shape {
    /// The name the file declares the type under.
    pub name: &'static str,
    /// Whether a value carries members beyond the declared fields.
    ///
    /// Those are the arm's own members beside `arm`, the detail beside a
    /// shell refusal's `name` — declared as an index signature, and held by
    /// the pin to its required fields alone.
    pub open: bool,
    /// The line of doc the file carries above the type.
    pub doc: &'static str,
    /// The type's fields.
    pub fields: &'static [Field],
}

/// The table of every value that crosses the bridge.
///
/// Each is listed by the name the file declares it under.
const SHAPES: &[Shape] = &[
    Shape {
        name: "BoardRow",
        open: false,
        doc: "`boards()` — one entry per board in the shell's list; `board` the opaque reference every board-touching call takes; this machine's notebook absent from the list while the shell holds it unstarted — before `node.start`, the notebook door's act, or `node.restart` has started it, and again once a stop whose `/health` read found it unclaimed has stopped it, `node.stop`'s or a claim's cancel or close (L1)",
        fields: &[req("board", "string"), req("name", "string"), req("origin", "string")],
    },
    Shape {
        name: "SessionOpened",
        open: false,
        doc: "`session(board, principal)` — the session's opaque reference in the token's place; `writes` whether the session itself may write: the signed mode's session writes, the bare mode's keyless one reads alone and has every write refused `write_in_bare_session` — the board's own state can refuse a write beside it: the own node stopped, its writes halted or its write path poisoned (§3c.4), which this answer does not report, or another shell holding its held store (§3c.3), which it reports; `fingerprint` the key the session was opened with, a signed session's, spelled as the `fingerprint()` rows spell it — the page takes the key's label from the row of that fingerprint and never works the key out from the rows' bindings, which cannot tell two keys bound for one principal apart — and `null` for a bare session, which holds none (skep #579); `another_window` present, `true`, only while another shell over the data directory holds the board's held store as the session opens — every write at the board refused `another_window`, nothing held and nothing sent, whatever `writes` says — every later edge of that state an `another-window` event (skep #827); `opened_at` the board's position read before the session opened, where its drafts feed starts — the position a page keeps as its last drafts row's (`draftsAt`) until a row moves it, and reads `changes(session, since, class: 'drafts')` from after the session's end",
        fields: &[req("session", "string"), req("principal", "number"), req("account", "string | null"), req("writes", "boolean"), req("fingerprint", "string | null"), opt("opened_at", "number"), opt("another_window", "true")],
    },
    Shape { name: "Keygen", open: false, doc: "`keygen({label?})` — the device key's fingerprint, its enrollment record, and the outstanding act", fields: &[req("fingerprint", "string"), req("payload", "string"), req("outstanding", "string")] },
    Shape { name: "FingerprintRow", open: false, doc: "`fingerprint({select?, payload?})` — one key of the store, its bindings, the pending state", fields: &[req("fingerprint", "string"), req("label", "string | null"), req("bindings", "string[]"), req("unbound", "boolean"), req("payload", "string | null")] },
    Shape { name: "Claimed", open: false, doc: "`claim(board, opts)` — the three facts and the agent space; the display name held", fields: &[req("account", "string"), req("principal", "number"), req("fingerprint", "string"), req("agent_space", "string | null"), req("display_name", "string | null"), req("warnings", "string[]")] },
    Shape { name: "Facts", open: false, doc: "the three facts of a return leg", fields: &[req("principal", "number"), req("account", "string"), req("origin", "string")] },
    Shape { name: "Enrolled", open: false, doc: "`enroll(board, payload)`", fields: &[req("facts", "Facts"), req("fingerprints", "string[]"), req("reconciled", "boolean"), req("warnings", "string[]")] },
    Shape { name: "Bound", open: false, doc: "`bind(board, facts)` — empty, or the warning an unwritable store returns", fields: &[opt("warning", "string"), opt("warnings", "string[]")] },
    Shape { name: "Recovered", open: false, doc: "`recover(board, opts)`", fields: &[req("facts", "Facts"), req("enrolled", "string[]"), req("retired", "string[]"), req("containment", "boolean"), req("recovery_read", "string[]"), req("warnings", "string[]")] },
    Shape { name: "Rotated", open: false, doc: "`rotate(board, opts)`", fields: &[req("facts", "Facts"), req("old", "string"), req("new", "string"), req("trail", "string"), req("warnings", "string[]")] },
    Shape { name: "HandoffDelegated", open: false, doc: "`handoff(board, {account})` without a payload — beat (a)'s address", fields: &[req("address", "string"), req("principal", "number"), req("already", "boolean")] },
    Shape { name: "Accepted", open: false, doc: "`accept(board, opts)` — the enrollment record for the giver", fields: &[req("payload", "string")] },
    Shape { name: "Health", open: false, doc: "`health(board)` — the `/health` document verbatim and the derived mode", fields: &[req("health", "unknown"), req("mode", "Mode")] },
    Shape {
        name: "Probe",
        open: false,
        doc: "`probe()` — the state the `daemon` event says of the own node or, where the shell runs none, the first board, taken after the call's own `/health` read: the most severe that holds, `stopped`, `unreachable`, `halted`, `head_unreadable` with its `reason`, else `running`; `node.start`, the notebook door's act, answers it once the node is started, a node already running started no second time; `node.stop` once the node is stopped, a node already stopped asked nothing; and `node.restart` once the node is stopped and started again — the act that clears a halt, a poison or a silence, the start's door asked before anything stops — a stopped notebook's restart its start (L1)",
        fields: &[req("daemon", "'running' | 'stopped' | 'unreachable' | 'halted' | 'head_unreadable'"), opt("reason", "string"), req("dialed", "string | null"), req("signed", "string | null")],
    },
    Shape { name: "SearchAnswer", open: false, doc: "`search(…)` — the hits, the places, the pair's state", fields: &[req("hits", "Hit[]"), req("places", "Place[]"), req("state", "IndexState"), req("total", "number"), req("truncated", "boolean"), req("more_terms", "boolean"), req("fuzzy_bounded", "boolean"), req("positions_bounded", "boolean")] },
    Shape { name: "Hit", open: false, doc: "one hit (search.md §3.1)", fields: &[req("doc", "string"), req("member", "string | null"), req("as_of", "number"), req("span", "SpanText"), req("score", "number"), req("snippet", "Snippet | null"), req("kind", "'edition' | 'draft'"), req("standing", "Standing"), req("occurrences", "number"), req("matched", "Matched[]")] },
    Shape { name: "SpanText", open: false, doc: "a hit's passage: the V-ordinal of its first byte and its width in positions", fields: &[req("start", "number"), req("width", "number")] },
    Shape { name: "Snippet", open: false, doc: "the paragraph window around a hit's span", fields: &[req("text", "string"), req("start", "number"), req("marks", "Mark[]")] },
    Shape { name: "Mark", open: false, doc: "one mark of a snippet", fields: &[req("offset", "number"), req("len", "number"), req("kind", "{ span: true } | { term: string } | { gap: { width: number } }")] },
    Shape { name: "Matched", open: false, doc: "a query word matched by one edit", fields: &[req("word", "string"), req("term", "string")] },
    Shape { name: "Place", open: false, doc: "one document of the document index — an exact address or label match `search` answers, or a document `places` lists", fields: &[req("doc", "string"), req("kind", "'edition' | 'draft'"), req("label", "string | null"), req("standing", "Standing")] },
    Shape {
        name: "PlacesAnswer",
        open: false,
        doc: "`places(…)` — every document of the board's document index at the call's class, in address order, under `opts.under` where given; the counts per account over them; the pair's state",
        fields: &[req("docs", "Place[]"), req("counts", "AccountCount[]"), req("state", "IndexState")],
    },
    Shape { name: "AccountCount", open: false, doc: "how many of a listing's documents lie under one account, the counts in address order", fields: &[req("account", "string"), req("documents", "number")] },
    Shape {
        name: "ChangesAnswer",
        open: false,
        doc: "`changes(session, since, limit?, class?, under?)` and its guest form — what changed since the position `since`: the entries in the `feed` update's shape, oldest first, each `published` or `drafts` by the read that answered it — under a session two reads, the published feed as a guest and the session's drafts supplement under its token, merged by position; with `class: 'drafts'`, the one value the member takes, the drafts supplement's page alone (a page's read, from the session's `opened_at`, of the drafts rows an end cut off before it regained a session); as a guest, `{guest: true, board?, origin?, since, limit?, under?}`, the published feed alone, token-free (no `class`); with `under`, an address of any level in its one spelling — a draft, a document, an account — every read the form makes is the board's `under=` narrowing (PUB-7.31): the rows whose reduced `docs` name a document at or under it, masked as the plain feed is, so a draft the caller may not read answers no row, `next` at the head — one draft's history, a row per change with its `key` or `attest` and its `time` (skep #652), the wire's two residues of lost testimony standing (wire.md §The change feed, Narrowings); `next` the position to ask from next time, past every entry answered and never past one withheld — under `under`, a position of the narrowed feed: asked again with the same `under` it misses no row under the address, and it read no row outside it, so a page keeps it apart from the positions it holds for the whole feed (`feedAt`, `draftsAt`) and never moves those by it; `head` the board's latest position, read before the page, and the floor `history_reclaimed` names the board's, narrowed or not; the shell keeps no position — every form reads from `since`",
        fields: &[req("entries", "FeedUpdate[]"), req("next", "number"), req("head", "number")],
    },
    Shape {
        name: "RefusedByBoard",
        open: false,
        doc: "a refusal: the board's own verdict, verbatim, and beside it, at an `edit` that never goes through, the shell's `never_lands` (`NeverLands`); `site` the fault's place as the wire names it (wire.md §Rejections), each member absent where the code carries none — `addr` the address the code names (`already_published`'s member, `not_owner`'s document, `withheld`'s origin), `index` the entry (`kept_place_moved`'s `ispans` entry, a deposit's entry in its own list) and `fault` the span fault beside it, `operand` and `region` a compare input's, `slot` an `edit_link` successor's slot, `as_of` and `current` an `arrangement_moved`'s two states — the one the refused burst was typed against, echoed, and the position the document's arrangement last changed at",
        fields: &[
            req("kind", "'refused'"),
            req("name", "string"),
            req("status", "number"),
            req("code", "string"),
            req("detail", "string | null"),
            req("op", "string | null"),
            req("site", "{ addr?: string; index?: number; operand?: 'first' | 'second'; region?: number; slot?: number; fault?: string; as_of?: number; current?: number; budget?: number; fits?: number }"),
            req("body", "unknown"),
            opt("never_lands", "NeverLands"),
        ],
    },
    Shape { name: "HaltFace", open: false, doc: "a refusal: a halt's face under the armed name", fields: &[req("kind", "'halt'"), req("name", "string"), req("state", "string"), req("cause", "string"), req("act", "string")] },
    Shape { name: "BlockedFace", open: false, doc: "a refusal: the block", fields: &[req("kind", "'blocked'"), req("name", "'blocked'"), req("record", "string"), req("named_by", "string"), req("ground", "string | null")] },
    Shape { name: "Unreachable", open: false, doc: "a refusal: the board is not answering", fields: &[req("kind", "'unreachable'"), req("name", "'unreachable'"), req("text", "string")] },
    Shape {
        name: "HeldLinesRefusal",
        open: false,
        doc: "a refusal: the shell's own `held_lines` (§3c.4, THE HELD-LINES GATE; skep #849, #854) — a whole-draft write (`history.restore`, `merge.compose` over `into` or over the draft a merge record of yours names, `merge.land`, `merge.undo`, `merge.withdraw`, `publication.confirm` over the rendering draft or a draft `also` names) refused at the shell's one write door, nothing sent, while `doc`, a draft it writes, holds `held` lines of the acting principal's the board has not kept, in any state (holding, sending, refused, moved, `head_unreadable`, `session_died`); the page draws the slot inert ahead of the act with B3-S13's row rule (\"⟨label⟩ holds words the board has not kept — resolve them where they are marked, then take this\"), and this is that rule's answer for a write that arrives anyway: `held(session)` lists the lines, `resolve` acts on each, the write then goes out; a burst on such a draft is held `behind` the lines, never refused so",
        fields: &[req("kind", "'shell'"), req("name", "'held_lines'"), req("doc", "string"), req("held", "number")],
    },
    Shape {
        name: "WindowPartsOwedRefusal",
        open: false,
        doc: "a refusal: the shell's own `window_parts_owed` (skep #932) — `merge.land`, or an agent's merge tool once one lands, met a window part with no answer: nothing was published, and the landing composes no answer the caller did not give, at any window part. FINAL in meaning and the same for every caller, `skep merge --publish`'s printed refusal composed from the same library data. `parts` every part that needs an answer, `answers` the answers that stand beside them, `misfits` an answer of the shot's that fits nothing or names words another also answers, `left_private` the private sets the shot left out of `merge.land` (each with its count, none at the shot), `defaults` empty: a place that nobody settled is told by the landing's own refusal, `unsettled_gaps`, once each part is answered. `merge.land` then again with `answers` in the panel's form, each part keyed `⟨ispan⟩.⟨part⟩`",
        fields: &[req("kind", "'shell'"), req("name", "'window_parts_owed'"), req("parts", "WindowPart[]"), req("answers", "WindowPart[]"), req("misfits", "WindowMisfit[]"), req("left_private", "LeftPrivate[]"), req("defaults", "MergeDefault[]")],
    },
    Shape {
        name: "LandingUnreadRefusal",
        open: false,
        doc: "a refusal: the shell's own `landing_unread` (§3c.4; skep #866, #983) — `resolve(session, {held, act: 'drop'})` under a session that may write, on a line marked `sent` that is holding or handed over as `answers_lost`, reads for the line's landing before it drops anything, since a dial whose answer was lost can commit late and a `poisoned` commit is rebuilt at the board's restart — no read where the shell knows no dial of the line left this device; where that read cannot tell, nothing is dropped and the drop is refused naming `held`, the line, and `why`: `unanswered` the board gave the read no answer, or is not answering the shell, which then makes no read; `unread` the board answered it with no page; `undecided` a row could be the line's landing and the read could not confirm it; `stopped`, `poisoned` or `halted` that hold stands at the board, no read made — the drop is asked again once the board answers and takes writes, and an `undecided` line leaves by `send` where it was handed over, which the board judges by its typed state, and by the probe's resend where it is holding; the page draws the line as still held, never as discarded",
        fields: &[req("kind", "'shell'"), req("name", "'landing_unread'"), req("held", "number"), req("why", "'unanswered' | 'unread' | 'undecided' | 'stopped' | 'poisoned' | 'halted'")],
    },
    Shape {
        name: "NoOwnNodeRefusal",
        open: false,
        doc: "a refusal: the shell's own `no_own_node` (L1) — `node.start`, `node.stop` or `node.restart` at a shell that runs no node on this machine, the verb that opened it having handed it no start and stop of one, as a shell over boards elsewhere hands none; `call` the call refused; nothing is started or stopped, and `boards()` lists what it listed",
        fields: &[req("kind", "'shell'"), req("name", "'no_own_node'"), req("call", "string")],
    },
    Shape {
        name: "OtherPanelRefusal",
        open: false,
        doc: "a refusal: the shell's own `other_panel` (skep #956, #979) — `merge.land` where the family's panel of the draft the composition landed in, standing or held, publishes into another document than the composition's or mints an edition: a shot through it would publish the merge outside the document merged, so nothing is composed or sent, and that panel with every switch and answer the person set, the family's standing panel and the composition stand as they were; and `publication.open` where the family's panel of the draft, standing or held, holds a member the open passes in another form — another `doc` or `mint`, `claim`, `also`, `notes`, `readable_drafts` or `published` — so nothing is read and every panel stands as it stood; `draft` the draft, and exactly one of `doc`, the document the panel publishes into, and `mint`, the account it mints an edition under, as `publication.open` took them; the way on from either is `publication.open` naming the draft and that `doc` or `mint` and no other member, which re-opens the panel in its own form, then `publication.cancel` of it — at `merge.land` then `merge.land` again, which opens its own panel at the composition's document; confirming that panel instead publishes the draft as a document of its own, and the next `merge.land` is refused `base_unrecorded`",
        fields: &[req("kind", "'shell'"), req("name", "'other_panel'"), req("draft", "string"), opt("doc", "string"), opt("mint", "string")],
    },
    Shape {
        name: "MergeRefusal",
        open: false,
        doc: "a refusal: the shell's own `merge_refused` — a refusal of the merge family's four (`merge.compose`, `merge.land`, `merge.undo`, `merge.withdraw`), or of `history.past` and `history.restore`, that has no name of its own: `arm` says which, and the arm's members stand beside it, each declared here and present on its arms alone. `history_busy` — the board's reads of past states stayed busy past the retries. `history_reclaimed {at, floor}` — the board keeps the state at `at` no longer, `floor` the oldest position it still answers, `null` where it named none. `beyond_head {at, head}` — `at` is past the board's head, `head` where it said, a number, else `null`. `not_a_position {at, nearest}` — `at` lies inside one commit, `nearest` the position below it, `null` where the board named none. `not_past {draft, at, current}` — a past state's `at` is at or past `current`, the draft's position. `side_moved {side, at, before, after}` — a side the merge read, or the draft it landed over, changed while it was read or after `at`, the position the composition stands at: `before` and `after` its `arranged_at` at the two reads, numbers or `null`, equal where its recorded base moved and its text did not; nothing merged, and the way on is to call again. As the merged report's `unrecorded` it carries `side` alone: the side was arranged since the version that merged it, and no record is written. `fork_base_moved {fork, source, head}` — the landing is into a fork the board records no base for, its `source` not the `head` the merge was composed on. `fork_base_named {fork, base}` — a base was named for a fork, whose base is read off the board's records; no row here names one. `base_not_in_chain {into, head}` — `into` is a draft of another document, its recorded base in a chain `head` is no member of. `window_withheld {origin, positions}` — the list the write sends shows words of `origin`, a document the person may not read, the first such in its order; `positions` the stretches of those words in that list. `line_text_withheld {doc, after, before}` — the text the merge reads to tell whether two sides' changes meet at a line's edge shows words of `doc`, a document the person may not read; `after` and `before` the addresses either side of it, `null` at an edge of the text. `needs_signed_session` — the board takes the write from a signed session alone. `supersede_refused {index, detail, head}`, `already_published {draft, member}`, `head_holds {head}`, `body_over_budget {bytes, budget}` and `leak_gate {matches, not_judged, not_looked_into, let_pass, lines, published, list, version, acts}` are of a merge the library publishes by a shot of its own, carried for its raw callers: `merge.land` publishes through the publication family and answers its `PublicationRefused` — the board refused a daughter the shot names, `index` its entry, `detail` why and `head` the newest version where the head moved, else `null`; the draft's words were published as `member` while the shot was sent; the head holds the merged list whole already, so a version of it would add nothing; the shot's signed body would pass `budget`, `bytes` what it takes at least; the check for secrets stopped the shot, its members those of `PublicationRefused`'s arm of that name. `published_journal {journal}` — a published document was named to keep the merge records, which only a private one keeps; no row here names one. `landing_begun {draft, position}` — `merge.compose` with no `into` found the merge landed in a draft of the person's that no record of theirs names: compose again naming `draft`. The shell's own three: `gap_edited {gap}` — `merge.land` found the draft holding a `moves` gap with spots' words elsewhere than the composition placed them: compose again, which reads them; `claim_names_no_member {member}` — `merge.compose` at a daughter a claim of the person's own already names, whose `new` is `doc`'s first version or no member of its chain, which no merge mints; `member_differs {member, at}`, only as the merged report's `unrecorded` — the version that merged the daughter holds otherwise than the record would say, first at the V-ordinal `at`. Nothing is written at any of them",
        fields: &[
            req("kind", "'shell'"),
            req("name", "'merge_refused'"),
            req("arm", "'history_busy' | 'history_reclaimed' | 'beyond_head' | 'not_a_position' | 'not_past' | 'side_moved' | 'fork_base_moved' | 'fork_base_named' | 'base_not_in_chain' | 'window_withheld' | 'line_text_withheld' | 'needs_signed_session' | 'supersede_refused' | 'published_journal' | 'already_published' | 'head_holds' | 'body_over_budget' | 'leak_gate' | 'landing_begun' | 'gap_edited' | 'claim_names_no_member' | 'member_differs'"),
            opt("at", "number"),
            opt("floor", "number | null"),
            opt("head", "string | number | null"),
            opt("nearest", "number | null"),
            opt("draft", "string"),
            opt("current", "number"),
            opt("side", "string"),
            opt("before", "string | number | null"),
            opt("after", "string | number | null"),
            opt("fork", "string"),
            opt("source", "string"),
            opt("base", "string"),
            opt("into", "string"),
            opt("origin", "string"),
            opt("positions", "{ ordinal: number; width: number }[]"),
            opt("doc", "string"),
            opt("index", "number"),
            opt("detail", "string"),
            opt("member", "string"),
            opt("bytes", "number"),
            opt("budget", "number"),
            opt("matches", "{ kind: string; draft: string | null; line: number | null; position: number | null }[]"),
            opt("not_judged", "{ what: string; draft: string | null; line: number | null; position: number | null }[]"),
            opt("not_looked_into", "string[]"),
            opt("let_pass", "LetPass[]"),
            opt("lines", "{ account: string | null; document: string | null; not_read: string | null } | null"),
            opt("published", "boolean | null"),
            opt("list", "string"),
            opt("version", "string"),
            opt("acts", "string[]"),
            opt("journal", "string"),
            opt("position", "number"),
            opt("gap", "number"),
        ],
    },
    Shape {
        name: "BaseUnknownRefusal",
        open: false,
        doc: "a refusal: the shell's own `base_unknown` — a merge with no base to merge from: `reason` says why, and the reason's members stand beside it, each declared here and present on its reasons alone, `side` the side at fault. `base_unknown {side}` — the board records no base for the side. `fork_of_owner {side}` — the side is a fork of the document owner's own account, whose draft is the draft side. `bare_source {side, source, hop}` — the side was begun from `source`, the document before its first version, and no version of it stands to merge onto or the board serves no count of what it held then; `hop` the version on the side's line published from it, absent where the side itself was. `hop_unrecorded {side, hop}` — the board records no base for `hop`, a version on the side's line, and none is taken from its address. `draft_base_disagrees {side, named, served}` — the base `named` for the draft is not `served`, the one the board records. `base_disagrees {named, served}` — the base `named` is not `served`, the one the board's records derive; no `side`. The last two name a base the caller gave, and this shell gives none. Nothing was written",
        fields: &[
            req("kind", "'shell'"),
            req("name", "'base_unknown'"),
            req("reason", "'base_unknown' | 'fork_of_owner' | 'bare_source' | 'hop_unrecorded' | 'draft_base_disagrees' | 'base_disagrees'"),
            opt("side", "string"),
            opt("source", "string"),
            opt("hop", "string"),
            opt("named", "string"),
            opt("served", "string"),
        ],
    },
    Shape {
        name: "TwoDraftsRefusal",
        open: false,
        doc: "a refusal: the shell's own `two_drafts` — a merge asked of two drafts off one version, which is no merge: publish one of them, then merge the other with it; nothing was written",
        fields: &[req("kind", "'shell'"), req("name", "'two_drafts'")],
    },
    Shape {
        name: "ShellRefusal",
        open: true,
        doc: "a refusal: the shell's own, its detail beside the name (`held_lines`'s declared whole as `HeldLinesRefusal`, `window_parts_owed`'s as `WindowPartsOwedRefusal`, `landing_unread`'s as `LandingUnreadRefusal`, `no_own_node`'s as `NoOwnNodeRefusal`, `other_panel`'s as `OtherPanelRefusal`, `merge_refused`'s as `MergeRefusal`, `base_unknown`'s as `BaseUnknownRefusal`, `two_drafts`'s as `TwoDraftsRefusal`)",
        fields: &[req("kind", "'shell'"), req("name", "string")],
    },
    Shape { name: "ModeEvent", open: false, doc: "`mode(board, …)` — the pair moved", fields: &[req("board", "string"), req("mode", "Mode"), req("claimant", "string | null"), req("local_trust", "boolean")] },
    Shape { name: "SessionDiedEvent", open: false, doc: "`session-died(session, reason)`", fields: &[req("session", "string"), req("reason", "DeathReason")] },
    Shape {
        name: "DeathReason",
        open: true,
        doc: "the reason a death carries: its `arm`, the trigger it names, and the arm's own members beside it, each declared here and present on its arm alone, `fingerprint` on two — the `restart` arm's `reopened`, with `session` the reference the shell re-opened silently in the dead one's place and `fingerprint` the key that session was opened with where it did (the page takes the key from here as it takes a session's from the `session` answer; skep #579), and `refused` the name of the re-open's refusal where one was tried and refused; the `mode` arm's `mode`, the pair the bare session died at the flip to; the `unreachable` arm's `text`; the `retired` arm's `fingerprint`, the key retired, `own`, `hand`, `position` and `label` — `own` null where the fork on whose key retired it cannot be taken (no record read, a hand the read could not name, or the shell's key store unlisted beside another hand), its `position` the one read whatever the hand (AUTH-5.77's no-hand form); the `seeded` arm's `account`, `as_of` and `writer`; the `blocked` arm's `record` and `ground`; the `closed` arm carries nothing beside",
        fields: &[
            req("arm", "'closed' | 'mode' | 'retired' | 'seeded' | 'blocked' | 'restart' | 'unreachable'"),
            opt("reopened", "boolean"),
            opt("session", "string"),
            opt("refused", "string"),
            opt("mode", "Mode"),
            opt("text", "string"),
            opt("fingerprint", "string"),
            opt("own", "boolean | null"),
            opt("hand", "string | null"),
            opt("position", "number | null"),
            opt("label", "string | null"),
            opt("account", "string"),
            opt("as_of", "number"),
            opt("writer", "string | null"),
            opt("record", "string"),
            opt("ground", "string | null"),
        ],
    },
    Shape {
        name: "DaemonEvent",
        open: false,
        doc: "`daemon(board, state)` — the board's state, the most severe that holds, once per change, never repeated at a tick: `stopped` and `running` as the own node's owner stops and starts it, nothing else said while the stop stands — a notebook the shell starts itself says nothing before `node.start`, `running` at that start and at `node.restart`'s, and `stopped` at `node.stop`, at `node.restart` before its start, and at a claim's cancel or close that stops it unclaimed (L1); else `unreachable` where a `/health` read of the board goes unanswered, the probe's verdict alone, never one request's failure, the commit stream's among them (P37; skep #863); else `halted` where a `/health` read says the board's writes are halted; else `head_unreadable` where the board's head record will not read, `reason` saying why, told before any write meets it (§3c.3; skep #865); else `running`. A board halted whose head record will not read says `halted`, then `head_unreadable` when the halt clears, then `running`",
        fields: &[req("board", "string"), req("state", "'running' | 'stopped' | 'unreachable' | 'halted' | 'head_unreadable'"), opt("reason", "string")],
    },
    Shape { name: "FeedEvent", open: false, doc: "`feed(board, update)`", fields: &[req("board", "string"), req("update", "FeedUpdate")] },
    Shape { name: "FeedUpdate", open: false, doc: "the `/changes` row verbatim, with `position` and `class` — THIS CRATE's definition of the update's shape, a `feed` event's `update` and a `changes` entry alike; a `drafts` row goes out once per session of its principal at the board, each event naming its own `session`, the session it goes to and never its writer; on a `drafts` row alone, `by` names the session of this shell that wrote it — a session of the receiving principal's, the one whose dial the board acknowledged, or for a held burst the shell sent again the session it went out under, which can be another tab's than the one that held it, so a page knows its own burst by `burst` — and `burst` the envelope `id` the page sent on the burst the row carries (A-60), never the `shell:` id a resend dials under, where that burst carried one within the bound an `AnchorPiece`'s `burst` keeps; each the same on every copy of the row and on its `changes` entry, kept for the shell's life, so a read after a session's end names them; a held burst whose landing the shell found names `burst` alone, no answer naming the dial that landed it; both absent where the shell knows no such write: another device's or another shell's, another principal's, lost testimony, a write whose answer was lost, or a row read before its write's answer was noted and past the short wait the feed gives it", fields: &[req("position", "number"), req("at", "number"), req("op", "string | null"), req("docs", "string[] | null"), req("class", "'published' | 'drafts'"), opt("session", "string"), opt("by", "string"), opt("burst", "string"), opt("key", "string | null"), opt("time", "number | null"), opt("attest", "{ alg: string; sig: string } | null"), opt("new_prefix", "string"), opt("new_id", "number"), opt("link", "string"), opt("placed", "string"), opt("base_extent", "string | null"), opt("base", "string | null"), opt("merge", "{ sides: string[]; head: string } | null")] },
    Shape { name: "IndexEvent", open: false, doc: "`index(board, session?, state)` — a face's state where it moved: the guest's, `session` null, or a principal's, once per session of the principal at the board, each event naming its own", fields: &[req("board", "string"), req("session", "string | null"), req("state", "IndexState")] },
    Shape { name: "IndexState", open: true, doc: "the index's twelve arms; the arm's own members beside it, `refused_for_size`'s a `count` of the documents the index could not read for their size and `older_board`'s none, the board not knowing the index's read", fields: &[req("arm", "'none' | 'building' | 'widening' | 'complete' | 'at_the_floor' | 'resumed_from_the_floor' | 'unplaced' | 'refused_for_size' | 'past_the_ceiling' | 'newer_skep' | 'older_board' | 'busy'")] },
    Shape { name: "MomentEvent", open: false, doc: "`moment(id, kind, data)` — a PUBLIC moment of a walk; answered by `answer(id, value)` — a string for a `label`, or `null` where its `data.default` names one, the answer then that default; a string for an `ask`; a boolean for a `yes_no` — or declined by `cancel(id)` where `answerable`", fields: &[req("id", "string"), req("kind", "'statement' | 'label' | 'ask' | 'yes_no'"), req("data", "unknown"), req("walk", "string"), req("board", "string | null"), req("answerable", "boolean")] },
    Shape { name: "Answer", open: false, doc: "`answer(id, value)` — `value` of the form its moment's kind takes (`MomentEvent`), else `malformed_args` naming `value`, the moment still waiting; `no_such_moment` where no moment of that id waits", fields: &[req("id", "string"), req("value", "unknown")] },
    Shape { name: "Cancel", open: false, doc: "`cancel(id)`", fields: &[req("id", "string")] },
    Shape {
        name: "HeldAnswer",
        open: false,
        doc: "the `op` answer where the burst's board is HELD (§3c): the shell's own answer, never `ack` — the page takes it as accepted and not acked; `cause` the hold's token — the line's own, though a line ahead of it on its document that awaits the person's act keeps that line's state in front on the `held` event (skep #974); `session_died` where the death signal met the burst, at its dial or, the board having refused it as typed against an older state, at the shell's read for its shift or for the hands that moved its document, the session then ended and its `session-died` naming the arm (§3c.4) — and `unwritable` — why — where the device refused the line's copy, or refused a copy the held file still owes an earlier line of the principal's at the board — its first copy, a re-mark or its `done` (the line waits behind it, both written in order once the device takes them) — or refused the held store itself: the held directory or its lock could not be made, the held file could not be read, or an earlier run's lines in it could not be renumbered past this run's — the burst held in memory alone, owed to the file, and written at the first retry the device takes (a board unclaimed or away, or whose head will not read, keeps no line in memory: its lines go to the pending file from the first touch, and another shell's hold on the store refuses the burst `another_window` instead, §3c.3); and `unwritable_class` beside `unwritable`, always with it, the class the page keys its act by, read off the refusal's kind and never its words, which differ by platform (§3c.3's face): `full` a full disk or a spent quota, which space freed on this device ends, the shell's retry then writing the line, `read_only` a read-only volume or a write the shell has no right to make, which no space freed ends, `other` every other kind of I/O refusal — a line waiting behind a refused copy carrying that copy's class unchanged",
        fields: &[req("resp", "'held'"), req("held", "number"), req("cause", "string"), opt("unwritable", "string"), opt("unwritable_class", "'full' | 'read_only' | 'other'"), opt("never_lands", "NeverLands")],
    },
    Shape {
        name: "NeverLands",
        open: false,
        doc: "what is told of a write that never goes through, on published words or in another account's document (`HeldAnswer`, `TextRefused` at `published`, `published_target` and `not_owner`, `RefusedByBoard` at an `edit`, the `not_owner` of a take-back or a restore of a published document): `why` it does not, `instead` what does what was meant, and `first`, where a line of it is held, the call that takes the line away, since each later burst of the account waits behind it",
        fields: &[req("why", "string"), req("instead", "string"), opt("first", "{ call: 'resolve'; with: { held: number; act: 'drop' } }")],
    },
    Shape {
        name: "HeldRow",
        open: false,
        doc: "`held(session)` — one held burst of the acting principal at the session's board, in resend order (§3c.2): `held` the ordinal — the line's for the shell's life, naming it until it leaves and no other line after (skep #856) — `doc` the draft, `base` the resend's read start, `frame` the wire frame (no attest) — the page's as composed, or as the shell last shifted it through another writer's change, every position it names moved by one displacement and its `as_of` the state they are true of, its `id` the page's own: a resend dials the line under an `id` the shell draws for it, `shell:` and hex, which never crosses the bridge, and no burst of the page's may carry that prefix (skep #971) — `anchors` the page's, where the burst carried them (the `op` row's member): the identities on either side of the span the frame edits and, for a delete or a rearrange, the ispans of the units it holds, by which the shell shifts it — an edge naming words the board has not minted yet an `AnchorPiece` until the line it names is kept and the shell places it at the words' address, and the whole member absent once that line left the queue with no address of them known (skep #969) — `sent` whether a dial of the line was attempted since the last read, so it may have landed — a first dial whose answer was lost (the board's `internal_panic` among them), a `poisoned` answer, or any resend, which marks its line before it dials (§3c.2) — kept through a move; unless the shell knows no dial of it left this device, the person's drop of it, holding or handed over, under a session that may write, reads for its landing first, and every other drop names it in `may_have_landed` (`Resolve`; skep #866, #983, #993), `refusal` the verdict for a refused ispan — the board's, a refusal at a resend under a code the shell's table holds nowhere among them, handed to the person at once, or the shell's `answers_lost` where it handed the person a line no landing of which was found two minutes after its first failed send, whatever the failure (§3c.4): `last` the last failure's token, the held cause or the board's, and `elapsed_ms` the milliseconds since that first failed send — its `sent` kept, a drop of it then reading for its landing first (`Resolve`; skep #866); at a line held `moved` because the board refused it as typed against an older state and the shift could not move it through the change exactly, the board's `arrangement_moved` (`site.as_of` the state it was typed against, `site.current` the document's); at a line held `head_unreadable`, the shell's refusal naming why its signature could not be made, the line holding all the same (SP-14); at a line held `session_died`, the shell's `session_died` refusal once the session's end derives the death, its `reason` the death's arm (§4b.2; the `retired` arm's `own` among its members), the line holding all the same until a session of the principal's that may write stands and resends it (§3c.4); `sendable` on a moved document's first moved line (§3c.5; skep #867): what `resolve(send)` would do now, true where it would shift the line into the text as it now stands, false where it would hold it moved again — always false for a line with no anchors or no span, a burst an agent sent among them — and absent where the shell does not know, the image read having gone unanswered or been refused, and under the keyless session; it never changes what `resolve` does; `hands` on each moved line of a moved document, the lines behind the one the board's verdict rides among them, which the same writes moved (skep #973, #989): the hands whose rows moved it, as the `held` event names them (`Hand`), for the verdict the document stands on now — those this session was told or listed for that verdict, named with no read, else read for this session as the call is made (one `/changes` page for each such document, or two where the board refused its burst again with no row since the person's `send`, none at a board not answering or with the own node stopped), or the one hand `unread` where no page named them, read again by the shell's walk, which then says the `moved` state with them under this session, or the one hand `unknowable` where the board has reclaimed the history the read asks for, which no read can name — never the hands of an earlier move, and absent where they name no hand; `again`, true, beside `hands` where the board refused the burst again with no row since the person's `send`, the hands those the face that `send` acknowledged named (skep #989); the call says no event; `unwritable`, with `unwritable_class` always beside it, as the `op` answer spells them (`HeldAnswer`), while the line stands on no file — in memory alone, the device having refused its copy or a copy owed before it, so a close loses it — and absent once the retry writes it (§3c.3; skep #860); a line parked on the pending file has a copy a close keeps and carries neither, and a line whose `done` the file still owes has left the queue and is on no row",
        fields: &[req("held", "number"), req("doc", "string"), req("base", "number"), req("frame", "unknown"), opt("anchors", "Anchors"), req("cause", "string"), req("sent", "boolean"), req("time", "number"), opt("refusal", "unknown"), opt("sendable", "boolean"), opt("hands", "Hand[]"), opt("again", "true"), opt("unwritable", "string"), opt("unwritable_class", "'full' | 'read_only' | 'other'")],
    },
    Shape {
        name: "Anchors",
        open: false,
        doc: "the identities a burst's edit is placed by (skep #442, #751), sent beside the frame on the `op` row and kept with the held line, never on the wire — the whole within the board's frame cap as compact JSON, anchors past it refused `malformed_args` naming `anchors`: `before` the I-address of the unit just before the span the burst edits, `after` the I-address of the unit just after it — in the tumbler-string form `image` answers an `i_start` in, the ispan's position added — each `null` at the document's edge, or an `AnchorPiece` naming words of a burst the board has not minted yet, which the shell places at their address once it has (skep #969); an insert, a copy or a reinstate names the units on either side of its `at`, a delete those on either side of its `width` positions from `p`, a rearrange those on either side of its first cut to its last; `span`, for a delete and a rearrange alone, the ispans of the units between the two, in V order, as the page's `image` read gave them — `start` an I-address, `width` a natural of 1 or more as a decimal string, the widths summing to the span's positions; where the board refuses the burst as typed against an older state, the shell finds `before` and `after` in the document's current image and, where each stands at one place and the units between them are the span's own — none for an insert, a copy or a reinstate, so the two stand adjacent; for a delete or a rearrange its `span`, compared ispan for ispan with adjacent ispans joined on both sides, so a span another writer cut, filled, emptied and refilled with as many others, or rearranged is not whole — moves every position the frame names by their one displacement and sends it again; else the document is held as moved; a burst sent without anchors, or a delete or a rearrange without its `span`, is held as moved there",
        fields: &[req("before", "string | AnchorPiece | null"), req("after", "string | AnchorPiece | null"), opt("span", "{ start: string; width: string }[]")],
    },
    Shape {
        name: "AnchorPiece",
        open: false,
        doc: "an edge of a burst's `Anchors` naming words the board has not minted yet (skep #969): the unit `offset` positions — counted from 0 as the board seats them, a byte of a string, one per atom — into the words of the insert the session sent on the same document with the envelope `id` `burst`, a string of at most 128 bytes; where that insert stands held, the burst holds `behind` its line, and once that line is kept the shell places the edge at the I-address the insert's words were minted at advanced by `offset` — read off its ack's `addr`, or, where the resend found its landing, off an `image` of its site at the position the landing was confirmed at — the held file's `done` carrying the address; where it is no longer held, the newest insert of that `id` kept on the document among the session's principal's last 64 the shell remembers places the edge at once; else the burst is refused `no_such_burst` `{anchor, burst}`, `anchor` the edge, and `malformed_args` naming `anchors.before` or `anchors.after` where the burst named is no insert or `offset` is not below its positions, nothing held or dialed; a line whose named words left the queue with no address of them known — dropped, or kept where no read found their address — loses its anchors, said in the shell's own window, and is held as moved where the board refuses it as typed against an older state; `burst` names the newest insert of its `id` among the principal's — held under any of its sessions, the one a restart re-opens among them — so a page keeps its ids unique across its reloads and the principal's other pages",
        fields: &[req("burst", "string"), req("offset", "number")],
    },
    Shape {
        name: "BurstPiece",
        open: false,
        doc: "a PIECE of a follower write (§3c.6; the `op` row's `after`): an element of a `make_link`'s `from` or `to` in the I-span form `{spans: […]}`, beside its `{start, width}` spans, or of a delete follower's anchors' `span` (`FollowerAnchors`), beside its `{start, width}` ispans, naming `width` positions of the words of the insert `burst` — the follower's own `after` — from its `offset`, counted from 0 in positions as the board seats them: a byte of a string, one per atom, never characters; resolved at the insert's ack — the I-address its `ack_addr` mints in its document's own content I-space — to the I-span `{start: <that I-address advanced by offset>, width: '<width>'}`, so a mark over the words of two bursts is sent as two followers. A FOLLOWER is a `make_link`, a `nullify` or a `delete` sent with `after` — by `op`, or among a close's `frames` (`CloseFrame`) — the `id` of a burst its session sent — any of the five kinds, a piece after an insert alone (else `malformed_args` naming its place, as for a piece past the insert's positions; `frame.doc` for a delete whose pieces name a burst on another document): it waits for that burst's answer and the followers of it before it, then is sent and answered with its own answer where the burst was acked — a delete with its anchors, so the board's refusal of it as typed against an older state shifts it, and answered `held` where the shell holds it as it holds any burst — and at the shell's stop, behind the window, and at the page's close, each waiting for it before the session ends; refused `not_followed` `{after, why, cause?}`, nothing written and nothing held, with `why` `burst` and the burst's `cause` — the hold's token, or the refusal's name — where the burst was not acked, `ahead` where a follower of the same burst before it was not acked, refused or held (a chord's writes are one step), `ack` where the burst's ack names no I-address its pieces resolve against, or they resolve to anchors of no form, `stop` where the shell's stop came before the burst's answer; `no_such_burst` `{after}` where no burst of that `id` reached the session's table within a second of the follower; a session that ends under a follower — a death, or the stop or the page's close past its bound — answers it as a call on the ended session",
        fields: &[req("burst", "string"), req("offset", "number"), req("width", "number")],
    },
    Shape {
        name: "FollowerAnchors",
        open: false,
        doc: "a DELETE FOLLOWER's `anchors` (§3c.6; the `op` row's `after` on a `delete`, or a `CloseFrame`'s; D6 BM-34, BM-73): an undo's `delete` of words of a burst the board has not answered yet, handed to the shell with the burst and sent once its ack lands — `Anchors`' form, save that an anchor that is one of those words is an `AnchorPiece` and an ispan of `span` holding some of them a `BurstPiece`, every piece's `burst` the follower's own `after` (else `malformed_args` naming `anchors.before`, `anchors.after` or `anchors.span`; a piece of another form, or anchors of no form, `anchors`), the whole as given within the board's frame cap as compact JSON; at the burst's ack each piece is resolved to the I-address, or the I-span, the insert's `ack_addr` names advanced by its `offset`, and the delete is sent with the anchors resolved, which the shell shifts it by where the board refuses it as typed against an older state; where its burst is not acked it is refused `not_followed`, nothing written and nothing held",
        fields: &[req("before", "string | AnchorPiece | null"), req("after", "string | AnchorPiece | null"), opt("span", "({ start: string; width: string } | BurstPiece)[]")],
    },
    Shape {
        name: "CloseFrame",
        open: false,
        doc: "one frame a `close(session, after?, frames?)` carries (§4b.1's `close` row; §3c.6): a frame the page composed and had not dialed when it closed the session — at a tab's close, one post carrying them all — the `op` row's session form without its `session`: `frame` the wire frame, never of the `/op-at` form; `anchors` its `Anchors`, or a delete follower's `FollowerAnchors`; `after` the `id` of the burst it follows — a frame before it in the list, a burst the session sent by `op`, or one the close's `after` names, never a frame after it in the list. The close first waits for each burst its `after` names — dialed, its answer not yet seen — until that burst's call answers, an `id` that has not reached the shell within a second of the close waited for no longer; then for every follower write the session handed over, within the bound the shell's stop waits for them; then sends each frame in the list's order, each answered before the next is sent, whatever the one before it answered, by the path every `op` takes — the write door, a follower's wait on its burst, the hold, the shift by its anchors; waits for the followers again; and ends the session: the words are written or held in the order the page composed them, never refused for the close that carried them. An entry that is no object, a `frame` that is no object or of the `/op-at` form, or an `after` naming a frame after it refuses the whole close `malformed_args` naming `frames`, nothing waited on and nothing sent; a frame `op` would refuse is refused in its own `sent` entry (`CloseSent`)",
        fields: &[req("frame", "unknown"), opt("anchors", "Anchors | FollowerAnchors"), opt("after", "string")],
    },
    Shape {
        name: "CloseSent",
        open: false,
        doc: "`close(session, after?, frames?)` with `frames` — `sent` each frame's answer, in the list's order: the `op` answer — the board's ack or a read's document, or `held` (`HeldAnswer`), its line kept on disk under the principal and listed by the next session's `held(session)` — or `{refused: Refusal}`, `op`'s own refusals among them; once the session no longer stands — a frame's send met the death signal, or the shell's stop past its bound or another close ended it — each frame after is `{refused}` with what a call on the ended session meets (`session_died` with the death's reason), unsent, and the session is ended no second time; each frame held, refused or unsent is said in the shell's own window too; without `frames` the close answers `Empty`",
        fields: &[req("sent", "unknown[]")],
    },
    Shape {
        name: "HeldEvent",
        open: false,
        doc: "`held(board, session, {doc, held, state, cause?, hands?, again?, landed?})` (§4b.2) — a document's held state as it moves, always under the session it is about (never the guest face, P39); `held` the count of lines still held on the document, `cause` the line's cause — the hold's token while `holding`, the refusal's token while `refused`; while the document's first line awaits the person's act, `refused` or `moved`, every event for the document says that line's state, whatever line it is said for — a burst held behind it, a line kept or told behind it, a landing — the lines behind it changing `held` alone, while the `op` answer names the burst's own cause (`HeldAnswer`; skep #974); `hands` with the `moved` state, EACH HAND ONCE, read off the `under=` rows since the burst's typed state or the person's last `send` on the document, whichever is later (a document moved again after that `send` names only the hands since it; one the board refused again with no row since names again the hands the face that `send` acknowledged named, read from where it read them, with `again`, true, beside them, never no hand — skep #989), for the verdict the document stands on now: a session told, or listed, an earlier move's hands hears the current move's, read for it, never the earlier ones again (skep #973) — the board's refusal of it as typed against an older state (`arrangement_moved`), at its first dial or at a resend, where the shell could not shift the burst through the change exactly (no anchors, a delete or a rearrange without its span, an anchor lost or at two places, the span between them cut or refilled), is the one route to `moved`; a burst it shifts is sent again and lands, no `moved` said; a shift whose live read the board gave no answer to is not tried and says no `moved`, the document `holding` until the board answers; the resend's read judges only whether the line's own write landed (§3c.5); emitted at a hold's start, at each line's resolution or drop, and at each state the resend moves the document through — the one document a resend the board's silence cut back to `holding`, the documents the pass did not reach said nothing (skep #863) — never when a principal's file is read at its session's open, whose lines `held(session)` lists, nor for a line a call enters, shifts and settles within itself, whose ack the `op` answer carries; `landed` on the event that says a line kept after its `op` answered `held` — its ack at a resend, the landing the resend's read found, a drop's read that found it landed — that line's one entry (`LandedLine`), said on that event whatever the event last said, so a keep that leaves the state and count as they stood is said all the same, and never said again: the one place the page learns a resent line's ack (skep #968), and a page that was not listening as it was said learns of the landing as it does with no event, the line gone from `held(session)`, the feed's `drafts` row at the landing's `at`, an `image` read showing the words; `sendable` with the `moved` state, as the document's first moved line's row carries it (`HeldRow`; skep #867), the event sent again, its hands named, where the answer moves to or from true — a row that names the document, a read after an unanswered one, or the first test after a launch, the probe after a session's open — and never for false against absent, the page holding its act inert on both; `unwritable`, with `unwritable_class` always beside it, while a line of the document stands on no file, the refusal it waits behind in the words the `op` answer spells it (`HeldAnswer`), and absent once none does — within one probe of the retry writing the document's lines, the event said again under each session of the principal with its state, cause, hands, `again` and `sendable` as last told — a session told nothing of a document that stands moved, or told another move's hands, hearing it with the hands read for it, or the one hand `unread` or `unknowable` (skep #972, #973, #989) — so the page's face for a line this device could not keep lifts as the copy lands (§3c.3; skep #860)",
        fields: &[req("board", "string"), req("session", "string"), req("doc", "string"), req("held", "number"), req("state", "'holding' | 'sending' | 'kept' | 'refused' | 'moved'"), opt("cause", "string"), opt("hands", "Hand[]"), opt("again", "true"), opt("sendable", "boolean"), opt("unwritable", "string"), opt("unwritable_class", "'full' | 'read_only' | 'other'"), opt("landed", "LandedLine[]")],
    },
    Shape {
        name: "LandedLine",
        open: false,
        doc: "one held line that left the store kept, as the `held` event names it (§4b.2; skep #968, #998): `held` the line's ordinal, the one the `op` call's `held` answer named; `burst` the envelope `id` the page sent on the frame (A-60), absent where it sent none; `at` the position the board took the line at — its ack's `at` (A-62, A-63), or the position the resend's read found its landing at — absent where the read found it under a reclaimed history; `at_most`, present only where `at` is absent, the position the read that found the line's words standing answered at, the landing at or before it, so a read at or past it holds them — the bound of a landing found under a reclaimed history, never a position the board took this line at; `addr` the first I-address the line's words were minted at — an insert's `ack_addr` (A-63), or, for a landing the read found, the one an `image` of its site at that read's position names — absent for the other kinds and where neither names one: the page reads the image there for those",
        fields: &[req("held", "number"), opt("burst", "string"), opt("at", "number"), opt("at_most", "number"), opt("addr", "string")],
    },
    Shape {
        name: "Hand",
        open: false,
        doc: "one hand whose row moved a held document (§3c.5): `own` this store's own key with its fingerprint, `other` another key with its fingerprint and its label rendered inert — the one the shell's key store holds for it, else the one the account's verified credential records give it, another device's key thus named by its enrolled label, and absent where neither names one (skep #869) — `bare` an unsigned hand under local trust, `lost` a row whose testimony the board lost — the data of the three forms the moved face draws, the strings `ux/copy.md`'s; `unread`, the one hand, where no page of the rows named them after a real verdict — the board gave the read no answer or answered it with no page (a refusal), the read met the death signal, or none was made at a board not answering or an own node stopped — the hands not read yet, never `lost`, read again as the shell's walk meets the document, under every session told or listed them so, and the `moved` state said once more with them (skep #863, #972, #973); `unknowable`, the one hand, where the board has reclaimed the history the read asks for (`410 history_reclaimed`): its floor never moves down, so no read can name them and none is made for them again, a later verdict, after the person's `send`, read afresh from its own position (skep #989)",
        fields: &[req("key", "HandKey"), opt("fingerprint", "string"), opt("label", "string")],
    },
    Shape {
        name: "Resolve",
        open: false,
        doc: "`resolve(session, {held, act})` — the person's act on a held line: `send` at a refused ispan's face or a moved document's, handing the document's waiting lines back to the probe, and refused `not_resolvable` on a line holding, which the probe sends; `drop` on any line, a holding one among them, with every later line of its document; neither act on a line a resend, or a first dial's shift within its call, has out for its dials, refused `not_resolvable` (skep #983); answered `{}`, save a `drop` under a session that may write of a line marked `sent` that is holding or handed over as `answers_lost`, which reads for the line's landing first unless the shell knows no dial of it left this device (§3c.4; skep #866, #983): a landing found keeps the line, nothing dropped, the lines behind it going out in order, answered `{kept: true}`; none that could be its landing drops it; a read that cannot tell drops nothing, refused `landing_unread` (`LandingUnreadRefusal`); a read the death signal met ends the session, `session_died`; and save a `drop` that takes lines that may have landed — each marked `sent`, unless the shell knows no dial of it left this device, with no read of the drop's own ruling its landing out: a refused ispan's or a moved document's line, the keyless session's discard, a line behind the one the drop read — answered their ordinals in `k` order, `{may_have_landed: [k, …]}` (skep #993): the lines are dropped all the same, and a landing that stands shows in the feed's next `drafts` row and the next `image` read — the page takes the outcome from the answer, the `held` event saying `kept` with `held: 0` after a drop as after a keep",
        fields: &[req("session", "string"), req("held", "number"), req("act", "'drop' | 'send'")],
    },
    Shape {
        name: "AnotherWindowEvent",
        open: false,
        doc: "`another-window(board, another_window)` (§3c.3; skep #827, #828, #873) — another shell's hold on the board's held store, at each edge of that state: `true` where a session's open or a probe finds another shell over the data directory holding a lock of the store, the pending directory's or the board's own — every write at the board refused `another_window` from then, nothing held and nothing sent — and `false` where this shell takes the locks, the pending one's and the board's own where a term has read, at a later session's open or at a probe; emitted once at each edge, and never at an open or a probe that finds no change — the `session` answer's `another_window` gives the state as a session opens",
        fields: &[req("board", "string"), req("another_window", "boolean")],
    },
    Shape { name: "Ispan", open: false, doc: "one ispan of a selection or of a past state's arrangement (`Past`), ispans in V-order (P51): `width` positions of the document `origin`'s content I-space from the ordinal `i_start` — but in `Past`'s `state` and `sent`, the core's ispans, `origin` is the trunk whatever chain minted the words: a member's own words stand there as the trunk's positions of the same ordinals, which is no identity of theirs; `Past`'s `written` names a member as the `origin` of its own words", fields: &[req("origin", "string"), req("i_start", "number"), req("width", "number")] },
    Shape {
        name: "PublicationStanding",
        open: false,
        doc: "`publication.standing(session, {draft, doc, also?})` — A DRAFT's STANDING READ ALONE (skep #864): where the draft stands against its document, in the members the panel carries, read before the person starts publishing and so with no panel composed, none left standing and none disturbed, no event said and nothing held: `base` the base the board records for the draft in `doc`'s chain, `standing` that base typed against the document's head, `head` where it is `behind` the trunk's newest member, the version the draft's corner names, `left_behind` the drafts of the family its publication leaves behind by address — every draft `also` names, then, where it becomes the head (`at_head`, `first`), every other draft of the person's own account, never a sub-account's, whose recorded base is this draft's. It is a read: it asks no write door, so a second window reads it; a session with no key is refused `write_in_bare_session`. A draft the board records no base for in `doc`'s chain is refused `base_unrecorded {draft, doc, reason}`, a `doc` of another chain among them — `other_chain` — as `publication.open` refuses it",
        fields: &[req("base", "string"), req("standing", "BaseStanding"), opt("head", "string"), req("left_behind", "string[]")],
    },
    Shape {
        name: "PublicationPanel",
        open: false,
        doc: "`publication.open(session, {draft, also?, doc?, mint?, claim?, selection?, notes?, readable_drafts?, published?})` — THE PANEL: the composition's first steps run by the shell (`enumerate` → `panel` → the price), every member DATA with a code or a kind and never a string a person reads; the names this answer goes by: `statement` its own, which no other ever has, the one a `publication.confirm` says its yes is to, and `draft` the draft it is of; of the arguments, `draft` the RENDERING draft, `also` the OTHER private drafts of the person's own whose words this publication re-mints as the document's own beside it (the Nelson way — the family: the staging draft and the alternatives made from it, never the notes), each keeping its own records; the draft's BASE the shell's own read off the board, never the page's — the base the board records for the draft, the version its `stage` copied (the bare document while the chain is empty) or the member its newest publication made — so the shot lands after it, or as its daughter where the trunk has moved past it; a draft the board records no base for is refused `base_unrecorded {draft, doc, reason}` — `reason` `no_record` (minted and never staged), `other_chain` (a base in another document's chain) or `free_standing` (an alternative of a draft with no base) — the one refusal of a base, every standing of a recorded one told; `rows` the sets in the RULED order — own, notes, private, public by address; `read_with` per published document of the person's own account, never a sub-account's, whether the edition is read with it now; `count` at the switches' DEFAULT — every private row OFF — and every window awaiting its answer, which counts toward nothing; `price` the five terms against their caps, as the request would stand with every window part a record names taken by its counterpart and every other kept private; `windows` the own-origin windows, each in its PARTS with the answers each part admits (B3-S11 P2 (i)), the drafts `also` names EXCLUDED; `parts` what each part's answer brings, the answered row's clause's data; `inherited` per draft `also` names, in its order, THE STATEMENT's count — the passages first written in it (B3-S11 P2 (i)); `merge_records` per named draft whose ispans of the selection hold any, in the selection's order, the merge records the publication leaves out — no publication publishes a merge record, so a journal's records stay private and its arrangement keeps them, and a selection of merge records alone is refused `only_merge_records {draft}`, as a draft that is a file tree's record is refused `tree_record {draft, tree}`, an import alone publishing one, and a `doc` that is a file of a published project of the person's own account `project_file {doc, project, follows, why}`, and a draft that belongs to a change of a project, or that quotes a passage written in a document that does, and a `doc` on which the person handed a change in, `of_a_change {doc, is, owner, draft, passages, link, published_in, unknown, why}` (`change_not_known {doc, why}` where the board does not say), no file of a project published by itself; `edition_links` how many of the document's own links lie on the words this publication re-inserts — the ⟨n⟩ of the link-sets design §5.2's line \"⟨n⟩ of ⟨E⟩'s own links on these words stay on this draft's earlier words\", read once at the open, nothing written for them and no answer changing it; `p3_stands` whether P3 stands (E4 1.4): a private row holding a link not unchanged since the recorded base, the formatting line's marks or listed removals, a re-offered original, a public row's link on words this version publishes as new, or `edition_links` above zero — where none stands, P2's own line says the links stayed private; `standing` the base TYPED against the document's head before any act — `at_head`, `behind` (told and never refused: the shot lands the base's daughter, the head unmoved, `head` beside it the trunk's newest member, the version the draft's corner names), `first` (the bare document, its chain empty) or `superseded_first` (the draft was begun from the bare document and version 1 has since been published: told, never refused — the shot lands beside version 1 as its daughter, the head unmoved) — absent at the mint form; `left_behind` the drafts of the family this publication leaves behind, by address: every draft `also` names, then, where it becomes the head (`at_head`, `first`), every other draft of the person's own account, never a sub-account's, whose recorded base is this draft's — empty at the mint form; `hold` where a HELD publication of this draft stood and is re-opened as it stands, with the switches and answers the page last sent it (item 1 (a)), its standing typed again — a re-open, held or standing, only where every member the open passes is the panel's, a member left out read as the panel's own, and else refused `other_panel` (`OtherPanelRefusal`) naming the panel's `doc` or `mint`, nothing read (skep #979), save that the document a mint-form panel's own publication made is opened as `doc` in its place; `restated` at a re-open alone, where the draft changed since its publisher was last told of it: what changed, as the confirm would have re-stated it (`Restated`), the panel, its count and its price being of the draft as it stands, so the next confirm says none of it again; `not_chosen` present where a part was chosen, by a `selection`, and that says that one was: the stretches of the draft that are no part of this publication, `[]` where the part is all of it — an open that passes no selection over a panel of a part keeps the part; `already_published` where a new page is asked for of a draft that has gone out, whoever published it and whenever, and where another draft's publication put out this panel's words since (`AlreadyPublished`): the confirm is refused by it; where it cannot be told whether the draft went out, the open is refused `gone_out_unknown` instead, a halt that says why and what gets on from there; `unsettled` THE OPEN GAPS of a merge that came into the draft, by whatever way, and that nobody has settled (`UnsettledGaps`): a confirm publishes none of it before they are",
        fields: &[req("statement", "string"), req("draft", "string"), req("rows", "PublicationRow[]"), req("formatting", "Formatting"), req("read_with", "Record<string, boolean>"), req("count", "Count"), req("price", "Price"), req("windows", "Window[]"), req("parts", "PartCounts[]"), req("inherited", "Inherited[]"), req("merge_records", "MergeRecords[]"), req("edition_links", "number"), req("p3_stands", "boolean"), opt("standing", "BaseStanding"), opt("head", "string"), req("left_behind", "string[]"), opt("hold", "Hold"), opt("restated", "Restated"), opt("not_chosen", "DraftStretch[]"), opt("already_published", "AlreadyPublished"), opt("unsettled", "UnsettledGaps")],
    },
    Shape {
        name: "PublicationRow",
        open: false,
        doc: "one set of the panel: `home` the set, `kind` own, notes, private or public with whether the edition is read with it, `label` the home's first line (rendered INERT, AUTH-5.2), `links` the row's offered links BY ADDRESS, `types` the fold by type with each type's count and its far documents, `line` the five counts P3's lines are drawn from, `read_through` the private move's share where the row stays OFF, `unchanged` the row's links UNCHANGED SINCE THE RECORDED BASE (E4 1.1: made before the version the request's `base` names, every word it touches on the selection held by that version, none new) BY ADDRESS, in `links`' order, `fold` the two counts (E4 1.8) — a private row whose every link is unchanged is drawn compact, one with any changed whole, folded by change; where the base is no version member nothing is unchanged — and `changed_types` and `unchanged_types` the same fold by type as `types` over each side of `fold` alone (E4 1.3): a row folded by change draws its head's type counts and far documents from `changed_types`, not `types`, and the line under it from `unchanged_types`, a far document reached from both sides standing in both",
        fields: &[req("home", "string"), req("kind", "RowKind"), req("label", "string"), req("links", "string[]"), req("types", "TypeFold[]"), req("line", "RowLine"), req("read_through", "number"), req("unchanged", "string[]"), req("fold", "RowFold"), req("changed_types", "TypeFold[]"), req("unchanged_types", "TypeFold[]")],
    },
    Shape { name: "TypeFold", open: false, doc: "the links of one type among those a row's fold by type takes: the type's address, how many of those links carry it, each far document they point into in address order", fields: &[req("ty", "string"), req("n", "number"), req("far", "string[]")] },
    Shape { name: "RowFold", open: false, doc: "a row's links counted by the fold's test (E4 1.8): `unchanged` those unchanged since the recorded base, `changed` the rest", fields: &[req("unchanged", "number"), req("changed", "number")] },
    Shape {
        name: "RowLine",
        open: false,
        doc: "the five counts of a row's line: ⟨p⟩ links with an end into a private document, ⟨d⟩ links with an end wholly on words of the draft the selection leaves out, ⟨c⟩ links with an end running past the selection's cut, ⟨t⟩ links typed by a private document, ⟨u⟩ revisions of links already published, not offered",
        fields: &[req("p", "number"), req("d", "number"), req("c", "number"), req("t", "number"), req("u", "number")],
    },
    Shape {
        name: "Formatting",
        open: false,
        doc: "the formatting line: `marks` the line's marks by address, `cut` how many ispan past the selection's cut, `removals` the held removals' job list — the spent and the off-selection dropped, the ⟨r⟩/⟨e⟩ split by `remake`",
        fields: &[req("marks", "string[]"), req("cut", "number"), req("removals", "Removal[]")],
    },
    Shape {
        name: "Removal",
        open: false,
        doc: "one held removal on the job list: `record` the `3.24` record in the draft, `mark` the published mark it names, `mark_value` the mark's value as stored, `on_selection` whether the mark is on the selection's words, `spent` whether a retraction of it already stands, `remake` the formatting-line mark that re-makes it, where one does; `original` the person's own original the mark stands for — the `old` of the mark's accept claim, found from the copy — where the mark is of the formatting types and such a claim stands, which the one commit ENDS with the mark through the request's `originals` rider (outside the signed body), null for a mark of another type or one with no original standing; `rest` the original's words no copy ever covered, kept formatted by a fresh mark of its type in the one commit, empty where none",
        fields: &[req("record", "string"), req("mark", "string"), req("mark_value", "LinkValue"), req("on_selection", "boolean"), req("spent", "boolean"), req("remake", "string | null"), req("original", "string | null"), req("rest", "StoredIspan[]")],
    },
    Shape { name: "LinkValue", open: false, doc: "a link's value as stored: the three slots as spans, and the position of the commit that minted it — null where the board serves none", fields: &[req("from", "LinkSpan[]"), req("to", "LinkSpan[]"), req("ty", "LinkSpan[]"), req("at", "number | null")] },
    Shape { name: "LinkSpan", open: false, doc: "one span of a stored slot: its start and its width in their dotted spelling (wire.md §Value encodings)", fields: &[req("start", "string"), req("width", "string")] },
    Shape {
        name: "Count",
        open: false,
        doc: "`publication.count(session, {switches, answers})` — THE COUNT: PUB-3.8's four numbers as DATA (DECISION 5) — ⟨l⟩ the switched-on sets' `links` entries plus the `read_with` entries, ⟨n⟩ the formatting line's marks that re-make nothing, ⟨r⟩ the `retract` entries no re-make covers, ⟨e⟩ the re-makes — `claim` whether the one write carries the edition claim, `read_with` the entries the switches need: each switched-on row's destination other than the member, once, where the edition is not already read with it; `supersede` THE SUPERSESSION CLAIM the one write carries — the published daughters the draft's merge marker names, each one claim in the commit marking the daughter superseded by the member (the slot's merge form, B3-S11's THE MERGE SCENE) — composed by the shell off the board's marker alone, never session memory, at the open and again at a confirm that finds the draft's base or its merge marker moved (`Restated`) or a `merge.land` over a panel read under another marker (`MergeLanded`), and ONLY where the marker's head is the trunk's head as read there: empty at an unmarked draft, at a marked draft behind the head, at a draft-side merge, whose side is a private draft no public claim supersedes, and at a fork's merge, whose side is no member of the document's chain",
        fields: &[req("l", "number"), req("n", "number"), req("r", "number"), req("e", "number"), req("claim", "boolean"), req("read_with", "string[]"), req("supersede", "string[]")],
    },
    Shape {
        name: "Price",
        open: false,
        doc: "THE PRICE: the seven terms against their caps. Two are the request's own shape, judged by the shell with no read, a frame past either parsing nowhere — `lists` how long each list is, in this order: `ispans`, `places`, `links`, `retract`, `read_with`, `originals`, `supersede`, `stretches`, `also` and `also_places`, the last the most places any one of its entries carries (`ispans`, the `places` beside them and each draft's own in `also_places`, 65,536 each, the board's number for what one frame places; `links`, `retract`, `read_with`, `originals`, `supersede`, `stretches` and `also`, 4,096 each) and `body` the signed body (8 MiB). Five are held to THE BOARD's numbers, read off its `publish_cost` answer in one read at `open` and at each `count`, the shell keeping no copy of any: `values` the distinct draft-native positions, counted by the shell and held to the positions budget the board answers (1,048,576); `units` the units the board counts those positions as — an atom, or a whole run of single bytes, each two records of the commit — held to the units budget it answers (131,072), the two the board refuses a shot `too_many_values` past — the board stops counting at the first unit past its budget, so `over` names `units` by 1 there, a floor and never how many units the draft holds; and `reads` the in-lock reads and `bytes` the staged bytes as the board prices the request, each held to the budget the board answers beside it (708,608 reads, 64 MiB) and neither summed by the shell; and `entry_reads` the entries' reads over the homes — the person's link-holding homes × the `links`, `originals`, `read_with` and `supersede` entries, one term of `reads` — which the board holds by itself to the entries' budget it answers (65,536 entry reads), so a request inside the reads' budget may be past this one, and `over` then names `entries`. `units`, `reads`, `entry_reads` and `bytes` are `0` where the panel holds no request to price, and where a list or the body passes its cap and the board is not asked — `values` is then judged against nothing. `over` is each term past its cap with how far: a non-empty `over` is refused `over_cap` at `confirm` BEFORE THE WRITE IS SENT (P13); `count` re-runs it over the rows as switched, so the caps are decided at P3 as a set flips. Where the board cannot be asked the call answers the read's own refusal and no price",
        fields: &[req("lists", "number[]"), req("body", "number"), req("values", "number"), req("units", "number"), req("reads", "number"), req("entry_reads", "number"), req("bytes", "number"), req("over", "PriceOver[]")],
    },
    Shape { name: "PriceOver", open: false, doc: "one term of the price past its cap, and by how much", fields: &[req("term", "Term"), req("by", "number")] },
    Shape {
        name: "PublicationPriced",
        open: false,
        doc: "`publication.price` — THE PRICE WITH NO PANEL STOOD: what the board prices a publication at, and the five budgets it holds it to, each the board's own number as its `publish_cost` answered it in the call's one read of it — `read_budget` what `price.reads` is held to, `entry_budget` what `price.entry_reads`, `byte_budget` what `price.bytes`, `unit_budget` what `price.units` and `position_budget` what `price.values` — each `null` where the board was not asked: a list or the body past a cap a frame must be inside to parse, or a panel whose request is inert. The call has two forms, told apart by `ispans`. THE PANEL FORM, `publication.price(session, {draft, also?, doc?, mint?, claim?, selection?, notes?, readable_drafts?, published?, switches?, answers?})`, takes `publication.open`'s members and `publication.count`'s: the panel is composed afresh for them, keyed by `switches` and `answers`, and priced as a count prices it, so `price` is the one `publication.open` answers for the same members, and `publication.count`'s under the same switches and answers. THE FRAME FORM, `publication.price(session, {ispans, …})`, takes a publication's own frame, every member but `session` under its wire name — `doc`, or `mint: true` with `account`; `ispans`; and where carried `claim`, `base`, `base_extent`, `draft`, `also`, `keep_base`, `require_head`, `stretches`, `places`, `also_places`, `links`, `retract`, `originals`, `read_with`, `supersede` — priced as it is given, nothing composed and no draft standing: `price.body` is then the frame's own bytes and `price.values` the positions its ispans name in the drafts it names, and the board's refusal of the frame is the call's. The call writes nothing, stands no panel and reads none: a standing or a held panel of the session's stays as it was",
        fields: &[req("price", "Price"), req("read_budget", "number | null"), req("entry_budget", "number | null"), req("byte_budget", "number | null"), req("unit_budget", "number | null"), req("position_budget", "number | null")],
    },
    Shape {
        name: "Window",
        open: false,
        doc: "one window P2 (i) asks its answers at: an ispan of the selection that windows an unpublished draft of the person's own or, at a merge, another account's unpublished document (skep #932; a published origin is never asked) — the drafts `also` names EXCLUDED, their ispans re-minted as the document's own words and not windowed (their count is `inherited`) — `ispan` the ispan's index in the selection, `origin` and `width` the ispan's own, `owner` the origin's account, `i_start` WHERE IN ⟨origin⟩ THE PASSAGE WAS WRITTEN (the ispan's first ordinal in ⟨origin⟩'s I-space), `parts` the stretches the draft arranges of it, cut where a record of a draft the person reads names its words as published, each answered on its own and re-read at every open; NO ANSWER PRE-SELECTED (P50), and a window awaiting its answer counts toward nothing",
        fields: &[req("ispan", "number"), req("origin", "string"), req("owner", "string"), req("i_start", "number"), req("width", "number"), req("parts", "Part[]")],
    },
    Shape {
        name: "Part",
        open: false,
        doc: "one part of a window — the key `answers` take is `⟨ispan⟩.⟨part⟩` — `from` its words on ⟨origin⟩'s chain, `ordinal` where the draft arranges its first word, `admits` the answers it takes: where a record names its words as published, `record` that record and `to` the published words it names — THE COUNTERPART — and `admits` the counterpart (\"window them from version ⟨j⟩\") and `drop` alone, a placeholder over words anyone reads at the published version being no answer; where none does, `publish_first`, `drop` and `keep_private`, `publish_first` not at another account's words, which are not the person's to publish",
        fields: &[req("part", "number"), req("from", "StoredIspan"), req("ordinal", "number"), req("admits", "OriginAnswer[]"), opt("record", "string"), opt("to", "StoredIspan")],
    },
    Shape {
        name: "WindowPart",
        open: false,
        doc: "one window part as the landing names it — a part that needs an answer in `window_parts_owed`, or an answer given in `MergeLanded.answers`: `ispan` and `part` its key as `publication.confirm` takes it (`⟨ispan⟩.⟨part⟩`), `words` its first words (`null` where the merger may not read them) and `after` the words it stands after in the merged text (`null` at the start, empty where the words before are not readable), each rendered inert; `ordinal` its first position in the merged text; `origin` its origin, `owner` that origin's owner where it is not the person; `span` its words on the origin's chain; where a record names them as published, `record` the record, `counterpart` the published words it names and `version` ⟨E.j⟩, the member that publishes them; `sides` each published side of the merge whose version shows the part as a placeholder; `admits` the answers it takes; `answer` the answer given, where one stands; `named_since` whether a record named the part only after its answer was given (PUB-3.108)",
        fields: &[req("ispan", "number"), req("part", "number"), req("words", "string | null"), req("after", "string | null"), req("ordinal", "number"), req("origin", "string"), req("owner", "string | null"), req("span", "StoredIspan"), req("record", "string | null"), req("counterpart", "StoredIspan | null"), req("version", "string | null"), req("sides", "string[]"), req("admits", "OriginAnswer[]"), req("answer", "OriginAnswer | null"), req("named_since", "boolean")],
    },
    Shape {
        name: "WindowMisfit",
        open: false,
        doc: "one answer of `skep merge --publish`'s the landing cannot place: `flag` the answer (`window`, `leave_out`, `keep_private`) and `key` its address; with `second`, two answers name the same words; without it, the answer fits nothing here, `published_in` the versions that publish the words of an origin the answer named where a record names all of them",
        fields: &[req("flag", "'window' | 'leave_out' | 'keep_private'"), opt("second", "'window' | 'leave_out' | 'keep_private'"), req("key", "string"), req("published_in", "string[]")],
    },
    Shape { name: "LeftPrivate", open: false, doc: "a private set the landing left out, as `merge.land`'s acknowledgment and refusal name it (`stayed private: ⟨links⟩ links in ⟨set⟩ — your next version offers them again`)", fields: &[req("set", "string"), req("links", "number")] },
    Shape { name: "MergeDefault", open: false, doc: "one of the merge's places left as it was laid with nobody's choice, of which no landing has any: `id` its gap, `kind`, `after` and `before` its anchors, `placed` as placed, `spots` each side's place at a `moves` gap of one set of words two sides placed at two places, `removed` each removal a `line` gap names", fields: &[req("id", "number"), req("kind", "'order' | 'anchor' | 'corner' | 'cut' | 'collision' | 'moves' | 'line'"), req("after", "string | null"), req("before", "string | null"), req("placed", "GapPlacement"), opt("spots", "GapSpot[]"), opt("removed", "GapRemoved[]")] },
    Shape {
        name: "PartCounts",
        open: false,
        doc: "what one window part's answer brings — the data of the answered row's clause (B3-S11 P2 (i)), the words the page's: the part by `ispan` and `part`; taken by its counterpart, `marks` the formatting line's marks on the published words, which go out with them, and `links` the private rows' offered links on them, offered next; kept behind a placeholder, `kept_marks` the person's formatting marks on its words, which stay in the draft until a version shows them; zeros at a part left out or awaiting its answer",
        fields: &[req("ispan", "number"), req("part", "number"), req("marks", "number"), req("links", "number"), req("kept_marks", "number")],
    },
    Shape {
        name: "Inherited",
        open: false,
        doc: "THE STATEMENT's count for one draft `also` names (B3-S11 P2 (i)'s statement before the act — \"⟨n⟩ passages first written in ⟨D⟩ publish as ⟨E⟩'s own words; ⟨D⟩ keeps a record of where they went\" — the statement itself the page's): `draft` the draft, `passages` ⟨n⟩ — the selection's ispans of that origin, consecutive ispans of one origin in the selection's V-order counted once; the rendering draft's own words are counted nowhere",
        fields: &[req("draft", "string"), req("passages", "number")],
    },
    Shape {
        name: "MergeRecords",
        open: false,
        doc: "the merge records of one named draft the selection holds, which the publication leaves out — the data of \"⟨n⟩ merge records in ⟨label⟩ stay private and are not published with it\" (one: \"1 merge record in ⟨label⟩ stays private and is not published with it\"), the statement the page's: `draft` the draft the records were written in, `n` ⟨n⟩",
        fields: &[req("draft", "string"), req("n", "number")],
    },
    Shape { name: "StoredIspan", open: false, doc: "a content I-span: `chain` the content chain (`document.0.1`), `first` its first ordinal, `width` its positions", fields: &[req("chain", "string"), req("first", "number"), req("width", "number")] },
    Shape { name: "Hold", open: false, doc: "a HELD publication re-opened (item 1 (a)): `since` when the panel was put behind another, in unix milliseconds", fields: &[req("since", "number")] },
    Shape {
        name: "Switches",
        open: false,
        doc: "`publication.count` and `publication.confirm` — the rows' switches: `on` the private rows switched ON by home, `destinations` per switched-on row its `Destination` — the member the shot mints, or another published document of the person's own account, never a sub-account's, one pick away — the member where unnamed; a home no private row holds, or a set that is no published document of the person's, is refused `malformed_args`",
        fields: &[req("on", "string[]"), opt("destinations", "Record<string, Destination>")],
    },
    Shape {
        name: "Acknowledged",
        open: false,
        doc: "`publication.confirm` — THE ACKNOWLEDGMENT: `member` the member minted (`E.1` of the edition at the mint form), `edition` the edition minted at the mint form, `claim` whether the edition claim rode in the write (the request's own, echoed), `supersede` the daughters the write claimed superseded — the panel's `count.supersede` as sent, less a daughter an active claim of the person's own already named, which the board skips and the request leaves out — `at` the commit's position, `via` how it was reached — `answer` the frame's own ack or the memo of the one re-ask, `twin` `already_published` READ AS THE ACKNOWLEDGMENT (the landed test passed at the member the refusal named), `records`, `walk` and `edition_claim` a lost answer's landed test; the page lands at P5; and what the check for secrets says of the words that went out: `let_pass` each value that a line of the owner's let pass (`LetPass`), `not_looked_into` words beside them that the board withholds, and `none_found` the sentence that none of the kinds it knows was found, null where one was let pass — the three left out where a lost answer was read back by another run's landing; `not_chosen` present where a part was chosen: the stretches of the draft that this version does not hold because they were not (`DraftStretch`); `lacks` present where a request whose answer was lost was found again and the draft has gained words since: each stretch of it that this version does not hold (`DraftStretch`); where the draft carried a merge that went out with it, `record` the merge record's link, or `unrecorded` why it could not be written, the version standing all the same",
        fields: &[req("outcome", "'acknowledged'"), req("member", "string"), req("edition", "string | null"), req("claim", "boolean"), req("supersede", "string[]"), req("at", "number"), req("via", "AckVia"), opt("let_pass", "LetPass[]"), opt("not_looked_into", "string[]"), opt("none_found", "string | null"), opt("not_chosen", "DraftStretch[]"), opt("lacks", "DraftStretch[]"), opt("record", "string"), opt("unrecorded", "Refusal")],
    },
    Shape {
        name: "LetPass",
        open: false,
        doc: "a value that looks like a secret and goes out all the same, since a line of the account's owner lets that exact value pass: `kind` what it is in words, `draft`, `line` and `position` its place, each null where it has none, and `by` the address of the line, by which the owner takes it back; never a word of the value",
        fields: &[req("kind", "string"), req("draft", "string | null"), req("line", "number | null"), req("position", "number | null"), req("by", "string")],
    },
    Shape {
        name: "DraftStretch",
        open: false,
        doc: "one stretch of a draft, told by where it stands and never by what it says: `ordinal` the V-ordinal of its first position, `width` its positions — `retrieve_v` over `1.⟨ordinal⟩`, `width` wide, reads it — and `origin` the document its words were written in: the draft itself for words typed there, the published document for words a version of it holds already, another document for a passage quoted from it",
        fields: &[req("ordinal", "number"), req("width", "number"), req("origin", "string")],
    },
    Shape {
        name: "AlreadyPublished",
        open: false,
        doc: "the publication that the words of a panel's draft went out by: `member` the version that holds them and `doc` that version's document; `own` whether it was this draft's own, and else another draft's, which named this one in `also`; `lacks` the stretches of the draft that the version does not hold; `ways`, where a new page was asked for of a draft that has gone out, how it goes on, each way a list of calls to make in order (`WayStep`): `next_version` puts what is new out as the page's next version, taking nothing off the page and, where a part was chosen, making nothing else of the draft public, and is absent where the version lacks nothing of what was asked for; `own_page` gives the text a page of its own, and is there only where it holds no word of the page",
        fields: &[req("member", "string"), req("doc", "string"), req("own", "boolean"), req("lacks", "DraftStretch[]"), opt("ways", "{ next_version?: WayStep[]; own_page?: WayStep[] }")],
    },
    Shape {
        name: "WayStep",
        open: false,
        doc: "one call of a way on (`AlreadyPublished`): `call` its name — a call of this bridge, or the board's op `stage` or `copy` — and `with` its arguments, `from_` the wire's `from`; an argument `$stage.addr` stands for the address that the way's `stage` answers, and `$last.at` for the `at` of the answer to the step before, as `$last.into` and `$last.as_of` stand for those members of it; a `publication.open` is then confirmed as any is",
        fields: &[req("call", "'stage' | 'copy' | 'publication.open' | 'merge.compose' | 'merge.land'"), req("with", "Record<string, unknown>")],
    },
    Shape {
        name: "Restated",
        open: false,
        doc: "`publication.confirm` — THE RE-STATEMENT: P4's RE-READ found the draft moved since the panel — `left` links gone or retracted, `superseded` links a claim of the person's superseded since, `came` links arrived, `removals_undone` and `removals_came` the held removals' job list moved, `selection` held ispans whose placement changed with where each stands now, `places` the whole places an ispan standing at more than one since the panel is carried at — or THE DRAFT'S BASE, its STANDING or its MERGE MARKER moved — NOTHING SENT (PUB-3.108; D4 (b′)): the page re-renders P2 from it and confirms again; `parts` the window parts named, un-named or named by another record since the panel — an origin published meanwhile — each `{ispan, part, record}` with the record naming it now, null where none does, its answer asked again unless it left the words out; `left_out` where the board refused an entry by its LINEAGE (B3-S11 P4) — its words already carrying its copy (`superseded`), or its original retracted (`retracted`) — the entry by its index, the original, the cause: the original left out of the panel from then on, the re-statement saying what the version now publishes, never the own-bug class alone; `race` where the re-statement follows the board's `kept_place_moved`, the newest row under the draft that refusal named — the rendering draft, or one `also` names — since the request's reads and its key, or a lineage refusal a change of the person's since those reads explains, the newest row under that change's home; `base` where the draft's recorded base differs from the panel's in member or extent — another publication of this draft, or a merge landed in it since the panel while it stood on another base, the landing recording the head it was composed on, which a moved standing need not show (`at_head` both times where the draft itself made the new head) — the base as the re-read read it, present only then: the panel re-composed on it and the claim on the marker as it stands (`Count.supersede`), so the next confirm sends against that base and the request's `base` is the member the panel was tested against; `marker` where the draft's merge marker differs from the one the panel was keyed on — a merge landed in the draft, withdrawn from it or undone out of it since the panel, none of which need move its base — the marker as the re-read read it (`MergeMarker`), null where the draft now carries none, present only then: the panel re-composed on it and the claim taken again from it (`Count.supersede`), so no version goes out under a claim the draft no longer carries or without one it now does, `merge.land`'s re-statement carrying it only where the marker moved again after the row's own test of it; at either, a panel of the whole draft takes the draft again as it stands, `selection` then empty, the ispans' indices no longer lining up, a draft emptied since keeping the held ispans, re-stated absent — a selection the page passed stays held, re-stated over what is left, and a confirm over one the draft has wholly left is refused `selection_not_arranged`, nothing sent; `added` THE WORDS THE DRAFT GAINED since its publisher was last told of it (`DraftStretch`), typed, put in the place of others, quoted, copied from another place of the draft or brought back, present only where there are any: words that only moved are none of them, nor are words a publication gave another address, nor a merge's records — a panel of the whole draft has taken them up, and the next confirm publishes them with the rest, held to all the rest is held to; at a part that was chosen none of them is in it; `windows` every window as it is keyed now (`Window`), present where the draft was taken again and a key names another passage than it did, or other words of it: an answer is keyed by these from here on; `not_chosen` present where a part was chosen, and that says that one was: the stretches of the draft that are no part of this publication; `standing` where the base's standing moved since the panel — a sibling's shot landing while it stood, `at_head` → `behind`, `first` → `superseded_first` for a draft begun from the bare document, whose shot then lands beside version 1 as its daughter, or a newer head while the draft stays `behind` — as the re-read typed it, the panel's own from then on, `head` beside it the trunk's newest member where it is `behind` (a re-read finding the base no longer recorded refuses as the open does, `base_unrecorded`); `let_pass` alone, every other list empty: nothing moved, and the version would give out values that a line of the owner's lets past the check for secrets, each named here before the act, and `not_looked_into` beside them the words that the board withholds — the next confirm sends; `statement` the name of what is said here, which the next confirm says its yes is to, and `draft` the draft it is of, both absent where a panel carries this as its `restated`, which has them itself",
        fields: &[
            req("outcome", "'restated'"),
            opt("statement", "string"),
            opt("draft", "string"),
            req("left", "string[]"),
            req("superseded", "string[]"),
            req("came", "string[]"),
            req("removals_undone", "string[]"),
            req("removals_came", "string[]"),
            req("selection", "{ ispan: number; placement: Placement }[]"),
            opt("parts", "{ ispan: number; part: number; record: string | null }[]"),
            opt("left_out", "{ entry: number; original: string; cause: 'superseded' | 'retracted' }[]"),
            opt("race", "RaceKey"),
            opt("base", "string"),
            opt("standing", "BaseStanding"),
            opt("head", "string"),
            opt("marker", "MergeMarker | null"),
            opt("added", "DraftStretch[]"),
            opt("windows", "Window[]"),
            opt("not_chosen", "DraftStretch[]"),
            opt("let_pass", "LetPass[]"),
            opt("not_looked_into", "string[]"),
        ],
    },
    Shape {
        name: "RaceKey",
        open: false,
        doc: "the race's key at a kept place moved: the feed's newest row under the draft the refusal named — the rendering draft, or a draft `also` names, each re-windowed in the one write — since the request's reads — `at` its position, `key` whose write it was (a fingerprint, `bare`; null where lost or a signed entry), `signed` whether the row carries its own attest",
        fields: &[req("at", "number"), req("key", "string | null"), req("signed", "boolean")],
    },
    Shape {
        name: "PublicationRefused",
        open: true,
        doc: "`publication.confirm` — THE REFUSAL: a typed arm with its face's DATA beside `arm` and never a string — the library's `twin {member, missing}`, `kept_place_moved {index, draft, race}` (where the re-read found no difference to re-state: `draft` the draft that no longer holds the entry's words at the place the panel read — the rendering draft, or one `also` names, each re-windowed at its own places in the one write — and `race` whose write moved them, read under that draft), `unowned_draft {draft}`, `not_owner {addr}`, `claim_refused {edition}` (crossing as the board answered it, nothing re-sent), `supersede_refused {index, detail, head}` (the board refused a daughter the write would claim superseded, and the whole write with it, nothing re-sent: `index` the entry in `supersede`; `detail` why — `head_moved`, a version was published since, so this one would have landed beside it and the whole list is refused, `index` 0; `not_member`, the entry names no version of the document; `base`, it names the version this one follows; `duplicate`, a second entry names it — and `head`, given where the head moved, the newest version, the one to compose the publication again on, `null` at every other `detail`), `lineage {index, original, cause, race}` (the board refused an entry of `links` by its lineage: `index` the entry, `original` the link it copies, `cause` `superseded` where the words already carry its copy or `retracted` where it was taken back, `race` the change since the reads that explains it, else `null` — carried for the library's raw callers: `publication.confirm` never answers it so, it reads again with that original left out and answers the re-statement, `left_out` naming the entry), `leak_gate {matches, not_judged, not_looked_into, let_pass, lines, published, list, version, acts}` (the check for secrets stopped it, before anything was signed or sent, so `sent` is never said and the panel stands: `matches` every secret found in the words to be published, each `{kind, draft, line, position}`, `not_judged` what the check could not judge, each `{what, draft, line, position}` — a stored file it was not handed, a key file of this machine's it could not read — `not_looked_into` the words beside new ones that the board withholds, which stop nothing, `let_pass` each value that a line of the owner's lets pass, which stops nothing (`LetPass`), `lines` whose lines the rest was held against, `{account, document, not_read}`, `not_read` why they could not be read where they could not, `null` where nobody asked for them, `published` whether the words are public all the same — `false`, and `null` where the answer to a send was lost and the board does not show them — `list` and `version` what it was judged by, `acts` what can be done, in the order to do it, `line` and `position` `null` where neither is known; no member holds a word of a secret), `window_withheld {origin}`, `needs_signed_session`, `no_such_document`, `older_board {detail}`, `head_unreadable` (nothing sent), `session_ended {reason}` (`reason` why the session died, given where the death met the write and no session was opened again in its place; a second death, met after the session was opened again once, gives none), `budget_race {detail}`, `may_already_stand`, `base_superseded {first}` (the board's refusal of a request naming NO base while the document holds its first member, `first` — a shape this shell never sends at the document form, where the request's base is the board's record and a draft begun from the bare document lands beside version 1; carried for the library's raw callers; nothing published), `list_too_long {doc, detail}` (the write would leave the list of `doc` — the document published into, a draft whose words the write re-mints, or a home of the links it deposits — longer than a board keeps one: nothing published, and the same words in fewer, wider pieces are taken; `detail` the board's own count beside the most, `null` where it gave none), `own_fault {fault}` (the library's own composition at fault, `fault` by its `kind` — `stray_place {index, draft}`, a kept place beside an ispan of published identity no record names whole, in the draft named; `deposit {code, index, detail}`; `shot {code}`; `attest {detail}`; `budget {detail}`), `other {refusal}` — and the shell's own five BEFORE THE WRITE IS SENT: `over_cap {over}`, `inert {inert}`, `head_unreadable {refusal}`, the refusal naming why the signature could not be made (SP-14), `already_published {member, doc, own, lacks, ways?}` (`AlreadyPublished`; a part that was chosen has `not_chosen` beside them): the words of this panel are public already, as `member`, and are not put out a second time: a draft that has gone out makes no other page, and `ways` says how it goes on; at a later version another draft's publication named this one and put its words out, and a panel of the whole draft goes out once the draft says something that `member` does not, one of a part once a part is chosen again — and `other_statement {statement, became, draft?, member?, doc?, refusal}`, nothing sent, for a yes that names no publication's newest statement: `statement` the name as given, null where none was; `became` what became of it — `published`, as `member` of `doc`; `followed` by a newer statement, with `member` and `doc` where that one was published; `given_up`, cancelled or gone with its session with nothing under way; `may_land`, its request's answer lost and no version of it on the board yet; `not_known`, a name this shell never gave, or no longer remembers; `not_named` where the yes names none — `draft` the draft it is of, where it is known, and `refusal` the halt that says what gets on from there; `inert` names `member` and `doc` beside `unchanged`, the version that holds all of it already; `unsettled_gaps {as_of, gaps, how, not_taken}` (a merge came into the words with a gap that nobody settled: nothing is sent, every open gap is told as in `UnsettledGaps`, and `not_taken` names each answer of the call that was not taken, `{gap, why}`, `why` `not_held` where the words do not read as that answer does) and `other_report {as_of, gaps, how, not_taken}` (an answer names a report that is not this draft's as it stands: `why` `other_report` where none was told at its `as_of` or the merge was landed otherwise since, `changed_since` where the head or a side changed since; what stands is told anew, and is empty where nothing is open)",
        fields: &[req("outcome", "'refused'"), req("arm", "string")],
    },
    Shape {
        name: "PublicationEvent",
        open: true,
        doc: "`publication(board, session, {draft, state, …})` (§4b.2) — THE STATE OF THE ONE REQUEST as it moves: `sent` (the frame left the shell), `acknowledged {member, edition, at}` (the commit stands), `restated` (the re-read found a difference; nothing sent), `refused {arm}` (the arm by name, its data in `confirm`'s answer), `cancelled` (the standing panel dropped by `cancel`), `ended` (the session died with the panel standing or held — gone with it); fired at `confirm`'s send and at its outcome, at `cancel`, and at the session's death",
        fields: &[req("board", "string"), req("session", "string"), req("draft", "string"), req("state", "'sent' | 'acknowledged' | 'restated' | 'refused' | 'cancelled' | 'ended'")],
    },
    Shape {
        name: "MergeReport",
        open: false,
        doc: "`merge.compose(session, {doc, alternative, into?})` — or THE DRAFT SIDE, `merge.compose(session, {doc, draft, into?})`, or THE FORK, `merge.compose(session, {doc, fork, into?})`, a document outside the chain whose `doc_metadata` `source` is a version of `doc` — another account's `version` or `stage` of it — composed with that source as its base, and landed into a draft of the caller's or, for its owner, into the fork itself where its source is the head (else `merge_refused` `fork_base_moved`, nothing written) — THE REPORT, brief-shaped as the publication panel is, every member DATA and never a string: `outcome` — `landed`, M landed into `into` by ONE `set_arrangement` (the draft named, or a FRESH draft staged from the head first where none is named, `fresh` true where this call staged it — false for a draft named and for a landing of the person's own of the key found standing, nothing staged), typed against the compose's read of the draft, the draft's recorded base re-recorded to the head and the marker set beside it, `position` the write's commit, `head_moved` the trunk's newer head where the write's acknowledgment tells one (LAND AND TELL: the write landed on the head it composed on), null where it tells none and at a landing of the person's own found standing, `record_link` the merge record's link, homed in the person's private journal beside the record — a landing whose record cannot be written after its write is no report: the call answers the halt naming the draft the merge stands in with its record unwritten (a board too busy to find the person's journal), or `session_died`, no composition standing, and `merge.compose` naming that draft as `into` re-opens it and writes the record; `reopened`, the draft `into` already carrying this merge (its marker naming the side and the head): the report with NOTHING landed, the side read as compose read it — a draft side at the marker's position, or, where a write under it landed between the composition and its landing, at the position the person's own record of that landing names for it, its `position` in `sides` the one read; `position` the marker's, `head_moved` null — a re-open reads no trunk head, and its `head` is the marker's, the head the landing composed on, which the page compares with the head it holds to tell a newer version published since (the merge record's F27) — and each unsettled gap's state read off the draft as it stands, settled by the merger composing — `person` at the editor, `agent` where no person is present — where the draft holds another of the gap's choices than its default (every ispan removed whole, a side's ispans removed whole, or the sides' ispans reordered whole), `placed` the choice the draft holds, while the composition stands as composed and `merge.land` reads every gap again off the words it publishes — but a fork arranged since the landing is composed again on the trunk's head and LANDED over `into` (`landed`), not re-opened, save where `into` is the fork itself (skep #770); `merged`, a daughter a supersession claim of the person's own already names: `member` the member that claim names, `claims` the claims standing at the daughter, `record_link` the record of that merge — the person's own, or written now where none of theirs names it, every gap read off the member as it holds the merge and the record written only where the member verifies against it, else null with `unrecorded` naming why (`merge_refused` `member_differs {member, at}` or `side_moved {side}`, or `unreadable {doc}`) — and nothing landed; `doc` the trunk, `head` the trunk's head the merge was composed on (the marker's at a re-open), `base` the member both sides descend from, derived from the bases the board recorded, or `doc` itself where a side was begun before its first version (its arrangement from before that version the state composed over), `side` the daughter, the draft or the fork composed — a fork's account its address's prefix — `form` which, `sides` the record's sides with the position a draft side was read at and a fork's and a draft's state, `replaced`, on a landing over a draft whose earlier landing of this merge a moved fork outdates: each stretch of the draft as of `as_of` that the landing replaced — the earlier landing's words and any edits made in the draft since — `[]` where M carries all it held; `merge.undo` puts them back, `ispans` M with each ispan's side and family, `gaps` THE GAP REPORT — each gap its kind (`order`, `corner`, `cut`, `collision`, `moves`, `line` unsettled — `line` one side's words next to the other side's change at a line's edge — its words, or a removal it alone made with no words of its own in its place, which the gap names under `removed` and which stands whatever is chosen — one inside a line and the other right after its break or at its start, the default where they stand, the text between them read whatever the dedup (a window there onto a document you may not read refuses the call `merge_refused` `line_text_withheld {doc, after, before}`, nothing composed: `doc` the document, `after` and `before` the pair's outer anchors, null at an edge) — save an `order` gap where both sides added matching words, kept once and settled by the rules, `resolved_by` `rule`, named in `deduped`; `anchor` settled by the rules), its anchors, the ispans at the gap with their sides, the placement as it stands (the default, or at a re-open the choice the draft holds where an edit settled the gap), `settled` and `resolved_by` (`rule`, `person`, `agent`, `answer:<address>`, or null) — `counts` the ispan counts, `m` against `cap` — the most ispans one write places, the board's own 65,536, which the landing's one write of the merged list into its draft is held to — `over_cap` where it passes it (the composition answered, nothing landed, the refusal `over_cap`), `record` the composition's merge record, unlanded at every outcome — its `landed`, `claims` and `replaces` the landing's to fill, `replaces` from the landing's own read and never the composition's prior — save at `merged` over a standing record of the person's, whose body it is, `as_of` the one board position the composition stands at, where every side that can change held the state it was read in, and `deduped` each place the merge kept once (`MergeDedup`) — at the merged arm the composition's, as `gaps` are — `[]` where the dedup kept nothing once; `put_aside`, at a landing over words that stood in the draft, those words and how they come back; `unsettled`, THE GAPS THAT NOBODY HAS SETTLED as they stand in the draft (`UnsettledGaps`), absent where none is open: no merge is published with one; `gaps_unknown`, where the board cannot say whether a private side brings an open gap of another merge, why and what gets on from there, the landing standing all the same. With `{into, resolutions, as_of}` the call answers gaps of the merge that `into` carries: each answer is laid at its gap and nothing else of the draft changes but at moved lines, which are laid as the merge composed again by the answer has them; the landing writes a record of its own",
        fields: &[
            req("outcome", "'landed' | 'reopened' | 'merged'"),
            req("doc", "string"),
            req("head", "string"),
            req("base", "string"),
            req("side", "string"),
            req("form", "'daughter' | 'draft' | 'fork'"),
            req("sides", "MergeSide[]"),
            req("ispans", "MergeIspan[]"),
            req("gaps", "MergeGap[]"),
            req("counts", "IspanCounts"),
            req("cap", "number"),
            req("over_cap", "boolean"),
            req("record", "unknown"),
            req("as_of", "number"),
            req("deduped", "MergeDedup[]"),
            opt("into", "string"),
            opt("position", "number"),
            opt("fresh", "boolean"),
            opt("head_moved", "string | null"),
            opt("record_link", "string | null"),
            opt("unrecorded", "Refusal"),
            opt("member", "string"),
            opt("claims", "string[]"),
            opt("replaced", "ReplacedStretch[]"),
            opt("put_aside", "PutAside"),
            opt("unsettled", "UnsettledGaps"),
            opt("gaps_unknown", "Refusal"),
        ],
    },
    Shape { name: "MergeSide", open: false, doc: "one side of the merge record: `at` the member or the draft, `role` the head, an alternative (a daughter), a draft or a fork, `position` the board position a draft side was read at — null at a member and at a fork — and `arranged`, present on a fork and a draft side, the position the side's text last changed at when the merge was composed, its state; null where the board kept none", fields: &[req("at", "string"), req("role", "'head' | 'alternative' | 'draft' | 'fork'"), req("position", "number | null"), opt("arranged", "number | null")] },
    Shape {
        name: "UnsettledGaps",
        open: false,
        doc: "the gaps of a merge that nobody has settled, told so that whoever merges can decide by them alone: `as_of` the position that an answer names as its report's, `gaps` each open gap and no other, `how` the calls that settle one, each `{call, with}` with `$gap` for a gap's `gap` and `$answer` for one of its `choices` — `again`, where a newer version was published since the merge was landed, makes it again on that one in a draft of its own; `take`, where the draft carries the merge, lays an answer in it; `keep` publishes with an answer that the words hold already; `write` puts words of the merger's own there, after which the gap is read again",
        fields: &[req("as_of", "number"), req("gaps", "OpenGap[]"), req("how", "HowToSettle")],
    },
    Shape { name: "HowToSettle", open: false, doc: "the calls that settle an open gap", fields: &[opt("again", "WayToSettle"), opt("take", "WayToSettle"), opt("keep", "WayToSettle"), opt("write", "WayToSettle")] },
    Shape { name: "WayToSettle", open: false, doc: "one call that an answer about a gap names, to settle it or to read there: `call` its name, `with` its arguments", fields: &[req("call", "string"), req("with", "Record<string, unknown>")] },
    Shape {
        name: "OpenGap",
        open: false,
        doc: "one gap that nobody has settled: `gap` the name that `resolutions` take, `kind` and `what` the kind of place it is, the second in words, `place` where its lines stand, `stood` what stood there before either side changed it, `sides` what each side has there, `alike` whether all of them read the same, `now` how the place reads merged, `again_at` each other place where the draft has it open, `{from, width}`, at which an answer is laid too, and `choices` each answer with how the place would then read — `keep_only` a side is the whole of that side's lines there, never pieces of them; `landed_in`, at a gap of another merge than the one that this draft carries, the draft which that one was landed in: no answer is laid here for it, so its `choices` are those alone that the words hold already",
        fields: &[req("gap", "string"), req("kind", "GapKind"), req("what", "string"), req("place", "GapPlace"), req("stood", "GapText"), req("sides", "GapSide[]"), req("alike", "boolean"), req("now", "GapText"), req("again_at", "Reach[]"), req("choices", "GapChoice[]"), opt("landed_in", "string")],
    },
    Shape { name: "Reach", open: false, doc: "`width` positions of a draft from `from`", fields: &[req("from", "number"), req("width", "number")] },
    Shape { name: "GapPlace", open: false, doc: "where the lines at a gap stand: `width` positions of the draft `doc` from `from`, the first and the last word of them at the addresses `first` and `last` (null where the place is an empty end), with the lines `before` and `after` them", fields: &[req("doc", "string | null"), req("from", "number"), req("width", "number"), req("first", "string | null"), req("last", "string | null"), req("before", "GapText"), req("after", "GapText")] },
    Shape { name: "GapSide", open: false, doc: "one side at a gap: `side` its number, `role` what it is to the merge, `at` the version, the draft or the fork, `account` whose it is and `yours` whether that is the merger, `reads` its whole lines there, and `took_out` whether it took words out there", fields: &[req("side", "number"), req("role", "'head' | 'alternative' | 'draft' | 'fork'"), req("at", "string"), req("account", "string"), req("yours", "boolean"), req("reads", "GapText"), req("took_out", "boolean")] },
    Shape { name: "GapChoice", open: false, doc: "one answer at a gap, as `resolutions` take it, with how the place would then read", fields: &[req("answer", "MergeChoice"), req("reads", "GapText")] },
    Shape { name: "GapText", open: false, doc: "whole lines, as they are told: `text` the words; `cut`, where they are longer than their share of the answer, how much is left out and where the whole is read; `withheld` each document whose words stand there and may not be read; `secret` the kind of each value that the check for secrets keeps out of the answer, named in its place", fields: &[req("text", "string"), opt("cut", "TextCut"), opt("withheld", "string[]"), opt("secret", "string[]")] },
    Shape { name: "TextCut", open: false, doc: "what a text leaves out: `left_out` characters of its lines, `goes_on` where the lines go on past what was read of them, `whole` the positions that hold the whole, null where the text stands in no document yet and the sides have it, and `read` the call that reads them", fields: &[req("left_out", "number"), req("goes_on", "boolean"), req("whole", "TextWhole | null"), opt("read", "WayToSettle")] },
    Shape { name: "TextWhole", open: false, doc: "where a text stands whole: `width` positions of `doc` from `from`", fields: &[req("doc", "string"), req("from", "number"), req("width", "number")] },
    Shape { name: "NotTaken", open: false, doc: "an answer at a gap that was not taken, and why", fields: &[req("gap", "string"), req("why", "'not_held' | 'other_report' | 'other_merge' | 'changed_since' | 'public'")] },
    Shape { name: "PutAside", open: false, doc: "words that a landing took out of the draft it went over: `stretches` each with its words as `reads`; `until` the call that puts the draft back while nothing else is written in it, said first, and `then` the call that brings back how it stood after that, which takes back every write since as well", fields: &[req("stretches", "AsideStretch[]"), req("until", "UntilWritten"), req("then", "WayToSettle")] },
    Shape { name: "AsideStretch", open: false, doc: "one stretch that was put aside: a `ReplacedStretch` with its words", fields: &[req("ordinal", "number"), req("width", "number"), req("origin", "string"), req("i_start", "number"), req("reads", "GapText")] },
    Shape { name: "UntilWritten", open: false, doc: "a call that holds only until the next write in the draft", fields: &[req("call", "string"), req("with", "Record<string, unknown>"), req("holds", "'until_the_next_write'")] },
    Shape { name: "ReplacedStretch", open: false, doc: "one stretch a landing replaced: `width` positions of the draft from `ordinal`, as the draft stood at the report's `as_of`, whose content is `origin`'s from `i_start`", fields: &[req("ordinal", "number"), req("width", "number"), req("origin", "string"), req("i_start", "number")] },
    Shape {
        name: "MergeIspan",
        open: false,
        doc: "one ispan of M, the merged list, in V-order: `width` positions of `origin`'s content I-space from the ordinal `i_start`, `side` the side that placed it (0 the head, then each side in order) or null for the base's own, `family` the shot's three — `own` the trunk's I-space by reference, `window` another document's, `draft_native` a draft side's fresh text",
        fields: &[req("origin", "string"), req("i_start", "number"), req("width", "number"), req("side", "number | null"), req("family", "'own' | 'window' | 'draft_native'")],
    },
    Shape {
        name: "MergeGap",
        open: false,
        doc: "one gap of the report: `id` its number, by which a report's `unsettled` names it, `kind`, `after` and `before` the surviving base anchors on either side (null at an edge), `ispans` the ispans at the gap with the side each came from — those of the sides `placed` names laid in M, a word two sides placed alike listed under each side that keeps it and laid once in M, where the first side laid takes it — `placed` the placement as it stands — the sides' order, `after` or `before` the anchor, `omitted`, `{whole: side}` where it reads as one side reads it with text that the other had taken out, or `own` where words or an order of the merger's own stand there, neither side's; at a re-open, where an edit or an answer on record settled the gap, what the draft holds — `settled` whether the rules settled it (an `anchor` gap, or an `order` gap kept once, `deduped`) or the merger did (`resolved_by` `person` at the editor, `agent` where no person is present), `resolved_by` who settled it, null while nobody has, or `unknown` where its words are public and nobody can know any more; `spots`, present on a `moves` gap of one set of words two sides placed at two places, each side's place, the default the first side's; `removed`, present on a `line` gap another side's removal meets at a line's edge, each such removal, which stands whatever is chosen — the gap's choices place its words",
        fields: &[req("id", "number"), req("kind", "GapKind"), req("after", "string | null"), req("before", "string | null"), req("ispans", "GapIspan[]"), req("placed", "GapPlacement"), req("settled", "boolean"), req("resolved_by", "string | null"), opt("spots", "GapSpot[]"), opt("removed", "GapRemoved[]")],
    },
    Shape { name: "GapIspan", open: false, doc: "one ispan at a gap: `side` the side it came from, `i_start` its first I-address, `width` its positions; a word two sides placed alike stands under each side that keeps it, and M lays it once", fields: &[req("side", "number"), req("i_start", "string"), req("width", "number")] },
    Shape { name: "GapSpot", open: false, doc: "one side's place for the words a `moves` gap with spots contests — one set of words two sides placed at two places, the default the first side's: `side` the side, `after` and `before` the base positions every side holding the words keeps either side of its place (null at an edge); move the words to another side's place in the draft and compose again to take it", fields: &[req("side", "number"), req("after", "string | null"), req("before", "string | null")] },
    Shape { name: "GapRemoved", open: false, doc: "one removal a `line` gap names: base text one side alone removed, with no words of its own in its place, inside the line whose edge the gap's words meet — `side` the side that removed it, `after` and `before` the surviving base positions either side of where it stood (null at an edge); it stands whatever the merger chooses, and the gap's choices place its words", fields: &[req("side", "number"), req("after", "string | null"), req("before", "string | null")] },
    Shape { name: "MergeDedup", open: false, doc: "one place where both sides added matching words and the merge kept them once, an `order` gap the rules settled (the merge record's §5, case (g)): `gap` its id in `gaps`, `kept` the sides whose copy the merge holds, the gap's `placed`, `dropped` every other side's ispans less the words a kept side lists too, which stay in their side with any links on them and are not carried into the merge", fields: &[req("gap", "number"), req("kept", "number[]"), req("dropped", "GapIspan[]")] },
    Shape { name: "IspanCounts", open: false, doc: "the ispan counts the record keeps (the merge record's decision 17): `a` the head's, `b` the sides', `m` the merged list's, checked against the cap", fields: &[req("a", "number"), req("b", "number"), req("m", "number")] },
    Shape {
        name: "MergeLanded",
        open: false,
        doc: "`merge.land(session, {resolutions?, as_of?, into?, answers?})` — THE LANDING ON THE TRUNK: the shot through the publication family's one composition and send from the draft the composition landed in — the page's panel of it at the composition's document, standing or held, with the switches and answers the page last sent, or one the shell opens over the whole draft, every private row OFF, under the answers the call names (`Record<string, OriginAnswer>`, keyed `⟨ispan⟩.⟨part⟩` as `publication.confirm`'s are), the landing composing NO answer the caller did not give at any window part — an unanswered part refuses `window_parts_owed` (`WindowPartsOwedRefusal`), every part named whole, nothing sent — a panel the page read under another merge marker than the draft carries, before the compose or over an earlier merge, FIRST KEYED ON THE DRAFT AS IT STANDS, the claim composed again off the marker, a panel of the whole draft re-taking what the draft arranges and the draft side named `also`, a selection the page passed kept held and any difference re-stated, nothing sent — THE REQUEST CARRYING THE SUPERSESSION CLAIM as the panel composed it, at its open, at a confirm that found the draft's base or its merge marker moved or at that keying (`Count.supersede`), then THE MERGE RECORD, its own write, idempotent by reading first: `member` the member minted, `at` its commit, `via` and `claim` the acknowledgment's, `supersede` the daughters the write claimed superseded (`Acknowledged.supersede`), `daughter` whether the head moved under a shot naming NO daughter — the draft side's or the fork's — and the member landed as a daughter, reported as a race is and never a silent success, `record` the merge record's link, homed in the person's private journal, null where the member stands and its record could not be written (`unrecorded` the refusal; at a daughter's merge the next `merge.compose` of the daughter records it where the member verifies against the record, its merged arm, while at the draft side and the fork no later call does), `claims` the supersession claims standing at the daughters whose `new` is the member, read with the record — `[]` where `unrecorded`, the claims `supersede` names standing all the same — `retries` the record's, `answers` each window part's answer as given, `left_private` each private set this landing left out with its count, `defaults` empty, since no gap goes out that nobody settled — each is on the record as the words published hold it, by whom an answer on record or this call names, as a re-open reads the draft — `deduped` each place the merge kept once (`MergeDedup`, as `merge.compose`'s report names them); `let_pass`, `not_looked_into` and `none_found` what the check for secrets says of the words that went out, as `Acknowledged` has them, and `not_chosen` the words that a part leaves behind; the composition is gone with the landing; the panel's RE-STATEMENT (`Restated`) and its typed REFUSAL (`PublicationRefused`) are the other two shapes — a panel of the whole draft keyed at this call re-stated only where words stand in the draft that neither the panel was told of nor the merge brought (`added`), or where the merge brought a link (`came`) onto a private row left switched on, its `selection` empty and no `parts`, the ispans' indices no longer lining up, the next call landing it; a panel of a part chosen before the merge re-stated once whatever moved, with the `marker`, the words that are new to it (`added`) and those that the part leaves behind (`not_chosen`), no version marked superseded before that is said; a landing that was stopped or re-stated leaves the panel standing, so what is put into the draft after it is told at the next — the race, `supersede_refused` with `detail` `head_moved` and `head` the trunk's, crossing as the board answered it, NOTHING RE-SENT, the composition gone, to be made again on that head; WHICH MERGE IT MEANS (PUB-2908): `into`, the draft that the merge was landed in, and `as_of`, the report that was read, name it, and the one that stands in that draft lands, whatever was composed after it; with no person present a call that names none lands where one merge alone was ever asked for, and is refused `which_merge` where another was, by whatever task, as is one whose draft two merges were landed in and that gives no `as_of`, or gives that of a landing which stands there no more, nothing sent and every merge as it stood; at the editor the latest composition lands where none is named; `no_merge {session}` where nothing is composed, and `no_merge {draft}` where the draft the composition landed in no longer carries this composition's landing — another merge's, marked in it since the compose by another device or `skep merge`, the same side composed on another head, another landing of this merge since (another hand's, or an earlier one of yours standing again), or none, a withdrawal since — tested before any panel is keyed or opened, nothing sent and no record written, the composition gone (skep #992); `held_lines` (`HeldLinesRefusal`) where the draft the composition landed in, or a draft the shot names `also`, holds lines of yours the board has not kept, nothing sent; `malformed_args` naming `resolutions` where a choice (`MergeChoice`) names no gap you may settle or one the gap does not take, or where the words the shot would publish do not hold it — a side's words still there where the choice leaves them out or omits them, or gone or out of order where it places them — each choice standing for the composition's later calls and read off the draft again at each, nothing sent; `merge_refused` `gap_edited {gap}` where the draft holds a `moves` gap with spots' words elsewhere than the composition placed them — at another side's spot, or away from the spot of the side an edit took — nothing sent: compose again, which reads them; `other_panel` (`OtherPanelRefusal`) where the family's panel of that draft, standing or held, mints an edition or publishes into another document, nothing sent and every panel and the composition as they stood; `lacks` present where a request whose answer was lost was found again and the draft has gained words since: each stretch of it that this version does not hold (`DraftStretch`); NO GAP GOES OUT OPEN: where one is, the answer is `refused` with the arm `unsettled_gaps`; `not_taken`, where the draft was published already by a call whose answer was lost, each answer of this one that the version does not hold, `{gap, why}` with `why` `public`",
        fields: &[req("outcome", "'landed'"), req("member", "string"), req("at", "number"), req("via", "AckVia"), req("claim", "boolean"), req("supersede", "string[]"), req("daughter", "boolean"), req("record", "string | null"), opt("unrecorded", "Refusal"), req("claims", "string[]"), req("retries", "number"), req("answers", "WindowPart[]"), req("left_private", "LeftPrivate[]"), req("defaults", "MergeDefault[]"), req("deduped", "MergeDedup[]"), opt("let_pass", "LetPass[]"), opt("not_looked_into", "string[]"), opt("none_found", "string | null"), opt("not_chosen", "DraftStretch[]"), opt("lacks", "DraftStretch[]"), opt("not_taken", "NotTaken[]")],
    },
    Shape {
        name: "Undone",
        open: false,
        doc: "`merge.undo(session)` — the landing's one undo step while the session that landed it stands, or with `{draft, withdrawal}` a withdrawal's (below): ONE `set_arrangement` carrying the arrangement the draft held before the landing, its ispans mapped through the correspondence records where a publication made its words public since, its old base as the base to record, and the marker the draft carried then put back as it stood — an earlier landing's, or the one its stage copied — or no marker where it carried none (skep #964), typed against the landing's position — or the latest write that put its marker back, where only a take-back and its undo moved the words since — or, where a person is present, this shell's own last acknowledged arrangement write on the draft where that is later (the library's R6 with P3, the undo's `as_of` per surface: at the editor the person's own later changes, taken back first, never refuse it, and a write to the draft since by another hand refuses it `arrangement_moved`, nothing wiped; with no person present any write to the draft since, the agent's own among them, refuses it `arrangement_moved`, nothing wiped); `draft` the draft the merge was taken back out of, `position` the write's commit, `record` the replacing record's link, homed in its private journal (null where no record of the landing stood, or where the one standing is the earlier landing's whose marker came back), `restored` the base restored, address and extent (null where the draft records none), `marker` — the landing's undo alone — the draft's merge marker as the undo left it, the one it put back, or null; the composition is gone with the undo, and where the marker it put back is an earlier landing's whose composition a later landing in the draft set aside, that composition stands again while its session stands, so the next `merge.undo(session)` takes that landing back and `merge.land` publishes it (skep #981); the undo takes back the composition's own landing alone, so `no_merge {session}` where nothing is composed, `no_merge {draft}` where the landing the undo would take back — the draft's merge marker, or on a draft with no recorded base the landing standing by its rows, which stands until it is taken back, the landing it went over then standing again (skep #914) — is not the composition's own: another merge's, the same side on another head, or another landing of this merge since (another hand's, or an earlier one of yours standing again), the composition dropped (skep #1050), `nothing_to_undo {draft, why}` where the merge is not one an undo takes back, `held_lines` (`HeldLinesRefusal`) where the draft holds lines of yours the board has not kept, nothing sent. `merge.undo(session, {draft, withdrawal})` is the withdrawal's undo, `withdrawal` the `position` a `merge.withdraw` answered: ONE `set_arrangement` of the draft's current ispans, mapped as the undo's are, its recorded base re-sent unmoved and the marker the withdrawal cleared put back as it stood — its sides, its head and the landing's own `at` — typed as the undo is; the composition the withdrawal took aside in this session stands again, so the next `merge.undo(session)` takes the landing back; `restored` null; `no_merge {draft, withdrawal}` where the position names no withdrawal of the draft, `nothing_to_undo {draft, why}` with `remarked` where the draft carries a merge again or one landed since, `published` with the `version` where the draft was published since, nothing sent; at either, `session_died` where the session ended — before the one write's first ask nothing was written; past it, at the write's re-ask after a lost answer, at the read of the draft's rows back or at the record, the write may have landed, its record unwritten either way: the draft's merge marker (its `doc_metadata` `merge`), or on a draft with no recorded base its own `set_arrangement` rows (`changes` with `under` the draft), tells which",
        fields: &[req("draft", "string"), req("position", "number"), req("record", "string | null"), req("restored", "{ base: string; extent: number } | null"), opt("marker", "MergeMarker | null")],
    },
    Shape {
        name: "Withdrawn",
        open: false,
        doc: "`merge.withdraw(session, {draft})` — THE WITHDRAWAL, in any session: ONE `set_arrangement` of the draft's current ispans with its recorded base re-sent unmoved and no `merge`, clearing the marker and keeping the words, typed against the shell's read of the draft; `draft` the draft, `position` the write's commit, `record` the replacing record's link, homed in its private journal (null where no record of the landing stood); `no_merge {draft}` where the draft carries no marker, `not_owner {addr}` where it is another account's or published, `held_lines` (`HeldLinesRefusal`) where the draft holds lines of yours the board has not kept, nothing sent; the composition standing on the draft goes aside, and `merge.undo(session, {draft, withdrawal: position})` puts the merge back (`Undone`); `session_died` where the session ended — before the one write's first ask nothing was written; past it, at the write's re-ask after a lost answer, at the read of the draft's rows back or at the record, the write may have landed, its record unwritten either way, the draft's merge marker (its `doc_metadata` `merge`) telling which: none where the withdrawal landed",
        fields: &[req("draft", "string"), req("position", "number"), req("record", "string | null")],
    },
    Shape {
        name: "Past",
        open: false,
        doc: "`history.past(session, {draft, at})` — a past state read, nothing written (B3-S7; skep #853): the reads `history.restore` makes before its write — the draft's `doc_metadata` at the head, its extent and image as of `at` through `/op-at`, the image in parts where the board answers it too large, then the correspondence records at the head, one read per chunk of each origin the state holds — a draft of the person's or another account's draft the state holds words of, each read in its owner's account, an origin the session may not read yielding none — answered with no write, so the page draws, while the person rests on a past state, what that state brings back and which links the change would orphan (its own `delete_orphans` read over the current text, less the links whose ends `written` keeps) before \"make this state current\"; it asks no write door, so a bare session and a second window read it and a hold standing at the board stops none of its reads, and it holds, notes and changes nothing, `history.restore` reading again for itself: `draft` the draft, `at` the position read, `as_of` the position the reads were made at — no typed state: `history.restore` stays typed at the page's own state of the draft, and one typed at this `as_of` would write over a change the page never showed — `state` the draft's ispans as read at `at`, in V order, for drawing and never for sending: an ispan a publication has re-minted since is the draft's own words there, which the board's twin fence refuses sent as draft-native (`already_published`), and the ispans are the core's, each `origin` the trunk its words were minted under, so a member's own words — a declared deposit naming the member mints under the member's chain — stand as the trunk's positions of the same ordinals, which is no identity of theirs; `sent` the same positions in the same order mapped through the records, words published since as the published words they became — `written` as the core's ispans, each `origin` the trunk as `state`'s is, for drawing and never what the write sends; `written` the ispans a restore made now would send (skep #1122), the mapped state in V order: each `origin` the document that minted the ispan, a member's version component kept, `i_start` the ispan's first ordinal on that document's chain and `width` its positions — a word a deposit minted under the member `D.v` at ordinal `k` reads `{origin: \"D.v\", i_start: k, …}` here, where `sent` reads it as `D`'s position `k` — so it alone of the three names every word by its identity, and the links a restore keeps are read off it; the three cover the same positions in the same order and not ispan for ispan, `state` and `sent` joining a member's ispan to an ispan of its trunk's that its ordinals follow, which `written` keeps apart; `covered` the positions of `state` a record covers, the words that come back as published words; `marker` the draft's merge marker as it stands, which a restore leaves standing, or null; `at` at or past the draft's position refused `merge_refused` with `not_past`, and a published document `not_owner` with `published`",
        fields: &[req("draft", "string"), req("at", "number"), req("as_of", "number"), req("state", "Ispan[]"), req("sent", "Ispan[]"), req("written", "Ispan[]"), req("covered", "number"), req("marker", "MergeMarker | null")],
    },
    Shape {
        name: "Restored",
        open: false,
        doc: "`history.restore(session, {draft, at, as_of})` — A PAST STATE MADE CURRENT (B3-S7): ONE `set_arrangement` of the draft's ispans as read at `at`, mapped through the correspondence records of every draft the state holds words of, each read in its owner's account, so words published since — the person's, or another account's draft's — come back as the published words they became, naming no base and no merge — the draft's recorded base and its marker stand — typed against the call's `as_of`, THE TYPED STATE, the page's own state of the draft as its burst frames on it carry it, and refused `arrangement_moved` where the draft's arrangement changed past it, nothing changed; `at` at or past the draft's position refused `merge_refused` with `not_past`; a draft holding lines of yours the board has not kept refused `held_lines` (`HeldLinesRefusal`) before any read, nothing sent — resolve them, then restore: `draft` the draft, `at` the position restored, `position` the write's commit, `as_of` a position the draft stood at before the write — the shell's read, or the call's own `as_of` where the board's memo answered the same restore sent again in the session, the first write's acknowledgment, nothing written again — the way back, `history.restore` again at `{at: as_of}` typed at `position` — and `marker` the draft's merge marker as it stands, which a restore never takes out, or null",
        fields: &[req("draft", "string"), req("at", "number"), req("position", "number"), req("as_of", "number"), req("marker", "MergeMarker | null")],
    },
    Shape {
        name: "MergeMarker",
        open: false,
        doc: "a draft's merge marker as `doc_metadata` serves it: `sides` the merge's sides by address, `head` the trunk member the merge was composed on, `head_copied` that member's content count as read at the compose, a decimal string, or null where the board serves none, `at` the position of the commit that put the marker on the draft, or null where the board serves none",
        fields: &[req("sides", "string[]"), req("head", "string"), req("head_copied", "string | null"), req("at", "number | null")],
    },
    Shape {
        name: "TextReplaced",
        open: false,
        doc: "`text.replace(session, {doc, old, new})` — THE TEXT EDIT, landed (skep #1070): `old`, found exactly once in the draft's text, replaced by `new` through the bytes that differ alone — what the two share at either end left standing, whole characters, so every other byte keeps its identity and a link on it still follows; ONE commit, the board's `edit` (skep #1082): the old bytes removed and the new minted in their place by one frame typed against the call's read, no state standing between the two and no image of the draft read; `ordinal` the content position (1-based, a byte each) of the first byte changed, `removed` and `inserted` the bytes taken out and put in there, each a decimal string; `addr` the first I-address of the new bytes, absent where no byte was inserted and where the edit's answer was lost and its landing read off the change feed (`TextAnswerLost`), and `at` the edit's commit, which the page's next burst on `doc` is typed against; the call is refused `held_lines` before any read while a line of the principal's stands held on the draft, which the edit would land ahead of; the call's three other answers are `TextUnchanged`, `TextRefused` and `TextAnswerLost`, each keyed by `outcome`",
        fields: &[req("outcome", "'replaced'"), req("doc", "string"), req("ordinal", "string"), req("removed", "string"), req("inserted", "string"), opt("addr", "string"), opt("at", "number")],
    },
    Shape {
        name: "TextUnchanged",
        open: false,
        doc: "`text.replace` — `old` and `new` are the same text, found once at `ordinal` (a decimal string) in the draft as read at `as_of`: nothing written",
        fields: &[req("outcome", "'unchanged'"), req("doc", "string"), req("ordinal", "string"), req("as_of", "number")],
    },
    Shape {
        name: "TextRefused",
        open: true,
        doc: "`text.replace`, `text.edit`, `text.move`, `text.mark` and `text.diff` — NOTHING of the call was written and no line of it is held: `cause` the call's own — `not_found` and `not_unique` with `count` and the `as_of` the draft was read at, `crosses_atom` with the `ordinal` and the `kind` of the value that is no text the match would take in, `published` with the document, `too_large` with `what` (`new` and its `bytes`, the call's new text every change together, or `draft` and its `positions`, or `changes`, a `text.edit` whose changes are more than one frame lists, with how many `changes`) and the `cap`, `unknown_item` with the `kind` whose positions the shell cannot count, `arrangement_moved` with the `as_of` where the draft changed between the parts of its read — or the board's verdict on a write, its `code` the cause and the verdict under `refusal`, `arrangement_moved` among them where the draft changed between the call's read and its write; and, from `text.move` and `text.mark`, whose writes are bursts, `error` beside them, an answer that is no verdict: a write the shell could not get to the board, its hold's cause the cause (`unreachable`, `stopped`, `halted`, `poisoned`, `durability`, `head_unreadable`, `session_died`, or `behind` — a line of an earlier burst of the principal's held at the board); from every call, `error` beside a read the board answered in a form this shell does not read (`unread`, with its `op`); from `text.edit`, `pair` beside a cause its plan decided, the index in `edits` of the pair refused — its `old` sought in the text as the pairs before it leave it, an `ordinal` a place in that text; from `text.move`, `no_such_line` with `what`, the member — `first`, `last` or `before` — naming a line the draft's text does not hold, the `line` it names and `count`, the lines the text holds: `first` and `last` name a line from 1 to `count`, `before` one from 1 to one past it; from `text.mark`, whose mint and whose copy are its first writes, `mark` beside the cause where the copy did not land: the empty document the mint left, nothing copied into it and no link written, the one thing of the call that stands; from `text.diff`, which writes nothing, `too_large` with `what` — `draft`, or `since`, or `ispans`, the now side given as I-spans, and its `positions`, a text told whole past the cap, or `pairs`, two images that share more stretches than a plan is made over, with how many `pairs` — and the `cap`, `arrangement_moved` with `reads`, how many times the draft was imaged and read and found changed between, and `no_such_hunk` with the `hunk` asked and `count`, the hunks the diff holds",
        fields: &[req("outcome", "'refused'"), req("cause", "string"), req("doc", "string"), opt("error", "true")],
    },
    Shape {
        name: "TextAnswerLost",
        open: false,
        doc: "`text.replace` and `text.edit` — an error, and NO VERDICT on the call: the board's answer to its one `edit` frame was lost, the same frame asked again once under its `id` did not settle it, and the change feed did not either — the draft's first row past `as_of` is no `edit` under the session's own key (another writer's, another kind's, or none), or the feed's read did not answer; the edit MAY HAVE LANDED, whole, or not at all — never in part; `as_of` the position its frame was typed against, the one position a re-send of that frame cannot land twice at, `cause` what lost the answer, a refusal's name, and `refusal` that refusal; the page reads the draft before it edits it again — where `as_of` is still the draft's `arranged_at` nothing landed — and never makes the call again unread, which would find its `old` text in whatever the lost frame left",
        fields: &[req("outcome", "'answer_lost'"), req("doc", "string"), req("as_of", "number"), req("cause", "string"), req("refusal", "unknown"), req("error", "true")],
    },
    Shape {
        name: "TextEditPair",
        open: false,
        doc: "one pair of `text.edit`'s `edits`: `old` the text to replace, not empty, which must stand exactly once in the draft's text as the pairs before it leave it, and `new` the text to stand in its place, empty where `old` is only removed",
        fields: &[req("old", "string"), req("new", "string")],
    },
    Shape {
        name: "TextEdited",
        open: false,
        doc: "`text.edit(session, {doc, edits})` — several text edits of a draft in one call, landed, all of them in ONE commit (skep #1079, #1082): every pair checked against one read of the draft before the write, then each made as its minimal changes — its `old` and `new` matched by lines and then by the words of the lines that changed, a stretch between two changes holding fewer than 8 characters that are no whitespace written again with them, each change cut to what differs — so the text an `old` spans between two changes keeps its identity; the call's changes are sent as one frame, the board's `edit`, typed against the call's read, which lands every one of them or none, no image of the draft read and nothing ever taken back: what the frame mints is the call's NET change, so a pair whose `old` covers text an earlier pair of the call wrote mints only what stands in the end; `pairs` the changes of each pair of `edits`, in its order, none for a pair whose `old` and `new` are the same text; `at` the call's commit, which the page's next burst on `doc` is typed against; `lines` the lines the call changed (skep #1080), drawn with no read from the text the call planned on, which is the draft as its commit left it, and numbered as `line_numbers` numbers them — each line holding a byte the call inserted `+N<TAB>line` and the 2 lines either side of it ` N<TAB>line`, a removal of whole lines `-<TAB>(N bytes removed here)` between the lines that now meet, `, at the text's end` before its `)` where it is there, and any other removal its line marked `+N`; rows whose lines do not touch parted by `--`; an ispan of more than 16 `+` rows its first 6, `+…<TAB>(N more lines)` and its last 3; a line shown without its line break, cut past 2000 characters with `…[+N chars]`, bytes that are no UTF-8 as `{hex:…}` and each value that is no text as `{…}`; the rows stopping before the first that would take them past 40000 bytes, with a last row `(N more changed lines not shown)`; `masked` true where a withheld ispan stands on or before a line the rows show, whose line breaks are counted nowhere, so every number past it is the page's own view; the call is refused `held_lines` before any read while a line of the principal's stands held on the draft; the call's three other answers are `TextEditUnchanged`, `TextRefused` and `TextAnswerLost`, each keyed by `outcome`",
        fields: &[req("outcome", "'edited'"), req("doc", "string"), req("pairs", "TextEditChange[][]"), opt("at", "number"), req("lines", "string[]"), opt("masked", "true")],
    },
    Shape {
        name: "TextEditChange",
        open: false,
        doc: "one change `text.edit` made, as `text.replace` answers its one edit: `ordinal` the content position of its first byte in the draft as the changes planned before it leave it, `removed` and `inserted` the bytes taken out and put in there, each a decimal string; `addr` the first I-address of its new bytes — the frame mints its text in the order of the draft's positions, never the pairs', so a change earlier in the draft takes the lower address whichever pair it is of — absent where it inserted no byte, where a later pair of the call removed one of its bytes or wrote between two of them, so they stand in the draft in no one ispan, and where the call's answer was lost and its landing read off the change feed; `at` the call's commit, every change's the same",
        fields: &[req("ordinal", "string"), req("removed", "string"), req("inserted", "string"), opt("addr", "string"), opt("at", "number")],
    },
    Shape {
        name: "TextEditUnchanged",
        open: false,
        doc: "`text.edit` — every pair's `old` stands exactly once and the pairs together leave the draft's text as it was read at `as_of` — each `new` the same text as its `old`, or a later pair taking out exactly what an earlier one put in: nothing written",
        fields: &[req("outcome", "'unchanged'"), req("doc", "string"), req("as_of", "number")],
    },
    Shape {
        name: "TextMoved",
        open: false,
        doc: "`text.move(session, {doc, first, last?, before?})` — whole lines of a draft moved by identity, landed (skep #1085): the lines `first` to `last`, both included, `last` absent the one line, moved to stand before the line `before`, or at the text's end where `before` is absent or one past the last line — each a whole number from 1, lines counted as `line_numbers` counts them; one `rearrange` about the positions the lines start at, typed against the call's own read of the draft, so no byte is minted and every byte keeps its identity and every link on it; `first` and `last` the lines as asked and `to_first` and `to_last` the lines they now stand at; `cuts` the cuts sent, content positions as decimal strings: three, or four where the text ends in no line break and its last line is set before another, which leave one line break standing between the two so every line stays whole — three all the same where the stretch crossed on the way up, or the block moved down to the end, is one empty line, the text then ending in a line break and holding one line fewer; `at` the commit of the `rearrange`, which the page's next burst on `doc` is typed against, absent where the write's answer was lost and the shell's read found it landed; `lines` the rows, drawn with no read from the call's own text as the move leaves it and numbered in it, as `TextEdited`'s are: the moved lines `+N<TAB>line` with the lines either side of them ` N<TAB>line`, and one row where they left, `-<TAB>(lines A–B moved to C–D)`, `(line A moved to C)` for one line, A and B their numbers in the draft as read, following the text's last line where that place is past it; a moved empty line that is now the text's last line break is no line, so `to_first` and `to_last` are one past the last line and no `+` row is drawn; `masked` as `TextEdited`'s; the call's three other answers are `TextMoveUnchanged`, `TextRefused` and `TextMoveHeld`, each keyed by `outcome`",
        fields: &[
            req("outcome", "'moved'"),
            req("doc", "string"),
            req("first", "number"),
            req("last", "number"),
            req("to_first", "number"),
            req("to_last", "number"),
            req("cuts", "string[]"),
            opt("at", "number"),
            req("lines", "string[]"),
            opt("masked", "true"),
        ],
    },
    Shape {
        name: "TextMoveUnchanged",
        open: false,
        doc: "`text.move` — the block stands before the line `before` already, `before` being `first` or one past `last`, in the draft as read at `as_of`: nothing written",
        fields: &[req("outcome", "'unchanged'"), req("doc", "string"), req("as_of", "number")],
    },
    Shape {
        name: "TextMoveHeld",
        open: false,
        doc: "`text.move` — an error: the shell could not tell whether the call's one write landed, the board not answering, so its line stays held and the shell refused its drop — `held` the line's ordinal, `cause` its hold's, `write` the write it is, `rearrange`: the lines stand moved where it landed, and as they stood where it did not",
        fields: &[req("outcome", "'held'"), req("doc", "string"), req("held", "number"), req("cause", "string"), req("write", "'rearrange'"), req("error", "true")],
    },
    Shape {
        name: "TextMarked",
        open: false,
        doc: "`text.mark(session, {doc})` — A MARK OF A DRAFT, made (skep #1091): a private document of the session's own account holding the draft's whole content by identity, to diff against later as `text.diff`'s `since`, in three writes after one read of the draft's extent — `create_new_document`, private; one `copy` of the draft's whole content into it, one source span the board clips to what the draft holds at the copy's commit, typed against the create's commit, a draft read empty not copied; and one link typed `marks` (`1.1.0.1.0.1.0.3.25`) homed in the mark, its `from` the mark's whole content in the V-spec form, which the board stores as the I-spans the mark holds — the draft's own, a copy minting none — and the empty list for a draft read empty, its `to` the draft by address: nothing of the text is read or written anew, and the link says what the document is and which draft it marks, so a draft's marks are found by a link read `to` the draft by type; `mark` the new document's address, `link` the `marks` link's and `at` the link's commit; the mark records no base and no source, so no publication of the draft lists it among the drafts it leaves behind, and its link is a record no publication offers; each mark is a private document of the account, kept as every document is",
        fields: &[req("outcome", "'marked'"), req("doc", "string"), req("mark", "string"), req("link", "string"), req("at", "number")],
    },
    Shape {
        name: "TextMarkHeld",
        open: false,
        doc: "`text.mark` — an error: the shell could not tell whether the call's copy landed, the board not answering, so its line stays held and the shell refused its drop — `mark` the document the create minted, `held` the line's ordinal, `cause` its hold's, `write` the write it is, `copy`: the mark holds the draft's content where it landed and nothing where it did not, and carries no `marks` link either way",
        fields: &[req("outcome", "'held'"), req("doc", "string"), req("mark", "string"), req("held", "number"), req("cause", "string"), req("write", "'copy'"), req("error", "true")],
    },
    Shape {
        name: "TextMarkPartial",
        open: false,
        doc: "`text.mark` — an error: the mint and the copy landed and the link did not — the board refused it, a mark holding more ispans than a link's slot takes refused `slot_too_large` among the refusals, or its answer was lost — so `mark` is the copy STANDING, usable as `text.diff`'s `since`, with no `marks` link; `at` the last write that landed, the copy's commit, or the create's for a draft read empty, absent where the copy's own answer was lost and the shell's read found it landed; `cause` what stopped the link, the refusal's name, or `unread` with `op` where the board answered the link in a form this shell does not read, and `refusal` the refusal itself beside it; the link is not sent again",
        fields: &[req("outcome", "'partial'"), req("doc", "string"), req("mark", "string"), opt("at", "number"), req("cause", "string"), opt("refusal", "unknown"), opt("op", "string"), req("error", "true")],
    },
    Shape {
        name: "TextDiffed",
        open: false,
        doc: "`text.diff(session, {doc, since, stat?, hunk?})` — WHAT CHANGED IN A DRAFT, told by identity (skep #1091): `since` a document whose content the draft holds by identity — a mark (`text.mark`), the version member the draft was staged from, a document it copied from; the pairs come from two `image` reads, no text compared to find them, both images mapped first through the correspondence records the publications left, each draft's read in its owner's account, so words a publication re-minted pair with what they were, the person's drafts and another account's alike, the draft's text is read between two images of it, and the text before is told from the draft's own text where a position still stands and read by identity (`retrieve_i`) where it stands nowhere — `since` is never read whole; the call writes nothing and asks no write door; `as_of` the position the draft was imaged at; `shared` the positions of the draft that `since` holds too, and `bytes` the change by identity — `new` the positions of the draft `since` holds nowhere, `gone` the positions of `since` that neither stay nor moved, `moved` the positions of the draft that moved or stand a second time — each a decimal string; with `stat: true`, and where the two share no position and neither is empty (`shared` `'0'`, nothing of `since` read), those are the whole answer; else `lines` counts the lines added, removed and moved here, decimal strings, and `rows` are the hunks from `hunk` on, from 1: each under `@@ -a,b +c,d @@`, ` N<TAB>line` a line unchanged, `+N<TAB>line` one new, `>N<TAB>line` one moved here with its identity kept, each numbered in the draft, `-N<TAB>line` a line gone, drawn from the text before and numbered in it, `<<TAB>(lines A–B moved to C–D)`, `(line A moved to C)` for one, where moved lines left, a long run of `+`, `-` or `>` rows shown by its two ends around `+…<TAB>(N more lines)` in its own sign, `\\ no line break at the end` after a last line that has none, and lines cut, hexed and marked `{…}` as `TextEdited`'s are; the rows stop after the last whole hunk that fits their byte bound, `next_hunk` then the hunk to ask next, a first hunk past the bound alone cut with `(N more changed lines not shown)`; `notes` what a diff of two texts cannot say (`TextDiffNote`), absent where there is none; `masked` where a withheld ispan stands on or before a line the rows show, in either text; `text.diff(session, {ispans, since, stat?, hunk?})` — THE NOW SIDE GIVEN AS I-SPANS, a change the caller holds as spans and no document arranges: `ispans` the arrangement in order, each `{i_start, width}` as an `image` answers one, in place of `doc`; nothing of it is imaged, its text is read by identity (`retrieve_i`), an ispan a span of the read, and the answer is the one a draft arranging those spans is given — the rows, the counts and the notes — `doc` naming `since` again, the one document such a call names, and `as_of` the position `since` was imaged at",
        fields: &[
            req("outcome", "'diffed'"),
            req("doc", "string"),
            req("since", "string"),
            req("as_of", "number"),
            req("shared", "string"),
            req("bytes", "{ new: string; gone: string; moved: string }"),
            opt("lines", "{ added: string; removed: string; moved: string }"),
            opt("rows", "string[]"),
            opt("notes", "TextDiffNote[]"),
            opt("masked", "true"),
            opt("next_hunk", "number"),
        ],
    },
    Shape {
        name: "ImageIspan",
        open: false,
        doc: "one ispan of an arrangement as the board's `image` answers it, and as `text.diff`'s `ispans` takes it: `width` consecutive permanent I-addresses from `i_start`, the first one's address in its one spelling, `width` a decimal string of at least one",
        fields: &[req("i_start", "string"), req("width", "string")],
    },
    Shape {
        name: "TextDiffNote",
        open: false,
        doc: "one thing identity shows and a diff of two texts cannot: `moved`, lines that moved with their identity kept, `before` their first and last line in `since` and `now` in the draft; `placed_twice`, lines that stand here by identity and at another place of the draft too; `retyped`, lines equal as text whose every byte is new — typed again, not kept or moved — said only for a block holding eight characters that are no whitespace or more; and `moved_within_lines`, `bytes` the moved positions no whole line holds, a decimal string, with no `before` and no `now`",
        fields: &[req("kind", "'moved' | 'placed_twice' | 'retyped' | 'moved_within_lines'"), opt("before", "[number, number]"), opt("now", "[number, number]"), opt("bytes", "string")],
    },
    Shape {
        name: "TextDiffUnchanged",
        open: false,
        doc: "`text.diff` — nothing changed: every position of the draft, as imaged at `as_of`, stands where `since` holds it, and `since` holds no other, identity compared once both images are mapped through the correspondence records the publications left, each draft's read in its owner's account; the now side given as `ispans`, every position of theirs, `doc` naming `since` again and `as_of` the position `since` was imaged at",
        fields: &[req("outcome", "'unchanged'"), req("doc", "string"), req("since", "string"), req("as_of", "number")],
    },
];

/// One call of the bridge as the file declares it.
///
/// It holds its name, its argument object — the members of each form it
/// takes, the session form first where it takes the guest form beside it —
/// and its result's type.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CallRow {
    pub(crate) name: &'static str,
    pub(crate) forms: &'static [&'static [Field]],
    pub(crate) result: &'static str,
}

/// The calls as the bridge spells them: the `Bridge` interface's rows.
///
/// There is one per name of [`crate::CALLS`], the dispatch's list, in its
/// order. The suite holds the two lists equal, and every optional member a
/// row of one form declares to the form its row reads it in.
pub(crate) const CALL_ROWS: &[CallRow] = &[
    CallRow { name: "boards", forms: &[&[]], result: "BoardRow[]" },
    CallRow { name: "session", forms: &[&[req("board", "string"), opt("principal", "number")]], result: "SessionOpened" },
    CallRow { name: "close", forms: &[&[req("session", "string"), opt("after", "string[]"), opt("frames", "CloseFrame[]")]], result: "Empty | CloseSent" },
    CallRow { name: "keygen", forms: &[&[opt("label", "string")]], result: "Keygen" },
    CallRow { name: "fingerprint", forms: &[&[opt("select", "string"), opt("payload", "boolean")]], result: "FingerprintRow[]" },
    CallRow { name: "claim", forms: &[&[req("board", "string"), opt("principal", "number"), opt("name", "string"), opt("paper", "boolean")]], result: "Claimed" },
    CallRow { name: "enroll", forms: &[&[req("board", "string"), req("payload", "string"), opt("principal", "number")]], result: "Enrolled" },
    CallRow { name: "bind", forms: &[&[req("board", "string"), req("principal", "number"), req("account", "string"), req("origin", "string")]], result: "Bound" },
    CallRow {
        name: "recover",
        forms: &[&[req("board", "string"), opt("principal", "number"), opt("lost", "string[]"), opt("stolen", "boolean"), opt("anchorLost", "boolean")]],
        result: "Recovered",
    },
    CallRow { name: "rotate", forms: &[&[req("board", "string"), opt("principal", "number"), opt("label", "string"), opt("payload", "string")]], result: "Rotated" },
    CallRow { name: "retire", forms: &[&[req("board", "string"), opt("principal", "number"), req("fingerprint", "string")]], result: "Empty" },
    CallRow { name: "handoff", forms: &[&[req("board", "string"), req("account", "string"), opt("payload", "string"), opt("principal", "number")]], result: "HandoffDelegated | Empty" },
    CallRow {
        name: "accept",
        forms: &[&[req("board", "string"), req("address", "string"), opt("label", "string"), opt("paper", "boolean"), opt("noAnchors", "boolean")]],
        result: "Accepted",
    },
    CallRow { name: "health", forms: &[&[req("board", "string")]], result: "Health" },
    CallRow { name: "probe", forms: &[&[]], result: "Probe" },
    CallRow { name: "node.start", forms: &[&[]], result: "Probe" },
    CallRow { name: "node.stop", forms: &[&[]], result: "Probe" },
    CallRow { name: "node.restart", forms: &[&[]], result: "Probe" },
    CallRow {
        name: "op",
        forms: &[
            &[req("session", "string"), req("frame", "unknown"), opt("anchors", "Anchors | FollowerAnchors"), opt("after", "string")],
            &[req("guest", "true"), opt("board", "string"), opt("origin", "string"), req("frame", "unknown")],
        ],
        result: "unknown",
    },
    CallRow {
        name: "publication.open",
        forms: &[&[
            req("session", "string"),
            req("draft", "string"),
            opt("also", "string[]"),
            opt("doc", "string"),
            opt("mint", "string"),
            opt("claim", "boolean"),
            opt("selection", "Ispan[]"),
            opt("notes", "string[]"),
            opt("readable_drafts", "string[]"),
            opt("published", "string[]"),
        ]],
        result: "PublicationPanel",
    },
    CallRow {
        name: "publication.count",
        forms: &[&[req("session", "string"), opt("statement", "string"), opt("switches", "Switches"), opt("answers", "Record<string, OriginAnswer>")]],
        result: "{ statement: string; draft: string; count: Count; price: Price; rows: PublicationRow[]; formatting: Formatting; windows: Window[]; parts: PartCounts[]; edition_links: number; p3_stands: boolean }",
    },
    CallRow { name: "publication.confirm", forms: &[&[req("session", "string"), opt("statement", "string"), opt("switches", "Switches"), opt("answers", "Record<string, OriginAnswer>"), opt("resolutions", "Record<string, MergeChoice>"), opt("as_of", "number")]], result: "Acknowledged | Restated | PublicationRefused" },
    CallRow { name: "publication.cancel", forms: &[&[req("session", "string")]], result: "Empty" },
    CallRow { name: "publication.standing", forms: &[&[req("session", "string"), req("draft", "string"), req("doc", "string"), opt("also", "string[]")]], result: "PublicationStanding" },
    CallRow {
        name: "publication.price",
        forms: &[
            &[
                req("session", "string"),
                req("draft", "string"),
                opt("also", "string[]"),
                opt("doc", "string"),
                opt("mint", "string"),
                opt("claim", "boolean"),
                opt("selection", "Ispan[]"),
                opt("notes", "string[]"),
                opt("readable_drafts", "string[]"),
                opt("published", "string[]"),
                opt("switches", "Switches"),
                opt("answers", "Record<string, OriginAnswer>"),
            ],
            &[
                req("session", "string"),
                req("ispans", "unknown[]"),
                opt("doc", "string"),
                opt("mint", "true"),
                opt("account", "string"),
                opt("claim", "boolean"),
                opt("base", "string"),
                opt("base_extent", "string"),
                opt("draft", "string"),
                opt("also", "string[]"),
                opt("keep_base", "boolean"),
                opt("require_head", "boolean"),
                opt("stretches", "unknown[]"),
                opt("places", "unknown[]"),
                opt("also_places", "unknown[]"),
                opt("links", "unknown[]"),
                opt("retract", "string[]"),
                opt("originals", "unknown[]"),
                opt("read_with", "string[]"),
                opt("supersede", "string[]"),
            ],
        ],
        result: "PublicationPriced",
    },
    CallRow { name: "merge.compose", forms: &[&[req("session", "string"), req("doc", "string"), opt("alternative", "string"), opt("draft", "string"), opt("fork", "string"), opt("into", "string"), opt("resolutions", "Record<string, MergeChoice>"), opt("as_of", "number")]], result: "MergeReport | PublicationRefused" },
    CallRow { name: "merge.land", forms: &[&[req("session", "string"), opt("resolutions", "Record<string, MergeChoice>"), opt("as_of", "number"), opt("into", "string"), opt("answers", "Record<string, OriginAnswer>")]], result: "MergeLanded | Restated | PublicationRefused" },
    CallRow { name: "merge.undo", forms: &[&[req("session", "string")], &[req("session", "string"), req("draft", "string"), req("withdrawal", "number")]], result: "Undone" },
    CallRow { name: "merge.withdraw", forms: &[&[req("session", "string"), req("draft", "string")]], result: "Withdrawn" },
    CallRow { name: "history.past", forms: &[&[req("session", "string"), req("draft", "string"), req("at", "number")]], result: "Past" },
    CallRow { name: "history.restore", forms: &[&[req("session", "string"), req("draft", "string"), req("at", "number"), req("as_of", "number")]], result: "Restored" },
    CallRow { name: "upload", forms: &[&[req("session", "string"), req("target", "string"), req("path", "string")]], result: "never" },
    CallRow {
        name: "fetch",
        forms: &[&[req("session", "string"), req("i", "string")], &[req("guest", "true"), opt("board", "string"), opt("origin", "string"), req("i", "string")]],
        result: "Uint8Array",
    },
    CallRow { name: "restore", forms: &[&[req("session", "string"), req("i", "string")]], result: "never" },
    CallRow {
        name: "search",
        forms: &[
            &[req("session", "string"), opt("board", "string"), req("query", "string"), opt("opts", "SearchOpts")],
            &[req("guest", "true"), opt("board", "string"), opt("origin", "string"), req("query", "string"), opt("opts", "SearchOpts")],
        ],
        result: "SearchAnswer",
    },
    CallRow {
        name: "places",
        forms: &[&[req("session", "string"), opt("board", "string"), opt("opts", "PlacesOpts")], &[req("guest", "true"), opt("board", "string"), opt("origin", "string"), opt("opts", "PlacesOpts")]],
        result: "PlacesAnswer",
    },
    CallRow { name: "held", forms: &[&[req("session", "string")]], result: "HeldRow[]" },
    CallRow { name: "held.show", forms: &[&[req("session", "string")]], result: "{ shown: boolean }" },
    CallRow { name: "resolve", forms: &[&[req("session", "string"), req("held", "number"), req("act", "'drop' | 'send'")]], result: "{ kept?: true; may_have_landed?: number[] }" },
    CallRow {
        name: "text.replace",
        forms: &[&[req("session", "string"), req("doc", "string"), req("old", "string"), req("new", "string")]],
        result: "TextReplaced | TextUnchanged | TextRefused | TextAnswerLost",
    },
    CallRow {
        name: "text.edit",
        forms: &[&[req("session", "string"), req("doc", "string"), req("edits", "TextEditPair[]")]],
        result: "TextEdited | TextEditUnchanged | TextRefused | TextAnswerLost",
    },
    CallRow {
        name: "text.move",
        forms: &[&[req("session", "string"), req("doc", "string"), req("first", "number"), opt("last", "number"), opt("before", "number")]],
        result: "TextMoved | TextMoveUnchanged | TextRefused | TextMoveHeld",
    },
    CallRow { name: "text.mark", forms: &[&[req("session", "string"), req("doc", "string")]], result: "TextMarked | TextRefused | TextMarkHeld | TextMarkPartial" },
    CallRow {
        name: "text.diff",
        forms: &[
            &[req("session", "string"), req("doc", "string"), req("since", "string"), opt("stat", "boolean"), opt("hunk", "number")],
            &[req("session", "string"), req("ispans", "ImageIspan[]"), req("since", "string"), opt("stat", "boolean"), opt("hunk", "number")],
        ],
        result: "TextDiffed | TextDiffUnchanged | TextRefused",
    },
    CallRow {
        name: "changes",
        forms: &[
            &[req("session", "string"), req("since", "number"), opt("limit", "number"), opt("class", "'drafts'"), opt("under", "string")],
            &[req("guest", "true"), opt("board", "string"), opt("origin", "string"), req("since", "number"), opt("limit", "number"), opt("under", "string")],
        ],
        result: "ChangesAnswer",
    },
];

/// The publication family's closed unions, each a type alias the file
/// declares ahead of the shapes (the crate's enums, spelled as the values
/// the shell answers spell them).
pub const ALIASES: &[&str] = &[
    "export type RowKind = 'own' | 'notes' | 'private' | { public: { read_with: boolean } };",
    "export type Destination = 'member' | { set: string };",
    "export type OriginAnswer = 'publish_first' | 'drop' | 'keep_private' | 'counterpart';",
    "export type Placement = { whole: { ordinal: number } } | { places: number[] } | { split: [number, number, number][] } | 'absent';",
    "export type Term = 'ispans' | 'places' | 'links' | 'retract' | 'read_with' | 'originals' | 'supersede' | 'stretches' | 'also' | 'also_places' | 'body' | 'values' | 'units' | 'reads' | 'entries' | 'bytes';",
    "export type AckVia = 'answer' | 'twin' | 'records' | 'walk' | 'edition_claim';",
    "export type Inert = 'unchanged' | 'empty' | { unanswered: { ispan: number; part: number; named: boolean }[] } | { publish_first: { ispan: number; part: number }[] };",
    "export type Missing = { copy: number } | { retraction: number };",
    "export type HandKey = 'own' | 'other' | 'bare' | 'lost' | 'unread' | 'unknowable';",
    "export type BaseStanding = 'at_head' | 'behind' | 'first' | 'superseded_first';",
    "export type GapKind = 'order' | 'anchor' | 'corner' | 'cut' | 'collision' | 'moves' | 'line';",
    "export type GapPlacement = number[] | 'after' | 'before' | 'omitted' | 'own' | { whole: number };",
    "export type MergeChoice = 'keep_both' | 'omit' | 'as_it_reads' | { order: number[] } | { keep_only: number } | { after: string } | { before: string };",
];

/// Returns a call's name as a method of the `Bridge` interface: quoted where
/// it carries a `.`, as the `publication` family's do.
fn method_name(name: &str) -> String {
    if name.contains('.') {
        format!("'{name}'")
    } else {
        name.to_string()
    }
}

/// Returns one form of a call's argument object as the file spells it.
///
/// It is `{}` where it carries no member, else `{ m: T; n?: U }`.
fn argument_object(form: &[Field]) -> String {
    if form.is_empty() {
        return "{}".to_string();
    }
    let members: Vec<String> = form.iter().map(Field::to_string).collect();
    format!("{{ {} }}", members.join("; "))
}

/// Returns the declaration file.
///
/// It holds the preamble, the aliases, every shape, the refusal union, the
/// events, and the bridge's rows.
pub fn declarations() -> String {
    let mut out = String::new();
    out.push_str("// skep-shell — the bridge's declarations (client.md §4b), generated from\n");
    out.push_str("// the crate's tables (`SHAPES` and `CALL_ROWS` in `src/shapes.rs`); every\n");
    out.push_str("// field name of a value the shell answers or emits is pinned by the crate's\n");
    out.push_str("// own suite against the values its code builds, and every optional argument\n");
    out.push_str("// member against the row that reads it.\n\n");
    out.push_str("export type Mode = 'UNCLAIMED' | 'CLAIMED-PERMISSIVE' | 'ENFORCING';\n");
    out.push_str("export type Empty = Record<string, never>;\n");
    out.push_str("export type Standing = 'public' | 'yours_to_read' | { held: { kind: 'named' | 'any_principal'; rung: 'document' | 'account'; issuer: string } };\n");
    out.push_str("export interface SearchOpts { limit?: number; offset?: number; reindex?: boolean }\n");
    out.push_str("export interface PlacesOpts { under?: string }\n");
    for alias in ALIASES {
        out.push_str(alias);
        out.push('\n');
    }
    out.push_str("export type Refusal = RefusedByBoard | HaltFace | BlockedFace | Unreachable | HeldLinesRefusal | WindowPartsOwedRefusal | LandingUnreadRefusal | NoOwnNodeRefusal | OtherPanelRefusal | MergeRefusal | BaseUnknownRefusal | TwoDraftsRefusal | ShellRefusal;\n");
    out.push_str("export type Outcome<T> = { result: T } | { refused: Refusal };\n");
    let event_names: Vec<String> = EventName::ALL.iter().map(|name| format!("'{name}'")).collect();
    let _ = writeln!(out, "export type EventName = {};\n", event_names.join(" | "));
    for shape in SHAPES {
        let _ = writeln!(out, "/** {} */", shape.doc);
        let _ = writeln!(out, "export interface {} {{", shape.name);
        for f in shape.fields {
            let _ = writeln!(out, "  {f};");
        }
        if shape.open {
            out.push_str("  [member: string]: unknown;\n");
        }
        out.push_str("}\n\n");
    }
    out.push_str("/** The calls (client.md §4b.1 — the `publication` family's four, the `merge` family's four and `history.restore` among them — this machine's notebook's three acts `node.start`, `node.stop` and `node.restart`, the read of a draft's standing `publication.standing`, the price of a publication with no panel stood `publication.price`, the read of a draft's past state `history.past`, the document index's listing `places`, the text edit of a draft `text.replace`, several of them in one call `text.edit`, whole lines of a draft moved by identity `text.move`, a mark of a draft to diff against `text.mark`, what changed in a draft since one `text.diff`, and the change feed's page `changes`): `POST /bridge/<name>` with the argument object; `{result}` or `{refused}` back. */\n");
    out.push_str("export interface Bridge {\n");
    for row in CALL_ROWS {
        let forms: Vec<String> = row.forms.iter().map(|form| argument_object(form)).collect();
        let _ = writeln!(out, "  {}(args: {}): Promise<Outcome<{}>>;", method_name(row.name), forms.join(" | "), row.result);
    }
    out.push_str("  answer(args: Answer): Promise<Outcome<Empty>>;\n");
    out.push_str("  cancel(args: Cancel): Promise<Outcome<Empty>>;\n");
    out.push_str("}\n");
    out
}

/// Returns the shape named `name`, where the table holds one.
pub fn shape(name: &str) -> Option<&'static Shape> {
    SHAPES.iter().find(|s| s.name == name)
}

/// Holds `value` to the shape `name` declares.
///
/// It is an object, every required field present, and — the shape not
/// `open` — no member outside the table: the pin every suite holds a value
/// the crate's code built to.
///
/// # Panics
///
/// Panics where `name` is not declared, `value` is no object, a required
/// field is missing, or — the shape not `open` — a member lies outside the
/// table.
#[cfg(test)]
pub(crate) fn assert_declared(name: &str, value: &serde_json::Value) {
    let shape = shape(name).unwrap_or_else(|| panic!("`{name}` is declared"));
    let members = value.as_object().unwrap_or_else(|| panic!("a `{name}` is an object: {value}"));
    for field in shape.fields.iter().filter(|f| f.required) {
        assert!(members.contains_key(field.name), "{name}: `{}` is required: {value}", field.name);
    }
    if !shape.open {
        assert!(members.keys().all(|k| shape.fields.iter().any(|f| f.name == k)), "{name}: a member the table does not declare: {value}");
    }
}

#[cfg(test)]
mod tests;
