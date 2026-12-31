//! Merging versions — the editor's act on a daughter.
//!
//! The module stands behind the `merge` feature; the design is the merge
//! record, `_designs/CLIENT/2026-10-14-reconciling-versions-design.md` in
//! the skep-ux-design repository, §0 and §7.
//!
//! The merge reads the base — a member, or the document's own arrangement
//! from before its first version — and the sides as ispan lists, and from
//! those lists alone it knows what each side removed (a base position
//! absent from that side), what each side added (a position not the base's)
//! and where each addition sits (between which two base positions). It
//! builds the merged list M by walking the surviving base positions in the
//! base's order — or the order the sides that moved them gave, composed
//! where they touch different material — dropping every position any side
//! removed, and placing each side's additions back at the place their
//! anchors name, under the rules. It never guesses: every gap gets a
//! deterministic placement, and the ones the rules do not settle are marked
//! unsettled with that placement shown as the default, so whoever is
//! merging — a person or an agent — sees them and resolves them with
//! judgment, or stops. The list, the gap report and the counts come back
//! before anything is written.
//!
//! This build holds the library whole but its surfaces: [`compose_ispans`],
//! the pure core, with [`base_of`] and [`script`] beside it; [`compose()`],
//! the reads of §1.3 in order over a board but step 6's, the shot's bytes,
//! which the landing reads — every read at ONE board position, which the
//! result carries as `as_of` — writing nothing; [`land()`] and [`resume`],
//! the one `publish` of the merged list from the head — every window part
//! of the merge answered by its caller first and composed through the
//! publication family's one core, a part unanswered refused with nothing
//! sent ([`Refusal::WindowPartsOwed`]; the `windows` module's doc), a draft
//! side's words a record names as published sent by reference to them — with
//! its signed body carrying the supersession claims — one per daughter,
//! each marking the daughter superseded by the member in the commit that
//! mints it, and a shot superseding none that would publish the head's own
//! list again refused ([`Refusal::HeadHolds`]) — every write asked again
//! once under its id where its answer is lost — the
//! claims' read, the record in a merge journal, a private document of the
//! merger's own and never a published one, with its link homed beside it,
//! the draft landing — one `set_arrangement` typed against the position the
//! merge was composed at, into the draft named or into a fresh draft staged
//! from the head, the draft's base re-recorded on that head and the merge
//! marked, a newer head told, a landing of the merge begun in a draft and
//! never recorded named before any stage and never landed twice
//! ([`Refusal::LandingBegun`]) — and the residue walk over a lost
//! acknowledgment; [`record_published`], the record of a merge a
//! publication of the merger's own landed — the editor's shot from the
//! draft the merge was landed in — written once and never a second shot;
//! [`replaced`], the stretches of a draft a landing there would replace;
//! [`landed_draft`], the person's own latest draft landing of a merge found
//! with its sides' states ignored; [`landing_record`], their own record of
//! the landing a draft's merge marker marks, found through the draft
//! whatever the merge landed in since; [`standing_landing`], the same for
//! the landing a draft named alone marks as it stands — its marker, or with
//! no recorded base the landing standing by its `set_arrangement` rows;
//! [`baseless_landing`], that landing, which stands from its write until it
//! is taken back, the landing it went over then standing again (skep #914;
//! the `landings` module's doc);
//! [`undo`](fn@undo) and [`withdraw`], the two ways a merge landed
//! in a draft is taken back out, each one `set_arrangement` — the undo
//! putting the draft back as it stood before the landing, its base
//! restored, the marker it carried then put back (skep #964) and its words
//! mapped through the publication's correspondence records, typed against
//! the landing's position, the latest write that put the landing's marker
//! back where only the take-back and its undo moved the words since, or
//! the caller's own last acknowledgment past both; the withdrawal taking
//! the merge out and keeping
//! the words, the base re-sent unmoved — with a replacing record of the
//! kind (the `undo` module's doc); [`unwithdraw`], a withdrawal's undo,
//! one `set_arrangement` putting the marker the withdrawal cleared back as
//! it stood, its position the landing's (skep #870); [`verify`], the
//! record's testimony
//! recomputed; the record kind and the journal under [`record`] and
//! [`journal`]; and [`Refusal`], every refusal the reads, the landing, the
//! undo, the withdrawal and its undo can meet. Absent, by name:
//! every surface — the `skep merge` command, which skep-cli builds over
//! this module, the attendant's call, skep-mcp's compose-and-report tool,
//! the editor's scene and its copy.
//!
//! **The one rule** (merge record §2): a case is safe when the two sides
//! touched different material; a conflict when they touched the same
//! material or the same spot — "same material" known exactly by ispan
//! identity, so a move is not a touch and an identical addition at one spot
//! is not a difference, while one identity two sides placed at two spots
//! is (CM-I33) — or met at one line's edge, a change inside a line and
//! another side's right after its break, or one at a line's start and
//! another side's inside that line, each change an addition or a removal
//! one side alone made with no words of its own in its place, one of the
//! two at least an addition, and neither a change the other side also made
//! (the owner's ruling of 2026-11-24; skep #1173, #1176). Seven kinds of
//! gap carry it, and the rules settle one:
//!
//! * `order` — two or more sides added at one spot: unsettled, the commit
//!   order shown as the default, each side's ispans together.
//! * `anchor` — an addition beside a removal, one anchor surviving and no
//!   base position between its anchors removed by two sides: settled,
//!   placed beside the survivor — save at a line's edge, `line`.
//! * `corner` — an addition whose anchors are both gone: unsettled, the
//!   default after the nearest surviving base position to its left.
//! * `cut` — an addition whose anchors the spine's order parts — at a cut
//!   another side's move opened, or the base's order where the adding
//!   side's own move is not applied: unsettled, the default after the left
//!   anchor.
//! * `collision` — two or more sides removed overlapping material, whether
//!   all, some or none of them put something in its place, every side's
//!   addition there in it, its own side a remover or not: unsettled, the
//!   default what was put there kept in the commit order.
//! * `moves` — a side's move the spine did not take: unsettled. The sides'
//!   moves fold in the order listed, each applied where it composes with
//!   those applied before it, and the gap stands for each that does not —
//!   as where two sides moved overlapping material — the default the order
//!   the fold gave, or the hinted side's under a `spine_hint`. And one fresh
//!   identity two or more sides placed at different spots, each spot read
//!   by the base positions every holder keeps: unsettled, its `spots`
//!   naming each placement, the default the earliest holder's, numbered
//!   before every other gap (CM-I33). The same identity at one spot is kept
//!   once, where it breaks no side's own order, whichever side is listed
//!   first: with no gap where one side's words there are an in-order part
//!   of another's, and at an `order` gap where the sides order the words
//!   they share otherwise or each set words of their own beside them, each
//!   such side's group listing every word it placed and M laying each once.
//! * `line` — one side's addition, between two anchors that stand together
//!   or R2's beside a removal, next in M to another side's change at a
//!   line's edge, only surviving base text between them: unsettled, the
//!   default its own place. The change is another side's addition, or a
//!   removal one other side alone made with no words of its own in its
//!   place, which stands in M as a point where its bytes were and which the
//!   gap names under `removed`, each `{side, after, before}` ([`Removed`]);
//!   the removal stands whatever the merger chooses, the choices placing
//!   the addition. Neither change is one the other's side also made: a word
//!   kept once is each holder's that placed it, whichever keeps its copy,
//!   so a side whose every change the other made too asks nothing. A cut, a
//!   corner and a collision ask already, and none is one of a pair. The
//!   line rule reads as much of that text as decides it, a line break the
//!   byte `\n`, through the first side listed — its last byte, the position
//!   before the first change and the text's first 4,096 positions, more only
//!   where a longer line leaves it open, the removals beside one addition
//!   weighed from the nearest outward until a break parts them from it; two
//!   changes inside one line, or a whole line or more apart — a removal from
//!   a line's start beside an addition after its break among them — ask
//!   nothing, and words two or more sides added at one spot stay an `order`
//!   gap.
//!
//! Beside them the value rule (§5), the client's and optional: the same
//! bytes added by two sides at one spot are kept once, the earlier side's
//! identity, and a gap left with one side's material is settled by it; the
//! record lists each place kept once under `values.applied`, and
//! [`Record::deduped`] reads each with the sides kept and the ispans dropped,
//! which stay in their side with any link on them; a retype beside an edit
//! keeps the retyping side's identity unless the caller asks the base's
//! back, and the record then lists each retyped ispan M no longer holds under
//! `values.retyped`, with its side. The rule reads the values of the ispans it
//! compares, and the line rule reads, whatever the value rule's switches,
//! the text that decides whether two sides' neighbouring changes meet at a
//! line's edge — the same positions for every reader, no ispan of the base
//! text between them past those read (skep #1174) — an ispan a side windows
//! from another document among either. Where the reader may not read that
//! document the composition refuses naming it: at the value rule's read
//! [`Refusal::Unreadable`], at the line rule's [`Refusal::LineTextWithheld`]
//! with the pair's anchors, its ways on a share of the document or its
//! words published; [`verify`] answers [`Verdict::Unreadable`] naming it,
//! and no switch keeps the line rule from its read.

mod compose;
pub mod gate;
pub mod held;
pub mod journal;
pub(crate) mod land;
mod landings;
pub(crate) mod reads;
pub mod record;
pub mod settle;
pub(crate) mod shared;
pub mod told;
pub(crate) mod undo;
pub(crate) mod windows;

#[cfg(test)]
mod tests;

pub use compose::{
    base_of, compose_ispans, script, Choice, Composed, Gap, GapId, GapKind, InPlaceOp, Item, Options,
    PlacedIspan, Placement, Removed, ResolvedBy, Resolution, Ispan, IspanCounts, SideIx, Spot, ValueLog,
};
pub use land::{
    foresee, land, land_as_agreed, put_aside, record_published, replaced, resume, Foreseen, GoesOut, Landed, Landing, Merger, Replaced,
    SHOT_BODY_BUDGET,
};
pub use landings::baseless_landing;
pub use windows::{given_parts, into_no_change, owed_parts, part_answers, publishes_no_change, side_of_no_change, Answers, Flag, Misfit, WindowPart};
pub use reads::{
    compose, head_of, origin_of, Family, Inputs, Merged, NoUndo, Refusal, Role, Side,
    SHOT_ISPAN_CAP,
};
pub use crate::publication::SupersedeCause;
pub use record::{
    current, landed_draft, landing_record, standing_landing, verify, Deduped, PartAnswer, Record,
    RecordKey, RecordLanding, RecordedAnswer, SideAt, SideState, Verdict,
};
pub use undo::{undo, unwithdraw, withdraw, Undone, Unwithdrawn, Withdrawn};
