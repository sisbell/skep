//! `skep merge`, the fourteenth command, over `skep_client::merge`.
//!
//! Its design is the merge record,
//! `_designs/CLIENT/2026-10-14-reconciling-versions-design.md` in the
//! skep-ux-design repository, §6 "The CLI and the agent adapter";
//! `client.md` §2.1 lists the thirteen it stands beside, none touching
//! content — this one does, which is why the library's `merge` feature is
//! on for this crate alone. The board, the document and one side are named
//! — an alternative member; a draft, read at the board's head, whose base
//! the library derives from the base the board records it was staged from
//! (`doc_metadata`'s `base`), up the bases the board recorded for each
//! member on its line, never from an address (`--base` names it only to be
//! checked, and one the board's records do not derive is refused), the
//! report's `sides` carrying the position the draft was read at, which a
//! verifier reads the draft and its recorded base as of, and a fork or a
//! draft side carrying its state, `arranged`, the position its text last
//! changed at when the merge was composed; or another
//! account's fork of the document, whose base is derived so from where the
//! board records it standing — the base it records for a fork its owner
//! staged (`doc_metadata`'s `base`), which each landing into it moves to
//! the head, else its source (`doc_metadata`'s `source`) — a document of
//! the owner's own account given as `--fork` refused `fork_of_owner`, the
//! owner's draft being the `--draft` side — a side begun from the bare
//! document before its first version, a draft or a fork unpublished or a
//! member published beside version 1, composing over the document's own
//! arrangement from before that version, the report's `base` the document
//! itself — and the head where the feed walk should not supply it; the
//! command composes the merge under the rules — every read at one board
//! position, the report's `as_of` — and prints the `Merged` report as one
//! JSON document on stdout, exit 0, each gap that nobody settled told on
//! stderr and under `unsettled` (**The gaps**). A run with no landing says that nothing was
//! merged, and gives the line that lands the merge (`next`). With `--publish` it lands
//! the merge as the document's next version with its record, once no gap of
//! it is open and a yes was given to the statement of what that makes public
//! (`publishing`; CLIENT-2978) — every window part of the
//! merged text answered by name first (`--window`, `--leave-out`,
//! `--keep-private`), this command answering none for the person: with a
//! part unanswered it publishes nothing and refuses, exit 3, every part and
//! the answers it admits said (`owed_block`; the merge record's §1.5
//! and §6) — and a `--draft` side's own words taken from the draft in the
//! same commit, so it reads them as published, words a record already names
//! as published sent by reference to them, and a draft changed since the
//! composition refused with nothing published (the library's `land` doc) —
//! and that side's words looked through for secrets first, the keys of this
//! machine's store and the session's token among what is looked for: a match,
//! or a thing that could not be judged, ends the command with 3 and publishes
//! nothing (`stopped_at_secrets`) —
//! and where the merge is public already, by a run whose answer was lost say, it is found,
//! named and recorded, and where the head already holds the merged list it says so; either
//! publishes nothing and ends 0, the report's `outcome` `unchanged`, no second version
//! identical to the head minted; a
//! stop after the composition at `--publish` says the run that finds a
//! version the shot may have landed, `--head` naming the head this merge was
//! composed on; with `--into` it sets a draft's whole text to the merged list
//! as one `set_arrangement` typed against that position — what the draft held
//! replaced and named, which `--undo` puts back while nothing else is written
//! there, and `skep restore` after that; a draft that carries this very merge
//! already is gone on from as it stands, what was written in it since and what
//! it settled kept (`over_the_draft`); refused whole where the draft changed
//! since the composition; the draft's base re-recorded
//! on the head and the merge marked beside it where the board
//! records a base for it; with `--new` it stages a fresh draft from the head
//! and lands there — or, where the merger's own landing of this composition
//! already stands in a draft a record of theirs of the key names, whatever
//! landed or was taken back in another since, the draft still marking it and
//! holding the merged list this run composed, reports that landing and
//! stages nothing, its `fresh` false — a landing taken back, whatever its
//! take-back's record says, standing no more, and a landing of the key with
//! other `--resolve` choices no landing of a run's that gives choices, while a
//! run that gives none finds it, those choices kept — and where a fork or
//! a draft side moved since the merger's own landing of the merge, so the
//! key is another, lands in the draft the merger's newest record of the
//! merge naming a draft landing names, no take-back of theirs replacing it,
//! found with the states ignored (`landed_draft`), its `fresh` false — over
//! whatever that draft holds now, that landing's words, edits made in it
//! since or another merge landed there since, each stretch it replaces
//! named under `landed.replaced`, and what was settled there kept at each gap
//! that is as it was — and where the merge landed in a draft of
//! the merger's that no record of theirs names — a landing cut off before
//! its record — lands nothing and stages nothing, refused `landing_begun`
//! naming the draft, exit 3, for `--into` that draft in place of `--new` to
//! land it with its record, or `--undo` it; and the report then carries the
//! landing, naming a newer version published since where the board tells
//! one. `--journal`
//! names the merge journal (decision 7), `--kind` the record kind's type
//! address (decision 9's row is interim and unpinned, so the caller names
//! it). The board's refusal is exit 1; a refusal of the library's own, a halt, and a merge stopped at an open
//! gap or at a choice that is not taken, exit 3 (SOURCE-CLIENT-1273). A `withheld` refusal —
//! a document the merger may not read; a window onto one in the text the
//! composition reads, under every switch, to tell whether two sides'
//! changes meet at a line's edge (skep #1174, #1176); or an origin a
//! write's ispan windows — names the document, the second the two changes'
//! places in the merged text and the ways on, a share of the document or
//! its words published, the third the positions of its words in the list
//! the write sends, and the command says beside it what the run did:
//! nothing composed; the merge composed, and nothing published or merged;
//! nothing taken back or out.
//!
//! **The gaps.** A gap that neither the rules nor the merger settled is open,
//! and nothing is published with one open (CHANGE-SETS-1070): `--publish` ends
//! with 3, nothing sent, and tells each open gap (`gaps::say`): what stood
//! there, what each side has and whose it is, how it reads merged, and each
//! choice with what it would make of the place. Behind them stand whole lines
//! to type, which hold in another folder and in a new terminal
//! (`gaps::Typed`). The same is so of a gap in a merge that a private side of
//! this one holds. A `--resolve ⟨gap⟩=⟨choice⟩` settles one: `keep:⟨side⟩`
//! that side's whole reading, `both`, `order:⟨side⟩,⟨side⟩`, `omit`, and in a
//! draft that carries the merge `as_it_reads`, what stands there now;
//! `after:` and `before:` move the words to a place that no report has shown,
//! so they land in a draft alone. At a `moves` gap with spots, one set of
//! words two sides placed at two places, `order:⟨side⟩` or `keep:⟨side⟩`
//! takes that side's placement (CM-I33). Every choice names a gap by its
//! number in one report of the same composition, which no choice renumbers:
//! `order:⟨side⟩` at the spine's `moves` gap orders the merge by that side and
//! leaves every other gap its number, and a choice naming a gap that order
//! removes is applied nowhere and listed under `ignored` (skep #1155). So a
//! run that lands names that report by its position, `--as-of`
//! (CHANGE-SETS-1136): where it names none, or the head or a side changed
//! since, nothing is written and the gaps as they stand now are told; where
//! the head moved under a `--publish`, by the board's own refusal too
//! (`supersede_refused`, `head_moved`), the way on is the new head's report.
//! Where the merge is public already, by a run whose answer was lost, the
//! version is named, its record is written from what the version holds, and no
//! gap is asked (`public_already`). Words of the merger's own are put at a gap
//! with the tools of `skep-mcp`, in the draft that `--new` makes.
//!
//! **The journal.** A merge record is kept only in a private document: a
//! journal is a private document of the merger's own, a published one is
//! refused before any write, no publication publishes a merge record, and
//! what a merge makes public is its version and, at a published daughter,
//! the claim riding its shot. A `--journal` that cannot take the record is
//! refused before the landing's or the take-back's first write, nothing
//! written: one the merger may not read, one the board does not register or
//! another account's as the library's halt naming the journal and the
//! check it fails, exit 3; a published one as the board's refusal under
//! `published_target`, exit 3 — "⟨J⟩ is published, and a merge record is
//! kept only in a private document — nothing was merged and nothing was
//! written. Name a private document of yours with --journal, or leave
//! --journal out to use your private journal.", the take-backs saying
//! nothing was taken back or out. The composition's talk says the fact
//! before any landing flag is acted on, where `--journal` names a published
//! document: the refusal's first clause, then "— landing this merge there
//! is refused". A run whose landing already stands writes its record first
//! and checks no journal before it; a journal met failing there, or a board
//! too busy to answer the find of the account's own journal with no
//! `--journal` named, leaves the merge standing with its record unwritten,
//! exit 3.
//!
//! **The two take-backs** (skep #783), each with `--kind` and nothing of
//! the composition's: `--undo ⟨S⟩` puts the draft back as it stood before
//! the merge landed in it — its words restored and its base where it
//! records one, the merge taken out, and the merge it carried before
//! standing again where it carried one: its marker put back (skep #964),
//! or on a draft with no recorded base, which carries none, the landing
//! its rows leave standing (skep #914), read after the undo and named in
//! the talk with the `--undo` that takes it back as a step of its own — in
//! one write typed against the landing's position, or the latest write that
//! put the landing's marker back where only a take-back and its undo moved
//! the words since, so a draft changed since is refused with nothing
//! changed — and `--withdraw ⟨S⟩` takes the merge out and keeps the words,
//! the draft's next version then an ordinary one. Each prints one JSON
//! document carrying the act, the draft, the write's position, the
//! replacing record's link and the case, the undo's with the base restored
//! and the marker the draft carries again — null on a draft with no
//! recorded base whatever its rows leave standing, which the talk alone
//! names. An undo of what was taken back before writes nothing, says so and
//! ends 0; else where there is nothing to undo or take out the library's reason
//! is the refusal, exit 3, and nothing was sent — an inherited marker's
//! said naming `--withdraw`, which takes it out, and a withdrawal's of a
//! draft carrying no marker naming `--undo`, which takes back a landing in
//! a draft with no recorded base, a draft that never carries one.
//!
//! Which board, and as whom (`settled`): in a project's folder that project's board and that
//! folder's person, unless the line names another, and each is said.
//!
//! The session is the command's own: the selected signing key (the file
//! `--key` or `SKEP_KEY` names, else the store's), a content-scoped signed
//! session opened as `skep session` opens its, and closed on every exit —
//! the shot is signed by that key, so `SKEP_SESSION` is never read here: a
//! token cannot sign. The record and its link go into the merger's private
//! journal, unsigned. The library's refusals come to their stops through
//! the renderer the commands share (`commands.rs`'s `refused`, under a
//! `Step`), save those whose library words name an act this command has
//! none of — a `resume`, a draft discarded, a fork made afresh — worded
//! here naming its own flags (SP-10): `landing_begun`, `head_holds` and
//! `fork_base_moved` at a landing ([`refused_landing`]), an inherited
//! marker's `nothing_to_undo` and a withdrawal's `no_merge` at a take-back,
//! beside the take-backs' `history_reclaimed` ([`refused_taking_out`]); and
//! `supersede_refused` at `head_moved` after a `--resolve`, whose numbers
//! name gaps of this composition alone ([`refused_landing`]). A
//! landing stopped by a halt or the session's end says the run that takes
//! it on where its write stands with its record unwritten: at `--publish`
//! the `--head` the merge composed on, at a landing into a draft named
//! `--into` that draft, at a `--new` landing over the merger's earlier one
//! `--into` that draft in place of `--new`, and at a fresh one `--new`,
//! which names the draft the landing stands in.
//!
//! **A merge stands right behind the head it was composed on, or nowhere** (CLIENT-2504).
//! The shot asks the board for that. Where another version landed first, or the line names
//! an older `--head`, nothing is published, and the line that composes on the newer version
//! is given (`publishing`). An earlier build published such a merge beside the head: a
//! daughter that holds this merge's result. Where one is found it is reported under
//! `landed.daughter`, and the talk names the run that merges it with the
//! new head (C-46's re-apply): `--alternative` that daughter in place of
//! this run's side, `--retries` one higher and no `--head`, any choice given
//! by that run's own report — it asks only where the new head's changes
//! meet this merge's, and marks the daughter superseded — where this run's
//! side composed again asks every gap again and leaves the daughter
//! standing beside the head.
//!
//! **Who resolves (decisions 1–5).** A `--resolve` is the merger's, and the
//! record keeps who the merger was — `person` where stdin and stderr are
//! both a terminal, `agent` where they are not. This is the one place the
//! command tells the two apart; it is no person door and runs without a
//! terminal.
//!
//! The report's members take the record's §4 names where they coincide
//! (`doc`, `base`, `sides`, `gaps`, `values`, `record`); the report adds
//! `head`, `ispans` (M as `origin`, `i_start`, `width`, `side`, `family`),
//! `counts`, `cap`, `over_cap`, `prior`, `ignored`, `deduped` (each place
//! the merge kept once, words both sides added alike at one spot, the merge
//! record's §5 case (g): `{gap, kept, dropped}`, the sides whose copy M
//! holds and every other side's ispans, which stay in that side with any link
//! on them, the talk naming each; and under `values.retyped` each ispan
//! `--retype` took out of the merge, §5 case (f), its side's copy staying
//! in that side, the talk naming each too), `as_of` — the one
//! position the composition stands at, where every side that can change
//! held the state it was read in — `landed`, and to
//! each gap a `default` — its placement as this run composed it, in
//! `--resolve`'s own spelling, so a merger copies it and varies it — and
//! `unsettled`, where a gap is open: `as_of` and `gaps`, each open one whole
//! (`skep_client::merge::told`) — and `brought`, where a private side was itself
//! made by a merge with an open gap or quotes one: for each such merge the draft it
//! was `landed_in` and those `gaps`. A
//! `line` gap that another side's removal meets at a line's edge carries
//! the record's `removed`, each removal `{side, after, before}` by the
//! surviving positions either side of it, and the talk names each beside
//! the gap's place and says it stands whatever is chosen (skep #1176). A
//! draft landing's `landed` carries the draft, the write's `position`, the
//! `record`, `head_moved` (the newer head told, else null) and `fresh`
//! (whether this run staged the draft, as the library's landing answers it:
//! false for `--into` and for a landing found standing) — a landing found
//! standing, made before this run's composition with nothing written now,
//! is said in the talk as found and never as made: at `--new` a `landed`
//! with `fresh` false and no `replaced`, at `--publish` one whose `position`
//! is at or below `as_of` — and `replaced`, each stretch of the
//! draft as it stood at the composition's position that the landing
//! replaced, `{ordinal, width, origin, i_start}`: where it goes into the
//! draft of the merger's own earlier landing of the merge, a side having moved
//! since it, `[]` where the merge
//! carries all it held; and elsewhere where
//! it puts aside words that no version and no side has. Its words stand
//! under `put_aside`, the talk naming them, until when `--undo` puts
//! them back, and the `skep restore` that does after that. The earlier landing
//! is for `--into` the
//! draft named, where the landing standing in it, read by the draft's mark —
//! its marker, or with no recorded base the landing standing by its
//! `set_arrangement` rows, which a restore or any other re-arrangement
//! neither ends nor brings back (skep #914) — is that earlier landing,
//! whatever the merge landed in since (`standing_landing`); for `--new` it
//! is the draft the merger's newest record of the merge naming a draft
//! landing names, no take-back of theirs replacing it, whatever that draft
//! holds now.
//!
//! Where a yes is owed the report has the `statement` too, its `digest`, the `board`, the
//! `account` and the `principal`, what the version `supersedes`, and an `outcome`, `refused`
//! or `restated`; and one that published has `outcome` `done`, the `board` and the `digest`.
//!
//! `--json` is every command's flag and changes nothing here:
//! the report is JSON always.

use std::collections::BTreeMap;

use serde_json::{json, Value};
use skep_address::Address;
use skep_client::address::parse_address;
use skep_client::board::{Board, MergeMarker, Token};
use skep_client::ceremony::handshake::Session;
use skep_client::halt::Halt;
use skep_client::leak_gate::{checked_json, OwnSecrets, Said};
use skep_client::merge::gate::{self, Came, Open};
use skep_client::merge::settle::{is_the_head, Reading, Recorded, State};
use skep_client::merge::told::{self, Told};
use skep_client::merge::{
    baseless_landing, compose, head_of, into_no_change, journal, land, landed_draft, publishes_no_change, put_aside, record_published,
    replaced, side_of_no_change, standing_landing, undo, unwithdraw, withdraw, Answers, Choice, Family, Flag, Gap, GapId, GapKind, Inputs, Landed,
    Landing, Merged, Merger, Misfit, NoUndo, Options, Placement, Record, RecordLanding, Refusal,
    Replaced, Resolution, ResolvedBy, Side, SideIx, SideState, SupersedeCause, Undone, Unwithdrawn,
    WindowPart, Withdrawn,
};
use skep_client::publication::OriginAnswer;
use skep_client::sheet::render_inert;
use skep_client::sign::Signer;

use super::settled::{Acting, SignedIn};
use super::{closed, data_verbatim, has_terminal, journal_published, refused, refused_under, say_checked, talk, Step, Stop};
use crate::args::{CommandLine, Usage};

mod gaps;
mod publishing;

use gaps::{Given, Telling, Typed};
use publishing::Publication;

/// How the merge lands, where a landing flag is given.
enum Land {
    /// `--publish`: one shot from the head, the record beside it, under
    /// the caller's answers at the merged text's window parts, once a yes was given to the
    /// statement of it (`publishing`): the digest that the line gives as one, where it does.
    Publish(Box<Answers>, Option<String>),
    /// `--into ⟨draft⟩`: the merged list set as this draft's whole
    /// arrangement in one write, typed against the composition's position.
    Into(Address),
    /// `--new`: a fresh draft staged from the head, then the same write.
    ///
    /// Where the merger's own landing of this composition stands in a draft
    /// a record of theirs of the key names, the draft still marking it and
    /// holding the merged list, the library reports it and stages nothing.
    New,
}

impl Land {
    /// Returns the step a refusal of this landing answers.
    fn step(&self) -> Step {
        match self {
            Land::Publish(..) => Step::Publish,
            Land::Into(_) | Land::New => Step::Draft,
        }
    }

    /// Returns what stands behind the merge's own flags in a line that goes on with this
    /// landing: a publication's with each answer that was given, and never with a yes.
    fn rest(&self) -> String {
        let Land::Publish(answers, _) = self else { return " --new".to_string() };
        let each = |flag: &str, named: &[Address]| named.iter().map(|at| format!(" {flag} {at}")).collect::<String>();
        format!(" --publish{}{}{}", each("--window", &answers.window), each("--leave-out", &answers.leave_out), each("--keep-private", &answers.keep_private))
    }
}

/// What the command line asks, judged whole before any socket opens.
///
/// §2.3's exit 2 is the flags' shape alone.
struct Asked {
    /// The act: a composition with its landing, or a take-back.
    act: Act,
    kind: Address,
    journal: Option<Address>,
}

/// The act the line asks.
enum Act {
    /// Compose, and land where a landing flag is given.
    Merge {
        doc: Address,
        side: Side,
        base: Option<Address>,
        head: Option<Address>,
        options: Options,
        /// The choices given at gaps (`gaps`).
        given: Vec<Given>,
        /// The position of the report that they were read from.
        as_of: Option<u64>,
        landing: Option<Land>,
    },
    /// `--undo ⟨S⟩`: the draft back as it stood before the merge landed.
    Undo(Address),
    /// `--undo ⟨S⟩ --withdrawal ⟨P⟩`: a withdrawal taken back (skep #870).
    ///
    /// The merge the withdrawal at P took out of the draft is put back as
    /// it stood.
    Unwithdraw(Address, u64),
    /// `--withdraw ⟨S⟩`: the merge taken out, the words kept.
    Withdraw(Address),
}

/// How one pass over the line went.
enum Went {
    /// The line is done.
    Done,
    /// What a person said yes to has changed since: the merge is to be composed again, and
    /// what it would publish now is to be said and asked anew.
    Again,
}

pub fn merge(c: &CommandLine) -> Result<(), Stop> {
    // Who the merger is, read off the std streams and nothing else: a person
    // at a terminal, an agent anywhere else (the module's doc).
    let by = if has_terminal() { ResolvedBy::Person } else { ResolvedBy::Agent };
    let asked = Asked::of(c, &by)?;
    let acting = Acting::of(c)?;
    let SignedIn { session, signer, principal, known, .. } = acting.signs_in(c, "merging")?;
    let own = acting.store.own_secrets();
    let typed = Typed::of(c, known, &asked.kind);
    let mut again = false;
    let outcome = loop {
        match run(&acting.board, &session, &*signer, &own, &asked, &typed, &by, principal, again) {
            Ok(Went::Again) => again = true,
            Ok(Went::Done) => break Ok(()),
            Err(stop) => break Err(stop),
        }
    };
    // The session is closed on every exit (`skep session` alone leaves its
    // open, on purpose).
    closed(session, outcome)
}

/// Runs the act under the session: the head, the composition and the
/// landing, or a take-back with no composition.
///
/// The landing is made where one is asked, and the report goes on stdout.
///
/// # Errors
///
/// Returns a halt where no head is named and the document has no version; a
/// library refusal ([`refused`]) from the read of the head, the composition,
/// the landing, the undo or the withdrawal; and the halt a write stdout
/// refuses comes to.
#[allow(clippy::too_many_arguments)]
fn run(
    board: &Board,
    session: &Session<'_>,
    signer: &dyn Signer,
    own: &OwnSecrets,
    asked: &Asked,
    typed: &Typed,
    by: &ResolvedBy,
    principal: u64,
    again: bool,
) -> Result<Went, Stop> {
    let token = session.token();
    let merger = Merger::new(token, session.account(), signer, own);
    let Act::Merge { doc, side, base, head: named_head, options, given, as_of, landing } = &asked.act else {
        let report = match &asked.act {
            Act::Undo(draft) => {
                talk(format!("taking the merge back out of {draft} at {}", board.dialed()));
                let undone = match undo(board, merger, draft, &asked.kind, None, asked.journal.as_ref()) {
                    // It was done before: there is nothing to do.
                    Err(done @ Refusal::NothingToUndo { why: NoUndo::TakenBack, .. }) => {
                        talk(done.to_string());
                        let unchanged = json!({"act": "undo", "draft": draft.to_string(), "outcome": "unchanged"});
                        data_verbatim(unchanged.to_string().as_bytes())?;
                        return Ok(Went::Done);
                    }
                    undone => undone.map_err(|r| refused_taking_out(draft, r, Step::Undo))?,
                };
                // A draft with no recorded base carries no marker: the landing
                // its rows leave standing is read after the undo, a refusal of
                // that read stopping nothing, the undo standing (skep #914).
                let rows = undone
                    .restored
                    .is_none()
                    .then(|| baseless_landing(board, Some(token), draft));
                talk(undone_line(&undone, rows.as_ref()));
                undone_value(&undone)
            }
            Act::Unwithdraw(draft, withdrawal) => {
                talk(format!("putting the merge back into {draft} at {}", board.dialed()));
                let unwithdrawn = unwithdraw(board, merger, draft, &asked.kind, *withdrawal, None, asked.journal.as_ref())
                    .map_err(|r| refused_unwithdrawing(draft, *withdrawal, r))?;
                say_unwithdrawn(&unwithdrawn, *withdrawal);
                unwithdrawn_value(&unwithdrawn, *withdrawal)
            }
            Act::Withdraw(draft) => {
                talk(format!("taking the merge out of {draft} at {}", board.dialed()));
                let withdrawn = withdraw(board, merger, draft, &asked.kind, asked.journal.as_ref())
                    .map_err(|r| refused_taking_out(draft, r, Step::Withdraw))?;
                say_withdrawn(&withdrawn);
                withdrawn_value(&withdrawn)
            }
            Act::Merge { .. } => unreachable!("the composition is matched above"),
        };
        data_verbatim(report.to_string().as_bytes())?;
        return Ok(Went::Done);
    };
    let head = match named_head {
        Some(h) => h.clone(),
        None => head_of(board, Some(token), doc).map_err(|r| refused(r, Step::Compose))?.ok_or_else(|| {
            Halt::face(
                format!("{doc} has no version to merge into"),
                "the board names no newest version of it: none was published yet, or this is itself a version or a private draft",
                "publish the document's first version, or give --doc the document's own address",
            )
        })?,
    };
    talk(format!(
        "merging {} with {head}, the head of {doc}, at {}",
        side_named(side, base.as_ref()),
        board.dialed()
    ));
    // Nothing of a change goes out by a merge, and that is told
    // before anything is composed or asked (CHANGE-SETS-1363).
    if let Some(Land::Publish(..)) = landing {
        side_of_no_change(board, merger, doc, side).map_err(|r| refused(r, Step::Publish))?;
    }
    // Nor does a merge go into a change, which is told before it too.
    if let Some(Land::Into(into)) = landing {
        into_no_change(board, merger, into).map_err(|r| refused(r, Step::Draft))?;
    }
    let inputs = Inputs {
        doc: doc.clone(),
        head: head.clone(),
        base: base.clone(),
        sides: vec![side.clone()],
        options: options.clone(),
        kind: asked.kind.clone(),
    };
    let composed = compose(board, Some(token), &inputs).map_err(|r| refused(r, Step::Compose))?;
    let telling = Telling { board, token, own, account: session.account() };
    // The merge as the choices of this line make it, from what the composition read.
    let of_the_gap = |one: &Given| composed.composed.gaps.iter().find(|gap| gap.id == one.gap());
    let choices: Vec<Resolution> = given
        .iter()
        .map(|one| match (of_the_gap(one), one) {
            (Some(gap), _) => one.choice(gap, by),
            (None, Given::Choice(resolution)) => resolution.clone(),
            (None, Given::AsItReads(gap)) => Resolution { gap: *gap, choice: Choice::KeepBoth, by: by.clone() },
        })
        .collect();
    let merged = if choices.is_empty() { composed.clone() } else { composed.answered(choices).map_err(|r| refused(r, Step::Compose))? };
    // So is a passage of one that the merge would bring in, ahead of each place it has to
    // ask about.
    if let Some(Land::Publish(answers, _)) = landing {
        publishes_no_change(board, &merged, merger, answers).map_err(|r| of_a_change(r, answers))?;
    }
    say_composed(&merged);
    // A run that publishes says it in its statement.
    if landing.is_none() {
        talk(for_good("this run publishes nothing; what `--publish` publishes"));
    }
    // A published `--journal` said before any landing flag is acted on: the
    // landing's own check refuses it below, and a landing found standing
    // checks none. Every other answer of the check is the landing's to say.
    if let Some(journal) = &asked.journal {
        let checked = journal::check(board, &merger, journal);
        if let Err(Refusal::PublishedJournal { journal }) = checked {
            talk(format!("{} — landing this merge there is refused", journal_published(&journal)));
        }
    }
    let line = |rest: &str| typed.line(doc, side, named_head.as_ref(), rest);
    let open: Vec<usize> = merged.record.gaps.iter().enumerate().filter(|(_, gap)| !gap.settled).map(|(ix, _)| ix).collect();
    if let Some(landing) = landing {
        // An answer goes by the report it was read from, and a publication takes none
        // that leaves a gap open (CHANGE-SETS-1070, CHANGE-SETS-1136).
        let publishes = matches!(landing, Land::Publish(..));
        let faced = |r| refused(r, Step::Compose);
        // Ahead of the gaps too: on a version that holds a fork's merge already, the same
        // fork can meet a line that the merge itself changed.
        if let Land::Publish(answers, _) = landing {
            if let Some((merged, landed)) = publishing::of_a_fork(board, merger, asked.journal.as_ref(), answers, &composed).map_err(|r| refused(r, Step::Publish))? {
                publishing::tells_what_stands(&merged, &landed)?;
                return Ok(Went::Done);
            }
        }
        // A head that the line names may be past: the newest one is asked for where a
        // choice goes by a report, and where the publication would be told of a gap.
        let newest = match &named_head {
            Some(_) if !given.is_empty() || (publishes && !open.is_empty()) => head_of(board, Some(token), doc).map_err(faced)?.filter(|newest| *newest != head),
            _ => None,
        };
        let moved_since = match (&newest, as_of) {
            (Some(newest), Some(at)) => gate::head_moved_since(board, Some(token), &head, newest, *at).map_err(faced)?,
            _ => false,
        };
        let unread = match as_of {
            _ if given.is_empty() => None,
            None => Some("no --as-of: a choice goes by a gap's number in one report, and --as-of names that report by its position".to_string()),
            Some(at) if moved_since || !gaps::same_report(&composed, *at) => Some(format!("the report at position {at} was of another state: the head or a side has changed since, or no such report was made")),
            Some(_) => None,
        };
        // A move puts words where no report showed them: they are read in a draft first.
        let moved = given.iter().any(|one| of_the_gap(one).is_some_and(|gap| one.moves(gap)));
        let ignored = !merged.composed.ignored.is_empty();
        if unread.is_some() || (publishes && (!open.is_empty() || moved || ignored)) {
            // Where this merge is public already, by a run whose answer nobody has, that
            // is what is told, and its record is written.
            let public = if publishes { found_public(board, token, asked, session.account(), &composed)? } else { None };
            match public {
                Some(found) => {
                    let report = public_already(board, merger, asked, found, &composed, given, by)?;
                    data_verbatim(report.to_string().as_bytes())?;
                    return Ok(Went::Done);
                }
                // The board refuses a claim on a version that was merged on an older head,
                // so its gaps are not asked on that head: they are read on the newest.
                None => match (&newest, side) {
                    (Some(newest), Side::Member(_)) if publishes || moved_since => {
                        let why = unread.unwrap_or_else(|| format!("a place of this merge is still open, and {head} is no longer the head"));
                        return Err(gaps::stopped(vec![format!("nothing was {}: {why} — the head is {newest} now: run this again with --head {newest}, or with no --head to take the feed's, with no --publish, no --as-of and no --resolve, and read the gaps that run reports", if publishes { "published" } else { "merged into a draft" })]));
                    }
                    _ => return Err(stopped_at_gaps(&telling, &composed, &merged, unread, moved, &landing.rest(), &open, &line)?),
                },
            }
        }
    }
    if let Some(Land::Publish(answers, yes)) = landing {
        let publication = Publication { board, merger, principal, asked, answers, yes: yes.as_deref(), rest: landing.as_ref().map(Land::rest).unwrap_or_default(), composed: &composed, merged: &merged, given, by, telling: &telling, typed, line: &line, again };
        return publication.goes();
    }
    // The draft holding the merger's own earlier landing of the merge, the draft that the
    // landing goes into, and what was settled there.
    let earlier = match landing {
        Some(landing) => earlier_landing(board, token, asked, landing, &composed, session.account())?,
        None => None,
    };
    let into = match landing {
        Some(Land::Into(into)) => Some(into.clone()),
        Some(Land::New) => earlier.clone(),
        Some(Land::Publish(..)) | None => None,
    };
    // An earlier landing of this merge can stand in a draft of a change.
    if let (Some(Land::New), Some(into)) = (landing, &into) {
        into_no_change(board, merger, into).map_err(|r| refused(r, Step::Draft))?;
    }
    let mut kept = None;
    if let Some(into) = &into {
        if let Some(mark) = carried(board, token, into, &composed)? {
            let stood = gate::stood(board, Some(token), session.account(), &asked.kind, into, &mark).map_err(unsure)?;
            // A draft that carries this very merge is gone on from as it stands: what its
            // words have settled and every other edit of it stay.
            if stood.is_of(&composed) {
                over_the_draft(board, merger, asked, into, &stood, earlier.is_some(), given, &telling, typed, &line, by, report_of(&merged))?;
                return Ok(Went::Done);
            }
            // Of one whose side changed since, what was settled at the gaps that are as they
            // were is composed with, under the choices of this line.
            let settled = stood.carried_into(board, Some(token), &composed, by).map_err(|r| refused(r, Step::Draft))?;
            kept = Some(settled).filter(|kept| !kept.placed.is_empty());
        }
    }
    let merged = match kept {
        Some(kept) => with_what_was_settled(&composed, kept, given, by)?,
        None => merged,
    };
    let open: Vec<usize> = merged.record.gaps.iter().enumerate().filter(|(_, gap)| !gap.settled).map(|(ix, _)| ix).collect();
    let mut report = report_of(&merged);
    let mut told_in = None;
    let mut standing = None;
    if let Some(landing) = landing {
        let journal = asked.journal.clone();
        let step = landing.step();
        // What the landing takes out of a draft that held something, the first time as
        // well as again.
        let stretches = into
            .as_ref()
            .map(|draft| if earlier.is_some() { replaced(board, Some(token), draft, &merged) } else { put_aside(board, Some(token), draft, &merged) })
            .transpose()
            .map_err(|r| refused(r, step))?
            .filter(|stretches| earlier.is_some() || !stretches.is_empty());
        let aside = match (&into, &stretches) {
            (Some(draft), Some(stretches)) if !stretches.is_empty() => telling.stretches(&merged, draft, stretches).map_err(|r| refused(r, step))?,
            _ => Vec::new(),
        };
        // The fresh landing — no draft named, none of the merger's to land
        // over — whose answer unstaged is a landing found standing.
        let fresh = into.is_none();
        // The way on from a stop that may follow the landing's write, in this
        // command's own flags: the library's face names its own acts (SP-10).
        let way_on = match &into {
            Some(draft) => format!(
                "where the stop came after the landing's write, the merge stands in {draft} with its record unwritten: run this again with --into {draft}{}, which lands the merged list there again and writes its record, replacing any edit made in {draft} since",
                // A `--new` that found the merger's earlier draft names it
                // in `--new`'s place: the grammar refuses the two together.
                if matches!(landing, Land::New) { " in place of --new" } else { "" }
            ),
            None => "where the stop came after the landing's write, the merge stands in a fresh draft of yours with its record unwritten: run this again with --new, which names that draft (landing_begun), then with --into that draft in place of --new, which lands the merged list there again and writes its record".to_string(),
        };
        let landed = land(board, &merged, Landing::Draft { merger, into, journal }).map_err(|r| {
            if matches!(r, Refusal::Halt(_) | Refusal::SessionEnded(_)) {
                talk(&way_on);
            }
            refused_landing(r, step, !given.is_empty())
        })?;
        // A landing made before this run's composition, found and not made:
        // one answered unstaged, where no draft was named.
        let found = matches!(&landed, Landed::Draft { staged, .. } if fresh && !staged);
        say_landed(&merged, &landed, found, stretches.as_deref());
        if let Landed::Draft { into, .. } = &landed {
            gaps::say_aside(into, merged.as_of, stretches.as_deref().unwrap_or_default(), &aside, typed);
            told_in = Some(into.clone());
            standing = found.then(|| into.clone());
        }
        report["landed"] = landed_value(&merged, &landed, stretches.as_deref());
        if !aside.is_empty() {
            report["landed"]["put_aside"] = gaps::aside_value(stretches.as_deref().unwrap_or_default(), &aside);
        }
    }
    // A landing that stood before this run is told as its draft holds it now.
    if let Some(into) = &standing {
        if let Some(mark) = carried(board, token, into, &composed)? {
            let stood = gate::stood(board, Some(token), session.account(), &asked.kind, into, &mark).map_err(unsure)?;
            let landed = report["landed"].take();
            let placed = settled_there(&stood, &telling, into, by)?;
            report = report_of(&stood.over_the_draft(stood.came.text().to_vec(), &placed));
            report["landed"] = landed;
            tell_the_draft(&stood.came, into, stood.as_of, &telling, &line, &mut report)?;
            data_verbatim(report.to_string().as_bytes())?;
            return Ok(Went::Done);
        }
    }
    // A private side can bring an open gap of another merge, which this one does not see.
    let as_merged = Came::landed(composed.clone(), told_in.clone().unwrap_or_else(|| merged.inputs.head.clone()), merged.as_of);
    match gate::with_brought(board, Some(token), session.account(), as_merged) {
        Ok(came) => {
            let brought = tell_brought(&telling, &merged, &came[1..], typed)?;
            if !brought.is_empty() {
                report["brought"] = Value::Array(brought);
            }
        }
        Err(ended @ gate::Unsure::Unread(Refusal::SessionEnded(_))) => return Err(unsure(ended)),
        // What was composed or landed stands all the same.
        Err(unknown) => talk(format!("it cannot be told whether a side of this merge brings an open place of another merge, and nothing is published before it can: {unknown}")),
    }
    if !open.is_empty() {
        let told = tell_open(&telling, &composed, &merged, &open, told_in.as_ref())?;
        let rest = told_in.as_ref().map_or_else(|| " --publish".to_string(), |into| format!(" --into {into}"));
        gaps::say(&told, &format!("{} is published with one left open", if told_in.is_some() { "the merge stands in the draft, and nothing" } else { "nothing" }));
        gaps::say_ways(&told, &line, merged.as_of, &rest, told_in.is_some(), told_in.is_none() && is_the_head(&composed, &open));
        report["unsettled"] = gaps::unsettled_value(merged.as_of, &told);
    }
    // A run that only composed says so, and what lands it (CLIENT-2980).
    if landing.is_none() {
        talk("nothing was merged by this: the merge was composed, and it stands nowhere yet");
        // Words that a choice moves to a place of its own land in a draft alone.
        let moves = given.iter().any(|one| of_the_gap(one).is_some_and(|gap| one.moves(gap)));
        if open.is_empty() && !moves {
            let chosen = if given.is_empty() { String::new() } else { format!(" --as-of {}{}", merged.as_of, typed.choices()) };
            let publish = line(&format!(" --publish{chosen}"));
            talk(format!("to publish it as the next version of {doc}, type this: it says first what goes public, and waits for your yes to that\n  {publish}"));
            talk(format!("to have it in a private draft of yours first, to read it there and to go on with it:\n  {}", line(&format!(" --new{chosen}"))));
            report["next"] = json!({"command": publish, "same": false});
        }
    }
    data_verbatim(report.to_string().as_bytes())?;
    Ok(Went::Done)
}

/// Tells the gaps `open` of `merged`, `composed` with the choices of this line, in the
/// draft `into` where it was landed in one.
///
/// # Errors
///
/// The reads' of the words, as this command says them.
fn tell_open(telling: &Telling<'_>, composed: &Merged, merged: &Merged, open: &[usize], into: Option<&Address>) -> Result<Vec<Told>, Stop> {
    let faced = |r| refused(r, Step::Compose);
    let text = merged.composed.ispans.iter().map(|p| p.ispan.clone()).collect();
    let came = Came::landed(composed.clone(), into.unwrap_or(&merged.inputs.head).clone(), merged.as_of).with_text(text).as_chosen().map_err(faced)?;
    let reading = came.reading().map_err(faced)?;
    // An order that this line chose can raise a gap that the composition had not.
    let at = |gap: GapId| reading.gaps().iter().position(|g| g.id == gap);
    let open: Vec<Open<'_>> = open.iter().filter_map(|ix| at(merged.record.gaps[*ix].id)).map(|ix| Open::at(&reading, ix)).collect::<Result<_, _>>().map_err(faced)?;
    telling.tell(&came, &reading, &open, into, told::share(open.len())).map_err(faced)
}

/// Returns the stop of a landing that takes no answer or would leave a gap open: nothing
/// was sent, why, every open gap, and the lines that go on from there, each with `rest`
/// behind the merge's own flags.
///
/// # Errors
///
/// [`tell_open`]'s.
#[allow(clippy::too_many_arguments)]
fn stopped_at_gaps(telling: &Telling<'_>, composed: &Merged, merged: &Merged, unread: Option<String>, moved: bool, rest: &str, open: &[usize], line: &dyn Fn(&str) -> String) -> Result<Stop, Stop> {
    let publishes = rest.starts_with(" --publish");
    let mut said = Vec::new();
    let nothing = if publishes { "nothing was published" } else { "nothing was merged into a draft" };
    if let Some(why) = &unread {
        said.push(format!("{nothing}: {why}"));
    } else if moved {
        said.push(format!("{nothing}: a choice of this line moves words to a place that no report has shown — land the merge in a draft with --new in place of --publish, and read it there"));
    }
    let ignored: Vec<String> = merged.composed.ignored.iter().map(|res| res.gap.0.to_string()).collect();
    if !ignored.is_empty() {
        said.push(format!("{nothing}: the choice at gap {} was not taken — it names no gap of this report, one the rules settled, or a choice that the gap has none of", ignored.join(", ")));
    }
    // An answer that was not taken settles nothing: what is told is the merge without it.
    let (merged, open) = if unread.is_some() { (composed, composed.record.gaps.iter().enumerate().filter(|(_, gap)| !gap.settled).map(|(ix, _)| ix).collect()) } else { (merged, open.to_vec()) };
    if open.is_empty() {
        return Ok(gaps::stopped(said));
    }
    let told = tell_open(telling, composed, merged, &open, None)?;
    gaps::say(&told, "nobody has settled it, and nothing is published with a place left open");
    gaps::say_ways(&told, line, composed.as_of, rest, false, is_the_head(composed, &open));
    if said.is_empty() {
        said.push(format!("{nothing}: {} place{} still open", told.len(), if told.len() == 1 { " is" } else { "s are" }));
    }
    Ok(gaps::stopped(said))
}

/// Tells each open gap of a merge that a private side brings, `brought`, one after the
/// other, with what settles it: where the merge stands in that side, the lines that settle
/// it there, and where the side only quotes its words, that they are written anew there.
/// Returns them as the report carries them.
///
/// # Errors
///
/// The reads' of the words.
fn tell_brought(telling: &Telling<'_>, merged: &Merged, brought: &[Came], typed: &Typed) -> Result<Vec<Value>, Stop> {
    let faced = |r| refused(r, Step::Compose);
    let mut out = Vec::new();
    for came in brought {
        let reading = came.reading().map_err(faced)?;
        let sorts = |text: &[skep_client::merge::Ispan]| told::sorts(telling.board, Some(telling.token), came, None, text);
        let open = came.open(&reading, &sorts).map_err(faced)?;
        if open.is_empty() {
            continue;
        }
        let told = telling.tell(came, &reading, &open, None, told::share(open.len())).map_err(faced)?;
        let inputs = &came.merged.inputs;
        let of_the_side = merged.inputs.sides.iter().any(|side| *side.address() == came.into);
        match inputs.sides.first() {
            Some(side) if of_the_side => {
                gaps::say(&told, &format!("it is open in the merge that was landed in {}, which this one takes in", came.into));
                let line = |rest: &str| typed.line(&inputs.doc, side, Some(&inputs.head), rest);
                gaps::say_ways(&told, &line, merged.as_of, &format!(" --into {}", came.into), true, false);
            }
            _ => {
                let sides: Vec<String> = merged.inputs.sides.iter().filter(|side| !matches!(side, Side::Member(_))).map(|side| side.address().to_string()).collect();
                let sides = sides.join(" and ");
                gaps::say(&told, &format!("it is open in the merge that was landed in {}, whose words {sides} has", came.into));
                talk(format!("to settle it, write in {sides} what is to stand there, with the tools of skep-mcp (replace_text): words that you type are your own. To keep what stands there as it reads, merge {sides} by those tools: merge_compose, then merge_land with that choice"));
            }
        }
        out.push(json!({"landed_in": came.into.to_string(), "gaps": gaps::unsettled_value(merged.as_of, &told)["gaps"]}));
    }
    Ok(out)
}

/// Returns the stop of a publication whose side brings an open gap of a merge of its own.
///
/// # Errors
///
/// [`tell_brought`]'s.
fn stopped_at_a_side(telling: &Telling<'_>, merged: &Merged, brought: &[Came], typed: &Typed) -> Result<Stop, Stop> {
    tell_brought(telling, merged, brought, typed)?;
    Ok(gaps::stopped(vec!["nothing was published: a side of this merge was itself made by a merge, or quotes one, with a place that nobody has settled. Settle it there as is said above, then run this again".to_string()]))
}

/// Returns the mark of `into` where it is the landing of this very merge: the same head
/// and the same side.
///
/// # Errors
///
/// The draft's reads', as this command says them.
fn carried(board: &Board, token: &Token, into: &Address, merged: &Merged) -> Result<Option<MergeMarker>, Stop> {
    let mark = gate::mark_of(board, Some(token), into).map_err(unsure)?;
    let sides: Vec<String> = merged.inputs.sides.iter().map(Side::address).filter(|side| *side != into).map(ToString::to_string).collect();
    Ok(mark.filter(|mark| mark.head == merged.inputs.head.to_string() && mark.sides == sides))
}

/// Faces what stands in the way of telling whether a gap is open: nothing was sent.
fn unsure(unsure: gate::Unsure) -> Stop {
    match unsure {
        gate::Unsure::Unread(ended @ Refusal::SessionEnded(_)) => refused(ended, Step::Compose),
        other => refused(Refusal::GapsUnknown(Box::new(other)), Step::Compose),
    }
}

/// Returns the draft holding the merger's own earlier landing of the merge, its states
/// ignored, where its record is of another key: a fork or a draft side moved since it.
///
/// `--into` reads the landing standing in the draft it names, whatever the merge landed in
/// since; `--new` the merger's newest record of the merge naming a draft landing no
/// take-back of theirs replaces, and lands in its draft, never a fresh one. A landing there
/// says what it replaces.
///
/// # Errors
///
/// The records' reads', as this command says them.
fn earlier_landing(board: &Board, token: &Token, asked: &Asked, landing: &Land, merged: &Merged, account: &str) -> Result<Option<Address>, Stop> {
    let faced = |r| refused(r, landing.step());
    Ok(match landing {
        Land::Publish(..) => None,
        Land::Into(into) => standing_landing(board, Some(token), &asked.kind, into, account)
            .map_err(faced)?
            .filter(|record| record.key() != merged.key && record.key().stateless() == merged.key.stateless())
            .map(|_| into.clone()),
        Land::New => landed_draft(board, Some(token), &asked.kind, &merged.key, account).map_err(faced)?.filter(|record| record.key() != merged.key).and_then(|record| match record.landed {
            Some(RecordLanding::Draft { draft, .. }) => Some(draft),
            _ => None,
        }),
    })
}

/// Returns `composed` as it is landed with `kept`, what the merger had settled in the draft
/// before a side changed, and with the choices of this line laid over it.
///
/// # Errors
///
/// The stop of a choice that is not taken, nothing written; the composition's, as this
/// command says it.
fn with_what_was_settled(composed: &Merged, mut kept: gate::Carried, given: &[Given], by: &ResolvedBy) -> Result<Merged, Stop> {
    if given.is_empty() {
        return Ok(kept.laid(composed));
    }
    let faced = |r| refused(r, Step::Draft);
    let reading = Reading::of(composed, kept.text.clone(), &Recorded::default()).map_err(faced)?;
    let (answers, not_taken) = gaps::answers(reading.gaps(), given);
    let settled: BTreeMap<usize, Placement> = kept.placed.iter().map(|(ix, (at, _))| (*ix, at.clone())).collect();
    match (reading.relaid(&settled, &answers).map_err(faced)?, not_taken.first()) {
        (Ok(relaid), None) => {
            kept.text = relaid.text;
            kept.placed.extend(relaid.placed.into_iter().map(|(ix, at)| (ix, (at, by.clone()))));
            Ok(kept.laid(composed))
        }
        (Err(gap), _) | (_, Some(&gap)) => Err(not_laid(gap)),
    }
}

/// Returns the stop of a choice that a draft which carries the merge does not take.
fn not_laid(gap: GapId) -> Stop {
    gaps::stopped(vec![format!("nothing was written: the choice at gap {} was not taken — it names no gap of this report, one the rules settled, a move, which a draft that carries the merge takes none of, or a choice that the gap has none of", gap.0)])
}

/// Lands the merge over `into`, a draft that carries it as `stood` read it, with the choices
/// of this line laid at their gaps: what its words had settled stays settled, and every
/// other edit of it stays.
///
/// # Errors
///
/// The stop of an answer that is not taken, nothing written; the reads' and the
/// landing's, as this command says them.
#[allow(clippy::too_many_arguments)]
fn over_the_draft(board: &Board, merger: Merger<'_>, asked: &Asked, into: &Address, stood: &gate::Stood, earlier: bool, given: &[Given], telling: &Telling<'_>, typed: &Typed, line: &dyn Fn(&str) -> String, by: &ResolvedBy, mut report: Value) -> Result<(), Stop> {
    let faced = |r| refused(r, Step::Draft);
    let reading = stood.came.reading().map_err(faced)?;
    let (answers, not_taken) = gaps::answers(reading.gaps(), given);
    let mut placed = settled_there(stood, telling, into, by)?;
    let settled: BTreeMap<usize, Placement> = placed.iter().map(|(ix, (at, _))| (*ix, at.clone())).collect();
    let relaid = reading.relaid(&settled, &answers).map_err(faced)?;
    let relaid = match (relaid, not_taken.first()) {
        (Ok(relaid), None) => relaid,
        (Err(gap), _) | (_, Some(&gap)) => return Err(not_laid(gap)),
    };
    placed.extend(relaid.placed.iter().map(|(ix, at)| (*ix, (at.clone(), by.clone()))));
    let merged = stood.over_the_draft(relaid.text.clone(), &placed);
    let stretches = replaced(board, Some(merger.token), into, &merged).map_err(faced)?;
    let aside = if stretches.is_empty() { Vec::new() } else { telling.stretches(&stood.came.merged, into, &stretches).map_err(faced)? };
    let landed = land(board, &merged, Landing::Draft { merger, into: Some(into.clone()), journal: asked.journal.clone() }).map_err(|r| refused_landing(r, Step::Draft, !given.is_empty()))?;
    let named = (earlier || !stretches.is_empty()).then_some(stretches.as_slice());
    say_landed(&merged, &landed, false, named);
    gaps::say_aside(into, stood.as_of, &stretches, &aside, typed);
    report["landed"] = landed_value(&merged, &landed, named);
    if !aside.is_empty() {
        report["landed"]["put_aside"] = gaps::aside_value(&stretches, &aside);
    }
    report["gaps"] = merged.record.to_value()["gaps"].clone();
    let Landed::Draft { position, .. } = &landed else { return Ok(data_verbatim(report.to_string().as_bytes())?) };
    let came = stood.came.landed_again(*position, relaid.text, &placed).as_chosen().map_err(faced)?;
    tell_the_draft(&came, into, stood.as_of, telling, line, &mut report)?;
    data_verbatim(report.to_string().as_bytes())?;
    Ok(())
}

/// Returns each gap that the draft `into` has settled, by its place among the
/// composition's, `by` whom where its words alone show it.
///
/// # Errors
///
/// The reads', as this command says them.
fn settled_there(stood: &gate::Stood, telling: &Telling<'_>, into: &Address, by: &ResolvedBy) -> Result<BTreeMap<usize, (Placement, ResolvedBy)>, Stop> {
    let faced = |r| refused(r, Step::Draft);
    let reading = stood.came.reading().map_err(faced)?;
    let states = told::states(telling.board, Some(telling.token), &stood.came, &reading, Some(into)).map_err(faced)?;
    let settled = |(ix, state)| match state {
        State::Settled { placed, by: whom } => Some((ix, (placed, whom.unwrap_or_else(|| by.clone())))),
        State::Rule | State::Open => None,
    };
    Ok(states.into_iter().enumerate().filter_map(settled).collect())
}

/// Tells the gaps that are open in the draft `into`, which carries the merge `came`, read
/// at `as_of`, and puts them into `report`; or says that none is.
///
/// # Errors
///
/// The reads' of the words, as this command says them.
fn tell_the_draft(came: &Came, into: &Address, as_of: u64, telling: &Telling<'_>, line: &dyn Fn(&str) -> String, report: &mut Value) -> Result<(), Stop> {
    let faced = |r| refused(r, Step::Draft);
    let reading = came.reading().map_err(faced)?;
    let states = told::states(telling.board, Some(telling.token), came, &reading, Some(into)).map_err(faced)?;
    let open: Vec<Open<'_>> = states.iter().enumerate().filter(|(_, state)| **state == State::Open).map(|(ix, _)| Open::at(&reading, ix)).collect::<Result<_, _>>().map_err(faced)?;
    if open.is_empty() {
        if !states.iter().all(|state| *state == State::Rule) {
            talk("every place of this merge is settled in the draft".to_string());
        }
        return Ok(());
    }
    let told = telling.tell(came, &reading, &open, Some(into), told::share(open.len())).map_err(faced)?;
    gaps::say(&told, "the merge stands in the draft, and nothing is published with one left open");
    gaps::say_ways(&told, line, as_of, &format!(" --into {into}"), true, false);
    report["unsettled"] = gaps::unsettled_value(as_of, &told);
    Ok(())
}

/// A version that holds a merge already.
struct Public {
    member: Address,
    /// The position that it was made at.
    at: u64,
    /// The merge, its text the version's.
    came: Came,
}

/// What is found of a merge that is public already.
enum Found {
    /// The version, with the merge that it holds.
    Whole(Box<Public>),
    /// The version, where the board no longer holds the past states that the merge was made
    /// of: nobody can write its record any more.
    Alone { member: Address, why: String },
}

/// Returns the version of the merger's own that holds the merge `composed` composes, `None`
/// where none does: by what the board says of its side, which is a claim of the merger's
/// on a version, or the rows of a draft that nothing was changed in since. Of a fork it
/// says nothing.
///
/// # Errors
///
/// The reads', as this command says them: one that got no answer is none that found nothing.
fn found_public(board: &Board, token: &Token, asked: &Asked, account: &str, composed: &Merged) -> Result<Option<Found>, Stop> {
    let doc = &composed.inputs.doc;
    let Some(side) = composed.inputs.sides.first() else { return Ok(None) };
    let member = match side {
        Side::Member(daughter) => gate::superseded_by(board, Some(token), account, daughter),
        Side::Draft { at, .. } => gate::went_in(board, Some(token), doc, at),
        Side::Fork(_) => Ok(None),
    };
    let Some(member) = member.map_err(unsure)? else { return Ok(None) };
    match gate::of_version(board, Some(token), account, &asked.kind, doc, side, &member) {
        Ok(found) => Ok(found.map(|(came, at)| Found::Whole(Box::new(Public { member, at, came })))),
        Err(gate::Unsure::Lost(why)) => Ok(Some(Found::Alone { member, why })),
        Err(other) => Err(unsure(other)),
    }
}

/// Returns the report of a merge, `composed`, that a version holds already, where the answer
/// to the run that published it was lost: the version, and the merge's record, found or
/// written now from what the version holds. Where the board no longer holds what that is
/// made of, the version alone is told, and that it has no record from this run.
///
/// # Errors
///
/// The reads' and the record's, as this command says them.
fn public_already(board: &Board, merger: Merger<'_>, asked: &Asked, found: Found, composed: &Merged, given: &[Given], by: &ResolvedBy) -> Result<Value, Stop> {
    let faced = |r| refused(r, Step::Publish);
    let token = Some(merger.token);
    let Public { member, at, came } = match found {
        Found::Whole(public) => *public,
        Found::Alone { member, why } => {
            talk(format!("{member} already holds this merge: it was published before this run, and nothing was published now. Whether the merge has its record was not told, and none was written: {why}"));
            let mut report = report_of(composed);
            report["landed"] = json!({"member": member.to_string(), "record": null});
            report["outcome"] = json!("unchanged");
            return Ok(report);
        }
    };
    let gaps = came.merged.record.gaps.clone();
    let answers = given.iter().filter_map(|one| gaps.iter().find(|gap| gap.id == one.gap()).map(|gap| (gap.id, one.answer(gap)))).collect();
    let (merged, not_held) = came.as_published(board, token, &answers, by, &ResolvedBy::Unknown).map_err(faced)?;
    let landed = record_published(board, &merged, merger, &member, at, asked.journal.as_ref(), &[]).map_err(faced)?;
    say_landed(&merged, &landed, true, None);
    if !not_held.is_empty() {
        let numbers: Vec<String> = not_held.iter().map(|gap| gap.0.to_string()).collect();
        talk(format!("not taken: the choice at gap {} — {member} is public and holds another; what it holds is on the record, and a next version changes it", numbers.join(", ")));
    }
    let mut report = report_of(&merged);
    report["landed"] = landed_value(&merged, &landed, None);
    report["not_taken"] = not_held.iter().map(|gap| gap.0).collect();
    report["outcome"] = json!("unchanged");
    Ok(report)
}

impl Asked {
    /// Reads the line whole, before any socket opens.
    ///
    /// Every address is parsed, every count a count, every `--resolve` in
    /// its grammar; `by` is who each resolution is by.
    ///
    /// # Errors
    ///
    /// In this order: `--undo` or `--withdraw` no address; `--kind` (or
    /// `SKEP_MERGE_KIND`, required at every act, a variable that is not
    /// UTF-8 text refused too) and `--journal` no address; then, at a
    /// composition, `--doc` absent or no address; no side, two sides, a
    /// side no address, or `--base` no address; `--head` no address;
    /// `--retries` no count; a `--resolve` outside its grammar; a
    /// `--window`, `--leave-out` or `--keep-private` no address; `--into` no
    /// address. The three landings apart — `--publish`, `--into`, `--new` —
    /// and the two take-backs apart from them, the sides, `--doc`, `--base`,
    /// `--head` and each other are the grammar's forms, refused ahead of
    /// this.
    fn of(c: &CommandLine, by: &ResolvedBy) -> Result<Asked, Usage> {
        let withdrawal = match c.value("--withdrawal") {
            Some(p) => Some(p.parse::<u64>().map_err(|_| Usage(format!("--withdrawal takes a position, the `position` a withdrawal answered, not `{p}`")))?),
            None => None,
        };
        let taken_out = match (c.value("--undo"), c.value("--withdraw")) {
            (Some(s), _) => Some(match withdrawal {
                Some(p) => Act::Unwithdraw(address("--undo", s)?, p),
                None => Act::Undo(address("--undo", s)?),
            }),
            (None, Some(s)) => Some(Act::Withdraw(address("--withdraw", s)?)),
            (None, None) => None,
        };
        let kind = match c.merge_kind()? {
            Some(k) => address("--kind", &k)?,
            None => return Err(Usage("--kind <address> (or SKEP_MERGE_KIND) is required: the merge record kind's type address, which the caller names while its row is unpinned".into())),
        };
        let journal = c.value("--journal").map(|j| address("--journal", j)).transpose()?;
        if let Some(act) = taken_out {
            return Ok(Asked { act, kind, journal });
        }
        let doc = match c.value("--doc") {
            Some(d) => address("--doc", d)?,
            None => {
                return Err(Usage(
                    "--doc <D> is required: the document whose versions are merged".into(),
                ))
            }
        };
        let (side, base) = match (c.value("--alternative"), c.value("--draft"), c.value("--fork")) {
            (Some(a), None, None) => (Side::Member(address("--alternative", a)?), None),
            // A draft's base is the board's to serve (`doc_metadata`'s
            // `base`, read by the library); `--base` names it only to be
            // checked — the library refuses one the board's record does not
            // derive (`DraftBaseDisagrees`) and a draft the board records no
            // base for (`BaseUnknown`, the merge record's decision 15).
            (None, Some(s), None) => (
                Side::Draft { at: address("--draft", s)?, position: None },
                c.value("--base").map(|b| address("--base", b)).transpose()?,
            ),
            (None, None, Some(f)) => (Side::Fork(address("--fork", f)?), None),
            (None, None, None) => {
                return Err(Usage("one side is required: --alternative <D.k.m>, --draft <S> [--base <D.k>], or --fork <F>".into()))
            }
            // The grammar's forms refuse two sides ahead of this; said again
            // rather than assumed.
            _ => return Err(Usage("one side alone: --alternative, --draft or --fork".into())),
        };
        let head = c.value("--head").map(|h| address("--head", h)).transpose()?;
        let retries = match c.value("--retries") {
            None => 0,
            Some(n) => {
                n.parse::<u32>().map_err(|_| Usage(format!("--retries: '{n}' is not a count")))?
            }
        };
        let given = c
            .values("--resolve")
            .iter()
            .map(|text| match text.strip_suffix("=as_it_reads").and_then(|gap| gap.parse().ok()) {
                Some(gap) if gap >= 1 => Ok(Given::AsItReads(GapId(gap))),
                _ => resolution(text, by).map(Given::Choice),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let as_of = match c.value("--as-of") {
            Some(at) => Some(at.parse::<u64>().map_err(|_| Usage(format!("--as-of takes a position, the `as_of` of the report that the choices were read from, not `{at}`")))?),
            None => None,
        };
        let options = Options {
            dedup: !c.switch("--no-dedup"),
            retype: c.switch("--retype"),
            resolutions: Vec::new(),
            retries,
        };
        let answers = Answers {
            window: addresses(c, "--window")?,
            leave_out: addresses(c, "--leave-out")?,
            keep_private: addresses(c, "--keep-private")?,
        };
        let landing = match c.value("--into") {
            Some(into) => Some(Land::Into(address("--into", into)?)),
            None if c.switch("--publish") => Some(Land::Publish(Box::new(answers), c.value("--yes").map(str::to_string))),
            None if c.switch("--new") => Some(Land::New),
            None => None,
        };
        Ok(Asked { act: Act::Merge { doc, side, base, head, options, given, as_of, landing }, kind, journal })
    }
}

/// Returns the addresses a repeated `flag` spells, in order.
///
/// # Errors
///
/// As [`address`].
fn addresses(c: &CommandLine, flag: &str) -> Result<Vec<Address>, Usage> {
    c.values(flag).iter().map(|text| address(flag, text)).collect()
}

/// Returns the address `text` spells at `flag`.
///
/// # Errors
///
/// Returns the usage refusal naming both where `text` spells none.
fn address(flag: &str, text: &str) -> Result<Address, Usage> {
    parse_address(text).ok_or_else(|| {
        Usage(format!("{flag}: '{text}' is not an address (the wire's dotted spelling)"))
    })
}

/// Parses one `--resolve ⟨gap⟩=⟨choice⟩` in its grammar.
///
/// The gap is its number as the report counts it, from 1, the same in every
/// ispan, whatever the other choices; the choice is `order:⟨side⟩,⟨side⟩…`,
/// `after:⟨address⟩`, `before:⟨address⟩`, `keep:⟨side⟩`, `both` or `omit`, a
/// side its index as the report numbers it.
///
/// # Errors
///
/// Returns a usage refusal naming the grammar where `text` is outside it.
fn resolution(text: &str, by: &ResolvedBy) -> Result<Resolution, Usage> {
    let malformed = || {
        Usage(format!(
            "--resolve: '{text}' is not <gap>=<choice> — the gap's number as the report counts it, `=`, then one of order:<side>,<side>..., \
             after:<address>, before:<address>, keep:<side>, both, omit, as_it_reads"
        ))
    };
    let (gap, choice) = text.split_once('=').ok_or_else(malformed)?;
    let gap = gap.parse::<u32>().ok().filter(|g| *g >= 1).ok_or_else(malformed)?;
    let side = |s: &str| s.parse::<u8>().ok().map(SideIx);
    let choice = match choice.split_once(':') {
        None => match choice {
            "both" => Choice::KeepBoth,
            "omit" => Choice::Omit,
            _ => return Err(malformed()),
        },
        Some(("order", sides)) => {
            let sides: Vec<SideIx> = sides
                .split(',')
                .map(side)
                .collect::<Option<Vec<_>>>()
                .filter(|s| !s.is_empty())
                .ok_or_else(malformed)?;
            Choice::Order(sides)
        }
        Some(("after", a)) => Choice::After(parse_address(a).ok_or_else(malformed)?),
        Some(("before", a)) => Choice::Before(parse_address(a).ok_or_else(malformed)?),
        Some(("keep", s)) => Choice::KeepOnly(side(s).ok_or_else(malformed)?),
        Some(_) => return Err(malformed()),
    };
    Ok(Resolution { gap: GapId(gap), choice, by: by.clone() })
}

/// Returns the side as the talk names it.
fn side_named(side: &Side, base: Option<&Address>) -> String {
    match (side, base) {
        (Side::Member(a), _) => format!("the alternative {a}"),
        (Side::Draft { at, .. }, Some(b)) => format!("the draft {at} (staged from {b})"),
        (Side::Draft { at, .. }, None) => format!("the draft {at}"),
        (Side::Fork(f), _) => format!("the fork {f}"),
    }
}

/// Returns the refusal under `code`, its detail `detail`.
///
/// It is the stop [`refused`] makes of a typed refusal ([`refused_under`]), its
/// detail in this command's own words where the library's would name an
/// act this command has none of (SP-10).
fn said(code: &str, detail: String) -> Stop {
    refused_under(code, detail)
}

/// Returns the stop of a merge that would publish something of a change that is not
/// handed in, with the flag that leaves a quoted passage out, beside the `answers` that
/// the line gave.
fn of_a_change(r: Refusal, answers: &Answers) -> Stop {
    let way_on = match &r {
        Refusal::OfAChange(kept) if kept.quoted.is_some() => {
            let origin = &kept.document;
            let instead = if answers.keep_private.contains(origin) { format!(" in the place of `--keep-private {origin}`") } else { String::new() };
            format!(". Type the same line again with `--leave-out {origin}`{instead}: the words stay where they are")
        }
        _ => String::new(),
    };
    match refused(r, Step::Publish) {
        Stop::Ended { said, code } => Stop::Ended { said: format!("{said}{way_on}"), code },
        stop => stop,
    }
}

/// Returns the stop a landing's refusal comes to.
///
/// It is [`refused`]'s, but three refusals whose library words name acts
/// this command has none of — a `resume`, a draft discarded, a fork made
/// afresh — are said naming its own flags (SP-10): `landing_begun`, a
/// `--new` landing that found this merge landed in a draft of the merger's
/// with no record, names `--into` that draft in place of `--new`, which
/// lands the merged list there again and writes its record, replacing any
/// edit made in it since, `--undo` and, where the draft records a base,
/// `--withdraw`; `head_holds`, a `--publish` whose head holds the merged
/// list, names the `--head` an earlier run of the merge composed on — the
/// version before the head, which no merge's shot minted where the head is
/// version 1, so none is named there — which finds the head and writes its
/// record, and where this run named a choice, says that the page reads so
/// already; and `fork_base_moved`, a fork landed into itself on another head
/// than its source, names `--new`, which stages a fresh draft from the head
/// and lands the merge there. And where this run named a `--resolve`
/// (`resolved`), `supersede_refused` at `head_moved` says to compose again
/// on the new head with no `--publish` and no `--resolve` and to give the
/// choices by that report's numbers: a gap's number names a gap of the
/// composition it was printed for, and the new head can number another gap
/// so (§1.4 step 7). `step` is the landing's, [`Step::Publish`] or
/// [`Step::Draft`].
fn refused_landing(r: Refusal, step: Step, resolved: bool) -> Stop {
    if let (Refusal::SupersedeRefused { cause: SupersedeCause::HeadMoved { head }, .. }, true) =
        (&r, resolved)
    {
        let on = head.as_ref().map_or_else(|| "the new head".to_string(), ToString::to_string);
        let named = head
            .as_ref()
            .map(|h| format!(" with --head {h}, or with no --head to take the feed's,"))
            .unwrap_or_default();
        return said(
            "supersede_refused",
            format!(
                "{r}: run this again{named} with no --publish and no --resolve, read the gaps that run reports, then land the merge with your choices by that report's numbers — a gap's number names a gap of the composition it was printed for, and on {on} the same number can name another gap"
            ),
        );
    }
    match r {
        Refusal::LandingBegun { draft, position } => said(
            "landing_begun",
            format!(
                "this merge already landed in {draft} at position {position}, and its record is not written — nothing was staged or written now, so the merge does not land twice; to keep it, run this again with --into {draft} in place of --new, which lands the merged list there again and writes its record, replacing any edit made in {draft} since; to give it up, --undo {draft} puts {draft} back as it stood before the merge (refused where it was edited since), or, where {draft} records a base, --withdraw {draft} takes the merge out and keeps the words"
            ),
        ),
        Refusal::ForkBaseMoved { fork, source, head } => said(
            "fork_base_moved",
            format!(
                "{fork} was forked from {source}, and this merge was composed on {head} — nothing was merged; run this again with --new in place of --into {fork}: it stages a fresh draft of yours from {head} and lands the merge there"
            ),
        ),
        other => refused(other, step),
    }
}

/// Says that the head `head` holds the merge already, so that there is nothing to
/// publish: by the choices of this line where it `resolved` a gap, which the merger made
/// by a report of this very head.
fn head_holds(head: &Address, resolved: bool) -> String {
    if resolved {
        return format!("by the choices of this line the page stays as it is: {head} reads so already — nothing was published, and there is nothing to publish; what was merged in stands where it is");
    }
    let earlier = version_before(head).map(|before| format!("; where an earlier run of this merge published {head} and its record is not written, run this again with --head {before}, the head that run composed on: it finds {head} and writes its record, publishing nothing")).unwrap_or_default();
    format!("{head} already holds this merge, and the merge supersedes no daughter left: publishing it would mint a version identical to {head} — nothing was published{earlier}")
}

/// Returns the trunk member before the trunk member `member`: its version
/// less one, `None` at version 1.
fn version_before(member: &Address) -> Option<String> {
    let text = member.to_string();
    let (doc, version) = text.rsplit_once('.')?;
    let version = version.parse::<u64>().ok().filter(|v| *v > 1)?;
    Some(format!("{doc}.{}", version - 1))
}

/// Returns the stop a take-back's refusal comes to.
///
/// It is [`refused`]'s, but a pre-landing position the board has reclaimed
/// — `history_reclaimed` at the undo's read of the state before the merge —
/// whose detail says what it means here: the state before the merge is no
/// longer on this board, and nothing was sent; the library's own words
/// advise composing again, which is no act of the undo's. And two whose
/// library words name no act of this command's, said naming its own flags
/// (SP-10): an inherited marker's `nothing_to_undo`, which `--withdraw`
/// takes out keeping the words; and at a withdrawal `no_merge`, a draft with
/// no marker — which a draft with no recorded base never carries, a merge
/// landed in it or not — where `--undo` takes such a landing back by the
/// draft's rows. `step` is the take-back's, [`Step::Undo`] or
/// [`Step::Withdraw`].
fn refused_taking_out(draft: &Address, r: Refusal, step: Step) -> Stop {
    match r {
        Refusal::HistoryReclaimed { at, floor } => said(
            "history_reclaimed",
            format!(
                "the state before the merge is no longer on this board: {draft} as of position {at} is reclaimed{} — nothing was sent; the merge stays as it is, or take it out and keep the words with --withdraw",
                floor.map(|f| format!(" (the oldest position it answers is {f})")).unwrap_or_default()
            ),
        ),
        Refusal::NothingToUndo { draft: named, why: NoUndo::Inherited } => said(
            "nothing_to_undo",
            format!("nothing to undo: {named} inherited the merge when it was staged, and no merge landed in it — nothing was taken back; --withdraw {named} takes that merge out and keeps the words"),
        ),
        Refusal::NoMerge { draft: named } if matches!(step, Step::Withdraw) => said(
            "no_merge",
            format!("{named} carries no merge marker, so this withdrawal has nothing to take out — nothing was taken out; a draft with no recorded base carries none even where a merge landed in it, and --undo {named} takes such a landing back"),
        ),
        other => refused(other, step),
    }
}

/// Returns the stop a withdrawal's undo's refusal comes to.
///
/// It is [`refused`]'s at [`Step::Undo`], but a position the board has
/// reclaimed — `history_reclaimed` at the read of the draft at the
/// withdrawal or before it — whose detail says what it means here: the
/// state before the withdrawal is no longer on this board, and nothing was
/// sent (skep #870).
fn refused_unwithdrawing(draft: &Address, withdrawal: u64, r: Refusal) -> Stop {
    match r {
        Refusal::HistoryReclaimed { at, floor } => said(
            "history_reclaimed",
            format!(
                "the state before the withdrawal at position {withdrawal} is no longer on this board: {draft} as of position {at} is reclaimed{} — nothing was sent; the merge stays out of the draft, its words kept",
                floor.map(|f| format!(" (the oldest position it answers is {f})")).unwrap_or_default()
            ),
        ),
        other => refused(other, Step::Undo),
    }
}

/// Says the talk after a withdrawal's undo.
///
/// The merge the withdrawal took out stands in the draft again, its marker
/// as it stood, and the record's link is named where one was written.
fn say_unwithdrawn(unwithdrawn: &Unwithdrawn, withdrawal: u64) {
    let Unwithdrawn { draft, position, record } = unwithdrawn;
    talk(format!(
        "put the merge back into {draft} at position {position}: the withdrawal at position {withdrawal} is undone, and the draft carries the merge as it did before it{}",
        match record {
            Some(link) => format!("; the record's link is {link}"),
            None => "; no record of the withdrawal stood, so none was written".to_string(),
        }
    ));
}

/// Returns a withdrawal's undo as the report carries it.
///
/// It is an undo, its case `withdrawal` with the withdrawal's position,
/// nothing restored.
fn unwithdrawn_value(unwithdrawn: &Unwithdrawn, withdrawal: u64) -> Value {
    json!({
        "act": "undo",
        "draft": unwithdrawn.draft.to_string(),
        "position": unwithdrawn.position,
        "record": unwithdrawn.record.as_ref().map(ToString::to_string),
        "case": "withdrawal",
        "withdrawal": withdrawal,
        "restored": Value::Null,
    })
}

/// Returns the talk after an undo.
///
/// The draft is back to how it stood before the merge, its base — where
/// the board records one — taken back, and the record's link is named
/// where one was written. The merge the draft carried before stands again
/// where the undo put its marker back (skep #964). On a draft with no
/// recorded base, which carries no marker, `rows` is the read made after the
/// undo of the landing its rows leave standing (`baseless_landing`; skep
/// #914): that landing is named with the `--undo` that takes it back as a
/// step of its own, and where the read was refused the talk says so and
/// why. Else the merge is taken out. `rows` is `None` where the undo went by
/// the draft's marker, which `undone` answers itself.
fn undone_line(undone: &Undone, rows: Option<&Result<Option<MergeMarker>, Refusal>>) -> String {
    let Undone { draft, position, record, restored, marker } = undone;
    let base = match restored {
        Some((base, extent)) => format!(", its base is {base} at {extent} positions again"),
        None => format!("; {draft} records no base, so none moved"),
    };
    // A landing standing again keeps the record that stood for it, where no
    // record was written.
    let kept = match record {
        Some(link) => format!("; the record's link is {link}"),
        None => "; no record was written: the merge standing again keeps the record that stood, where one stood".to_string(),
    };
    let at = |at: Option<u64>, how: &str| {
        at.map(|at| format!(", {how} position {at}"))
            .unwrap_or_default()
    };
    let merge = match (marker, rows) {
        (Some(earlier), _) => {
            format!(", and the merge it carried then stands in it again{}{kept}", at(earlier.at, "marked at"))
        }
        (None, Some(Ok(Some(earlier)))) => format!(
            ", and the merge landed in it before{}, stands in it again — a draft with no recorded base carries no marker, its rows say which landing stands; --undo {draft} again takes that merge back as a step of its own{kept}",
            at(earlier.at, "at")
        ),
        (None, Some(Err(e))) => format!(
            ", and the merge is taken out; whether a merge landed in it before stands in it again was not read: {}{}",
            unread(e),
            record.as_ref().map_or_else(|| "; no record was written".to_string(), |link| format!("; the record's link is {link}"))
        ),
        (None, Some(Ok(None)) | None) => {
            format!(", and the merge is taken out{}", record_said(record.as_ref()))
        }
    };
    format!("took the merge back out of {draft} at position {position}: the draft is back to how it stood before the merge{base}{merge}")
}

/// Returns why the read of a draft's rows after an undo gave no answer, as
/// one clause.
///
/// A past state the board has reclaimed is named by its position; any other
/// refusal by the first line of its words.
fn unread(e: &Refusal) -> String {
    match e {
        Refusal::HistoryReclaimed { at, .. } => {
            format!("the board no longer answers position {at} (history_reclaimed)")
        }
        e => e.to_string().lines().next().unwrap_or_default().to_string(),
    }
}

/// Says the talk after a withdrawal: the merge is taken out, the words
/// stay as they are, the draft's next version is an ordinary one, and the
/// record's link where one was written.
fn say_withdrawn(withdrawn: &Withdrawn) {
    let Withdrawn { draft, position, record } = withdrawn;
    talk(format!(
        "took the merge out of {draft} at position {position}: the words stay as they are, and the draft's next version is an ordinary one{}",
        record_said(record.as_ref())
    ));
}

/// Returns the record's clause of a take-back's talk.
fn record_said(record: Option<&Address>) -> String {
    match record {
        Some(link) => format!("; the record's link is {link}"),
        None => "; no record of the landing stood, so none was written".to_string(),
    }
}

/// Returns an undo as the report carries it.
///
/// It is the act, the draft, the write's position, the replacing record's
/// link (else null), the case — `marker` where the undo went by the
/// draft's base record and marker, `feed` where by the draft's own feed
/// row — the base restored as `{at, extent}` (else null), and the marker
/// the draft carries again as `doc_metadata` serves it, `{sides, head,
/// head_copied, at}`, where the undo put one back (else null; skep #964).
fn undone_value(undone: &Undone) -> Value {
    json!({
        "act": "undo",
        "draft": undone.draft.to_string(),
        "position": undone.position,
        "record": undone.record.as_ref().map(ToString::to_string),
        "case": if undone.restored.is_some() { "marker" } else { "feed" },
        "restored": undone.restored.as_ref().map(|(base, extent)| json!({"at": base.to_string(), "extent": extent.to_string()})),
        "marker": undone.marker.as_ref().map(|m| json!({"sides": m.sides, "head": m.head, "head_copied": m.head_copied.map(|n| n.to_string()), "at": m.at})),
    })
}

/// Returns a withdrawal as the report carries it.
///
/// It is the act, the draft, the write's position, the replacing record's
/// link (else null) and the case, `marker`: a withdrawal goes by the marker
/// alone.
fn withdrawn_value(withdrawn: &Withdrawn) -> Value {
    json!({
        "act": "withdraw",
        "draft": withdrawn.draft.to_string(),
        "position": withdrawn.position,
        "record": withdrawn.record.as_ref().map(ToString::to_string),
        "case": "marker",
    })
}

/// Says the talk after the composition.
///
/// It names the base and the counts, each place the merge kept once
/// ([`dedup_lines`]) and each retyped ispan it holds by the base's identity
/// ([`retype_lines`]); each unsettled gap in the copy's register ("⟨n⟩
/// places need a choice"), where it stands and its default
/// ([`choice_named`]), beside the side that stands where nothing lands; the
/// resolutions not applied; and the cap where the list passes it.
fn say_composed(merged: &Merged) {
    let counts = merged.composed.counts;
    let gaps = &merged.composed.gaps;
    let unsettled: Vec<&Gap> = gaps.iter().filter(|g| !g.settled).collect();
    talk(format!(
        "composed over the base {}: {} ispans from the head's {} and the side's {}, {} gap{}",
        merged.key.base,
        counts.m,
        counts.a,
        counts.b,
        gaps.len(),
        if gaps.len() == 1 { "" } else { "s" }
    ));
    for line in dedup_lines(&merged.record).into_iter().chain(retype_lines(&merged.record)) {
        talk(line);
    }
    if !unsettled.is_empty() {
        let named: Vec<String> = unsettled.iter().map(|g| choice_named(g)).collect();
        let side = merged
            .inputs
            .sides
            .first()
            .map_or_else(|| "the side".to_string(), |s| side_named(s, None));
        talk(format!(
            "{} place{} a choice: {} — each is told below; settle none, and {side} stands",
            unsettled.len(),
            if unsettled.len() == 1 { " needs" } else { "s need" },
            named.join("; ")
        ));
    }
    if !merged.composed.ignored.is_empty() {
        let ids: Vec<String> =
            merged.composed.ignored.iter().map(|r| r.gap.0.to_string()).collect();
        talk(format!(
            "not applied: the resolution of gap {} — it names no gap of this report, a gap the rules settled, a choice the gap cannot take, or a gap the order chosen at a moves gap removes",
            ids.join(", ")
        ));
    }
    if counts.m > merged.cap {
        talk(format!(
            "{} is in more pieces than one publication can carry — {}, where {} is the most; publishing this merge is not offered",
            merged.inputs.doc, counts.m, merged.cap
        ));
    }
}

/// Says of `what`, which goes public by a merge that is published, that it is for good, who
/// can read it, and what is left to do afterwards (PUB-2890, PUB-1736, PUB-2886).
fn for_good(what: &str) -> String {
    format!(
        "{what} is public for good: anyone who can read this board can read it, with an account there or with none, this version and each later one, and skep has no act that takes it back, not for you nor for whoever runs the board. \
         A wrong passage leaves the page by the next version without it, for which you need a key of the account, and stays readable at this one"
    )
}

/// Says what the check for secrets says of the version `at`; and, of one that
/// stood before this run, that this run looked for none, and what lists the values
/// its owner let pass.
fn say_looked(said: Option<&Said>, at: &Address) {
    match said {
        Some(said) => say_checked(Some(said)),
        None => talk(format!("this run published nothing, so it looked for no secrets; `skep allow {at}`, at a terminal, lists each value in that version that looks like one, and the line it was let pass by")),
    }
}

/// Says the talk after a landing.
///
/// It says what landed, or the daughter and the run that merges it with the
/// new head ([`daughter_way_on`]); at the shot, each window part's answer,
/// every place kept once and every ispan retyped (the
/// merge record's §1.5, the lines of §6), and the claims the shot filed by
/// their addresses; at a draft landing,
/// the draft — the fresh one staged where the library answers it `staged` —
/// and, where the board told a newer head, that a newer version was
/// published since the merge was composed and the merge landed against the
/// head it composed on, so a merge composed again includes it; and, where
/// the landing went over what a draft held, the stretches it replaced,
/// `stretches`. A landing `found` — made before this run's
/// composition and found standing, nothing written now — is said as found:
/// the version that already holds the merge, or the draft it already stands
/// in.
fn say_landed(
    merged: &Merged,
    landed: &Landed,
    found: bool,
    stretches: Option<&[Replaced]>,
) {
    let doc = &merged.inputs.doc;
    match landed {
        Landed::Member { address, position, claims, record, answers, said, .. } => {
            say_looked(said.as_ref(), address);
            talk(if found {
                format!("version {} of {doc} already holds this merge — it was published at position {position}, before this run; nothing was published now", version_name(&doc.to_string(), address))
            } else {
                published_line(merged, address, claims.len())
            });
            for part in answers {
                talk(answered_line(part));
            }
            for line in dedup_lines(&merged.record).into_iter().chain(retype_lines(&merged.record)) {
                talk(line);
            }
            talk("no links were published with this version — the links on its words stay where they were made".to_string());
            let claimed = if claims.is_empty() {
                String::new()
            } else {
                format!(
                    "; the claim{} marking the side{} superseded by it: {}",
                    if claims.len() == 1 { "" } else { "s" },
                    if claims.len() == 1 { "" } else { "s" },
                    claims.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
                )
            };
            talk(if found {
                format!("found {address} holding this merge at position {position}; the record's link is {record}{claimed}")
            } else {
                format!("published {address} at position {position}, the next version of {doc}; the record's link is {record}{claimed}")
            });
        }
        Landed::AsDaughter { address, position, said } => {
            say_looked(said.as_ref(), address);
            let side = side_flags(merged.inputs.sides.first(), merged.inputs.base.as_ref());
            let way_on = daughter_way_on(&side, merged.inputs.options.retries + 1, address);
            talk(if found {
                format!(
                    "{address}, a daughter of {}, already holds this merge — it was published at position {position}, before this run, when the head of {doc} had moved under it; nothing was published now and no record was written. {way_on}",
                    merged.inputs.head
                )
            } else {
                format!(
                    "the head of {doc} moved under the merge: the shot landed as the daughter {address} at position {position}, and no record was written. {way_on}"
                )
            });
        }
        Landed::Draft { into, position, record, head_moved, staged } => {
            talk(if found {
                format!("this merge already stands in the draft {into} — it landed at position {position}, before this run; nothing was staged or written now; the record's link is {record}")
            } else {
                format!(
                    "landed in the draft {into} at position {position}{}; the record's link is {record}",
                    if *staged {
                        format!(", a fresh draft staged from {}", merged.inputs.head)
                    } else {
                        String::new()
                    }
                )
            });
            if let Some(newer) = head_moved {
                talk(format!(
                    "a newer version of {} was published since this merge was composed: {newer} — the merge landed against {}, the head it was composed on; merge again to include {newer}",
                    merged.inputs.doc, merged.inputs.head
                ));
            }
            if let Some(stretches) = stretches {
                talk(replaced_line(into, merged.as_of, stretches));
            }
        }
    }
}

/// Returns the line naming what a landing replaced in `draft`.
///
/// The landing went over what the draft held at `as_of`: words written in it,
/// or an earlier landing's. `stretches` are positions of `draft` as it stood
/// then. The lines that bring them back are printed behind this one
/// ([`gaps::say_aside`]).
fn replaced_line(draft: &Address, as_of: u64, stretches: &[Replaced]) -> String {
    if stretches.is_empty() {
        return format!("this landing replaced nothing of {draft}: the merge carries all it held at position {as_of}");
    }
    let named: Vec<String> = stretches
        .iter()
        .map(|r| match r.width {
            1 => format!("ordinal {}", r.ordinal),
            w => format!("ordinals {}–{}", r.ordinal, r.ordinal + w - 1),
        })
        .collect();
    let n = stretches.len();
    format!(
        "this landing replaced {n} stretch{} of {draft} as it stood at position {as_of}: {}",
        if n == 1 { "" } else { "es" },
        named.join(", ")
    )
}

/// Returns the way on where an earlier shot landed as the head's daughter
/// (decision 17; C-46's re-apply).
///
/// Nothing is retried here. The daughter holds this merge's result, so the
/// way on merges it with the new head: `--alternative` that daughter in
/// place of `side`, the flags this run named its side by ([`side_flags`]),
/// `--retries` at `retries` and no `--head`, any choice given by that run's
/// own report. That composition asks only where the new head's changes meet
/// this merge's, and its shot marks the daughter superseded; this run's side
/// composed again asks every gap again and leaves the daughter standing
/// beside the head.
fn daughter_way_on(side: &str, retries: u32, daughter: &Address) -> String {
    format!(
        "Nothing is retried here — merge it with the new head: run this again with --alternative {daughter} in place of {side}, with --retries {retries} and no --head, giving any --resolve by that run's own report; it asks only where the new head's changes meet this merge's and marks {daughter} superseded by the version it publishes, where {side} composed again asks every gap again and leaves {daughter} standing beside the head"
    )
}

/// Returns the flags a run named its side by, as a line asks them replaced:
/// `--alternative ⟨A⟩`, `--draft ⟨S⟩` with its `--base` where one was
/// named, or `--fork ⟨F⟩`.
fn side_flags(side: Option<&Side>, base: Option<&Address>) -> String {
    let base = base.map(|b| format!(" --base {b}")).unwrap_or_default();
    match side {
        Some(Side::Member(a)) => format!("--alternative {a}"),
        Some(Side::Draft { at, .. }) => format!("--draft {at}{base}"),
        Some(Side::Fork(f)) => format!("--fork {f}"),
        None => "this run's side".to_string(),
    }
}

/// Returns the report: the merge record's §7 `Merged`.
///
/// Its members are as the module's doc lists them: the record's own JSON
/// where the names coincide, M with each ispan's side and family, every gap
/// with its `default`, each place kept once, the counts against the cap,
/// the prior record, the unlanded record; `landed` null until a landing
/// fills it.
fn report_of(merged: &Merged) -> Value {
    let record = merged.record.to_value();
    let ispans: Vec<Value> = merged
        .composed
        .ispans
        .iter()
        .zip(&merged.families)
        .map(|(placed, family)| {
            json!({
                "origin": placed.ispan.origin.to_string(),
                "i_start": placed.ispan.address_at(0).map(|a| a.to_string()),
                "width": placed.ispan.width.to_string(),
                "side": placed.side.map(|s| s.0),
                "family": family_name(*family),
            })
        })
        .collect();
    let gaps: Vec<Value> = record["gaps"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .zip(&merged.composed.gaps)
        .map(|(mut g, gap)| {
            g["default"] = Value::from(default_of(gap));
            g
        })
        .collect();
    let counts = merged.composed.counts;
    json!({
        "doc": merged.inputs.doc.to_string(),
        "head": merged.inputs.head.to_string(),
        "base": merged.key.base.to_string(),
        "sides": record["sides"].clone(),
        "ispans": ispans,
        "gaps": gaps,
        "counts": {"a": counts.a, "b": counts.b, "m": counts.m},
        "cap": merged.cap,
        "over_cap": counts.m > merged.cap,
        "values": record["values"].clone(),
        "deduped": deduped_value(&merged.record),
        "ignored": merged.composed.ignored.iter().map(|r| r.gap.0).collect::<Vec<_>>(),
        "prior": merged.prior.as_ref().map_or(Value::Null, prior_of),
        "record": record,
        "as_of": merged.as_of,
        "landed": Value::Null,
    })
}

/// Returns the standing record for the key, as the report carries it.
///
/// It is the composition's current record, the trunk owner's records
/// current over another account's — so the owner's where the merger is not
/// the owner and both stand — and it carries its link, homed in the journal
/// holding it, its key and where it landed. It is what the composition saw,
/// never what a landing answers: a landing reads the merger's own newest
/// record for the key as it lands.
fn prior_of(prior: &Record) -> Value {
    let key = prior.key();
    let states: Vec<Value> = key
        .states
        .iter()
        .map(|(at, state)| {
            let mut v = json!({"at": at.to_string()});
            match state {
                SideState::At(q) => v["arranged"] = json!(q),
                SideState::Unarranged => v["arranged"] = Value::Null,
                SideState::Unrecorded => {}
            }
            v
        })
        .collect();
    json!({
        "link": prior.link.as_ref().map(ToString::to_string),
        "key": {
            "doc": key.doc.to_string(),
            "base": key.base.to_string(),
            "sides": key.sides.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "states": states,
        },
        "landed": prior.to_value()["landed"].clone(),
    })
}

/// Returns the landing as the report carries it.
///
/// A draft landing carries the draft, the write's position, the record,
/// `head_moved` — the newer head the board told, else null — and `fresh`,
/// whether this run staged the draft: the library's `staged`; and, over the
/// merger's earlier landing of the merge, `replaced`, each of `stretches`.
fn landed_value(merged: &Merged, landed: &Landed, stretches: Option<&[Replaced]>) -> Value {
    match landed {
        Landed::Member { address, position, claims, record, retries, answers, said } => json!({
            "checked": said.as_ref().map(checked_json),
            "member": address.to_string(),
            "position": position,
            "claims": claims.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "record": record.to_string(),
            "retries": retries,
            "answers": answers.iter().map(part_value).collect::<Vec<_>>(),
        }),
        Landed::AsDaughter { address, position, said } => json!({
            "checked": said.as_ref().map(checked_json),
            "daughter": address.to_string(),
            "position": position,
            "retries": merged.inputs.options.retries,
        }),
        Landed::Draft { into, position, record, head_moved, staged } => {
            let mut v = json!({
                "draft": into.to_string(),
                "position": position,
                "record": record.to_string(),
                "head_moved": head_moved.as_ref().map(ToString::to_string),
                "fresh": staged,
            });
            if let Some(stretches) = stretches {
                v["replaced"] = stretches
                    .iter()
                    .map(|r| json!({"ordinal": r.ordinal, "width": r.width, "origin": r.origin.to_string(), "i_start": r.i_start}))
                    .collect();
            }
            v
        }
    }
}

/// Returns the stop's words for the shot's window-part refusal.
///
/// The lines are the merge record's §6, the command's own: one line for a
/// part a record named after its answer was given, else the head and one
/// line per part with its pair, its origin and its answers; one line per
/// answer that fits nothing or names words another answers; then the
/// answers that stand, nothing being published.
fn owed_block(merged: &Merged, parts: &[WindowPart], misfits: &[Misfit], given: &[WindowPart]) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.extend(parts.iter().filter(|p| p.named_since).map(named_since_line));
    let owed: Vec<&WindowPart> = parts.iter().filter(|p| !p.named_since).collect();
    if !owed.is_empty() {
        let n = owed.len();
        lines.push(if n == 1 {
            "nothing was published — 1 passage in this merge needs your answer, and this command never answers for you:".to_string()
        } else {
            format!("nothing was published — {n} passages in this merge need your answer, and this command never answers for you:")
        });
        lines.extend(owed.iter().map(|part| owed_line(merged, part)));
    }
    lines.extend(misfits.iter().map(misfit_line));
    lines.extend(given.iter().map(standing_line).filter(|line| !line.is_empty()));
    lines.join("\n")
}

/// Returns the line of a part a record named since its answer was given (§6).
fn named_since_line(part: &WindowPart) -> String {
    let v = part.version.as_ref().map(ToString::to_string).unwrap_or_default();
    format!("nothing was published — {}’s words were published in {v} after you answered; answer for them again: --window {v} or --leave-out {v}", part.origin)
}

/// Returns a part's line of the refusal, in the command's words (§6).
fn owed_line(merged: &Merged, part: &WindowPart) -> String {
    let words = quoted(part.words.as_deref(), "a passage you cannot read");
    let side = sides_clause(merged, part);
    let doc = &merged.inputs.doc;
    let next = next_version(merged);
    match (&part.version, &part.owner) {
        (Some(version), owner) => {
            let by = owner.as_ref().map(|o| format!(" by {o}")).unwrap_or_default();
            let here = match part.after.as_deref() {
                None => "at the start of the merged text".to_string(),
                Some("") => "after a passage you cannot read".to_string(),
                Some(after) => format!("after “{}”", render_inert(after)),
            };
            let span = part.counterpart.as_ref().map(|s| format!("{}.{}+{}", s.chain, s.first, s.width)).unwrap_or_default();
            let j = part.counterpart.as_ref().and_then(|c| c.document()).map_or_else(|| version.to_string(), |e| version_name(&e, version));
            format!("{words} — already published in {version}{by}{side} — here: {here}; published: {version} {span} — answer --window {version} to window them from version {j}, or --leave-out {version} to leave them out")
        }
        (None, None) => {
            let origin = &part.origin;
            format!(
                "{words} — words of {origin}, which is private{side} — answer --keep-private {origin}, and readers of version {next} meet a placeholder here: they see that a private passage of {origin} stands here, whose it is, how long it is and where in {origin} it was written, never what it says; version {next} keeps it so for good, and only a later version fills it, once those words of {origin} are published — or --leave-out {origin}; or publish those words of {origin} first, then run this again"
            )
        }
        (None, Some(owner)) => {
            let origin = &part.origin;
            format!("{words} — written by {owner} in {origin}, which readers of {doc} cannot read; they would see a placeholder here — ask {owner} to publish those words, then run this again; or answer --leave-out {origin}, or --keep-private {origin} to publish the placeholder knowingly")
        }
    }
}

/// Returns the line of an answer that fits nothing (§6).
fn misfit_line(misfit: &Misfit) -> String {
    let flag = |f: &Flag| match f {
        Flag::Window => "--window",
        Flag::LeaveOut => "--leave-out",
        Flag::KeepPrivate => "--keep-private",
    };
    match misfit {
        Misfit::TwoAnswers { first, second, key } => format!("{} {key} and {} {key} both answer the same words — give one", flag(first), flag(second)),
        Misfit::FitsNothing { flag: Flag::Window, key, .. } => format!("--window {key} answers nothing here — no words in this merge are published in {key}"),
        Misfit::FitsNothing { flag: f, key, published_in } => match published_in.first() {
            Some(v) => format!("{} {key} answers nothing here — {key}’s words in this merge are already published in {v}; answer --window {v} or --leave-out {v}", flag(f)),
            None => format!("{} {key} answers nothing here — this merge asks nothing about {key}’s words", flag(f)),
        },
    }
}

/// Returns an answer that stands beside a refusal, as the flag it is (§1.5:
/// the refusal names each answer given).
fn standing_line(part: &WindowPart) -> String {
    let words = quoted(part.words.as_deref(), "a passage you cannot read");
    match part.answer {
        Some(OriginAnswer::Counterpart) => format!("your answer stands: --window {} for {words}", part.version.as_ref().map(ToString::to_string).unwrap_or_default()),
        Some(OriginAnswer::KeepPrivate) => format!("your answer stands: --keep-private {} for {words}", part.origin),
        Some(OriginAnswer::Drop) => format!("your answer stands: --leave-out {} for {words}", part.version.as_ref().unwrap_or(&part.origin)),
        Some(OriginAnswer::PublishFirst) | None => String::new(),
    }
}

/// Returns the line that names one answer after the publication (§6).
fn answered_line(part: &WindowPart) -> String {
    let words = quoted(part.words.as_deref(), "a passage you cannot read");
    match part.answer {
        Some(OriginAnswer::Counterpart) => format!("windowed from {}: {words} — the same words, now in this version too", part.version.as_ref().map(ToString::to_string).unwrap_or_default()),
        Some(OriginAnswer::Drop) => format!("left out: {words} — its words stay in {}; this command does not ask about them again", part.origin),
        Some(OriginAnswer::KeepPrivate) => format!("kept private, behind a placeholder: {words}"),
        Some(OriginAnswer::PublishFirst) | None => format!("answered: {words}"),
    }
}

/// Returns the line a publication's first says (§6).
fn published_line(merged: &Merged, member: &Address, claims: usize) -> String {
    let doc = &merged.inputs.doc;
    let version = version_name(&doc.to_string(), member);
    let daughter = merged.inputs.sides.iter().find_map(|s| match s {
        Side::Member(a) => Some(a),
        _ => None,
    });
    match daughter {
        Some(side) if claims > 0 => format!("published version {version} of {doc}, with its claim that version {} is superseded by it", version_name(&doc.to_string(), side)),
        _ => format!("published version {version} of {doc}"),
    }
}

/// Returns one gap needing a choice as the composition's talk names it.
///
/// It is its number, its kind, where it stands ([`place_of`]) and its
/// default in `--resolve`'s spelling — at a gap with spots, beside them the
/// choices that take one side's place instead (CM-I33); at a `line` gap a
/// removal meets, that the removal stands whatever is chosen, since the
/// choices place the gap's words alone (skep #1176).
fn choice_named(g: &Gap) -> String {
    let takes = match (g.spots.is_empty(), g.removed.len()) {
        (false, _) => " — order:<side> or keep:<side> takes that side's place",
        (true, 0) => "",
        (true, 1) => " — the removal stands whatever is chosen",
        (true, _) => " — the removals stand whatever is chosen",
    };
    format!(
        "gap {} ({}) {}, default {}{takes}",
        g.id.0,
        kind_name(g.kind),
        place_of(g),
        default_of(g)
    )
}

/// Returns where a gap stands, as the talk says it.
///
/// A gap is where its anchors put it; a `moves` gap has none. One with
/// spots — one set of words two sides placed at two places (CM-I33) — is
/// at each side's place, and a spine's is no place but the side's order the
/// spine took. A `line` gap a removal meets stands beside the words each
/// removal took, read by the surviving positions either side of them
/// (skep #1176).
fn place_of(g: &Gap) -> String {
    let at = |after: &Option<Address>, before: &Option<Address>| match (after, before) {
        (Some(after), _) => format!("after {after}"),
        (None, Some(before)) => format!("before {before}"),
        (None, None) => "at the document's start".to_string(),
    };
    let place = match (g.kind, &g.placed) {
        _ if !g.spots.is_empty() => {
            g.spots.iter().map(|s| format!("side {} {}", s.side.0, at(&s.after, &s.before))).collect::<Vec<_>>().join(", ")
        }
        (GapKind::Moves, Placement::Order(sides)) => {
            let sides: Vec<String> = sides.iter().map(|s| s.0.to_string()).collect();
            format!("in side {}'s order", sides.join(","))
        }
        _ => at(&g.after, &g.before),
    };
    if g.removed.is_empty() {
        return place;
    }
    let removals: Vec<String> = g
        .removed
        .iter()
        .map(|r| {
            let words = format!("the words side {} removed", r.side.0);
            match (&r.after, &r.before) {
                (Some(after), Some(before)) => format!("{words} between {after} and {before}"),
                (None, Some(before)) => format!("{words} before {before}"),
                (Some(after), None) => format!("{words} after {after}"),
                (None, None) => words,
            }
        })
        .collect();
    format!("{place}, beside {}", removals.join(" and "))
}

/// Returns the lines naming each place the merge kept once (the merge
/// record's §5, case (g); `Record::deduped`).
///
/// Words both sides added alike at one spot are kept as one side has them,
/// and the other side's copy stays in that side with any link on it. A
/// side is named by its place ([`side_word`]) and its copy by its address
/// ([`side_address`]).
fn dedup_lines(record: &Record) -> Vec<String> {
    record
        .deduped()
        .iter()
        .map(|d| {
            let kept: Vec<&str> = d.kept.iter().map(side_word).collect();
            let mut dropped: Vec<&SideIx> = Vec::new();
            for (side, _) in &d.dropped {
                if !dropped.contains(&side) {
                    dropped.push(side);
                }
            }
            let stays: Vec<String> = dropped.iter().map(|side| format!("{}'s copy stays in {}", side_word(side), side_address(record, side))).collect();
            format!(
                "gap {}: matching words were added on both sides — kept once, as {} {} them; {}, and any links on it stay there, not carried into the merge",
                d.gap.0,
                kept.join(" and "),
                if kept.len() == 1 { "has" } else { "have" },
                stays.join("; ")
            )
        })
        .collect()
}

/// Returns the lines naming each ispan `--retype` took out of the merge (the
/// merge record's §5, case (f); `ValueLog::retyped`).
///
/// A side removed base words and placed equal words in their place, and
/// `--retype` keeps the base's identity there instead: the merge holds the
/// base's words, and the side's copy, with any link on it, stays in that
/// side. A side is named as [`dedup_lines`] names it.
fn retype_lines(record: &Record) -> Vec<String> {
    record
        .values
        .retyped
        .iter()
        .map(|(side, ispan)| {
            let at = ispan.address_at(0).map(|a| a.to_string()).unwrap_or_default();
            let word = side_word(side);
            format!(
                "retyped: {word}'s {} position{} at {at} equal the base's words it removed there — the merge holds the base's, by --retype; {word}'s copy stays in {}, and any links on it stay there, not carried into the merge",
                ispan.width,
                if ispan.width == 1 { "" } else { "s" },
                side_address(record, side)
            )
        })
        .collect()
}

/// Returns how a line names a side by its place: side 0 the head, any other
/// the side.
fn side_word(side: &SideIx) -> &'static str {
    if side.0 == 0 {
        "the head"
    } else {
        "the side"
    }
}

/// Returns the address the record's `sides` holds for `side`, or its number
/// where they hold none.
fn side_address(record: &Record, side: &SideIx) -> String {
    record
        .sides
        .get(usize::from(side.0))
        .map_or_else(|| format!("side {}", side.0), |s| s.address().to_string())
}

/// Returns each place the merge kept once as the report carries it,
/// `deduped`: `{gap, kept, dropped}`, each dropped ispan spelled as the
/// record spells a gap's ispans.
fn deduped_value(record: &Record) -> Value {
    record
        .deduped()
        .iter()
        .map(|d| {
            let dropped: Vec<Value> = d
                .dropped
                .iter()
                .map(|(side, ispan)| json!({"side": side.0, "i_start": ispan.address_at(0).map(|a| a.to_string()), "width": ispan.width.to_string()}))
                .collect();
            json!({"gap": d.gap.0, "kept": d.kept.iter().map(|s| s.0).collect::<Vec<u8>>(), "dropped": dropped})
        })
        .collect()
}

/// Returns the sides' placeholder clause of a part's line: where one or
/// two published sides of the merge show the part as a placeholder.
fn sides_clause(merged: &Merged, part: &WindowPart) -> String {
    let doc = merged.inputs.doc.to_string();
    let names: Vec<String> = part.sides.iter().map(|side| version_name(&doc, side)).collect();
    match names.as_slice() {
        [] => String::new(),
        [one] => format!("; version {one} shows a placeholder here"),
        many => format!("; versions {} show a placeholder here", many.join(" and ")),
    }
}

/// Returns `words` quoted and rendered inert, or `fallback` where this
/// merger may not read them: a quoted text is another hand's, so it is
/// rendered one line and inert before the line is composed (SP-15).
fn quoted(words: Option<&str>, fallback: &str) -> String {
    match words {
        Some(words) => format!("“{}”", render_inert(words)),
        None => fallback.to_string(),
    }
}

/// Returns a member's version in the document `doc`: the components after
/// it, the address itself where none follow.
fn version_name(doc: &str, member: &Address) -> String {
    let member = member.to_string();
    member.strip_prefix(&format!("{doc}.")).map_or(member.clone(), ToString::to_string)
}

/// Returns the version the shot mints, the head's last component plus one.
fn next_version(merged: &Merged) -> String {
    let head = merged.inputs.head.to_string();
    let doc = merged.inputs.doc.to_string();
    let Some(version) = head.strip_prefix(&format!("{doc}.")) else { return head };
    version.rsplit_once('.').map_or_else(
        || version.parse::<u64>().map_or_else(|_| version.to_string(), |k| (k + 1).to_string()),
        |(prefix, last)| last.parse::<u64>().map_or_else(|_| version.to_string(), |k| format!("{prefix}.{}", k + 1)),
    )
}

/// Returns a window part as the report carries it.
fn part_value(part: &WindowPart) -> Value {
    json!({
        "words": part.words.as_deref().map(render_inert),
        "origin": part.origin.to_string(),
        "version": part.version.as_ref().map(ToString::to_string),
        "answer": part.answer.map(|a| match a {
            OriginAnswer::PublishFirst => "publish_first",
            OriginAnswer::Drop => "leave_out",
            OriginAnswer::KeepPrivate => "keep_private",
            OriginAnswer::Counterpart => "window",
        }),
    })
}

/// Returns a gap's placement as this run composed it.
///
/// It is spelled as a `--resolve` choice the core takes back: the sides'
/// order where sides were placed, `after:`/`before:` the anchor where one
/// stands, the one side's order where the gap lies at an end of M, `omit`
/// where nothing was placed. A gap that holds no ispans — a collision no
/// side filled — at an end of M is named by its other anchor, the same
/// place, or `omit` where it has none: an order of no side is no choice
/// [`resolution`] takes.
fn default_of(gap: &Gap) -> String {
    let order = |sides: &[SideIx]| {
        format!("order:{}", sides.iter().map(|s| s.0.to_string()).collect::<Vec<_>>().join(","))
    };
    let own_sides = || {
        let mut sides: Vec<SideIx> = Vec::new();
        for (side, _) in &gap.ispans {
            if !sides.contains(side) {
                sides.push(*side);
            }
        }
        order(&sides)
    };
    // The place by the gap's anchor on its own side; at an end of M, where
    // it has none, its sides' order, or, where it holds no ispans, its other
    // anchor — the same place — else nothing.
    let (own, other) = match &gap.placed {
        Placement::Order(sides) => return order(sides),
        Placement::Omitted | Placement::Own => return "omit".to_string(),
        Placement::Whole(side) => return format!("keep:{}", side.0),
        Placement::After => (("after", &gap.after), ("before", &gap.before)),
        Placement::Before => (("before", &gap.before), ("after", &gap.after)),
    };
    match (own, other) {
        ((at, Some(anchor)), _) => format!("{at}:{anchor}"),
        _ if !gap.ispans.is_empty() => own_sides(),
        (_, (at, Some(anchor))) => format!("{at}:{anchor}"),
        _ => "omit".to_string(),
    }
}

/// Returns a gap's kind as the record spells it.
fn kind_name(kind: GapKind) -> &'static str {
    match kind {
        GapKind::Order => "order",
        GapKind::Anchor => "anchor",
        GapKind::Corner => "corner",
        GapKind::Cut => "cut",
        GapKind::Collision => "collision",
        GapKind::Moves => "moves",
        GapKind::Line => "line",
    }
}

/// Returns an ispan's family as the report spells it.
fn family_name(family: Family) -> &'static str {
    match family {
        Family::Own => "own",
        Family::Window => "window",
        Family::DraftNative => "draft",
    }
}

#[cfg(test)]
mod tests;
