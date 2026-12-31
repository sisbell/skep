//! The publication rows of `client.md` §4b.1 — `publication.open`,
//! `publication.count`, `publication.confirm`, `publication.cancel` — the
//! panels they stand on, and `publication.standing`, the read of a draft's
//! standing beside them, each reached from [`Shell::call`] alone.
//!
//! THE FAMILY runs skep-client's publication composition for the page
//! (decision 1 (b)): the page composes no write (S-35 (a)); the shell
//! enumerates, holds the panel, counts, composes, signs and sends inside
//! `confirm`, and hands back DATA — every member a code, a kind or an
//! address, never a string a person reads (the strings `ux/copy.md`'s and
//! the UI lane's). `open` reads the draft's base and types its standing
//! (**The base**), runs the library's `enumerate` → `panel`, builds the
//! request as it would stand with every private row OFF, every window part
//! a record names taken by its counterpart and every other kept private —
//! the widest request the default switches make — asks the board its price
//! (one read, `publish_cost`) and answers the panel
//! `{rows, formatting, read_with, count, price, windows, parts, inherited,
//! merge_records, edition_links, p3_stands, standing?, head?, left_behind,
//! hold?, restated?, not_chosen?, already_published?}` under the `statement` and the
//! `draft` it is of
//! — each row with THE FOLD (E4 1.8): `unchanged` its links unchanged since
//! the recorded base by the fold's test, by address, `fold` the two counts,
//! links unchanged and not, and `changed_types` and `unchanged_types` the
//! links of each side folded by type with their far documents (E4 1.3), all
//! decided against the image of the member the request's `base` names, read
//! once at the open and kept for the confirm's re-read; `edition_links` how
//! many of the document's own links lie on the words the shot re-inserts,
//! read once at the open — the count of the link-sets design §5.2's line
//! for them, the shot leaving each on the draft's earlier words;
//! `p3_stands` whether P3 stands (E4 1.4), that count above zero among what
//! it stands on;
//! `windows` each
//! own-origin window in its PARTS, each part with the answers it admits
//! (B3-S11 P2 (i)), a window awaiting its answer counting toward nothing;
//! `parts` what each part's answer brings, the answered row's clause's
//! data;
//! `merge_records` the merge records the publication leaves out, per named
//! draft, since no publication publishes one;
//! `count` is THE CALL PER ANSWER: it re-keys the held panel by the
//! answers at the windows' parts — the rows and their candidates, the
//! formatting line, the windows, what each part's answer brings, each
//! row's fold and whether P3 stands — from the open's reads alone, and
//! answers `{statement, draft, count, price, rows, formatting, windows, parts,
//! edition_links, p3_stands}` with the four numbers and
//! the price over the rows as switched — the panel's request with the
//! entries the switches add, each end spelled as the build spells it over
//! the request's ispans, and the BOARD asked what it prices that request at:
//! ONE frame, `publish_cost`, the count's only read, so a board that cannot
//! be asked answers the call its fault and no price is guessed;
//! `confirm` runs the re-read, the build with its own price read, the price's verdict, the send and
//! the landed test, and answers ONCE with the acknowledgment, the
//! re-statement — a moved base, standing or merge marker, a window part
//! named since, an entry the board refused by its lineage among what it
//! states — or a typed refusal. The build asks the check for secrets, over the
//! keys this shell's store holds and the session's token beside the list: where
//! that stops it the confirm answers the arm `leak_gate`, the event says
//! `refused` and never `sent`, and nothing was signed or sent;
//! `cancel` drops the standing panel, idempotent.
//!
//! **The panels** ([`Publications`]). One family per (board, principal): the
//! STANDING panel — the ceremony that stands, the one that a `count` which names no
//! statement and `cancel` act on — and the HELD ones behind it, one per draft, which
//! those two never touch and which a `count` or a `confirm` reaches by the name of
//! its statement alone (**The statement**). An `open` on another draft puts the standing panel behind
//! it, held with the moment it was put there; an `open` on a held draft with no
//! selection, or the held one, and every other member it passes the panel's
//! (below), re-opens it as it stands — the switches and answers the page last
//! sent it, the base its first open read and the family it left behind,
//! `hold: {since}`, the base's standing typed again and the draft and its
//! windows re-read, never from the read's cache — where the draft changed the
//! panel is of the draft as it stands by then and says what changed (**What was
//! told**); where a part's naming alone did, its origin published meanwhile, the
//! open's reads run again and the answers are carried onto the parts as they
//! stand, one a part no longer admits asked again — while a differing selection
//! ends the hold, the held answers lost, a fresh panel answered (item 1 (a)).
//! A selection passed that names every word of a whole draft's panel makes it
//! a panel of a part: what the draft gains after it is not chosen. Every panel
//! records the session it was
//! opened or last touched under and dies with it: the bus's watcher
//! ([`Publications::ended`]) drops a dead session's panels and says `ended` for
//! each, whichever thread met the death (§4b.1's one session rule; §4b.2), and
//! a call that comes before the watcher drops them itself
//! ([`Shell::family_key`]).
//!
//! A re-open brings a panel back in the form it holds, never another
//! (skep #979). Every member the open passes — `doc` or `mint`, `claim`,
//! `also` in its order, `notes`, `readable_drafts` with the draft joining it
//! as a fresh open joins it, and `published` — must be the panel's, and a
//! member left out is read as the panel's own. One that differs is refused
//! `other_panel` naming the draft and the panel's `doc` or `mint`, before
//! anything is read, every panel of the family as it stood, so the caller
//! re-opens it in that form or cancels it, and a confirm never publishes in
//! a form the open did not ask for. The panel's `also` is the one it was last
//! keyed with: a landing's keying names the draft side in it (**The
//! landing**), so after a `merge.land` re-statement a re-open passing the
//! page's first `also` is refused, and one passing none re-opens.
//!
//! **What was told** (CLIENT-2375, CLIENT-2377, CLIENT-2947; PUB-2907). A panel
//! keeps the draft's whole image as its publisher was last told of it, by an
//! open or by a re-statement, and each open again and each confirm holds the
//! draft against that image (`skep_client::publication::look_again`). A change
//! is told once, by whichever of the two comes first, and nothing is sent with
//! it. The words the draft GAINED are told as `added`, each stretch by its place
//! in the draft, its width and the document its words were written in, and never
//! by what it says: nothing has looked through it for a secret yet. A panel of
//! the whole draft takes the draft again by the read that found the change, so
//! the next confirm publishes it as it stands, the added words held to all that
//! the rest is held to; the windows are then keyed anew, each answer goes with
//! its own words and is asked again for any others, and where a key has come to
//! name another passage the re-statement carries the `windows`. Words that reach
//! the draft after that read are in no version of it: they stand in the draft,
//! and the next open has them.
//!
//! A panel of a PART says so in every answer, by `not_chosen`: the stretches of
//! the draft that are no part of it. What is added is not chosen; where it
//! stands among the chosen words, or in the place of some, nothing is sent until
//! that is told, and what then goes out is what is left of the chosen words. The
//! whole draft is published instead by dropping the panel and opening the draft
//! with no selection.
//!
//! **Gone out** (PUB-1782 to PUB-1784, PUB-1988 to PUB-1990). A draft that has
//! gone out is not made into another page, whoever opens it as a new one and
//! whenever. Each open that names `mint`, each open again and each confirm of one
//! reads the board's rows of the draft (`skep_client::publication::outings`), the
//! later ones from where the last had read to, and the confirm past its look, so
//! that no publication of the words it read goes by unseen. Where the draft has
//! gone out the panel says so in `already_published`, and its confirm is refused
//! by the arm of that name, nothing sent. Both name the version that holds the
//! words, the stretches that it lacks and the ways on: how what is new goes out as
//! the page's next version, and, where it holds no word of the page, how it gets
//! one of its own (the `onward` module). Where it cannot be told whether the draft
//! went out, the call is refused `gone_out_unknown`, with why and with what gets on
//! from there, nothing sent: a read that gets no answer, that does not read whole,
//! or that the board can no longer give is never taken for a draft that did not
//! (SP-14). A part whose words the draft shows under another address since, because
//! they were published, is followed to that address.
//!
//! **Put out meanwhile.** While a panel stands, a publication of another draft that
//! named this one in `also` can put its words out. The draft then shows the
//! published words under their new addresses, none of them added. A confirm over it
//! is refused `already_published`, naming the version and what the draft holds
//! beyond it, and a re-open says the same: words another draft put out are not put
//! out beside it a second time while this draft says nothing of its own.
//!
//! **The statement** (CLIENT-2950, CLIENT-2367; the `statement` module). Each open,
//! each count and each answer that tells of a change carries `statement`, a name
//! that no other ever has, and `draft`, the draft it is of. A confirm names the
//! statement that its yes is to and publishes that publication alone, standing or
//! held. One that names any but the newest of its draft publishes nothing and is
//! told what became of it; one that names none is told where the name stands. What a
//! call found is written onto the publication that it was made for, by the name it
//! began with, and a second confirm of one draft waits for the first to end, whichever
//! statement of it either names.
//!
//! **An answer that was lost.** The request is kept with the panel, and the next
//! confirm of the publication looks for it before it does anything else
//! (`skep_client::publication::landed`): where it landed, that confirm is answered
//! with its acknowledgment, for a whole draft and for a part, at a first page and at
//! a later version, and `lacks` names what was typed into the draft since and is not in
//! that version. A yes to a statement that said something else since is told of the
//! version instead, never that its own words are in it. While the board shows no
//! version of it, it is said that the request may still land.
//!
//! **Before any frame.** `open` and `confirm` meet the shell's one write
//! door through `Shell::signed` (`Shell::write_door`): a bare session is
//! refused `write_in_bare_session` at both, since a publication is a write
//! and the keyless session reads alone, and a session at a board whose held
//! store another shell holds `another_window` at both, the second window
//! reading alone there (§3c.3); `confirm`, which writes, meets the door's
//! other two questions as well — a hold standing at the board — the own
//! node stopped, the write path poisoned, the writes halted — refuses it at
//! once with the hold's cause, `publish` the op named, never composing
//! (§3c.4; `Holds::unholdable_refusal`), and a line of the principal's the
//! board has not kept standing on the rendering draft or on a draft `also`
//! names, in any state, refuses it `held_lines` naming that draft and the
//! count, nothing sent (§3c.4, THE HELD-LINES GATE; `Holds::held_lines`):
//! the shot would otherwise re-window the draft under words the person
//! typed and the board has not kept, and no path of the library's waits for
//! held lines before a shot. `open`, which writes nothing, meets neither.
//! The price's verdict refuses `over_cap`,
//! and a request changing nothing, a window unanswered or an origin to
//! publish first is `inert`. Every member of every call is read as
//! UNTRUSTED input: an address by §1.6's grammar within the component
//! budget, a switch by a row the panel holds, an answer by a window part it
//! holds, keyed `⟨ispan⟩.⟨part⟩`, and one the part admits — the counterpart
//! or `drop` where a record names its words, `publish_first`, `drop` or
//! `keep_private` where none does — each refused `malformed_args` naming
//! the member.
//!
//! **The lineage re-statement** (B3-S11 P4). Where the board refuses an
//! entry by its lineage — `old_refused`, `superseded` or `retracted`: its
//! words already carry its copy, or its original stands retracted —
//! `confirm` reads again with that original left out of the offer, keeps it
//! left out for the panel's later confirms, and answers `restated` with
//! `left_out` naming the entry, the original and the cause, and `race`
//! where a change of the person's since the request's reads explains it —
//! never the own-bug class alone, the formatting line having no switch.
//!
//! **The family** (the Nelson way, B3-S10; `client.md` §4b.1 item 60):
//! `draft` is the RENDERING draft — the draft whose arrangement the
//! selection renders, the home of the kept places and of the records for
//! its own identity — and `also`, optional, names the OTHER private drafts
//! of the person's own whose words the publication re-mints as the
//! document's own, each keeping its own records: the staging draft and the
//! alternatives made from it, never the notes document (Q1 (a)). The shell
//! reads `also` as it reads every member — addresses by §1.6's grammar, a
//! repeat or the `draft` among them `malformed_args` naming `also` — and
//! hands the list to the library, which treats an ispan of any named draft as
//! the document's own words: no window, the rendering draft's kept place
//! beside it and, per draft `also` names, that draft's own kept places off
//! its image (the wire's `also_places`), so the one write re-windows every
//! named draft at its own places (skep #739) — the shell composes nothing
//! of it — the statement's count answered as `inherited` in its place. A
//! named draft that moved an ispan since the panel is left as it stands at
//! that ispan and heals at its own next publication; one that moves it
//! between the re-read and the commit is the board's `kept_place_moved`
//! naming it. The panel is
//! keyed by the rendering draft alone (one standing panel per draft); a
//! draft named `also` may hold a panel of its own in the family, standing
//! or held, which this open leaves untouched.
//!
//! **The base** is the shell's own read off the board, never the page's
//! (B3-S10; `client.md` §4b.1 item 61): at the document form the library's
//! `draft_base` reads the base the board records for the draft — the
//! version its `stage` copied, `doc` itself while the chain is empty, moved
//! to the member each publication of the draft makes — and the extent the
//! copy took, off one `doc_metadata` of the draft. So a draft publishes
//! against the same base on every device and after any index is rebuilt:
//! after the version it was made from, or as that version's DAUGHTER where
//! the trunk has moved past it (PUB-2.44), never over the newer words.
//! Where the board records no base in `doc`'s chain, `open` refuses
//! `base_unrecorded` naming the draft, `doc` and the `reason` — `no_record`
//! (a draft minted and never staged), `other_chain` (a base in another
//! document's chain) or `free_standing` (an alternative of a draft the board
//! records no base for) — and never takes the chain's head in its place.
//! THE STANDING (D4 (a)+(b′), (d)) is that base typed against the chain's
//! head by the library's `standing` — a base under a trunk member `behind`
//! by its address (skep #807), the bare document by a read of its first
//! member and a trunk member by a read of the members past it — and told
//! before any act, never refused: `at_head`; `behind`, the shot landing the
//! base's daughter, with `head` the trunk's newest member, the one the
//! corner names; `first`, the bare document while its chain is empty; or
//! `superseded_first`, a draft begun from the bare document whose first
//! member now stands — the shot lands beside that member, as its daughter,
//! and the head does not move. `confirm` reads the base, types the standing
//! and reads the draft's merge marker again beside its re-read. A base that
//! differs from the panel's in any way, member or extent — another
//! publication of this draft, or a merge landed in it while it stood on
//! another base, the landing recording the head it was composed on — is
//! re-stated with the new `base`, and a marker other than the one the panel
//! was keyed on — a merge landed in the draft, withdrawn from it or undone
//! out of it since, none of which need move its base — with the new `marker`,
//! null where the draft now carries none, each with nothing sent (D4 (b′),
//! PUB-3.108; `Restated.base`, `Restated.marker`); the re-read and the panel
//! are then composed on the draft as it stands for the next confirm, the
//! count's price taken again over them: the claim composed again off the
//! marker (**The claim**) and, where the whole draft was asked for, the draft
//! taken again as it stands (**What was told**), since its text moved under
//! "publish all of this draft" (P4's command; PUB-3.108's "what the draft now
//! arranges") — the re-statement's `selection` then empty, the ispans' indices
//! no longer lining up, a draft emptied since keeping the held ispans, each
//! re-stated absent, so the next confirm refuses `selection_not_arranged` and
//! no empty version lands, as none lands of a draft that was empty when it was
//! opened. A selection
//! the page passed stays held and re-stated over what is left of it. A
//! standing moved since the panel — a sibling's shot landing while it
//! stood, `at_head` → `behind`, `first` → `superseded_first`, or a newer
//! head named while the draft stays `behind` — is re-stated with the new
//! `standing` and its `head`, nothing sent, and a base the board no longer
//! records is refused as at `open`. The request's `base` is the
//! member the panel was last read and tested against, the open's or the
//! moved one a re-statement named — the panel's fold and key (iii) decided
//! against its image — so the panel and the board's validation (3) test
//! one member by one rule. The reads run once the session stands and before
//! the index or the draft is read, so a refusal waits on neither; the mint
//! form has no chain and is the birth shape, with no standing. A `base` the
//! page sends is no member of the row and is read by nothing.
//!
//! **The claim** (the merge bridge lane; `client.md` §4b.1's merge row,
//! `land`; B3-S11's THE MERGE SCENE). At the document form the open reads
//! the draft's MERGE MARKER off the same board record — `doc_metadata`'s
//! `merge`, the sides a merge landed in the draft names, the head it was
//! composed on and the landing's position — and composes the request's
//! `supersede` from it: THE PUBLISHED DAUGHTERS among the marker's sides,
//! told from a private draft side by their address alone (a member of
//! `doc`'s own chain under a trunk member, which is published by
//! construction), and ONLY WHERE THE MARKER'S HEAD IS THE TRUNK'S HEAD AS
//! READ AT THE OPEN — a direct comparison: the marker's head a trunk member
//! of `doc` and one probe of the member after it answering
//! `doc_not_registered` — never inferred from the base's standing. So the
//! claim rides at a draft carrying a merge composed on the current head, on
//! every device and in any session alike, the marker being the board's and
//! never session memory; it never rides at an unmarked draft, at a marked
//! draft behind the head (B3-S11's "this draft's merge ends with it"), at
//! a draft-side merge, whose side is a private draft no public claim
//! supersedes, or at a fork's merge, whose side is another document than
//! the trunk's, no member of its chain. The panel carries it as
//! `count.supersede`, the acknowledgment as `supersede`, what rode; a
//! daughter an active claim of the person's own already names is dropped
//! by the library before the body is signed, as the board's plan skips
//! it. A head that moves under the shot after the open is the board's to
//! refuse, whole —
//! `supersede_refused` with `head_moved` — crossing as the typed arm of the
//! refusal, nothing re-sent (skep #806); the re-read before the send
//! re-states a moved standing first, so the race is met only between the
//! re-read and the commit. The marker is read again, and the claim composed
//! again from it, at a held panel's re-open with its standing, at a confirm
//! that finds the draft's base or its marker moved (**The base**) and at a
//! `merge.land` over a panel read under another marker (**The landing**).
//! Every confirm reads the marker, so a merge landed in the draft, withdrawn
//! from it or undone out of it since the panel is re-stated before any shot,
//! never published under the claim the panel was keyed on; a standing moved
//! alone keeps that claim, the board's refusal then naming the newer head.
//!
//! **The landing** (`merge.land`, B3-S11's THE MERGE SCENE; skep #949, #956).
//! The row lands through the family's panel of the draft a composition landed
//! in, standing or held, where that panel publishes into the composition's
//! document, tested and stood under one hold of the panels' lock
//! (`Publications::stood_for`). A panel of the draft that mints an edition or
//! publishes into another document is no landing's panel: a shot through it
//! would publish the merge outside the document merged, so the row is refused
//! `other_panel` naming the draft and the panel's `doc` or `mint`, every panel
//! of the family as it stood. Past that refusal the row reads the draft's
//! merge marker and tests it against its composition before any keying
//! (`shell/merge.rs`, **`merge.land`**; skep #992): a draft carrying another
//! merge, or none, is refused before a panel is keyed or opened, so no panel
//! is keyed on a merge the person did not compose. The panel the page left
//! over the draft was read under one merge marker: none where it was opened
//! before the compose, an earlier merge's where it was opened over one, and a
//! re-open keeps the marker with the selection it read. Where that is not the
//! marker the row tested, the row keys the panel on the draft as it stands
//! before the shot (`Shell::landing_panel`), as a confirm on a moved base
//! keys it: the base read and typed again, the claim composed again from the
//! marker, a panel of the whole draft taking the draft again, the draft side
//! named `also` as a panel the row opens itself names it, and the panel read
//! again whole. A panel of the whole draft then goes on to the shot in the one
//! call, what the merge changed being the person's own act, which its report
//! told (PUB-2909), save in two cases, in each of which the re-statement goes
//! first and nothing is sent or recorded: where words stand in the draft that
//! the panel was not told of and the merge did not bring, named in `added`; and
//! where the re-read's `came` names a link on a private row switched on, a row
//! ON publishing every link it holds, and that one never offered — `selection`
//! and `parts` empty, the ispans' indices no longer lining up (PUB-3.108). A
//! selection the page passed stays held, and is re-stated once whatever moved,
//! with the marker, what is new to it and what it leaves behind: its landing
//! marks the version merged in as superseded for good, though words of it may
//! stand in no version of the document. A panel read under the marker the row
//! tested — one opened after the merge, or one that a landing left standing
//! where it was stopped or re-stated — is confirmed as any panel is, so what was
//! put into the draft since is told at that landing. The answers a call gives go
//! with the parts as the panel had numbered them, where it had.
//!
//! **A merge that came in** (CHANGE-SETS-1070; the `gaps` module). A draft can
//! hold a merge whichever way it is published: it was landed there, or its words
//! were copied or quoted from where it was. The open tells each gap of one that
//! nobody settled, under `unsettled`, and every confirm asks again of the words
//! that its own look read, once each part has its answer and before anything is
//! signed: with a gap open nothing is sent, by the arm `unsettled_gaps`, with
//! each open gap and what settles it. A confirm takes `resolutions` as the
//! landing does. Of a draft with no word in it from elsewhere than its own
//! hand and the version it goes on from, that is one read of its own rows. The
//! confirm that publishes a draft carrying a merge, whole, as the next version
//! or as a page of its own, writes the merge's record too (CLIENT-2521), and
//! says in `unrecorded` where it could not. Where it cannot be told whether a
//! merge came in, the call is refused `gaps_unknown`, nothing sent (SP-14).
//!
//! **The family left behind** (skep #744): every draft `also` names, then —
//! where the publication becomes the head, its standing `at_head` or
//! `first` — every other draft of the person's own whose recorded base is
//! this draft's, by the library's `left_behind`, one `doc_metadata` per
//! draft of the shell's own list (the document index's drafts of the
//! session's account exactly, read for it even where the page passes
//! `readable_drafts`). It is read at a fresh open alone: a re-opened panel
//! keeps the family it first left behind, and `confirm` reads it never.
//!
//! **The standing read** (`publication.standing`; skep #864) answers the
//! base, the standing and the family left behind apart from any panel, for
//! a corner that says where a draft stands before the person starts
//! publishing: it runs the reads above for the `draft`, `doc` and `also`
//! the page names, reads no image or link and composes nothing, holds
//! nothing — no panel stands after it and one standing is untouched — and
//! says no event. It is a read, so it asks the write door nothing and a
//! second window answers it; a session with no key is refused, since the
//! reads go through the same publisher's hand.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};
use skep_address::Address;
use skep_client::address::{account_of, is_address_text};
use skep_client::board::{frames, merge_marker, publish_cost, sole_entry, whole_image_read, Answer, LinkSpan, LinkValue, MergeMarker, Rejection, Token};
use skep_client::halt::Halt;
use skep_client::leak_gate::{self, LetPass, Out, OwnSecrets, Place, Said, Stopped};
use skep_client::merge::Merger;
use skep_client::publication::{self as lib, Ack, AckVia, Asked, Base, Beyond, Built, Confirmed, Destination, DraftStretch, Fault, GoneOut, Inert, LineageCause, Look, Missing, OriginAnswer, Outings, OwedAnswer, OwnFault, PartKey, Placement, Publisher, RaceKey, Refusal as PubRefusal, Restatement, RowKind, Sent, Standing, SupersedeCause, Switches, Term, Unrecorded, Unsure, Verdict};
use skep_client::sheet::render_inert;
use skep_client::sign::Signer;

use super::gaps::{Doing, Gate, Given, Settled};
use super::history::marker_json;
use super::merge::{is_daughter, is_trunk_member, next_trunk_member};
use super::{of_a_change, optional, Shell, Write, Writer};
use crate::events::EventBus;
use crate::feed::Searcher;
use crate::refusal::{Name, Refusal};
use crate::sessions::{self, SessionEntry};
use crate::wire::bounded_address;
use crate::EventName;

use onward::{gone_out_json, unsure_refusal};
use statement::{Became, Fate, Statements};

mod onward;
mod statement;

/// One panel the shell holds: the composition's first steps and what the
/// page last sent it.
#[derive(Debug, Clone)]
pub(super) struct PanelState {
    /// The board reference the panel stands at.
    board: String,
    /// The session it was opened or last touched under; it dies with it.
    session: String,
    pub(super) inputs: lib::Inputs,
    /// The enumeration, composed under the answers that stand.
    pub(super) enumeration: lib::Enumeration,
    /// The panel, composed under the answers that stand.
    pub(super) panel: lib::Panel,
    /// The request whose ispans, places and body pieces the count prices.
    ///
    /// It is built with every private row off, every window part a record
    /// names taken by its counterpart and every other kept private: at the
    /// open, and again wherever the panel is composed again on what the
    /// draft holds now — a re-open's windows re-read, a confirm's
    /// re-statement before the send, a landing's keying. `None` where that
    /// build was inert, or where nothing of the selection stands to build.
    base: Option<lib::Request>,
    /// The switches the page last sent (`count`, `confirm`).
    pub(super) switches: Switches,
    /// The answers the page last sent, by window part.
    pub(super) answers: BTreeMap<PartKey, OriginAnswer>,
    /// The originals left out of the offer: each one the board refused by
    /// its lineage at a confirm of this panel (B3-S11 P4).
    left_out: BTreeSet<Address>,
    /// When the panel was put behind another, in unix milliseconds; `None`
    /// while it stands.
    since: Option<u64>,
    /// The base's standing as last typed — at the open, at a re-open, at a
    /// confirm that re-stated it; `None` at the mint form.
    standing: Option<Standing>,
    /// The drafts of the family this publication leaves behind, as the open
    /// read them.
    left_behind: Vec<Address>,
    /// Whether the whole draft was asked for, no selection passed.
    ///
    /// A draft that changed is taken again whole (the module doc, **What was
    /// told**).
    whole: bool,
    /// The name of what was last said of this publication: of its opening, its
    /// newest count or the answer that last told of a change (the `statement`
    /// module).
    statement: String,
    /// The request of this panel's that ended with nobody knowing whether it
    /// landed: the next confirm looks for it before it does anything else.
    unanswered: Option<Box<Unanswered>>,
    /// The publications that the board's rows name the draft in, where this one
    /// would make a new page (the module doc, **Gone out**).
    outings: Option<Outings>,
    /// What is said of the draft where it has gone out, at a panel that would make
    /// a new page.
    gone_out: Option<GoneOut>,
    /// Another draft's publication that put out words of this panel since it was
    /// opened, where one did (the module doc, **Put out meanwhile**).
    put_out: Option<PutOut>,
    /// What is told of the open gaps of a merge that came into the draft, as this
    /// panel's opening found them (the `gaps` module).
    unsettled: Option<Value>,
    /// The merge marker the draft carried when the selection was read.
    ///
    /// It is read before the selection; `None` at an unmarked draft and at
    /// the mint form. A re-open keeps it with the selection it holds; a
    /// confirm that finds the draft's base or marker moved, and a landing
    /// over another marker, key the inputs on the draft as it stands and
    /// replace it (the module doc, **The base** and **The landing**).
    marker: Option<MergeMarker>,
}

impl PanelState {
    fn draft(&self) -> &Address {
        &self.inputs.draft
    }

    /// Returns the name that a call of `call` gives its yes by, where it gives one.
    fn named_for(&self, call: &str) -> Option<&str> {
        (call == "publication.confirm").then_some(self.statement.as_str())
    }

    /// Returns the merge marker the panel is keyed on.
    ///
    /// It is the one the draft carried when the selection was read; `None`
    /// at an unmarked draft and at the mint form.
    pub(super) fn marker(&self) -> Option<&MergeMarker> {
        self.marker.as_ref()
    }

    /// Returns what a look at this panel's draft is asked for: `again` where its
    /// base or its marker moved, `based` where the base did not.
    fn asked(&self, again: bool, based: bool) -> Asked {
        if self.whole { Asked::Whole { again } } else { Asked::Part { based } }
    }

    /// Takes up what a look found: the publisher has been told of it, or is told
    /// with this answer.
    ///
    /// # Errors
    ///
    /// The pricing build's faults.
    fn take_up(&mut self, p: &Publisher<'_>, look: Look) -> Result<(), Fault> {
        self.base = widest_arranged(p, &look.inputs, &look.enumeration, &look.panel)?;
        self.answers = look.enumeration.answers.clone();
        self.inputs = look.inputs;
        self.enumeration = look.enumeration;
        self.panel = look.panel;
        Ok(())
    }

    /// Returns the words of the draft that were not chosen, `None` where the
    /// whole of it was asked for.
    fn not_chosen(&self) -> Option<Vec<DraftStretch>> {
        (!self.whole).then(|| lib::not_chosen(&self.inputs, &self.enumeration))
    }

    /// Returns `other_panel`, the refusal of a call this panel's form refuses.
    ///
    /// A landing meets it where the panel publishes into another document
    /// than the composition's or mints an edition
    /// ([`Publications::stood_for`]), and an open where a member it passes
    /// differs from the panel's ([`Shell::open_panel`]). The detail names the
    /// draft and whichever of `doc` and `mint` the open took, never both:
    /// `publication.open` admits one, and the panel re-opens by that one.
    fn other_panel(&self) -> Refusal {
        let mut detail = json!({"draft": self.draft().to_string()});
        if let Some(doc) = &self.inputs.doc {
            detail["doc"] = json!(doc.to_string());
        }
        if let Some(mint) = &self.inputs.mint {
            detail["mint"] = json!(mint.to_string());
        }
        Refusal::shell(Name::OTHER_PANEL, detail)
    }
}

/// A request that was sent and whose answer was lost.
#[derive(Debug, Clone)]
struct Unanswered {
    /// The statement that the yes to it named, or a count's of the same words since.
    statement: String,
    /// What it was composed over.
    inputs: lib::Inputs,
    request: lib::Request,
    /// The words of the draft that its part left out, where a part was chosen.
    not_chosen: Option<Vec<DraftStretch>>,
    /// The merges that go out with it, whose record is written once it is found.
    merges: Vec<Settled>,
}

/// Another draft's publication that put out words of a panel's draft while the
/// panel stood.
#[derive(Debug, Clone)]
struct PutOut {
    /// The version it made.
    member: Address,
    /// The version, held against what the draft holds.
    version: Beyond,
}

impl PutOut {
    /// Returns the document the version is of.
    fn document(&self) -> String {
        lib::trunk_of(&self.member.to_string()).unwrap_or_else(|| self.member.to_string())
    }

    /// Returns whether a publication would put the words out a second time: of the
    /// whole draft or of a part of it, the draft being as `e` read it.
    ///
    /// A part that was chosen ahead of it is chosen again, and a whole draft goes
    /// out only where it says something that the version does not
    /// ([`Beyond::says_it_all`]). `outings` are what the board's rows say of the
    /// draft where a new page is asked for: a merge that took the draft for its side
    /// stands in the way of none (PUB-1783).
    fn stands_in_the_way(&self, whole: bool, outings: Option<&Outings>, e: &lib::Enumeration) -> bool {
        !outings.is_some_and(|outings| outings.is_side_of(&self.member)) && (!whole || self.version.says_it_all(e))
    }

    /// Returns what is said of it: the version, its document, that it is another
    /// draft's publication, and what the draft holds beyond it.
    fn json(&self, e: &lib::Enumeration) -> Value {
        json!({"member": self.member.to_string(), "doc": self.document(), "own": false, "lacks": stretches_json(&self.version.lacks(e))})
    }
}

/// One (board, principal)'s family: the standing panel and the held ones.
#[derive(Debug, Default)]
struct Family {
    standing: Option<PanelState>,
    held: Vec<PanelState>,
}

impl Family {
    /// Returns the panel of `draft`, standing or held.
    fn of_draft(&self, draft: &Address) -> Option<&PanelState> {
        self.standing.iter().chain(&self.held).find(|s| s.draft() == draft)
    }

    /// Returns the panel whose newest statement is `name`, standing or held.
    fn stated(&mut self, name: &str) -> Option<&mut PanelState> {
        self.standing.iter_mut().chain(&mut self.held).find(|s| s.statement == name)
    }

    /// Makes `state` the standing panel.
    ///
    /// A standing panel of another draft is put behind it, held from now;
    /// a held panel of `state`'s draft is replaced.
    fn stand(&mut self, state: PanelState) {
        self.held.retain(|s| s.draft() != state.draft());
        if let Some(mut standing) = self.standing.take() {
            if standing.draft() != state.draft() {
                standing.since = Some(now_ms());
                self.held.push(standing);
            }
        }
        self.standing = Some(state);
    }
}

/// One draft of one family, which a confirm is at work on.
type UnderWay = ((String, u64), Address);

/// The panels the shell holds, by (board reference, principal).
#[derive(Debug, Default)]
pub(super) struct Publications {
    families: Mutex<BTreeMap<(String, u64), Family>>,
    /// What was said of each publication, and what became of it (the `statement`
    /// module).
    statements: Mutex<Statements>,
    /// The drafts that a confirm of each family is at work on, and what tells a
    /// second one that the first has ended ([`Publications::confirming`]).
    under_way: Mutex<BTreeSet<UnderWay>>,
    ended: Condvar,
    /// What the person was told goes out by a line of their owner's, for each
    /// draft: the line and the place of each value. It outlives the panel, since a
    /// re-statement has the page open the panel again.
    told: Mutex<BTreeMap<(String, u64, Address), BTreeSet<(Address, String)>>>,
}

/// Returns the wall clock in unix milliseconds.
fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

impl Publications {
    /// Notes that each value let pass by `said` is told now of `draft`, and
    /// returns whether one of them was not told before.
    fn tell(&self, key: &(String, u64), draft: &Address, said: &Said) -> bool {
        let mut told = self.told.lock().expect("the lines told' lock");
        let of_draft = told.entry((key.0.clone(), key.1, draft.clone())).or_default();
        said.let_pass.iter().fold(false, |anew, one| of_draft.insert((one.by.clone(), one.place.to_string())) | anew)
    }

    /// Returns the standing panel of `key`'s family, cloned.
    fn standing(&self, key: &(String, u64)) -> Option<PanelState> {
        self.families.lock().expect("the panels' lock").get(key).and_then(|f| f.standing.clone())
    }

    /// Returns the panel of `draft` in `key`'s family — standing or held —
    /// cloned.
    fn of_draft(&self, key: &(String, u64), draft: &Address) -> Option<PanelState> {
        self.families.lock().expect("the panels' lock").get(key)?.of_draft(draft).cloned()
    }

    /// Stands `key`'s panel of `draft` where it publishes into `doc`.
    ///
    /// It is `merge.land`'s read of the panel the page opened over the draft
    /// its composition landed in, `doc` the composition's document: that
    /// panel, standing or held, made the standing one and returned cloned —
    /// a held one re-stood as it was put behind, its switches and answers
    /// kept and its session re-marked `session` — or `None` where the family
    /// holds no panel of the draft. The panel is tested and stood under one
    /// hold of the panels' lock.
    ///
    /// # Errors
    ///
    /// Returns `other_panel` naming `draft` and the panel's `doc` or `mint`
    /// where the family's panel of the draft publishes into another document
    /// than `doc` or mints an edition, every panel of the family left as it
    /// stands.
    pub(super) fn stood_for(&self, key: &(String, u64), draft: &Address, doc: &Address, session: &str) -> Result<Option<PanelState>, Refusal> {
        let mut families = self.families.lock().expect("the panels' lock");
        let Some(family) = families.get_mut(key) else { return Ok(None) };
        let Some(found) = family.of_draft(draft) else { return Ok(None) };
        if found.inputs.doc.as_ref() != Some(doc) {
            return Err(found.other_panel());
        }
        let mut state = found.clone();
        state.session = session.to_string();
        state.since = None;
        family.stand(state.clone());
        Ok(Some(state))
    }

    /// Makes `state` the standing panel of its family.
    ///
    /// A standing panel of another draft is put behind it, held from now;
    /// a held panel of `state`'s draft is replaced.
    pub(super) fn stand(&self, key: (String, u64), state: PanelState) {
        self.families.lock().expect("the panels' lock").entry(key).or_default().stand(state);
    }

    /// Drops the panel of `draft` in `key`'s family, standing or held, its newest
    /// statement noted as published.
    fn published(&self, key: &(String, u64), draft: &Address, ack: &Ack) {
        if let Some(state) = self.of_draft(key, draft) {
            self.statements.lock().expect("the statements' lock").becomes(&state.statement, Fate::Published { member: ack.member.clone(), at: ack.at });
        }
        self.drop_draft(key, draft);
    }

    /// Notes that the answer to `sent`, a request of the publication whose newest
    /// statement is `statement`, was lost: on its panel, and where that was dropped
    /// meanwhile for whoever asks after the statement.
    fn left_unanswered(&self, key: &(String, u64), statement: &str, sent: Unanswered) {
        let since = sent.request.as_of;
        if self.stated(key, statement).is_none() {
            self.statements.lock().expect("the statements' lock").becomes(statement, Fate::Unanswered { since });
        }
        self.update(key, statement, |s| s.unanswered = Some(Box::new(sent)));
    }

    /// Drops the panel of `draft` in `key`'s family, standing or held.
    pub(super) fn drop_draft(&self, key: &(String, u64), draft: &Address) {
        let mut families = self.families.lock().expect("the panels' lock");
        if let Some(family) = families.get_mut(key) {
            if family.standing.as_ref().is_some_and(|s| s.draft() == draft) {
                family.standing = None;
            }
            family.held.retain(|s| s.draft() != draft);
        }
    }

    /// Runs `f` over the panel of `key`'s family whose newest statement is
    /// `statement`, standing or held.
    ///
    /// What a call found is written onto the publication that it was made for and
    /// onto no other: another one may stand by the time that it ends, and this one
    /// may have been opened anew.
    fn update(&self, key: &(String, u64), statement: &str, f: impl FnOnce(&mut PanelState)) {
        if let Some(state) = self.families.lock().expect("the panels' lock").get_mut(key).and_then(|f| f.stated(statement)) {
            f(state);
        }
    }

    /// Returns the panel of `key`'s family whose newest statement is `statement`,
    /// standing or held, cloned.
    fn stated(&self, key: &(String, u64), statement: &str) -> Option<PanelState> {
        self.families.lock().expect("the panels' lock").get_mut(key).and_then(|f| f.stated(statement)).cloned()
    }

    /// Makes a statement of `draft`'s publication, behind the one named `before`.
    fn state(&self, key: &(String, u64), draft: &Address, run: &str, before: Option<&str>) -> String {
        self.statements.lock().expect("the statements' lock").make(key, draft, run, before)
    }

    /// Makes the next statement of `state`'s publication, which says something else
    /// than its newest did. Where a request went out for that one and nobody knows
    /// whether it landed, that is still to be told under its name.
    fn state_anew(&self, key: &(String, u64), state: &PanelState, run: &str) -> String {
        let sent = state.unanswered.as_ref().filter(|sent| sent.statement == state.statement);
        if let Some(sent) = sent {
            self.statements.lock().expect("the statements' lock").becomes(&state.statement, Fate::Unanswered { since: sent.request.as_of });
        }
        self.state(key, state.draft(), run, sent.is_none().then_some(&state.statement))
    }

    /// Returns the position that the request of `draft`'s publication was composed at
    /// whose answer was lost, where it was one for what the newest statement says.
    fn under_way_at(&self, key: &(String, u64), draft: &Address) -> Option<u64> {
        let state = self.of_draft(key, draft)?;
        state.unanswered.as_ref().filter(|sent| sent.statement == state.statement).map(|sent| sent.request.as_of)
    }

    /// Returns whether a request of any publication of `key`'s family lost its answer,
    /// so that it may still land.
    fn unanswered(&self, key: &(String, u64)) -> bool {
        self.families.lock().expect("the panels' lock").get(key).is_some_and(|f| f.standing.iter().chain(&f.held).any(|s| s.unanswered.is_some()))
    }

    /// Returns the draft that the statement `name` of `key`'s family is of: one that a
    /// publication has for its newest, or one that is remembered.
    fn draft_named(&self, key: &(String, u64), name: &str) -> Option<Address> {
        let newest = self.stated(key, name).map(|state| state.draft().clone());
        newest.or_else(|| self.statements.lock().expect("the statements' lock").of(key, name).map(|stated| stated.draft))
    }

    /// Notes what became of the statement of a panel that is dropped: given up, or
    /// left with nobody knowing whether its request landed.
    fn dropped(&self, state: &PanelState) {
        let sent = state.unanswered.as_ref().filter(|sent| sent.statement == state.statement);
        let fate = sent.map_or(Fate::GivenUp, |sent| Fate::Unanswered { since: sent.request.as_of });
        self.statements.lock().expect("the statements' lock").becomes(&state.statement, fate);
    }

    /// Waits until no other call confirms the publication of `draft`, and keeps the
    /// next one waiting until what is answered is dropped: of two at one moment the
    /// second then sees what the first one did.
    fn confirming(&self, key: &(String, u64), draft: &Address) -> Confirming<'_> {
        let this = (key.clone(), draft.clone());
        let mut under_way = self.under_way.lock().expect("the confirms' lock");
        while under_way.contains(&this) {
            under_way = self.ended.wait(under_way).expect("the confirms' lock");
        }
        under_way.insert(this.clone());
        Confirming { publications: self, this }
    }

    /// Takes the standing panel of `key`'s family out, where one stands.
    fn take_standing(&self, key: &(String, u64)) -> Option<PanelState> {
        self.families.lock().expect("the panels' lock").get_mut(key).and_then(|f| f.standing.take())
    }

    /// Drops every panel that stood under `session_reference`, saying `ended`
    /// for each (§4b.2): the session died with the panel standing or held.
    pub(super) fn ended(&self, bus: &EventBus, session_reference: &str) {
        self.drop_under(bus, |session| session == session_reference);
    }

    /// Drops every panel whose session `gone` names, saying `ended` for each.
    fn drop_under(&self, bus: &EventBus, gone: impl Fn(&str) -> bool) {
        let dropped: Vec<PanelState> = {
            let mut families = self.families.lock().expect("the panels' lock");
            let mut dropped = Vec::new();
            for family in families.values_mut() {
                if family.standing.as_ref().is_some_and(|s| gone(&s.session)) {
                    dropped.extend(family.standing.take());
                }
                let (dead, kept): (Vec<PanelState>, Vec<PanelState>) = std::mem::take(&mut family.held).into_iter().partition(|s| gone(&s.session));
                family.held = kept;
                dropped.extend(dead);
            }
            dropped
        };
        for state in dropped {
            self.dropped(&state);
            bus.emit(EventName::Publication, json!({"board": state.board, "session": state.session, "draft": state.draft().to_string(), "state": "ended"}));
        }
    }
}

/// A confirm at work on one draft, until it is dropped
/// ([`Publications::confirming`]).
struct Confirming<'a> {
    publications: &'a Publications,
    this: UnderWay,
}

impl Drop for Confirming<'_> {
    fn drop(&mut self) {
        if let Ok(mut under_way) = self.publications.under_way.lock() {
            under_way.remove(&self.this);
        }
        self.publications.ended.notify_all();
    }
}

/// The signer and the account a session publishes as: the publisher's hand
/// — and the merger's, which the `merge` family lends it to.
pub(super) struct Signed {
    pub(super) signer: Box<dyn Signer>,
    pub(super) account: String,
    /// The secrets the store holds, which nothing the session publishes
    /// carries. It is read at the first act judged, and dropped with the call.
    pub(super) own: OwnSecrets,
}

impl Signed {
    pub(super) fn publisher<'a>(&'a self, session: &'a SessionEntry) -> Publisher<'a> {
        Publisher::new(&session.board, &session.token, &self.account, &*self.signer, &self.own)
    }

    /// Returns the merger who acts under `token`.
    pub(super) fn merger<'a>(&'a self, token: &'a Token) -> Merger<'a> {
        Merger::new(token, &self.account, &*self.signer, &self.own)
    }
}

/// Returns a call argument as an address in its one spelling, where it is one.
pub(super) fn address_arg(v: &Value) -> Option<Address> {
    v.as_str().filter(|text| is_address_text(text)).and_then(bounded_address)
}

/// Returns a call argument as a list of addresses, where it is one.
fn addresses_arg(v: &Value) -> Option<Vec<Address>> {
    v.as_array()?.iter().map(address_arg).collect()
}

/// Returns a call argument as the selection's ispans, where it is one.
///
/// Each is `{origin, i_start, width}`, the width at least one.
fn ispans_arg(v: &Value) -> Option<Vec<lib::Ispan>> {
    v.as_array()?
        .iter()
        .map(|r| {
            let origin = address_arg(&r["origin"])?;
            let i_start = r["i_start"].as_u64()?;
            let width = r["width"].as_u64().filter(|w| *w > 0)?;
            Some(lib::Ispan::new(origin, i_start, width))
        })
        .collect()
}

/// Returns `text` cut to its first `n` bytes at a character boundary, with a
/// mark where it was cut: a board's answer in a refusal's detail.
pub(super) fn clipped(text: &str, n: usize) -> String {
    if text.len() <= n {
        return text.to_string();
    }
    let mut end = n;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

/// Returns the content extent a `span_set` answer names.
fn extent_of(v: &Value) -> Option<u64> {
    if v["resp"].as_str() != Some("span_set") {
        return None;
    }
    v["set"].as_array()?.iter().map(|s| s["width"].as_str()?.rsplit('.').next()?.parse::<u64>().ok()).sum()
}

impl Shell {
    /// Returns the hand a session publishes with, at the family's door.
    ///
    /// Every row of the publication and merge families and the restore
    /// takes it before any read or frame, so each meets the shell's one
    /// write door (`Shell::write_door`) with `write`, the row's write as the
    /// door reads it — the call its refusal names, the wire op the standing
    /// hold judges it by, the drafts it sets whole.
    ///
    /// # Errors
    ///
    /// In this order: the write door's, naming the call —
    /// `write_in_bare_session` where the session holds no key, the keyless
    /// session reading alone and a publication being a write; then
    /// `another_window` where another shell holds the held store of the
    /// session's board (§3c.3); then `stopped`, `poisoned` or `halted` where
    /// a hold stands at the board and the row's write is of a kind the hold
    /// never holds, naming that op; then `held_lines` naming the draft and
    /// the count where a draft the row writes whole holds lines of the
    /// principal's the board has not kept (§3c.4) — then
    /// [`Shell::signed_within_call`]'s.
    pub(super) fn signed(&self, session: &SessionEntry, write: Write<'_>) -> Result<Signed, Refusal> {
        self.write_door(Writer::Session(session), &write)?;
        self.signed_within_call(session, write.call_name())
    }

    /// Returns the hand of a session a call stands under past its door.
    ///
    /// It is the session the door admitted ([`Shell::signed`]), or the
    /// restart arm's re-open of it: a write that met the door is followed to
    /// its end — its landed test, its record — and not refused at it again.
    /// A read that asks no door takes it too, `publication.standing`, whose
    /// library reads stand on the publisher's hand.
    ///
    /// # Errors
    ///
    /// Returns `write_in_bare_session` naming `call` where the session holds
    /// no key; `store_unreadable` where its key file cannot be read; and
    /// `no_account` where the board answered the session no account.
    pub(super) fn signed_within_call(&self, session: &SessionEntry, call: &str) -> Result<Signed, Refusal> {
        let Some(fingerprint) = session.key() else {
            return Err(Refusal::shell(Name::WRITE_IN_BARE_SESSION, json!({"call": call})));
        };
        let signer = sessions::signer(&self.store, &self.store.key_path(fingerprint))?;
        let account = session.facts.account.clone().ok_or_else(|| Refusal::shell(Name::NO_ACCOUNT, json!({})))?;
        Ok(Signed { signer, account, own: self.store.own_secrets() })
    }

    /// Returns a session's family key, what dead sessions left dropped first.
    ///
    /// The key is the session's board and its principal. A session's end
    /// takes it out of the table and then says `session-died`, and the bus's
    /// watcher drops what stood under it once every subscriber has that event:
    /// a call under the session re-opened in its place can come first. So each
    /// panel and each composition whose session has left the table is dropped
    /// here, as the watcher drops it, `ended` said for a panel by whichever of
    /// the two comes first and never by both. No call confirms, counts, lands
    /// or takes back what a dead session left (§4b.1's one session rule).
    pub(super) fn family_key(&self, session: &SessionEntry) -> (String, u64) {
        let gone = |reference: &str| self.sessions.get(reference).is_none();
        self.publications.drop_under(&self.bus, gone);
        self.merges.drop_under(gone);
        (session.board_reference.clone(), session.facts.principal)
    }

    /// Makes one read under the session for the family's own reads.
    ///
    /// # Errors
    ///
    /// Returns the board's refusal or `unreachable`, and `session_died`
    /// where the read met the death signal, the session ended.
    pub(super) fn family_read(&self, session: &SessionEntry, frame: &Value) -> Result<Value, Refusal> {
        match session.board.op(Some(&session.token), frame)? {
            Answer::Closed => Err(self.died(session)),
            Answer::Document(v) => Ok(v),
        }
    }

    /// Reads `doc_metadata(doc)` under the session — a list of the one
    /// document — answering its entry, the document's metadata.
    ///
    /// # Errors
    ///
    /// Returns `unreadable` and `no_such_document` naming `doc` for the
    /// board's `withheld` and `doc_not_registered` — the entry's refusal in
    /// its place, or the whole answer's — its other verdicts verbatim,
    /// `unreachable`, and `session_died` where the read met the death
    /// signal. An answer that is no list of one is handed back whole, for
    /// the caller's shape check to face.
    pub(super) fn metadata_read(&self, session: &SessionEntry, doc: &Address) -> Result<Value, Refusal> {
        let text = doc.to_string();
        let v = self.family_read(session, &frames::doc_metadata(&[&text]))?;
        match Rejection::of_one(&v) {
            Some(r) => Err(match r.key() {
                "withheld" => Refusal::shell(Name::UNREADABLE, json!({"doc": text})),
                "doc_not_registered" => Refusal::shell(Name::NO_SUCH_DOCUMENT, json!({"doc": text})),
                _ => Refusal::from(r.refused_one(&v)),
            }),
            None => Ok(sole_entry(&v).cloned().unwrap_or(v)),
        }
    }

    /// Returns whether `head`, a trunk member of `doc`, is the trunk's head
    /// as the board stands: the member after it read and not registered.
    ///
    /// It is the one DIRECT comparison the claim rides on (the module doc,
    /// **The claim**): one `doc_metadata` of the next trunk member, never a
    /// standing typed off a base. A head that is no trunk member of `doc`
    /// stands as no head.
    ///
    /// # Errors
    ///
    /// The probe's: `unreadable` naming the member, the board's other
    /// verdicts verbatim, `unreachable`, `session_died`.
    pub(super) fn head_stands(&self, session: &SessionEntry, doc: &Address, head: &Address) -> Result<bool, Refusal> {
        if !is_trunk_member(doc, head) {
            return Ok(false);
        }
        let Some(next) = next_trunk_member(head) else { return Ok(false) };
        match self.metadata_read(session, &next) {
            Ok(_) => Ok(false),
            Err(Refusal::Shell { name, .. }) if name == Name::NO_SUCH_DOCUMENT => Ok(true),
            Err(e) => Err(e),
        }
    }

    /// Returns the merge marker a draft carries, off one `doc_metadata`.
    ///
    /// # Errors
    ///
    /// The draft's `doc_metadata` read's (`metadata_read`), `shape` where
    /// its answer is no `doc_metadata` answer.
    pub(super) fn draft_marker(&self, session: &SessionEntry, draft: &Address) -> Result<Option<MergeMarker>, Refusal> {
        let v = self.metadata_read(session, draft)?;
        self.merges.sources.note(&session.board_reference, draft, &v);
        merge_marker(&v).ok_or_else(|| Refusal::shell(Name::SHAPE, json!({"op": "doc_metadata", "body": clipped(&v.to_string(), 200)})))
    }

    /// Returns the supersession claim a draft's publication carries: the
    /// published daughters `marker` — the draft's merge marker — names,
    /// where its head is the trunk's head as read now (the module doc,
    /// **The claim**).
    ///
    /// Empty at an unmarked draft, at a marked draft whose head the trunk
    /// has moved past, and at a draft-side or a fork's merge, whose marker
    /// names no daughter; a side that is no member of `doc`'s chain under a
    /// trunk member — a private draft, a fork — is never claimed.
    ///
    /// # Errors
    ///
    /// The head probe's (`head_stands`).
    fn marker_claim(&self, session: &SessionEntry, doc: &Address, marker: Option<&MergeMarker>) -> Result<Vec<Address>, Refusal> {
        let Some(marker) = marker else { return Ok(Vec::new()) };
        let Some(head) = bounded_address(&marker.head) else { return Ok(Vec::new()) };
        if !self.head_stands(session, doc, &head)? {
            return Ok(Vec::new());
        }
        Ok(marker.sides.iter().filter_map(|s| bounded_address(s)).filter(|s| is_daughter(doc, s)).collect())
    }

    /// Maps a composition's fault to the shell's refusal, the death ending
    /// the session.
    pub(super) fn fault(&self, session: &SessionEntry, call: &str, fault: Fault) -> Refusal {
        match fault {
            Fault::Unreadable(doc) => Refusal::shell(Name::UNREADABLE, json!({"doc": doc.to_string()})),
            Fault::NoSuchDocument(doc) => Refusal::shell(Name::NO_SUCH_DOCUMENT, json!({"doc": doc.to_string()})),
            Fault::SessionEnded => self.died(session),
            Fault::Busy => Refusal::shell(Name::BUSY, json!({"call": call, "reissues": lib::SCAN_BUSY_REISSUES})),
            Fault::SelectionNotArranged { index } => Refusal::shell(Name::SELECTION_NOT_ARRANGED, json!({"index": index})),
            Fault::OnlyMergeRecords { draft } => Refusal::shell(Name::ONLY_MERGE_RECORDS, json!({"draft": draft.to_string()})),
            Fault::TreeRecord { draft, tree } => Refusal::shell(Name::TREE_RECORD, json!({"draft": draft.to_string(), "tree": tree.map(|tree| tree.to_string())})),
            Fault::FileOfAProject { ref document, ref project, ref follows } => Refusal::shell(Name::PROJECT_FILE, json!({"doc": document.to_string(), "project": project.to_string(), "follows": follows, "why": fault.to_string()})),
            Fault::OfAChange(kept) => of_a_change(&kept, kept.to_string()),
            Fault::ChangeNotKnown { ref document, .. } => Refusal::shell(Name::CHANGE_NOT_KNOWN, json!({"doc": document.to_string(), "why": fault.to_string()})),
            Fault::Shape { op, body } => Refusal::shell(Name::SHAPE, json!({"op": op, "body": body})),
            Fault::Halt(h) => Refusal::from(h),
            // A request that is not the one judged is the library's own fault.
            Fault::Unanswered(unanswered) => Refusal::from(Halt::face("the publication was not sent", unanswered.to_string(), "this is a fault in this client; nothing was published")),
        }
    }

    /// Returns `draft`'s base in `doc`'s chain with its extent, read off the
    /// board, and its standing against the chain's head (**The base**).
    ///
    /// Every standing is carried, none refused: `superseded_first` — the
    /// bare document as the base, its first member standing — lands the shot
    /// beside that member as its daughter, as `behind` lands it beside its
    /// base.
    ///
    /// # Errors
    ///
    /// In this order: the base's reads' faults, as `fault` maps them for
    /// `call`; `base_unrecorded` naming the draft, `doc` and the `reason`
    /// where the board records no base for the draft in `doc`'s chain; the
    /// standing's probe's faults.
    fn typed_base(&self, session: &SessionEntry, p: &Publisher<'_>, call: &str, doc: &Address, draft: &Address) -> Result<((Address, u64), Standing), Refusal> {
        let fault = |f: Fault| self.fault(session, call, f);
        let (base, copied) = match lib::draft_base(p, doc, draft).map_err(fault)? {
            lib::base::Base::Recorded { base, copied } => (base, copied),
            lib::base::Base::Unrecorded(why) => return Err(Refusal::shell(Name::BASE_UNRECORDED, json!({"draft": draft.to_string(), "doc": doc.to_string(), "reason": unrecorded_json(why)}))),
        };
        let standing = lib::standing(p, doc, &base).map_err(fault)?;
        Ok(((base, copied), standing))
    }

    /// Returns [`Shell::typed_base`]'s for a publication that is opened. A draft of a
    /// change's is told as that, and so is a `doc` on which a change was handed in, and
    /// neither as a draft with no base, which would send its maker to stage it anew.
    ///
    /// # Errors
    ///
    /// [`Shell::typed_base`]'s; in the place of `base_unrecorded` `of_a_change` where the
    /// draft or `doc` is one of a change's, and `change_not_known` where that was not read.
    fn typed_base_to_publish(&self, session: &SessionEntry, p: &Publisher<'_>, call: &str, doc: &Address, draft: &Address) -> Result<((Address, u64), Standing), Refusal> {
        self.typed_base(session, p, call, doc, draft).map_err(|refusal| match &refusal {
            Refusal::Shell { name, .. } if *name == Name::BASE_UNRECORDED => lib::no_draft_of_a_change(p, draft, doc).map_or_else(|fault| self.fault(session, call, fault), |()| refusal),
            _ => refusal,
        })
    }

    /// Returns the draft's base and its standing read again for a panel that
    /// stands, the `publication` event saying `refused` for a base the board
    /// no longer records.
    ///
    /// # Errors
    ///
    /// [`Shell::typed_base`]'s.
    fn typed_base_again(&self, session: &SessionEntry, p: &Publisher<'_>, call: &str, doc: &Address, draft: &Address) -> Result<((Address, u64), Standing), Refusal> {
        self.typed_base(session, p, call, doc, draft).inspect_err(|refusal| {
            if matches!(refusal, Refusal::Shell { name, .. } if *name == Name::BASE_UNRECORDED) {
                self.publication_event(session, draft, "refused", json!({"arm": refusal.name()}));
            }
        })
    }

    /// Returns `state`'s inputs keyed on the draft as it stands.
    ///
    /// `base` is the draft's recorded base and `marker` its merge marker,
    /// each read again. A confirm comes here where `base` or `marker` differs
    /// from the panel's (the module doc, **The base**), a landing where
    /// `marker` does (**The landing**). The claim is composed again off the
    /// marker, the head probed as the open probes it. The selection is the
    /// panel's: the look that follows takes a whole draft again by its own read
    /// ([`lib::look_again`]).
    ///
    /// # Errors
    ///
    /// The head probe's (`marker_claim`).
    fn inputs_keyed(&self, session: &SessionEntry, state: &PanelState, trunk: &Address, base: (Address, u64), marker: Option<&MergeMarker>) -> Result<lib::Inputs, Refusal> {
        let mut inputs = state.inputs.clone();
        inputs.base = Some(base);
        inputs.supersede = self.marker_claim(session, trunk, marker)?;
        inputs.merge_landing = inputs.merge_landing || marker.is_some();
        Ok(inputs)
    }

    /// Returns the draft's whole arrangement as ispans: what a landing reads
    /// its gaps off.
    ///
    /// The image is read whole, in pages where the draft holds more ispans
    /// than one answer carries, as one state (`whole_image_read`): the ispans
    /// are the board's, no page having cut one, and none is joined here.
    ///
    /// # Errors
    ///
    /// Returns `unreadable`, `no_such_document`, the board's refusals,
    /// `unreachable`, `session_died`, and `shape` for an answer the shell
    /// cannot read.
    pub(super) fn whole_draft(&self, session: &SessionEntry, draft: &Address) -> Result<Vec<lib::Ispan>, Refusal> {
        let text = draft.to_string();
        let refused = |r: &Rejection, v: &Value| -> Refusal {
            match r.key() {
                "withheld" => Refusal::shell(Name::UNREADABLE, json!({"doc": text})),
                "doc_not_registered" => Refusal::shell(Name::NO_SUCH_DOCUMENT, json!({"doc": text})),
                _ => Refusal::from(r.refused(v)),
            }
        };
        let set = self.family_read(session, &frames::span_set(&text))?;
        if let Some(r) = Rejection::of(&set) {
            return Err(refused(&r, &set));
        }
        let extent = extent_of(&set).ok_or_else(|| Refusal::shell(Name::SHAPE, json!({"op": "retrieve_doc_v_span_set", "body": clipped(&set.to_string(), 200)})))?;
        let mut ispans: Vec<lib::Ispan> = Vec::new();
        if extent == 0 {
            return Ok(ispans);
        }
        let v = match whole_image_read(&session.board, Some(&session.token), &frames::image(&text, 1, extent))? {
            Answer::Closed => return Err(self.died(session)),
            Answer::Document(v) => v,
        };
        if let Some(r) = Rejection::of(&v) {
            return Err(refused(&r, &v));
        }
        let shape = || Refusal::shell(Name::SHAPE, json!({"op": "image", "body": clipped(&v.to_string(), 200)}));
        for ispan in v["ispans"].as_array().ok_or_else(shape)? {
            let i_start = ispan["i_start"].as_str().ok_or_else(shape)?;
            let w: u64 = ispan["width"].as_str().and_then(|w| w.parse().ok()).ok_or_else(shape)?;
            let (_, first) = i_start.rsplit_once('.').ok_or_else(shape)?;
            let first: u64 = first.parse().map_err(|_| shape())?;
            let origin = skep_client::address::document_of(i_start).and_then(|d| bounded_address(&d)).ok_or_else(shape)?;
            ispans.push(lib::Ispan::new(origin, first, w));
        }
        Ok(ispans)
    }

    /// Returns the shell's own lists off the document index.
    ///
    /// They are the person's drafts and their published documents, in the
    /// listing's order, each of the account `signed` publishes as exactly:
    /// the account the publisher's owned-home test compares (`account_of`;
    /// wire.md §Identity's ownership, the link-sets design §5.1). A
    /// sub-account's documents are never the person's own — the claim's
    /// agent space's, an agent's, any account's delegated beneath theirs —
    /// though the index lists them: the published ones as it lists every
    /// account's, the drafts since the person reads them by subtree
    /// (PUB-1.32).
    ///
    /// # Errors
    ///
    /// Returns `feed_stopped` once the board's feed thread has stopped.
    pub(super) fn own_lists(&self, session: &Arc<SessionEntry>, signed: &Signed) -> Result<(Vec<Address>, Vec<Address>), Refusal> {
        let listing = self.feed(&session.board_reference).places(Searcher::Session(Arc::clone(session)), None)?;
        let (mut drafts, mut published) = (Vec::new(), Vec::new());
        for doc in listing["docs"].as_array().into_iter().flatten() {
            let Some(addr) = doc["doc"].as_str().and_then(bounded_address) else { continue };
            if account_of(&addr.to_string()).as_deref() != Some(signed.account.as_str()) {
                continue;
            }
            match doc["kind"].as_str() {
                Some("draft") => drafts.push(addr),
                Some("edition") => published.push(addr),
                _ => {}
            }
        }
        Ok((drafts, published))
    }

    /// Emits the `publication` event (§4b.2) for `draft` under `session`.
    fn publication_event(&self, session: &SessionEntry, draft: &Address, state: &str, extra: Value) {
        let mut data = json!({"board": session.board_reference, "session": session.reference, "draft": draft.to_string(), "state": state});
        if let Value::Object(members) = extra {
            for (k, v) in members {
                data[k] = v;
            }
        }
        self.bus.emit(EventName::Publication, data);
    }

    /// Answers `publication.open(session, {draft, also?, doc?, mint?, claim?,
    /// selection?, notes?, readable_drafts?, published?})` with the panel.
    ///
    /// The panel is `{statement, draft, rows, formatting, read_with, count, price,
    /// windows, parts, inherited, merge_records, edition_links, p3_stands, standing?,
    /// head?, left_behind, hold?, restated?, not_chosen?, already_published?}`
    /// (the module doc): a held or standing panel of the draft re-opened as it
    /// stands where the selection is none or the same and every other member
    /// passed is the panel's, one left out read as the panel's (**The
    /// panels**), its base's standing typed again and the draft and its windows
    /// re-read, what changed told (**What was told**; the base and the family
    /// left behind as it held them); else the draft's base read off the board
    /// and its standing
    /// typed (**The base**), the family it leaves behind read (**The family
    /// left behind**) and the composition's first steps run afresh over the
    /// session's board, the shell's own lists where the page passes none,
    /// the family's other drafts `also` names re-minted beside the rendering
    /// draft (**The family**). `standing` is absent at the mint form, and
    /// `left_behind` empty there.
    ///
    /// # Errors
    ///
    /// In this order:
    ///
    /// 1. `malformed_args` naming an optional member present in another
    ///    form — `doc`, `mint`, `claim`, `selection`, `notes`,
    ///    `readable_drafts`, `published`, then `also` for a list that is no
    ///    list of addresses — then naming `draft`, then `also` for a repeated
    ///    entry or the `draft` among them, then `doc or mint` where neither is
    ///    given and `mint` where both are;
    /// 2. `malformed_args` naming `session`, then `session_ended`;
    ///    `write_in_bare_session`, then `another_window`, naming the call;
    ///    `store_unreadable`, `no_account`;
    /// 3. a held or standing panel re-opened: `other_panel` naming the draft
    ///    and the panel's `doc` or `mint` where a member passed differs from
    ///    the panel's, nothing read and every panel as it stood; then at the
    ///    document form its base read and its standing typed again, refused
    ///    as at step 4; then its windows read's faults, as the reads' below;
    /// 4. at the document form, the base read's: `no_such_document` or
    ///    `unreadable` naming `doc` or the draft, `busy`, `session_died`,
    ///    `shape`, the board's own verdicts verbatim, `unreachable` — then
    ///    `base_unrecorded` naming the draft, `doc` and the `reason` where
    ///    the board records no base for the draft in `doc`'s chain, or in its
    ///    place `of_a_change` where the draft is one of a change's that is not
    ///    handed in; then the
    ///    standing's probe's, as the base read's — the standing itself is
    ///    told, whichever it is, a draft begun from the bare document whose
    ///    first member now stands told `superseded_first` and landing beside
    ///    that member as its daughter;
    /// 5. `feed_stopped` where the shell's own lists are owed — the page
    ///    passing no `readable_drafts` or no `published`, or the standing
    ///    `at_head` or `first` — and the board's feed thread has stopped;
    /// 6. the reads' — the draft's arrangement where no selection is passed,
    ///    the family left behind, the enumeration, the panel: `unreadable`,
    ///    `no_such_document`, `busy`, `selection_not_arranged`,
    ///    `only_merge_records` naming the draft where every position of the
    ///    selection holds a merge record, `tree_record` naming the draft and
    ///    the tree where the draft is a file tree's record, `project_file`
    ///    naming `doc` and the project where that is a file of a published
    ///    project of the same account, `of_a_change` where a draft named, or
    ///    the document that a passage was written in, belongs to a change that
    ///    is not handed in, `change_not_known` where that was not read, `shape`, the board's own verdicts
    ///    verbatim, `unreachable`, and `session_died` where a read met the
    ///    death signal; and at the mint form, ahead of the enumeration's,
    ///    `gone_out_unknown` where it cannot be told whether the draft went out, and
    ///    `already_published` in the place of `selection_not_arranged` where it did
    ///    and nothing chosen stands in it (the module doc, **Gone out**).
    pub(super) fn publication_open(&self, args: &Value) -> Result<Value, Refusal> {
        // The row's own members first, each refused in another form before
        // the session is looked up — the order every row keeps.
        let doc = optional(args, "doc", address_arg)?;
        let mint = optional(args, "mint", address_arg)?;
        let claim = optional(args, "claim", Value::as_bool)?;
        let selection = optional(args, "selection", ispans_arg)?;
        let notes = optional(args, "notes", addresses_arg)?;
        let readable_drafts = optional(args, "readable_drafts", addresses_arg)?;
        let published = optional(args, "published", addresses_arg)?;
        let also = optional(args, "also", addresses_arg)?;
        let draft = address_arg(&args["draft"]).ok_or_else(|| Refusal::malformed("draft"))?;
        admit_also(&draft, also.as_deref().unwrap_or_default())?;
        match (&doc, &mint) {
            (None, None) => return Err(Refusal::malformed("doc or mint")),
            (Some(_), Some(_)) => return Err(Refusal::malformed("mint")),
            _ => {}
        }
        let session = self.session(&args["session"])?;
        let signed = self.signed(&session, Write::unjudged("publication.open"))?;
        let key = self.family_key(&session);
        let _alone = self.publications.confirming(&key, &draft);
        let (mut state, reopened) = self.open_panel(&session, &signed, OpenArgs { draft, also, doc, mint, claim, selection, notes, readable_drafts, published, merge_landing: false })?;
        let price = panel_price(&signed.publisher(&session), &state).map_err(|f| self.fault(&session, "publication.open", f))?;
        state.unsettled = None;
        let mut answer = panel_json(&state, &price, reopened);
        // A draft that has gone out is told that instead, also where nobody can say whether
        // a merge came into it: nothing of it goes out as asked.
        if answer["already_published"].is_null() {
            self.look_for_gaps(&session, &signed, &key, &mut state)?;
            if let Some(unsettled) = &state.unsettled {
                answer["unsettled"] = unsettled.clone();
            }
        }
        self.publications.stand(key, state);
        Ok(answer)
    }

    /// Answers `publication.price` with `{price, read_budget, entry_budget,
    /// byte_budget, unit_budget, position_budget}`: what the board prices a
    /// publication at, and the budgets it holds it to, with no panel stood.
    ///
    /// The call has two forms, told apart by `ispans`, the list a
    /// publication's own frame carries and a panel's members never do.
    ///
    /// THE PANEL FORM is `publication.price(session, {draft, also?, doc?,
    /// mint?, claim?, selection?, notes?, readable_drafts?, published?,
    /// switches?, answers?})`: `publication.open`'s members, and
    /// `publication.count`'s. The panel is composed afresh for the members
    /// passed, as an open with no panel of the draft composes it
    /// ([`Shell::composed_afresh`], the family left behind unread), keyed by
    /// `switches` and `answers` as a count keys the standing panel, and
    /// priced as the count prices it (`panel_price`): the widest request the
    /// defaults make, its switched lists taken again, asked of the board in
    /// ONE read. So the price is the one `publication.open` answers for the
    /// same members, and `publication.count`'s under the same switches and
    /// answers.
    ///
    /// THE FRAME FORM is `publication.price(session, {ispans, …})`: every
    /// member but `session` is a member of a publication's own frame, by its
    /// wire name (wire.md §Arrangement, `publish_cost`) — the document or the
    /// mint form's target, the shot, its places, its deposits — and the
    /// frame is priced as it is given by one `publish_cost` read
    /// ([`Shell::frame_price`]). Nothing is composed, no draft need stand,
    /// and the board judges the frame's form. A new document's frame — the
    /// mint form naming no `draft`, held before the draft its publication
    /// is made through exists — answers the `bytes`, and every figure but
    /// `body`, that the publication is priced at once that draft is minted
    /// and named: the board prices the draft where the account's chain
    /// hands out its next document and the edition after it. `body` alone
    /// is the form's own: a frame's is the frame's bytes as written, the
    /// price read's request body, where a draft's is the signed body
    /// composed of it (`Shape::of_frame`).
    ///
    /// In both, `price` is the object a panel's `price` is, and the five
    /// budgets are the board's own, as its `publish_cost` answered them —
    /// each `null` where the board was not asked: a request past a cap a
    /// frame must be inside to parse, or a panel whose request is inert.
    /// The call writes nothing, stands no panel, and reads no panel: a
    /// standing or a held panel of the session's stays exactly as it was,
    /// its draft's among them. It asks the door a read does, as
    /// `publication.standing` asks it: it holds nothing the write door
    /// judges — no line, no panel a confirm follows — so a second window,
    /// which reads alone, prices too.
    ///
    /// # Errors
    ///
    /// At the panel form, in this order: steps 1 of
    /// [`Shell::publication_open`]'s, then the form of `switches` and
    /// `answers` (`confirmed_form`); `malformed_args` naming `session`, then
    /// `session_died` or `session_ended`; [`Shell::signed_within_call`]'s;
    /// steps 4 to 6 of the open's, naming this call; `switches` and
    /// `answers` against the panel composed (`confirmed_args`); then the
    /// price read's fault, as the open maps a read's. At the frame form:
    /// `malformed_args` naming `session`, then `session_died` or
    /// `session_ended`; [`Shell::signed_within_call`]'s; then
    /// [`Shell::frame_price`]'s.
    pub(super) fn publication_price(&self, args: &Value) -> Result<Value, Refusal> {
        const CALL: &str = "publication.price";
        if !args["ispans"].is_null() {
            let session = self.session(&args["session"])?;
            self.signed_within_call(&session, CALL)?;
            return Ok(priced_json(&self.frame_price(&session, CALL, args)?));
        }
        let doc = optional(args, "doc", address_arg)?;
        let mint = optional(args, "mint", address_arg)?;
        let claim = optional(args, "claim", Value::as_bool)?;
        let selection = optional(args, "selection", ispans_arg)?;
        let notes = optional(args, "notes", addresses_arg)?;
        let readable_drafts = optional(args, "readable_drafts", addresses_arg)?;
        let published = optional(args, "published", addresses_arg)?;
        let also = optional(args, "also", addresses_arg)?;
        let draft = address_arg(&args["draft"]).ok_or_else(|| Refusal::malformed("draft"))?;
        admit_also(&draft, also.as_deref().unwrap_or_default())?;
        match (&doc, &mint) {
            (None, None) => return Err(Refusal::malformed("doc or mint")),
            (Some(_), Some(_)) => return Err(Refusal::malformed("mint")),
            _ => {}
        }
        let (on, destinations, raw_answers) = Self::confirmed_form(args)?;
        let session = self.session(&args["session"])?;
        let signed = self.signed_within_call(&session, CALL)?;
        let mut state = self.composed_afresh(&session, &signed, OpenArgs { draft, also, doc, mint, claim, selection, notes, readable_drafts, published, merge_landing: false }, CALL, false)?;
        let (switches, answers) = Self::confirmed_args(&state, on, &destinations, &raw_answers)?;
        state.switches = switches;
        state.answers = answers;
        state.enumeration = state.enumeration.composed(&state.inputs, &state.answers, &state.left_out);
        state.panel = state.panel.composed(&state.inputs, &state.enumeration);
        let price = panel_price(&signed.publisher(&session), &state).map_err(|f| self.fault(&session, CALL, f))?;
        Ok(priced_json(&price))
    }

    /// Reads whether a merge with an open gap came into `state`'s draft, for its opening
    /// to tell (the `gaps` module).
    ///
    /// # Errors
    ///
    /// `gaps_unknown` where it cannot be told; the reads' refusals of the words.
    fn look_for_gaps(&self, session: &SessionEntry, signed: &Signed, key: &(String, u64), state: &mut PanelState) -> Result<(), Refusal> {
        state.unsettled = None;
        let draft = state.draft().clone();
        let doing = Doing { keep: "publication.confirm", statement: state.named_for("publication.confirm"), draft: &draft, as_of: state.enumeration.as_of, marked: state.marker.as_ref() };
        let came = self.going_out(session, signed, doing, &state.inputs, &state.enumeration, !state.whole)?;
        state.unsettled = self.unsettled(session, signed, key, doing, &came)?;
        Ok(())
    }

    /// Prices a publication given as its own frame: `args`' members but
    /// `session`, sent as they stand under `publish_cost` in ONE read.
    ///
    /// The frame's shape is read off it (`Shape::of_frame`), its `body` the
    /// frame's own bytes as written and never a publish body's: where a
    /// list or its bytes pass a cap a frame must be inside to parse, the
    /// board is not asked and the price names those terms alone, as a
    /// composed request's does. Else the board prices the frame — its `id` and
    /// `attest`, were any passed, left out, a read carrying neither — and
    /// its figures are judged against the budgets it answers beside them
    /// (`Price::of`), no figure summed here.
    ///
    /// # Errors
    ///
    /// The read's: the board's refusal of the frame verbatim — a member of
    /// no form, an unknown member, a target the caller may not publish
    /// into — `unreachable`, `session_died` where the read met the death
    /// signal, and `shape` where the answer is no `publish_cost`.
    fn frame_price(&self, session: &SessionEntry, call: &str, args: &Value) -> Result<lib::Price, Refusal> {
        let mut frame = args.clone();
        if let Some(members) = frame.as_object_mut() {
            members.remove("session");
        }
        let frame = frames::publish_cost(frame);
        let shape = lib::Shape::of_frame(&frame);
        if !shape.over().is_empty() {
            return Ok(lib::Price::of(&shape, None));
        }
        let v = self.family_read(session, &frame)?;
        if let Some(refused) = Rejection::of(&v) {
            return Err(self.fault(session, call, Fault::Halt(refused.refused(&v))));
        }
        let cost = publish_cost(&v).ok_or_else(|| Refusal::shell(Name::SHAPE, json!({"op": "publish_cost", "body": clipped(&v.to_string(), 200)})))?;
        Ok(lib::Price::of(&shape, Some(&cost)))
    }

    /// Opens the panel of `args.draft` under `session`, the open's own work
    /// past its arguments: the panel of the draft re-opened as it stands
    /// where the family holds one and the selection is none or the one it
    /// holds, with its standing typed again, its marker read again and its
    /// windows re-read — the hold's `{since}` beside it where it was held —
    /// else the composition's first steps run afresh (the module doc). A
    /// re-open passing a member that differs from the panel's is refused
    /// before any read ([`OpenArgs::differs_from`]). The panel is answered,
    /// not stood: the caller stands it. `merge.land` opens the panel of the
    /// draft its composition landed in through it where the page opened none.
    ///
    /// # Errors
    ///
    /// Steps 3 to 6 of [`Shell::publication_open`]'s.
    pub(super) fn open_panel(&self, session: &Arc<SessionEntry>, signed: &Signed, args: OpenArgs) -> Result<(PanelState, Reopened), Refusal> {
        let key = self.family_key(session);
        let p = signed.publisher(session);
        let fault = |f: Fault| self.fault(session, "publication.open", f);
        // A panel of this draft standing or held: re-opened as it stands
        // where the selection is none or the one it holds (item 1 (a)) and
        // every other member passed is its own, refused before any read
        // where one is not (skep #979); its base's standing typed again and
        // its claim composed again off the marker as it stands now.
        let run = self.sessions.run();
        let mut before = None;
        let mut held = self.publications.of_draft(&key, &args.draft);
        // A version that a request of this panel made, whose answer was lost: that
        // publication is over, and what the draft says since is another.
        if let Some(state) = held.as_ref().filter(|state| state.inputs.doc.is_some()) {
            if self.landed_unheard(&p, state).map_err(fault)? {
                before = state.unanswered.as_ref().filter(|sent| sent.statement != state.statement).map(|_| state.statement.clone());
                self.publications.drop_draft(&key, &args.draft);
                held = None;
            }
        }
        if let Some(mut state) = held {
            if self.goes_on_as_the_next_version(session, &p, &mut state, &args)? {
                self.publications.drop_draft(&key, &args.draft);
            } else if args.selection.as_ref().is_none_or(|s| *s == state.inputs.selection) {
                if args.differs_from(&state.inputs) {
                    return Err(state.other_panel());
                }
                // A selection that names every word is a part that was chosen:
                // what the draft gains is not in it.
                state.whole = state.whole && args.selection.is_none();
                let mut based = true;
                if let Some(trunk) = &state.inputs.doc {
                    let (base, standing) = self.typed_base_to_publish(session, &p, "publication.open", trunk, &args.draft)?;
                    based = Some(&base) == state.inputs.base.as_ref();
                    state.standing = Some(standing);
                    let marker = self.draft_marker(session, &args.draft)?;
                    state.inputs.supersede = self.marker_claim(session, trunk, marker.as_ref())?;
                    state.inputs.merge_landing = state.inputs.merge_landing || args.merge_landing || marker.is_some();
                }
                // The draft and the windows re-read: where the draft changed, or a
                // part's naming did — its origin published meanwhile, or a merge
                // landed since whose windows are asked — the open's reads run
                // again and the answers are carried onto the parts as they
                // stand, one no longer admitted asked again.
                let restated = Self::seen_again(&p, &mut state, based).map_err(fault)?;
                self.look_for_the_page(session, "publication.open", &p, &mut state)?;
                let hold = state.since.map(|since| json!({"since": since}));
                state.session = session.reference.clone();
                state.since = None;
                state.statement = self.publications.state_anew(&key, &state, run);
                return Ok((state, Reopened { hold, restated }));
            } else {
                // A differing selection ends the hold: the held answers lost.
                self.publications.drop_draft(&key, &args.draft);
                // What a request of it that nobody has the answer to came to is
                // still to be told under its name.
                match &state.unanswered {
                    Some(sent) if sent.statement == state.statement => self.publications.dropped(&state),
                    _ => before = Some(state.statement),
                }
            }
        }
        let draft = args.draft.clone();
        let mut state = self.composed_afresh(session, signed, args, "publication.open", true)?;
        state.statement = self.publications.state(&key, &draft, run, before.as_deref());
        Ok((state, Reopened::default()))
    }

    /// Composes the panel of `args.draft` afresh under `session`, for the
    /// call `call`: the composition's first steps over the session's board,
    /// with no panel of the family read, stood or dropped.
    ///
    /// In order: the draft's base read off the board and its standing typed,
    /// and the claim composed off its marker (the document form); the
    /// shell's own lists where the caller passes none; the selection, the
    /// whole draft where none is passed; the enumeration; the panel; and the
    /// widest request the defaults make. `family` says whether the family
    /// the publication would leave behind is read too: an open's, which
    /// answers it; a price reads none of it, a request holding nothing of
    /// it, and its panel's `left_behind` is empty.
    ///
    /// # Errors
    ///
    /// Steps 4 to 6 of [`Shell::publication_open`]'s, naming `call`.
    fn composed_afresh(&self, session: &Arc<SessionEntry>, signed: &Signed, args: OpenArgs, call: &str, family: bool) -> Result<PanelState, Refusal> {
        let p = signed.publisher(session);
        let fault = |f: Fault| self.fault(session, call, f);
        let OpenArgs { draft, also, doc, mint, claim, selection, notes, readable_drafts, published, merge_landing } = args;
        // The base: the draft's own, read off the board and typed against
        // the chain's head — never the head where nothing names it; the
        // birth shape at the mint form, which has no chain to stand in. THE
        // CLAIM beside it: the marker's published daughters, where the
        // marker's head is the trunk's head (the module doc, **The claim**).
        let (base, standing, supersede, merge_landing, marker) = match &doc {
            Some(trunk) => {
                let (base, standing) = self.typed_base_to_publish(session, &p, call, trunk, &draft)?;
                let marker = self.draft_marker(session, &draft)?;
                let supersede = self.marker_claim(session, trunk, marker.as_ref())?;
                (Some(base), Some(standing), supersede, merge_landing || marker.is_some(), marker)
            }
            None => (None, None, Vec::new(), merge_landing, None),
        };
        // The shell's own lists: where the page passes none, and for the
        // family this publication leaves behind where it becomes the head.
        let heads = family && matches!(standing, Some(Standing::AtHead | Standing::First));
        let (own_drafts, own_published) = if readable_drafts.is_none() || published.is_none() || heads { self.own_lists(session, signed)? } else { (Vec::new(), Vec::new()) };
        let whole = selection.is_none();
        let readable = with_draft(readable_drafts.unwrap_or_else(|| own_drafts.clone()), &draft);
        let inputs = lib::Inputs {
            doc,
            mint,
            claim: claim.unwrap_or(false),
            base,
            draft: draft.clone(),
            also: also.unwrap_or_default(),
            selection: selection.unwrap_or_default(),
            notes: notes.unwrap_or_default(),
            readable_drafts: readable,
            published: published.unwrap_or(own_published),
            supersede,
            merge_landing,
        };
        let left_behind = match (&inputs.doc, &inputs.base, &standing) {
            (Some(trunk), Some((base, _)), Some(standing)) if family => lib::left_behind(&p, trunk, base, &inputs.draft, &inputs.also, standing, &own_drafts).map_err(fault)?,
            _ => Vec::new(),
        };
        // Whether the draft has gone out, where a new page is asked for: told
        // before anything of the draft is read, so that a part whose words stand
        // under another address since is told where they went.
        let outings = if family && inputs.mint.is_some() { Some(lib::outings(&p, &draft, None).map_err(|unsure| self.unsure(session, &draft, call, unsure))?) } else { None };
        // A whole draft is selected by the read that the panel is composed over,
        // so no word that comes between two reads is in the one and not in the
        // other.
        let (inputs, enumeration) = if whole {
            lib::enumerate_whole(&p, &inputs).map_err(fault)?
        } else {
            match lib::enumerate(&p, &inputs) {
                Ok(e) => (inputs, e),
                // Chosen words that the draft arranges no longer: a publication of it
                // may have put them out, and they are then the ones that it shows
                // under the address they were published at.
                Err(gone @ Fault::SelectionNotArranged { .. }) => {
                    let followed = lib::followed_through(&p, &inputs).map_err(fault)?;
                    let found = followed.map(|inputs| lib::enumerate(&p, &inputs).map(|e| (inputs, e)));
                    match found {
                        Some(Ok(found)) => found,
                        Some(Err(other)) if !matches!(other, Fault::SelectionNotArranged { .. }) => return Err(fault(other)),
                        _ => return Err(self.chosen_and_gone(session, call, &p, &inputs, outings.as_ref(), gone)?),
                    }
                }
                Err(other) => return Err(fault(other)),
            }
        };
        let panel = lib::panel(&p, &inputs, &enumeration).map_err(fault)?;
        // An empty draft has nothing to price, and its confirm is refused.
        let base = widest_arranged(&p, &inputs, &enumeration, &panel).map_err(fault)?;
        let mut state = PanelState { board: session.board_reference.clone(), session: session.reference.clone(), inputs, enumeration, panel, base, switches: Switches::default(), answers: BTreeMap::new(), left_out: BTreeSet::new(), since: None, standing, left_behind, whole, statement: String::new(), unanswered: None, outings, gone_out: None, put_out: None, unsettled: None, marker };
        state.gone_out = Self::said_of_the_page(&p, &state, &state.inputs, &state.enumeration).map_err(fault)?;
        Ok(state)
    }

    /// Returns the refusal of an opening whose chosen words stand nowhere in the
    /// draft: where the draft has gone out as a page, what is said of that, and
    /// else `gone`, that they are not arranged.
    ///
    /// # Errors
    ///
    /// The reads' faults, mapped as the open maps them.
    fn chosen_and_gone(&self, session: &SessionEntry, call: &str, p: &Publisher<'_>, inputs: &lib::Inputs, outings: Option<&Outings>, gone: Fault) -> Result<Refusal, Refusal> {
        let fault = |f: Fault| self.fault(session, call, f);
        let Some(outings) = outings.filter(|outings| outings.went_out()) else { return Ok(fault(gone)) };
        let (_, whole) = lib::enumerate_whole(p, inputs).map_err(fault)?;
        let said = lib::gone_out(p, inputs, &whole.image, Some(&[]), outings).map_err(fault)?;
        Ok(match said {
            Some(said) => Refusal::shell(Name::ALREADY_PUBLISHED, gone_out_json(&said)),
            None => fault(gone),
        })
    }

    /// Faces what stands in the way of telling whether `draft` went out, the
    /// session ended where that is what it is.
    fn unsure(&self, session: &SessionEntry, draft: &Address, call: &str, unsure: Unsure) -> Refusal {
        match unsure_refusal(draft, &unsure) {
            Some(refusal) => {
                self.publication_event(session, draft, "refused", json!({"arm": refusal.name()}));
                refusal
            }
            None => self.fault(session, call, Fault::SessionEnded),
        }
    }

    /// Reads on in the board's rows where `state` would make a new page, and says
    /// of the draft what they tell by now (the module doc, **Gone out**).
    ///
    /// # Errors
    ///
    /// `gone_out_unknown` where it cannot be told; the reads' faults of what is said
    /// of a draft that has gone out, as `call` maps them.
    fn look_for_the_page(&self, session: &SessionEntry, call: &str, p: &Publisher<'_>, state: &mut PanelState) -> Result<(), Refusal> {
        if state.inputs.mint.is_none() {
            return Ok(());
        }
        let through = state.outings.as_ref().map(|outings| outings.through);
        let later = lib::outings(p, state.draft(), through).map_err(|unsure| self.unsure(session, state.draft(), call, unsure))?;
        match &mut state.outings {
            Some(outings) => outings.go_on(later),
            none => *none = Some(later),
        }
        state.gone_out = Self::said_of_the_page(p, state, &state.inputs, &state.enumeration).map_err(|f| self.fault(session, call, f))?;
        Ok(())
    }

    /// Returns what is said of `state`'s draft, as `e` read it over `inputs`, where
    /// it has gone out and a new page is asked for.
    ///
    /// # Errors
    ///
    /// The reads' faults.
    fn said_of_the_page(p: &Publisher<'_>, state: &PanelState, inputs: &lib::Inputs, e: &lib::Enumeration) -> Result<Option<GoneOut>, Fault> {
        let Some(outings) = state.outings.as_ref().filter(|outings| outings.went_out()) else { return Ok(None) };
        let chosen = (!state.whole).then(|| lib::chosen_spans(inputs, e));
        lib::gone_out(p, inputs, &e.image, chosen.as_deref(), outings)
    }

    /// Reads the draft and the windows of `state` again for a re-open, and
    /// answers what is to be told of it.
    ///
    /// Where neither changed the panel stands as it stood, nothing further read.
    /// Where the draft did, it is looked at as a confirm looks at it
    /// ([`lib::look_again`]): the panel is then of the draft as it stands, and what
    /// changed is told with it, so the next confirm says none of it again. Where a
    /// part's naming alone did (the module doc), the open's reads run again and
    /// the answers are carried onto the parts as they stand, an ispan a
    /// re-statement showed at several places staying carried at as many.
    ///
    /// `based` says that the draft's base is the panel's: a base that moved is
    /// re-stated at the confirm (CLIENT-2314), where the draft is taken again on
    /// it.
    ///
    /// # Errors
    ///
    /// The reads' faults.
    fn seen_again(p: &Publisher<'_>, state: &mut PanelState, based: bool) -> Result<Option<Restatement>, Fault> {
        let (image, windows) = lib::glance(p, &state.inputs)?;
        if image == state.enumeration.image {
            if !state.enumeration.renamed(&windows).is_empty() {
                let read = lib::enumerate_again(p, &state.inputs, &state.enumeration)?;
                state.answers = state.enumeration.answers_onto(&read.windows);
                state.enumeration = read.composed(&state.inputs, &state.answers, &state.left_out);
                state.panel = lib::panel(p, &state.inputs, &state.enumeration)?;
                state.base = widest(p, &state.inputs, &state.enumeration, &state.panel)?;
            }
            return Ok(None);
        }
        let look = lib::look_again(p, &state.inputs, state.asked(false, based), &state.enumeration, &state.panel, None)?;
        if based {
            state.put_out = Self::found_put_out(p, state, &look.put_out)?;
        }
        let restated = look.restatement.clone();
        state.take_up(p, look)?;
        Ok(restated)
    }

    /// Returns another draft's publication that put out words of `state` since it
    /// was opened, where one did.
    ///
    /// `by` are the records by which the draft's words have a new address
    /// ([`Look::put_out`]): it is the newest publication that they are of; at a part
    /// that was chosen, of the chosen words alone.
    ///
    /// # Errors
    ///
    /// The reads' faults.
    fn found_put_out(p: &Publisher<'_>, state: &PanelState, by: &[lib::Record]) -> Result<Option<PutOut>, Fault> {
        let chosen = |record: &&lib::Record| state.whole || state.inputs.selection.iter().any(|ispan| record.from.overlap(&ispan.chain(), ispan.i_start, ispan.reach()).is_some());
        let Some(newest) = by.iter().filter(chosen).max_by_key(|record| record.at) else { return Ok(state.put_out.clone()) };
        let Some(member) = lib::member_of(p, newest)? else { return Ok(state.put_out.clone()) };
        let version = Beyond::of(p, &member)?;
        Ok(Some(PutOut { member, version }))
    }

    /// Returns whether `args` asks for the next version of a page that `state`'s
    /// draft went out as: this publication is over, whoever heard of it, and a panel
    /// for the version after it takes its place.
    ///
    /// # Errors
    ///
    /// [`Shell::look_for_the_page`]'s, made only where the open names a document over
    /// a panel that would make one.
    fn goes_on_as_the_next_version(&self, session: &SessionEntry, p: &Publisher<'_>, state: &mut PanelState, args: &OpenArgs) -> Result<bool, Refusal> {
        let Some(doc) = args.doc.as_ref().filter(|_| state.inputs.mint.is_some() && args.mint.is_none()) else { return Ok(false) };
        self.look_for_the_page(session, "publication.open", p, state)?;
        let page = doc.to_string();
        let made = state.outings.as_ref().and_then(|outings| outings.all.iter().rev().find(|outing| outing.went_out() && outing.page() == page));
        if let Some(outing) = made {
            self.publications.statements.lock().expect("the statements' lock").becomes(&state.statement, Fate::Published { member: outing.member.clone(), at: outing.at });
        }
        Ok(made.is_some())
    }

    /// Reads a `count` or `confirm` call's `switches` and `answers` in their
    /// form, before the session is looked up.
    ///
    /// # Errors
    ///
    /// Returns `malformed_args` naming `switches` where it is present and no
    /// object, `switches.on` where that is no list of addresses,
    /// `switches.destinations` where that is no object, and `answers` where
    /// it is no object of strings.
    fn confirmed_form(args: &Value) -> Result<(Vec<Address>, Map<String, Value>, Map<String, Value>), Refusal> {
        optional(args, "switches", |v| v.is_object().then_some(()))?;
        let on = optional(&args["switches"], "on", addresses_arg).map_err(|_| Refusal::malformed("switches.on"))?.unwrap_or_default();
        let destinations = optional(&args["switches"], "destinations", Value::as_object).map_err(|_| Refusal::malformed("switches.destinations"))?.cloned().unwrap_or_default();
        let answers = optional(args, "answers", |v| v.as_object().filter(|m| m.values().all(Value::is_string)))?.cloned().unwrap_or_default();
        Ok((on, destinations, answers))
    }

    /// Binds a call's `switches` and `answers`, read in their form, to the
    /// standing panel.
    ///
    /// The answers are bound first, since they decide the panel's rows: the
    /// switches are bound to the rows the panel holds as those answers
    /// compose it (`Panel::composed`), read off the open's reads alone.
    ///
    /// # Errors
    ///
    /// In this order: `malformed_args` naming `answers` (a key that is no
    /// `⟨ispan⟩.⟨part⟩` of a window part the panel holds, an answer the row
    /// does not spell, or one the part does not admit — keep-private or
    /// publish-first where a record names the part's words, the counterpart
    /// where none does); then naming `switches.on` (a home no private row of
    /// the panel so composed holds) or `switches.destinations` (a home no
    /// such row holds, a destination the row does not spell, or a set that
    /// is no published document of the person's).
    fn confirmed_args(state: &PanelState, on: Vec<Address>, destinations: &Map<String, Value>, answers: &Map<String, Value>) -> Result<(Switches, BTreeMap<PartKey, OriginAnswer>), Refusal> {
        let bound = Self::bound_answers(state, answers)?;
        let composed = state.enumeration.composed(&state.inputs, &bound, &state.left_out);
        let panel = state.panel.composed(&state.inputs, &composed);
        let switchable = |home: &Address| panel.rows.iter().any(|r| r.home == *home && !matches!(r.kind, RowKind::Public { .. }));
        let mut switches = Switches::default();
        for home in on {
            if !switchable(&home) {
                return Err(Refusal::malformed("switches.on"));
            }
            switches.on.insert(home);
        }
        for (home, destination) in destinations {
            let home = address_arg(&Value::from(home.as_str())).filter(|h| switchable(h)).ok_or_else(|| Refusal::malformed("switches.destinations"))?;
            let destination = match destination {
                Value::String(member) if member == "member" => Destination::Member,
                Value::Object(m) => {
                    let set = address_arg(&m["set"]).ok_or_else(|| Refusal::malformed("switches.destinations"))?;
                    if !state.inputs.published.contains(&set) {
                        return Err(Refusal::malformed("switches.destinations"));
                    }
                    Destination::Set(set)
                }
                _ => return Err(Refusal::malformed("switches.destinations")),
            };
            switches.destinations.insert(home, destination);
        }
        Ok((switches, bound))
    }

    /// Binds the `answers` of a call to the window parts of `state`.
    ///
    /// # Errors
    ///
    /// `malformed_args` naming `answers`: a key that is no `⟨ispan⟩.⟨part⟩` of
    /// a window part the panel holds, an answer the row does not spell, or
    /// one the part does not admit — keep-private or publish-first where a
    /// record names the part's words, publish-first at another account's
    /// words, the counterpart where no record names them.
    pub(super) fn bound_answers(state: &PanelState, answers: &Map<String, Value>) -> Result<BTreeMap<PartKey, OriginAnswer>, Refusal> {
        let mut bound = BTreeMap::new();
        for (key, answer) in answers {
            let key = part_key(key).ok_or_else(|| Refusal::malformed("answers"))?;
            let part = state.enumeration.windows.iter().find(|w| w.ispan == key.ispan).and_then(|w| w.parts.get(key.part)).ok_or_else(|| Refusal::malformed("answers"))?;
            let answer = match answer.as_str() {
                Some("publish_first") => OriginAnswer::PublishFirst,
                Some("drop") => OriginAnswer::Drop,
                Some("keep_private") => OriginAnswer::KeepPrivate,
                Some("counterpart") => OriginAnswer::Counterpart,
                _ => return Err(Refusal::malformed("answers")),
            };
            if !part.admits(answer) {
                return Err(Refusal::malformed("answers"));
            }
            bound.insert(key, answer);
        }
        Ok(bound)
    }

    /// Binds those of `answers` that `state` was told of a part for and that the
    /// part admits: what a landing's caller answers at the parts as the panel
    /// numbered them before the landing keys it anew.
    pub(super) fn bound_where_told(state: &PanelState, answers: &Map<String, Value>) -> BTreeMap<PartKey, OriginAnswer> {
        answers.iter().filter_map(|(key, answer)| Self::bound_answers(state, &Map::from_iter([(key.clone(), answer.clone())])).ok()).flatten().collect()
    }

    /// Returns whether an answer keyed `key` is for the part of `now` that has
    /// that key: `told` had no part there, or one of the same words.
    ///
    /// Else it was given for other words, and what they are numbered now is not
    /// for this key to say.
    pub(super) fn names_the_same(told: &[lib::Window], now: &[lib::Window], key: &str) -> bool {
        let Some(key) = part_key(key) else { return true };
        let at = |windows: &[lib::Window]| windows.iter().find(|w| w.ispan == key.ispan).and_then(|w| w.parts.get(key.part)).map(|part| part.span.clone());
        at(told).is_none_or(|span| Some(span) == at(now))
    }

    /// Answers `publication.count(session, {statement?, switches, answers})`.
    ///
    /// It answers `{statement, draft, count, price, rows, formatting, windows,
    /// parts, edition_links, p3_stands}` off the panel whose newest statement
    /// `statement` is, or off the standing one where none is named: the
    /// panel re-keyed by the answers at the windows' parts from the open's
    /// reads alone — the rows and their candidates with each row's fold and
    /// its two folds by type, the formatting line, the windows, what each
    /// part's answer brings, whether P3 stands — the four numbers as the
    /// switches and the answers stand now, and the price of the rows as
    /// switched, which the board is asked in the call's one frame (the
    /// module doc). Nothing is written, and the panel stands as it stood
    /// where the price's read fails.
    ///
    /// # Errors
    ///
    /// In this order: `malformed_args` naming `statement`, then the arguments' form
    /// (`confirmed_form`);
    /// `malformed_args` naming `session`, then `session_ended`; `other_statement`
    /// where `statement` is no publication's newest, and `no_panel`
    /// where none is named and no panel stands under the session's board and
    /// principal; then
    /// the arguments against the panel (`confirmed_args`); then
    /// [`Shell::signed_within_call`]'s; then the price read's fault, as
    /// `publication.open` maps a read's.
    pub(super) fn publication_count(&self, args: &Value) -> Result<Value, Refusal> {
        let named = optional(args, "statement", |v| v.as_str().map(str::to_string))?;
        let (on, destinations, raw_answers) = Self::confirmed_form(args)?;
        let session = self.session(&args["session"])?;
        let key = self.family_key(&session);
        let no_panel = || Refusal::shell(Name::NO_PANEL, json!({"session": session.reference}));
        let standing = || self.publications.standing(&key).ok_or_else(no_panel);
        let draft = match &named {
            Some(name) => self.publications.draft_named(&key, name).ok_or_else(|| Became::NotKnown.refusal(Some(name), None))?,
            None => standing()?.draft().clone(),
        };
        // Taken again once no confirm of the draft is at work: what it did, this
        // count is of.
        let _alone = self.publications.confirming(&key, &draft);
        let mut state = match &named {
            Some(name) => match self.publications.stated(&key, name) {
                Some(state) => state,
                None => {
                    let (became, draft) = self.became(&session, &key, name)?;
                    return Err(became.refusal(Some(name), draft.as_ref()));
                }
            },
            None => self.publications.of_draft(&key, &draft).ok_or_else(no_panel)?,
        };
        let (switches, answers) = Self::confirmed_args(&state, on, &destinations, &raw_answers)?;
        state.switches = switches;
        state.answers = answers;
        state.enumeration = state.enumeration.composed(&state.inputs, &state.answers, &state.left_out);
        state.panel = state.panel.composed(&state.inputs, &state.enumeration);
        let count = lib::count(&state.panel, &state.switches, &state.inputs);
        let signed = self.signed_within_call(&session, "publication.count")?;
        let price = panel_price(&signed.publisher(&session), &state).map_err(|f| self.fault(&session, "publication.count", f))?;
        let statement = self.publications.state(&key, &draft, self.sessions.run(), Some(&state.statement));
        let answer = json!({
            "statement": statement,
            "draft": draft.to_string(),
            "count": count_json(&count),
            "price": price_json(&price),
            "rows": state.panel.rows.iter().map(|r| row_json(&state.enumeration, r)).collect::<Vec<_>>(),
            "formatting": formatting_json(&state.enumeration, &state.panel.formatting),
            "windows": state.enumeration.windows.iter().map(window_json).collect::<Vec<_>>(),
            "parts": state.panel.parts.iter().map(part_counts_json).collect::<Vec<_>>(),
            "edition_links": state.panel.edition_links,
            "p3_stands": state.panel.p3_stands,
        });
        let reference = session.reference.clone();
        self.publications.update(&key, &state.statement, |s| {
            // A count says the same words: a request of theirs is this one's too.
            if let Some(sent) = s.unanswered.as_mut().filter(|sent| sent.statement == s.statement) {
                sent.statement.clone_from(&statement);
            }
            s.statement = statement;
            s.switches = state.switches;
            s.answers = state.answers;
            s.enumeration = state.enumeration;
            s.panel = state.panel;
            s.session = reference;
        });
        Ok(answer)
    }

    /// Answers `publication.cancel(session)` with `{}`: the standing panel
    /// dropped, nothing sent, nothing written.
    ///
    /// A held panel of another draft stands; no panel standing answers `{}`
    /// all the same, and says nothing.
    ///
    /// # Errors
    ///
    /// Returns `malformed_args` naming `session`, then `session_ended`.
    pub(super) fn publication_cancel(&self, args: &Value) -> Result<Value, Refusal> {
        let session = self.session(&args["session"])?;
        let key = self.family_key(&session);
        if let Some(state) = self.publications.take_standing(&key) {
            self.publications.dropped(&state);
            self.publication_event(&session, state.draft(), "cancelled", json!({}));
        }
        Ok(json!({}))
    }

    /// Answers `publication.standing(session, {draft, doc, also?})` with
    /// `{base, standing, head?, left_behind}`.
    ///
    /// `base` is the draft's recorded base in `doc`'s chain, `standing` where
    /// it stands against `doc`'s newest version, `head` that newest version
    /// where the standing is `behind`, and `left_behind` the family the
    /// draft's publication would leave behind: `also`, then the drafts on
    /// its base where it would become the head (the module doc).
    ///
    /// # Errors
    ///
    /// In this order:
    ///
    /// 1. `malformed_args` naming `also` where it is no list of addresses,
    ///    then naming `draft`, then `doc`, then `also` for a repeated entry
    ///    or the `draft` among them;
    /// 2. `malformed_args` naming `session`, then `session_died` or
    ///    `session_ended` ([`Shell::session`]);
    /// 3. [`Shell::signed_within_call`]'s — `write_in_bare_session` naming
    ///    the call under a session with no key, then `store_unreadable`,
    ///    `no_account`;
    /// 4. the base read and the standing's, as `publication.open`'s step 4
    ///    names them: `no_such_document` or `unreadable` naming `doc` or
    ///    the draft, `busy`, `session_died`, `shape`, the board's own
    ///    verdicts verbatim, `unreachable`, and `base_unrecorded` naming the
    ///    draft, `doc` and the `reason` — a `doc` whose chain the draft's
    ///    base is not in among them;
    /// 5. `feed_stopped` where the standing is `at_head` or `first` and the
    ///    shell's own list of drafts is owed;
    /// 6. the family's reads, as the base read's.
    pub(super) fn publication_standing(&self, args: &Value) -> Result<Value, Refusal> {
        const CALL: &str = "publication.standing";
        let also = optional(args, "also", addresses_arg)?.unwrap_or_default();
        let draft = address_arg(&args["draft"]).ok_or_else(|| Refusal::malformed("draft"))?;
        let doc = address_arg(&args["doc"]).ok_or_else(|| Refusal::malformed("doc"))?;
        admit_also(&draft, &also)?;
        let session = self.session(&args["session"])?;
        let signed = self.signed_within_call(&session, CALL)?;
        let p = signed.publisher(&session);
        let ((base, _), standing) = self.typed_base(&session, &p, CALL, &doc, &draft)?;
        let own_drafts = if matches!(standing, Standing::AtHead | Standing::First) { self.own_lists(&session, &signed)?.0 } else { Vec::new() };
        let left_behind = lib::left_behind(&p, &doc, &base, &draft, &also, &standing, &own_drafts).map_err(|f| self.fault(&session, CALL, f))?;
        let mut answer = json!({"base": base.to_string(), "left_behind": addresses_json(&left_behind)});
        put_standing(&mut answer, &standing);
        Ok(answer)
    }

    /// Answers `publication.confirm(session, {statement, switches, answers})` with
    /// the acknowledgment, the re-statement or a typed refusal (the module doc).
    ///
    /// `statement` names what the yes is to: without it, or where it is not the
    /// newest of its draft, the refusal is `other_statement` and nothing is read of
    /// the draft (**The statement**).
    /// Inside the one call: a request of the publication's whose answer was lost
    /// looked for (**An answer that was lost**); the standing hold asked before anything is
    /// composed; at the document form the draft's base read again, its
    /// standing typed again and its merge marker read again (**The base**);
    /// the panel composed under the answers and the look composed under
    /// them as they carry onto its windows, keyed on a base or a marker that
    /// moved (**What was told**); a draft that has gone out, and words another
    /// draft's publication put out since,
    /// refused `already_published` (**Gone out**, **Put out meanwhile**); a difference — a
    /// moved base, standing or marker among them, beside the look's or alone,
    /// words added, and a window part named since, whose answer is asked again
    /// unless it left the words out — answered as the re-statement with nothing
    /// sent and the panel re-stated, and priced again, for the next confirm;
    /// the build, a selection the draft has wholly left, or a draft that is
    /// empty, refused `selection_not_arranged` and an inert request refused
    /// `inert`; the price's verdict, `over_cap`; a head
    /// record that stands and cannot be read, or a claimed board that serves
    /// none, `head_unreadable` with the refusal that says why (SP-14); then
    /// `sent`, the library's send with its one re-ask, its re-sign and its
    /// landed test, a lost answer the board holds nothing of re-sent once;
    /// the outcome's event; and at the board's `kept_place_moved` — naming
    /// the draft that moved, the rendering draft or one `also` names — the
    /// look taken again in this call, its difference answered as the
    /// re-statement with the race's key, the refusal, naming the draft,
    /// crossing only where it finds none, and so at a signature refused over
    /// words that another hand moved meanwhile; and at a refusal of an entry by
    /// its lineage, THE LINEAGE RE-STATEMENT (the module doc). A
    /// death at the write ends the session: where the restart arm re-opens
    /// it the landed test runs under the new session before any re-send,
    /// else the `session_ended` arm, the panels gone with the session.
    ///
    /// # Errors
    ///
    /// In this order: `malformed_args` naming `statement`, then the arguments' form
    /// (`confirmed_form`);
    /// `malformed_args` naming `session`, then `session_ended`; `no_panel` where no
    /// statement is named and no panel stands;
    /// the arguments against the panel (`confirmed_args`);
    /// the write door's, in its order — `write_in_bare_session`, then
    /// `another_window`, then `stopped`, `poisoned` or `halted` naming
    /// `publish` where a hold stands at the board, then `held_lines` naming
    /// the draft and the count where the rendering draft or a draft `also`
    /// names holds lines of the principal's the board has not kept — then
    /// `store_unreadable`, `no_account`; at the document form the base's
    /// re-read and the standing's,
    /// refused as `publication.open`'s step 4 — `base_unrecorded` with the
    /// `publication` event's `refused` naming it — then the marker's
    /// re-read's, as the base read's (a base, a standing or a marker moved
    /// since the panel, `first` → `superseded_first` among them, is the
    /// re-statement, never a refusal, the re-keying's own read, the head
    /// probe, failing as `publication.open`'s step 4 names it); then the faults of
    /// the reads, of the re-stated panel's pricing and of the send as
    /// `publication.open` names them,
    /// `selection_not_arranged` naming ispan 0 among them where the draft
    /// arranges nothing of the held selection, the board term's read among
    /// them (`SessionEntry::signing_term`). A refusal of the composition or
    /// the board is the RESULT's third shape, never an error here.
    pub(super) fn publication_confirm(&self, args: &Value) -> Result<Value, Refusal> {
        let named = optional(args, "statement", |v| v.as_str().map(str::to_string))?;
        let (on, destinations, raw_answers) = Self::confirmed_form(args)?;
        let given = Given::of(args)?;
        let session = self.session(&args["session"])?;
        let key = self.family_key(&session);
        // The yes is to the statement that it names, and to nothing else: neither
        // to what stands by now nor to what another call has opened since.
        let Some(name) = named else {
            let standing = self.publications.standing(&key).ok_or_else(|| Refusal::shell(Name::NO_PANEL, json!({"session": session.reference})))?;
            return Ok(Became::NotNamed { under_way: self.publications.unanswered(&key) }.answer(None, Some(standing.draft())));
        };
        let told = |(became, draft): (Became, Option<Address>)| Ok(became.answer(Some(&name), draft.as_ref()));
        let Some(draft) = self.publications.draft_named(&key, &name) else { return told((Became::NotKnown, None)) };
        // Past a confirm of the draft that is at work, whichever name that one has: what
        // became of this one may be what that one does.
        let _alone = self.publications.confirming(&key, &draft);
        let Some(state) = self.publications.stated(&key, &name) else { return told(self.became(&session, &key, &name)?) };
        let (switches, answers) = Self::confirmed_args(&state, on, &destinations, &raw_answers)?;
        match self.confirm_standing(&session, &key, &state, switches, answers, &given, "publication.confirm")? {
            Confirmation::Acknowledged { session, ack, said, not_chosen, lacks, merges } => {
                let mut answer = self.acknowledged(&session, &key, &draft, &ack);
                self.record_merges(&session, &draft, &ack.member, ack.at, not_chosen.as_deref().is_some_and(|left| !left.is_empty()), &merges, &mut answer);
                put_checked(&mut answer, said.as_ref());
                put_not_chosen(&mut answer, not_chosen.as_deref());
                put_lacks(&mut answer, &lacks);
                Ok(answer)
            }
            Confirmation::Owed(owed) => Ok(refused_json("inert", json!({"inert": inert_json(&Inert::Unanswered(owed))}))),
            Confirmation::Answered(answer) => Ok(answer),
        }
    }

    /// Returns what became of the statement `name`, which no publication of `key`'s
    /// family has for its newest, and the draft it is of where the shell remembers
    /// it (the `statement` module).
    ///
    /// Where the answer to its request was lost, the board's rows say whether the
    /// draft was published since.
    ///
    /// # Errors
    ///
    /// Where the board is asked: the session's hand's, then `gone_out_unknown` for a
    /// read that does not tell it, and `session_died`.
    fn became(&self, session: &SessionEntry, key: &(String, u64), name: &str) -> Result<(Became, Option<Address>), Refusal> {
        let (stated, last) = {
            let statements = self.publications.statements.lock().expect("the statements' lock");
            (statements.of(key, name), statements.last_after(key, name))
        };
        let Some(stated) = stated else { return Ok((Became::NotKnown, None)) };
        let draft = stated.draft;
        let became = match stated.fate {
            Fate::Published { member, .. } => Became::Published(member),
            Fate::Followed(_) => {
                // A count keeps the request that went out for the statement before it, so
                // the newest one may have one under way too.
                let since = match last.map(|last| last.fate) {
                    Some(Fate::Published { member, .. }) => return Ok((Became::Followed(Some(member)), Some(draft))),
                    Some(Fate::Unanswered { since }) => Some(since),
                    Some(Fate::Newest) => self.publications.under_way_at(key, &draft),
                    _ => None,
                };
                match since {
                    Some(since) => self.published_past(session, &draft, since)?.map_or(Became::MayLand, |member| Became::Followed(Some(member))),
                    None => Became::Followed(None),
                }
            }
            Fate::Newest | Fate::GivenUp => Became::GivenUp,
            Fate::Unanswered { since } => self.published_past(session, &draft, since)?.map_or(Became::MayLand, Became::Published),
        };
        Ok((became, Some(draft)))
    }

    /// Returns the version that `draft`'s own first publication past `since` made,
    /// where the board shows one.
    ///
    /// # Errors
    ///
    /// The session's hand's; `gone_out_unknown` where the rows do not tell it.
    fn published_past(&self, session: &SessionEntry, draft: &Address, since: u64) -> Result<Option<Address>, Refusal> {
        const CALL: &str = "publication.confirm";
        let signed = self.signed_within_call(session, CALL)?;
        let outings = lib::outings(&signed.publisher(session), draft, Some(since)).map_err(|unsure| self.unsure(session, draft, CALL, unsure))?;
        Ok(outings.all.iter().find(|outing| outing.how == lib::How::Own).map(|outing| outing.member.clone()))
    }

    /// Gives `answer`, one that tells of a change in `state`'s publication, a name
    /// of its own, and answers that name.
    fn said_anew(&self, key: &(String, u64), state: &PanelState, answer: &mut Value) -> String {
        let statement = self.publications.state_anew(key, state, self.sessions.run());
        answer["statement"] = json!(statement);
        answer["draft"] = json!(state.draft().to_string());
        statement
    }

    /// Returns the acknowledgment of the request of `state`'s whose answer was lost,
    /// where the board shows that it landed.
    ///
    /// # Errors
    ///
    /// The landed test's reads' faults.
    fn unheard(p: &Publisher<'_>, sent: &Unanswered) -> Result<Option<Ack>, Fault> {
        Ok(match lib::landed(p, &sent.inputs, &sent.request, looked_for_by(&sent.inputs, &sent.request))? {
            Verdict::Passed(ack) => Some(ack),
            Verdict::NotFound | Verdict::Anothers { .. } | Verdict::MayAlreadyStand => None,
        })
    }

    /// Returns whether a request of `state`'s landed though its answer was lost, what
    /// became of the statement that its yes named noted.
    ///
    /// # Errors
    ///
    /// [`Shell::unheard`]'s.
    fn landed_unheard(&self, p: &Publisher<'_>, state: &PanelState) -> Result<bool, Fault> {
        let Some(sent) = &state.unanswered else { return Ok(false) };
        let Some(ack) = Self::unheard(p, sent)? else { return Ok(false) };
        self.publications.statements.lock().expect("the statements' lock").becomes(&sent.statement, Fate::Published { member: ack.member, at: ack.at });
        Ok(true)
    }

    /// Keys the landing's panel on the draft, answering any re-statement owed.
    ///
    /// `state` is the page's panel over the draft a composition landed in, as
    /// `Publications::stood_for` stood it over `trunk`, the composition's
    /// document, for `merge.land`; `side` is the composition's draft side,
    /// where it has one; `marker` is the merge marker the draft carries, read
    /// by the row and tested to mark its composition before this keying (skep
    /// #992); and the re-statement is the one the row answers in the panel's
    /// place (the module doc, **The landing**). A panel read under `marker` is
    /// left as it stands. A panel read under another is keyed on the draft as
    /// it stands and read again whole, its answers carried onto what it reads
    /// now, and stood for the row to confirm. `merged` is the merged words as
    /// the merge put them into the draft. Its re-statement, the difference
    /// between the panel the page last held and this one, is owed at a panel of
    /// a part, wherever the part leaves a word of the draft behind or anything
    /// moved, and at a panel of the whole draft only where the draft holds words
    /// that the panel was not told of and that are not `merged`'s, or where the
    /// merge brought a link onto a private row the page switched on (PUB-3.108).
    /// Nothing is sent here.
    ///
    /// # Errors
    ///
    /// In this order, each naming `merge.land`, the composition's reads
    /// refused as `publication.open` refuses them: the keying's — the base's
    /// and the standing's (`typed_base`), `base_unrecorded` with the
    /// `publication` event's `refused` naming it, the head probe's
    /// (`marker_claim`), the look's and the pricing's.
    ///
    /// # Panics
    ///
    /// In a debug build, where `state` publishes into no document or another
    /// than `trunk`: a panel `Publications::stood_for` did not stand for it;
    /// and where `state` was read under `marker` with no merge landing
    /// flagged, since every open, confirm and landing that reads a panel under
    /// a marker flags one (`lib::Inputs::merge_landing`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn landing_panel(
        &self,
        session: &SessionEntry,
        signed: &Signed,
        key: &(String, u64),
        state: &mut PanelState,
        trunk: &Address,
        side: Option<&Address>,
        marker: &MergeMarker,
        merged: &[lib::Ispan],
    ) -> Result<Option<Value>, Refusal> {
        debug_assert_eq!(state.inputs.doc.as_ref(), Some(trunk), "a landing's panel publishes into the composition's document");
        let p = signed.publisher(session);
        let fault = |f: Fault| self.fault(session, "merge.land", f);
        let draft = state.draft().clone();
        if state.marker.as_ref() == Some(marker) {
            debug_assert!(state.inputs.merge_landing, "a panel read under a merge marker is composed as a merge landing");
            return Ok(None);
        }
        let (base, standing) = self.typed_base_again(session, &p, "merge.land", trunk, &draft)?;
        let mut inputs = self.inputs_keyed(session, state, trunk, base, Some(marker))?;
        inputs.merge_landing = true;
        if let Some(side) = side.filter(|side| !inputs.also.contains(side)) {
            inputs.also.push(side.clone());
        }
        // The re-read against the panel as the page last held it, composed
        // under its own answers, as at a confirm.
        let held = Confirmed { switches: state.switches.clone(), answers: state.answers.clone(), left_out: state.left_out.clone() };
        let first = held.compose(&state.inputs, &state.enumeration);
        let first_panel = state.panel.composed(&state.inputs, &first);
        let brought = state.whole.then_some(merged);
        let look = lib::look_again(&p, &inputs, state.asked(true, inputs.base == state.inputs.base), &first, &first_panel, brought).map_err(fault)?;
        let mut restatement = look.restatement.clone();
        if Some(&standing) != state.standing.as_ref() {
            restatement.get_or_insert_with(Restatement::default).standing = Some(standing.clone());
        }
        if inputs.base != state.inputs.base {
            restatement.get_or_insert_with(Restatement::default).base = inputs.base.as_ref().map(|(member, _)| member.clone());
        }
        let owed = if state.whole {
            // What the merge brought is the person's own act, told by its report;
            // a line that somebody put in since is not (PUB-2909).
            let switched_on = |row: &&lib::Row| !matches!(row.kind, RowKind::Public { .. }) && state.switches.on.contains(&row.home);
            let brought = |came: &[Address]| look.panel.rows.iter().filter(switched_on).any(|row| row.links.iter().any(|&i| came.contains(&look.enumeration.candidates[i].link)));
            restatement.filter(|r| brought(&r.came) || !r.added.is_empty()).map(|mut r| {
                r.selection.clear();
                r.parts.clear();
                r
            })
        } else if lib::not_chosen(&look.inputs, &look.enumeration).is_empty() {
            restatement
        } else {
            // A part chosen ahead of the merge leaves words of it behind, and its
            // landing would mark the version merged in as superseded for good.
            let owed = restatement.get_or_insert_with(Restatement::default);
            owed.marker = Some(Some(marker.clone()));
            owed.added.clone_from(&look.added);
            restatement
        };
        state.inputs = inputs;
        state.take_up(&p, look).map_err(fault)?;
        state.marker = Some(marker.clone());
        state.standing = Some(standing);
        let answer = owed.map(|restatement| {
            self.publication_event(session, &draft, "restated", json!({}));
            let mut answer = restated_json(&restatement, None, None);
            put_not_chosen(&mut answer, state.not_chosen().as_deref());
            state.statement = self.said_anew(key, state, &mut answer);
            answer
        });
        self.publications.stand(key.clone(), state.clone());
        Ok(answer)
    }

    /// Confirms the standing panel `state` with `switches` and `answers` —
    /// the one request composed, signed and sent — answering the
    /// acknowledgment with the session it was reached under, or the
    /// re-statement's or the typed refusal's answer as the row spells it
    /// (the module doc; [`Shell::publication_confirm`]). The panel is
    /// updated with the switches, the answers and the session; the
    /// acknowledgment's panel drop and event are the caller's
    /// ([`Shell::acknowledged`]), since `merge.land` writes the merge record
    /// between the two. Each send stands out at the board until its answer
    /// is noted, and an acknowledged shot's writer is recorded at its `at`:
    /// the session that dialed it, an ended one where the landed test after a
    /// death at the write found it (`Holds::note_shot`; skep #1000). `call`
    /// names the row for the refusals that name it.
    ///
    /// # Errors
    ///
    /// [`Shell::publication_confirm`]'s from `write_in_bare_session` on.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn confirm_standing(&self, session: &Arc<SessionEntry>, key: &(String, u64), state: &PanelState, switches: Switches, answers: BTreeMap<PartKey, OriginAnswer>, given: &Given, call: &str) -> Result<Confirmation, Refusal> {
        {
            let (switches, answers, reference) = (switches.clone(), answers.clone(), session.reference.clone());
            self.publications.update(key, &state.statement, |s| {
                s.switches = switches;
                s.answers = answers;
                s.session = reference;
            });
        }
        let draft = state.draft().clone();
        let inputs = &state.inputs;
        // The one write door, over the shot: the rendering draft and every
        // draft `also` names are the drafts it sets whole. A refusal of the
        // board's or the drafts' state — a standing hold, held lines — is
        // the panel's `refused` event too, as the hold's was; the door's
        // first two name no state of the request's and say none.
        let write = Write::call(call, "publish").over(std::iter::once(&draft).chain(&inputs.also).map(ToString::to_string));
        let signed = match self.signed(session, write) {
            Ok(signed) => signed,
            Err(refusal) => {
                if matches!(&refusal, Refusal::Shell { name, .. } if [Name::STOPPED, Name::POISONED, Name::HALTED, Name::HELD_LINES].contains(name)) {
                    self.publication_event(session, &draft, "refused", json!({"arm": refusal.name()}));
                }
                return Err(refusal);
            }
        };
        let p = signed.publisher(session);
        let fault = |f: Fault| self.fault(session, call, f);
        // A request of this publication whose answer was lost is looked for before
        // anything else. Where it landed, that is the answer to the yes that it was
        // sent for; one to a statement that said something else since is told what
        // that version is, by the moved base or by the page that the draft went out
        // as.
        match &state.unanswered {
            Some(sent) if sent.statement == state.statement => {
                if let Some(ack) = Self::unheard(&p, sent).map_err(fault)? {
                    // What was typed since is not in it, and the yes was given to it: that
                    // is said, for a part among the words that it left out.
                    let lacks = lib::lacked_by(&p, &sent.inputs, &ack.member).map_err(fault)?;
                    let part = sent.not_chosen.as_ref().is_some_and(|left| !left.is_empty());
                    let (lacks, not_chosen) = if part { (Vec::new(), Some(lacks)) } else { (lacks, sent.not_chosen.clone()) };
                    return Ok(Confirmation::Acknowledged { session: Arc::clone(session), ack, said: sent.request.answer.as_ref().map(leak_gate::Answer::said), not_chosen, lacks, merges: sent.merges.clone() });
                }
            }
            Some(_) if self.landed_unheard(&p, state).map_err(fault)? => self.publications.update(key, &state.statement, |s| s.unanswered = None),
            _ => {}
        }
        // The base read again, its standing typed again and the draft's
        // merge marker read again (D4 (b′)): a base the board no longer
        // records is refused as at the open, by name; a base, a standing or
        // a marker that moved is re-stated below, a moved base or marker
        // re-keying the panel on the draft as it stands. A standing moved
        // alone keys nothing: the open's claim goes out for the board to
        // judge against the head it names.
        let (standing, moved) = match &inputs.doc {
            Some(trunk) => {
                let (base, standing) = self.typed_base_again(session, &p, call, trunk, &draft)?;
                let marker = self.draft_marker(session, &draft)?;
                let unmoved = Some(&base) == inputs.base.as_ref() && marker.as_ref() == state.marker();
                let moved = if unmoved { None } else { Some((self.inputs_keyed(session, state, trunk, base, marker.as_ref())?, marker)) };
                (Some(standing), moved)
            }
            None => (None, None),
        };
        // The panel composed under the answers confirmed, and the look
        // composed under them as they carry onto its windows: the two
        // diffed over one composition (B3-S11 P4). The look at a moved
        // base or marker goes over the inputs re-keyed on it, the panel's
        // own for the next confirm.
        let confirmed = Confirmed { switches, answers, left_out: state.left_out.clone() };
        let first = confirmed.compose(inputs, &state.enumeration);
        let first_panel = state.panel.composed(inputs, &first);
        let inputs_now = moved.as_ref().map_or(inputs, |(keyed, _)| keyed);
        let based = inputs_now.base == inputs.base;
        let look = lib::look_again(&p, inputs_now, state.asked(moved.is_some(), based), &first, &first_panel, None).map_err(fault)?;
        // A draft that has gone out is not made into another page (the module doc,
        // **Gone out**): the rows are read past the look, so that no publication of
        // the words it read goes by unseen.
        let (mut gone, mut outings) = (None, None);
        if inputs.mint.is_some() {
            let mut seen = state.clone();
            let through = seen.outings.as_ref().map(|outings| outings.through);
            let later = lib::outings(&p, &draft, through).map_err(|unsure| self.unsure(session, &draft, call, unsure))?;
            seen.outings.get_or_insert_with(Outings::default).go_on(later);
            seen.gone_out = Self::said_of_the_page(&p, &seen, &look.inputs, &look.enumeration).map_err(fault)?;
            gone = seen.gone_out.as_ref().map(gone_out_json);
            self.publications.update(key, &state.statement, |s| {
                s.outings.clone_from(&seen.outings);
                s.gone_out.clone_from(&seen.gone_out);
            });
            outings = seen.outings;
        }
        // Words that another draft's publication put out since are not put out
        // twice (the module doc, **Put out meanwhile**). A moved base says so by
        // itself.
        if based && gone.is_none() {
            let put_out = Self::found_put_out(&p, state, &look.put_out).map_err(fault)?;
            self.publications.update(key, &state.statement, |s| s.put_out.clone_from(&put_out));
            gone = put_out.filter(|out| out.stands_in_the_way(state.whole, outings.as_ref(), &look.enumeration)).map(|out| out.json(&look.enumeration));
        }
        if let Some(gone) = gone {
            self.publication_event(session, &draft, "refused", json!({"arm": "already_published"}));
            let mut answer = refused_json("already_published", gone);
            put_not_chosen(&mut answer, (!state.whole).then(|| lib::not_chosen(&look.inputs, &look.enumeration)).as_deref());
            return Ok(Confirmation::Answered(answer));
        }
        // A moved base, standing or marker rides the look's re-statement where
        // one stands, or is re-stated alone, so a re-key is always answered and
        // never sent.
        let mut restatement = look.restatement.clone();
        if standing != state.standing {
            restatement.get_or_insert_with(Restatement::default).standing = standing.clone();
        }
        if let Some((moved, marker)) = &moved {
            let keyed = restatement.get_or_insert_with(Restatement::default);
            if moved.base != inputs.base {
                keyed.base = moved.base.as_ref().map(|(member, _)| member.clone());
            }
            if marker.as_ref() != state.marker() {
                keyed.marker = Some(marker.clone());
            }
        }
        let not_chosen = (!state.whole).then(|| lib::not_chosen(&look.inputs, &look.enumeration));
        if let Some(mut restatement) = restatement {
            restatement.added.clone_from(&look.added);
            // The panel follows what was found, for the next confirm: the answers
            // as they carry onto the parts as they stand, one at a part named,
            // un-named or re-named since asked again unless it left the words
            // out, and the count's price taken again.
            let mut told = state.clone();
            told.take_up(&p, look).map_err(fault)?;
            self.publication_event(session, &draft, "restated", json!({}));
            let mut answer = restated_json(&restatement, None, None);
            put_not_chosen(&mut answer, not_chosen.as_deref());
            let statement = self.said_anew(key, state, &mut answer);
            self.publications.update(key, &state.statement, |s| {
                s.statement = statement;
                s.answers = told.answers;
                s.enumeration = told.enumeration;
                s.panel = told.panel;
                s.inputs = told.inputs;
                s.base = told.base;
                s.standing = standing;
                if let Some((_, marker)) = moved {
                    s.marker = marker;
                }
            });
            return Ok(Confirmation::Answered(answer));
        }
        // The request is of the draft as this look read it, its answers at the
        // parts as they are numbered now. Of an empty draft there is none: no
        // empty page and no empty version goes out, whenever it was emptied.
        let inputs = &look.inputs;
        if inputs.selection.is_empty() {
            return Err(fault(Fault::SelectionNotArranged { index: 0 }));
        }
        let confirmed = Confirmed { answers: look.enumeration.answers.clone(), ..confirmed };
        // No merge goes out with a gap that nobody settled (the `gaps` module). It is
        // asked of the words that this look read, so a merge that came in meanwhile is
        // met too: once every other thing the caller has to answer is answered, and before
        // it is said that there is nothing to publish.
        let gate = || -> Result<Result<Vec<Settled>, Value>, Refusal> {
            let doing = Doing { keep: call, statement: state.named_for(call), draft: &draft, as_of: look.enumeration.as_of, marked: state.marker() };
            let (arm, members) = match self.publication_gate(session, &signed, key, doing, inputs, &look.enumeration, !state.whole, given)? {
                Gate::Settled(merges) => return Ok(Ok(merges)),
                Gate::Stopped(arm, members) => (arm, members),
            };
            // A merge made on an older head is made again on the newer one before any gap
            // of it is settled: the board would refuse its claim, and the whole write
            // with it.
            if let (Some(Standing::Behind { head }), false) = (&standing, inputs.supersede.is_empty()) {
                let cause = lib::SupersedeCause::HeadMoved { head: Some(head.clone()) };
                return Ok(Err(self.refused(session, &draft, PubRefusal::SupersedeRefused { index: 0, cause })));
            }
            self.publication_event(session, &draft, "refused", json!({"arm": arm}));
            Ok(Err(refused_json(arm, members)))
        };
        let mut request = match lib::build(&p, inputs, &look.enumeration, &look.panel, &confirmed).map_err(fault)? {
            Built::Request(request) => *request,
            Built::Inert(inert) => {
                if !matches!(inert, Inert::Unanswered(_)) {
                    if let Err(stopped) = gate()? {
                        return Ok(Confirmation::Answered(stopped));
                    }
                }
                self.publication_event(session, &draft, "refused", json!({"arm": "inert"}));
                return Ok(match inert {
                    Inert::Unanswered(owed) => Confirmation::Owed(owed),
                    other => Confirmation::Answered(refused_json("inert", inert_members(&other, inputs))),
                });
            }
            // Stopped before anything was signed or sent, so the panel says
            // `refused` and never `sent`.
            Built::Refused(refusal) => return Ok(Confirmation::Answered(self.refused(session, &draft, *refusal))),
        };
        // A value that the owner lets pass goes out for good, so it is said ahead
        // of the act: at the first confirm that meets it nothing is sent, as at any
        // other difference, and the next one sends (PUB-2951).
        let passes = request.answer.as_ref().map(leak_gate::Answer::said).filter(|said| self.publications.tell(key, &draft, said));
        if let Some(said) = passes {
            self.publication_event(session, &draft, "restated", json!({}));
            let mut answer = restated_json(&Restatement::default(), None, None);
            answer["let_pass"] = let_pass_json(&said.let_pass);
            // What nobody could look into is said with it, while it can be acted on.
            answer["not_looked_into"] = said.unlooked.iter().map(ToString::to_string).collect();
            put_not_chosen(&mut answer, not_chosen.as_deref());
            let statement = self.said_anew(key, state, &mut answer);
            self.publications.update(key, &state.statement, |s| s.statement = statement);
            return Ok(Confirmation::Answered(answer));
        }
        if !request.price.admits() {
            self.publication_event(session, &draft, "refused", json!({"arm": "over_cap"}));
            return Ok(Confirmation::Answered(refused_json("over_cap", json!({"over": over_json(&request.price)}))));
        }
        let merges = match gate()? {
            Ok(merges) => merges,
            Err(stopped) => return Ok(Confirmation::Answered(stopped)),
        };
        // Never unsigned where a signature is owed (SP-14): the library
        // refuses it too, but the check here keeps `sent` from being said of
        // a frame that never leaves.
        match self.holds.signing_term(session) {
            Ok(_) => {}
            Err(refusal @ Refusal::Halt { name: Name::HEAD_UNREADABLE, .. }) => {
                self.publication_event(session, &draft, "refused", json!({"arm": "head_unreadable"}));
                return Ok(Confirmation::Answered(refused_json("head_unreadable", json!({"refusal": refusal.to_value()}))));
            }
            Err(refusal) => return Err(refusal),
        }
        self.publication_event(session, &draft, "sent", json!({}));
        // The send, under the session that stands — re-opened once where the
        // death signal met the write and the restart arm let it.
        let mut current: Arc<SessionEntry> = Arc::clone(session);
        let mut signed = signed;
        let mut sends = 0u32;
        let mut reopened = false;
        loop {
            sends += 1;
            let p = signed.publisher(&current);
            // The shot out until its ack is noted, the session its row's
            // writer, let go before a death at it ends the session
            // (`hold::WriteOut`; skep #1000).
            let out = self.holds.write_out(&current);
            let sent = out.noted(lib::send(&p, inputs, &mut request), |sent| {
                if let Sent::Acknowledged(ack) = sent {
                    self.holds.note_shot(&current, ack.at);
                }
            });
            // Whatever ends the call here, nobody knows whether the request
            // landed: the next confirm looks for it before it sends another.
            let left_open = |request: &lib::Request| self.publications.left_unanswered(key, &state.statement, Unanswered { statement: state.statement.clone(), inputs: inputs.clone(), request: request.clone(), not_chosen: not_chosen.clone(), merges: merges.clone() });
            let sent = sent.map_err(|f| {
                left_open(&request);
                self.fault(&current, call, f)
            })?;
            match sent {
                Sent::Acknowledged(ack) => return Ok(Confirmation::Acknowledged { session: current, ack, said: request.answer.as_ref().map(leak_gate::Answer::said), not_chosen, lacks: Vec::new(), merges }),
                Sent::NotLanded if sends < 2 => continue,
                Sent::NotLanded => {
                    let face = Halt::face(
                        "every answer to the publication's request was lost, and the board shows no version of it yet",
                        "a request that the board has received is carried out whatever becomes of its answer, so this one may still land",
                        "wait a moment, then confirm again under the same statement: that looks for the version first, and sends the request again only where the board shows none",
                    );
                    let refusal = Refusal::from(face).to_value();
                    left_open(&request);
                    self.publication_event(&current, &draft, "refused", json!({"arm": "other"}));
                    return Ok(Confirmation::Answered(refused_json("other", json!({"refusal": refusal}))));
                }
                Sent::Refused(PubRefusal::KeptPlaceMoved { index, draft: moved, race }) => {
                    let p = signed.publisher(&current);
                    let again = lib::look_again(&p, inputs, state.asked(false, true), &look.enumeration, &look.panel, None).map_err(|f| self.fault(&current, call, f))?;
                    return Ok(Confirmation::Answered(match again.restatement.clone() {
                        Some(restatement) => self.told_again(&current, key, state, again, |answer| {
                            *answer = restated_json(&restatement, race.as_ref(), None);
                        }),
                        None => self.refused(&current, &draft, PubRefusal::KeptPlaceMoved { index, draft: moved, race }),
                    }));
                }
                // The words were signed as the draft showed them by then: where
                // another hand moved them after the look, the board refuses the
                // signature, and that is a change to tell and no fault of the
                // composition's.
                Sent::Refused(refusal @ PubRefusal::OwnFault(OwnFault::Attest { .. })) => {
                    let p = signed.publisher(&current);
                    let again = lib::look_again(&p, inputs, state.asked(false, true), &look.enumeration, &look.panel, None).map_err(|f| self.fault(&current, call, f))?;
                    return Ok(Confirmation::Answered(match again.restatement.clone() {
                        Some(restatement) => self.told_again(&current, key, state, again, |answer| {
                            *answer = restated_json(&restatement, None, None);
                        }),
                        None => self.refused(&current, &draft, refusal),
                    }));
                }
                // THE LINEAGE RE-STATEMENT (B3-S11 P4): the board refused an
                // entry by its lineage — its words already carry its copy, or
                // its original stands retracted. The enumeration is read
                // again with that original left out, and what the version
                // now publishes re-stated for a fresh confirmation, nothing
                // sent: never the own-bug face alone.
                Sent::Refused(PubRefusal::Lineage { index, original, cause, race }) => {
                    let p = signed.publisher(&current);
                    let mut left_out = confirmed.left_out.clone();
                    left_out.insert(original.clone());
                    let first = look.enumeration.composed(inputs, &look.enumeration.answers, &left_out);
                    let first_panel = look.panel.composed(inputs, &first);
                    let again = lib::look_again(&p, inputs, state.asked(false, true), &first, &first_panel, None).map_err(|f| self.fault(&current, call, f))?;
                    let restatement = again.restatement.clone().unwrap_or_default();
                    self.publications.update(key, &state.statement, |s| s.left_out = left_out);
                    return Ok(Confirmation::Answered(self.told_again(&current, key, state, again, |answer| {
                        *answer = restated_json(&restatement, race.as_ref(), Some((index, &original, cause)));
                    })));
                }
                Sent::Refused(PubRefusal::SessionEnded) if !reopened => {
                    reopened = true;
                    // The death at the write: the session ended by the one
                    // sequence — the panels under it gone with it, `ended`
                    // said by the bus's watcher — and re-opened where the
                    // restart arm lets it.
                    let died = self.died(&current).to_value();
                    let Some(next) = died["reason"]["session"].as_str().and_then(|r| self.sessions.get(r)) else {
                        return Ok(Confirmation::Answered(refused_json("session_ended", json!({"reason": died["reason"]}))));
                    };
                    // The new session's token is compared with nothing: the
                    // request was looked through before this session was
                    // opened, so no word of it can hold a token nobody had in
                    // hand, and the request sent again is the one judged.
                    let dialed = std::mem::replace(&mut current, next);
                    signed = self.signed_within_call(&current, call)?;
                    let p = signed.publisher(&current);
                    match lib::landed(&p, inputs, &request, looked_for_by(inputs, &request)).map_err(|f| self.fault(&current, call, f))? {
                        Verdict::Passed(ack) => {
                            // The shot the ended session dialed landed: that
                            // session is its row's writer.
                            self.holds.note_shot(&dialed, ack.at);
                            return Ok(Confirmation::Acknowledged { session: current, ack, said: request.answer.as_ref().map(leak_gate::Answer::said), not_chosen, lacks: Vec::new(), merges });
                        }
                        Verdict::NotFound => continue,
                        Verdict::Anothers { member, missing } => return Ok(Confirmation::Answered(self.refused(&current, &draft, PubRefusal::Twin { member, missing: Some(missing) }))),
                        Verdict::MayAlreadyStand => {
                            left_open(&request);
                            return Ok(Confirmation::Answered(self.refused(&current, &draft, PubRefusal::MayAlreadyStand)));
                        }
                    }
                }
                Sent::Refused(refusal) => {
                    if refusal == PubRefusal::MayAlreadyStand {
                        left_open(&request);
                    }
                    return Ok(Confirmation::Answered(self.refused(&current, &draft, refusal)));
                }
            }
        }
    }

    /// Answers a re-statement that follows a refusal of the board's: the panel
    /// follows what `again` found, the event said, and the answer as `says`
    /// writes it, with the words that were not chosen.
    fn told_again(&self, session: &SessionEntry, key: &(String, u64), state: &PanelState, again: Look, says: impl FnOnce(&mut Value)) -> Value {
        let draft = state.draft();
        let not_chosen = lib::not_chosen(&again.inputs, &again.enumeration);
        self.publication_event(session, draft, "restated", json!({}));
        let mut answer = json!({});
        says(&mut answer);
        put_not_chosen(&mut answer, (!state.whole).then_some(&not_chosen[..]));
        let statement = self.said_anew(key, state, &mut answer);
        self.publications.update(key, &state.statement, |s| {
            s.statement = statement;
            s.answers = again.enumeration.answers.clone();
            s.inputs = again.inputs;
            s.enumeration = again.enumeration;
            s.panel = again.panel;
        });
        answer
    }

    /// Answers the acknowledgment: the standing panel dropped, the event said.
    pub(super) fn acknowledged(&self, session: &SessionEntry, key: &(String, u64), draft: &Address, ack: &Ack) -> Value {
        self.publications.published(key, draft, ack);
        self.publication_event(session, draft, "acknowledged", json!({"member": ack.member.to_string(), "edition": ack.edition.as_ref().map(ToString::to_string), "at": ack.at}));
        ack_json(ack)
    }

    /// Answers a typed refusal: the event said with its arm.
    fn refused(&self, session: &SessionEntry, draft: &Address, refusal: PubRefusal) -> Value {
        let (arm, members) = refusal_arm(&refusal);
        self.publication_event(session, draft, "refused", json!({"arm": arm}));
        refused_json(arm, members)
    }
}

/// The members of `publication.open` past the session, as the row reads them.
///
/// [`Shell::open_panel`] opens a panel from them. A member the call leaves
/// out is `None`: at a fresh open read as its field says, at a re-open the
/// panel's own, never compared ([`OpenArgs::differs_from`]).
pub(super) struct OpenArgs {
    /// The rendering draft.
    pub(super) draft: Address,
    /// The other drafts whose words the shot re-mints; none where `None`.
    pub(super) also: Option<Vec<Address>>,
    /// The published document, at the document form.
    pub(super) doc: Option<Address>,
    /// The parent account, at the mint form.
    pub(super) mint: Option<Address>,
    /// Whether the one write carries the edition claim; not where `None`.
    pub(super) claim: Option<bool>,
    /// The selection; the whole draft where none.
    pub(super) selection: Option<Vec<lib::Ispan>>,
    /// The person's notes documents; none where `None`.
    pub(super) notes: Option<Vec<Address>>,
    /// The person's drafts the page lists, which no step of the composition
    /// reads; the shell's own list where none.
    pub(super) readable_drafts: Option<Vec<Address>>,
    /// The person's published documents; the shell's own list where none.
    pub(super) published: Option<Vec<Address>>,
    /// Whether the panel carries a merge the draft's marker may not name.
    pub(super) merge_landing: bool,
}

impl OpenArgs {
    /// Returns whether a member the call passed differs from the panel's.
    ///
    /// `held` is the panel's inputs. A member left out is the panel's own and
    /// is never compared. `doc` and `mint` are compared each where passed, so a
    /// call of the other form differs; `claim` where passed; `also`, `notes`
    /// and `published` as the lists passed, in their order; and
    /// `readable_drafts` as a fresh open holds it, the draft joining it
    /// (`with_draft`). The selection is the caller's to compare: one that
    /// differs ends the hold (item 1 (a)).
    fn differs_from(&self, held: &lib::Inputs) -> bool {
        let differs = |passed: Option<&[Address]>, own: &[Address]| passed.is_some_and(|passed| passed != own);
        let readable = self.readable_drafts.clone().map(|drafts| with_draft(drafts, &self.draft));
        (self.doc.is_some() && self.doc != held.doc)
            || (self.mint.is_some() && self.mint != held.mint)
            || self.claim.is_some_and(|claim| claim != held.claim)
            || differs(self.also.as_deref(), &held.also)
            || differs(self.notes.as_deref(), &held.notes)
            || differs(readable.as_deref(), &held.readable_drafts)
            || differs(self.published.as_deref(), &held.published)
    }
}

/// Returns `drafts` with `draft` joining them last where they leave it out.
///
/// It is the list a panel reads as the person's drafts: a fresh open builds
/// the panel's list so, and a re-open compares a passed one so
/// ([`OpenArgs::differs_from`]).
fn with_draft(mut drafts: Vec<Address>, draft: &Address) -> Vec<Address> {
    if !drafts.contains(draft) {
        drafts.push(draft.clone());
    }
    drafts
}

/// What a re-open tells beside the panel; nothing at a fresh open.
#[derive(Debug, Default)]
pub(super) struct Reopened {
    /// The hold it comes back from, `{since}`, where it was held.
    hold: Option<Value>,
    /// What changed in the draft since its publisher was last told of it.
    restated: Option<Restatement>,
}

/// What [`Shell::confirm_standing`] answers.
pub(super) enum Confirmation {
    /// The request was acknowledged under `session` — the one the confirm
    /// began under, or the one re-opened in its place after a death at the
    /// write — and the panel still stands for the caller to drop
    /// ([`Shell::acknowledged`]); with what the check for secrets says of the
    /// words that went out, and, where a part was chosen, the words of the draft
    /// that stay behind; `lacks` what was typed into a draft published whole since a
    /// request whose answer was lost, and that is found now, and each merge that went out in them, its gaps settled.
    Acknowledged { session: Arc<SessionEntry>, ack: Ack, said: Option<Said>, not_chosen: Option<Vec<DraftStretch>>, lacks: Vec<DraftStretch>, merges: Vec<Settled> },
    /// The window parts that need an answer: the row's refusal to say
    /// (`publication.confirm`'s `inert`, `merge.land`'s own).
    Owed(Vec<OwedAnswer>),
    /// The re-statement or the typed refusal, as the row answers it.
    Answered(Value),
}

/// Returns where a request whose answer was lost is looked for: by the records of
/// the drafts whose own words it put in, by the edition claims where it was to make
/// a page and put in none, and else among the versions that can follow its base
/// (PUB-1811).
fn looked_for_by(inputs: &lib::Inputs, request: &lib::Request) -> Base {
    if request.ispans.iter().any(|r| inputs.is_named_draft(&r.origin)) {
        Base::Records
    } else if request.mint.is_some() {
        Base::EditionClaims
    } else {
        Base::Walk
    }
}

/// Returns the confirmation the open prices with: every private row OFF,
/// every window part a record names taken by its counterpart and every
/// other kept private — the widest request the defaults make.
pub(super) fn pricing_confirmed(e: &lib::Enumeration) -> Confirmed {
    let answers = e.windows.iter().flat_map(|w| w.parts.iter().enumerate().map(move |(k, part)| (w.key(k), if part.named() { OriginAnswer::Counterpart } else { OriginAnswer::KeepPrivate }))).collect();
    Confirmed { switches: Switches::default(), answers, left_out: BTreeSet::new() }
}

/// Returns the request the open prices the count over: the widest the
/// defaults make (`pricing_confirmed`), `None` where it is inert. It is
/// built with no price asked: the panel's price is the board's of this
/// request as switched ([`panel_price`]), asked where it is answered.
///
/// # Errors
///
/// The build's faults.
fn widest(p: &Publisher<'_>, inputs: &lib::Inputs, e: &lib::Enumeration, panel: &lib::Panel) -> Result<Option<lib::Request>, Fault> {
    Ok(match lib::build_unpriced(p, inputs, e, panel, &pricing_confirmed(e))? {
        Built::Request(request) => Some(*request),
        // Unpriced and unsent, it is not looked through, so none is refused.
        Built::Inert(_) | Built::Refused(_) => None,
    })
}

/// Returns the request the count prices a panel read again over.
///
/// It is the widest the defaults make (`widest`) over what the draft still
/// arranges, `None` where nothing of the selection stands to price: the next
/// build refuses it by name (`selection_not_arranged`).
///
/// # Errors
///
/// The build's other faults.
fn widest_arranged(p: &Publisher<'_>, inputs: &lib::Inputs, e: &lib::Enumeration, panel: &lib::Panel) -> Result<Option<lib::Request>, Fault> {
    match widest(p, inputs, e, panel) {
        Err(Fault::SelectionNotArranged { .. }) => Ok(None),
        priced => priced,
    }
}

/// Refuses an `also` that does not name the family's other drafts.
///
/// # Errors
///
/// `malformed_args` naming `also` where it repeats a draft or names `draft`,
/// the rendering draft.
fn admit_also(draft: &Address, also: &[Address]) -> Result<(), Refusal> {
    if also.iter().enumerate().any(|(k, a)| a == draft || also[..k].contains(a)) {
        return Err(Refusal::malformed("also"));
    }
    Ok(())
}

/// Returns an answer's key, `⟨ispan⟩.⟨part⟩`, as the part it names.
fn part_key(text: &str) -> Option<PartKey> {
    let (ispan, part) = text.split_once('.')?;
    Some(PartKey { ispan: ispan.parse().ok()?, part: part.parse().ok()? })
}

/// Returns the price of the standing panel as switched: the board's, asked
/// of the board in ONE read.
///
/// It is the panel's request (`PanelState`'s `base`: the open's, or the one a
/// later re-read built) with the lists the switches decide taken again —
/// the formatting line's marks into the member, each switched-on row's links
/// into its destination, the job list's retractions and the count's
/// read-withs, each entry's ends spelled as the build spells them
/// (`Request::switched`) — priced by the library ([`lib::price()`]): the
/// request's own shape judged there, and the board asked what it prices the
/// request at. `Price::default()`, which admits, where that build was inert
/// or found nothing of the selection: there is no request to ask about, and
/// no frame is sent.
///
/// # Errors
///
/// The price read's faults: no price is guessed where the board cannot be
/// asked.
fn panel_price(p: &Publisher<'_>, state: &PanelState) -> Result<lib::Price, Fault> {
    let Some(base) = &state.base else { return Ok(lib::Price::default()) };
    lib::price(p, &base.switched(&state.inputs, &state.enumeration, &state.panel, &state.switches))
}

// ── The shapes, as the page reads them ───────────────────────────────────

fn addresses_json(list: &[Address]) -> Value {
    Value::Array(list.iter().map(|a| Value::from(a.to_string())).collect())
}

fn span_json(s: &LinkSpan) -> Value {
    json!({"start": s.start, "width": s.width})
}

fn link_slots_json(v: &LinkValue) -> Value {
    json!({"from": v.from.iter().map(span_json).collect::<Vec<_>>(), "to": v.to.iter().map(span_json).collect::<Vec<_>>(), "ty": v.ty.iter().map(span_json).collect::<Vec<_>>(), "at": v.at})
}

pub(super) fn stored_ispan_json(s: &lib::StoredIspan) -> Value {
    json!({"chain": s.chain, "first": s.first, "width": s.width})
}

fn kind_json(kind: &RowKind) -> Value {
    match kind {
        RowKind::Own => json!("own"),
        RowKind::Notes => json!("notes"),
        RowKind::Private => json!("private"),
        RowKind::Public { read_with } => json!({"public": {"read_with": read_with}}),
    }
}

/// Returns a row's fold by type as the row answers it.
fn type_folds_json(folds: &[lib::TypeFold]) -> Vec<Value> {
    folds.iter().map(|t| json!({"ty": t.ty, "n": t.n, "far": t.far})).collect()
}

fn row_json(e: &lib::Enumeration, row: &lib::Row) -> Value {
    json!({
        "home": row.home.to_string(),
        "kind": kind_json(&row.kind),
        "label": render_inert(&String::from_utf8_lossy(&row.label)),
        "links": row.links.iter().map(|i| e.candidates[*i].link.to_string()).collect::<Vec<_>>(),
        "types": type_folds_json(&row.types),
        "line": {"p": row.line.p, "d": row.line.d, "c": row.line.c, "t": row.line.t, "u": row.line.u},
        "read_through": row.read_through,
        "unchanged": row.links.iter().filter(|i| e.candidates[**i].unchanged).map(|i| e.candidates[*i].link.to_string()).collect::<Vec<_>>(),
        "fold": {"unchanged": row.fold.unchanged, "changed": row.fold.changed},
        "changed_types": type_folds_json(&row.changed_types),
        "unchanged_types": type_folds_json(&row.unchanged_types),
    })
}

fn formatting_json(e: &lib::Enumeration, f: &lib::Formatting) -> Value {
    let removals: Vec<Value> = f
        .job_list()
        .iter()
        .map(|r| {
            json!({
                "record": r.record.to_string(),
                "mark": r.mark.to_string(),
                "mark_value": link_slots_json(&r.mark_value),
                "on_selection": r.on_selection,
                "spent": r.spent,
                "remake": r.remake.map(|i| e.candidates[i].link.to_string()),
                "original": r.original.as_ref().map(|o| o.link.to_string()),
                "rest": r.original.as_ref().map(|o| o.rest.iter().map(stored_ispan_json).collect::<Vec<_>>()).unwrap_or_default(),
            })
        })
        .collect();
    json!({"marks": f.marks.iter().map(|i| e.candidates[*i].link.to_string()).collect::<Vec<_>>(), "cut": f.cut, "removals": removals})
}

fn count_json(c: &lib::Count) -> Value {
    json!({"l": c.l, "n": c.n, "r": c.r, "e": c.e, "claim": c.claim, "read_with": addresses_json(&c.read_with), "supersede": addresses_json(&c.supersede)})
}

fn term_json(t: Term) -> &'static str {
    match t {
        Term::Ispans => "ispans",
        Term::Places => "places",
        Term::Links => "links",
        Term::Retract => "retract",
        Term::ReadWith => "read_with",
        Term::Originals => "originals",
        Term::Supersede => "supersede",
        Term::Stretches => "stretches",
        Term::Also => "also",
        Term::AlsoPlaces => "also_places",
        Term::Body => "body",
        Term::Values => "values",
        Term::Units => "units",
        Term::Reads => "reads",
        Term::Entries => "entries",
        Term::Bytes => "bytes",
    }
}

fn over_json(p: &lib::Price) -> Value {
    Value::Array(p.over.iter().map(|(term, by)| json!({"term": term_json(*term), "by": by})).collect())
}

fn price_json(p: &lib::Price) -> Value {
    json!({"lists": p.lists, "body": p.body, "values": p.values, "units": p.units, "reads": p.reads, "entry_reads": p.entry_reads, "bytes": p.bytes, "over": over_json(p)})
}

/// Returns `publication.price`'s answer: the price as a panel answers it,
/// and beside it the board's five budgets under the wire's own names — each
/// as the board's `publish_cost` answered it, `null` where the board was
/// not asked.
fn priced_json(p: &lib::Price) -> Value {
    let budget = |of: fn(&lib::Budgets) -> u64| p.budgets.as_ref().map(of);
    json!({
        "price": price_json(p),
        "read_budget": budget(|b| b.reads),
        "entry_budget": budget(|b| b.entries),
        "byte_budget": budget(|b| b.bytes),
        "unit_budget": budget(|b| b.units),
        "position_budget": budget(|b| b.positions),
    })
}

/// Returns an answer as the page spells it.
pub(super) fn answer_json(answer: OriginAnswer) -> &'static str {
    match answer {
        OriginAnswer::PublishFirst => "publish_first",
        OriginAnswer::Drop => "drop",
        OriginAnswer::KeepPrivate => "keep_private",
        OriginAnswer::Counterpart => "counterpart",
    }
}

/// Returns a window as the panel answers it, each part with the answers it
/// admits and, where a record names its words, the record and the
/// counterpart.
fn window_json(w: &lib::Window) -> Value {
    let parts: Vec<Value> = w
        .parts
        .iter()
        .enumerate()
        .map(|(k, part)| {
            let admits: Vec<&str> = [OriginAnswer::Counterpart, OriginAnswer::PublishFirst, OriginAnswer::Drop, OriginAnswer::KeepPrivate].into_iter().filter(|a| part.admits(*a)).map(answer_json).collect();
            let mut v = json!({"part": k, "from": stored_ispan_json(&part.span), "ordinal": part.ordinal, "admits": admits});
            if let (Some(record), Some(to)) = (&part.record, part.counterpart()) {
                v["record"] = json!(record.link.to_string());
                v["to"] = stored_ispan_json(&to);
            }
            v
        })
        .collect();
    json!({"ispan": w.ispan, "origin": w.origin.to_string(), "owner": w.owner, "i_start": w.i_start, "width": w.width, "parts": parts})
}

/// Returns what one window part's answer brings, as the panel and the count
/// answer it: `{ispan, part, marks, links, kept_marks}`.
fn part_counts_json(c: &lib::PartCounts) -> Value {
    json!({"ispan": c.part.ispan, "part": c.part.part, "marks": c.marks, "links": c.links, "kept_marks": c.kept_marks})
}

/// Returns the statement's count for one draft `also` names, as the panel
/// answers it: `{draft, passages}`.
fn inherited_json(i: &lib::Inherited) -> Value {
    json!({"draft": i.draft.to_string(), "passages": i.passages})
}

/// Returns one named draft's merge records the publication leaves out, as
/// the panel answers them: `{draft, n}`.
fn merge_records_json(m: &lib::MergeRecords) -> Value {
    json!({"draft": m.draft.to_string(), "n": m.n})
}

/// Returns a base's standing as the panel and the re-statement spell it.
fn standing_json(s: &Standing) -> &'static str {
    match s {
        Standing::AtHead => "at_head",
        Standing::Behind { .. } => "behind",
        Standing::First => "first",
        Standing::SupersededFirst { .. } => "superseded_first",
    }
}

/// Sets a base's standing on an answer that carries it, the panel, the
/// re-statement or the standing read: `standing`, and at `behind` `head`,
/// the trunk's newest member.
fn put_standing(answer: &mut Value, s: &Standing) {
    answer["standing"] = json!(standing_json(s));
    if let Standing::Behind { head } = s {
        answer["head"] = json!(head.to_string());
    }
}

/// Returns why the board records no base as `base_unrecorded` names it.
fn unrecorded_json(why: Unrecorded) -> &'static str {
    match why {
        Unrecorded::NoRecord => "no_record",
        Unrecorded::OtherChain => "other_chain",
        Unrecorded::FreeStanding => "free_standing",
    }
}

/// Returns stretches of a draft as every answer tells them: `{ordinal, width,
/// origin}`, and no word of them.
fn stretches_json(stretches: &[DraftStretch]) -> Value {
    stretches.iter().map(|s| json!({"ordinal": s.ordinal, "width": s.width, "origin": s.origin.to_string()})).collect()
}

/// Puts the words that were not chosen into an answer, where a part was: the
/// member's standing there says that one was.
pub(super) fn put_not_chosen(answer: &mut Value, not_chosen: Option<&[DraftStretch]>) {
    if let Some(not_chosen) = not_chosen {
        answer["not_chosen"] = stretches_json(not_chosen);
    }
}

/// Puts the stretches of the draft that a version found again lacks into its
/// acknowledgment, where there are any.
pub(super) fn put_lacks(answer: &mut Value, lacks: &[DraftStretch]) {
    if !lacks.is_empty() {
        answer["lacks"] = stretches_json(lacks);
    }
}

/// Returns the panel as `publication.open` answers it.
fn panel_json(state: &PanelState, price: &lib::Price, reopened: Reopened) -> Value {
    let e = &state.enumeration;
    let panel = &state.panel;
    let count = lib::count(panel, &state.switches, &state.inputs);
    let read_with: Map<String, Value> = panel.read_with.iter().map(|(set, stands)| (set.to_string(), Value::from(*stands))).collect();
    let mut v = json!({
        "statement": state.statement,
        "draft": state.draft().to_string(),
        "rows": panel.rows.iter().map(|r| row_json(e, r)).collect::<Vec<_>>(),
        "formatting": formatting_json(e, &panel.formatting),
        "read_with": Value::Object(read_with),
        "count": count_json(&count),
        "price": price_json(price),
        "windows": e.windows.iter().map(window_json).collect::<Vec<_>>(),
        "parts": panel.parts.iter().map(part_counts_json).collect::<Vec<_>>(),
        "inherited": panel.inherited.iter().map(inherited_json).collect::<Vec<_>>(),
        "merge_records": panel.merge_records.iter().map(merge_records_json).collect::<Vec<_>>(),
        "edition_links": panel.edition_links,
        "p3_stands": panel.p3_stands,
        "left_behind": addresses_json(&state.left_behind),
    });
    if let Some(unsettled) = &state.unsettled {
        v["unsettled"] = unsettled.clone();
    }
    if let Some(standing) = &state.standing {
        put_standing(&mut v, standing);
    }
    if let Some(hold) = reopened.hold {
        v["hold"] = hold;
    }
    put_not_chosen(&mut v, state.not_chosen().as_deref());
    if let Some(out) = &state.gone_out {
        v["already_published"] = gone_out_json(out);
    } else if let Some(out) = state.put_out.as_ref().filter(|out| out.stands_in_the_way(state.whole, state.outings.as_ref(), e)) {
        v["already_published"] = out.json(e);
    } else if let Some(restated) = &reopened.restated {
        v["restated"] = restated_json(restated, None, None);
    }
    v
}

fn via_json(via: AckVia) -> &'static str {
    match via {
        AckVia::Answer => "answer",
        AckVia::Twin => "twin",
        AckVia::Records => "records",
        AckVia::Walk => "walk",
        AckVia::EditionClaim => "edition_claim",
    }
}

/// Returns the acknowledgment as `publication.confirm` answers it.
fn ack_json(ack: &Ack) -> Value {
    json!({"outcome": "acknowledged", "member": ack.member.to_string(), "edition": ack.edition.as_ref().map(ToString::to_string), "claim": ack.claim, "supersede": addresses_json(&ack.supersede), "at": ack.at, "via": via_json(ack.via)})
}

/// Returns the acknowledgment's `via` as the rows spell it.
pub(super) fn via_name(via: AckVia) -> &'static str {
    via_json(via)
}

fn placement_json(p: &Placement) -> Value {
    match p {
        Placement::Whole { ordinal } => json!({"whole": {"ordinal": ordinal}}),
        Placement::Places(ordinals) => json!({"places": ordinals}),
        Placement::Split(pieces) => json!({"split": pieces.iter().map(|(o, f, w)| json!([o, f, w])).collect::<Vec<_>>()}),
        Placement::Absent => json!("absent"),
    }
}

fn race_json(race: &RaceKey) -> Value {
    json!({"at": race.at, "key": race.key, "signed": race.signed})
}

/// Returns the re-statement as `publication.confirm` answers it: with the
/// race's key where one follows the refusal, and the entry the board refused
/// by its lineage — its index, its original and the cause — where that
/// refusal left it out.
pub(super) fn restated_json(r: &Restatement, race: Option<&RaceKey>, lineage: Option<(u64, &Address, LineageCause)>) -> Value {
    let mut v = json!({
        "outcome": "restated",
        "left": addresses_json(&r.left),
        "superseded": addresses_json(&r.superseded),
        "came": addresses_json(&r.came),
        "removals_undone": addresses_json(&r.removals_undone),
        "removals_came": addresses_json(&r.removals_came),
        "selection": r.selection.iter().map(|(ispan, placement)| json!({"ispan": ispan, "placement": placement_json(placement)})).collect::<Vec<_>>(),
    });
    if !r.parts.is_empty() {
        v["parts"] = json!(r.parts.iter().map(|(key, record)| json!({"ispan": key.ispan, "part": key.part, "record": record.as_ref().map(ToString::to_string)})).collect::<Vec<_>>());
    }
    if let Some((entry, original, cause)) = lineage {
        v["left_out"] = json!([{"entry": entry, "original": original.to_string(), "cause": cause.token()}]);
    }
    if let Some(race) = race {
        v["race"] = race_json(race);
    }
    if let Some(base) = &r.base {
        v["base"] = json!(base.to_string());
    }
    if let Some(standing) = &r.standing {
        put_standing(&mut v, standing);
    }
    if let Some(marker) = &r.marker {
        v["marker"] = marker.as_ref().map_or(Value::Null, marker_json);
    }
    if !r.added.is_empty() {
        v["added"] = stretches_json(&r.added);
    }
    if !r.windows.is_empty() {
        v["windows"] = r.windows.iter().map(window_json).collect();
    }
    v
}

/// Returns the sets each private row OFF leaves private, with their counts,
/// the panel composed under `answers` (the merge record's §1.5: `merge.land`
/// names each set left private after the act).
pub(super) fn left_private_json(state: &PanelState, answers: &BTreeMap<PartKey, OriginAnswer>, switches: &Switches) -> Value {
    let composed = state.enumeration.composed(&state.inputs, answers, &state.left_out);
    let panel = state.panel.composed(&state.inputs, &composed);
    Value::Array(panel.rows.iter().filter(|r| !matches!(r.kind, RowKind::Public { .. }) && !switches.on.contains(&r.home) && !r.links.is_empty()).map(|r| json!({"set": r.home.to_string(), "links": r.links.len()})).collect())
}

fn inert_json(inert: &Inert) -> Value {
    match inert {
        Inert::Unanswered(owed) => json!({"unanswered": owed.iter().map(|o| json!({"ispan": o.part.ispan, "part": o.part.part, "named": o.named})).collect::<Vec<_>>()}),
        Inert::PublishFirst(parts) => json!({"publish_first": parts.iter().map(|k| json!({"ispan": k.ispan, "part": k.part})).collect::<Vec<_>>()}),
        Inert::Unchanged => json!("unchanged"),
        Inert::Empty => json!("empty"),
    }
}

/// Returns the members of the arm `inert`. Where nothing would change, the version
/// that holds it all already is named, for whoever lost the answer that named it.
fn inert_members(inert: &Inert, inputs: &lib::Inputs) -> Value {
    let mut members = json!({"inert": inert_json(inert)});
    if let (Inert::Unchanged, Some(doc), Some((base, _))) = (inert, &inputs.doc, &inputs.base) {
        if base != doc {
            members["member"] = json!(base.to_string());
            members["doc"] = json!(doc.to_string());
        }
    }
    members
}

fn missing_json(m: &Missing) -> Value {
    match m {
        Missing::Copy(i) => json!({"copy": i}),
        Missing::Retraction(i) => json!({"retraction": i}),
    }
}

fn own_fault_json(f: &OwnFault) -> Value {
    match f {
        OwnFault::StrayPlace { index, draft } => json!({"kind": "stray_place", "index": index, "draft": draft.to_string()}),
        OwnFault::Deposit { code, index, detail } => json!({"kind": "deposit", "code": code, "index": index, "detail": detail}),
        OwnFault::Shot { code } => json!({"kind": "shot", "code": code}),
        OwnFault::Attest { detail } => json!({"kind": "attest", "detail": detail}),
        OwnFault::Budget { detail } => json!({"kind": "budget", "detail": detail}),
    }
}

/// Returns where a thing that the check for secrets tells stands: its draft, its
/// line and its position, each where it has one.
fn placed(place: Option<&Place>) -> (Option<String>, Option<u64>, Option<u64>) {
    match place {
        Some(Place::Draft { draft, line, position }) => (Some(draft.to_string()), *line, *position),
        Some(Place::File { line, .. }) => (None, *line, None),
        Some(Place::Text { line, .. }) => (None, Some(*line), None),
        Some(Place::Between { .. } | Place::Thing(_)) | None => (None, None, None),
    }
}

/// Returns what the owner lets pass, each by its kind, its place and `by`, the
/// line that lets it.
fn let_pass_json(let_pass: &[LetPass]) -> Value {
    let one = |one: &LetPass| {
        let (draft, line, position) = placed(Some(&one.place));
        json!({"kind": one.told(), "draft": draft, "line": line, "position": position, "by": one.by.to_string()})
    };
    let_pass.iter().map(one).collect()
}

/// Puts what the check for secrets says of words that went out into their
/// acknowledgment: `let_pass`, `not_looked_into`, and `none_found`, the sentence
/// where nothing was found and `null` where something was let pass.
pub(super) fn put_checked(answer: &mut Value, said: Option<&Said>) {
    let Some(said) = said else { return };
    answer["let_pass"] = let_pass_json(&said.let_pass);
    answer["not_looked_into"] = said.unlooked.iter().map(ToString::to_string).collect();
    answer["none_found"] = json!(said.none_found());
}

/// Returns what the check for secrets stopped a publication by, as the
/// members of the `leak_gate` arm: every match and everything not judged at
/// its place, and no word of a secret (`PATTERNS.md`, SP-15).
pub(super) fn leak_gate_json(stopped: &Stopped) -> Value {
    let matches = stopped.matches.iter().map(|one| {
        let (draft, line, position) = placed(Some(&one.place));
        json!({"kind": one.kind.told(), "draft": draft, "line": line, "position": position})
    });
    let not_judged = stopped.unjudged.iter().map(|one| {
        let (draft, line, position) = placed(one.place());
        json!({"what": one.to_string(), "draft": draft, "line": line, "position": position})
    });
    json!({
        "matches": matches.collect::<Vec<_>>(),
        "not_judged": not_judged.collect::<Vec<_>>(),
        "not_looked_into": stopped.unlooked.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "let_pass": let_pass_json(&stopped.let_pass),
        "lines": leak_gate::lines_read(&stopped.lines),
        "published": match &stopped.out {
            Out::Nothing | Out::Made(_) => json!(false),
            Out::Published(_) => json!(true),
            Out::NotKnown(_) | Out::Sent(_) => Value::Null,
        },
        "list": leak_gate::LIST,
        "version": leak_gate::VERSION,
        "acts": stopped.acts(),
    })
}

/// Returns a refusal's arm as the page faces it, and the arm's members.
pub(super) fn refusal_arm(refusal: &PubRefusal) -> (&'static str, Value) {
    match refusal {
        PubRefusal::Twin { member, missing } => ("twin", json!({"member": member.to_string(), "missing": missing.as_ref().map(missing_json)})),
        PubRefusal::KeptPlaceMoved { index, draft, race } => ("kept_place_moved", json!({"index": index, "draft": draft.to_string(), "race": race.as_ref().map(race_json)})),
        PubRefusal::UnownedDraft { draft } => ("unowned_draft", json!({"draft": draft.to_string()})),
        PubRefusal::NotOwner { addr } => ("not_owner", json!({"addr": addr.as_ref().map(ToString::to_string)})),
        PubRefusal::ClaimRefused { edition } => ("claim_refused", json!({"edition": edition.as_ref().map(ToString::to_string)})),
        PubRefusal::SupersedeRefused { index, cause } => {
            let head = match cause {
                SupersedeCause::HeadMoved { head } => head.as_ref().map(ToString::to_string),
                _ => None,
            };
            ("supersede_refused", json!({"index": index, "detail": cause.token(), "head": head}))
        }
        PubRefusal::LeakGate(stopped) => ("leak_gate", leak_gate_json(stopped)),
        PubRefusal::WindowWithheld { origin } => ("window_withheld", json!({"origin": origin.as_ref().map(ToString::to_string)})),
        PubRefusal::NeedsSignedSession => ("needs_signed_session", json!({})),
        PubRefusal::NoSuchDocument => ("no_such_document", json!({})),
        PubRefusal::OlderBoard { detail } => ("older_board", json!({"detail": detail})),
        PubRefusal::HeadUnreadable => ("head_unreadable", json!({})),
        PubRefusal::SessionEnded => ("session_ended", json!({})),
        PubRefusal::BudgetRace { detail } => ("budget_race", json!({"detail": detail})),
        PubRefusal::MayAlreadyStand => ("may_already_stand", json!({})),
        PubRefusal::BaseSuperseded { first } => ("base_superseded", json!({"first": first.to_string()})),
        PubRefusal::ListTooLong { doc, detail } => ("list_too_long", json!({"doc": doc.to_string(), "detail": detail})),
        // The confirm answers a lineage refusal by its re-statement
        // (`Shell::confirm_standing`); the arm's members are its own.
        PubRefusal::Lineage { index, original, cause, race } => ("lineage", json!({"index": index, "original": original.to_string(), "cause": cause.token(), "race": race.as_ref().map(race_json)})),
        PubRefusal::OwnFault(fault) => ("own_fault", json!({"fault": own_fault_json(fault)})),
        PubRefusal::Other(halt) => ("other", json!({"refusal": Refusal::from(halt.clone()).to_value()})),
    }
}

/// Returns a refusal as `publication.confirm` answers it: `{outcome:
/// refused, arm, …}`, the arm's members beside it.
pub(super) fn refused_json(arm: &str, members: Value) -> Value {
    let mut v = json!({"outcome": "refused", "arm": arm});
    if let Value::Object(members) = members {
        for (k, value) in members {
            v[k] = value;
        }
    }
    v
}
