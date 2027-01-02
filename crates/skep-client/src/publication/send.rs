//! The send of a built publication, and the faces of its answer.
//!
//! It is the link-sets design §5.7 and wire.md §The publish shot and
//! head-float, with the refusal table. The frame goes through `Board::op`
//! under the session's token with the request's `id`; its `attest` is the
//! entry frame over the body the one body builder composed from the request
//! as built — never a body the lists do not match — under `H.1`'s pair.
//!
//! **Never unsigned where a signature is owed.** A board whose head record
//! stands and cannot be read halts the send naming why, claimed or not
//! (`Board::board_head`; SP-14), and a claimed board serving no head record
//! answers [`Refusal::HeadUnreadable`], the halt's data, never a warning: no
//! frame leaves either. A board no one has claimed, serving no head record,
//! alone takes the frame without an `attest`. The board's own
//! `attestation_invalid:board_unavailable` — its head owed past that read,
//! or a record its own build does not read (wire.md §Credential refusals) —
//! answers [`Refusal::HeadUnreadable`] too, never this library's fault: the
//! frame was refused, nothing was published, and a retry is admitted once
//! the board holds a head it reads. A frame sent unsigned to a board read
//! as no one's and refused `attestation_required` met a claim that landed
//! past that read, its head written: the board refused it before its
//! transaction (wire.md §Credential refusals, a reorder), so the head is
//! read again and the same request sent ONCE more, signed over that pair,
//! its answer a signed frame's; a second read that finds no head to sign
//! over answers [`Refusal::HeadUnreadable`], nothing sent.
//!
//! **The `id` policy.** The same `id` on the same session for a lost answer:
//! one re-ask after a transport fault, which a pending frame answers when its
//! turn comes and a committed write answers from its memo. A refusal is not
//! memoized, so a request re-composed or re-signed — the one re-sign, and
//! the one signed send after a claim — takes a fresh `id`. After
//! `500 internal_panic`, a dead session or a second transport fault the board
//! is read first — the landed test — before any re-send, never the memo
//! alone.
//!
//! **A value that the owner let pass** is held against their lines once more
//! before each send, the re-ask among them: one taken back meanwhile stops the
//! publication there (PUB-2917).
//!
//! **The refusal family**, each a typed arm with its `site`:
//! `already_published` → the landed test on the member it names — pass, the
//! acknowledgment (the twin read as the ack); fail, the twin face's data;
//! `kept_place_moved` → the entry, THE DRAFT that no longer honours the
//! place (`site.addr`: the rendering draft, or a draft `also` names — each
//! re-windowed in the one commit, skep #739 — and the rendering draft where
//! an older board names none) and the race's key, the feed's newest row
//! under THAT draft since the request's reads and its `key`, for the
//! caller's re-read and re-statement; `stray_place_unrecorded`, naming the
//! draft alike → this library's own bug; `publication_over_budget` → the
//! request's price read again: the price is the board's own, asked at the
//! build, so where it admitted the request the board has moved since — a
//! race, the caller builds again — and where it did not, the request was
//! sent past the board's own price, which is the caller's fault and never
//! a race;
//! `not_owner` naming the draft → the unowned draft, named; `not_owner` on
//! `doc` or the account → named too; `claim_refused` → the edition named
//! already holds a member, so the claim is a first version's no longer
//! (skep #692) — the caller sends the shot without it; `supersede_refused`
//! → the entry and its cause typed, `head_moved` carrying the trunk's head
//! the board refused the whole publication against — the caller composes
//! again on it, nothing re-sent — never this library's fault (the merge
//! bridge lane); `old_refused` with `superseded` or `retracted` → THE
//! LINEAGE arm: the entry, the original it names and the cause — its words
//! already carry its copy, or the original stands retracted — with the
//! race's key where a claim or a retraction of the person's naming the
//! original came after the request's reads, so the caller reads again,
//! leaves the entry out and re-states, never this library's fault alone
//! (B3-S11 P4); the deposit tokens otherwise → own-bug arms with their
//! entry and detail; `attestation_invalid:signature`
//! → one re-sign with the skipped deposits dropped — presence re-read for
//! every `retract`, `read_with` and `supersede` entry — under a fresh `id`;
//! `attestation_required` at a frame sent unsigned → the one signed send
//! above, under a fresh `id`;
//! `attestation_invalid:board_unavailable` → the board's own state, the head
//! arm above; every other `attestation_*` token, `attestation_required` at a
//! signed frame among them → the library's own fault;
//! `unparseable` on a request carrying an optional member → the older-board
//! arm; `poisoned`, a board that has halted → the landed test, as after a lost
//! answer, and else that halt; `base_superseded` → the board's refusal of a request naming NO base
//! while `doc` holds a member — a shape this library never sends at the
//! document form, where the request's base is the one `draft_base` read (a
//! draft begun from the bare document lands as the first member's daughter,
//! told as its standing), so the arm stands for a raw caller of this
//! library, naming the trunk's first member; the shot's own table's other
//! codes → the library's own fault; `withheld`, `signed_session_required`,
//! `doc_not_registered` as the merge names them; everything else the board's
//! refusal verbatim.

use serde_json::Value;
use skep_address::Address;
use skep_identity::{entry_frame, BoardTerm, DocTerm};

use crate::address::parse_address;
use crate::board::frames;
use crate::board::{acked_addr, acked_at, Answer, BoardHead, ChangesAnswer, ChangesQuery, Rejection, Site, T_RETRACTION};
use crate::halt::{Halt, HALTED};
use crate::allow::Lines;
use crate::leak_gate::{Out, Stopped};
use crate::sign::sig_hex;

use super::landed::{landed_with, Base, Missing, Verdict};
use super::panel::read_with_stands;
use super::request::{claimed_by_own, AlsoPlaces, Request};
use super::{home_of_link, owned_by, trunk_of, Door, Fault, Inputs, Publisher};

/// How the acknowledgment was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckVia {
    /// The board's answer to the frame.
    Answer,
    /// `already_published` read as the acknowledgment: the landed test
    /// passed at the member the refusal named.
    Twin,
    /// A lost answer: the draft's records named the member.
    Records,
    /// A lost answer: the walk from the base found the member.
    Walk,
    /// A lost answer at the mint form: the edition claim named the edition.
    EditionClaim,
}

/// The acknowledgment: the member, its position, the edition where the
/// request minted one, and whether the claim rode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ack {
    /// The member minted — `E.1` of the edition at the mint form.
    pub member: Address,
    /// The commit's position.
    pub at: u64,
    /// The edition minted, at the mint form.
    pub edition: Option<Address>,
    /// How it was reached.
    pub via: AckVia,
    /// Whether the edition claim rode in the write — the request's own
    /// `claim`, echoed (skep #692).
    pub claim: bool,
    /// The daughters the write claimed superseded — the request's
    /// `supersede` as sent, each one claim in the commit, `in_claims` at the
    /// daughter answering the member (the merge bridge lane). A daughter an
    /// active claim of the person's own already named was dropped before
    /// the send and is not among them.
    pub supersede: Vec<Address>,
}

/// Why the board refused a `supersede` entry — its `detail` (wire.md
/// §Rejection codes, `supersede_refused`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupersedeCause {
    /// `head_moved`: a member stands and the request's base is not the
    /// trunk's head, so the shot would mint the base's daughter — the whole
    /// list refused ahead of every entry's own check, nothing committed
    /// (the plan's (6)). The caller composes again on the head.
    HeadMoved {
        /// The trunk's head, `site.addr`, the head to compose again on.
        head: Option<Address>,
    },
    /// `not_member`: the daughter is no registered version member of `doc`'s
    /// own chain — the trunk itself, a document or member outside the chain,
    /// an element address, a member not yet minted, or any entry at the mint
    /// form.
    NotMember,
    /// `base`: the daughter is the member the shot appends to.
    Base,
    /// `duplicate`: a second entry naming one daughter, at the second.
    Duplicate,
}

impl SupersedeCause {
    /// Returns the cause a `supersede_refused` rejection's `detail` names,
    /// `head_moved` carrying the head `site.addr` names; `None` for a detail
    /// this client does not know.
    pub(crate) fn of(detail: Option<&str>, site: &Site) -> Option<SupersedeCause> {
        Some(match detail? {
            "head_moved" => SupersedeCause::HeadMoved { head: site.addr.as_deref().and_then(parse_address) },
            "not_member" => SupersedeCause::NotMember,
            "base" => SupersedeCause::Base,
            "duplicate" => SupersedeCause::Duplicate,
            _ => return None,
        })
    }

    /// Returns the cause's `detail` token as the wire spells it.
    pub fn token(&self) -> &'static str {
        match self {
            SupersedeCause::HeadMoved { .. } => "head_moved",
            SupersedeCause::NotMember => "not_member",
            SupersedeCause::Base => "base",
            SupersedeCause::Duplicate => "duplicate",
        }
    }
}

/// Why the board refused an entry by its lineage — `old_refused`'s `detail`
/// (wire.md §Rejection codes, `old_refused`; the composite publication's
/// validation (3)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineageCause {
    /// `superseded`: an active claim of the person's names a public
    /// successor whose ends already cover every word the entry publishes —
    /// its copy is there.
    Superseded,
    /// `retracted`: the original stands retracted.
    Retracted,
}

impl LineageCause {
    /// Returns the cause an `old_refused` rejection's `detail` names; `None`
    /// for every other detail, which is this library's own fault.
    pub(crate) fn of(detail: Option<&str>) -> Option<LineageCause> {
        match detail? {
            "superseded" => Some(LineageCause::Superseded),
            "retracted" => Some(LineageCause::Retracted),
            _ => None,
        }
    }

    /// Returns the cause's `detail` token as the wire spells it.
    pub fn token(self) -> &'static str {
        match self {
            LineageCause::Superseded => "superseded",
            LineageCause::Retracted => "retracted",
        }
    }
}

/// The race's key: the feed's newest row since the request's reads under
/// the document a refusal's change lies in — at `kept_place_moved` the draft
/// the refusal names, the rendering draft or a draft `also` names; at a
/// lineage refusal the home of the claim or the retraction that came after
/// those reads — and whose it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaceKey {
    /// The row's position.
    pub at: u64,
    /// The row's `key` — a fingerprint, `bare`, `system`; `None` where lost
    /// or where the row is a signed entry.
    pub key: Option<String>,
    /// Whether the row carries its own `attest`.
    pub signed: bool,
}

/// This library's own faults (A-288's own-bug class): nothing a person can
/// act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnFault {
    /// `stray_place_unrecorded` at the `ispans` entry, in the draft named.
    StrayPlace {
        /// The entry.
        index: u64,
        /// The draft being re-windowed at the place — the rendering draft,
        /// or one `also` names (`site.addr`; the rendering draft where an
        /// older board names none).
        draft: Address,
    },
    /// One of the deposit tokens at an entry — `old_refused` at any cause
    /// but the lineage's.
    Deposit {
        /// The code.
        code: String,
        /// The entry in its own list.
        index: Option<u64>,
        /// The cause, where the code carries one.
        detail: Option<String>,
    },
    /// The shot's own table refused the frame's substance — `base_superseded`
    /// aside, [`Refusal::BaseSuperseded`], and `too_many_ispans` where it
    /// names the document whose list is full, [`Refusal::ListTooLong`].
    ///
    /// `too_many_values` is among them, and is this arm whatever the
    /// request's price said: it is no race. The board refuses it for the
    /// distinct positions the draft-native ispans name, which are the
    /// request's own arithmetic, or for the units they are staged as, which
    /// are counted off stored values — and a stored value never changes, so
    /// the ispans of a request built from the draft's image, each position
    /// holding its value, come to the same figures at the price and at the
    /// send. After a price that admitted the request it means the frame
    /// sent was not the frame priced, or the board's budgets changed
    /// between the two (another build behind the same address); after one
    /// that did not, that the request was sent past the board's own
    /// figures. Either way the fault is on this side of the wire.
    Shot {
        /// The code.
        code: String,
    },
    /// The frame's attest refused: the signature twice, or with no skipped
    /// deposit to drop, or any other `attestation_*` token but two —
    /// `board_unavailable`, the board's own state
    /// ([`Refusal::HeadUnreadable`]), and `attestation_required` at a frame
    /// sent unsigned, which is sent once more, signed.
    Attest {
        /// The detail.
        detail: Option<String>,
    },
    /// `publication_over_budget` where the board's own price, asked at the
    /// build, had refused the request too: it was sent past a price that
    /// did not admit it.
    Budget {
        /// The daemon's detail.
        detail: Option<String>,
    },
}

/// The refusals the send answers, each with what its face needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// `already_published` at a member that fails the landed test: another's
    /// commit — the twin face.
    Twin {
        /// The member the words are published in.
        member: Address,
        /// What the member lacks of this request, where it holds the ispans.
        missing: Option<Missing>,
    },
    /// `kept_place_moved`: a draft the commit re-windows moved the entry's
    /// words since its place was read — the caller re-reads and re-states.
    KeptPlaceMoved {
        /// The `ispans` entry.
        index: u64,
        /// The draft that no longer honours the place — the rendering
        /// draft, or one `also` names, each re-windowed in the one commit
        /// (`site.addr`; the rendering draft where an older board names
        /// none).
        draft: Address,
        /// Whose write moved them, where the feed tells: the newest row
        /// under `draft` since the request's reads.
        race: Option<RaceKey>,
    },
    /// `old_refused` with `superseded` or `retracted`: the board refused the
    /// entry by its lineage, the whole publication with it and nothing
    /// committed (B3-S11 P4). The caller reads again, leaves the original
    /// out ([`super::Confirmed::left_out`]) and re-states what the version
    /// now publishes — never this library's fault alone.
    Lineage {
        /// The entry in `links`, `site.index`.
        index: u64,
        /// The original the entry names as its `old`.
        original: Address,
        /// The cause, `detail`.
        cause: LineageCause,
        /// Where a change of the person's since the request's reads explains
        /// it — a claim naming the original, or its retraction — the newest
        /// row under that change's home since those reads; `None` where no
        /// such change stands, the panel having offered the original by
        /// mistake.
        race: Option<RaceKey>,
    },
    /// `not_owner` naming a draft the request names — the rendering draft,
    /// or one `also` names: a publication keeps its records in the drafts
    /// whose words it re-mints, each of which must be the person's own.
    UnownedDraft {
        /// The draft at fault.
        draft: Address,
    },
    /// `not_owner` naming `doc` or the account.
    NotOwner {
        /// The address named.
        addr: Option<Address>,
    },
    /// `claim_refused`: the edition `doc` names already holds a member, so
    /// the edition claim — a first version's alone — is refused; the caller
    /// sends the shot without it. The board judges the edition's members,
    /// never this library.
    ClaimRefused {
        /// The edition, `site.addr`.
        edition: Option<Address>,
    },
    /// `supersede_refused`: the board refused a `supersede` entry, the whole
    /// publication with it and nothing committed — the plan's judgement of
    /// the daughters, never this library's frame (the merge bridge lane). At
    /// `head_moved` the trunk's head moved under the request, so the shot
    /// would have landed as a daughter: the arm crosses as the board answered
    /// it, nothing re-sent, and the caller composes the publication again on
    /// the head the cause names.
    SupersedeRefused {
        /// The entry in `supersede`, `site.index` — 0 at `head_moved`, the
        /// list refused whole.
        index: u64,
        /// The cause, `detail`.
        cause: SupersedeCause,
    },
    /// `withheld`: a window's origin is not readable to the session.
    WindowWithheld {
        /// The origin's document.
        origin: Option<Address>,
    },
    /// `signed_session_required`: the session is bare.
    NeedsSignedSession,
    /// `doc_not_registered`.
    NoSuchDocument,
    /// `unparseable` on a request carrying an optional member: the board may
    /// run an older skep than this client; nothing was published.
    OlderBoard {
        /// The board's detail.
        detail: Option<String>,
    },
    /// The board holds no head record it signs against: never sent unsigned,
    /// and nothing published.
    ///
    /// It answers a claimed board serving no head record, no frame sent; the
    /// board's own refusal of the frame,
    /// `attestation_invalid:board_unavailable` — its head owed past this
    /// library's read, or a record its own build does not read (SP-14); and
    /// a frame sent unsigned and refused `attestation_required` where the
    /// head read again serves no record to sign over, nothing sent after it.
    /// A record that stands and this library cannot read is the read's halt
    /// ([`Fault::Halt`]), never sent either.
    HeadUnreadable,
    /// The death signal: the session ended before or at the write. The
    /// caller opens a session and runs the landed test before any re-send.
    SessionEnded,
    /// `publication_over_budget` where the request's price admitted it: the
    /// board priced it inside its budgets at the build and past one at the
    /// send, so its state moved between the two — or the request carries
    /// no price of the board's at all, a default one admitting.
    BudgetRace {
        /// The daemon's detail.
        detail: Option<String>,
    },
    /// A minting records-less request whose answer was lost and whose
    /// edition claim no read finds: the publication may already stand.
    MayAlreadyStand,
    /// `base_superseded`: the request named no base and the board holds
    /// `doc`'s first member — the birth shape once the chain has opened;
    /// nothing was published. A request this library builds at the document
    /// form always names its base, the one read off the board, and a draft
    /// begun from the bare document lands as the first member's daughter
    /// ([`super::Standing::SupersededFirst`]), so the arm is reached by a raw
    /// caller of this library alone.
    BaseSuperseded {
        /// The first member of the request's `doc`, `⟨doc⟩.1`.
        first: Address,
    },
    /// `too_many_ispans` naming a site: the commit would leave one document's
    /// ispan list past the most a list holds (wire.md §The publish shot and
    /// head-float). Nothing was published, and the same words in fewer, wider
    /// ispans are admitted. The code with no site is the placement's budget,
    /// this library's own fault ([`OwnFault::Shot`]).
    ListTooLong {
        /// The document whose list it is, `site.addr`: the one published
        /// into, a draft whose words the commit re-mints, or a home of the
        /// links it deposits.
        doc: Address,
        /// The board's detail: the count the list would have come to, beside
        /// the most it holds.
        detail: Option<String>,
    },
    /// The check for secrets stopped the publication: a match in words that
    /// would go public for the first time, or something it could not judge.
    ///
    /// It answers the build, before a price is asked and before any frame is
    /// sent, so nothing was published (`leak_gate`).
    LeakGate(Stopped),
    /// This library's own fault.
    OwnFault(OwnFault),
    /// The board's refusal, verbatim.
    Other(Halt),
}

/// What the send answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sent {
    /// The publication committed.
    Acknowledged(Ack),
    /// The board refused, or the composition did.
    Refused(Refusal),
    /// The answer was lost and the board says nothing committed: the caller
    /// re-sends the same request.
    NotLanded,
}

/// The shot's own table's codes, each the library's own fault —
/// `base_superseded` aside, its own arm ([`Refusal::BaseSuperseded`]);
/// `too_many_ispans` where it names no site, the placement's budget, and
/// [`Refusal::ListTooLong`] where it names one; `too_many_values` for either
/// of its causes, the positions or the units, which no race can raise
/// ([`OwnFault::Shot`]).
///
/// This list and the next are kept by hand, and this module's suite holds each
/// code of the wire's own table to the arm it comes out as, so a code the wire
/// gains is a red test and never a silent [`Refusal::Other`].
pub(super) const SHOT_CODES: [&str; 8] = ["base_not_in_chain", "base_extent_too_large", "bad_ispan", "dangling_source", "source_not_registered", "too_many_ispans", "too_many_values", "private_source_versionless"];

/// The seven deposit tokens: the six lists' and the rider's — `old_refused`
/// among them where its cause is no lineage's ([`LineageCause`]).
pub(super) const DEPOSIT_CODES: [&str; 7] = ["link_home_refused", "old_refused", "duplicate_original", "read_with_in_links", "retract_refused", "original_refused", "read_with_refused"];

/// Returns the codes of the wire's table of the shot's refusals, each once, in
/// its order (wire.md §The publish shot and head-float, "The shot's
/// refusals").
///
/// They are read off `docs/wire.md` as it stands at test time — the first cell
/// of each row, a cell of several codes naming each — for the two suites that
/// hold a client's own list of codes to it, this one's and the merge's.
///
/// # Panics
///
/// Panics where the document holds no such table.
#[cfg(test)]
pub(crate) fn wire_shot_codes() -> Vec<String> {
    let wire = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/wire.md")).expect("the wire document");
    let (_, after) = wire.split_once("\nThe shot's refusals. Each commits nothing.\n").expect("the table's heading");
    let rows = after.lines().skip_while(|line| !line.starts_with('|')).take_while(|line| line.starts_with('|')).skip(2);
    let mut codes: Vec<String> = Vec::new();
    for row in rows {
        let cell = row.split('|').nth(1).expect("a first cell");
        for code in cell.split('`').skip(1).step_by(2) {
            if !codes.iter().any(|known| known == code) {
                codes.push(code.to_string());
            }
        }
    }
    assert!(!codes.is_empty(), "the table names no code");
    codes
}

/// Sends the request, once, with its arms.
///
/// `request` is re-composed in place at the one re-sign, and takes a fresh
/// `id` there and at the one signed send after a claim (the module's doc).
///
/// # Errors
///
/// The reads' faults; the `H.1` and `/health` reads' halts — the read
/// before the frame and the one after a claim — a head record that stands
/// and cannot be read among them, which sends nothing (SP-14);
/// [`Fault::Unanswered`], nothing sent, for a request the check for secrets
/// gave no answer for; and a
/// transport fault the landed test could not read past.
pub fn send(p: &Publisher<'_>, inputs: &Inputs, request: &mut Request) -> Result<Sent, Fault> {
    let door = Door::new(p.board, p.token);
    send_with(&door, p, inputs, request)
}

/// Sends through `door`.
pub(crate) fn send_with(door: &Door<'_>, p: &Publisher<'_>, inputs: &Inputs, request: &mut Request) -> Result<Sent, Fault> {
    door.step("send");
    // The pair the frame signs over: none on a board read as no one's, until
    // the head is read again after the board answers `attestation_required`.
    let mut term = match p.board.board_head()? {
        BoardHead::Term(term) => Some(term),
        BoardHead::Unclaimed => None,
        BoardHead::Owed { .. } => return Ok(Sent::Refused(Refusal::HeadUnreadable)),
    };
    let account = parse_address(p.account).ok_or_else(|| Fault::Halt(Halt::face("the account cannot be spelled", p.account.to_string(), "this is a fault in this library; nothing was written")))?;
    let attest = |request: &Request, term: Option<BoardTerm>| -> Option<Value> {
        let term = term?;
        let alg = p.signer.public_key().alg();
        let bytes = entry_frame(alg, term, &account, DocTerm::One(request.term()), &request.body());
        Some(serde_json::json!({"alg": alg, "sig": sig_hex(&p.signer.sign(&bytes))}))
    };
    let mut resigned = false;
    loop {
        let frame = request.frame(attest(request, term))?;
        if let Err(stopped) = still_let_pass(p, request) {
            return Ok(Sent::Refused(Refusal::LeakGate(stopped)));
        }
        let answer = match p.board.op(Some(p.token), &frame) {
            // One re-ask under the same id on the same session.
            Err(Halt::Dial(_)) => {
                if let Err(stopped) = still_let_pass(p, request) {
                    return Ok(match lost(door, p, inputs, request)? {
                        Sent::NotLanded => Sent::Refused(Refusal::LeakGate(Stopped { out: Out::Sent("the board does not show the publication".to_string()), ..stopped })),
                        landed => landed,
                    });
                }
                match p.board.op(Some(p.token), &frame) {
                    Err(Halt::Dial(_)) => return lost(door, p, inputs, request),
                    other => other,
                }
            }
            other => other,
        };
        let v = match answer {
            Ok(Answer::Closed) => return Ok(Sent::Refused(Refusal::SessionEnded)),
            Ok(Answer::Document(v)) => v,
            Err(Halt::Refused(r)) if r.status == 500 => return lost(door, p, inputs, request),
            Err(h) => return Err(Fault::Halt(h)),
        };
        if let (Some(addr), Some(at)) = (acked_addr(&v), acked_at(&v)) {
            let member = parse_address(addr).ok_or_else(|| super::shape(&frame, &v))?;
            let edition = request.mint.as_ref().and_then(|_| trunk_of(addr)).and_then(|t| parse_address(&t));
            return Ok(Sent::Acknowledged(Ack { member, at, edition, via: AckVia::Answer, claim: request.claim, supersede: request.supersede.clone() }));
        }
        let Some(r) = Rejection::of(&v) else { return Err(super::shape(&frame, &v)) };
        let site = r.site().clone();
        let detail = r.detail().map(str::to_string);
        let refusal = match r.key() {
            // The board has halted, and has judged nothing: where the publication
            // does not show, it can stand once the board is started again, so it
            // is never told as one that did not land.
            HALTED => match lost(door, p, inputs, request)? {
                Sent::NotLanded => Refusal::Other(r.refused(&v)),
                known => return Ok(known),
            },
            "already_published" => {
                let Some(member) = site.addr.as_deref().and_then(parse_address) else { return Err(super::shape(&frame, &v)) };
                match landed_with(door, p, inputs, request, Base::Member(member.clone()))? {
                    Verdict::Passed(ack) => return Ok(Sent::Acknowledged(ack)),
                    Verdict::Anothers { member, missing } => Refusal::Twin { member, missing: Some(missing) },
                    Verdict::NotFound | Verdict::MayAlreadyStand => Refusal::Twin { member, missing: None },
                }
            }
            "kept_place_moved" => {
                let draft = named_draft(&site, inputs);
                let race = race_key(p, &draft, request.as_of)?;
                Refusal::KeptPlaceMoved { index: site.index.unwrap_or(0), draft, race }
            }
            "stray_place_unrecorded" => Refusal::OwnFault(OwnFault::StrayPlace { index: site.index.unwrap_or(0), draft: named_draft(&site, inputs) }),
            "publication_over_budget" => {
                if request.price.admits() {
                    Refusal::BudgetRace { detail }
                } else {
                    Refusal::OwnFault(OwnFault::Budget { detail })
                }
            }
            "not_owner" => {
                let addr = site.addr.as_deref().and_then(parse_address);
                match &addr {
                    Some(a) if request.draft.as_ref() == Some(a) || request.also.contains(a) => Refusal::UnownedDraft { draft: a.clone() },
                    _ => Refusal::NotOwner { addr },
                }
            }
            "claim_refused" => Refusal::ClaimRefused { edition: site.addr.as_deref().and_then(parse_address) },
            // The plan's judgement of the daughters: the board's verdict with
            // its entry and cause, never this frame's fault; a detail this
            // client does not know is the board's refusal verbatim.
            "supersede_refused" => match SupersedeCause::of(detail.as_deref(), &site) {
                Some(cause) => Refusal::SupersedeRefused { index: site.index.unwrap_or(0), cause },
                None => Refusal::Other(r.refused(&v)),
            },
            "attestation_invalid:signature" if !resigned => {
                let (retract_skipped, read_with_skipped, supersede_skipped) = skipped(door, p, request)?;
                if retract_skipped.is_empty() && read_with_skipped.is_empty() && supersede_skipped.is_empty() {
                    Refusal::OwnFault(OwnFault::Attest { detail })
                } else {
                    request.without(&retract_skipped, &read_with_skipped, &supersede_skipped);
                    resigned = true;
                    continue;
                }
            }
            "attestation_invalid:signature" => Refusal::OwnFault(OwnFault::Attest { detail }),
            // A claim landed between the head's read and this frame's turn:
            // the frame went unsigned, and the board refused it before its
            // transaction (a reorder). The head is read again and the request
            // sent once more, signed, under a fresh `id`; the pair read is
            // what makes it once — a signed frame refused so is the arm
            // below, the library's own fault.
            "attestation_required" if term.is_none() => match p.board.board_head()? {
                BoardHead::Term(read) => {
                    term = Some(read);
                    request.id = super::fresh_id();
                    continue;
                }
                BoardHead::Unclaimed | BoardHead::Owed { .. } => Refusal::HeadUnreadable,
            },
            "malformed" if r.op() == Some("unparseable") && carries_members(request) => Refusal::OlderBoard { detail },
            "withheld" => Refusal::WindowWithheld { origin: site.addr.as_deref().and_then(parse_address) },
            "signed_session_required" => Refusal::NeedsSignedSession,
            "doc_not_registered" => Refusal::NoSuchDocument,
            "base_superseded" => match request.doc.as_ref().and_then(|doc| parse_address(&format!("{doc}.1"))) {
                Some(first) => Refusal::BaseSuperseded { first },
                None => Refusal::Other(r.refused(&v)),
            },
            // The entry's lineage: its words already carry its copy, or its
            // original stands retracted — the entry the caller leaves out.
            "old_refused" if LineageCause::of(detail.as_deref()).is_some() => {
                let cause = LineageCause::of(detail.as_deref()).expect("a lineage cause");
                let index = site.index.unwrap_or(0);
                match usize::try_from(index).ok().and_then(|k| request.entries.get(k)).and_then(|entry| entry.old.clone()) {
                    Some(original) => {
                        let race = lineage_race(door, p, &original, cause, request.as_of)?;
                        Refusal::Lineage { index, original, cause, race }
                    }
                    None => Refusal::OwnFault(OwnFault::Deposit { code: "old_refused".to_string(), index: site.index, detail }),
                }
            }
            // The list's budget, by its site: the board's verdict on a document
            // the person can name, never this frame's placement.
            "too_many_ispans" if site.addr.is_some() => match site.addr.as_deref().and_then(parse_address) {
                Some(doc) => Refusal::ListTooLong { doc, detail },
                None => Refusal::Other(r.refused(&v)),
            },
            code if DEPOSIT_CODES.contains(&code) => Refusal::OwnFault(OwnFault::Deposit { code: code.to_string(), index: site.index, detail }),
            code if SHOT_CODES.contains(&code) || code == "malformed" => Refusal::OwnFault(OwnFault::Shot { code: code.to_string() }),
            // The board's state, never this library's frame (a reorder): its
            // head owed past the read, or a record its build does not read.
            "attestation_invalid:board_unavailable" => Refusal::HeadUnreadable,
            k if k.starts_with("attestation_") => Refusal::OwnFault(OwnFault::Attest { detail }),
            // `record_in_links` among them: a person picked a link of their
            // own whose type names a record's beside another.
            _ => Refusal::Other(r.refused(&v)),
        };
        return Ok(Sent::Refused(refusal));
    }
}

/// Reads the owner's lines once more, just before a send, where the request
/// gives out a value that one lets pass (PUB-2917): a line that was taken back
/// since the request was judged lets nothing more out. A request that gives out
/// none asks the board nothing.
///
/// # Errors
///
/// [`Stopped`], with each value that no line lets pass any more.
fn still_let_pass(p: &Publisher<'_>, request: &mut Request) -> Result<(), Stopped> {
    match &mut request.answer {
        Some(answer) if !answer.let_pass().is_empty() => answer.still(&Lines::read_for(p.board, p.token, p.account)),
        _ => Ok(()),
    }
}

/// Returns whether the request carries a member a board may not know.
///
/// Such a member is an optional one, which a daemon older than it does not
/// parse — a `claim` at the document form among them, which a board before
/// skep #692 refused `malformed`. The members every board parses count for
/// nothing: a request always carries some of them, and a refusal of one is
/// this library's own fault whatever the board's age. Every field of the
/// request is named, with no `..`, so a member added to it fails to compile
/// here until it is told which it is.
fn carries_members(request: &Request) -> bool {
    let Request {
        // The optional members.
        mint,
        claim,
        require_head,
        stretches,
        also,
        keep_base,
        places,
        also_places,
        entries,
        retract,
        originals,
        read_with,
        supersede,
        // What every board parses, and the frame's own `id`.
        doc: _,
        base: _,
        draft: _,
        ispans: _,
        id: _,
        // Never sent as they stand.
        version: _,
        answer: _,
        stray_records: _,
        pieces: _,
        unspellable: _,
        count: _,
        price: _,
        as_of: _,
    } = request;
    mint.is_some()
        || *claim
        || *require_head
        || !stretches.is_empty()
        || !also.is_empty()
        || *keep_base
        || places.iter().any(Option::is_some)
        || also_places.iter().any(AlsoPlaces::carries_a_place)
        || !entries.is_empty()
        || !retract.is_empty()
        || !originals.is_empty()
        || !read_with.is_empty()
        || !supersede.is_empty()
}

/// Returns the draft a re-window refusal names — `site.addr`, the draft
/// that no longer honours the place at the entry, the rendering draft or
/// one `also` names — and the rendering draft where the board names none
/// (an older board, before every named draft was re-windowed).
fn named_draft(site: &Site, inputs: &Inputs) -> Address {
    site.addr.as_deref().and_then(parse_address).unwrap_or_else(|| inputs.draft.clone())
}

/// A lost answer: the board read first, through the landed test from the
/// base the request's shape names — the records where any ispan is a named
/// draft's, the rendering draft's or an `also` draft's.
fn lost(door: &Door<'_>, p: &Publisher<'_>, inputs: &Inputs, request: &Request) -> Result<Sent, Fault> {
    let base = if request.ispans.iter().any(|r| Some(&r.origin) == request.draft.as_ref() || request.also.contains(&r.origin)) {
        Base::Records
    } else if request.mint.is_some() {
        Base::EditionClaims
    } else {
        Base::Walk
    };
    Ok(match landed_with(door, p, inputs, request, base)? {
        Verdict::Passed(ack) => Sent::Acknowledged(ack),
        Verdict::Anothers { member, missing } => Sent::Refused(Refusal::Twin { member, missing: Some(missing) }),
        Verdict::NotFound => Sent::NotLanded,
        Verdict::MayAlreadyStand => Sent::Refused(Refusal::MayAlreadyStand),
    })
}

/// Re-reads presence for every `retract`, `read_with` and `supersede`
/// entry: the indices the board's plan would skip.
///
/// A `retract` entry is skipped where its mark is retracted already, by the
/// board's own state of the mark read now in one list
/// ([`Door::retracted`]) — the tombstone the plan itself reads, so the
/// entries dropped here are the ones the plan composes no row for.
fn skipped(door: &Door<'_>, p: &Publisher<'_>, request: &Request) -> Result<(Vec<usize>, Vec<usize>, Vec<usize>), Fault> {
    door.step("resign");
    let marks: Vec<String> = request.retract.iter().map(ToString::to_string).collect();
    let retract: Vec<usize> = door.retracted(&marks)?.into_iter().enumerate().filter(|(_, retracted)| *retracted).map(|(i, _)| i).collect();
    let mut read_with = Vec::new();
    if let Some(trunk) = &request.doc {
        let trunk = trunk.to_string();
        for (i, set) in request.read_with.iter().enumerate() {
            if read_with_stands(door, p, &trunk, &set.to_string())? {
                read_with.push(i);
            }
        }
    }
    let mut supersede = Vec::new();
    for (i, daughter) in request.supersede.iter().enumerate() {
        if claimed_by_own(door, p, daughter)? {
            supersede.push(i);
        }
    }
    Ok((retract, read_with, supersede))
}

/// Reads the race behind a lineage refusal of `original`: the claim of the
/// person's naming it — homed in a home of theirs, active, its `new` a
/// public copy — or the retraction of it, whichever the cause names,
/// minted after `since`, the request's reads; and the key of the newest row
/// under that change's home since then ([`race_key`]), at the change's own
/// position where the feed tells none.
///
/// The retraction is wanted as a record — its address, for its home and
/// its position — which the original's state does not name, so it is found
/// by the four-set search and each hit is read: one is the retraction of
/// `original` only where its stored type is exactly the retraction type's
/// unit span and its stored `to` exactly the original's. The search
/// matches by overlap, so it answers as well a link typed by an ancestor of
/// that type, or aimed at the original's home; such a hit is no retraction
/// and no race.
///
/// # Errors
///
/// The reads' faults.
fn lineage_race(door: &Door<'_>, p: &Publisher<'_>, original: &Address, cause: LineageCause, since: u64) -> Result<Option<RaceKey>, Fault> {
    door.step("lineage");
    let old = original.to_string();
    let changes: Vec<String> = match cause {
        LineageCause::Superseded => door.claims(&old, &frames::in_claims(&old))?.into_iter().filter(|c| c.active && owned_by(&c.home, p.account)).map(|c| c.claim).collect(),
        LineageCause::Retracted => door.addrs(&old, &frames::find_links_ftt(T_RETRACTION, &old))?,
    };
    door.prefetch_links(&changes)?;
    for change in changes {
        let Some(value) = door.link(&change)? else { continue };
        if cause == LineageCause::Retracted && !(value.typed_exactly(T_RETRACTION) && value.to_exactly(&old)) {
            continue; // the search's overlap, no retraction of the original
        }
        let Some(at) = value.at else { continue };
        if at <= since {
            continue;
        }
        let Some(home) = home_of_link(&change).and_then(parse_address) else { continue };
        let race = race_key(p, &home, since)?;
        return Ok(Some(race.unwrap_or(RaceKey { at, key: None, signed: false })));
    }
    Ok(None)
}

/// Reads the race's key: the newest row under `draft` — the document whose
/// change the refusal follows — since `since` on the drafts page, under the
/// token.
///
/// A page past what the board serves at once is asked again at the length that
/// fits, as rows of a landing of many files need.
fn race_key(p: &Publisher<'_>, draft: &Address, since: u64) -> Result<Option<RaceKey>, Fault> {
    let draft = draft.to_string();
    let mut newest: Option<RaceKey> = None;
    let (mut cursor, mut limit) = (since, None);
    loop {
        let query = ChangesQuery { since: cursor, under: Some(&draft), drafts: true, limit };
        match p.board.changes(Some(p.token), &query)? {
            ChangesAnswer::Page(page) => {
                if let Some(row) = page.changes.last() {
                    newest = Some(RaceKey { at: row["at"].as_u64().unwrap_or(0), key: row["key"].as_str().map(str::to_string), signed: row.get("attest").is_some() });
                }
                if !page.more {
                    return Ok(newest);
                }
                cursor = page.last;
            }
            ChangesAnswer::HistoryReclaimed { floor } => {
                let next = floor.map_or(cursor + 1, |f| f.saturating_sub(1));
                if next <= cursor {
                    return Ok(newest);
                }
                cursor = next;
            }
            ChangesAnswer::TooLarge { fits } => limit = Some(fits),
            ChangesAnswer::Closed => return Err(Fault::SessionEnded),
        }
    }
}
