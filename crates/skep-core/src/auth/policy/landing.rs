//! A landing's own steps in the daemon: who may ask, what it costs, and the
//! order of all that can refuse it.
//!
//! A landing is judged in one order, whether the board is asked what it would
//! make or is to write it:
//!
//! 1. [`landing_admission`] — the board is claimed; every document that the
//!    landing writes into is the caller's own; the session was opened with a
//!    key; the caller may read what was sealed (CHANGE-SETS-1348). Whoever is
//!    refused here has learnt nothing of what stands in the tree, what has
//!    moved there or how much the landing costs.
//! 2. [`landing_price`] — each figure of the landing beside its limit, worked
//!    out before any of it is made (CHANGE-SETS-1353).
//! 3. [`landing_steps`] — the landing held to what it was made over, then
//!    each part checked, then all of it staged in the transaction that the
//!    caller opened, then what is signed of it composed.
//!
//! **The signature** is the write's alone, [`signed_landing_steps`]: the read
//! that says what a landing would make takes none (CHANGE-SETS-1341). It is
//! asked for as soon as nothing has moved, and it is verified last, over the
//! body that the daemon composes from what the landing has staged
//! (`auth::entry`'s `landing`): that is what a later checker has. So a landing
//! that nobody could check is refused by the word as by the write, and one
//! whose signature is good over other bytes commits nothing.
//!
//! **The price counts nothing that the caller may not read** (PUB-1715). It
//! is arithmetic on the request, but for four reads: the units and the bytes
//! of the record's words in the staging draft, which is the caller's own by
//! step 1; the words of another document that the record quotes, read only
//! where the caller may read that document; at each changed stretch the two
//! positions beside it in the version that the file is made over; and how long
//! the name of a new file is, as far as the caller may read its words.

use std::collections::BTreeSet;

use skep_address::{ordinal, parent, shift, validate, Address, Nat, Span, Tumbler};
use skep_arrangement::{
    ordinal_vspan, trunk_of, Caller, HasM5, Ispan, Shot, ShotIspan, VPos, MAX_PLACED_ISPANS, MAX_REINSERTED_VALUES,
};
use skep_content::{HasContent, Piece};
use skep_engine::landing::{is_version_of, End, Foretold, Landing, LandingError, Named, NewLink, Part};
use skep_engine::World;
use skep_febe::{lower_txn, Op, OpKind, RejectCode, Rejection, Response, SlotArg};
use skep_identity::{entry_frame, DocTerm, Fingerprint, HasIdentity, SigAlgRow, SIG_ALGS};
use skep_kernel::{Attestation, Staging, TxnError, MAX_TXN_BYTES};
use skep_links::{
    price_document_bytes, price_link_bytes, price_staged_bytes, replaces_type, stored_span_bytes,
    stored_unit_span_bytes, PublicationError, PublishDeposits, PublishTarget, MAX_PUBLICATION_READS, MAX_SLOT_SPANS,
};
use skep_media::door::MediaRefusal;
use skep_namespace::{HasM3, PrincipalId};

use super::attestation::{row_of, verified};
use super::registry::registry_deposit_kind;
use super::{addr_spans, record_deposit_kind, AttestFault, CredentialRefusal};
use crate::auth::entry::landing::{body, Uncheckable};
use crate::codec::land::{
    answer_bytes, landing_moved_reply, landing_over_budget_reply, landing_part_refused_reply, landing_refused_reply,
    Measured,
};
use crate::commits::board_term;
use crate::limits::{MAX_CHANGES_PAGE_BYTES, MAX_REQUEST_BODY};

/// The bytes that a landing's signature adds to its request, at the most.
///
/// The question carries no signature and the write will, so a landing that
/// fits only without one is refused when it is asked about and not first when
/// it is sent (CHANGE-SETS-1354). It is the `attest` member as the wire spells
/// it, with the longest signature that a key of this build makes.
pub const LANDING_SIGNATURE_BYTES: usize = {
    let mut most = 0;
    let mut at = 0;
    while at < SIG_ALGS.len() {
        let row = &SIG_ALGS[at];
        // And one to spare.
        let bytes = spelled_signature(row.sig_len(), row.token.len()) + 1;
        if bytes > most {
            most = bytes;
        }
        at += 1;
    }
    most
};

/// Returns the bytes of an `attest` member: the blob as hex and its token,
/// with `,"attest":{"alg":"…","sig":"…"}` around both.
const fn spelled_signature(blob: usize, token: usize) -> usize {
    2 * blob + token + 29
}

/// Returns the length that the question about a landing has, for a request of
/// `body` bytes that asks to write the same one.
///
/// The two are one frame but for its name and the signature, so both are
/// priced at one figure, and what the word finds to fit fits when it is sent.
pub fn landing_question_bytes(body: usize, presented: Option<&Attestation>) -> usize {
    let signature = presented.map_or(0, |attest| {
        let token = SigAlgRow::of_tag(attest.sig_alg()).map_or(0, |row| row.token.len());
        spelled_signature(attest.sig().len(), token)
    });
    (body + "land_preview".len() - "land".len()).saturating_sub(signature)
}

/// Why a landing is not let in, ahead of what it costs.
#[derive(Debug, PartialEq, Eq)]
pub enum LandingBar {
    /// The board's state or the session, in the words that every write gets.
    Session(CredentialRefusal),
    /// A document that the landing names, by the code that a write into it
    /// gets: with its part, where it is not the tree.
    Document {
        /// The code.
        code: RejectCode,
        /// The part that names it.
        part: Option<usize>,
        /// The document.
        doc: Address,
    },
}

/// Finds whether `principal` may ask what `landing` would make, or make it.
///
/// `signer` is the key that opened the session, or `None` for one opened
/// without.
///
/// # Errors
///
/// In this order (CHANGE-SETS-1348): `claim_first` on a board that nobody has
/// claimed; for the tree and then for each part in order, a document that is
/// none, by the code for its place, or that is another's, `not_owner`;
/// `signed_session_required`; and `withheld` where the caller may not read
/// what was sealed.
pub fn landing_admission(
    world: &World,
    landing: &Landing,
    principal: PrincipalId,
    signer: Option<&Fingerprint>,
) -> Result<(), LandingBar> {
    if world.identity().claimant().is_none() {
        return Err(LandingBar::Session(CredentialRefusal::ClaimFirst));
    }
    let caller = Caller::Principal(principal);
    let m3 = world.m3();
    let mut owned: BTreeSet<&Address> = BTreeSet::new();
    let mut own = |part: Option<usize>, doc, absent| {
        if owned.contains(doc) {
            return Ok(());
        }
        let bar = |code| Err(LandingBar::Document { code, part, doc: Address::clone(doc) });
        if !m3.is_registered_document(doc) {
            return bar(absent);
        }
        if !caller.is_owner(m3, doc) {
            return bar(RejectCode::NotOwner);
        }
        owned.insert(doc);
        Ok(())
    };
    own(None, &landing.tree, RejectCode::DocNotRegistered)?;
    for (at, part) in landing.parts.iter().enumerate() {
        match part {
            Part::Record(shot) => {
                if let Some(draft) = &shot.draft {
                    own(Some(at), draft, RejectCode::SourceNotRegistered)?;
                }
            }
            Part::Version { doc, .. } => own(Some(at), doc, RejectCode::DocNotRegistered)?,
            Part::Link(NewLink { home: Named::Address(home), .. }) => {
                own(Some(at), home, RejectCode::HomeNotRegistered)?;
            }
            // A new document is made in the tree's account.
            Part::Link(_) | Part::LinksDocument | Part::NewFile(_) => {}
        }
    }
    if signer.is_none() {
        return Err(LandingBar::Session(CredentialRefusal::SignedSessionRequired));
    }
    // A request that names no one seal is refused by the steps, for that.
    if let Ok((part, sealed)) = landing.sealed() {
        if !world.readable(Some(principal), sealed) {
            return Err(LandingBar::Document { code: RejectCode::Withheld, part: Some(part), doc: sealed.clone() });
        }
    }
    Ok(())
}

/// Why a landing that was let in is not made.
#[derive(Debug)]
pub enum LandingStop {
    /// Its own steps refuse it.
    Landing(LandingError),
    /// The media door refuses a value of its record, whose part this is.
    Media {
        /// The place of the record.
        part: usize,
        /// The door's refusal.
        refusal: MediaRefusal,
    },
    /// The write's signature is missing, or is not good over the landing.
    Signature(CredentialRefusal),
    /// What is signed of it would pass its limit, though it was reckoned to
    /// stay below.
    SignedBytes,
}

impl From<LandingError> for LandingStop {
    fn from(e: LandingError) -> LandingStop {
        LandingStop::Landing(e)
    }
}

/// Takes a landing's steps in the transaction that `stg` is, and says what it
/// makes.
///
/// It is the word's; the write's is [`signed_landing_steps`], and both are one
/// body: the first runs it where nothing is committed
/// ([`skep_kernel::Kernel::foretell`]), the second inside its commit.
/// `media_door` answers the media door's own question of a publication, which
/// the record is one of.
///
/// # Errors
///
/// What has moved ([`Landing::hold`](skep_engine::landing::Landing::hold)); what
/// is wrong with a part ([`Held::check`](skep_engine::landing::Held::check)); the
/// media door's refusal; what a store refuses; then a landing whose signature
/// nobody could check.
///
/// **Precondition.** [`landing_admission`] has passed `landing` for
/// `principal`.
pub fn landing_steps(
    stg: &mut Staging<World>,
    landing: &Landing,
    principal: PrincipalId,
    media_door: impl FnOnce(&World, &Op) -> Option<MediaRefusal>,
) -> Result<Foretold, LandingStop> {
    steps(stg, landing, principal, media_door, None)
}

/// Who sends a landing to be written, and the signature that came with it.
#[derive(Debug, Clone, Copy)]
pub struct Lander<'a> {
    /// The session's principal.
    pub principal: PrincipalId,
    /// The key that opened the session.
    pub signer: Option<&'a Fingerprint>,
    /// The signature as the frame presented it, judged by nobody yet.
    pub presented: Option<&'a Attestation>,
}

/// Takes a landing's steps as [`landing_steps`] does, and holds the landing to
/// the signature that came with it.
///
/// Where it answers, `lander.presented` is good over all that the landing
/// makes, for the tree as the document written into (CHANGE-SETS-1350), under
/// a key that the lander has at this moment.
///
/// # Errors
///
/// Those of [`landing_steps`], in their order, and
/// [`LandingStop::Signature`]: directly behind what has moved where the board
/// has no first head, where no signature came or where its width is none that
/// is known; and last where it is good over other bytes, or by another key.
///
/// **Precondition.** As [`landing_steps`]'s, and the credential lock is held,
/// so the key set that is asked is the commit's.
pub fn signed_landing_steps(
    stg: &mut Staging<World>,
    landing: &Landing,
    lander: Lander<'_>,
    media_door: impl FnOnce(&World, &Op) -> Option<MediaRefusal>,
) -> Result<Foretold, LandingStop> {
    steps(stg, landing, lander.principal, media_door, Some(lander))
}

/// The one body of [`landing_steps`] and [`signed_landing_steps`].
fn steps(
    stg: &mut Staging<World>,
    landing: &Landing,
    principal: PrincipalId,
    media_door: impl FnOnce(&World, &Op) -> Option<MediaRefusal>,
    lander: Option<Lander<'_>>,
) -> Result<Foretold, LandingStop> {
    let invalid = |fault| LandingStop::Signature(CredentialRefusal::AttestationInvalid(fault));
    let held = landing.hold(stg.base())?;
    // Behind what has moved and ahead of any one part (CHANGE-SETS-1348). The
    // board's own term comes first: without it nobody can sign.
    let signature = match lander {
        None => None,
        Some(lander) => {
            let board = board_term(stg.base()).ok_or(invalid(AttestFault::BoardUnavailable))?;
            let presented =
                lander.presented.ok_or(LandingStop::Signature(CredentialRefusal::AttestationRequired))?;
            Some((lander, board, presented, row_of(presented).map_err(invalid)?))
        }
    };
    let checked = held.check(stg.base(), Caller::Principal(principal), has_a_gate)?;
    let record = landing.parts.iter().enumerate().find_map(|(at, part)| match part {
        Part::Record(shot) => Some((at, shot)),
        _ => None,
    });
    if let Some((part, shot)) = record {
        let publication = Op::Publish {
            target: record_target(landing),
            shot: shot.clone(),
            places: Vec::new(),
            also_places: Vec::new(),
            deposits: PublishDeposits::default(),
        };
        if let Some(refusal) = media_door(stg.base(), &publication) {
            return Err(LandingStop::Media { part, refusal });
        }
    }
    let made = checked.stage(stg)?;
    let signed = body(stg.working(), &landing.tree, &made).map_err(|e| match e {
        Uncheckable::Part(part, fault) => LandingStop::Landing(LandingError::Refused { part, fault }),
        Uncheckable::PastBudget => LandingStop::SignedBytes,
    })?;
    if let Some((lander, board, presented, row)) = signature {
        let base = stg.base();
        let account = base.m3().principal_prefix(principal).ok_or(invalid(AttestFault::NotEnrolledAtPosition))?;
        let frame = entry_frame(row.token, board, account, DocTerm::One(&landing.tree), &signed);
        verified(base, principal, lander.signer, row, presented, &frame).map_err(invalid)?;
    }
    Ok(made)
}

/// A refusal of a landing whose answer is the daemon's to build.
#[derive(Debug)]
pub enum LandingDoor {
    /// The media door's.
    Media(MediaRefusal),
    /// The signature's, in the words that every write gets.
    Signature(CredentialRefusal),
}

/// Returns the kernel's own refusal of a landing's transaction, under `kind`.
///
/// # Errors
///
/// The landing's stop, given back, where its own steps made it.
pub fn landing_uncommitted(kind: OpKind, stop: TxnError<LandingStop>) -> Result<Rejection, LandingStop> {
    // The kernel's words are the same whatever was staged, so they are lowered
    // under the type of any one store's error.
    let kernel: TxnError<PublicationError> = match stop {
        TxnError::Rejected(stop) => return Err(stop),
        TxnError::Durability(e) => TxnError::Durability(e),
        TxnError::Unencodable(e) => TxnError::Unencodable(e),
        TxnError::OverBudget { bytes } => TxnError::OverBudget { bytes },
        TxnError::Poisoned => TxnError::Poisoned,
    };
    Ok(lower_txn(kind, kernel))
}

/// Renders why a landing is not made, as the answer that says so.
///
/// `kind` is what was asked, the word or the write, and the answer names it.
/// All else in it is the same for both. A store's own refusal of a part keeps
/// the code that the write of that part alone would be answered with, and the
/// part stands beside it.
///
/// # Errors
///
/// [`LandingDoor`], where the answer is not built here.
pub fn landing_stopped(kind: OpKind, stop: TxnError<LandingStop>) -> Result<Vec<u8>, LandingDoor> {
    let stop = match landing_uncommitted(kind, stop) {
        Ok(kernel) => return Ok(landing_part_refused_reply(None, &kernel)),
        Err(LandingStop::Media { refusal, .. }) => return Err(LandingDoor::Media(refusal)),
        Err(LandingStop::Signature(refusal)) => return Err(LandingDoor::Signature(refusal)),
        Err(LandingStop::SignedBytes) => {
            let limit = MAX_REQUEST_BODY as u64;
            let past = Measured { figure: "signed_bytes", part: None, value: limit + 1, limit, reckoned: true };
            return Ok(landing_over_budget_reply(kind, &[past]));
        }
        Err(LandingStop::Landing(stop)) => stop,
    };
    let store = |part, rejection| landing_part_refused_reply(Some(part), &rejection);
    Ok(match stop {
        LandingError::Refused { part, fault } => landing_refused_reply(kind, part, fault.token()),
        LandingError::Moved(moved) => landing_moved_reply(kind, &moved),
        LandingError::Version { part, error } => store(part, lower_txn(kind, TxnError::Rejected(error))),
        LandingError::Link { part, error } => store(part, lower_txn(kind, TxnError::Rejected(error))),
        LandingError::Document { part, error } => store(part, lower_txn(kind, TxnError::Rejected(error))),
    })
}

/// Returns whether a link typed `ty` is judged by a sequence of its own: a
/// key's record, or a registry's (CHANGE-SETS-1383).
fn has_a_gate(ty: &Address) -> bool {
    let slot = addr_spans(std::slice::from_ref(ty));
    record_deposit_kind(&slot).is_some() || registry_deposit_kind(&slot).is_some()
}

/// Returns where the record is published: a new document beside the tree.
fn record_target(landing: &Landing) -> PublishTarget {
    let account = parent(&trunk_of(&landing.tree)).unwrap_or_else(|| landing.tree.clone());
    PublishTarget::Mint { account }
}

/// Works out each figure of `landing` beside its limit.
///
/// `request` is the length of the body that asked, with no signature in it
/// ([`landing_question_bytes`]). A figure that is reckoned
/// is never too little, however many documents the landing makes: every number
/// that the board would give out is taken at the widest that a number under
/// 2^32 is written, and no address is worked out. The figures of the whole come first, and then those of a part alone
/// that passes its limit.
///
/// **Cost.** A step for each element of the request, two reads for each
/// changed stretch, and the record's words.
pub fn landing_price(world: &World, landing: &Landing, principal: PrincipalId, request: usize) -> Vec<Measured> {
    let mut sum = Sum::of(world, landing, principal);
    sum.add_parts();
    let row = sum.row_bytes();
    let Sum { signed, answer, journal, reads, pieces, positions, mut alone, .. } = sum;
    let whole = |figure, value, limit, reckoned| Measured { figure, part: None, value, limit, reckoned };
    let mut figures = vec![
        whole("request_bytes", request as u64 + LANDING_SIGNATURE_BYTES as u64, MAX_REQUEST_BODY as u64, false),
        whole("signed_bytes", signed, MAX_REQUEST_BODY as u64, true),
        whole("answer_bytes", answer, Response::MAX_ANSWER_BYTES as u64, true),
        whole("reads", reads, MAX_PUBLICATION_READS as u64, false),
        whole("pieces", pieces, MAX_PLACED_ISPANS as u64, false),
        whole("record_positions", positions, MAX_REINSERTED_VALUES as u64, false),
        whole("journal_bytes", journal, MAX_TXN_BYTES, true),
        whole("row_bytes", row, MAX_CHANGES_PAGE_BYTES as u64, true),
    ];
    figures.append(&mut alone);
    figures
}

/// The commit marker's own bytes in the journal, with room to spare.
const MARKER_BYTES: u64 = 256;

/// How long a new file's path may be before the reading of it is counted.
const PATH_READ_FREE: u64 = 4096;

/// How many bytes of a longer path count as one read.
const PATH_READ_BYTES: u64 = 64;

/// The figures as they are summed, part by part.
struct Sum<'a> {
    world: &'a World,
    landing: &'a Landing,
    principal: PrincipalId,
    /// For each part, an address as wide as the one that it can get.
    widest: Vec<Address>,
    /// An address as wide as any document's that the landing makes.
    made: Address,
    /// Whether the landing makes a new file, so that a document's number can
    /// be wider than that of the account's next.
    makes_files: bool,
    signed: u64,
    answer: u64,
    journal: u64,
    reads: u64,
    pieces: u64,
    positions: u64,
    /// What bounds one part alone, where it is passed.
    alone: Vec<Measured>,
    /// The record's ispans, for the words that a link names.
    record: Option<RecordWords<'a>>,
}

/// How the record's words lie, as far as the request says.
struct RecordWords<'a> {
    /// What the record places, in order.
    ispans: &'a [ShotIspan],
    /// The position behind each ispan.
    reaches: Vec<Nat>,
    /// A run of its words as wide as any.
    widest: Span,
    /// Whether two of its ispans name the same words, so that one of them may
    /// be cut into more runs than one.
    overlaps: bool,
}

impl<'a> Sum<'a> {
    fn of(world: &'a World, landing: &'a Landing, principal: PrincipalId) -> Sum<'a> {
        let tree = trunk_of(&landing.tree);
        let made = below(&parent(&tree).unwrap_or(tree), &[0, u32::MAX]);
        let mut widest: Vec<Address> = Vec::with_capacity(landing.parts.len());
        for part in &landing.parts {
            widest.push(match part {
                Part::Record(_) | Part::NewFile(_) => below(&made, &[u32::MAX]),
                Part::Version { doc, .. } => below(&trunk_of(doc), &[u32::MAX]),
                Part::Link(link) => {
                    let home = match &link.home {
                        Named::Address(home) => home,
                        Named::Part(place) => widest.get(*place).unwrap_or(&made),
                        Named::Document(_) => &made,
                    };
                    below(home, &[0, 2, u32::MAX])
                }
                Part::LinksDocument => made.clone(),
            });
        }
        Sum {
            world,
            landing,
            principal,
            widest,
            made,
            makes_files: landing.parts.iter().any(|part| matches!(part, Part::NewFile(_))),
            signed: 24,
            answer: 0,
            journal: MARKER_BYTES,
            reads: 0,
            pieces: 0,
            positions: 0,
            alone: Vec::new(),
            record: None,
        }
    }

    /// Returns the bytes of the landing's row in the change feed.
    ///
    /// The row names every document that the landing writes. One longer than a
    /// page may be would let nobody read past it, so the landing is refused.
    fn row_bytes(&self) -> u64 {
        // An address as a string of the list, with its comma.
        let listed = |address: &Address| text(address) + 3;
        let mut standing: BTreeSet<&Address> = BTreeSet::from([&self.landing.tree]);
        let mut made = 0;
        for (part, widest) in self.landing.parts.iter().zip(&self.widest) {
            match part {
                // The record's document, and its version.
                Part::Record(shot) => {
                    made += listed(&self.made) + listed(widest);
                    standing.extend(&shot.draft);
                }
                // A new file's document, and its version.
                Part::NewFile(_) => made += listed(&self.made) + listed(widest),
                Part::Version { .. } => made += listed(widest),
                Part::Link(NewLink { home: Named::Address(home), .. }) => drop(standing.insert(home)),
                Part::Link(_) => {}
                Part::LinksDocument => made += listed(&self.made),
            }
        }
        // The signature, and the row's other members.
        LANDING_SIGNATURE_BYTES as u64 + 512 + made + standing.into_iter().map(listed).sum::<u64>()
    }

    fn add_parts(&mut self) {
        let mut longest = text(&self.made).max(text(&self.landing.tree));
        for (at, part) in self.landing.parts.iter().enumerate() {
            match part {
                Part::Record(shot) => {
                    longest = longest.max(shot.draft.as_ref().map_or(0, text));
                    self.add_record(at, shot);
                }
                Part::Version { doc, shot } => self.add_version(at, doc, shot),
                Part::Link(link) => self.add_link(at, link),
                Part::NewFile(shot) => self.add_file(at, shot.as_ref()),
                Part::LinksDocument => {
                    self.sign(9 + text(&self.made));
                    self.answer = self.answer.saturating_add(answer_bytes::document(text(&self.made)));
                    self.journal = self.journal.saturating_add(price_document_bytes(&self.made)).saturating_add(64);
                }
            }
        }
        self.answer = self.answer.saturating_add(answer_bytes::frame(longest + 11));
        // The newest version's number can be longer than the sealed one's. A
        // request that names no one seal is refused by the steps, for that.
        if let (true, Ok((_, sealed))) = (self.landing.allow_older_seal, self.landing.sealed()) {
            self.answer = self.answer.saturating_add(answer_bytes::newer_seal(text(sealed) + 10));
        }
    }

    fn sign(&mut self, bytes: u64) {
        self.signed = self.signed.saturating_add(bytes);
    }

    /// Adds what a version of either kind stages, places and has signed.
    fn add_shot(&mut self, at: usize, target: &PublishTarget, doc: &Address, shot: &Shot) {
        let readable = World::visible_to(Caller::Principal(self.principal));
        let staged = price_staged_bytes(self.world, &readable, target, shot, &[], &[], &PublishDeposits::default());
        self.journal = self.journal.saturating_add(staged).saturating_add(64);
        self.pieces = self.pieces.saturating_add(shot.ispans.len() as u64);
        self.reads = self.reads.saturating_add(shot.ispans.len() as u64).saturating_add(2 * shot.stretches.len() as u64);
        let base = shot.base.as_ref().map_or(0, |base| text(&base.member));
        let quoted: u64 = shot.ispans.iter().map(|entry| 13 + 9 + ispan_text(&entry.ispan)).sum();
        self.sign(80 + text(doc) + base + quoted + 33 * shot.stretches.len() as u64);
        self.hold(at, "stretches", shot.stretches.len() as u64, false);
    }

    /// Adds what the first version of a document that the landing makes
    /// stages, places and has signed.
    ///
    /// Behind new files the document's number can be any, so it is taken at
    /// the widest, and the making of the document is added by itself.
    fn add_first(&mut self, at: usize, shot: &Shot) {
        let made = self.made.clone();
        if self.makes_files {
            self.journal = self.journal.saturating_add(price_document_bytes(&made));
            self.add_shot(at, &PublishTarget::Document(made.clone()), &made, shot);
        } else {
            self.add_shot(at, &record_target(self.landing), &made, shot);
        }
    }

    /// Adds a new file: its document, and its first version with each run of
    /// addresses that its words are quoted from. One with no first version is
    /// refused by the steps.
    fn add_file(&mut self, at: usize, shot: Option<&Shot>) {
        let Some(shot) = shot else { return };
        self.add_first(at, shot);
        let longest = shot.ispans.iter().map(|entry| ispan_text(&entry.ispan)).max().unwrap_or(0);
        self.answer = self
            .answer
            .saturating_add(answer_bytes::document(text(&self.made)))
            .saturating_add(answer_bytes::version(text(&self.widest[at])))
            .saturating_add(answer_bytes::change(0))
            .saturating_add((shot.ispans.len() as u64).saturating_mul(answer_bytes::ispan(longest)));
    }

    fn add_record(&mut self, at: usize, shot: &'a Shot) {
        self.add_first(at, shot);
        let positions = shot.reinserted_values();
        self.positions = self.positions.saturating_add(u64::try_from(&positions).unwrap_or(u64::MAX));
        let native = |entry: &&skep_arrangement::ShotIspan| shot.is_draft_native(&trunk_of(&origin(&entry.ispan)));
        let all: Nat = shot.ispans.iter().filter(native).map(|entry| entry.ispan.width().clone()).sum();
        let overlaps = all != positions;
        // The words of the draft, which is the caller's own, and of what else
        // the caller may read.
        let tally = shot.reinserted_units(self.world, &mut |_| {}).tally();
        let (mut units, mut bytes) = (tally.units, tally.bytes);
        let reader = self.world.reader_class(Some(self.principal));
        // Far past the limit it is refused whatever the rest comes to.
        let enough = 16 * Response::MAX_ANSWER_BYTES as u64;
        for entry in shot.ispans.iter().filter(|entry| overlaps || !native(entry)) {
            if bytes > enough || !reader.readable(&origin(&entry.ispan)) {
                continue;
            }
            for piece in self.world.content().pieces(entry.ispan.i_start().tumbler(), entry.ispan.width()) {
                units += 1;
                bytes = bytes.saturating_add(match piece {
                    Piece::Bytes(bytes) => bytes.len() as u64,
                    Piece::Value(value) => value.len() as u64,
                });
            }
        }
        // A word by its value is five bytes a byte in what is signed.
        self.sign(9 * units + 5 * bytes);
        // A run of the record's words, wherever it was first written.
        let fresh = below(&self.made, &[0, 1, u32::MAX]);
        let longest = shot.ispans.iter().map(|entry| ispan_text(&entry.ispan)).max().unwrap_or(0).max(text(&fresh) + 10);
        let runs = shot.ispans.len() as u64 + if overlaps { units.saturating_add(bytes) } else { 0 };
        self.answer = self
            .answer
            .saturating_add(answer_bytes::document(text(&self.made)))
            .saturating_add(runs.saturating_mul(answer_bytes::change(longest)))
            .saturating_add(answer_bytes::words(units.saturating_add(runs), bytes));
        let mut reach = Nat::default();
        let reaches = shot.ispans.iter().map(|entry| {
            reach += entry.ispan.width();
            reach.clone()
        });
        let reaches = reaches.collect();
        let widest = shot
            .ispans
            .iter()
            .map(|entry| widest_run(&entry.ispan))
            .chain([widest_run(&Ispan::new(fresh, Nat::from(u32::MAX)).expect("a content position"))])
            .max_by_key(span_text)
            .expect("one at the least");
        self.record.get_or_insert(RecordWords { ispans: &shot.ispans, reaches, widest, overlaps });
    }

    fn add_version(&mut self, at: usize, doc: &Address, shot: &Shot) {
        self.add_shot(at, &PublishTarget::Document(doc.clone()), doc, shot);
        let quoted = shot.ispans.iter().map(|entry| ispan_text(&entry.ispan)).max().unwrap_or(0);
        let longest = quoted.max(self.longest_beside(doc, shot));
        let addresses = text(&self.widest[at]).max(shot.base.as_ref().map_or(0, |base| text(&base.member)));
        let stretches = shot.stretches.len() as u64;
        // Each stretch gives what it places and one position on either side.
        let runs = (shot.ispans.len() as u64).saturating_add(2 * stretches);
        self.answer = self
            .answer
            .saturating_add(answer_bytes::version(addresses))
            .saturating_add(stretches * answer_bytes::change(0))
            .saturating_add(runs.saturating_mul(answer_bytes::ispan(longest)));
    }

    /// Returns the longest text of an address that stands beside a changed
    /// stretch in the version that `doc`'s next is made over.
    ///
    /// Read only where that is a version of the file, which is the caller's
    /// own: of any other the length would tell what it holds.
    fn longest_beside(&self, doc: &Address, shot: &Shot) -> u64 {
        let Some(base) = shot.base.as_ref().filter(|base| is_version_of(&base.member, &trunk_of(doc))) else {
            return 0;
        };
        let one = Nat::from(1u32);
        let at = |position: Nat| {
            let span = ordinal_vspan(VPos::content(position), one.clone())?;
            let ispan = self.world.m5().iter_resolve(&base.member, &span).next()?;
            // A run that begins here may reach on; its start does not grow.
            Some(ispan_text(&ispan))
        };
        let beside = |stretch: &skep_arrangement::ShotStretch| {
            let before = (stretch.start > one).then(|| &stretch.start - &one).and_then(at);
            before.into_iter().chain(at(&stretch.start + &stretch.width)).max()
        };
        shot.stretches.iter().filter_map(beside).max().unwrap_or(0)
    }

    /// Adds what it takes to compare the path of a new file with the others':
    /// nothing for a path of ordinary length, and past
    /// [`PATH_READ_FREE`] bytes a read for each [`PATH_READ_BYTES`] of it.
    ///
    /// Each run of words that are stored together counts as that many bytes
    /// more. Words that the caller may not read are not compared by what they
    /// are, and not counted.
    fn add_path(&mut self, from: &End) {
        let spans: Vec<(Tumbler, Nat)> = match from {
            End::Named(_) => return,
            End::Spans(spans) => spans.iter().map(|span| (span.start().clone(), ordinal(span.width()).clone())).collect(),
            End::Words { spans, .. } => {
                let Some(record) = &self.record else { return };
                spans.iter().flat_map(|&(first, width)| record.stood(first, width)).collect()
            }
        };
        let reader = self.world.reader_class(Some(self.principal));
        // Past the limit it is refused whatever the rest comes to, so no more
        // than that is looked at, in this name and in all of them.
        let most = MAX_PUBLICATION_READS as u64;
        let enough = most.saturating_sub(self.reads).saturating_add(1).saturating_mul(PATH_READ_BYTES).saturating_add(PATH_READ_FREE);
        let mut bytes = 0u64;
        for (start, width) in spans {
            let document = validate(start.clone()).ok().and_then(|start| skep_address::document_of(&start));
            if bytes > enough || !document.is_some_and(|document| reader.readable(&document)) {
                continue;
            }
            for piece in self.world.content().pieces(&start, &width) {
                let held = match piece {
                    Piece::Bytes(bytes) => bytes.len(),
                    Piece::Value(value) => value.len(),
                };
                bytes = bytes.saturating_add(held as u64 + PATH_READ_BYTES);
                if bytes > enough {
                    break;
                }
            }
        }
        self.reads = self.reads.saturating_add(bytes.saturating_sub(PATH_READ_FREE).div_ceil(PATH_READ_BYTES));
    }

    fn add_link(&mut self, at: usize, link: &NewLink) {
        if matches!(&link.to, End::Named(named) if named.iter().any(|named| matches!(named, Named::Document(_)))) {
            self.add_path(&link.from);
        }
        let home = self.standing_for(&link.home).clone();
        self.add_stored_link(&home);
        for end in [&link.from, &link.to] {
            let count = match end {
                End::Named(named) => {
                    for named in named {
                        let address = self.standing_for(named).clone();
                        self.add_named(&address);
                    }
                    named.len() as u64
                }
                End::Spans(spans) => self.add_spans(spans),
                End::Words { spans, .. } => self.add_words(spans),
            };
            self.hold(at, "end_spans", count, matches!(end, End::Words { .. }));
        }
        let count = match &link.ty {
            SlotArg::Addrs(types) => {
                types.iter().for_each(|ty| self.add_named(ty));
                types.len() as u64
            }
            SlotArg::Spans(spans) => self.add_spans(spans),
            SlotArg::Resolve(_) => 0,
        };
        self.hold(at, "end_spans", count, false);
        if let Some(replaces) = &link.replaces {
            // The companion link, and in what is signed the state's address.
            self.sign(20 + text(replaces));
            self.add_stored_link(&home);
            let state = self.widest[at].clone();
            for address in [&state, replaces, replaces_type()] {
                self.add_named(address);
            }
        }
    }

    /// Returns an address as wide as what `named` is, or can come to be.
    fn standing_for<'n>(&'n self, named: &'n Named) -> &'n Address {
        match named {
            Named::Address(address) => address,
            Named::Part(place) => self.widest.get(*place).unwrap_or(&self.made),
            Named::Document(_) => &self.made,
        }
    }

    /// Adds one link that the board would store in `home`, with nothing in its
    /// ends.
    fn add_stored_link(&mut self, home: &Address) {
        self.journal = self.journal.saturating_add(price_link_bytes(home, []));
        self.answer = self.answer.saturating_add(answer_bytes::link(text(home) + 5 + 10));
        self.sign(50 + text(home));
    }

    /// Adds `times` spans of a link's end, each at the lengths of its start's
    /// text and its width's and at the bytes that it stores.
    fn add_span(&mut self, times: u64, start: u64, width: u64, stored: u64) {
        self.reads = self.reads.saturating_add(times);
        self.answer = self.answer.saturating_add(times.saturating_mul(answer_bytes::span(start, width)));
        self.sign(times.saturating_mul(9 + start + width));
        self.journal = self.journal.saturating_add(times.saturating_mul(stored));
    }

    /// Adds the unit span of an address that an end names.
    fn add_named(&mut self, address: &Address) {
        // Its width is a digit a component and the dots between.
        let width = 2 * address.tumbler().len() as u64 - 1;
        self.add_span(1, text(address), width, stored_unit_span_bytes(address.tumbler()));
    }

    fn add_spans(&mut self, spans: &[Span]) -> u64 {
        for span in spans {
            self.add_span(1, tumbler_text(span.start()), tumbler_text(span.width()), stored_span_bytes(span));
        }
        spans.len() as u64
    }

    /// Adds the record's words that an end names, and returns in how many
    /// runs they can lie: each run at the widest that one of them can be.
    fn add_words(&mut self, spans: &[(u64, u64)]) -> u64 {
        let Some(record) = &self.record else { return 0 };
        let runs = spans.iter().map(|&(first, width)| record.runs(first, width)).fold(0, u64::saturating_add);
        let (start, width) = (tumbler_text(record.widest.start()), tumbler_text(record.widest.width()));
        // A shorter text can take more room in the journal than the longest.
        let stored = stored_span_bytes(&record.widest) + 5;
        self.add_span(runs, start, width, stored);
        runs
    }

    /// Notes a figure that bounds one part alone, where it passes the most
    /// that one list may hold.
    fn hold(&mut self, part: usize, figure: &'static str, value: u64, reckoned: bool) {
        let limit = MAX_SLOT_SPANS as u64;
        if value > limit {
            self.alone.push(Measured { figure, part: Some(part), value, limit, reckoned });
        }
    }
}

impl RecordWords<'_> {
    /// Returns where the record's words at `width` positions from `first` on
    /// stand before the landing, in order, each run by its start and width.
    fn stood(&self, first: u64, width: u64) -> Vec<(Tumbler, Nat)> {
        // Counted from 0, `at` is the position whose words come next.
        let (mut at, past) = (Nat::from(first.saturating_sub(1)), Nat::from(first.saturating_sub(1)) + Nat::from(width));
        let mut out = Vec::new();
        for (reach, entry) in self.reaches.iter().zip(self.ispans).skip(self.reaches.partition_point(|reach| *reach <= at)) {
            if at >= past {
                break;
            }
            let end = reach.min(&past).clone();
            let into = &at + entry.ispan.width() - reach;
            out.push((shift(entry.ispan.i_start().tumbler(), &into), &end - &at));
            at = end;
        }
        out
    }

    /// Returns the most runs that `width` positions from `first` on lie in.
    fn runs(&self, first: u64, width: u64) -> u64 {
        if self.overlaps || width == 0 {
            return width;
        }
        // The ispans that reach to the first position or past it, up to the
        // one that holds the last.
        let last = Nat::from(first) + Nat::from(width - 1);
        let from = self.reaches.partition_point(|reach| *reach < Nat::from(first));
        let to = self.reaches.partition_point(|reach| *reach < last);
        ((to - from) as u64 + 1).min(width)
    }
}

/// Returns the address `more` components beneath `address`.
fn below(address: &Address, more: &[u32]) -> Address {
    let components = address.tumbler().iter().cloned().chain(more.iter().map(|n| Nat::from(*n)));
    Tumbler::new(components).ok().and_then(|t| validate(t).ok()).unwrap_or_else(|| address.clone())
}

/// Returns the document that an ispan's words were first written in.
fn origin(ispan: &Ispan) -> Address {
    skep_address::document_of(ispan.i_start()).unwrap_or_else(|| ispan.i_start().clone())
}

fn text(address: &Address) -> u64 {
    tumbler_text(address.tumbler())
}

/// Returns the length of a tumbler's text, and writes none: its components in
/// decimal with a dot between.
fn tumbler_text(tumbler: &Tumbler) -> u64 {
    tumbler.iter().map(|component| digits(component) + 1).sum::<u64>() - 1
}

fn digits(n: &Nat) -> u64 {
    match u64::try_from(n) {
        Ok(n) => u64::from(n.checked_ilog10().unwrap_or(0)) + 1,
        Err(_) => n.to_string().len() as u64,
    }
}

/// Returns the longest text that any piece of `ispan` has: its start and its
/// width, the start's last number as far as the ispan reaches.
fn ispan_text(ispan: &Ispan) -> u64 {
    let start = ispan.i_start().tumbler();
    let first = ordinal(start);
    tumbler_text(start) - digits(first) + digits(&(first + ispan.width())) + digits(ispan.width())
}

fn span_text(span: &Span) -> u64 {
    tumbler_text(span.start()) + tumbler_text(span.width())
}

/// Returns a span as wide as any piece of `ispan` is written: from its last
/// position on, at its whole width.
fn widest_run(ispan: &Ispan) -> Span {
    let last = shift(ispan.i_start().tumbler(), &(ispan.width() - Nat::from(1u32)));
    let last = validate(last).expect("a position of an ispan is an address");
    Ispan::new(last, ispan.width().clone()).expect("a position of an ispan begins one").iextent()
}

#[cfg(test)]
mod tests;
