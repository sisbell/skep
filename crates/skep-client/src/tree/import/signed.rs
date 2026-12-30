//! The writes of a published import: each signed, and each made only while the
//! tree is on its account's list.
//!
//! **Every public write carries the writer's signature** beside the signed
//! session: over the act's own body, as [`skep_identity`] frames it under the
//! board's first record. What is signed is what this run composed: the words of a
//! part of the record as it read them of the source, and a page's windows by where
//! they quote from. Where the draft holds anything else in their place the board
//! finds the signature untrue, and nothing goes out (TREE-RECORD-1371).
//!
//! **The designation is read again ahead of each** (TREE-RECORD-1434), from the
//! moment it stands. So a tree that is given up while an import is at work gets no
//! more than the one write that was on its way.
//!
//! **A file's page and its name are one write** ([`Run::publish_file`]). The links
//! that name a file ride the publication that makes its page, as the project's title
//! rides the record's first part: so no page of an import ever stands without its
//! name, and what a lost answer was of is told by the tree's own links.

use std::num::NonZeroU64;

use serde_json::{json, Value};
use skep_address::{Address, Span};
use skep_identity::{entry_body_empty, entry_body_publication, entry_body_publish, entry_frame, unit_span, ContentFreeOp, DepositHome, DepositKind, DepositRow, DepositSlot, DocTerm, EntryBody, MemberPositions, ShotBase, ShotSegmentPiece, SlotElement};

use super::ask::acknowledged;
use super::{refusal_of, Run, Stop};
use crate::address::parse_address;
use crate::board::frames::{self, PublishFrame, PublishMembers, T_EXECUTABLE, T_PATH, T_TITLE};
use crate::board::{BoardHead, Rejection};
use crate::leak_gate::{look, Judged, Matter, Passage, Thing};
use crate::meta::Form;
use crate::publication::{Ispan, Piece, StoredIspan};
use crate::sign::sig_hex;

/// One part of a record, as its publication places it.
pub(super) struct Part<'p> {
    /// The words, as this run read them, judged.
    pub judged: Judged,
    /// The same words, for the signature.
    pub words: Vec<Thing<'p>>,
    /// Where each stretch of them stands in the draft, by position, where the draft
    /// still holds it.
    pub places: Vec<Option<u64>>,
}

/// The newest part of a record that is public.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Head {
    /// The record.
    pub record: String,
    /// Its newest version.
    pub member: String,
    /// How many positions of the record are public.
    pub extent: u64,
}

fn address(text: &str) -> Result<Address, Stop> {
    parse_address(text).ok_or_else(|| Stop::Failed(format!("{text} is no address")))
}

impl Run<'_> {
    /// Returns `frame` with the signature over `body`, for a write whose document is
    /// `doc`.
    ///
    /// # Errors
    ///
    /// [`Stop::Refused`] where the session came with no key to sign by; what fails
    /// of the read of the board's first record, without which nothing is signed.
    pub(super) fn attested(&self, mut frame: Value, doc: &str, body: &EntryBody) -> Result<Value, Stop> {
        let term = match self.board.board_head().map_err(Stop::halt)? {
            BoardHead::Term(term) => term,
            BoardHead::Unclaimed => return Ok(frame),
            BoardHead::Owed { .. } => return Err(Stop::Failed("the board serves no first record of its own, over which each public write is signed".to_string())),
        };
        let signer = self.signer.as_ref().ok_or_else(no_signer)?;
        let alg = signer.public_key().alg();
        let bytes = entry_frame(alg, term, &address(&self.account)?, DocTerm::One(&address(doc)?), body);
        frame["attest"] = json!({"alg": alg, "sig": sig_hex(&signer.sign(&bytes))});
        Ok(frame)
    }

    /// Reads that the tree is on its account's list, where it stands there already.
    ///
    /// # Errors
    ///
    /// [`Stop::GivenUp`]; what fails of the read.
    pub(super) fn still_listed(&mut self) -> Result<(), Stop> {
        match self.designation.clone() {
            Some(designation) => self.not_given_up(&designation),
            None => Ok(()),
        }
    }

    /// Mints the tree's own page, public and empty.
    pub(super) fn mint_published(&mut self) -> Result<(String, u64), Stop> {
        let id = self.id();
        let frame = frames::create_document(&self.account, true, Some(&id));
        let account = self.account.clone();
        let frame = self.attested(frame, &account, &entry_body_empty(ContentFreeOp::CreateNewDocument))?;
        self.mint(&frame)
    }

    /// Sends a link of a published home, signed.
    pub(super) fn signed_link(&mut self, form: &Form) -> Result<String, Stop> {
        self.still_listed()?;
        let home = form.frame["home"].as_str().unwrap_or_default().to_string();
        let frame = self.attested(form.frame.clone(), &home, &form.body)?;
        Ok(self.mint(&frame)?.0)
    }

    /// Publishes a part of the record: its first one where `head` is none, with the
    /// link that gives the tree `tree` its title from the `label` positions behind the
    /// statement (TREE-RECORD-1833); and else as the record's next version, the new
    /// words behind those that stand (TREE-RECORD-1369).
    ///
    /// The inner result is the board's refusal, for whoever knows what else may
    /// have published those words.
    pub(super) fn publish_part(&mut self, tree: &str, label: u64, head: Option<&Head>, draft: &str, part: &Part<'_>) -> Result<Result<Head, Rejection>, Stop> {
        self.still_listed()?;
        let id = self.id();
        let places: Vec<Value> = part.places.iter().map(|at| at.map_or(Value::Null, frames::place)).collect();
        let values = part.words.iter().flat_map(|thing| -> Box<dyn Iterator<Item = ShotSegmentPiece<'_>>> {
            match thing {
                Thing::Text(text) => Box::new(text.chunks(1).map(ShotSegmentPiece::Value)),
                Thing::Value(value) => Box::new(std::iter::once(ShotSegmentPiece::Value(value))),
            }
        });
        let width: u64 = part.words.iter().map(|thing| if let Thing::Text(text) = thing { text.len() as u64 } else { 1 }).sum();
        let account = self.account.clone();
        let (frame, doc) = match head {
            None => {
                let (home, title) = (address(tree)?, address(T_TITLE)?);
                let (to, ty) = (unit_span(&home), unit_span(&title));
                let deposit = DepositRow {
                    home: DepositHome::Address(&home),
                    kind: DepositKind::Copy,
                    ty: DepositSlot::Stored(vec![SlotElement::Span(&ty)]),
                    from: DepositSlot::MemberPositions(vec![MemberPositions { ordinal: 2, width: label }]),
                    to: DepositSlot::Stored(vec![SlotElement::Span(&to)]),
                };
                let body = entry_body_publication(entry_body_publish(values, None), &[deposit]);
                let links = [frames::link_entry(tree, frames::member_end(&[(2, label)]), frames::addrs_end(&[tree]), frames::addrs_end(&[T_TITLE]), None)];
                let members = PublishMembers { account: Some(&account), mint: true, draft: Some(draft), places: &places, links: &links, ..PublishMembers::default() };
                let frame = frames::publication(&PublishFrame { judged: &part.judged, members, attest: None, id: Some(&id) });
                (self.attested(frame, &account, &body)?, None)
            }
            Some(head) => {
                let base = address(&head.member)?;
                let ends = [ShotSegmentPiece::Stretch { start: head.extent + 1, width: 0 }];
                let body = entry_body_publish(values.chain(ends), Some(ShotBase { member: &base, extent: head.extent }));
                let stretches = [(head.extent + 1, 0, part.places.len())];
                let members = PublishMembers { doc: Some(&head.record), base: Some((&head.member, head.extent)), require_head: true, stretches: &stretches, draft: Some(draft), places: &places, ..PublishMembers::default() };
                let frame = frames::publication(&PublishFrame { judged: &part.judged, members, attest: None, id: Some(&id) });
                (self.attested(frame, &head.record, &body)?, Some(head.record.clone()))
            }
        };
        let answer = match self.ask(&frame)? {
            Ok(answer) => answer,
            Err(rejection) => return Ok(Err(rejection)),
        };
        let (member, _) = acknowledged(&frame, &answer)?;
        let record = doc.or_else(|| crate::address::document_of(&member)).unwrap_or_default();
        Ok(Ok(Head { record, member, extent: head.map_or(0, |head| head.extent) + width }))
    }

    /// Publishes the page of a file, `words` being its stretch of the record, with
    /// the links that give it its `path` in the tree and say that it may be run.
    ///
    /// The page holds windows alone (TREE-RECORD-1657), so it makes no word public
    /// that was not; an empty file's holds nothing (TREE-RECORD-1309).
    pub(super) fn publish_file(&mut self, tree: &str, words: &[StoredIspan], path: &[StoredIspan], executable: bool) -> Result<(), Stop> {
        self.still_listed()?;
        let id = self.id();
        let home = address(tree)?;
        let starts = words.iter().map(|span| address(&format!("{}.{}", span.chain, span.first))).collect::<Result<Vec<Address>, Stop>>()?;
        let windows = starts.iter().zip(words).filter_map(|(start, span)| Some(ShotSegmentPiece::Window { start, width: NonZeroU64::new(span.width)? }));
        // The words of the path, as the board stores a link's end.
        let named = path.iter().map(crate::publication::stored).collect::<Option<Vec<Span>>>().ok_or_else(|| Stop::Failed("the words of a path have no address".to_string()))?;
        let (path_type, run_type) = (unit_span(&address(T_PATH)?), unit_span(&address(T_EXECUTABLE)?));
        let to = || DepositSlot::Stored(vec![SlotElement::Edition]);
        let row = |ty, from| DepositRow { home: DepositHome::Address(&home), kind: DepositKind::Copy, ty: DepositSlot::Stored(vec![SlotElement::Span(ty)]), from: DepositSlot::Stored(from), to: to() };
        let mut deposits = vec![row(&path_type, named.iter().map(SlotElement::Span).collect())];
        let from = frames::spans_end(&path.iter().map(|span| frames::end_span(&format!("{}.{}", span.chain, span.first), span.width)).collect::<Vec<Value>>());
        let edition = || frames::addrs_end(&["edition"]);
        let mut links = vec![frames::link_entry(tree, from, edition(), frames::addrs_end(&[T_PATH]), None)];
        if executable {
            deposits.push(row(&run_type, Vec::new()));
            links.push(frames::link_entry(tree, frames::addrs_end(&[]), edition(), frames::addrs_end(&[T_EXECUTABLE]), None));
        }
        let body = entry_body_publication(entry_body_publish(windows, None), &deposits);
        let judged = self.of_windows(&home, words)?;
        let account = self.account.clone();
        let members = PublishMembers { account: Some(&account), mint: true, links: &links, ..PublishMembers::default() };
        let frame = frames::publication(&PublishFrame { judged: &judged, members, attest: None, id: Some(&id) });
        let frame = self.attested(frame, &account, &body)?;
        self.write(&frame).map(drop)
    }

    /// Takes the designation `link` back, which stands in the published document
    /// `home`.
    pub(super) fn take_back(&mut self, home: &str, link: &str) -> Result<(), Stop> {
        let id = self.id();
        let (from, to, ty) = ([unit_span(&address(home)?)], [unit_span(&address(link)?)], [unit_span(&address(crate::board::T_RETRACTION)?)]);
        let slots = skep_identity::LinkSlots { from: skep_identity::EntrySlot(&from), to: skep_identity::EntrySlot(&to), ty: skep_identity::EntrySlot(&ty) };
        let frame = self.attested(frames::nullify(home, link, Some(&id)), home, &skep_identity::entry_body_nullify(slots))?;
        self.write(&frame).map(drop)
    }

    /// Returns the ispans of a page that holds `words`, of a record that is public
    /// already, as the check for secrets passes them: the page gives nothing out.
    fn of_windows(&self, of: &Address, words: &[StoredIspan]) -> Result<Judged, Stop> {
        let nowhere = || Stop::Failed("the words of a file have no address".to_string());
        let ispans: Vec<Ispan> = words.iter().map(StoredIspan::ispan).collect::<Option<_>>().ok_or_else(nowhere)?;
        let pieces: Vec<Piece> = ispans.iter().map(|ispan| Some(Piece::Window { start: parse_address(&ispan.i_start_text())?, width: ispan.width })).collect::<Option<_>>().ok_or_else(nowhere)?;
        let passages = ispans.iter().cloned().map(Passage::apart).collect();
        let answer = look(Matter::of_version(of, passages, self.own, self.token)).map_err(|stopped| Stop::Failed(stopped.to_string()))?;
        answer.over_version(&ispans, None, ispans.iter().zip(&pieces)).map_err(|fault| Stop::Failed(fault.to_string()))
    }

    /// Says of a refusal of a part why nothing of it went out.
    pub(super) fn part_refused(&self, rejection: &Rejection) -> Stop {
        if rejection.key().starts_with("attestation_invalid") {
            return Stop::Failed(format!("the board refused a part of the record, since the draft holds other words there than this run read and signed: {}. Nothing of that part was published", refusal_of(rejection)));
        }
        Stop::Board(format!("the board refused a part of the record: {}", refusal_of(rejection)))
    }
}

/// Returns the stop of a run whose session came with no key.
pub(super) fn no_signer() -> Stop {
    Stop::refused("This session came with no key to sign by, and each public write of an import is signed. Nothing was sent or written by this run.")
}
