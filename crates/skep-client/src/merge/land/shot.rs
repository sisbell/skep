//! The shot: the one `publish` of M from the head (the merge record's §1.5).
//!
//! [`Writer::publish`] composes the frame through the publication's request
//! builder and sends it, signed over the board's head where the board has
//! one, and sends it once more where the twin fence meets it or a claim
//! landed past the head's read; the daughters' skip is read before signing
//! and their claims after the shot (the `land` module's doc). A shot naming
//! no daughter whose list the head already holds is refused before its
//! values are read, so no version identical to the head is minted
//! ([`Refusal::HeadHolds`]). The words the shot would make public are looked
//! through for secrets before its request is written out, with the words they
//! will stand among ([`Refusal::LeakGate`]).

use serde_json::Value;
use skep_address::Address;
use skep_identity::{BoardTerm, EntryBody};

use crate::address::parse_address;
use crate::board::answers::ImageIspan;
use crate::board::{acked_addr, acked_at, answers, Answer, Rejection};
use crate::halt::{Halt, Refused};
use crate::allow::values::in_document;
use crate::allow::Lines;
use crate::leak_gate::{self, Matter, Out, Said, Stopped, Unanswered};
use crate::merge::compose::{Ispan, Item};
use crate::merge::reads::{
    comps, content_prefix, first_difference, is_trunk_member, ispans_of, readable_of, session_ended, stretches,
    values_of,
    Family, Merged, Refusal, Side,
};
use crate::merge::windows::{self, AnsweredIspan, ShotParts};
use crate::publication::around::{self, Part};
use crate::publication::request::{cut_against, Cut};
use crate::publication::{self, own_claim_names, owned_by, Door, Piece, Stretch, SupersedeCause, MAX_WIRE_LIST, WHOLE_FORM_EVERY};
use crate::yes::{Digest, MERGES};

use super::faults::{head_owed, own_fault, own_fault_face, shape_face};
use super::standing::Standing;
use super::writer::{Stem, Writer};
use super::SHOT_BODY_BUDGET;

impl Writer<'_> {
    /// Sends the shot, answering the member minted and the ack's position.
    ///
    /// The frame is composed and sent by [`Writer::send_shot`]. Where the board
    /// answers `already_published`, a publication of the draft's words having
    /// landed since [`windows::step`] read the records (the `land` module's
    /// doc, the twin fence), nothing is committed: the records are read again
    /// and `shot` recomposed ([`windows::retwin`]), a member found holding the
    /// list it now states is answered as the landing, and else the shot is sent
    /// once more, its new ispans signed afresh under its own id — a refusal
    /// leaves the id unmemoized (wire.md §Correlation and idempotency).
    ///
    /// # Errors
    ///
    /// [`Writer::send_shot`]'s; the re-read's, [`windows::retwin`]'s and a
    /// member's reads' ([`Writer::standing_member`]); a second
    /// `already_published` as [`Refusal::AlreadyPublished`], naming the draft
    /// and the member the board names; [`Refusal::WindowWithheld`] naming
    /// the origin as the board names it and beside it its words in the list
    /// `shot` places that the head does not carry — a `withheld` naming in
    /// `site.addr` no document this client parses is the board's refusal
    /// verbatim (SP-18) — [`Refusal::NeedsSignedSession`] and
    /// [`Refusal::NoSuchDocument`] as the board answers them; `not_owner`
    /// naming the draft side as
    /// [`Refusal::UnownedDraft`] and naming the document as
    /// [`Refusal::WouldBeRefused`], `too_many_ispans` naming a document as
    /// [`Refusal::WouldBeRefused`], saying that this document's list would be
    /// too long, with the board's detail — naming no document, it is the
    /// placement's budget, of the shot's own table; naming what this client
    /// does not parse, verbatim (SP-18) — `supersede_refused` as
    /// [`Refusal::SupersedeRefused`] with its entry and cause,
    /// `publication_over_budget` as the board's refusal verbatim, never this
    /// library's fault, `kept_place_moved` as the board's verdict in the
    /// person's words, naming the draft that changed since the merge was
    /// composed and that nothing was published, and
    /// `attestation_invalid:board_unavailable` faced as the head the board
    /// owes; the board's refusal of the frame's substance — the shot's own
    /// table, a place the records do not name (`stray_place_unrecorded`), or
    /// another deposit's token, which this frame never carries — as the
    /// library's own faults; an answer of a shape this client does not know,
    /// faced; the board's other refusals verbatim.
    pub(super) fn publish(&self, merged: &Merged, draft: Option<&Address>, shot: &mut ShotParts) -> Result<(Address, u64, Option<Said>), Refusal> {
        let doc = &merged.inputs.doc;
        let draft = draft_of(merged, draft);
        // What the check said of the words, kept past a send whose answer never
        // came: where the version stands all the same, it is what gave them out.
        let mut looked = None;
        let mut sent = self.send_shot(merged, draft.as_ref(), shot, &mut looked);
        // The answer to the first send was lost, and a line no longer let the
        // second go out: the first may have landed all the same.
        if let Err(Refusal::LeakGate(stopped)) = &mut sent {
            if stopped.out != Out::Nothing {
                match self.standing_member(merged, shot) {
                    Ok(Standing::Trunk(member, at) | Standing::Daughter(member, at)) => return Ok((member, at, looked)),
                    Ok(Standing::Absent) => {}
                    Err(_) => stopped.out = Out::Sent("the board does not answer".to_string()),
                }
            }
        }
        if sent.as_ref().ok().and_then(Rejection::of).is_some_and(|r| r.key() == "already_published") {
            windows::retwin(self, merged, shot)?;
            match self.standing_member(merged, shot)? {
                Standing::Trunk(member, at) | Standing::Daughter(member, at) => return Ok((member, at, looked)),
                Standing::Absent => {}
            }
            sent = self.send_shot(merged, draft.as_ref(), shot, &mut looked);
        }
        let v = sent?;
        if let (Some(addr), Some(at)) = (acked_addr(&v), acked_at(&v)) {
            let member = parse_address(addr).ok_or_else(|| shape_face("publish", &v))?;
            return Ok((member, at, looked));
        }
        let Some(r) = Rejection::of(&v) else { return Err(shape_face("publish", &v).into()) };
        let site = r.site().addr.as_deref().and_then(parse_address);
        Err(match r.key() {
            // The words refused: the ispans of the list the shot placed whose
            // origin the board names, but those the head carries, which
            // the source gate never consults (PUB-6.24). Where it names no
            // document this client parses, none is typed in its place: the
            // wire names one on every `withheld` (wire.md §Rejections), and
            // never the trunk, whose own words the gate never consults. The
            // answer rides verbatim (SP-18).
            "withheld" => match site {
                Some(origin) => {
                    let head = merged.maps.first().map_or(&[][..], |head| head.ispans.as_slice());
                    let positions = stretches(shot.ispans.iter().map(|placed| {
                        (placed.ispan.origin == origin && !windows::carried(head, &placed.ispan), placed.ispan.width)
                    }));
                    Refusal::WindowWithheld { origin, positions }
                }
                None => Refusal::Halt(r.refused(&v)),
            },
            "signed_session_required" => Refusal::NeedsSignedSession,
            "doc_not_registered" => Refusal::NoSuchDocument(doc.clone()),
            // The draft side another account's, named.
            "not_owner" if site.is_some() && site == draft => match site.clone() {
                Some(draft) => Refusal::UnownedDraft { draft },
                None => own_fault("the shot", &r),
            },
            // The document another account's, named.
            "not_owner" if site.as_ref() == Some(doc) => Refusal::WouldBeRefused {
                code: "not_owner",
                why: format!("{doc} is another account's, and only its owner publishes a version of it: this line acts as {}", self.merger.account),
            },
            // One document's list past its cap, named; with no site it is the
            // placement's budget, this library's own fault (wire.md
            // §Rejection codes).
            "too_many_ispans" if r.site().addr.is_some() => match site {
                Some(long) => Refusal::WouldBeRefused {
                    code: "too_many_ispans",
                    why: format!("{long}'s list of pieces would be too long{}", r.detail().map(|count| format!(": {count}")).unwrap_or_default()),
                },
                None => Refusal::Halt(r.refused(&v)),
            },
            // The plan's judgement of the daughters, typed: the board's
            // verdict, never this frame's fault; a detail this client does
            // not know rides verbatim.
            // Another version landed first, and the shot asks for the head: nothing stands.
            "head_moved" => match site {
                Some(head) => Refusal::HeadMoved { doc: doc.clone(), head },
                None => Refusal::Halt(r.refused(&v)),
            },
            "supersede_refused" => match SupersedeCause::of(r.detail(), r.site()) {
                Some(cause) => {
                    Refusal::SupersedeRefused { index: r.site().index.unwrap_or(0), cause }
                }
                None => Refusal::Halt(r.refused(&v)),
            },
            // The twin fence met again past the one re-read, or naming no
            // draft and no member: a second race, typed, or an answer this
            // client can only say verbatim.
            "already_published" => match (draft.clone(), site.clone()) {
                (Some(draft), Some(member)) => Refusal::AlreadyPublished { draft, member },
                _ => Refusal::Halt(r.refused(&v)),
            },
            "publication_over_budget" => Refusal::Halt(r.refused(&v)),
            // The draft changed past the position its kept places were read
            // at: the board's verdict, nothing committed, never this client's
            // fault, in the person's words.
            "kept_place_moved" => {
                let changed = site.as_ref().or(draft.as_ref()).unwrap_or(doc);
                Refusal::Halt(Halt::Refused(Refused {
                    status: 200,
                    code: r.code().to_string(),
                    detail: Some(format!(
                        "{changed} changed after the merge was composed at position {} — nothing was published; run the merge again, which reads the draft as it stands",
                        merged.as_of
                    )),
                    op: r.op().map(str::to_string),
                    body: v.clone(),
                }))
            }
            "base_superseded"
            | "base_not_in_chain"
            | "base_extent_too_large"
            | "bad_ispan"
            | "dangling_source"
            | "source_not_registered"
            | "not_owner"
            | "too_many_ispans"
            | "too_many_values"
            | "private_source_versionless"
            | "stray_place_unrecorded"
            | "link_home_refused"
            | "old_refused"
            | "duplicate_original"
            | "read_with_in_links"
            | "record_in_links"
            | "retract_refused"
            | "read_with_refused"
            | "malformed" => own_fault("the shot", &r),
            // The board's state, never this library's frame (a reorder).
            "attestation_invalid:board_unavailable" => head_owed(format!(
                "{}: the board refused the shot, serving no head record (`H.1`) to verify its signature over — a head the board owes, never this library's frame",
                r.token()
            ))
            .into(),
            k if k.starts_with("attestation_") => own_fault("the shot's attest", &r),
            _ => Refusal::Halt(r.refused(&v)),
        })
    }

    /// Composes the shot and sends it, answering the board's document.
    ///
    /// The frame and its body go through the publication's request builder
    /// with the daughters as its one deposit list — every copied ispan's values
    /// re-read at the head through the side that holds them, each holder's
    /// ispans in as few reads as the budgets allow, every window by address, the
    /// base group the head and its extent as read, `supersede` the `Member`
    /// sides with the skip read first ([`Writer::daughters`]) — and, where the
    /// shot renders a draft side, the list cut where that draft cuts it with
    /// its kept place beside each piece ([`windows::kept_places`]; none for
    /// a draft named beside the sides, whose image no read made) — then the
    /// frame with its `attest` and its id, the records read again first
    /// ([`windows::recheck`]), sent through [`Writer::answered_write`], so a
    /// lost acknowledgment is asked again once under the same id, and the
    /// frame sent once more, signed, under the same id where it went
    /// unsigned and a claim landed past the head's read
    /// ([`Writer::attest_after_claim`]). Where the skip leaves no daughter
    /// and the head holds the whole list (`head_holds`), nothing is sent.
    /// `looked` is given what the check for secrets says of the words, as soon as
    /// they were looked through and again as each send was held to it.
    ///
    /// **Sent by its places against the head.** The list is cut against the
    /// head's image, which the composition read ([`Writer::form_of`]): the
    /// frame carries the stretches of the head the merge replaces and the
    /// ispans that replace them, and no ispan the head holds where the merged
    /// list does — so the values read, the body signed and the frame sent
    /// follow the change, and a file of any length lands where its change
    /// fits one write. The whole list is sent, with the head as its base,
    /// where the head stands one short of the chain's bound
    /// ([`WHOLE_FORM_EVERY`]).
    ///
    /// # Errors
    ///
    /// [`windows::no_tree_record`]'s, where the document, the draft named or a
    /// draft side is a file tree's record, nothing sent;
    /// [`windows::no_file_of_a_project`]'s, nothing sent; the head's
    /// `doc_metadata` read's refusal, where its depth is read;
    /// [`Refusal::OverCap`] over the ispans the frame would carry — the
    /// change's, or the whole list's where the whole is sent — the list the
    /// kept places cut, nothing sent;
    /// [`Refusal::BodyOverBudget`] where the copied positions alone pass
    /// [`SHOT_BODY_BUDGET`] at four bytes each, nothing read; then the head's
    /// refusal and halts ([`Writer::signing_term`]), read before the values,
    /// nothing sent, and read again after a claim, nothing sent past it; the
    /// skip reads' refusals at the daughters; [`Writer::check_brought`]'s, where
    /// a private side brings an open gap, nothing sent; [`Refusal::HeadHolds`] where no
    /// daughter is left and the head holds the list, nothing sent;
    /// [`Writer::check_settled`]'s, where a gap of the merge is open, nothing sent;
    /// [`Refusal::WindowPartsOwed`] naming a part a record names since its
    /// answer was given; the value reads' refusals;
    /// [`Refusal::BodyOverBudget`] where the composed body passes the budget,
    /// nothing sent; the attest's fault; an ispan with no address and a window
    /// of width 0, as the library's own faults; the death signal,
    /// [`Refusal::SessionEnded`]; a dial fault after the one re-ask.
    fn send_shot(
        &self,
        merged: &Merged,
        draft: Option<&Address>,
        shot: &ShotParts,
        looked: &mut Option<Said>,
    ) -> Result<Value, Refusal> {
        let doc = &merged.inputs.doc;
        let Ready { mut request, body, term, digest, .. } = self.ready(merged, draft, shot, looked)?;
        // The yes was given to one statement, and this is the request that it is of.
        if self.agreed.is_some_and(|agreed| agreed != digest) {
            return Err(Refusal::Restated);
        }
        let frame = request.frame(self.attest(term, doc, &body)?).map_err(unanswered)?;
        let mut v = self.sent(&frame, &mut request, looked)?;
        // A claim landed past the head's read: the shot once more, signed,
        // under its own id (the `land` module's doc).
        if let Some(attest) = self.attest_after_claim(term, &v, doc, &body)? {
            v = self.sent(&request.frame(Some(attest)).map_err(unanswered)?, &mut request, looked)?;
        }
        Ok(v)
    }

    /// Composes the shot, asks all that would refuse it, and returns it with the digest of
    /// what it says: all of [`Writer::send_shot`] but the send.
    ///
    /// # Errors
    ///
    /// [`Writer::send_shot`]'s that are met before the send.
    pub(super) fn ready(&self, merged: &Merged, draft: Option<&Address>, shot: &ShotParts, looked: &mut Option<Said>) -> Result<Ready, Refusal> {
        let doc = &merged.inputs.doc;
        let head = &merged.inputs.head;
        // The list as sent: cut at the kept places of the draft side the shot
        // renders, its image the one the composition read — at the head
        // inside its fences, or as of the draft's named position.
        let rendered = draft.filter(|d| merged.inputs.sides.iter().any(|s| matches!(s, Side::Draft { at, .. } if at == *d)));
        let image = rendered.and_then(|d| merged.maps.iter().find(|m| m.doc == *d)).map(|m| m.ispans.as_slice());
        let sent = windows::kept_places(&shot.ispans, image);
        // A file tree's record is written by an import alone: neither the
        // document this shot adds a version to nor a draft whose words it
        // publishes is one.
        let sides = merged.inputs.sides.iter().filter_map(|side| match side {
            Side::Draft { at, .. } => Some(at),
            _ => None,
        });
        windows::no_tree_record(self, std::iter::once(doc).chain(draft).chain(sides))?;
        windows::no_file_of_a_project(self, doc)?;
        // The form: the change against the head, or the whole list. What
        // one write sends is held to the cap, never the merged list's count.
        let form = self.form_of(merged, &sent)?;
        // The version as it will stand, which the words around its new ones
        // are read from.
        let whole = sent;
        let (sent, stretches): (Vec<(AnsweredIspan, Option<u64>)>, Vec<Stretch>) = match form {
            Some(cut) => (cut.of(&whole), cut.stretches),
            None => (whole.clone(), Vec::new()),
        };
        if sent.len() > merged.cap {
            return Err(Refusal::OverCap { ispans: sent.len(), cap: merged.cap });
        }
        // Every copied word costs the body its four-byte length at least,
        // after the eight-byte count of positions: a list past the budget so
        // counted is refused before any value is read.
        let copied =
            |placed: &AnsweredIspan| matches!(placed.family, Family::Own | Family::DraftNative);
        let least = sent
            .iter()
            .filter(|(placed, _)| copied(placed))
            .fold(8u64, |least, (placed, _)| {
                least.saturating_add(placed.ispan.width.saturating_mul(4))
            });
        if least > SHOT_BODY_BUDGET as u64 {
            return Err(Refusal::BodyOverBudget {
                bytes: least,
                budget: SHOT_BODY_BUDGET,
            });
        }
        let sent_places: Vec<bool> = sent.iter().map(|(placed, _)| placed.family == Family::DraftNative).collect();
        let term = self.signing_term()?;
        let supersede = self.daughters(merged)?;
        self.check_brought(merged)?;
        // A shot that supersedes nothing and places the head's own list
        // would mint a version identical to the head.
        if supersede.is_empty() && head_holds(merged, &shot.ispans)? {
            return Err(Refusal::HeadHolds { head: head.clone() });
        }
        self.check_settled(merged)?;
        // Every copied ispan's values, read at the head through the side that
        // holds it, each holder's ispans in as few reads as the budgets allow.
        let through: Vec<(Option<usize>, &Ispan)> = sent
            .iter()
            .filter(|(placed, _)| copied(placed))
            .map(|(placed, _)| (placed.side.map(|s| s.0 as usize), &placed.through))
            .collect();
        let mut values = values_of(&self.reader, doc, &merged.maps, &through)?.into_iter();
        let mut ispans = Vec::with_capacity(sent.len());
        let mut pieces = Vec::with_capacity(sent.len());
        let mut places = Vec::with_capacity(sent.len());
        for (placed, place) in &sent {
            places.push(*place);
            let ispan = &placed.ispan;
            let i_start = ispan
                .address_at(0)
                .ok_or_else(|| own_fault_face("an ispan of M names no address", format!("{ispan:?}")))?;
            ispans.push(publication::Ispan::new(ispan.origin.clone(), ispan.i_start, ispan.width));
            match placed.family {
                Family::Window => {
                    if ispan.width == 0 {
                        return Err(own_fault_face("a window of width 0", format!("{ispan:?}")));
                    }
                    pieces.push(Piece::Window { start: i_start, width: ispan.width });
                }
                Family::Own | Family::DraftNative => {
                    let items = values.next().ok_or_else(|| own_fault_face("a copied ispan's values were not read", format!("{ispan:?}")))?;
                    pieces.push(Piece::Values(items));
                }
            }
        }
        let (version, answer) = self.look_through(merged, draft, image, &whole, &sent, &pieces)?;
        *looked = Some(answer.said());
        // THE REQUEST BUILDER, with the daughters alone: the merge's delta
        // from a publication is no other deposit and no `also_places`.
        let n = ispans.len();
        let said = answer.said();
        let request = publication::Request {
            doc: Some(doc.clone()),
            mint: None,
            claim: false,
            base: Some((head.clone(), merged.head_extent)),
            // Where a version stands is part of what a yes is given to: at the head, or
            // nowhere (CLIENT-2504, PUB-2948).
            require_head: true,
            stretches,
            draft: draft.cloned(),
            also: Vec::new(),
            // A merge shot is no publication of the draft it names: M holds
            // the other sides' words, so the draft's recorded base stands
            // (skep #944) wherever a draft rides.
            keep_base: draft.is_some(),
            ispans,
            places,
            also_places: Vec::new(),
            stray_records: vec![0; n],
            pieces,
            version,
            answer: Some(answer),
            entries: Vec::new(),
            retract: Vec::new(),
            originals: Vec::new(),
            read_with: Vec::new(),
            supersede,
            unspellable: Vec::new(),
            id: Stem::of(&shot.text(merged)).id("publish"),
            count: publication::Count::default(),
            price: publication::Price::default(),
            as_of: self.reader.as_of(),
        };
        let body = request.body();
        if body.as_bytes().len() > SHOT_BODY_BUDGET {
            let bytes = body.as_bytes().len() as u64;
            return Err(Refusal::BodyOverBudget {
                bytes,
                budget: SHOT_BODY_BUDGET,
            });
        }
        // The records read again just before the send: a part a record names
        // since its answer was given is refused again, nothing published.
        windows::recheck(self, merged, shot, draft)?;
        let out = goes_out(&whole, &sent_places, &request.pieces);
        let digest = self.digest(merged, shot, &out, &request.supersede)?;
        Ok(Ready { request, body, term, digest, out, said })
    }

    /// Returns the digest of what a shot says: the board, by its chain and its address; the
    /// account; the document; the head; each side; the merged text, `out`, each piece with
    /// the address that its words come from and, where they go out as new words, the words;
    /// the versions that it marks as superseded; and each answer that was given at a
    /// private passage (CLIENT-2970).
    ///
    /// Neither the position that the merge was composed at is in it nor who chose at a gap:
    /// a write elsewhere on the board changes nothing of what goes out. The other members
    /// of the request follow from these, or touch the draft alone, which stays private: its
    /// kept places, that its base stands, and the request's own id. How the change is cut
    /// against the head follows from the head and the text.
    ///
    /// # Errors
    ///
    /// The board's head record's.
    fn digest(&self, merged: &Merged, shot: &ShotParts, out: &[GoesOut], supersede: &[Address]) -> Result<String, Refusal> {
        let mut digest = Digest::of(MERGES);
        digest.board(self.board)?;
        digest.field(self.merger.account);
        digest.field(merged.inputs.doc.to_string());
        digest.field(merged.inputs.head.to_string());
        digest.list(merged.inputs.sides.iter(), |digest, side| {
            digest.field(match side {
                Side::Member(_) => "alternative",
                Side::Draft { .. } => "draft",
                Side::Fork(_) => "fork",
            });
            digest.field(side.address().to_string());
        });
        digest.list(out.iter(), |digest, piece| {
            digest.field(piece.ispan.origin.to_string());
            digest.number(piece.ispan.i_start);
            digest.number(piece.ispan.width);
            match &piece.new {
                None => digest.number(0),
                Some(words) => {
                    digest.number(1);
                    digest.list(words.iter(), |digest, word| digest.field(word));
                }
            }
        });
        digest.list(supersede.iter(), |digest, daughter| digest.field(daughter.to_string()));
        digest.list(shot.recorded.iter(), |digest, answer| {
            digest.field(answer.from.origin.to_string());
            digest.number(answer.from.i_start);
            digest.number(answer.from.width);
            digest.field(answer.answer.as_str());
            digest.maybe(answer.to.as_ref().map(|to| format!("{}.{}+{}", to.origin, to.i_start, to.width)));
        });
        Ok(digest.end())
    }

    /// Sends the shot's frame, and once more under its id where the transport
    /// lost the answer, as [`Writer::answered_write`] does. Ahead of each send a
    /// value that the owner lets pass is held against their lines again
    /// (PUB-2917).
    ///
    /// # Errors
    ///
    /// [`Refusal::LeakGate`] where a line was taken back meanwhile: nothing more
    /// is sent, and at the second send whether the first landed is not known
    /// here. Else [`Writer::answered_write`]'s.
    fn sent(&self, frame: &Value, request: &mut publication::Request, looked: &mut Option<Said>) -> Result<Value, Refusal> {
        let mut still = |request: &mut publication::Request| match &mut request.answer {
            Some(answer) if !answer.let_pass().is_empty() => answer.still(&Lines::read_for(self.board, self.merger.token, self.merger.account)).map(|()| *looked = Some(answer.said())),
            _ => Ok(()),
        };
        still(request).map_err(Refusal::LeakGate)?;
        let answer = match self.board.op(Some(self.merger.token), frame) {
            Err(Halt::Dial(_)) => {
                let lost = |stopped| Refusal::LeakGate(Stopped { out: Out::Sent("the board does not show the version".to_string()), ..stopped });
                still(request).map_err(lost)?;
                self.board.op(Some(self.merger.token), frame)
            }
            answer => answer,
        };
        match answer? {
            Answer::Closed => Err(session_ended("publishing the merge", self.reader.on_end())),
            Answer::Document(v) => Ok(v),
        }
    }

    /// Asks the check for secrets of the version the shot would leave
    /// standing, `whole`, and returns its ispans beside the answer.
    ///
    /// New are the draft side's words, whose values are among `pieces`, the
    /// pieces of `sent`. The head's own words are public already, and so is
    /// what a window shows, or its owner keeps it private. What stands around
    /// the new words is taken from the whole list, before it is cut against the
    /// head, each ispan read through an image that holds it.
    ///
    /// # Errors
    ///
    /// [`Refusal::LeakGate`] where something stops the shot; the reads'
    /// refusals, but for a window's words the board withholds, which are let
    /// stand and named; [`Refusal::Unreadable`] where it withholds the
    /// document's own, which are public.
    fn look_through(
        &self,
        merged: &Merged,
        draft: Option<&Address>,
        image: Option<&[ImageIspan]>,
        whole: &[(AnsweredIspan, Option<u64>)],
        sent: &[(AnsweredIspan, Option<u64>)],
        pieces: &[Piece],
    ) -> Result<(Vec<publication::Ispan>, leak_gate::Answer), Refusal> {
        let version = published(whole);
        let is_new = |placed: &AnsweredIspan| placed.family == Family::DraftNative;
        let mut words = sent.iter().zip(pieces).filter(|((placed, _), _)| is_new(placed)).map(|(_, piece)| piece);
        let standing: Vec<around::Standing<'_>> = whole
            .iter()
            .zip(&version)
            .map(|((placed, place), ispan)| {
                let new = is_new(placed).then(|| words.next()).flatten();
                around::Standing {
                    ispan,
                    at: place.or_else(|| held_at(image?, &placed.through)),
                    new: new.map(|piece| if let Piece::Values(values) = piece { values.as_slice() } else { &[] }),
                    public: ispan.origin == merged.inputs.doc,
                }
            })
            .collect();
        let unread = |why| match why {
            around::Unread::Withheld(document) => Refusal::Unreadable(document),
            around::Unread::Count => own_fault_face("the words around the merge's new ones do not read whole", "a value read answered another count of positions than was asked".to_string()),
        };
        let passages = around::passages(&standing, unread, |parts| self.readable(merged, whole, parts))?;
        // With no draft there is no new word, and nothing is told by its place.
        let draft = draft.unwrap_or(&merged.inputs.doc);
        let mut judged = leak_gate::look_past(Matter::of_version(draft, passages, self.merger.own, self.merger.token), || Lines::read_for(self.board, self.merger.token, self.merger.account));
        Door::new(self.board, self.merger.token).on_lines(&draft.to_string(), &mut judged);
        let only_merged = |stopped: Stopped| Stopped { only_merged: !self.holds_whole(draft, &stopped), ..stopped };
        Ok((version, judged.map_err(|stopped| Refusal::LeakGate(only_merged(stopped)))?))
    }

    /// Returns whether `draft` by itself holds each value that stopped the shot, so
    /// that `skep allow` finds it there. A merge can bring two halves together that
    /// stand in no document side by side. A draft that does not read is taken to
    /// hold none, since the merge landed in a draft holds them all.
    fn holds_whole(&self, draft: &Address, stopped: &Stopped) -> bool {
        let wholes: Vec<&[u8]> = stopped.matches.iter().filter_map(|one| one.whole()).map(|whole| whole.bytes()).collect();
        if wholes.is_empty() {
            return true;
        }
        let found = in_document(self.board, self.merger.token, draft, self.merger.own, &Lines::none());
        found.is_ok_and(|found| wholes.iter().all(|whole| found.values.iter().any(|value| value.whole() == Some(whole))))
    }

    /// Reads the values of `parts` of the merged list, one a position, part
    /// after part, and `None` at a word the board withholds from the merger.
    ///
    /// The words of the shot itself are read by [`values_of`], which such a
    /// word refuses. Here it only stands beside them, and the shot makes none
    /// of it public.
    ///
    /// # Errors
    ///
    /// [`readable_of`]'s.
    fn readable(&self, merged: &Merged, whole: &[(AnsweredIspan, Option<u64>)], parts: &[Part]) -> Result<Vec<Option<Item>>, Refusal> {
        let through = |part: &Part| {
            let through = &whole[part.ispan].0.through;
            Ispan::new(through.origin.clone(), through.i_start + part.from, part.width)
        };
        let ispans: Vec<Ispan> = parts.iter().map(through).collect();
        Ok(readable_of(&self.reader, &merged.inputs.doc, &merged.maps, &ispans)?.concat())
    }

    /// Returns the cut of `sent`, the list a shot would send whole, against
    /// the head — the stretches of the head the merge replaces and which
    /// ispans replace them — or `None` where the shot sends the whole list.
    ///
    /// The head's image is the composition's own, read at the head's extent
    /// ([`Merged::head_extent`]), so the cut reads nothing of the board
    /// (`cut_against`). An ispan rides the shot, whatever the head holds, where
    /// the commit re-mints it — a draft side's words — and where it carries
    /// a kept place: its index is the place's. The whole list is sent where
    /// the head stands one short of the chain's bound, its depth read off
    /// its `doc_metadata` — so the member minted ends the chain, signed over
    /// its whole arrangement — where the cut replaces the head whole, and
    /// where it names more stretches than one list carries.
    ///
    /// # Errors
    ///
    /// The head's `doc_metadata` read's refusal.
    fn form_of(&self, merged: &Merged, sent: &[(AnsweredIspan, Option<u64>)]) -> Result<Option<Cut>, Refusal> {
        let Some(head) = merged.maps.first() else { return Ok(None) };
        let depth = self.reader.metadata(&merged.inputs.head, None)?.chain_depth.unwrap_or(0);
        if depth.saturating_add(1) >= WHOLE_FORM_EVERY {
            return Ok(None);
        }
        let ispans = published(sent);
        let rides = |index: usize| sent[index].0.family == Family::DraftNative || sent[index].1.is_some();
        let cut = cut_against(&head.ispans, merged.head_extent, &ispans, &rides);
        let whole = cut.stretches == [Stretch { start: 1, width: merged.head_extent, count: ispans.len() }];
        Ok((!whole && cut.stretches.len() <= MAX_WIRE_LIST).then_some(cut))
    }

    /// Returns the `attest` a shot sent unsigned is sent again with, where a
    /// claim landed past the head's read.
    ///
    /// The shot went out with `sent_with`, the term [`Writer::signing_term`]
    /// read before it; where that was none — a board read as no one's — and
    /// the board answered `v` refusing it `attestation_required`, a claim
    /// landed between the read and the shot's turn, its head written, and
    /// the board refused the shot before its transaction (wire.md
    /// §Credential refusals, a reorder). The head is read again and the
    /// `attest` composed over `body`, the shot's `doc` row `doc`, for the
    /// shot's one re-send under its own id: the refusal left the id
    /// unmemoized (wire.md §Correlation and idempotency). `None` where the
    /// shot went signed, or `v` is another answer: a signed shot refused so
    /// is the shot's own fault arm.
    ///
    /// # Errors
    ///
    /// The second read's: a head that stands and cannot be read; a claimed
    /// board serving no head record, faced as [`head_owed`]; and one serving
    /// none with no claimant named, faced the same, naming the board's token
    /// — the board refused the shot for want of a signature this read finds
    /// no head to make. Then the attest's fault. Nothing is sent past any of
    /// them.
    fn attest_after_claim(
        &self,
        sent_with: Option<BoardTerm>,
        v: &Value,
        doc: &Address,
        body: &EntryBody,
    ) -> Result<Option<Value>, Refusal> {
        if sent_with.is_some() {
            return Ok(None);
        }
        let Some(r) = Rejection::of(v).filter(|r| r.key() == "attestation_required") else {
            return Ok(None);
        };
        let Some(term) = self.signing_term()? else {
            return Err(head_owed(format!(
                "{}: the board refused the shot for want of its signature and serves no head record (`H.1`) to sign it over",
                r.token()
            ))
            .into());
        };
        self.attest(Some(term), doc, body)
    }

    /// Returns the shot's `supersede`: the daughters — every `Member` side, in
    /// side order — with THE SKIP read first, as the board's plan decides it:
    /// `in_claims{y: the daughter, view: active}` at each, one an active claim
    /// of the merger's own already names dropped, so the body signed is the
    /// body the board composes (the `land` module's doc). A draft side and a
    /// fork side name no daughter.
    ///
    /// A daughter an active claim of the merger's own names superseded by a
    /// trunk member past the head the merge composed on is kept: that claim
    /// rode a shot the trunk took after the composition read its head, so
    /// the trunk moved, and the board refuses a list naming the daughter
    /// whole, `head_moved`, ahead of any skip (wire.md §The publish shot and
    /// head-float, the deposits). The shot then lands on the trunk or not at
    /// all, never as a permanent daughter holding another copy of a merge the
    /// trunk already took (ruling (ii) of the supersede race; skep #806).
    ///
    /// # Errors
    ///
    /// The `in_claims` read's refusal at a daughter ([`Reader::in_claims`]),
    /// claims that do not read whole among them, nothing sent.
    ///
    /// [`Reader::in_claims`]: crate::merge::reads::Reader::in_claims
    fn daughters(&self, merged: &Merged) -> Result<Vec<Address>, Refusal> {
        let (doc, head) = (&merged.inputs.doc, &merged.inputs.head);
        let account = self.merger.account;
        // The head is a trunk member of `doc` (`check_shape`), so a claim's
        // `new` on the trunk compares with it by its version alone.
        let past_the_head = |claim: &answers::Claim| {
            claim.active
                && owned_by(&claim.home, account)
                && parse_address(&claim.new)
                    .is_some_and(|new| is_trunk_member(doc, &new) && comps(&new) > comps(head))
        };
        let mut out = Vec::new();
        for side in &merged.inputs.sides {
            let Side::Member(daughter) = side else { continue };
            let claims = self.reader.in_claims(daughter)?;
            if !own_claim_names(&claims, account) || claims.iter().any(past_the_head) {
                out.push(daughter.clone());
            }
        }
        Ok(out)
    }

    /// Returns the claims' read: the active claims whose `new` is the member,
    /// read at each daughter after the shot — the claims the shot deposited
    /// (the `land` module's doc), each homed in the trunk, and any another
    /// writer filed naming the member.
    ///
    /// A claim at an address longer than this client holds, where none stands,
    /// is passed over.
    ///
    /// # Errors
    ///
    /// The `in_claims` read's refusal at a daughter, claims that do not read
    /// whole among them.
    pub(super) fn claims_standing(&self, merged: &Merged, member: &Address) -> Result<Vec<Address>, Refusal> {
        let mut out = Vec::new();
        let member = member.to_string();
        for side in &merged.inputs.sides {
            let Side::Member(daughter) = side else { continue };
            let naming = self.reader.in_claims(daughter)?.into_iter().filter(|claim| claim.active && claim.new == member);
            out.extend(naming.filter_map(|claim| parse_address(&claim.claim)));
        }
        Ok(out)
    }
}

/// A shot that would go out: composed, looked through and asked about, and not sent.
pub(super) struct Ready {
    /// The request.
    pub(super) request: publication::Request,
    /// Its signed body.
    body: EntryBody,
    /// What that is signed over.
    term: Option<BoardTerm>,
    /// The digest of what it says.
    pub(super) digest: String,
    /// The text of the version, piece after piece.
    pub(super) out: Vec<GoesOut>,
    /// What the check for secrets says of its words.
    pub(super) said: Said,
}

/// One piece of a version's text, by where its words come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoesOut {
    /// The words, by their address before the publication.
    pub ispan: Ispan,
    /// The words themselves, one value a position, where the publication makes them
    /// public as new words of the document; `None` where it names words that stand.
    pub new: Option<Vec<Vec<u8>>>,
}

/// Returns the draft that a shot of `merged` takes new words from: the one that is named,
/// and else the draft side where the merge has words that are its own.
pub(super) fn draft_of(merged: &Merged, named: Option<&Address>) -> Option<Address> {
    let side = || {
        merged.inputs.sides.iter().find_map(|side| match side {
            Side::Draft { at, .. } => Some(at.clone()),
            _ => None,
        })
    };
    named.cloned().or_else(|| merged.families.contains(&Family::DraftNative).then(side).flatten())
}

/// Returns the pieces of `whole`, the version as it will stand, two that go on from each
/// other as one. `is_new` says of each ispan of the request whether its words are new, and
/// `pieces` has the values of those.
fn goes_out(whole: &[(AnsweredIspan, Option<u64>)], is_new: &[bool], pieces: &[Piece]) -> Vec<GoesOut> {
    let mut words = is_new.iter().zip(pieces).filter(|(new, _)| **new).map(|(_, piece)| if let Piece::Values(values) = piece { values.clone() } else { Vec::new() });
    let mut out: Vec<GoesOut> = Vec::new();
    for (placed, _) in whole {
        let new = (placed.family == Family::DraftNative).then(|| words.next().unwrap_or_default());
        match (out.last_mut(), new) {
            (Some(GoesOut { ispan, new: held }), new) if ispan.origin == placed.ispan.origin && ispan.reach() == placed.ispan.i_start && held.is_some() == new.is_some() => {
                ispan.width += placed.ispan.width;
                held.iter_mut().for_each(|held| held.extend(new.iter().flatten().cloned()));
            }
            (_, new) => out.push(GoesOut { ispan: placed.ispan.clone(), new }),
        }
    }
    out
}

/// Returns the ispans of a list a shot sends, as a publication spells them.
fn published(sent: &[(AnsweredIspan, Option<u64>)]) -> Vec<publication::Ispan> {
    sent.iter().map(|(placed, _)| publication::Ispan::new(placed.ispan.origin.clone(), placed.ispan.i_start, placed.ispan.width)).collect()
}

/// Returns where the draft whose `image` is given holds the whole of `ispan`
/// in one stretch.
fn held_at(image: &[ImageIspan], ispan: &Ispan) -> Option<u64> {
    let chain = content_prefix(&ispan.origin);
    image.iter().find(|held| held.prefix == chain && held.first <= ispan.i_start && ispan.reach() <= held.first + held.width).map(|held| held.ordinal + (ispan.i_start - held.first))
}

/// The request's words are not the ones that were looked through.
fn unanswered(unanswered: Unanswered) -> Refusal {
    own_fault_face("the merge's words were not looked through", unanswered.to_string())
}

/// Returns whether the head, as the composition imaged it, holds `ispans`.
///
/// It does where no ispan re-mints a draft side's words and the head's image
/// is the list itself, ispan for ispan by identity, nothing beside it: a shot of
/// `ispans` from the head would mint the head's own list again.
///
/// # Errors
///
/// An ispan of the head's image that is no content I-address, the board's
/// fault, faced.
fn head_holds(merged: &Merged, ispans: &[AnsweredIspan]) -> Result<bool, Refusal> {
    let Some(head) = merged.maps.first() else {
        return Ok(false);
    };
    if ispans
        .iter()
        .any(|placed| placed.family == Family::DraftNative)
    {
        return Ok(false);
    }
    let held = ispans_of(&head.ispans)?;
    let placed: Vec<(Ispan, Family)> = ispans
        .iter()
        .map(|placed| (placed.ispan.clone(), Family::Own))
        .collect();
    Ok(first_difference(&placed, &held, &merged.inputs.doc).is_none())
}
