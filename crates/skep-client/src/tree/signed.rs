//! The signed publication of a draft's words: a new public document made of them, or
//! the next version of one.
//!
//! An import publishes its record by it, part by part, a change is handed in by it, and a
//! word on one goes out by it.
//! So what is signed, and how the frame spells the same, stands here once
//! ([`Publication::signed`]), and so does the signing of any other public write of
//! either ([`attested`]).
//!
//! **What is signed is what the caller read** and had judged: each word by its value.
//! Where the draft holds another word at an address that is sent, the board finds the
//! signature untrue, and nothing goes out (TREE-RECORD-1371). A board that nobody has
//! claimed has no first record to sign over, and takes the write unsigned.
//!
//! **Two ways to make a next version** ([`Onto`]). The words stand behind those of the
//! version before, as a record grows; or they stand in the place of all of them, as each
//! seal of a change is a page of its own. Either is made from the newest version or
//! refused (TREE-RECORD-1105).
//!
//! Nothing here asks the board but for its first record, and nothing here sends.

use serde_json::{json, Value};
use skep_address::Address;
use skep_identity::{entry_body_publication, entry_body_publish, entry_frame, unit_span, DepositHome, DepositKind, DepositRow, DepositSlot, DocTerm, EntryBody, MemberPositions, ShotBase, ShotSegmentPiece, SlotElement};

use crate::address::parse_address;
use crate::board::frames::{self, PublishFrame, PublishMembers};
use crate::board::{Board, BoardHead};
use crate::halt::Halt;
use crate::leak_gate::{Judged, Thing};
use crate::sign::{sig_hex, Signer};

/// Why a write was not signed. Nothing was sent.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum NotSigned {
    /// The board's first record was not read.
    Halt(Halt),
    /// The board says that it has one and serves none.
    NoRecord,
    /// The session came with no key to sign by.
    NoKey,
    /// What stands in the place of an address is none.
    NoAddress(String),
}

pub(super) fn address(text: &str) -> Result<Address, NotSigned> {
    parse_address(text).ok_or_else(|| NotSigned::NoAddress(text.to_string()))
}

/// Returns `frame` with the signature of `account` over `body`, for a write whose
/// document is `doc`.
///
/// # Errors
///
/// [`NotSigned`].
pub(crate) fn attested(board: &Board, signer: Option<&dyn Signer>, account: &str, mut frame: Value, doc: &str, body: &EntryBody) -> Result<Value, NotSigned> {
    let term = match board.board_head().map_err(NotSigned::Halt)? {
        BoardHead::Term(term) => term,
        BoardHead::Unclaimed => return Ok(frame),
        BoardHead::Owed { .. } => return Err(NotSigned::NoRecord),
    };
    let signer = signer.ok_or(NotSigned::NoKey)?;
    let alg = signer.public_key().alg();
    let bytes = entry_frame(alg, term, &address(account)?, DocTerm::One(&address(doc)?), body);
    frame["attest"] = json!({"alg": alg, "sig": sig_hex(&signer.sign(&bytes))});
    Ok(frame)
}

/// What a link that rides a publication leads from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeadsFrom {
    /// So many of the publication's own words, from this position on.
    Words(u64, u64),
    /// The new document itself, by its own address.
    #[cfg_attr(not(feature = "merge"), allow(dead_code))]
    Document,
}

/// A link that is written with the publication, in its one commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Rides<'r> {
    /// The published document that it is homed in.
    pub(crate) home: &'r str,
    /// What it leads from.
    pub(crate) from: LeadsFrom,
    /// What it leads to, each by its own address, in their order.
    pub(crate) to: &'r [&'r str],
    /// Its type.
    pub(crate) ty: &'r str,
}

/// What a publication makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Onto<'o> {
    /// A new document, with this link beside it.
    New(Rides<'o>),
    /// The next version of `document` after `member`, which has `extent` positions: the
    /// words stand behind those.
    Behind {
        /// The document.
        document: &'o str,
        /// Its newest version.
        member: &'o str,
        /// How many positions that has.
        extent: u64,
    },
    /// The same, the words standing in the place of all of those.
    #[cfg_attr(not(feature = "merge"), allow(dead_code))]
    InPlaceOf {
        /// The document.
        document: &'o str,
        /// Its newest version.
        member: &'o str,
        /// How many positions that has.
        extent: u64,
    },
}

/// One publication.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Publication<'p> {
    /// Under whom.
    pub(crate) account: &'p str,
    /// What it makes.
    pub(crate) onto: Onto<'p>,
    /// The addresses of the words, as the check for secrets passed them.
    pub(crate) judged: &'p Judged,
    /// The words themselves, for the signature.
    pub(crate) words: &'p [Thing<'p>],
    /// The draft that they are published from.
    pub(crate) draft: &'p str,
    /// Other private drafts that some of them stand in.
    pub(crate) also: &'p [&'p str],
    /// Where each stretch of them stands in the draft, which then shows the published
    /// words there; none where the draft is left as it is.
    pub(crate) places: &'p [Value],
    /// Whether the draft keeps the base that it has.
    pub(crate) keep_base: bool,
    /// The id of the write.
    pub(crate) id: &'p str,
}

impl Publication<'_> {
    /// Returns the frame of it, signed.
    ///
    /// # Errors
    ///
    /// [`NotSigned`].
    pub(crate) fn signed(&self, board: &Board, signer: Option<&dyn Signer>) -> Result<Value, NotSigned> {
        let Publication { account, onto, judged, words, draft, also, places, keep_base, id } = *self;
        let values = words.iter().flat_map(|thing| -> Box<dyn Iterator<Item = ShotSegmentPiece<'_>>> {
            match thing {
                Thing::Text(text) => Box::new(text.chunks(1).map(ShotSegmentPiece::Value)),
                Thing::Value(value) => Box::new(std::iter::once(ShotSegmentPiece::Value(value))),
            }
        });
        let common = PublishMembers { draft: Some(draft), also, places, keep_base, ..PublishMembers::default() };
        let framed = |members: PublishMembers<'_>| frames::publication(&PublishFrame { judged, members, attest: None, id: Some(id) });
        let next = |document, member, extent| PublishMembers { doc: Some(document), base: Some((member, extent)), require_head: true, ..common.clone() };
        match onto {
            Onto::New(Rides { home, from, to, ty }) => {
                let (in_home, typed) = (address(home)?, address(ty)?);
                let to_spans = to.iter().map(|to| address(to).map(|to| unit_span(&to))).collect::<Result<Vec<_>, _>>()?;
                let ty_span = unit_span(&typed);
                let (row, wire) = match from {
                    LeadsFrom::Words(ordinal, width) => (DepositSlot::MemberPositions(vec![MemberPositions { ordinal, width }]), frames::member_end(&[(ordinal, width)])),
                    LeadsFrom::Document => (DepositSlot::Stored(vec![SlotElement::Edition]), frames::addrs_end(&["edition"])),
                };
                let deposit = DepositRow { home: DepositHome::Address(&in_home), kind: DepositKind::Copy, ty: DepositSlot::Stored(vec![SlotElement::Span(&ty_span)]), from: row, to: DepositSlot::Stored(to_spans.iter().map(SlotElement::Span).collect()) };
                let body = entry_body_publication(entry_body_publish(values, None), &[deposit]);
                let links = [frames::link_entry(home, wire, frames::addrs_end(to), frames::addrs_end(&[ty]), None)];
                let frame = framed(PublishMembers { account: Some(account), mint: true, links: &links, ..common.clone() });
                attested(board, signer, account, frame, account, &body)
            }
            Onto::Behind { document, member, extent } => {
                let base = address(member)?;
                let ends = [ShotSegmentPiece::Stretch { start: extent + 1, width: 0 }];
                let body = entry_body_publish(values.chain(ends), Some(ShotBase { member: &base, extent }));
                let stretches = [(extent + 1, 0, judged.ispans().len())];
                let frame = framed(PublishMembers { stretches: &stretches, ..next(document, member, extent) });
                attested(board, signer, account, frame, document, &body)
            }
            Onto::InPlaceOf { document, member, extent } => {
                let base = address(member)?;
                let body = entry_body_publish(values, Some(ShotBase { member: &base, extent }));
                attested(board, signer, account, framed(next(document, member, extent)), document, &body)
            }
        }
    }
}
