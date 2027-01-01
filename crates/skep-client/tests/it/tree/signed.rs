//! Whether an act was really signed, by `skep_client::verify::reader`, over the running
//! board and over boards that lie.
//!
//! [`Publishes`] makes one publication of any shape, signed as its author would by the
//! builders of `skep_identity`, and never by the reader's own code. `shapes` has every
//! honest act read by its word; `lies` has a board lie, one thing at a time; `looks`
//! holds each look by itself; `keys` has the keys that counted; `lost` has rows that lost
//! their record, and what is not there; `landed` has landings, and a project's files held to
//! the records of those.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use skep_client::board::frames::PublishMembers;
use skep_client::dial::{DialError, Dialer, Headers, PlainHttp, Request, RequestHead, Response, StreamedResponse};
use skep_client::verify::reader::Reader;
use skep_client::verify::word::{Covers, Judged, Met, Publication, Signed, WhatWasThere, Word};
use skep_identity::{entry_body_publication, DepositHome, DepositKind, DepositRow, DepositSlot, MemberPositions, SlotElement};

use super::*;
use crate::common::origin_of;

mod keys;
mod landed;
mod lies;
mod looks;
mod lost;
mod rests;
mod shapes;
pub(crate) mod sweep;

/// Changes one answer: it is given the request's line, its body, and the honest answer.
type Lie = Box<dyn Fn(&str, &Value, &mut Value) + Send + Sync>;

struct Lying {
    inner: PlainHttp,
    lie: Lie,
    sent: Arc<AtomicUsize>,
    /// The request that fails, counted from 0.
    cut: Option<usize>,
}

impl Dialer for Lying {
    fn exchange(&self, origin: &skep_client::origin::Origin, req: &Request) -> Result<Response, DialError> {
        if Some(self.sent.fetch_add(1, Ordering::SeqCst)) == self.cut {
            return Err(DialError::Connect("cut by the test".to_string()));
        }
        let mut answer = self.inner.exchange(origin, req)?;
        let asked = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        if let Ok(mut told) = serde_json::from_slice::<Value>(&answer.body) {
            let was = told.clone();
            (self.lie)(&req.path, &asked, &mut told);
            // A lie of this member is one about the answer's status.
            if let Some(status) = told.as_object_mut().and_then(|told| told.remove("status of the answer")) {
                answer.status = status.as_u64().unwrap() as u16;
            }
            if told != was {
                answer.body = told.to_string().into_bytes();
            }
        }
        Ok(answer)
    }

    fn stream(&self, origin: &skep_client::origin::Origin, head: &RequestHead, body: &mut dyn std::io::Read, on_interim: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
        self.inner.stream(origin, head, body, on_interim)
    }
}

impl Rig {
    fn port(&self) -> u16 {
        self._daemon.as_ref().expect("its daemon").port()
    }

    /// A second door to this board, through which each answer goes by `lie`.
    fn lying(&self, lie: impl Fn(&str, &Value, &mut Value) + Send + Sync + 'static) -> Board {
        self.door(None, lie).0
    }

    /// A door that lies and fails its request number `cut`, and how many were sent.
    fn door(&self, cut: Option<usize>, lie: impl Fn(&str, &Value, &mut Value) + Send + Sync + 'static) -> (Board, Arc<AtomicUsize>) {
        let sent = Arc::new(AtomicUsize::new(0));
        (Board::new(origin_of(self.port()), Lying { inner: PlainHttp::patient(), lie: Box::new(lie), sent: sent.clone(), cut }), sent)
    }

    /// The word of `address` for a guest.
    #[track_caller]
    fn word(&self, address: &str) -> Judged {
        word(self.board, address)
    }

    fn claim(&self) -> u64 {
        skep_client::derive::records::credential_records(self.board, ACCOUNT, &[]).unwrap().claim_entry.expect("the claim")
    }
}

/// The word of `address` for a guest of `board`.
#[track_caller]
fn word(board: &Board, address: &str) -> Judged {
    Reader::new(board, None).word_of(address).expect("a word")
}

#[track_caller]
fn signed(judged: &Judged) -> &Signed {
    let Word::Signed(signed) = &judged.word else { panic!("{judged:?}") };
    signed
}

#[track_caller]
fn publication_of(judged: &Judged) -> &Publication {
    let Covers::Publication(covered) = &signed(judged).covers else { panic!("{judged:?}") };
    covered
}

#[track_caller]
fn met(judged: &Judged) -> &Met {
    let Word::NotDeterminable(told) = &judged.word else { panic!("{judged:?}") };
    &told.met
}

fn is_signed(judged: &Judged) -> bool {
    matches!(judged.word, Word::Signed(_))
}

/// An end of a link that goes out with a publication.
#[derive(Clone)]
enum At<'e> {
    /// So many of the publication's places from this one on, each as its number and width.
    Places(&'e [(u64, u64)]),
    /// Stored words.
    Words(&'e [StoredIspan]),
    /// Addresses, `member` and `edition` among them.
    Addresses(&'e [&'e str]),
}

/// A link that goes out with a publication: its home, `member` and `edition` among them.
#[derive(Clone)]
struct Out<'o> {
    home: &'o str,
    from: At<'o>,
    to: At<'o>,
    ty: &'o str,
}

/// One publication, by its request.
#[derive(Default, Clone)]
struct Publishes<'p> {
    /// The document, or none for one that is made with it.
    doc: Option<&'p str>,
    base: Option<(&'p str, u64)>,
    /// Each stretch: the first place, how many go, and how many of the runs come.
    stretches: &'p [(u64, u64, usize)],
    /// The runs: new words, or words that stand at an address, with their values.
    runs: Vec<Placed<'p>>,
    links: Vec<Out<'p>>,
    retract: &'p [&'p str],
    read_with: &'p [&'p str],
    supersede: &'p [&'p str],
    /// Whether the document claims to be the draft's edition.
    claim: bool,
}

#[derive(Clone)]
enum Placed<'p> {
    /// New words, the first of them one value where there is one.
    New(Option<&'p str>, &'p str),
    /// The document's own words from this address on.
    Own(String, &'p [u8]),
    /// So many words of another document from this address on.
    Quoted(String, u64),
}

/// A slot's row, owned.
enum Row {
    Places(Vec<MemberPositions>),
    Stored(Vec<Option<Span>>, Vec<String>),
}

fn end_of(at: &At<'_>) -> (Value, Row) {
    match at {
        At::Places(places) => (frames::member_end(places), Row::Places(places.iter().map(|(ordinal, width)| MemberPositions { ordinal: *ordinal, width: *width }).collect())),
        At::Words(words) => {
            let wire: Vec<Value> = words.iter().map(|w| frames::end_span(&format!("{}.{}", w.chain, w.first), w.width)).collect();
            (frames::spans_end(&wire), Row::Stored(words.iter().map(|w| Some(stored(w))).collect(), Vec::new()))
        }
        At::Addresses(list) => (frames::addrs_end(list), Row::Stored(list.iter().map(|a| parse_address(a).map(|a| unit_span(&a))).collect(), list.iter().map(|a| a.to_string()).collect())),
    }
}

impl Row {
    fn slot(&self) -> DepositSlot<'_> {
        match self {
            Row::Places(places) => DepositSlot::MemberPositions(places.clone()),
            Row::Stored(spans, names) => DepositSlot::Stored(
                spans
                    .iter()
                    .enumerate()
                    .map(|(k, span)| match span {
                        Some(span) => SlotElement::Span(span),
                        None if names[k] == "member" => SlotElement::Member,
                        None => SlotElement::Edition,
                    })
                    .collect(),
            ),
        }
    }
}

impl Rig {
    /// Sends `what`, signed as its author signs it, and returns the version it made.
    fn publishes(&self, what: &Publishes<'_>) -> String {
        let (mut ispans, mut draft, mut news): (Vec<Value>, Option<String>, Vec<Vec<u8>>) = Default::default();
        // What each run is in the signed body, its own words a value a place.
        enum Spelled {
            Words(Vec<Vec<u8>>),
            Quoted(Address, u64),
        }
        let mut spelled = Vec::new();
        for run in &what.runs {
            match run {
                Placed::New(atom, text) => {
                    let staged = draft.get_or_insert_with(|| mint(self.board, &self.bare, &self.account, false)).clone();
                    let (stood, count) = (news.len() as u64, atom.iter().len() + text.len());
                    let typed = |frame: Value| self.plain(&frame);
                    if let Some(atom) = atom {
                        typed(frames::insert_plain_atom(&staged, stood + 1, atom, typed_at(self.board, &self.bare, &staged), None));
                    }
                    if !text.is_empty() {
                        typed(frames::insert_text(&staged, stood + 1 + atom.iter().len() as u64, text, typed_at(self.board, &self.bare, &staged), None));
                    }
                    ispans.push(frames::shot_ispan(&staged, &format!("{staged}.0.1.{}", stood + 1), count as u64));
                    let words: Vec<Vec<u8>> = atom.iter().map(|atom| atom.as_bytes().to_vec()).chain(text.bytes().map(|b| vec![b])).collect();
                    news.extend(words.iter().cloned());
                    spelled.push(Spelled::Words(words));
                }
                Placed::Own(first, text) => {
                    ispans.push(frames::shot_ispan(&skep_client::address::document_of(first).unwrap(), first, text.len() as u64));
                    spelled.push(Spelled::Words(text.iter().map(|b| vec![*b]).collect()));
                }
                Placed::Quoted(first, width) => {
                    ispans.push(frames::shot_ispan(&skep_client::address::document_of(first).unwrap(), first, *width));
                    // Two that run on into each other are signed as one, within a stretch.
                    let number = |a: &str| a.rsplit_once('.').map(|(chain, n)| (chain.to_string(), n.parse::<u64>().unwrap())).unwrap();
                    if let Some(Spelled::Quoted(before, held)) = spelled.last_mut().filter(|_| what.stretches.is_empty()) {
                        let ((one, from), (two, to)) = (number(&before.to_string()), number(first));
                        if one == two && from + *held == to {
                            *held += *width;
                            continue;
                        }
                    }
                    spelled.push(Spelled::Quoted(addr(first), *width));
                }
            }
        }
        let mut pieces = Vec::new();
        let push = |pieces: &mut Vec<ShotSegmentPiece<'_>>, one: &Spelled| match one {
            Spelled::Words(words) => pieces.extend(words.iter().map(|w| ShotSegmentPiece::Value(kept(w)))),
            Spelled::Quoted(start, width) => pieces.push(ShotSegmentPiece::Window { start: Box::leak(Box::new(start.clone())), width: std::num::NonZeroU64::new(*width).unwrap() }),
        };
        let mut left = spelled.iter();
        for (start, width, count) in what.stretches {
            left.by_ref().take(*count).for_each(|one| push(&mut pieces, one));
            pieces.push(ShotSegmentPiece::Stretch { start: *start, width: *width });
        }
        left.for_each(|one| push(&mut pieces, one));
        let member = what.base.map(|(member, _)| addr(member));
        let shot = entry_body_publish(pieces, member.as_ref().zip(what.base).map(|(member, (_, extent))| ShotBase { member, extent }));

        // The rows of what goes out with it: by home, the version's first, then a made
        // document's, then the others by address; in one home a claim, the links, what is
        // taken back, what is read with, and what is superseded.
        let account = self.account.clone();
        let doc = what.doc.unwrap_or("edition");
        let mut rows: Vec<(String, u8, DepositKind, Row, Row, Row)> = Vec::new();
        let stored_at = |list: &[&str]| end_of(&At::Addresses(list)).1;
        if what.claim {
            rows.push((doc.to_string(), 1, DepositKind::EditionClaim, stored_at(&[frames::T_EDITION]), stored_at(&[doc]), stored_at(&[draft.as_deref().unwrap()])));
        }
        let mut wire = Vec::new();
        for out in &what.links {
            let ((from_wire, from), (to_wire, to), (ty_wire, ty)) = (end_of(&out.from), end_of(&out.to), end_of(&At::Addresses(&[out.ty])));
            wire.push(frames::link_entry(out.home, from_wire, to_wire, ty_wire, None));
            rows.push((out.home.to_string(), 2, DepositKind::Copy, ty, from, to));
        }
        for target in what.retract {
            let home = target.rsplit_once(".0.2.").unwrap().0;
            rows.push((home.to_string(), 3, DepositKind::Retraction, stored_at(&[skep_client::board::T_RETRACTION]), stored_at(&[home]), stored_at(&[target])));
        }
        for set in what.read_with {
            rows.push((set.to_string(), 4, DepositKind::ReadWith, stored_at(&[frames::T_READ_WITH]), stored_at(&[doc]), stored_at(&[set])));
        }
        for old in what.supersede {
            rows.push((doc.to_string(), 5, DepositKind::Supersede, stored_at(&[skep_client::board::T_SUPERSEDES]), stored_at(&[old]), stored_at(&["member"])));
        }
        rows.sort_by_key(|(home, kind, ..)| (home != "member", home != "edition", parse_address(home), *kind));
        let homes: Vec<Option<Address>> = rows.iter().map(|row| parse_address(&row.0)).collect();
        let deposits: Vec<DepositRow<'_>> = rows
            .iter()
            .zip(&homes)
            .map(|((name, _, kind, ty, from, to), home)| {
                let home = home.as_ref().map_or(if name == "member" { DepositHome::Member } else { DepositHome::Edition }, DepositHome::Address);
                DepositRow { home, kind: *kind, ty: ty.slot(), from: from.slot(), to: to.slot() }
            })
            .collect();
        let body = entry_body_publication(shot, &deposits);

        let answer = look(Matter::of_values("a version", news.iter().map(Vec::as_slice), &NO_KEYS)).expect("no secret in it");
        let judged = answer.over_values(news.iter().map(Vec::as_slice), ispans).expect("the words looked through");
        let members = PublishMembers {
            doc: what.doc,
            account: what.doc.is_none().then_some(account.as_str()),
            mint: what.doc.is_none(),
            claim: what.claim,
            base: what.base,
            stretches: what.stretches,
            draft: draft.as_deref(),
            links: &wire,
            retract: what.retract,
            read_with: what.read_with,
            supersede: what.supersede,
            ..PublishMembers::default()
        };
        let frame = frames::publication(&frames::PublishFrame { judged: &judged, members, attest: None, id: None });
        let doc = what.doc.unwrap_or(&self.account);
        LAST.set(Some((doc.to_string(), body.clone())));
        address_of(&self.signed(frame, doc, &body))
    }

    /// `body` over `doc`, signed for `account` by `signer`, as a row shows it.
    fn attest_by(&self, signer: &HybridSigner, account: &str, doc: &str, body: &EntryBody) -> Value {
        let term = self.board.board_term().unwrap().unwrap();
        let alg = Signer::public_key(signer).alg();
        json!({"alg": alg, "sig": sig_hex(&Signer::sign(signer, &entry_frame(alg, term, &addr(account), DocTerm::One(&addr(doc)), body)))})
    }
}

thread_local! {
    /// The document and the body of the last publication of this test.
    static LAST: std::cell::RefCell<Option<(String, EntryBody)>> = const { std::cell::RefCell::new(None) };
}

/// Lets `words` live as long as the test does.
fn kept(words: &[u8]) -> &'static [u8] {
    Box::leak(words.to_vec().into_boxed_slice())
}
