//! Sharing and privashing — the grant as this client composes and reads it.
//!
//! The module sits behind `acting` (`docs/wire.md` §The read predicate, "A
//! grant is a `make_link` in the owner's doc 1"; the PUB spec's part 05, the
//! grant record and §Privashing). The board already honours every record this
//! module writes; what it adds is the composing and the reading: a share is
//! a grant-class link homed in the issuer's own doc 1 (PUB-5.17), `from` the
//! content prefix — one document, or one account, covering every document
//! the issuer owns under it, those minted later included (PUB-5.9) — and
//! `to` the grantee account (PUB-5.1, PUB-5.5); a revocation is a later
//! record of the class whose `from` names the grant's own address (PUB-5.13,
//! PUB-5.15); a re-share after a revocation is a fresh grant beside the old
//! one, written with `replaces` naming the revocation it follows, since a
//! grant opens only where the state it replaces is its key's current one
//! (PUB-5.15 (iv)). Privashing (PUB-5.108, Nelson's term) is the one other
//! form: a universal revocable grant on one draft — the grant's `to` empty,
//! the any-principal value (PUB-5.7, PUB-5.8) — opening it to every account
//! on the board and never to a guest (PUB-5.109), reach until the owner
//! changes their mind.
//!
//! **The key and its state.** A grant's key is the issuer, the prefix and
//! the grantee. Before any write, [`share`] and [`privash`] read the key's
//! current state off the issuer's own doc 1 ([`key_state`]): no record → the
//! empty state, the grant sent with no `replaces`; a revocation the latest →
//! the grant sent with `replaces` naming it; a live grant the latest →
//! refused as already shared, naming the grant, and nothing is written — a
//! duplicate would be deposited, acknowledged and honoured for nothing.
//! [`revoke`] refuses a record the caller did not issue and one revoked
//! already. [`Ledger::fold`] is the fold's own walk over a doc 1's records,
//! pure, so a test pins it with no board.
//!
//! **A share that waits for a yes** is made in two steps. [`may_open`] asks all that would
//! refuse it and gives the key's state, which the caller's statement names; [`digest`] is
//! what the yes names that statement by; and [`share_over`] writes the share over that very
//! state or not at all (PUB-3030), and reads the key once more behind the write, since of
//! two shares over one state the board honours one (PUB-3032).
//!
//! **The signature.** Every record this module writes is homed in the
//! issuer's published doc 1 and carries its entry signature over `H.1`'s
//! pair, read before the write (`Board::board_head`; SP-14): a board no one
//! has claimed, serving no head record, alone takes the record without
//! one, and a claimed board serving none halts the write naming `H.1` with
//! nothing sent. The board's own `attestation_invalid:board_unavailable` —
//! a head owed past that read — is faced the same, never as this library's
//! fault: the act is a retry once the board has written its head. A record
//! sent unsigned to a board read as no one's and refused
//! `attestation_required` met a claim that landed past that read, its head
//! written, and was refused before its transaction (wire.md §Credential
//! refusals, a reorder): the head is read again and the record sent once
//! more, signed over that pair, its answer the write's; a second read that
//! finds no head to sign over halts naming `H.1`, and a signed record
//! refused so is this library's own fault.
//!
//! **No retract, and no automatic re-issue.** A share is withdrawn by
//! revoking it, never by retracting its record — the board refuses a
//! `nullify` of a grant-typed link (`nullify_not_revocation`), and this
//! module offers no retract. A write whose acknowledgement is lost is never
//! re-sent: the module reads the key's state and reports what stands — the
//! grant where it landed, the transport halt where nothing did — because a
//! blind re-issue after an issuer's deliberate revocation would return a
//! withdrawn share as a third permanent record (the PUB spec's part 08,
//! RES-246). A re-share happens only on a fresh, explicit call. The one
//! signed send after a claim is none of these: the board answered the first
//! frame, refusing it before its transaction, so nothing of it stands to be
//! issued twice.
//!
//! **The three lists.** [`issued`], the grant-class links homed in the
//! caller's doc 1 with the `replaces` links beside them, each grant paired
//! with the state the fold gives it — the revocation that withdrew it, where
//! one did; [`held`], R78's discovery read — the grant-class links whose `to`
//! names the caller, over every doc 1 (PUB-5.17), each kept live only where
//! no record of the class names it in `from`, in its issuer's doc 1 or, with
//! a `to` that names the caller, an address under it or one above it, in any
//! doc 1, the caller's own among them; [`privashed`], the board's universal
//! set through `universal_grants` (PUB-8.47), which keeps the wire's name: it
//! is the board's read, not the act. Every surface that shows a grant states
//! the custody note (PUB-5.4); [`agent_space_of`] is how a caller tells a
//! grantee in an agent space.
//!
//! **A record that does not read ends the read of them** (SP-14). A slot that
//! is no list, a span of it with no start and a start that is no address
//! leave nothing to say of who the record names: read as a shorter slot, a
//! grant to one account would be a grant to every account. So each list, each
//! key's state and each write that goes by one halts naming the record, and
//! no write is made after it: passed over, the record could be its key's
//! latest, and a second grant would be written beside it. A board that
//! refuses the read of a record ends it the same: a link that is not there,
//! or not this reader's to see, is answered `null` and never by a refusal.
//!
//! Two records any account can write are no failed read: one that names an
//! address longer than this client holds (`answers::is_address`), and one
//! whose value weighs more than one answer may, which the board refuses
//! `too_many_items` even alone. In the caller's own doc 1, where only the
//! caller's hand writes, each halts the read alike; in what another account
//! wrote — a record [`held`] finds, a prefix [`privashed`] lists — it is
//! passed over, since nobody can take it away. It is no grant that opens
//! anything: nothing stands at the one's address, and a grant names one prefix
//! and one reader, which weigh nothing. As a revocation it counts all the
//! same, told by its `from` alone.

use std::collections::BTreeMap;
use std::fmt;

use serde_json::{json, Value};
use skep_address::{document_of, Address, Level};
use skep_identity::{entry_body_make_link, entry_body_make_link_replacing, entry_frame, unit_span, DocTerm, EntryBody, EntrySlot, LinkSlots};

use crate::address::{doc_1_of, first_child, parent_account, parse_address};
use crate::board::answers::{SlotAlone, SlotStarts};
use crate::board::{acked_addr, answers, frames, Answer, Board, BoardHead, ListFault, Rejection, Token};
use crate::halt::Halt;
use crate::sign::{sig_hex, Signer};
use crate::unsealed::{self, no_share_of_a_change, NoShare, NotShared};
use crate::yes::{Digest, SHARES};

pub use crate::board::frames::{T_GRANT, T_REPLACES};

#[cfg(test)]
mod tests;

/// Who a grant opens its prefix to (PUB-5.4, PUB-5.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Grantee {
    /// One account, named by its address.
    ///
    /// The grant is principal-exact: the account alone, never its agents or
    /// its sub-accounts (PUB-5.5).
    Account(Address),
    /// Every account on the board and never a guest.
    ///
    /// It is the any-principal grant, the grant link's empty `to` (PUB-5.7,
    /// PUB-5.8): the document is privashed (PUB-5.108), readable to every
    /// account until revoked.
    Privashed,
}

impl Grantee {
    /// Returns the account, where the grantee is one.
    pub fn account(&self) -> Option<&Address> {
        match self {
            Grantee::Account(a) => Some(a),
            Grantee::Privashed => None,
        }
    }

    /// Returns the grantee as a face and a JSON member spell it.
    ///
    /// It is the address, or `privashed`.
    pub fn text(&self) -> String {
        match self {
            Grantee::Account(a) => a.to_string(),
            Grantee::Privashed => "privashed".to_string(),
        }
    }

    /// Returns the `to` slot's addresses: one, or none (PUB-5.8).
    fn to_addrs(&self) -> Vec<Address> {
        self.account().cloned().into_iter().collect()
    }
}

/// One grant record as it stands in the issuer's doc 1 (PUB-5.1, PUB-5.15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The record's own address — the handle a revocation names.
    pub at: Address,
    /// The account that issued it: the owner of the doc 1 it is homed in.
    pub issuer: Address,
    /// The content prefix: one document, or one account (PUB-5.9, PUB-5.10).
    pub prefix: Address,
    /// Who it opens the prefix to.
    pub grantee: Grantee,
    /// The state the record was written to replace.
    ///
    /// It is the revocation a re-share follows (PUB-5.15 (iv)); `None` is
    /// the empty state.
    pub replaces: Option<Address>,
}

/// One revocation record (PUB-5.13).
///
/// It is a grant-class link whose `from` names the grant it withdraws.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revocation {
    /// The record's own address.
    pub at: Address,
    /// The grant it revokes.
    pub revokes: Address,
    /// The account that wrote it.
    ///
    /// It is the grant's issuer, the one hand that can (PUB-5.13).
    pub issuer: Address,
}

/// What the fold makes of one grant record (PUB-5.15 (iv)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantState {
    /// Honoured and standing: the grantee reads the prefix.
    Live,
    /// Honoured once, then withdrawn by the record at `by`.
    ///
    /// That record is the first revocation naming it, the only one that
    /// counts.
    Revoked {
        /// The revocation's address.
        by: Address,
    },
    /// Deposited and honoured for nothing.
    ///
    /// It is a duplicate of a grant that stood, a share replayed after its
    /// revocation, or a re-share naming a state that is not its key's
    /// current one — a revocation a later record had passed, or a state its
    /// key never held.
    Inert,
}

/// A key's current state (PUB-5.15 (iv)).
///
/// It is the latest honoured record of one issuer over one prefix for one
/// grantee.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyState {
    /// No record of the key ever stood.
    ///
    /// A first share names it by sending no `replaces`.
    Empty,
    /// A grant stands: a share now would be a duplicate.
    Live(Grant),
    /// The latest record is a revocation: a re-share names it in `replaces`.
    Revoked(Revocation),
}

/// One privashed prefix as the board's universal set lists it.
///
/// It is the covered prefix and the issuers who opened it to every account
/// (wire.md §Grants).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Privashed {
    /// The document or account every account on the board reads.
    pub prefix: Address,
    /// Who granted it, in address order.
    pub issuers: Vec<Address>,
}

/// The issuer — a signed session's facts and its hand.
///
/// They are taken as facts and never as the ceremony's own session type:
/// the session's token, the account it acts as, and the signer it was
/// opened with, whose entry signature every record here carries on a
/// board with `H.1` (signed ops).
#[derive(Clone, Copy)]
pub struct Issuer<'a> {
    /// The signed session's token — what every write presents.
    pub token: &'a Token,
    /// The account the session acts as, `principal_prefix(principal)`.
    ///
    /// The records' home is its doc 1 (PUB-5.17).
    pub account: &'a str,
    /// The signer the session was opened with — the records' hand.
    pub signer: &'a dyn Signer,
}

/// Every refusal a share, a privash or a revoke can meet.
///
/// Each is met before or at the board and says what stands, and some the
/// act that would help; the board's other refusals and every transport halt
/// ride [`Refusal::Halt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// A live grant stands for the key: nothing was written.
    ///
    /// It is boxed: the grant is the family's one large member.
    AlreadyShared(Box<Grant>),
    /// The key's state is another than the one that the share was to be written over: it
    /// was shared, or a share of it was taken back, meanwhile. Nothing was written
    /// ([`share_over`]; PUB-3030).
    Moved,
    /// The prefix is neither a document nor an account (PUB-5.10).
    NotAPrefix(Address),
    /// A privash over an account prefix, which is not available in v1.
    ///
    /// Privashing opens one draft.
    NotADocument(Address),
    /// A privash over a published document, which every reader has already.
    NotADraft(Address),
    /// The document is not registered at this board.
    NoSuchDocument(Address),
    /// The prefix is not the issuer's to share (PUB-5.3).
    ///
    /// A grant from any other hand opens nothing; `owner` is set where the
    /// board named one.
    NotOwner {
        /// The prefix asked.
        prefix: Address,
        /// The account the board names as its owner, where it did.
        owner: Option<Address>,
    },
    /// The grantee is no account on this board.
    NoSuchAccount(Address),
    /// The grantee is the issuer's own account.
    ToYourself(Address),
    /// No grant record stands at the address named.
    NotAGrant(Address),
    /// The record is not homed in the issuer's own doc 1.
    ///
    /// Only its issuer revokes it (PUB-5.13).
    NotYours {
        /// The address named.
        grant: Address,
        /// The account whose doc 1 holds it, where the address says.
        issuer: Option<Address>,
    },
    /// The grant is revoked already.
    AlreadyRevoked {
        /// The grant.
        grant: Address,
        /// The revocation that withdrew it.
        by: Address,
    },
    /// The record was honoured for nothing.
    ///
    /// There is nothing to revoke there.
    NotStanding(Address),
    /// The document is the draft that the account types the new words of its changes
    /// into, which is shared with nobody by itself (CHANGE-SETS-1418), or that of a change
    /// that was not handed in, which is shown to nobody before (CHANGE-SETS-1380).
    OfAChange(Box<NotShared>),
    /// `signed_session_required`: the session is bare.
    NeedsSignedSession,
    /// Every other refusal and halt.
    ///
    /// It carries the board's other refusals, verbatim or faced, this
    /// library's own faults faced, and every transport halt.
    Halt(Halt),
}

impl From<Halt> for Refusal {
    fn from(h: Halt) -> Refusal {
        Refusal::Halt(h)
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // Open to every account: no reader is named, since there is no one
            // reader to name.
            Refusal::AlreadyShared(g) if g.grantee == Grantee::Privashed => write!(f, "{} is open already to every account on this board: the grant at {} opened it, and a second one would open nothing more; nothing was written — to withdraw it, revoke that grant", g.prefix, g.at),
            Refusal::AlreadyShared(g) => write!(f, "{} is already shared with {}: the grant at {} stands, and a second record would open nothing; nothing was written — to withdraw the share, revoke that grant", g.prefix, g.grantee.text(), g.at),
            Refusal::Moved => f.write_str("this was shared, or a share of it was taken back, since it was said what the share would do; nothing was written"),
            // PUB-5.10.
            Refusal::NotAPrefix(a) => write!(f, "{a} is neither a document nor an account: a share covers one document, or one account with every document you own under it"),
            // PUB-5.108.
            Refusal::NotADocument(a) => write!(f, "privashing a whole account is not available: privashing opens ONE draft to every account on this board, and {a} is an account — name a document, or share the account with one account"),
            // PUB-5.108.
            Refusal::NotADraft(a) => write!(f, "{a} is published already, so every reader has it; privashing is for a draft"),
            Refusal::NoSuchDocument(a) => write!(f, "{a} is not registered at this board"),
            Refusal::NotOwner { prefix, owner } => {
                write!(f, "{prefix} is not yours to share")?;
                if let Some(o) = owner {
                    write!(f, " — it is {o}'s")?;
                }
                // PUB-5.3.
                f.write_str(": only an owner shares what it owns, and a grant from any other hand opens nothing; nothing was written")
            }
            // PUB-5.5.
            Refusal::NoSuchAccount(a) => write!(f, "{a} is no account on this board: a share names one account by its address"),
            Refusal::ToYourself(a) => write!(f, "{a} is your own account: you read your own drafts already, and a share to yourself opens nothing"),
            Refusal::NotAGrant(a) => write!(f, "no grant of yours stands at {a}: the address names a revocation, or nothing"),
            Refusal::NotYours { grant, issuer } => {
                write!(f, "{grant} is not your record")?;
                if let Some(i) = issuer {
                    write!(f, " — it is homed in {i}'s doc 1")?;
                }
                // PUB-5.13.
                f.write_str(": only the issuer revokes a share")
            }
            Refusal::AlreadyRevoked { grant, by } => write!(f, "{grant} is revoked already, by the record at {by}; nothing was written"),
            Refusal::NotStanding(a) => write!(f, "{a} was honoured for nothing — a duplicate of a share that stands, or a re-share a later record passed — so there is nothing to revoke there; revoke the grant that stands for its key"),
            Refusal::OfAChange(refused) => refused.fmt(f),
            Refusal::NeedsSignedSession => f.write_str("a signed session is needed to share on a claimed board (signed_session_required)"),
            Refusal::Halt(h) => h.fmt(f),
        }
    }
}

impl std::error::Error for Refusal {}

// ── the pure half: the records, the ledger, the frames ───────────────────

/// One grant-class link of a doc 1 as read back.
///
/// It holds its address and the addresses its `from` and `to` slots name
/// (PUB-5.15: a record is its typed link and endsets alone).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkRecord {
    /// The link's own address.
    pub at: Address,
    /// The `from` slot's addresses.
    pub from: Vec<Address>,
    /// The `to` slot's addresses — none at the any-principal grant.
    pub to: Vec<Address>,
}

/// The ledger of one issuer's doc 1.
///
/// It holds every grant with the state the fold gives it, in address order
/// — the walk of PUB-5.15 (iv), pure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger {
    /// The issuer whose doc 1 the records are homed in.
    pub issuer: Address,
    /// The grants in address order, each with its state.
    pub grants: Vec<(Grant, GrantState)>,
}

/// Returns the sort key that puts a doc 1's records in address order.
///
/// The order is tumbler order over the dotted spelling, the order the link
/// subspace mints in.
fn order_key(a: &Address) -> Vec<u64> {
    a.to_string().split('.').map(|c| c.parse().unwrap_or(u64::MAX)).collect()
}

/// What the classification test makes of one record (PUB-5.15).
///
/// It is a grant, whose `from` is a document or an account and whose `to`
/// names at most one address; a supersession, whose `from` names a record
/// of the class homed in the same doc 1; or neither.
enum Kind {
    Grant { prefix: Address, grantee: Grantee },
    Supersedes(Address),
    Neither,
}

fn kind_of(record: &LinkRecord, home: &Address, class: &[Address]) -> Kind {
    let [from] = record.from.as_slice() else { return Kind::Neither };
    match from.level() {
        Level::Document | Level::Account => match record.to.as_slice() {
            [] => Kind::Grant { prefix: from.clone(), grantee: Grantee::Privashed },
            [to] => Kind::Grant { prefix: from.clone(), grantee: Grantee::Account(to.clone()) },
            _ => Kind::Neither,
        },
        Level::Element if document_of(from).as_ref() == Some(home) && class.contains(from) => Kind::Supersedes(from.clone()),
        Level::Element | Level::Node => Kind::Neither,
    }
}

impl Ledger {
    /// Folds `records` and `replaces` into every grant and its state.
    ///
    /// `records` are the grant-class links homed in `issuer`'s doc 1, and
    /// `replaces` holds each grant's named state, read off the `replaces`
    /// link beside it; the grants come out in address order. The walk is
    /// the fold's (PUB-5.15 (iv)): a grant is
    /// honoured where the state it names is its key's current one — no
    /// `replaces` over an empty key, or the key's latest revocation — and is
    /// inert otherwise; a supersession withdraws the live grant it names and
    /// is nothing where it names anything else, a revocation among it; a
    /// record that is neither kind enters nowhere.
    ///
    /// # Panics
    ///
    /// Panics if `issuer` is an element address: its doc 1 does not parse
    /// as an address.
    pub fn fold(issuer: &Address, records: &[LinkRecord], replaces: &[(Address, Address)]) -> Ledger {
        let home = parse_address(&doc_1_of(&issuer.to_string())).expect("an account's doc 1 is an address");
        let mut records: Vec<&LinkRecord> = records.iter().collect();
        records.sort_by_key(|r| order_key(&r.at));
        let class: Vec<Address> = records.iter().map(|r| r.at.clone()).collect();
        let named: BTreeMap<String, &Address> = replaces.iter().map(|(g, s)| (g.to_string(), s)).collect();
        let mut grants: Vec<(Grant, GrantState)> = Vec::new();
        // The current state per key, `(prefix, grantee)` spelled as text.
        let mut keys: BTreeMap<(String, String), KeyState> = BTreeMap::new();
        for record in records {
            match kind_of(record, &home, &class) {
                Kind::Grant { prefix, grantee } => {
                    let key = (prefix.to_string(), grantee.text());
                    let replaces = named.get(&record.at.to_string()).map(|s| (*s).clone());
                    let grant = Grant { at: record.at.clone(), issuer: issuer.clone(), prefix, grantee, replaces: replaces.clone() };
                    let honoured = match keys.get(&key) {
                        None | Some(KeyState::Empty) => replaces.is_none(),
                        Some(KeyState::Revoked(r)) => replaces.as_ref() == Some(&r.at),
                        Some(KeyState::Live(_)) => false,
                    };
                    if honoured {
                        keys.insert(key, KeyState::Live(grant.clone()));
                        grants.push((grant, GrantState::Live));
                    } else {
                        grants.push((grant, GrantState::Inert));
                    }
                }
                Kind::Supersedes(of) => {
                    let Some((grant, state)) = grants.iter_mut().find(|(g, _)| g.at == of) else { continue };
                    if *state != GrantState::Live {
                        continue;
                    }
                    *state = GrantState::Revoked { by: record.at.clone() };
                    let key = (grant.prefix.to_string(), grant.grantee.text());
                    keys.insert(key, KeyState::Revoked(Revocation { at: record.at.clone(), revokes: of, issuer: issuer.clone() }));
                }
                Kind::Neither => {}
            }
        }
        Ledger { issuer: issuer.clone(), grants }
    }

    /// Returns the key's current state.
    ///
    /// It is the latest honoured record over `prefix` for `grantee` — a live
    /// grant, the revocation that withdrew the last one, or nothing.
    pub fn key_state(&self, prefix: &Address, grantee: &Grantee) -> KeyState {
        let mut state = KeyState::Empty;
        for (grant, grant_state) in &self.grants {
            if grant.prefix != *prefix || grant.grantee != *grantee {
                continue;
            }
            match grant_state {
                GrantState::Live => state = KeyState::Live(grant.clone()),
                GrantState::Revoked { by } => state = KeyState::Revoked(Revocation { at: by.clone(), revokes: grant.at.clone(), issuer: self.issuer.clone() }),
                GrantState::Inert => {}
            }
        }
        state
    }

    /// Returns the grant at `at`, with its state, where one stands.
    pub fn grant(&self, at: &Address) -> Option<&(Grant, GrantState)> {
        self.grants.iter().find(|(g, _)| g.at == *at)
    }
}

/// Returns the grant's frame and the entry body its attest signs.
///
/// The frame is a `make_link` homed in `home`, the issuer's doc 1, `from`
/// the prefix, `to` the grantee or empty at a privash, `ty` the grants
/// class, with `replaces` where the grant follows a revocation (wire.md
/// §Links (writes)). It is the one place a grant with an empty `to` is
/// composed, and it is composed so for [`Grantee::Privashed`] alone.
pub(crate) fn grant_frame(home: &Address, prefix: &Address, grantee: &Grantee, replaces: Option<&Address>) -> (Value, EntryBody) {
    link_frame(home, std::slice::from_ref(prefix), &grantee.to_addrs(), replaces)
}

/// Returns the revocation's frame and the entry body its attest signs.
///
/// The frame is a grant-class link homed in `home`, `from` the grant's own
/// address (PUB-5.13), `to` the grant's own grantee — so a grantee's
/// discovery read finds the withdrawal beside the grant — and no
/// `replaces`.
pub(crate) fn revocation_frame(home: &Address, grant: &Grant) -> (Value, EntryBody) {
    link_frame(home, std::slice::from_ref(&grant.at), &grant.grantee.to_addrs(), None)
}

/// Returns a grant-class link's frame and the body its entry signature covers.
///
/// The frame is over address-form slots; the body holds the slots as the
/// store will hold them, one unit span per address
/// (`skep_identity::entry_body_make_link`), and the `replaces` row named
/// (`entry_body_make_link_replacing`) or empty.
///
/// # Panics
///
/// Panics if [`T_GRANT`] does not parse as an address; it does, so the
/// `expect` never fires.
fn link_frame(home: &Address, from: &[Address], to: &[Address], replaces: Option<&Address>) -> (Value, EntryBody) {
    let from_spans: Vec<_> = from.iter().map(unit_span).collect();
    let to_spans: Vec<_> = to.iter().map(unit_span).collect();
    let ty = parse_address(T_GRANT).expect("the grants class is an address");
    let ty_spans = [unit_span(&ty)];
    let slots = LinkSlots { from: EntrySlot(&from_spans), to: EntrySlot(&to_spans), ty: EntrySlot(&ty_spans) };
    let body = match replaces {
        Some(r) => entry_body_make_link_replacing(slots, r),
        None => entry_body_make_link(slots),
    };
    let from_text: Vec<String> = from.iter().map(ToString::to_string).collect();
    let to_text: Vec<String> = to.iter().map(ToString::to_string).collect();
    let replaces_text = replaces.map(ToString::to_string);
    let frame = frames::make_link_replacing(
        &home.to_string(),
        &from_text.iter().map(String::as_str).collect::<Vec<_>>(),
        &to_text.iter().map(String::as_str).collect::<Vec<_>>(),
        T_GRANT,
        replaces_text.as_deref(),
        None,
    );
    (frame, body)
}

/// Returns the account whose agent space holds `account`.
///
/// The space holds `account` at or under some `X.1` (AUTH-5.87: `X.1`, an
/// account's first sub-user, is reserved for its agents, `X.1.1`, `X.1.2`,
/// … beneath it); the answer is `None` for a person's account. The
/// outermost such boundary names the owner: an agent `X.1.1` is by address
/// the first sub-user of `X.1` too, and `X.1` is nobody's account but the
/// space. No registry read answers whether an account is an agent's; the
/// layout does, and a grantee the layout places in an agent space is one
/// the custody note names (PUB-5.4).
pub fn agent_space_of(account: &Address) -> Option<Address> {
    let mut owner = None;
    let mut at = account.to_string();
    while let Some(parent) = parent_account(&at) {
        if first_child(&parent) == at {
            owner = Some(parent.clone());
        }
        at = parent;
    }
    owner.and_then(|o| parse_address(&o))
}

// ── the reads ────────────────────────────────────────────────────────────

/// Returns the grant-class links homed in `account`'s doc 1, folded.
///
/// The `replaces` links beside them fold in too (the issuer's own ledger);
/// the ledger is empty where the account has no doc 1 yet.
///
/// # Errors
///
/// The reads' halts; the board's refusal of a discovery other than
/// `doc_not_registered`, and of a record's read, naming the record; a
/// discovery that does not read, faced, and a record that does not, faced
/// naming it (the module's doc); the death signal under `token` as a halt;
/// this library's own fault, faced, where `account` is no address.
///
/// # Panics
///
/// Panics if `account` is an element address ([`Ledger::fold`]).
fn ledger(board: &Board, token: Option<&Token>, account: &str) -> Result<Ledger, Halt> {
    let issuer = address_of(account)?;
    let home = doc_1_of(account);
    let granted = links(board, token, &frames::find_links_ftt_home(T_GRANT, &home))?;
    let records = own_records(board, token, &granted)?;
    let mut replaces = Vec::new();
    let replaced = links(board, token, &frames::find_links_ftt_home(T_REPLACES, &home))?;
    for record in own_records(board, token, &replaced)? {
        if let ([grant], [state]) = (record.from.as_slice(), record.to.as_slice()) {
            replaces.push((grant.clone(), state.clone()));
        }
    }
    Ok(Ledger::fold(&issuer, &records, &replaces))
}

/// Returns the records at `links`, the links of one doc 1, in order, those no
/// link stands at left out.
///
/// # Errors
///
/// [`read_records`]'s; a record naming an address longer than this client
/// holds, or too heavy to be read, faced naming it: its key cannot be told,
/// and it could be the latest of any (the module's doc).
fn own_records(board: &Board, token: Option<&Token>, links: &[String]) -> Result<Vec<LinkRecord>, Halt> {
    let mut records = Vec::with_capacity(links.len());
    for (link, read) in links.iter().zip(read_records(board, token, links)?) {
        match read {
            ReadBack::Record(record) => records.push(record),
            ReadBack::NoRecord => {}
            ReadBack::TooLong { .. } => return Err(unread_record(link, "it names an address longer than this client holds")),
            ReadBack::TooHeavy(refusal) => return Err(refusal),
        }
    }
    Ok(records)
}

/// Returns the key's current state off the issuer's own doc 1.
///
/// It is the latest honoured record of `issuer_account` over `prefix` for
/// `grantee` (PUB-5.15 (iv)) — what a share reads before it writes, and
/// what a surface says before the act where the latest record is a
/// revocation.
///
/// # Errors
///
/// The reads' halts; the board's refusal of a discovery other than
/// `doc_not_registered`, and of a record's read, naming the record; a
/// discovery or a record of the doc 1 that does not read, faced, never an
/// empty state (the module's doc); the death signal
/// under `token` as a halt; this library's own fault, faced, where
/// `issuer_account` is no address.
///
/// # Panics
///
/// Panics if `issuer_account` is an element address ([`Ledger::fold`]).
pub fn key_state(board: &Board, token: Option<&Token>, issuer_account: &str, prefix: &Address, grantee: &Grantee) -> Result<KeyState, Halt> {
    Ok(ledger(board, token, issuer_account)?.key_state(prefix, grantee))
}

/// Returns the grant at `at` with its state.
///
/// It is read off the doc 1 the address lies in — the issuer's, whoever
/// asks — and is `None` where no grant record stands there.
///
/// # Errors
///
/// The reads' halts; the board's refusal of a discovery other than
/// `doc_not_registered`, and of a record's read, naming the record; a
/// discovery or a record of that doc 1 that does not read, faced (the
/// module's doc); the death signal under `token` as a halt.
pub fn grant_at(board: &Board, token: Option<&Token>, at: &Address) -> Result<Option<(Grant, GrantState)>, Halt> {
    let Some(issuer) = issuer_of_record(at) else { return Ok(None) };
    Ok(ledger(board, token, &issuer.to_string())?.grant(at).cloned())
}

/// Returns what `account` has shared.
///
/// It is every grant record homed in its own doc 1, in address order, each
/// with the state the fold gives it — live, revoked by the record named, or
/// inert (R57's issued-grants list; PUB-5.17, PUB-5.18).
///
/// # Errors
///
/// The reads' halts; the board's refusal of a discovery other than
/// `doc_not_registered`, and of a record's read; a discovery or a record of
/// the doc 1 that does not read, faced; in either, the record named, and no
/// part of the list answered (the
/// module's doc); the death signal under `token` as a halt; this library's
/// own fault, faced, where `account` is no address.
///
/// # Panics
///
/// Panics if `account` is an element address ([`Ledger::fold`]).
pub fn issued(board: &Board, token: Option<&Token>, account: &str) -> Result<Vec<(Grant, GrantState)>, Halt> {
    Ok(ledger(board, token, account)?.grants)
}

/// Returns what is shared with `account`.
///
/// It is R78's discovery read — the grant-class links whose `to` names the
/// account, over every doc 1 (PUB-5.17) — keeping each grant that is one by
/// the classification test (PUB-5.15), homed in its issuer's doc 1 over a
/// prefix the registry owns to that issuer (PUB-5.9's coverage), and withdrawn
/// by no record of the class: none in its issuer's doc 1 whose `from` is the
/// grant, and none in any doc 1, the holder's own among them, whose `from` is
/// the grant and whose `to` names the account, an address under it or an
/// address above it.
///
/// A record that names an address longer than this client holds, or stands at
/// one, is passed over, and so is one too heavy to be read: neither is a grant
/// that opens anything, and any account may write one naming this one (the
/// module's doc). A record of the issuer's doc 1 whose `from` is the grant
/// withdraws it all the same, whatever its `to` names (PUB-5.13): the `from`
/// of a heavy one is read by itself.
///
/// # Errors
///
/// The reads' halts; the board's refusal of a discovery other than
/// `doc_not_registered`, of `effective_owner`, and of a record's read but for
/// its weight, the record named; a discovery or a record that does not read,
/// faced, the record named, and no part of the list answered (the module's
/// doc); the death signal under `token` as a halt; this library's own fault,
/// faced, where `account` is no address.
pub fn held(board: &Board, token: &Token, account: &str) -> Result<Vec<Grant>, Halt> {
    let me = address_of(account)?;
    let mut grants = Vec::new();
    let mut revoked: Vec<Address> = Vec::new();
    let named = links(board, Some(token), &frames::find_links_ftt(T_GRANT, account))?;
    for record in read_records(board, Some(token), &named)? {
        // No link there, an address in it past what this client holds, or
        // more in it than a grant or a revocation names.
        let ReadBack::Record(record) = record else { continue };
        let Some(issuer) = issuer_of_record(&record.at) else { continue };
        let [from] = record.from.as_slice() else { continue };
        match from.level() {
            Level::Document | Level::Account => {
                if record.to.as_slice() != [me.clone()] {
                    continue;
                }
                // Coverage is containment ∩ ownership (PUB-5.9): the registry
                // owns the prefix to the issuer, or the grant covers nothing.
                let owner = board.effective_owner(&from.to_string())?;
                if owner.map(|o| o.prefix) != Some(issuer.to_string()) {
                    continue;
                }
                grants.push(Grant { at: record.at.clone(), issuer, prefix: from.clone(), grantee: Grantee::Account(me.clone()), replaces: None });
            }
            Level::Element => revoked.push(from.clone()),
            Level::Node => {}
        }
    }
    let mut live = Vec::new();
    for grant in grants {
        if revoked.contains(&grant.at) {
            continue;
        }
        // A revocation written with another `to`, or none, is found from the
        // grant's own address in the issuer's doc 1. The four-set query
        // matches by span overlap, so an account-rung grant's `from` covers
        // every record address under the account: each hit is read, and only
        // one whose `from` names the grant exactly is its revocation.
        let home = doc_1_of(&grant.issuer.to_string());
        // The hits homed in the issuer's doc 1, read in one list a wire
        // list's worth.
        let homed = |frame: &Value| -> Result<Vec<String>, Halt> { Ok(links(board, Some(token), frame)?.into_iter().filter(|hit| crate::address::document_of(hit).as_deref() == Some(home.as_str())).collect()) };
        let hits = homed(&frames::find_links_ftt_from(T_GRANT, &grant.at.to_string()))?;
        let mut withdrawn = false;
        for (hit, record) in hits.iter().zip(read_records(board, Some(token), &hits)?) {
            withdrawn |= match record {
                ReadBack::Record(LinkRecord { from, .. }) | ReadBack::TooLong { from: Some(from) } => from == [grant.at.clone()],
                ReadBack::TooHeavy(_) => from_alone(board, token, hit)?.as_ref() == Some(&grant.at),
                ReadBack::TooLong { from: None } | ReadBack::NoRecord => false,
            };
        }
        if withdrawn {
            continue;
        }
        // The state the grant was written to replace, off the `replaces`
        // link beside it — read the same way, exactly.
        let mut grant = grant;
        let hits = homed(&frames::find_links_ftt_from(T_REPLACES, &grant.at.to_string()))?;
        for r in read_records(board, Some(token), &hits)? {
            let ReadBack::Record(r) = r else { continue };
            if let ([from], [to]) = (r.from.as_slice(), r.to.as_slice()) {
                if *from == grant.at {
                    grant.replaces = Some(to.clone());
                    break;
                }
            }
        }
        live.push(grant);
    }
    live.sort_by_key(|g| order_key(&g.at));
    Ok(live)
}

/// Returns the board's privashed set.
///
/// It is every prefix an unrevoked grant with an empty `to` opens to every
/// account, with its issuers — `universal_grants`, the board's own read
/// under the wire's name (PUB-8.47) — empty for a guest, who is never a
/// reader by privash (PUB-5.109). A prefix longer than this client holds,
/// where nothing stands, is left out, as is such an issuer beside a prefix:
/// any account may grant one over its own space (the module's doc).
///
/// # Errors
///
/// The read's halt; the board's refusal; an answer that does not read whole,
/// faced; the death signal under `token` as a halt.
pub fn privashed(board: &Board, token: Option<&Token>) -> Result<Vec<Privashed>, Halt> {
    let v = answered(board, token, &frames::universal_grants(), "reading the privashed set")?;
    if let Some(r) = Rejection::of(&v) {
        return Err(r.refused(&v));
    }
    let rows = answers::universal_rows(&v).ok_or_else(|| shape_face("universal_grants", &v))?;
    // Every address of the rows is one, so what does not parse is one longer
    // than this client holds.
    Ok(rows.into_iter().filter_map(|(prefix, issuers)| Some(Privashed { prefix: parse_address(prefix)?, issuers: issuers.into_iter().filter_map(parse_address).collect() })).collect())
}

// ── the writes ───────────────────────────────────────────────────────────

/// Refuses a share of `document` by itself where that is the draft that its account
/// types the new words of its changes into (CHANGE-SETS-1418), or the document of a change
/// that was not handed in yet (CHANGE-SETS-1380): with one account as with every one.
///
/// [`share`] and [`privash`] ask it of themselves. A caller that says anything, or asks
/// anything, before it calls either asks it first. A share of the whole account is not
/// asked about: `change new` tells who reads by one.
///
/// # Errors
///
/// [`Refusal::OfAChange`]; [`Refusal::Halt`] where it is not known, and at the death
/// signal under `token`.
pub fn may_be_shared(board: &Board, token: &Token, document: &Address) -> Result<(), Refusal> {
    no_share_of_a_change(board, token, document).map_err(|refused| match refused {
        NoShare::Refused(refused) => Refusal::OfAChange(refused),
        NoShare::NotKnown { document, why } => Refusal::Halt(Halt::face(unsealed::said_not_known(&document, &why, "nothing was shared by this"), "the board did not say it", "run this again")),
        NoShare::SessionEnded => Refusal::Halt(closed("sharing")),
    })
}

/// Shares `prefix` with `grantee`, one account (PUB-5.1, PUB-5.5).
///
/// `prefix` is one document, or one account with every document the issuer
/// owns under it, those minted later included (PUB-5.9). The key's state is
/// read first, then one grant-class link is written, homed in the issuer's
/// doc 1, with `replaces` naming the revocation it follows where one is the
/// key's latest record, and its entry signature over `H.1`'s pair (the
/// module's doc) — sent once more, signed, where a claim landed past the
/// head's read. Never a duplicate: a live grant for the key is refused,
/// naming it. A lost acknowledgement is never re-sent: the key's state is
/// read again, and the grant answered where it landed.
///
/// # Errors
///
/// In this order: [`Refusal::NoSuchAccount`], [`Refusal::ToYourself`];
/// [`Refusal::NotAPrefix`], [`Refusal::NoSuchDocument`],
/// [`Refusal::NotOwner`]; [`Refusal::AlreadyShared`]; [`may_be_shared`]'s; a claimed board
/// serving no head record, as [`Refusal::Halt`] naming `H.1`, nothing sent
/// past the read before the frame or before its signed re-send;
/// the board's [`Refusal::NeedsSignedSession`]; every other refusal and
/// halt as [`Refusal::Halt`], a record of the issuer's that does not read or
/// whose read is refused, nothing sent past it, and a lost acknowledgement
/// whose read-back finds no grant standing with the `replaces` it sent among
/// them.
pub fn share(board: &Board, issuer: &Issuer<'_>, prefix: &Address, grantee: &Address) -> Result<Grant, Refusal> {
    let grantee = Grantee::Account(grantee.clone());
    let over = may_open(board, issuer, prefix, &grantee)?;
    grant(board, issuer, prefix, &grantee, &over)
}

/// Privashes `document` (PUB-5.108).
///
/// It opens one draft the issuer owns to every account on this board, those
/// that join later included and never a guest (PUB-5.109) — the
/// any-principal grant, a grant-class link with an empty `to` (PUB-5.7,
/// PUB-5.8), composed here and nowhere else — with the same read of the
/// key's state, the same `replaces` and the same entry signature as
/// [`share`], the same signed re-send after a claim among it. An account
/// prefix is refused: privashing a whole account is not available.
///
/// # Errors
///
/// In this order: [`Refusal::NotADocument`], [`Refusal::NotAPrefix`];
/// [`Refusal::NoSuchDocument`], [`Refusal::NotOwner`],
/// [`Refusal::NotADraft`]; [`Refusal::AlreadyShared`]; [`may_be_shared`]'s; a claimed board
/// serving no head record, as [`Refusal::Halt`] naming `H.1`, nothing sent
/// past the read before the frame or before its signed re-send;
/// the board's [`Refusal::NeedsSignedSession`]; every other refusal and
/// halt as [`Refusal::Halt`], a record of the issuer's that does not read or
/// whose read is refused, nothing sent past it, among them.
pub fn privash(board: &Board, issuer: &Issuer<'_>, document: &Address) -> Result<Grant, Refusal> {
    let over = may_open(board, issuer, document, &Grantee::Privashed)?;
    grant(board, issuer, document, &Grantee::Privashed, &over)
}

/// Asks everything that would refuse a share of `prefix` with `grantee`, or a privash of
/// it, and returns the state of its key: what the share would follow (PUB-3025).
///
/// Whoever says what a share opens, and waits for a yes to it, asks this first, and hands
/// the state on to [`share_over`]. Nothing is written.
///
/// # Errors
///
/// [`share`]'s, or at [`Grantee::Privashed`] [`privash`]'s, that are met before the write.
pub fn may_open(board: &Board, issuer: &Issuer<'_>, prefix: &Address, grantee: &Grantee) -> Result<KeyState, Refusal> {
    let account = address_of(issuer.account)?;
    match grantee {
        Grantee::Account(reader) => opens_to_one(board, issuer, &account, prefix, reader)?,
        Grantee::Privashed => opens_to_all(board, issuer, &account, prefix)?,
    }
    let state = key_state(board, Some(issuer.token), issuer.account, prefix, grantee)?;
    if let KeyState::Live(standing) = state {
        return Err(Refusal::AlreadyShared(Box::new(standing)));
    }
    if prefix.level() == Level::Document {
        may_be_shared(board, issuer.token, prefix)?;
    }
    Ok(state)
}

/// Refuses a share of `prefix` with the one account `grantee` that would open nothing, or
/// that is not `account`'s to make.
fn opens_to_one(board: &Board, issuer: &Issuer<'_>, account: &Address, prefix: &Address, grantee: &Address) -> Result<(), Refusal> {
    if grantee.level() != Level::Account {
        return Err(Refusal::NoSuchAccount(grantee.clone()));
    }
    if grantee == account {
        return Err(Refusal::ToYourself(grantee.clone()));
    }
    match board.effective_owner(&grantee.to_string())? {
        Some(owner) if owner.prefix == grantee.to_string() => {}
        _ => return Err(Refusal::NoSuchAccount(grantee.clone())),
    }
    match prefix.level() {
        Level::Document => {
            let meta = metadata(board, issuer.token, prefix)?;
            if meta.owner != account.to_string() {
                return Err(Refusal::NotOwner { prefix: prefix.clone(), owner: parse_address(&meta.owner) });
            }
        }
        Level::Account => {
            if prefix != account {
                return Err(Refusal::NotOwner { prefix: prefix.clone(), owner: None });
            }
        }
        Level::Node | Level::Element => return Err(Refusal::NotAPrefix(prefix.clone())),
    }
    Ok(())
}

/// Refuses a privash of `document` that would open nothing, or that is not `account`'s to
/// make.
fn opens_to_all(board: &Board, issuer: &Issuer<'_>, account: &Address, document: &Address) -> Result<(), Refusal> {
    match document.level() {
        Level::Document => {}
        Level::Account => return Err(Refusal::NotADocument(document.clone())),
        Level::Node | Level::Element => return Err(Refusal::NotAPrefix(document.clone())),
    }
    let meta = metadata(board, issuer.token, document)?;
    if meta.owner != account.to_string() {
        return Err(Refusal::NotOwner { prefix: document.clone(), owner: parse_address(&meta.owner) });
    }
    if meta.published {
        return Err(Refusal::NotADraft(document.clone()));
    }
    Ok(())
}

/// Returns the digest that a yes to a share is given by (SOURCE-CLIENT-1291): of the
/// board, by its chain and its address; the account that acts; what is opened, and to
/// whom; the withdrawal that it follows, where `over` is one; and `said`, every line of the
/// statement.
///
/// So the digest of a line from before a withdrawal is another than that of the share
/// which would follow it, and opens nothing (PUB-1293).
///
/// # Errors
///
/// The read's of the board's head record.
pub fn digest(board: &Board, account: &str, prefix: &Address, grantee: &Grantee, over: &KeyState, said: &[String]) -> Result<String, Halt> {
    let mut digest = Digest::of(SHARES);
    digest.board(board)?;
    digest.field(account);
    digest.field(prefix.to_string());
    digest.maybe(grantee.account().map(ToString::to_string));
    digest.maybe(match over {
        KeyState::Revoked(revocation) => Some(revocation.at.to_string()),
        KeyState::Empty | KeyState::Live(_) => None,
    });
    digest.list(said.iter(), |digest, line| digest.field(line));
    Ok(digest.end())
}

/// A share that the board took, and what stands of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shared {
    /// The record that was written.
    pub grant: Grant,
    /// What its key's state was once it was read again.
    pub stands: Stands,
}

/// What stands for a key once a share of it was taken (PUB-3032).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stands {
    /// The share that was written.
    Own,
    /// Another one, which the board took first: the one that was written counts for
    /// nothing.
    Another(Box<Grant>),
    /// None: the share was taken back already, by this record, where one is named, or
    /// counts for nothing.
    None {
        /// The withdrawal that is the key's newest record.
        by: Option<Address>,
    },
    /// The read failed, so it is not known.
    NotKnown(Halt),
}

/// Shares `prefix` with `grantee`, or privashes it, over the state `over` of its key: the
/// one that a statement of the share was said over ([`may_open`]; PUB-3030).
///
/// Everything that would refuse it is asked again first. Where the key's state is another
/// by then nothing is written: the yes was given to a share that follows that state and no
/// other. The record names that state in its signed bytes, so one that lands after a later
/// move counts for nothing. Once the board has taken it, the key is read again, and what
/// stands is answered (PUB-3032).
///
/// # Errors
///
/// [`may_open`]'s; [`Refusal::Moved`]; the write's, as [`share`]'s.
pub fn share_over(board: &Board, issuer: &Issuer<'_>, prefix: &Address, grantee: &Grantee, over: &KeyState) -> Result<Shared, Refusal> {
    if may_open(board, issuer, prefix, grantee)? != *over {
        return Err(Refusal::Moved);
    }
    let grant = grant(board, issuer, prefix, grantee, over)?;
    let stands = match key_state(board, Some(issuer.token), issuer.account, prefix, grantee) {
        Ok(KeyState::Live(standing)) if standing.at == grant.at => Stands::Own,
        Ok(KeyState::Live(standing)) => Stands::Another(Box::new(standing)),
        Ok(KeyState::Revoked(revocation)) => Stands::None { by: Some(revocation.at) },
        Ok(KeyState::Empty) => Stands::None { by: None },
        Err(halt) => Stands::NotKnown(halt),
    };
    Ok(Shared { grant, stands })
}

/// Revokes the grant at `grant` (PUB-5.13, PUB-5.14).
///
/// It writes one grant-class link homed in the issuer's doc 1 whose `from`
/// names the grant, with its entry signature over `H.1`'s pair as a
/// grant's (the module's doc), sent once more, signed, where a claim landed
/// past the head's read — the one way a share is withdrawn, never a
/// retract of its record. The grant must be the issuer's own and standing.
/// A lost acknowledgement is never re-sent: the record is read again, and
/// the revocation answered where it landed.
///
/// # Errors
///
/// In this order: [`Refusal::NotYours`]; [`Refusal::NotAGrant`];
/// [`Refusal::AlreadyRevoked`], [`Refusal::NotStanding`]; a claimed board
/// serving no head record, as [`Refusal::Halt`] naming `H.1`, nothing sent
/// past the read before the frame or before its signed re-send;
/// the board's [`Refusal::NeedsSignedSession`]; every other refusal and
/// halt as [`Refusal::Halt`].
pub fn revoke(board: &Board, issuer: &Issuer<'_>, grant: &Address) -> Result<Revocation, Refusal> {
    let account = address_of(issuer.account)?;
    if issuer_of_record(grant).as_ref() != Some(&account) {
        return Err(Refusal::NotYours { grant: grant.clone(), issuer: issuer_of_record(grant) });
    }
    let standing = match ledger(board, Some(issuer.token), issuer.account)?.grant(grant) {
        None => return Err(Refusal::NotAGrant(grant.clone())),
        Some((_, GrantState::Revoked { by })) => return Err(Refusal::AlreadyRevoked { grant: grant.clone(), by: by.clone() }),
        Some((_, GrantState::Inert)) => return Err(Refusal::NotStanding(grant.clone())),
        Some((g, GrantState::Live)) => g.clone(),
    };
    let home = home_of(&account);
    let (frame, body) = revocation_frame(&home, &standing);
    match send_link(board, issuer, &account, &home, frame, &body, "the revocation")? {
        Ok(Answer::Document(v)) => match acked_addr(&v) {
            Some(at) => Ok(Revocation { at: address_of(at)?, revokes: grant.clone(), issuer: account }),
            None => Err(refused_write(&v, "the revocation")),
        },
        Ok(Answer::Closed) => Err(closed("revoking").into()),
        Err(Halt::Dial(e)) => {
            // The lost answer: read, never re-send.
            match ledger(board, Some(issuer.token), issuer.account)?.grant(grant) {
                Some((_, GrantState::Revoked { by })) => Ok(Revocation { at: by.clone(), revokes: grant.clone(), issuer: account }),
                _ => Err(nothing_landed(Halt::Dial(e), "the revocation")),
            }
        }
        Err(h) => Err(h.into()),
    }
}

/// Makes the one grant write, over the state `over` of its key.
///
/// It sends the frame with its `replaces` and its
/// attest through `send_link` — once more, signed, where a claim landed
/// past the head's read — and reads the answer, or, after a lost
/// acknowledgement, the read-back.
///
/// # Errors
///
/// A claimed board
/// serving no head record, faced, with nothing sent, before the frame or before its signed re-send; the
/// write's refusal as `refused_write` dispatches it; a lost acknowledgement
/// whose read-back finds no grant standing with the `replaces` it sent, and
/// the death signal, each faced; every halt of the reads and of the write
/// as [`Refusal::Halt`].
fn grant(board: &Board, issuer: &Issuer<'_>, prefix: &Address, grantee: &Grantee, over: &KeyState) -> Result<Grant, Refusal> {
    let account = &address_of(issuer.account)?;
    let replaces = match over {
        KeyState::Live(standing) => return Err(Refusal::AlreadyShared(Box::new(standing.clone()))),
        KeyState::Revoked(revocation) => Some(revocation.at.clone()),
        KeyState::Empty => None,
    };
    let home = home_of(account);
    let (frame, body) = grant_frame(&home, prefix, grantee, replaces.as_ref());
    let standing = |at: Address| Grant { at, issuer: account.clone(), prefix: prefix.clone(), grantee: grantee.clone(), replaces: replaces.clone() };
    match send_link(board, issuer, account, &home, frame, &body, "the grant")? {
        Ok(Answer::Document(v)) => match acked_addr(&v) {
            Some(at) => Ok(standing(address_of(at)?)),
            None => Err(refused_write(&v, "the grant")),
        },
        Ok(Answer::Closed) => Err(closed("sharing").into()),
        Err(Halt::Dial(e)) => {
            // The lost answer: read, never re-send (the module's doc).
            match ledger(board, Some(issuer.token), issuer.account)?.key_state(prefix, grantee) {
                KeyState::Live(g) if g.replaces == replaces => Ok(g),
                _ => Err(nothing_landed(Halt::Dial(e), "the grant")),
            }
        }
        Err(h) => Err(h.into()),
    }
}

/// Sends one grant-class link homed in `home`, answering the board's answer.
///
/// The frame carries its `attest` over `body` where `H.1` stands, and none on
/// a board no one has claimed. A frame sent unsigned and refused
/// `attestation_required` met a claim that landed between the head's read
/// and its turn, its head written: the board refused the link before its
/// transaction (wire.md §Credential refusals, a reorder), so the head is
/// read again and the link sent ONCE more, signed over that pair, its
/// answer the write's. Nothing of the first frame was written, so the
/// re-send is no re-issue after a lost answer (the module's doc).
///
/// # Errors
///
/// The outer error is the head's, nothing sent past it: `attest`'s, before
/// the frame or before the re-send, and a board that refused the frame for
/// want of its signature and whose head the second read does not find,
/// faced as the head it owes, naming `what`. The inner result is
/// [`Board::op`]'s answer to the last frame sent.
fn send_link(board: &Board, issuer: &Issuer<'_>, account: &Address, home: &Address, mut frame: Value, body: &EntryBody, what: &str) -> Result<Result<Answer, Halt>, Halt> {
    if let Some(a) = attest(board, issuer, account, home, body, what)? {
        frame["attest"] = a;
        return Ok(board.op(Some(issuer.token), &frame));
    }
    let answer = board.op(Some(issuer.token), &frame);
    let Ok(Answer::Document(v)) = &answer else { return Ok(answer) };
    let Some(r) = Rejection::of(v).filter(|r| r.key() == "attestation_required") else { return Ok(answer) };
    match attest(board, issuer, account, home, body, what)? {
        Some(a) => {
            frame["attest"] = a;
            Ok(board.op(Some(issuer.token), &frame))
        }
        None => Err(head_owed(what, format!("{}: the board refused {what} for want of its entry signature and serves no head record (`H.1`) to sign it over", r.token()))),
    }
}

/// Returns the `attest` member over `body` for a write homed in `home`.
///
/// It is the entry frame under `H.1`'s pair, the issuer's account and the
/// home's row, signed by the issuer's signer (signed ops;
/// `skep_identity::entry_frame`, the one composer). The answer is `None` on
/// a board no one has claimed that serves no head record, where the member
/// would be dropped unread (`Board::board_head`).
///
/// # Errors
///
/// A claimed board serving no head record, faced naming `what`, the record
/// it would sign never sent; `Board::board_head`'s errors.
fn attest(board: &Board, issuer: &Issuer<'_>, account: &Address, home: &Address, body: &EntryBody, what: &str) -> Result<Option<Value>, Halt> {
    let term = match board.board_head()? {
        BoardHead::Term(term) => term,
        BoardHead::Unclaimed => return Ok(None),
        BoardHead::Owed { claimant } => {
            return Err(head_owed(what, format!("the board names {claimant} its claimant and serves no head record (`H.1`), and {what} carries its entry signature over that record's pair (signed ops), so it is never sent unsigned to a claimed board")))
        }
    };
    let alg = issuer.signer.public_key().alg().to_string();
    let bytes = entry_frame(&alg, term, account, DocTerm::One(home), body);
    Ok(Some(json!({"alg": alg, "sig": sig_hex(&issuer.signer.sign(&bytes))})))
}

// ── the small reads and the faces ────────────────────────────────────────

/// Returns a `doc_metadata` answer's terms for `doc` under the issuer's token.
///
/// # Errors
///
/// [`Refusal::NoSuchDocument`] for `doc_not_registered`;
/// [`Refusal::NotOwner`], no owner named, for `withheld`; the board's other
/// refusals verbatim; an answer without the wire's shape, faced; the read's
/// halts and the death signal as [`Refusal::Halt`].
fn metadata(board: &Board, token: &Token, doc: &Address) -> Result<answers::Metadata, Refusal> {
    let v = answered(board, Some(token), &frames::doc_metadata(&[doc.to_string()]), "reading the document")?;
    if let Some(r) = Rejection::of_one(&v) {
        return Err(match r.key() {
            "doc_not_registered" => Refusal::NoSuchDocument(doc.clone()),
            "withheld" => Refusal::NotOwner { prefix: doc.clone(), owner: None },
            _ => Refusal::Halt(r.refused_one(&v)),
        });
    }
    answers::sole_entry(&v).and_then(answers::metadata).ok_or_else(|| shape_face("doc_metadata", &v).into())
}

/// Returns a discovery's addresses under `token`.
///
/// There are none where the home is not registered — an account with no
/// doc 1 yet has issued nothing.
///
/// # Errors
///
/// The board's refusal other than `doc_not_registered`; an answer that does
/// not read whole, faced; the read's halts; the death signal as a halt.
fn links(board: &Board, token: Option<&Token>, frame: &Value) -> Result<Vec<String>, Halt> {
    let v = answered(board, token, frame, "reading the grants")?;
    if let Some(r) = Rejection::of(&v) {
        if r.key() == "doc_not_registered" {
            return Ok(Vec::new());
        }
        return Err(r.refused(&v));
    }
    Ok(answers::addrs(&v).ok_or_else(|| shape_face("find_links_ftt", &v))?.into_iter().map(str::to_string).collect())
}

/// What the read of one link of the class comes to, where it reads.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ReadBack {
    /// The record, every address of it.
    Record(LinkRecord),
    /// No link is there for this reader.
    NoRecord,
    /// A record that names an address longer than this client holds, or
    /// stands at one (`answers::is_address`): its `from` where that slot
    /// names none, which is what a revocation is told by.
    TooLong { from: Option<Vec<Address>> },
    /// A record whose value weighs more than one answer may, so that the board
    /// refuses the read of it alone: that refusal, naming the record. It names
    /// more than a grant or a revocation does in one slot, or in both.
    TooHeavy(Halt),
}

/// Returns the one address the `from` of the record at `link` names, read by
/// itself; `None` where it names none, more than one, or one longer than this
/// client holds.
///
/// # Errors
///
/// [`answers::slot_alone`]'s; the death signal as a halt.
fn from_alone(board: &Board, token: &Token, link: &str) -> Result<Option<Address>, Halt> {
    match answers::slot_alone(board, Some(token), link, 1)? {
        SlotAlone::One(address) => Ok(parse_address(&address)),
        SlotAlone::NotOne => Ok(None),
        SlotAlone::Closed => Err(closed("reading a grant")),
    }
}

/// Returns what the read of the link at `link` comes to.
///
/// # Errors
///
/// [`record_of`]'s, an answer that is neither a list of one nor a refusal
/// faced the same; the board's refusal of the read, naming the record, but
/// for its weight ([`ReadBack::TooHeavy`]): a link that is not there is
/// answered `null`, so a refusal says nothing of whether a record stands; the
/// read's halts; the death signal as a halt.
fn read_record(board: &Board, token: Option<&Token>, link: &str) -> Result<ReadBack, Halt> {
    let v = answered(board, token, &frames::read_link(&[link]), "reading a grant")?;
    if let Some(entry) = answers::sole_entry(&v) {
        return record_of(link, entry);
    }
    let Some(r) = Rejection::of(&v) else { return Err(unread_record(link, crate::halt::clipped(&v.to_string(), 200))) };
    let refusal = r.refused_about(&v, &format!("the sharing record at {link}"));
    if r.key() == "too_many_items" {
        return Ok(ReadBack::TooHeavy(refusal));
    }
    Err(refusal)
}

/// Returns what the `read_link` entry of `link` says of it.
///
/// # Errors
///
/// An entry whose link does not read, a slot of it never cut short, faced
/// naming the record (the module's doc).
fn record_of(link: &str, entry: &Value) -> Result<ReadBack, Halt> {
    let (from, to) = match (answers::link_slot_starts(entry, 0), answers::link_slot_starts(entry, 1)) {
        (SlotStarts::NoLink, _) | (_, SlotStarts::NoLink) => return Ok(ReadBack::NoRecord),
        (SlotStarts::Starts(from), SlotStarts::Starts(to)) => (from, to),
        (SlotStarts::Unread, _) | (_, SlotStarts::Unread) => return Err(unread_record(link, crate::halt::clipped(&entry.to_string(), 200))),
    };
    // Each start is an address, so what does not parse is one longer than
    // this client holds.
    let parsed = |starts: Vec<&str>| starts.into_iter().map(parse_address).collect::<Option<Vec<_>>>();
    Ok(match (parse_address(link), parsed(from), parsed(to)) {
        (Some(at), Some(from), Some(to)) => ReadBack::Record(LinkRecord { at, from, to }),
        (_, from, _) => ReadBack::TooLong { from },
    })
}

/// Returns what the reads of the links at `links` come to, in order: each
/// what [`read_record`] answers of it, read in as few `read_link` lists as
/// carry them ([`answers::read_list`]).
///
/// Where the board refuses a link's own read, or answers no list, each link
/// is read alone ([`read_record`]) and judged by its own answer, so a
/// refusal names the one link it is of.
///
/// # Errors
///
/// The first record of `links` that does not read, or whose own read is
/// refused but for its weight, naming it; the reads' halts; the death signal
/// as a halt.
fn read_records(board: &Board, token: Option<&Token>, links: &[String]) -> Result<Vec<ReadBack>, Halt> {
    let mut records = Vec::with_capacity(links.len());
    let listed = answers::read_list(links, |list| frames::read_link(list), |frame| board.op_list(token, frame)?.ok_or_else(|| closed("reading a grant")), answers::answer_too_large, |index, entry, _| {
        records.push(record_of(&links[index], entry));
        true
    });
    match listed {
        Ok(()) => records.into_iter().collect(),
        Err(ListFault::Read(halt)) => Err(halt),
        Err(ListFault::Refused { .. } | ListFault::Shape { .. }) => links.iter().map(|link| read_record(board, token, link)).collect(),
    }
}

/// Returns the document one frame is answered with.
///
/// # Errors
///
/// [`Board::op`]'s errors; the death signal, faced.
fn answered(board: &Board, token: Option<&Token>, frame: &Value, during: &str) -> Result<Value, Halt> {
    match board.op(token, frame)? {
        Answer::Document(v) => Ok(v),
        Answer::Closed => Err(closed(during)),
    }
}

/// Returns `text` as an address.
///
/// # Errors
///
/// This library's own fault, faced, where `text` does not parse.
fn address_of(text: &str) -> Result<Address, Halt> {
    parse_address(text).ok_or_else(|| Halt::face(format!("`{text}` is no address"), "an account or a record address this library was handed does not parse", "this is a fault in this library or in the board's answer; nothing was written"))
}

/// Returns an account's doc 1 as an address.
///
/// # Panics
///
/// Panics if `account` is an element address, whose doc 1 does not parse;
/// [`share`] and [`privash`] reach it only past their owner checks and
/// [`revoke`] past its issuer check, so the `expect` never fires.
fn home_of(account: &Address) -> Address {
    parse_address(&doc_1_of(&account.to_string())).expect("an account's doc 1 is an address")
}

/// Returns the account whose doc 1 a record address lies in.
///
/// A link in `X.0.1` is `X`'s; the answer is `None` where the address lies
/// in no doc 1.
fn issuer_of_record(at: &Address) -> Option<Address> {
    let home = crate::address::document_of(&at.to_string())?;
    let account = home.strip_suffix(".0.1")?;
    parse_address(account)
}

/// Returns a write's refusal, dispatched on the one token.
///
/// Its arms are the session's grade, a home not yet registered, the head
/// the board owes, this library's own frame faults, and the rest verbatim
/// (wire.md §Rejections); an answer that is no rejection is faced as one
/// without the wire's shape. `what` names the record refused.
fn refused_write(v: &Value, what: &str) -> Refusal {
    let Some(r) = Rejection::of(v) else { return shape_face("make_link", v).into() };
    match r.key() {
        "signed_session_required" => Refusal::NeedsSignedSession,
        "not_owner" => own_fault("this session does not own its doc 1", &r),
        "doc_not_registered" => Refusal::Halt(Halt::face(
            "your account has no home document yet",
            // PUB-5.17.
            format!("{}: the record is homed in your doc 1, which is not registered", r.token()),
            // AUTH-2.109.
            "an account's first signed session mints its doc 1; open one, then share again",
        )),
        // The board's state, never this library's frame (a reorder).
        "attestation_invalid:board_unavailable" => {
            Refusal::Halt(head_owed(what, format!("{}: the board refused {what}, serving no head record (`H.1`) to verify its entry signature over — a head the board owes, not your keys", r.token())))
        }
        k if k.starts_with("attestation_") => own_fault("the record's attest", &r),
        _ => Refusal::Halt(r.refused(v)),
    }
}

/// Faces a board refusal of this library's own frame.
///
/// It is nothing a person can act on.
fn own_fault(what: &str, r: &Rejection) -> Refusal {
    Refusal::Halt(Halt::face(format!("the board refused {what}"), format!("{}: the frame this library composed is wrong in substance — its home, its slots or its attest", r.token()), "this is a fault in this library, not in your keys or your act; nothing was written"))
}

/// Faces a claimed board whose head is owed (SP-14).
///
/// `what` — the grant, the revocation — was not written, and `cause` says
/// why: the board serves no `H.1` yet for its entry signature to sign over.
fn head_owed(what: &str, cause: String) -> Halt {
    Halt::face(format!("this board has no H.1 yet, so {what} was not written"), cause, "retry once the board has written its head — this reads what stands before it writes; nothing was written")
}

/// Faces the death signal under the session.
fn closed(during: &str) -> Halt {
    // wire.md §Sessions.
    Halt::face(format!("the session ended while {during}"), "the board answered `Skepd-Session: closed`", "open a session again and run this again: it reads what stands before it writes")
}

/// Faces a lost acknowledgement whose read-back found nothing standing.
///
/// Where the request never left, it is the transport halt. Else the face says what the
/// read found, and that it is no proof (CLIENT-2961): the board carries out a request
/// that it has read, whatever becomes of the connection. The one act is to run it
/// again, which reads first.
fn nothing_landed(dial: Halt, what: &str) -> Refusal {
    if matches!(&dial, Halt::Dial(fault) if !fault.reached()) {
        return Refusal::Halt(dial);
    }
    Refusal::Halt(Halt::face(
        format!("whether {what} stands is not known: the board's answer to it was lost"),
        format!("{dial}; the record was looked for in the doc 1 and is not there yet, which is no proof that it will not be: a request that was on its way may still come in. It was not sent again"),
        "run this again: it reads what stands before it writes, so nothing is written twice",
    ))
}

/// Faces an answer without the shape the wire promises.
fn shape_face(op: &str, v: &Value) -> Halt {
    unreadable(op, crate::halt::clipped(&v.to_string(), 200).to_string())
}

/// Faces the record at `link`, which does not read: `what` says why, or is
/// what the board served of it.
fn unread_record(link: &str, what: &str) -> Halt {
    unreadable("read_link", format!("the record at {link} does not read, so nothing says who shares what by it: {what}"))
}

/// Faces an answer to `op` this client cannot read, `cause` what it is or
/// what of it does not read.
fn unreadable(op: &str, cause: String) -> Halt {
    Halt::face(format!("`{op}` answered a document this client cannot read"), cause, "this board is not speaking the wire this client expects")
}
