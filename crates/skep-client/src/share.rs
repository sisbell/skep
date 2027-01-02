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
//! current state in the board's answer ([`key_state`]): no record → the
//! empty state, the grant sent with no `replaces`; a revocation the latest →
//! the grant sent with `replaces` naming it; a live grant the latest →
//! refused as already shared, naming the grant, and nothing is written — a
//! duplicate would be deposited, acknowledged and honoured for nothing.
//! [`revoke`] refuses a record the caller did not issue and one revoked
//! already.
//!
//! **The board's word, and no walk** (PUB-1288). What an account has shared,
//! and which of it stands, is what the board answers to `issued_grants`, a
//! page at a time. This module reads no sharing record and works no state out:
//! one that judged the records for itself parted from the board wherever it
//! read a type or a slot otherwise, and took an open draft for a closed one;
//! and it ended at a record that it could not read, which whoever once held a
//! key of the account may have left there for good.
//!
//! **A share that waits for a yes** is made in two steps. [`may_open`] asks all that would
//! refuse it and gives what it would be written over ([`Before`]): the key's state, each
//! wider grant that stands and opens the same to this reader (PUB-3029), and each
//! withdrawal of another grant that it would undo (PUB-1293). The caller's statement names
//! all three; [`digest`] is what the yes names that statement by; and [`share_over`] looks
//! at all three once more, and writes the share where none of them has changed or not at
//! all (PUB-3030). It reads the key again behind the write, since of two shares over one
//! state the board honours one (PUB-3032). [`Shared`] keeps the two apart: what became of
//! the write, and what then stands.
//!
//! **One gap stays, and is named** (PUB-3030). The board compares the one key alone. So a
//! withdrawal of a wider or a narrower grant that lands between that last look and the
//! write is passed over, and the reader is let in all the same. Nothing tells of it but the
//! list.
//!
//! **What a statement says besides** is read by two modules here: [`shown`], the first line
//! of a draft and the name of a reader's first key, and [`outline`], whether a draft shows
//! its reader anything of a document that they may not read. Neither ends an act: what was
//! not read is told as that.
//!
//! **The signature.** Every record this module writes is homed in the
//! issuer's published doc 1 and carries its entry signature over `H.1`'s
//! pair, read before the write (`Board::board_head`; SP-14): a board no one
//! has claimed, serving no head record, alone takes the record without
//! one, and a claimed board serving none halts the write naming `H.1` with
//! nothing sent. The board's own `attestation_invalid:board_unavailable` —
//! a head owed past that read — is faced the same, never as this library's
//! fault: the act is a retry once the board has written its head. A record
//! sent unsigned to a board read as no one's, and refused for want of a
//! signature, met a claim that landed past that read. The board refused it
//! before its transaction, so nothing of it stands. It is not sent again:
//! [`Refusal::ClaimedMeanwhile`], and the next run reads a claimed board and
//! signs (PUB-3057).
//!
//! **A lost answer is asked for once more** (PUB-1295). Each write has a fresh id of its own
//! (CLIENT-2386). Where its answer is lost, or what came in its place is no answer of a
//! board's, the same request goes once more: the same bytes, under the same id, on the same
//! session. The board answers a repeat with what it answered first, and writes nothing
//! (PUB-1787); what it says to it is the write's answer. There is no third. A failure of the
//! board's own, and a board that has halted, are no lost answer: after the first a repeat
//! may run anew (wire.md §Correlation and idempotency), and after the second none runs, so
//! neither is asked again. Where no answer says what became of the write ([`Unanswered`])
//! the module reads what the account has shared, and a read that finds nothing is no proof
//! (CLIENT-2961). That read, and each one behind a write, names no session: it needs none
//! (PUB-3050), and the session may have ended by then.
//!
//! **No retract, and no share made anew.** A share is withdrawn by
//! revoking it, never by retracting its record — the board refuses a
//! `nullify` of a grant-typed link (`nullify_not_revocation`), and this
//! module offers no retract. A share is made anew only by a fresh, explicit
//! call. The repeat of a lost one names the state that the first named, so
//! neither of them, however late it lands, opens what was taken back since
//! (PUB-1270).
//!
//! **The three lists.** [`issued`], what the board answers of the caller's
//! account, its pages together; [`held`], R78's discovery read, made in two
//! steps (PUB-1298) — a search for the grant-class links whose `to` names the
//! caller says in whose doc 1 there is something to look at, and the board's
//! answer for each of those accounts says what is so, so that nobody but its
//! giver can hide a grant from its reader; [`privashed`], the board's universal
//! set through `universal_grants` (PUB-8.47), its pages together, which keeps
//! the wire's name: it is the board's read, not the act. Every surface that shows a grant states
//! the custody note (PUB-5.4); [`agent_space_of`] is how a caller tells a
//! grantee in an agent space.
//!
//! **A page that is not answered ends the read of them** (SP-14, PUB-2964). One
//! that is refused, lost or does not read could hold the key's latest record,
//! and a list without it would be read as whole: so each list and each key's
//! state halts, with no part given, and a share writes nothing after it. A
//! revoke is the exception. It needs the one grant that it is to take back, and
//! asks for that one alone ([`grant_at`]), so no other page stops it. A board
//! that does not know the read is faced as just that. Two lists give what they have
//! and say what they lack. One is the list behind the retirement of a key that may have been
//! stolen ([`standing`]; PUB-3028): there a share that is shown is worth more than none.
//! The other is [`privashed`] (PUB-1299): no share is written by it, and [`Privashes`] says
//! where it breaks off and why, so that nobody takes what came for the whole.
//!
//! **No record shuts a list** (PUB-2965). Any account may write an address with
//! a number longer than this client takes of one
//! ([`is_held`](crate::address::is_held)), and nobody can take the record away.
//! [`issued`] gives such a grant as the board spells it, and it is revoked as
//! any is, its withdrawal naming no reader where that is the long one
//! (PUB-1261). [`held`] and [`privashed`] pass over what names one: nothing
//! stands there to be read.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::{json, Value};
use skep_address::{ordinal, Address, Level};
use skep_identity::{entry_body_make_link, entry_body_make_link_replacing, entry_frame, unit_span, DocTerm, EntryBody, EntrySlot, LinkSlots};

use crate::address::{account_of, doc_1_of, document_of, first_child, is_held, parent_account, parse_address};
use crate::board::answers::{IssuedState, UniversalPage, UniversalRow};
use crate::board::{acked_addr, answers, frames, Answer, Board, BoardHead, ListFault, Rejection, Token};
use crate::halt::{Halt, HALTED};
use crate::sign::{fresh_bytes, sig_hex, Signer};
use crate::unsealed::{self, no_share_of_a_change, NoShare, NotShared};
use crate::yes::{Digest, SHARES};

pub use crate::board::frames::{T_GRANT, T_REPLACES};

pub mod outline;
pub mod shown;

#[cfg(test)]
mod tests;

/// The custody note that every surface showing a grant states (PUB-1246).
pub const CUSTODY_NOTE: &str = "A share with an account is one with whoever holds that account, now or later; one with an agent is one with whoever controls it, and its operator.";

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
    /// What of the prefix the grant reaches, where its issuer owns less than
    /// the whole of it: the issuer's own account, as where an agent shares its
    /// hirer's (PUB-3048). `None` where it reaches all that it names.
    pub opens: Option<Address>,
}

impl Grant {
    /// Returns whether it is over `document`, or `account`, by address: that
    /// one itself, or one that it lies in.
    pub fn is_over(&self, address: &str) -> bool {
        let prefix = self.prefix.to_string();
        address == prefix || address.strip_prefix(&prefix).is_some_and(|rest| rest.starts_with('.'))
    }

    /// Returns what it opens: what it names, or what of that its issuer owns.
    pub fn reach(&self) -> &Address {
        self.opens.as_ref().unwrap_or(&self.prefix)
    }

    /// Returns whether it and something at `prefix` have anything in common: one of the two
    /// lies in the other, or they are the same.
    fn meets(&self, prefix: &Address) -> bool {
        lies_in(self.reach(), prefix) || lies_in(prefix, self.reach())
    }

    /// Returns whether it names an address longer than this client holds, at which nothing
    /// stands.
    pub fn names_a_long_one(&self) -> bool {
        !is_held(&self.prefix) || self.grantee.account().is_some_and(|reader| !is_held(reader))
    }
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
    /// revocation, a re-share naming a state that is not its key's
    /// current one — a revocation a later record had passed, or a state its
    /// key never held — or a grant over what its issuer owns nothing of.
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

/// What a share would be written over, as its statement tells it ([`may_open`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Before {
    /// The state of its own key.
    pub key: KeyState,
    /// Each grant that stands and opens all of it to this reader already, in address order:
    /// one of something wider, or one with every account (PUB-3029).
    pub wider: Vec<Grant>,
    /// Each grant of another key that was taken back and that this opens again, in part or
    /// whole, in address order (PUB-1293).
    pub undoes: Vec<Undone>,
}

/// A grant that was taken back, and by which record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Undone {
    /// The grant.
    pub grant: Grant,
    /// Its withdrawal.
    pub by: Address,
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

/// What is open to every account, as far as the board answered it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Privashes {
    /// What came, in address order.
    pub listed: Vec<Privashed>,
    /// Where the list breaks off, and why; `None` where `listed` is all of it.
    pub breaks_off: Option<BreaksOff>,
}

/// Where a list whose pages did not all come breaks off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreaksOff {
    /// The address past which nothing is known. Any account may have shared
    /// over it, so it can be as long as a request carries, about 1 MB, and
    /// need not be one that this client holds ([`is_held`]).
    pub past: Address,
    /// What the page that would have gone on from there came to.
    pub why: Halt,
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
    /// What the share was to be written over is another by now: it, something wider or
    /// something in it was shared, or a share of one of these was taken back. Nothing was
    /// written ([`share_over`]; PUB-3030).
    Moved,
    /// The prefix is neither a document nor an account (PUB-5.10).
    NotAPrefix(Address),
    /// The prefix is the address of one version of a document, which no share is over
    /// (PUB-1239, PUB-1294).
    AVersion {
        /// The version's address.
        version: Address,
        /// The document it is a version of.
        document: Address,
    },
    /// A privash over an account prefix, which is not available in v1.
    ///
    /// Privashing opens one draft.
    NotADocument(Address),
    /// The document is published, so everybody has it: a share of it opens nothing, with one
    /// account or with every one (PUB-1294, PUB-1252).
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
    /// The address named is no grant's.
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
    /// The board was claimed between the read that found it no one's and the write, which
    /// went unsigned and was refused for that. Nothing was written, and nothing was sent a
    /// second time (PUB-3057).
    ClaimedMeanwhile,
    /// A share of this kind landed, and was taken back by the record at `by`. Whether it was
    /// the one that this call sent is not known ([`share`], [`privash`]).
    TakenBack {
        /// The withdrawal.
        by: Address,
    },
    /// Whether the record was written is not known: it may stand, or still come to.
    NotKnown(Box<NotKnown>),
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
            Refusal::Moved => f.write_str("this, something that holds it or something in it was shared, or a share of one of these was taken back, since it was said what the share would do; nothing was written"),
            // PUB-5.10.
            Refusal::NotAPrefix(a) => write!(f, "{a} is neither a document nor an account: a share covers one document, or one account with every document you own under it"),
            // PUB-1239.
            Refusal::AVersion { version, document } => write!(f, "{version} is the address of one version, and a share of one version alone would open nothing: a share covers a document with every version of it — to share that, name {document}; nothing was written"),
            // PUB-5.108.
            Refusal::NotADocument(a) => write!(f, "privashing a whole account is not available: privashing opens ONE draft to every account on this board, and {a} is an account — name a document, or share the account with one account"),
            // PUB-5.108.
            Refusal::NotADraft(a) => write!(f, "{a} is published already, so everybody has it, for good: a share of it would open nothing to anybody; nothing was written"),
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
            Refusal::NotAGrant(a) => write!(f, "no grant of yours stands at {a}, so there is nothing to revoke there; nothing was written — the list of what you shared gives the address of each grant"),
            Refusal::NotYours { grant, issuer } => {
                write!(f, "{grant} is not your record")?;
                if let Some(i) = issuer {
                    write!(f, " — it is homed in {i}'s doc 1")?;
                }
                // PUB-5.13.
                f.write_str(": only the issuer revokes a share")
            }
            Refusal::AlreadyRevoked { grant, by } => write!(f, "{grant} is revoked already, by the record at {by}; nothing was written"),
            Refusal::NotStanding(a) => write!(f, "the grant {a} counts for nothing on this board and opens nothing to anybody, so there is nothing to revoke there; nothing was written — the list of what you shared says which grants stand"),
            Refusal::OfAChange(refused) => refused.fmt(f),
            Refusal::ClaimedMeanwhile => f.write_str("this board was claimed while this was at work, and a claimed board takes no record without its signature; nothing was written — run this again, and it is signed"),
            Refusal::TakenBack { by } => write!(f, "a share of this kind landed and was taken back, by the record at {by}; whether it was this one is not known"),
            Refusal::NotKnown(what) => what.fmt(f),
            Refusal::NeedsSignedSession => f.write_str("a signed session is needed to share on a claimed board (signed_session_required)"),
            Refusal::Halt(h) => h.fmt(f),
        }
    }
}

impl std::error::Error for Refusal {}

/// A write of which no answer of the board's says what became of it (PUB-1295).
///
/// It may stand, or may still come in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unanswered {
    /// What came in the place of the answer.
    pub first: Halt,
    /// What came in its place once the same request was asked again; `None` where it was
    /// not.
    pub second: Option<Halt>,
}

impl Unanswered {
    /// Returns whether the board says that it has halted: what it was sent may stand once it
    /// is started again, and no read before that settles it (SOURCE-CLIENT-1270).
    pub fn is_halted(&self) -> bool {
        [Some(&self.first), self.second.as_ref()].into_iter().flatten().any(|halt| matches!(halt, Halt::Refused(refused) if refused.is_halted()))
    }
}

/// What came, in one line.
impl fmt::Display for Unanswered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "no answer says what became of it ({})", self.first.in_a_line())?;
        match &self.second {
            Some(second) => write!(f, ", and none came when it was asked for once more ({})", second.in_a_line()),
            None => Ok(()),
        }
    }
}

/// A record that may have been written: nobody answered, and a read settled nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotKnown {
    /// What came in the place of an answer.
    pub unanswered: Unanswered,
    /// Why what stands could not be read either; `None` where it was read, and the record
    /// was not found.
    pub not_read: Option<Halt>,
}

impl fmt::Display for NotKnown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "whether the record was written is not known: {}", self.unanswered)?;
        match &self.not_read {
            Some(halt) => write!(f, ". What stands could not be read either ({})", halt.in_a_line())?,
            None => f.write_str(". It was looked for and is not there yet, which is no proof that it will not be")?,
        }
        f.write_str(if self.unanswered.is_halted() { ". The board has halted: it may stand once the board is started again, and nothing settles it before" } else { ". It may still come in: read what stands" })
    }
}

// ── the pure half: the ledger, the frames ────────────────────────────────

/// What one account has shared, as the board answered it: every grant with its
/// state, in address order.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ledger {
    /// The account.
    issuer: Address,
    /// The grants in address order, each with its state.
    grants: Vec<(Grant, GrantState)>,
}

impl Ledger {
    /// Returns the key's current state.
    ///
    /// It is the latest record that counted over `prefix` for `grantee` — a
    /// grant that stands, the revocation that withdrew the last one, or nothing.
    fn key_state(&self, prefix: &Address, grantee: &Grantee) -> KeyState {
        let counted = |(grant, state): &&(Grant, GrantState)| *state != GrantState::Inert && grant.prefix == *prefix && grant.grantee == *grantee;
        match self.grants.iter().rfind(counted) {
            Some((grant, GrantState::Revoked { by })) => KeyState::Revoked(Revocation { at: by.clone(), revokes: grant.at.clone(), issuer: self.issuer.clone() }),
            Some((grant, _)) => KeyState::Live(grant.clone()),
            None => KeyState::Empty,
        }
    }

    /// Returns what a share of `prefix` with `grantee` would be written over.
    ///
    /// Of each other key the latest record counts: one that was taken back and shared again
    /// stands, and one that was taken back twice is named by its last withdrawal. A grant
    /// that names an address at which nothing can stand opened nothing.
    fn before(&self, prefix: &Address, grantee: &Grantee) -> Before {
        let reads_by = |other: &Grantee| *other == *grantee || *other == Grantee::Privashed;
        let is_own = |grant: &Grant| grant.prefix == *prefix && grant.grantee == *grantee;
        let others = || self.grants.iter().filter(|(grant, state)| *state != GrantState::Inert && !is_own(grant) && !grant.names_a_long_one());
        let wider = others().filter(|(grant, state)| *state == GrantState::Live && reads_by(&grant.grantee) && lies_in(prefix, grant.reach()));
        let mut latest: BTreeMap<(&Address, Option<&Address>), &(Grant, GrantState)> = BTreeMap::new();
        for row in others().filter(|(grant, _)| (reads_by(&grant.grantee) || *grantee == Grantee::Privashed) && grant.meets(prefix)) {
            latest.insert((&row.0.prefix, row.0.grantee.account()), row);
        }
        let mut undoes: Vec<Undone> = latest.into_values().filter_map(|(grant, state)| match state {
            GrantState::Revoked { by } => Some(Undone { grant: grant.clone(), by: by.clone() }),
            _ => None,
        }).collect();
        undoes.sort_by(|one, other| one.grant.at.cmp(&other.grant.at));
        Before { key: self.key_state(prefix, grantee), wider: wider.map(|(grant, _)| grant.clone()).collect(), undoes }
    }

    /// Returns what stands for the key of `sent`, a share that was written at `own` where
    /// that is known.
    fn found(&self, sent: &Sent<'_>, own: Option<&Address>) -> Found {
        let of_the_key = || self.grants.iter().filter(|(grant, _)| grant.prefix == *sent.prefix && grant.grantee == *sent.grantee);
        let withdrawal = |(grant, state): &(Grant, GrantState)| match state {
            GrantState::Revoked { by } if grant.replaces == sent.replaces => Some(Revocation { at: by.clone(), revokes: grant.at.clone(), issuer: self.issuer.clone() }),
            _ => None,
        };
        Found {
            standing: of_the_key().find(|(_, state)| *state == GrantState::Live).map(|(grant, _)| grant.clone()),
            own: own.and_then(|own| self.grants.iter().find(|(grant, _)| grant.at == *own)).map(|(_, state)| state.clone()),
            ended: of_the_key().find_map(withdrawal),
        }
    }
}

/// A share as it was sent: its key, and the state that it names.
struct Sent<'s> {
    prefix: &'s Address,
    grantee: &'s Grantee,
    replaces: Option<Address>,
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
/// `replaces`. Where the grantee's address is longer than this client holds
/// the `to` is empty: no account stands there to look for it, and the board
/// reads no revocation's `to` (PUB-1261).
pub(crate) fn revocation_frame(home: &Address, grant: &Grant) -> (Value, EntryBody) {
    let mut to = grant.grantee.to_addrs();
    to.retain(is_held);
    link_frame(home, std::slice::from_ref(&grant.at), &to, None)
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

/// Returns whether `inner` is `outer`, or lies in it.
fn lies_in(inner: &Address, outer: &Address) -> bool {
    let (inner, outer) = (inner.to_string(), outer.to_string());
    inner == outer || inner.strip_prefix(&outer).is_some_and(|rest| rest.starts_with('.'))
}

/// Returns whether one of the two accounts stands above the other, so that each reads the
/// other's drafts with no grant, and no revocation ends that (PUB-1022).
pub fn in_one_line(one: &Address, other: &Address) -> bool {
    one != other && (lies_in(one, other) || lies_in(other, one))
}

/// Returns each other grant of `issued` that stands and by which the reader of `grant`, or an
/// account above or beneath them, still reads anything of what that one is over (PUB-3024).
///
/// At a grant to every account each that opens any of it to anybody is one.
pub fn still_open(grant: &Grant, issued: &[(Grant, GrantState)]) -> Vec<Grant> {
    let reads = |other: &Grantee| match (&grant.grantee, other) {
        (Grantee::Account(reader), Grantee::Account(another)) => reader == another || in_one_line(reader, another),
        _ => true,
    };
    let is_one = |(other, state): &&(Grant, GrantState)| *state == GrantState::Live && other.at != grant.at && !other.names_a_long_one() && reads(&other.grantee) && other.meets(grant.reach());
    issued.iter().filter(is_one).map(|(other, _)| other.clone()).collect()
}

// ── the reads ────────────────────────────────────────────────────────────

/// The most grants asked of the board in one page of either list, and the most
/// links of a search: as many as a page of the board's holds.
const PAGE: u64 = 4_096;

/// Returns one page of what `account` has shared, past `past`, `n` grants at
/// most, each with its state.
///
/// # Errors
///
/// The read's halts; the board's refusal, naming the read; an answer that does
/// not read, faced; a board that does not know the read, faced as that; the
/// death signal under `token` as a halt.
fn page_of(board: &Board, token: Option<&Token>, account: &Address, past: Option<&Address>, n: u64) -> Result<Page, Halt> {
    let (name, cur) = (account.to_string(), past.map(ToString::to_string));
    let v = answered(board, token, &frames::issued_grants(&name, cur.as_deref(), n), "reading the grants")?;
    if let Some(r) = Rejection::of(&v) {
        return Err(match r.key() {
            "malformed" if r.detail().as_deref().is_some_and(|said| said.contains("unknown op")) => does_not_know(&name),
            _ => r.refused_about(&v, &format!("what {name} has shared")),
        });
    }
    let page = answers::issued_page(&v, past).ok_or_else(|| shape_face("issued_grants", &v))?;
    let given = |row: answers::IssuedRow| {
        let answers::IssuedRow { at, prefix, opens, grantee, replaces, state } = row;
        let grant = Grant { at, issuer: account.clone(), prefix, grantee: grantee.map_or(Grantee::Privashed, Grantee::Account), replaces, opens };
        let state = match state {
            IssuedState::Stands => GrantState::Live,
            IssuedState::TakenBack(by) => GrantState::Revoked { by },
            IssuedState::CountsForNothing => GrantState::Inert,
        };
        (grant, state)
    };
    Ok(Page { grants: page.rows.into_iter().map(given).collect(), next: page.next })
}

/// One page of what an account has shared.
struct Page {
    grants: Vec<(Grant, GrantState)>,
    /// Past which address the next one goes on; `None` on the last.
    next: Option<Address>,
}

/// Returns all that `account` has shared, the board's pages together.
///
/// A page may be short, or empty, and not be the last: the board ends one also
/// once it has looked at as many records as a page may (PUB-3051). Each goes on
/// past the one before it ([`answers::issued_page`]), so the read ends where the
/// account's records do, and no number of them is too many.
///
/// # Errors
///
/// [`page_of`]'s, no part answered; this library's own fault, faced, where
/// `account` is no address.
fn ledger(board: &Board, token: Option<&Token>, account: &str) -> Result<Ledger, Halt> {
    let issuer = address_of(account)?;
    let (mut grants, mut past) = (Vec::new(), None);
    loop {
        let page = page_of(board, token, &issuer, past.as_ref(), PAGE)?;
        grants.extend(page.grants);
        past = page.next;
        if past.is_none() {
            return Ok(Ledger { issuer, grants });
        }
    }
}

/// Returns the key's current state in the board's answer of what the issuer has
/// shared.
///
/// It is the latest honoured record of `issuer_account` over `prefix` for
/// `grantee` (PUB-5.15 (iv)) — what a share reads before it writes, and
/// what a surface says before the act where the latest record is a
/// revocation.
///
/// # Errors
///
/// [`issued`]'s, never an empty state.
pub fn key_state(board: &Board, token: Option<&Token>, issuer_account: &str, prefix: &Address, grantee: &Grantee) -> Result<KeyState, Halt> {
    Ok(ledger(board, token, issuer_account)?.key_state(prefix, grantee))
}

/// Returns the grant at `at` with its state.
///
/// It is asked of the account whose doc 1 the address lies in — the issuer's,
/// whoever asks — and is `None` where the board answers no grant there. One
/// page of one row past the address before it, so that what else the account
/// has shared, and what of it can be read, is nothing to this (PUB-3052).
///
/// # Errors
///
/// That one page's: its halts; the board's refusal of it, but where no account
/// is there; an answer that does not read, faced; a board that does not know
/// the read, faced as that; the death signal under `token` as a halt.
pub fn grant_at(board: &Board, token: Option<&Token>, at: &Address) -> Result<Option<(Grant, GrantState)>, Halt> {
    let Some(issuer) = issuer_of_record(at) else { return Ok(None) };
    match page_of(board, token, &issuer, just_before(at).as_ref(), 1) {
        Ok(page) => Ok(page.grants.into_iter().next().filter(|(grant, _)| grant.at == *at)),
        Err(Halt::Refused(refused)) if refused.code == "not_an_account" => Ok(None),
        Err(halt) => Err(halt),
    }
}

/// Returns the address that stands just before `at` beside it; `None` where
/// `at` is the first there, so that nothing is before it in its home.
fn just_before(at: &Address) -> Option<Address> {
    let number = u64::try_from(ordinal(at.tumbler())).ok()?.checked_sub(1).filter(|number| *number > 0)?;
    let text = at.to_string();
    parse_address(&format!("{}.{number}", text.rsplit_once('.')?.0))
}

/// Returns what `account` has shared.
///
/// It is every grant the board answers of it, in address order, each with its
/// state — live, revoked by the record named, or inert (PUB-1297). Anybody may
/// ask it of any account (PUB-3050).
///
/// # Errors
///
/// Each of a page of the board's answer, no part of the list answered (the
/// module's doc): the read's halts; the board's refusal, naming the read; a
/// page that does not read, faced; a board that does not know the read, faced
/// as that; the death signal under `token` as a halt; and this library's own
/// fault, faced, where `account` is no address.
pub fn issued(board: &Board, token: Option<&Token>, account: &str) -> Result<Vec<(Grant, GrantState)>, Halt> {
    Ok(ledger(board, token, account)?.grants)
}

/// Why the list of what stands at an account ends before its end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Short {
    /// The board does not know the read, for this account or for any.
    TooOld,
    /// This page was not read.
    Page(Halt),
}

/// Returns each grant of `account` that stands, in address order, as far as the board
/// answers it, and why it ends there where it ends early.
///
/// It is for whoever has just retired a key that wrote some of them, and for nobody else
/// (PUB-2964): every other list gives no part. No session is asked for (PUB-3050).
pub(crate) fn standing(board: &Board, account: &str) -> (Vec<Grant>, Option<Short>) {
    let issuer = match address_of(account) {
        Ok(issuer) => issuer,
        Err(halt) => return (Vec::new(), Some(Short::Page(halt))),
    };
    let (mut grants, mut past) = (Vec::new(), None);
    loop {
        match page_of(board, None, &issuer, past.as_ref(), PAGE) {
            Ok(page) => {
                grants.extend(page.grants.into_iter().filter(|(_, state)| *state == GrantState::Live).map(|(grant, _)| grant));
                past = page.next;
            }
            Err(halt) if halt == does_not_know(account) => return (grants, Some(Short::TooOld)),
            Err(halt) => return (grants, Some(Short::Page(halt))),
        }
        if past.is_none() {
            return (grants, None);
        }
    }
}

/// Returns whether any account stands above or beneath `account`, and so reads its drafts
/// with no grant (PUB-1022).
///
/// # Errors
///
/// The one read's, of the accounts beneath it, which is made where none stands above; an
/// answer to it that names no account beneath this one, faced.
pub fn anybody_in_line(board: &Board, account: &Address) -> Result<bool, Halt> {
    let account = account.to_string();
    if parent_account(&account).is_some() {
        return Ok(true);
    }
    let Some(next) = board.next_account_prefix(&account)? else { return Ok(false) };
    let number = next.strip_prefix(&account).and_then(|rest| rest.strip_prefix('.')).and_then(|number| number.parse::<u64>().ok());
    Ok(number.ok_or_else(|| unreadable("next_account_prefix", next.clone()))? > 1)
}

/// Returns whether the document at `document` is published, asked under `token` where one
/// is given.
///
/// # Errors
///
/// The read's halts; the board's refusal, but that the asker may not read it or that no
/// document stands there, each of which says that it is not; an answer that does not read,
/// faced.
pub fn is_published(board: &Board, token: Option<&Token>, document: &Address) -> Result<bool, Halt> {
    let v = answered(board, token, &frames::doc_metadata(&[document.to_string()]), "reading the document")?;
    match Rejection::of_one(&v) {
        Some(rejection) if ["withheld", "doc_not_registered"].contains(&rejection.key()) => Ok(false),
        Some(rejection) => Err(rejection.refused_one(&v)),
        None => answers::sole_entry(&v).and_then(answers::metadata).map(|read| read.published).ok_or_else(|| shape_face("doc_metadata", &v)),
    }
}

/// Returns when the record at each address of `at` was written, in milliseconds since the
/// Unix epoch; `None` where the board has lost it (PUB-3056).
///
/// # Errors
///
/// The read's, of which some thousand records are one.
pub fn written(board: &Board, token: Option<&Token>, at: &[Address]) -> Result<Vec<Option<u64>>, Halt> {
    let links: Vec<String> = at.iter().map(ToString::to_string).collect();
    let read = |frame: &Value| board.op_list(token, frame)?.ok_or_else(|| closed("reading the day of each share"));
    let values = answers::link_values(&links, read, answers::answer_too_large).map_err(|fault| match fault {
        ListFault::Read(halt) => halt,
        ListFault::Refused { rejection, answer, .. } => rejection.refused(&answer),
        ListFault::Shape { answer, .. } => shape_face("read_link", &answer),
    })?;
    Ok(values.into_iter().map(|value| value.and_then(|value| value.time)).collect())
}

/// Returns what is shared with `account`.
///
/// It is R78's discovery read in two steps (PUB-1298). A search by pages for the
/// grant-class links whose `to` names the account, over every doc 1, says whose
/// grants to look at, and nothing more: it matches by overlap, and finds
/// whatever anybody wrote. Each of those accounts is then asked about once, and
/// the list holds each grant there that stands and whose reader is the account
/// exactly, with the state it names, in address order. One over an address
/// longer than this client holds is passed over (the module's doc).
///
/// # Errors
///
/// The search's halts, the board's refusal of it, and a page of it that does
/// not read, faced; [`issued`]'s for each account it found; in each, no part of
/// the list answered (the module's doc); this library's own fault, faced, where
/// `account` is no address.
pub fn held(board: &Board, token: &Token, account: &str) -> Result<Vec<Grant>, Halt> {
    let me = address_of(account)?;
    let (mut issuers, mut past) = (BTreeSet::new(), None);
    // A slot matches by overlap, so the account's own address would find each grant to an
    // account beneath it too, its agents' among them. Its doc 1's lies under the account
    // and under none of those: what overlaps it names the account, or one above it.
    let sought = doc_1_of(account);
    loop {
        let v = answered(board, Some(token), &frames::window_ftt(T_GRANT, &sought, past.as_deref(), PAGE), "looking for who shares")?;
        if let Some(r) = Rejection::of(&v) {
            return Err(r.refused(&v));
        }
        let page = answers::link_page(&v).ok_or_else(|| shape_face("window_ftt", &v))?;
        issuers.extend(page.batch.iter().filter_map(|link| issuer_of_record(&parse_address(link)?)));
        if page.exhausted {
            break;
        }
        // A page that does not get on past the one before it would be asked for ever.
        let gets_on = |next: &String| parse_address(next).is_some_and(|next| past.as_deref().and_then(parse_address).is_none_or(|past| next > past));
        past = Some(page.next.filter(gets_on).ok_or_else(|| shape_face("window_ftt", &v))?);
    }
    let mut grants = Vec::new();
    for issuer in issuers {
        let shared = ledger(board, Some(token), &issuer.to_string())?.grants;
        grants.extend(shared.into_iter().filter(|(grant, state)| *state == GrantState::Live && grant.grantee.account() == Some(&me) && is_held(&grant.prefix)).map(|(grant, _)| grant));
    }
    grants.sort_by(|one, other| one.at.cmp(&other.at));
    Ok(grants)
}

/// Returns the board's privashed set.
///
/// It is every prefix an unrevoked grant with an empty `to` opens to every
/// account, with its issuers — `universal_grants`, the board's own read
/// under the wire's name (PUB-8.47), page by page to the last — empty for a
/// guest, who is never a reader by privash (PUB-5.109). A prefix longer than
/// this client holds, where nothing stands, is left out, as is such an issuer
/// beside a prefix: any account may grant one over its own space (the module's
/// doc).
///
/// Where a page past the first is refused, is lost or does not read, what came
/// before it is answered, and [`Privashes::breaks_off`] says where it ends and
/// why (PUB-1299).
///
/// # Errors
///
/// Of the first page, without which nothing of the list is known: the read's
/// halt; the board's refusal; an answer that does not read whole, faced; the
/// death signal under `token` as a halt.
pub fn privashed(board: &Board, token: Option<&Token>) -> Result<Privashes, Halt> {
    let ToAll { rows, ended } = open_to_all(board, token);
    let listed = rows.into_iter().map(|(prefix, issuers)| Privashed { prefix, issuers }).collect();
    let why = |missed: Missed| match missed {
        Missed::SessionEnded => closed("reading the privashed set"),
        Missed::Page(halt) => halt,
    };
    match ended {
        Ended::Whole => Ok(Privashes { listed, breaks_off: None }),
        Ended::Early { past: None, missed } => Err(why(missed)),
        Ended::Early { past: Some(past), missed } => Ok(Privashes { listed, breaks_off: Some(BreaksOff { past, why: why(missed) }) }),
    }
}

/// What is shared with every account, as far as the board's pages came.
///
/// It is for whoever has to tell a list that is whole from one that is not:
/// [`privashed`], and the search index's read at each poll.
pub(crate) struct ToAll {
    /// The rows that came, in address order, but those over an address longer
    /// than this client holds (CLIENT-2910).
    pub(crate) rows: Vec<UniversalRow>,
    pub(crate) ended: Ended,
}

/// How a read of page after page ended.
pub(crate) enum Ended {
    /// With the last page.
    Whole,
    /// With a page that did not come, asked past `past`; `None` at the first.
    Early { past: Option<Address>, missed: Missed },
}

/// Why a page did not come.
pub(crate) enum Missed {
    /// The session met the death signal.
    SessionEnded,
    /// It was refused, was lost or did not read.
    Page(Halt),
}

/// Reads what is shared with every account, page after page to the last
/// (PUB-2070, PUB-3074).
///
/// A page may be short, or empty, and not be the last. Each goes on past the
/// one before it ([`answers::universal_page`]), from the address as the board
/// spelled it, whatever its length (PUB-3077), so the read ends where the list
/// does. A board older than the pages refuses the first as one that it cannot
/// parse; it is then asked for the whole in one answer, which is all that it
/// knows, and where that is no answer the list was not read.
pub(crate) fn open_to_all(board: &Board, token: Option<&Token>) -> ToAll {
    let (mut rows, mut past): (Vec<UniversalRow>, Option<Address>) = (Vec::new(), None);
    let ask = |frame: &Value| match board.op(token, frame) {
        Ok(Answer::Document(v)) => Ok(v),
        Ok(Answer::Closed) => Err(Missed::SessionEnded),
        Err(halt) => Err(Missed::Page(halt)),
    };
    let page = |past: Option<&Address>| {
        let cur = past.map(ToString::to_string);
        let mut v = ask(&frames::universal_grants(cur.as_deref(), PAGE))?;
        let knows_no_pages = |r: &Rejection| r.key() == "malformed" && r.detail().is_some_and(|said| said.contains("unknown field"));
        let in_one = past.is_none() && Rejection::of(&v).is_some_and(|r| knows_no_pages(&r));
        if in_one {
            v = ask(&frames::universal_grants_whole())?;
        }
        if let Some(r) = Rejection::of(&v) {
            return Err(Missed::Page(r.refused(&v)));
        }
        let read = if in_one { answers::universal_whole(&v).map(|rows| UniversalPage { rows, next: None }) } else { answers::universal_page(&v, past) };
        read.ok_or_else(|| Missed::Page(shape_face("universal_grants", &v)))
    };
    loop {
        match page(past.as_ref()) {
            Ok(UniversalPage { rows: came, next }) => {
                rows.extend(came.into_iter().filter(|(prefix, _)| is_held(prefix)).map(|(prefix, issuers)| (prefix, issuers.into_iter().filter(is_held).collect())));
                past = next;
            }
            Err(missed) => return ToAll { rows, ended: Ended::Early { past, missed } },
        }
        if past.is_none() {
            return ToAll { rows, ended: Ended::Whole };
        }
    }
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
/// module's doc). Never a duplicate: a live grant for the key is refused,
/// naming it. A lost answer is asked for once more, and where that brings none
/// either, what stands is read, and the grant that stands for the key is
/// answered, whosever it is.
///
/// The board's acknowledgement is taken at its word here: whether the grant is the
/// one that counts is what [`share_over`] says.
///
/// # Errors
///
/// In this order: [`Refusal::NoSuchAccount`]; [`Refusal::NotAPrefix`],
/// [`Refusal::AVersion`], [`Refusal::NoSuchDocument`], [`Refusal::NotADraft`],
/// [`Refusal::NotOwner`]; [`Refusal::ToYourself`]; [`Refusal::AlreadyShared`];
/// [`may_be_shared`]'s; a claimed board
/// serving no head record, as [`Refusal::Halt`] naming `H.1`, nothing sent;
/// [`Refusal::ClaimedMeanwhile`];
/// the board's [`Refusal::NeedsSignedSession`]; where no answer came and no grant
/// stands, [`Refusal::TakenBack`] or [`Refusal::NotKnown`]; every other refusal and
/// halt as [`Refusal::Halt`], a page of the board's answer of what the issuer
/// has shared that is refused or does not read, nothing sent past it, and a board that
/// neither request reached among them.
pub fn share(board: &Board, issuer: &Issuer<'_>, prefix: &Address, grantee: &Address) -> Result<Grant, Refusal> {
    let grantee = Grantee::Account(grantee.clone());
    let over = may_open(board, issuer, prefix, &grantee)?;
    granted(board, issuer, prefix, &grantee, &over.key)
}

/// Privashes `document` (PUB-5.108).
///
/// It opens one draft the issuer owns to every account on this board, those
/// that join later included and never a guest (PUB-5.109) — the
/// any-principal grant, a grant-class link with an empty `to` (PUB-5.7,
/// PUB-5.8), composed here and nowhere else — with the same read of the
/// key's state, the same `replaces`, the same entry signature and the same
/// second asking after a lost answer as [`share`]. An account
/// prefix is refused: privashing a whole account is not available.
///
/// # Errors
///
/// In this order: [`Refusal::NotADocument`], [`Refusal::NotAPrefix`],
/// [`Refusal::AVersion`];
/// [`Refusal::NoSuchDocument`], [`Refusal::NotADraft`],
/// [`Refusal::NotOwner`]; [`Refusal::AlreadyShared`]; [`may_be_shared`]'s; a claimed board
/// serving no head record, as [`Refusal::Halt`] naming `H.1`, nothing sent;
/// and from the write on, [`share`]'s.
pub fn privash(board: &Board, issuer: &Issuer<'_>, document: &Address) -> Result<Grant, Refusal> {
    let over = may_open(board, issuer, document, &Grantee::Privashed)?;
    granted(board, issuer, document, &Grantee::Privashed, &over.key)
}

/// Asks everything that would refuse a share of `prefix` with `grantee`, or a privash of
/// it, and returns what it would be written over (PUB-3025).
///
/// Whoever says what a share opens, and waits for a yes to it, asks this first, and hands
/// the answer on to [`share_over`]. Nothing is written.
///
/// # Errors
///
/// [`share`]'s, or at [`Grantee::Privashed`] [`privash`]'s, that are met before the write.
pub fn may_open(board: &Board, issuer: &Issuer<'_>, prefix: &Address, grantee: &Grantee) -> Result<Before, Refusal> {
    let account = address_of(issuer.account)?;
    match grantee {
        Grantee::Account(reader) => opens_to_one(board, issuer, &account, prefix, reader)?,
        Grantee::Privashed => opens_to_all(board, issuer, &account, prefix)?,
    }
    let before = ledger(board, Some(issuer.token), issuer.account)?.before(prefix, grantee);
    if let KeyState::Live(standing) = before.key {
        return Err(Refusal::AlreadyShared(Box::new(standing)));
    }
    if prefix.level() == Level::Document {
        may_be_shared(board, issuer.token, prefix)?;
    }
    Ok(before)
}

/// Refuses a share of `prefix` with the one account `grantee` that would open nothing, or
/// that is not `account`'s to make.
///
/// Whose the document is comes ahead of who the reader is: whoever asks for another's draft
/// for themselves is told whose it is (PUB-1294).
fn opens_to_one(board: &Board, issuer: &Issuer<'_>, account: &Address, prefix: &Address, grantee: &Address) -> Result<(), Refusal> {
    if grantee.level() != Level::Account {
        return Err(Refusal::NoSuchAccount(grantee.clone()));
    }
    match board.effective_owner(&grantee.to_string())? {
        Some(owner) if owner.prefix == grantee.to_string() => {}
        _ => return Err(Refusal::NoSuchAccount(grantee.clone())),
    }
    match prefix.level() {
        Level::Document => an_own_draft(board, issuer, account, prefix)?,
        Level::Account if prefix != account => return Err(Refusal::NotOwner { prefix: prefix.clone(), owner: None }),
        Level::Account => {}
        Level::Node | Level::Element => return Err(Refusal::NotAPrefix(prefix.clone())),
    }
    if grantee == account {
        return Err(Refusal::ToYourself(grantee.clone()));
    }
    Ok(())
}

/// Refuses a privash of `document` that would open nothing, or that is not `account`'s to
/// make.
fn opens_to_all(board: &Board, issuer: &Issuer<'_>, account: &Address, document: &Address) -> Result<(), Refusal> {
    match document.level() {
        Level::Document => an_own_draft(board, issuer, account, document),
        Level::Account => Err(Refusal::NotADocument(document.clone())),
        Level::Node | Level::Element => Err(Refusal::NotAPrefix(document.clone())),
    }
}

/// Refuses `document` where it is a version's address; where it is published, whosever it is;
/// and where it is not `account`'s, whose it is being read off its address where the board
/// withholds the rest.
fn an_own_draft(board: &Board, issuer: &Issuer<'_>, account: &Address, document: &Address) -> Result<(), Refusal> {
    no_version(document)?;
    let meta = match metadata(board, issuer.token, document) {
        Err(Refusal::NotOwner { prefix, owner: None }) => return Err(Refusal::NotOwner { owner: account_of(&prefix.to_string()).and_then(|owner| parse_address(&owner)), prefix }),
        read => read?,
    };
    if meta.published {
        return Err(Refusal::NotADraft(document.clone()));
    }
    if meta.owner != account.to_string() {
        return Err(Refusal::NotOwner { prefix: document.clone(), owner: parse_address(&meta.owner) });
    }
    Ok(())
}

/// Refuses `document` where it is the address of a version, told by the address alone: no
/// read asks about a version's own address, so a grant over one opens nothing (PUB-1239).
fn no_version(document: &Address) -> Result<(), Refusal> {
    let Some([number, _, ..]) = document.document_field() else { return Ok(()) };
    let whole = account_of(&document.to_string()).and_then(|account| parse_address(&format!("{account}.0.{number}")));
    Err(Refusal::AVersion { version: document.clone(), document: whole.unwrap_or_else(|| document.clone()) })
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

/// A share that was sent: what became of the write, and what then stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shared {
    /// The account that shares.
    pub issuer: Address,
    /// What is shared.
    pub prefix: Address,
    /// Whom it is shared with.
    pub grantee: Grantee,
    /// The state that the share names: the withdrawal it follows, or none.
    pub replaces: Option<Address>,
    /// What became of the write.
    pub record: Record,
    /// What was found once the key was read again, or why it could not be.
    pub found: Result<Found, Halt>,
}

/// What became of the write of a share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// The board took it.
    Taken {
        /// The record's address.
        at: Address,
        /// Whether the board said so at the second asking, and the first may have reached it
        /// too: then a grant at another address may be this call's as well, where the board
        /// no longer had its first answer.
        again: bool,
    },
    /// No answer says it: it may stand, or still come in.
    NotKnown(Unanswered),
}

/// What is found of a share's key behind its write (PUB-3032, PUB-1295).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The grant that stands for the key, whosever it is. Only by one that stands does
    /// anybody read.
    pub standing: Option<Grant>,
    /// The state of this call's own record; `None` where its address is not known, or the
    /// board does not list it.
    pub own: Option<GrantState>,
    /// The withdrawal of the grant that counted over the state this share names. Once there
    /// is one, no share that names that state ever opens anything (PUB-1270).
    pub ended: Option<Revocation>,
}

/// Shares `prefix` with `grantee`, or privashes it, over `over`: what a statement of the
/// share was said over ([`may_open`]; PUB-3030).
///
/// Everything that would refuse it is asked again first. Where the key's state is another
/// by then, or a wider grant or a withdrawal that this would undo has come or gone, nothing
/// is written: the yes was given to a statement of something else. The record names that state in its signed bytes, so one that lands after a later
/// move counts for nothing. Behind the write, whatever was answered to it, the key is read
/// again, and what was found is answered beside what became of the write (PUB-3032,
/// PUB-1295).
///
/// # Errors
///
/// [`may_open`]'s; [`Refusal::Moved`]; the board's refusal of the write, and
/// [`Refusal::ClaimedMeanwhile`]; and the halt of a board that neither request reached. Once
/// the record may stand there is none.
pub fn share_over(board: &Board, issuer: &Issuer<'_>, prefix: &Address, grantee: &Grantee, over: &Before) -> Result<Shared, Refusal> {
    if may_open(board, issuer, prefix, grantee)? != *over {
        return Err(Refusal::Moved);
    }
    let (sent, record) = grant(board, issuer, prefix, grantee, &over.key)?;
    let found = found(board, issuer, &sent, &record);
    Ok(Shared { issuer: address_of(issuer.account)?, prefix: prefix.clone(), grantee: grantee.clone(), replaces: sent.replaces, record, found })
}

/// Reads what stands for the key of `sent` behind its write, under no session.
///
/// # Errors
///
/// [`ledger`]'s.
fn found(board: &Board, issuer: &Issuer<'_>, sent: &Sent<'_>, record: &Record) -> Result<Found, Halt> {
    let own = match record {
        Record::Taken { at, .. } => Some(at),
        Record::NotKnown(_) => None,
    };
    Ok(ledger(board, None, issuer.account)?.found(sent, own))
}

/// Revokes the grant at `grant` (PUB-5.13, PUB-5.14).
///
/// It writes one grant-class link homed in the issuer's doc 1 whose `from`
/// names the grant, with its entry signature over `H.1`'s pair as a
/// grant's (the module's doc) — the one way a share is withdrawn, never a
/// retract of its record. The grant must be the issuer's own and standing,
/// which is asked of that one alone ([`grant_at`]): no other page of what the
/// issuer has shared is read, so none stops it (PUB-2964).
///
/// A lost answer is asked for once more. Where that brings none either the grant is read
/// again, and where it reads as revoked the withdrawal that counts is answered, whosever it
/// is. Nothing else says that it is withdrawn (PUB-1260).
///
/// # Errors
///
/// In this order: [`Refusal::NotYours`]; [`Refusal::NotAGrant`];
/// [`Refusal::AlreadyRevoked`], [`Refusal::NotStanding`]; a claimed board
/// serving no head record, as [`Refusal::Halt`] naming `H.1`, nothing sent;
/// [`Refusal::ClaimedMeanwhile`]; the board's [`Refusal::NeedsSignedSession`];
/// [`Refusal::NotKnown`]; every other refusal and halt as [`Refusal::Halt`].
pub fn revoke(board: &Board, issuer: &Issuer<'_>, grant: &Address) -> Result<Revocation, Refusal> {
    let account = address_of(issuer.account)?;
    if issuer_of_record(grant).as_ref() != Some(&account) {
        return Err(Refusal::NotYours { grant: grant.clone(), issuer: issuer_of_record(grant) });
    }
    let standing = match grant_at(board, Some(issuer.token), grant)? {
        None => return Err(Refusal::NotAGrant(grant.clone())),
        Some((_, GrantState::Revoked { by })) => return Err(Refusal::AlreadyRevoked { grant: grant.clone(), by }),
        Some((_, GrantState::Inert)) => return Err(Refusal::NotStanding(grant.clone())),
        Some((standing, GrantState::Live)) => standing,
    };
    let home = home_of(&account);
    let (frame, body) = revocation_frame(&home, &standing);
    let revoked = |at: Address| Revocation { at, revokes: grant.clone(), issuer: account.clone() };
    let unanswered = match send_link(board, issuer, &account, &home, frame, &body, &REVOCATION)? {
        Record::Taken { at, .. } => return Ok(revoked(at)),
        Record::NotKnown(unanswered) => unanswered,
    };
    let not_read = match grant_at(board, None, grant) {
        Ok(Some((_, GrantState::Revoked { by }))) => return Ok(revoked(by)),
        Ok(_) => None,
        Err(halt) => Some(halt),
    };
    Err(Refusal::NotKnown(Box::new(NotKnown { unanswered, not_read })))
}

/// Makes the one grant write, over the state `over` of its key, and returns what was sent
/// with what became of it.
///
/// # Errors
///
/// [`Refusal::AlreadyShared`] where `over` is a grant that stands; [`send_link`]'s.
fn grant<'s>(board: &Board, issuer: &Issuer<'_>, prefix: &'s Address, grantee: &'s Grantee, over: &KeyState) -> Result<(Sent<'s>, Record), Refusal> {
    let account = &address_of(issuer.account)?;
    let replaces = match over {
        KeyState::Live(standing) => return Err(Refusal::AlreadyShared(Box::new(standing.clone()))),
        KeyState::Revoked(revocation) => Some(revocation.at.clone()),
        KeyState::Empty => None,
    };
    let home = home_of(account);
    let (frame, body) = grant_frame(&home, prefix, grantee, replaces.as_ref());
    let record = send_link(board, issuer, account, &home, frame, &body, &GRANT)?;
    Ok((Sent { prefix, grantee, replaces }, record))
}

/// Makes the grant write, and returns the grant: the one that the board acknowledged, or,
/// where no answer came, the one that is found standing for the key.
///
/// # Errors
///
/// [`grant`]'s; [`Refusal::TakenBack`] and [`Refusal::NotKnown`] where none is found.
fn granted(board: &Board, issuer: &Issuer<'_>, prefix: &Address, grantee: &Grantee, over: &KeyState) -> Result<Grant, Refusal> {
    let (sent, record) = grant(board, issuer, prefix, grantee, over)?;
    let unanswered = match record {
        Record::Taken { at, .. } => return Ok(Grant { at, issuer: address_of(issuer.account)?, prefix: prefix.clone(), grantee: grantee.clone(), replaces: sent.replaces, opens: None }),
        Record::NotKnown(ref unanswered) => unanswered.clone(),
    };
    let not_read = match found(board, issuer, &sent, &record) {
        Ok(Found { standing: Some(standing), .. }) => return Ok(standing),
        Ok(Found { ended: Some(ended), .. }) => return Err(Refusal::TakenBack { by: ended.at }),
        Ok(_) => None,
        Err(halt) => Some(halt),
    };
    Err(Refusal::NotKnown(Box::new(NotKnown { unanswered, not_read })))
}

/// How a record is named where its write is refused, and where its session ends.
struct Called {
    what: &'static str,
    doing: &'static str,
}

const GRANT: Called = Called { what: "the grant", doing: "sharing" };
const REVOCATION: Called = Called { what: "the revocation", doing: "revoking" };

/// What one asking of a write came to.
enum Asking {
    /// The board acknowledged it: the record's address.
    Taken(Address),
    /// The board refused the write.
    Refused(Refusal),
    /// This asking left nothing on the board: it did not arrive, or was turned away before
    /// the write was judged. It says nothing of an earlier one.
    LeftNothing(Halt),
    /// The board failed on it, or has halted. It may stand, and another asking settles
    /// nothing.
    Failed(Halt),
    /// What came is no answer of a board's, or nothing did. It may stand.
    Lost(Halt),
}

/// Sends one grant-class link homed in `home`, and returns what became of it.
///
/// The frame carries its `attest` over `body` where `H.1` stands, and none on
/// a board no one has claimed; and a fresh id. Where its answer is lost, or no connection
/// stood to carry it, the same frame goes once more, and there is no third (the module's
/// doc).
///
/// # Errors
///
/// [`attest`]'s, nothing sent past it; [`Refusal::ClaimedMeanwhile`]; the board's refusal
/// as [`refused_write`] dispatches it; and, where nothing that was sent can stand, the halt
/// that the last asking met: no connection, a busy board, a session that has ended.
fn send_link(board: &Board, issuer: &Issuer<'_>, account: &Address, home: &Address, mut frame: Value, body: &EntryBody, called: &Called) -> Result<Record, Refusal> {
    let attest = attest(board, issuer, account, home, body, called.what)?;
    let is_signed = attest.is_some();
    if let Some(attest) = attest {
        frame["attest"] = attest;
    }
    frame["id"] = json!(format!("share.{}", crate::hex::encode(&fresh_bytes(16))));
    let asks = || asking(board.op(Some(issuer.token), &frame), is_signed, called);
    let (first, may_stand) = match asks() {
        Asking::Taken(at) => return Ok(Record::Taken { at, again: false }),
        Asking::Refused(refusal) => return Err(refusal),
        Asking::Failed(first) => return Ok(Record::NotKnown(Unanswered { first, second: None })),
        Asking::Lost(first) => (first, true),
        Asking::LeftNothing(first @ Halt::Dial(_)) => (first, false),
        Asking::LeftNothing(first) => return Err(first.into()),
    };
    match asks() {
        Asking::Taken(at) => Ok(Record::Taken { at, again: may_stand }),
        Asking::Refused(refusal) => Err(refusal),
        Asking::LeftNothing(second) if !may_stand => Err(second.into()),
        Asking::LeftNothing(second) | Asking::Failed(second) | Asking::Lost(second) => Ok(Record::NotKnown(Unanswered { first, second: Some(second) })),
    }
}

/// Reads what came to one asking of a write, which went signed where `is_signed`.
fn asking(answer: Result<Answer, Halt>, is_signed: bool, called: &Called) -> Asking {
    let v = match answer {
        Ok(Answer::Document(v)) => v,
        // It was judged as nobody's, so nothing of it was written.
        Ok(Answer::Closed) => return Asking::LeftNothing(closed(called.doing)),
        Err(halt) => {
            return match &halt {
                Halt::Dial(fault) if !fault.reached() => Asking::LeftNothing(halt),
                Halt::Refused(refused) if !refused.is_the_boards() => Asking::Lost(halt),
                Halt::Refused(refused) if refused.is_busy() || refused.status < 500 => Asking::LeftNothing(halt),
                Halt::Refused(_) => Asking::Failed(halt),
                _ => Asking::Lost(halt),
            }
        }
    };
    if let Some(at) = acked_addr(&v).and_then(parse_address) {
        return Asking::Taken(at);
    }
    match Rejection::of(&v) {
        None => Asking::Lost(shape_face("make_link", &v)),
        Some(rejection) if rejection.code() == HALTED => Asking::Failed(rejection.refused(&v)),
        // Only a claimed board wants a signature, or a signed session.
        Some(rejection) if !is_signed && ["attestation_required", "signed_session_required"].contains(&rejection.key()) => Asking::Refused(Refusal::ClaimedMeanwhile),
        Some(rejection) => Asking::Refused(refused_write(&rejection, &v, called.what)),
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
    let home = document_of(&at.to_string())?;
    let account = home.strip_suffix(".0.1")?;
    parse_address(account)
}

/// Returns a write's refusal, dispatched on the one token.
///
/// Its arms are the session's grade, a home not yet registered, the head
/// the board owes, this library's own frame faults, and the rest verbatim
/// (wire.md §Rejections). `what` names the record refused.
fn refused_write(r: &Rejection, v: &Value, what: &str) -> Refusal {
    match r.key() {
        "signed_session_required" => Refusal::NeedsSignedSession,
        "not_owner" => own_fault("this session does not own its doc 1", r),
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
        k if k.starts_with("attestation_") => own_fault("the record's attest", r),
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

/// Faces an answer without the shape the wire promises.
fn shape_face(op: &str, v: &Value) -> Halt {
    unreadable(op, crate::halt::clipped(&v.to_string(), 200).to_string())
}

/// Faces a board that does not know the read of what an account has shared: it
/// is older than this client, and nothing says for it what stands.
fn does_not_know(account: &str) -> Halt {
    Halt::face(
        format!("what {account} has shared is not known: this board cannot say it"),
        "the board does not know the request `issued_grants`, so its skepd is older than this skep",
        "nothing was written by this. Whoever runs the board brings its skepd up to date; until then the skep that came with that skepd shares, revokes and lists there",
    )
}

/// Faces an answer to `op` this client cannot read, `cause` what it is or
/// what of it does not read.
fn unreadable(op: &str, cause: String) -> Halt {
    Halt::face(format!("`{op}` answered a document this client cannot read"), cause, "this board is not speaking the wire this client expects")
}
