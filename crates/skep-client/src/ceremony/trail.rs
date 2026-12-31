//! The supersession trail (`client.md` §4a.5; AUTH-5.59 step 2).
//!
//! It is `assert_sup` from the old enroll link to the new enroll link —
//! links, never the record documents — homed in the subject account's own
//! doc 1, written by `rotate` (§4a.8 T3) and the loss arm (§4a.6, between
//! L5 and L6) and by `recover`'s device arm never (AUTH RES-62 §6). Above
//! the claim the trail is publish-class (homed in a published doc 1, sent
//! from a signed session), so it carries an `attest` over its own entry
//! frame — composed through the ceremony's one composer (`attest_member`;
//! P28) with `entry_body_assert_sup`'s body, and signed by the walk's own
//! key (the old key at `rotate`, the surviving anchor on the loss arm). At
//! an account's first rotation the old enroll link is its genesis, homed in
//! the genesis registry (AUTH-2.62, AUTH-2.127): the subject's own doc 1 at
//! the notebook's claimant, the delegating account's at a handoff's
//! recipient or a hired agent. The trail is resumed by reading its presence
//! over the residence-address discovery, so a re-run never writes a second
//! trail (AUTH-5.59 step 3's machine resume). That discovery reads the
//! active view, where a retracted trail reads as absent, so the resume
//! holds because the board refuses the trail's retraction from every
//! session as the subject, wherever its `old` is homed (PUB-6.64,
//! `nullify_audit_view`; skep #677).

use skep_identity::{entry_body_assert_sup, unit_span, DocTerm, EntrySlot, LinkSlots};

use super::attest_member;
use crate::address::parse_address;
use crate::board::{acked_addr, frames, Answer, Board, Rejection, T_SUPERSEDES};
use crate::ceremony::enumerate::link_subject;
use crate::ceremony::handshake::Session;
use crate::halt::Halt;
use crate::sign::Signer;

/// One supersession trail, named by its three addresses.
///
/// `home` is the subject account's own doc 1 it is homed in, `old` the old
/// enroll link and `new` the new one. The addresses are named so `old` and
/// `new` cannot trade places in a call — a claim written backwards is
/// permanent and public, and the resume read, which looks from `old`, would
/// miss it and write a second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trail<'a> {
    /// The subject account's own doc 1 the trail is homed in.
    pub home: &'a str,
    /// The old enroll link.
    pub old: &'a str,
    /// The new enroll link.
    pub new: &'a str,
}

impl Trail<'_> {
    /// Reads whether a supersession claim from `old` to `new` already stands.
    ///
    /// It is the resume read — `find_links_ftt` over the supersedes type and
    /// `old`'s unit span, each claim's `to` read off `read_link`
    /// ([`link_subject`]) — answering the claim's address, else `None`. A link
    /// the search answers that is typed otherwise, names another link beside
    /// `new`, or is too heavy to read is no trail, and any account may write
    /// one from `old`: it is passed over. A claim is permanent, so `None` is
    /// said only over a whole list, each other claim of it read: a list or a
    /// claim that does not read halts, and the walk writes no second trail
    /// over one it could not read (SP-14).
    ///
    /// # Errors
    ///
    /// The discovery's and each `read_link`'s: the reads' errors, the board's
    /// refusal but of a claim for its weight, and an answer that does not read
    /// whole.
    pub fn present(&self, board: &Board) -> Result<Option<String>, Halt> {
        for claim in board.guest_addrs(&frames::find_links_ftt_from(T_SUPERSEDES, self.old))? {
            if link_subject(board, &claim, T_SUPERSEDES)?.as_deref() == Some(self.new) {
                return Ok(Some(claim));
            }
        }
        Ok(None)
    }

    /// Writes the trail: `assert_sup` homed in `home`, with its `attest`.
    ///
    /// The entry frame's `alg` is the signing key's token, `board` `H.1`'s
    /// pair, `account` the session's account, `doc` the home, the body
    /// `entry_body_assert_sup`'s four rows (the supersedes class's unit span,
    /// `old`'s, `new`'s, the `replaces` row empty) — signed by `signer`. It
    /// answers the claim's address.
    ///
    /// # Errors
    ///
    /// A board with no `H.1` yet halts, nothing written; an address of the
    /// trail that does not parse is this client's frame; the session closed,
    /// an answer of a shape this client does not know, an endpoint that is
    /// not a resident link, an `attestation_*` refusal and `not_owner` are
    /// each faced; any other refusal is the board's; and the reads' and the
    /// write's own errors.
    pub fn write(&self, board: &Board, session: &Session<'_>, signer: &dyn Signer, id: &str) -> Result<String, Halt> {
        let Trail { home, old, new } = *self;
        let Some(term) = board.board_term()? else {
            return Err(Halt::face("this board has no H.1 yet", "the trail's `attest` names `H.1`'s pair as its board term and the board answers no head", "retry once the board has written its head; nothing was written"));
        };
        let frame_fault = || Halt::face("the trail's frame could not be composed", "an address of the trail did not parse", "this is this client's frame; nothing was written");
        let account = parse_address(session.account()).ok_or_else(frame_fault)?;
        let home_addr = parse_address(home).ok_or_else(frame_fault)?;
        let old_addr = parse_address(old).ok_or_else(frame_fault)?;
        let new_addr = parse_address(new).ok_or_else(frame_fault)?;
        let ty_addr = parse_address(T_SUPERSEDES).ok_or_else(frame_fault)?;
        let (from, to, ty) = ([unit_span(&old_addr)], [unit_span(&new_addr)], [unit_span(&ty_addr)]);
        let body = entry_body_assert_sup(LinkSlots { from: EntrySlot(&from), to: EntrySlot(&to), ty: EntrySlot(&ty) });
        let attest = attest_member(term, &account, DocTerm::One(&home_addr), &body, signer);
        let v = match session.op(&frames::assert_sup(home, old, new, Some(attest), Some(id)))? {
            Answer::Closed => {
                return Err(Halt::face(
                    "the session ended while writing the supersession trail",
                    "the board answered `Skepd-Session: closed`",
                    // AUTH-5.59.
                    "re-run: the trail resumes by reading its presence",
                ))
            }
            Answer::Document(v) => v,
        };
        if let Some(claim) = acked_addr(&v) {
            return Ok(claim.to_string());
        }
        let Some(r) = Rejection::of(&v) else {
            return Err(Halt::face("the trail answered a shape this client does not know", v.to_string(), "this is a fault in this client or the board"));
        };
        Err(match r.key() {
            "endpoint_not_resident" | "original_not_resident" => Halt::face(
                "an endpoint of the trail is not a resident link",
                // wire.md §Links (writes).
                format!("{}: `old` {old} or `new` {new} is no link this session may read", r.token()),
                "this is this client's frame — the old enroll link is the admitted read's and the new one the enrollment's ack; re-run, the walk resumes by reading",
            ),
            k if k.starts_with("attestation_") => Halt::face(
                "the board judged the trail's attest and refused",
                format!("{}: the frame this client composed did not verify under the set that opens the account as of the base, or the board had no head", r.token()),
                "this is this client's frame and never your act; `board_unavailable` is a reorder — retry once the head is written",
            ),
            "not_owner" => Halt::face(
                "this session does not own the trail's home",
                format!("{}: the trail is homed in the subject account's own doc 1 and ω admits the write from that account's session alone", r.token()),
                "this is this client's frame and never your act",
            ),
            _ => r.refused(&v),
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;
    use crate::board::fake::{self, Fake};

    /// A trail that stands is found, and none is said over a claim unread.
    ///
    /// The claim from the old enroll link to the new one is found among the
    /// claims from the old. A discovery that does not read whole — the claim
    /// itself no address, a later entry none, no list — the board's refusal of
    /// it, and a claim whose `to` does not read each halt: `None` is what a
    /// walk writes the trail on, and a second one is permanent. A list of no
    /// claim, a claim to another link and an absent link are none.
    #[test]
    fn a_trail_that_does_not_read_is_never_said_to_be_absent() {
        const NEW: &str = "1.0.1.0.1.0.2.9";
        const CLAIM: &str = "1.0.1.0.1.0.2.12";
        let trail = Trail { home: "1.0.1.0.1", old: "1.0.1.0.1.0.2.3", new: NEW };
        let present = |found: Value, to: Value| {
            let fake = Fake::new(move |req| match fake::frame(req)["op"].as_str() {
                Some("find_links_ftt") => fake::json(200, found.clone()),
                Some("read_link") => fake::json(200, json!({"resp": "link_value", "as_of": 9, "links": [{"at": 8, "link": to}]})),
                other => panic!("the resume read sends no {other:?}: a trail is written by the walk alone"),
            });
            (trail.present(&fake::board(&fake)), fake.log())
        };
        let addrs = |list: Value| json!({"resp": "addrs", "as_of": 9, "addrs": list});
        let to = |slot: Value| json!({"slots": [frames::unit_span(trail.old), slot, frames::unit_span(T_SUPERSEDES)]});
        let new = || to(json!([{"start": NEW, "width": "0.0.0.0.0.0.0.1"}]));
        assert_eq!(present(addrs(json!([CLAIM])), new()).0, Ok(Some(CLAIM.to_string())));
        for list in [json!([7]), json!([CLAIM, null]), json!([null, CLAIM]), json!(CLAIM), Value::Null] {
            let (answer, log) = present(addrs(list.clone()), new());
            assert_eq!(answer.expect_err("a list unread").exit_code(), 4, "{list}");
            assert_eq!(log, ["POST /op find_links_ftt"], "{list}: nothing past it");
        }
        let refused = json!({"resp": "rejected", "code": "too_many_items", "disposition": "permanent", "op": "find_links_ftt"});
        assert_eq!(present(refused, new()).0.expect_err("the board's refusal").exit_code(), 1);
        for unread in [to(json!([{"width": "0.0.0.0.0.0.0.1"}])), to(json!("1.0.1")), json!({})] {
            assert_eq!(present(addrs(json!([CLAIM])), unread.clone()).0.expect_err("a claim unread").exit_code(), 4, "{unread}");
        }
        for (list, link) in [(json!([]), new()), (json!([CLAIM]), to(json!([{"start": "1.0.1.0.1.0.2.8", "width": "0.0.0.0.0.0.0.1"}]))), (json!([CLAIM]), Value::Null)] {
            assert_eq!(present(addrs(list.clone()), link.clone()).0, Ok(None), "{list} {link}");
        }
    }

    /// A claim too heavy to read is no trail, nor is one of another type.
    ///
    /// Any account may write a link from the old enroll link: one whose value
    /// no answer carries, or one typed beneath the supersession's, or naming
    /// the new link beside another. None is the trail and none ends the read,
    /// so the trail beside it is found and, where none stands, none is said.
    /// Every other refusal of a claim's read halts, naming the claim.
    #[test]
    fn a_claim_too_heavy_to_read_or_of_another_type_is_no_trail() {
        const NEW: &str = "1.0.1.0.1.0.2.9";
        const THEIRS: &str = "1.0.2.0.1.0.2.5";
        const CLAIM: &str = "1.0.1.0.1.0.2.12";
        let trail = Trail { home: "1.0.1.0.1", old: "1.0.1.0.1.0.2.3", new: NEW };
        let value = |to: Value, ty: Value| json!({"resp": "link_value", "as_of": 9, "links": [{"at": 8, "link": {"slots": [frames::unit_span(trail.old), to, ty]}}]});
        let refused = |code: &str| json!({"resp": "rejected", "code": code, "disposition": "permanent", "op": "read_link"});
        let (new, ty) = (frames::unit_span(NEW), frames::unit_span(T_SUPERSEDES));
        let present = |claims: &[&str], theirs: Value| {
            let (found, whole) = (json!({"resp": "addrs", "as_of": 9, "addrs": claims}), value(new.clone(), ty.clone()));
            let fake = Fake::new(move |req| {
                let f = fake::frame(req);
                fake::json(200, match (f["op"].as_str(), f["links"][0].as_str()) {
                    (Some("find_links_ftt"), _) => found.clone(),
                    (Some("read_link"), Some(THEIRS)) => theirs.clone(),
                    (Some("read_link"), _) => whole.clone(),
                    other => panic!("the resume read sends no {other:?}"),
                })
            });
            trail.present(&fake::board(&fake))
        };
        let beneath = frames::unit_span(&format!("{T_SUPERSEDES}.1"));
        let and_another = json!([new[0], frames::unit_span("1.0.1.0.1.0.2.8")[0]]);
        for theirs in [refused("too_many_items"), value(new.clone(), beneath), value(new.clone(), json!([])), value(and_another, ty.clone())] {
            assert_eq!(present(&[THEIRS, CLAIM], theirs.clone()), Ok(Some(CLAIM.to_string())), "{theirs}");
            assert_eq!(present(&[THEIRS], theirs.clone()), Ok(None), "{theirs}: none stands");
        }
        for code in ["withheld", "internal"] {
            let halt = present(&[THEIRS, CLAIM], refused(code)).expect_err("every other refusal");
            assert!(matches!(&halt, Halt::Refused(r) if r.code == code) && halt.to_string().contains(THEIRS), "{code}: {halt}");
        }
    }
}
