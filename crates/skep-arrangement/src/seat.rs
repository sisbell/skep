//! Link seating (§C/§8).
//!
//! It holds the pure step composed into M7's MAKELINK, and, under the
//! `test-hooks` feature, its contract-required standalone transact-wrapped
//! twin.

use skep_address::{document_of, link_subspace, Address};
#[cfg(feature = "test-hooks")]
use skep_kernel::{Kernel, Seq, TxnError, WorldState};
#[cfg(feature = "test-hooks")]
use skep_namespace::M3State;

use crate::error::SeatError;
use crate::ispan::Ispan;
use crate::ispan_list::past_cap;
use crate::state::{M5Rec, M5State};
#[cfg(feature = "test-hooks")]
use crate::HasM5;

/// Returns the record that appends the already-allocated home link `link`.
///
/// The record's fold seats `link` at `doc`'s next link V-position (§8;
/// ASN-0047 CL-OWN/CL-UNIQ/J-LV). Semantics-blind about link values: whether
/// `link ∈ dom(L)` is M7's, and M5 never reads M7 (no back-edge). Its shape
/// is M5's, because the [`LinkSeat`](M5Rec::LinkSeat) fold seats this very
/// address as an [`Ispan`] start — so this is where the ispan
/// invariant is established for the link path, by the first of the door's
/// checks, which the errors section below lists in order.
///
/// **Precondition.** Three clauses, none of which this step can check.
///
/// * `m5` must be the working state of the transaction that stages the
///   returned record — `stg.working().m5()` — and
/// * that transaction must hold `M3State::link_lock_key(doc)`. `CL-UNIQ` is
///   decided against the state this reads, so a caller that decides it
///   against some other state has not decided it: read off an M2 snapshot and
///   stage afterwards, and a link already seated between the two is seated a
///   second time at `n_L(d) + 1`, which no read reports and no operation
///   undoes.
/// * The caller owes the ownership gate. This step applies none: it does not
///   ask whether `doc` is a registered document, nor whether the writing
///   caller is its effective owner, and a record it returns writes a link
///   V-position into `doc` regardless. Before composing it, establish both,
///   in the order the ownership gate fixes —
///   `M3State::is_registered_document(doc)`, then
///   [`Caller::is_owner`](crate::Caller::is_owner) — so an unregistered `doc`
///   never yields an ownership verdict (M7's `home_gate` keeps that order).
///   CL-OWN narrows what a defective caller can reach, `doc` having to be
///   `origin(link)`, but a link address in any document's link subspace is a
///   tumbler anyone can spell.
///
/// `seat_link`, the `test-hooks` twin below, discharges the first two and not
/// the third. M7's MAKELINK discharges all three: it runs its own ownership
/// gate — registration, then ω — on `home` before composing this step, in
/// the same transaction and under the same key it holds for its K.λ mint.
///
/// M7 lifts the returned delta via `.into()` and stages it inside MAKELINK's
/// K.λ + K.μ⁺_L transaction. The fold appends at `n_L(d) + 1` and records no
/// provenance (J-LV).
///
/// # Errors
///
/// The door checks, in order:
///
/// * `NotLinkAddress` — `link` is a full element position
///   `doc·0·s_L·ordinal`: the element-field shape the placed ispan requires,
///   and the link subspace for where it belongs. Element level alone would
///   not do — a subspace base `doc·0·s_L` is element-level, and its
///   `subspace()` answers `s_L`, so it would pass a bare subspace test, and
///   the step would return a record meant to seat it as a "width-1" ispan
///   whose I-extent covers every link address of the document. The
///   `LinkSeat` fold's own door refuses that start, so the seat would be
///   reported and never made.
/// * `NotHomeLink` — CL-OWN, `origin(link) = doc` via M1's `document_of`.
///   Shape first is what makes this question meaningful: `document_of` is
///   reflexive on a Document address, so a document seated in itself would
///   otherwise pass CL-OWN, and the step would return a record meant to seat
///   it as a width-1 ispan whose I-extent covers the document's entire subtree
///   — an ispan after which CL-UNIQ would report every later link of that
///   document as already seated. The `LinkSeat` fold's own door refuses that
///   start, so the seat would be reported and never made.
/// * `AlreadySeated` — CL-UNIQ, which the arrangement answers for itself (a
///   link interior to a coalesced link ispan counts as seated).
/// * `ListTooLong` — the list cap: the seat would leave `doc`'s link list
///   longer than [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS). The count is
///   the seat's own arithmetic, taken ahead of the record: the list's ispan
///   count as it stands, and one more where the link does not continue the
///   list's last ispan. Links minted in a home one after another and each
///   seated stand as one ispan; an ispan ends where a link that is not seated —
///   a retraction, a supersession claim, an emitted tuple, each minted in
///   the home's link subspace and placed in no arrangement — was minted
///   between two that are. So the cap is met only by a home whose seated
///   links such mints have parted that many times, and it then takes no
///   further seat that would open an ispan.
///
/// The shape check refuses nothing M3's `mint_link` produces.
pub fn stage_seat_link(m5: &M5State, doc: &Address, link: &Address) -> Result<M5Rec, SeatError> {
    if !Ispan::admits_start(link) || link.subspace() != Some(&link_subspace()) {
        return Err(SeatError::NotLinkAddress);
    }
    if document_of(link).as_ref() != Some(doc) {
        return Err(SeatError::NotHomeLink);
    }
    if m5.seats_link(doc, link) {
        return Err(SeatError::AlreadySeated);
    }
    // The list cap, on the seat's own arithmetic: the fold appends the
    // link after the list's last ispan, joining it where the two are
    // I-adjacent and standing as an ispan of its own where they are not.
    if let Some(ispans) = past_cap(m5.link_list(doc).ispan_count_appending(&m5.origins, link)) {
        return Err(SeatError::ListTooLong { doc: doc.clone(), ispans });
    }
    Ok(M5Rec::LinkSeat {
        doc: doc.clone(),
        link: link.clone(),
    })
}

/// Seats `link` in `doc` in a transaction of its own: the standalone op.
///
/// It is the Engine-Composition-Contract-required transact-wrapped twin of
/// the pure [`stage_seat_link`] (the contract demands both forms for any
/// primitive that appears as a step in another store's composite, and
/// `stage_seat_link` is exactly that step for M7's MAKELINK). Returns the
/// seated link address and the commit `Seq`.
///
/// **Isolation and test use only**, for two reasons. It applies no ownership
/// gate — it takes no [`Caller`](crate::Caller), asks nothing of `doc`'s
/// registration, and so commits a link V-position into whatever document the
/// link's origin names; and committing a seat *alone* records that position
/// with no link allocation in the same composite. Production seats a home
/// link through MAKELINK, which gates the write on `doc`'s registration and
/// effective owner and then composes `stage_seat_link` into its transaction
/// under M3's `link_lock_key(doc)` — the same key held here.
///
/// So it is compiled only under the `test-hooks` feature (default off), which
/// this crate's suites and skep-retrieval's turn on through their
/// dev-dependencies: a build that compiles no test holds none of it, and a
/// production path that reached for it would not compile.
///
/// # Errors
///
/// `TxnError::Rejected` carrying [`stage_seat_link`]'s refusal, in its
/// order: `NotLinkAddress`, `NotHomeLink`, `AlreadySeated`, `ListTooLong`.
/// The kernel's own failures — `OverBudget`, `Unencodable`, `Durability`,
/// `Poisoned` — come back as `transact` returns them.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub fn seat_link<W>(
    kernel: &Kernel<W>,
    doc: &Address,
    link: &Address,
) -> Result<(Address, Seq), TxnError<SeatError>>
where
    W: WorldState + HasM5,
    W::Record: From<M5Rec>,
{
    kernel.transact(&[M3State::link_lock_key(doc)], |stg| {
        let rec = stage_seat_link(stg.working().m5(), doc, link)?;
        stg.push(rec.into());
        Ok(link.clone())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{a, ca, doc1, doc2, la, n};

    #[test]
    fn stage_rejects_a_non_link_address_before_it_asks_whose_home_it_is() {
        // §8: the seated address becomes an Ispan start, so its shape is
        // checked first — and the inputs that make the order matter are the
        // ones whose origin is the document, three of those below.
        let s = M5State::genesis();
        // A document address: `document_of` is reflexive on it, so it passes
        // CL-OWN. Seated, it would be a width-1 run whose I-extent runs from
        // doc1 to doc1's successor — covering every address of the document
        // — and CL-UNIQ, which is I-extent membership, would then report
        // every later link of doc1 as already seated, for good.
        assert!(matches!(
            stage_seat_link(&s, &doc1(), &doc1()),
            Err(SeatError::NotLinkAddress)
        ));
        // A content element of the same document: also origin doc1, and
        // seating it would put a content address at a link V-position.
        assert!(matches!(
            stage_seat_link(&s, &doc1(), &ca(5)),
            Err(SeatError::NotLinkAddress)
        ));
        // An account address has no element field at all.
        assert!(matches!(
            stage_seat_link(&s, &doc1(), &a(&[1, 0, 1])),
            Err(SeatError::NotLinkAddress)
        ));
        // doc1's link subspace base — the case a bare subspace test admits.
        // It is element-level and its `subspace()` is s_L, so CL-OWN and a
        // subspace comparison both pass it; what it is not is a position.
        // Seated, its last component would be the subspace id, so the ispan's
        // ordinal arithmetic would advance s_L → s_L + 1 (M1's TA7a) and its
        // I-extent would run from doc1's link base to the next subspace,
        // covering every link address doc1 can ever hold — after which
        // CL-UNIQ, which is I-extent membership, refuses all of them.
        let link_base = a(&[1, 0, 1, 0, 1, 0, 2]);
        assert_eq!(link_base.subspace(), Some(&skep_address::link_subspace()));
        assert!(matches!(
            stage_seat_link(&s, &doc1(), &link_base),
            Err(SeatError::NotLinkAddress)
        ));
        // The shape check refuses nothing M3's `mint_link` produces: a link
        // element of another document passes it and is refused for the
        // reason it should be.
        assert!(matches!(
            stage_seat_link(&s, &doc1(), &a(&[1, 0, 1, 0, 64, 0, 2, 1])),
            Err(SeatError::NotHomeLink)
        ));
    }

    #[test]
    fn stage_rejects_a_foreign_home_and_a_reseat_and_admits_a_fresh_home_link() {
        // CL-OWN: origin(link) must be doc; CL-UNIQ: not already seated —
        // including a link interior to a coalesced link ispan.
        let s = M5State::genesis();
        assert!(matches!(
            stage_seat_link(&s, &doc2(), &la(1)),
            Err(SeatError::NotHomeLink)
        ));
        let rec = match stage_seat_link(&s, &doc1(), &la(1)) {
            Ok(rec) => rec,
            Err(e) => panic!("fresh home link must be admitted, got {e:?}"),
        };
        assert!(matches!(&rec, M5Rec::LinkSeat { .. }));
        let s = s.apply_m5(Seq(1), &rec);
        let second = match stage_seat_link(&s, &doc1(), &la(2)) {
            Ok(rec) => rec,
            Err(e) => panic!("second seat must be admitted, got {e:?}"),
        };
        let s = s.apply_m5(Seq(1), &second);
        // la(1) and la(2) coalesced into one width-2 ispan; both re-seats are
        // caught by I-extent membership.
        assert_eq!(s.link_count(&doc1()), n(2));
        assert!(matches!(
            stage_seat_link(&s, &doc1(), &la(1)),
            Err(SeatError::AlreadySeated)
        ));
        assert!(matches!(
            stage_seat_link(&s, &doc1(), &la(2)),
            Err(SeatError::AlreadySeated)
        ));
        // The pure step commits nothing: a fresh genesis, the value the first
        // receiver held, seats no link of doc1.
        assert_eq!(M5State::genesis().link_count(&doc1()), n(0));
    }
}
