//! REINSTATE (the replacement act's record): the write by identity.
//!
//! Ispans of permanent content I-addresses are placed into a draft at a
//! position, allocating none; `retrieve_i`'s twin as COPY is `retrieve_v`'s.

use skep_address::Address;
use skep_content::HasContent;
use skep_kernel::{Seq, Staging, TxnError, WorldState};
use skep_namespace::{HasM3, M3State};

use super::{arrangement_moved, past_list_cap, AsOf, Vstream, MAX_PLACED_ISPANS};
use crate::chain::{published_target, trunk_of};
use crate::error::ReinstateError;
use crate::ownership::{gate_write, Caller};
use crate::ispan::Ispan;
use crate::ispan_list::extend_or_push_ispan;
use crate::shot::{ispan_origin_document, ShotIspan};
use crate::state::M5Rec;
use crate::vspace::VPos;
use crate::HasM5;

impl<W> Vstream<'_, W>
where
    W: WorldState + HasM5 + HasM3 + HasContent, // reads M3 (registration) + M4 (the existence probe) + M5
    W::Record: From<M5Rec>,                     // stages only M5Rec (no mint, no byte write)
{
    /// Places client-named content ispans into `doc` at `at`, by identity.
    ///
    /// REINSTATE (the replacement act's record §2 P3) places `ispans` — content
    /// ispans the client names, each beside the document it states minted it,
    /// the form the publish shot's ispans take ([`ShotIspan`]) — into `doc`'s
    /// content subspace at `at`: the addresses are placed as given, whether or
    /// not any arrangement holds them now, so an ispan a DELETE un-arranged comes
    /// back at its own addresses and every link whose recorded endset covers
    /// them returns with it (the links store records I-spans, M7's
    /// `slot_endset`; its region reads stab by I-overlap). Allocates no
    /// content (CP1/CP2, as COPY); records provenance for the placed ispans
    /// (J1★). The one thing COPY cannot do: COPY reaches arranged V-spans
    /// alone, and a removed span has no V-position to name, so an editor's
    /// undo through COPY re-inserts the words as new bytes and every link on
    /// the old ones stays behind.
    ///
    /// **The reach is wide** (the record's Q2): an ispan's origin may be any
    /// registered document, as a shot's by-reference ispan may window one.
    ///
    /// **Precondition.** The caller has established that the principal it
    /// writes for may read every distinct `ispans[].origin` (PUB-6.23's source
    /// gate), the destination's own I-space excepted, as the shot's gate
    /// excepts it. M5 knows no principal's read rights and takes no consult
    /// for REINSTATE, exactly as it takes none for COPY: a caller that skips
    /// it re-places, into a document its principal owns, bytes that principal
    /// may not read. On the wire route M10's pre-dispatch consult discharges
    /// it (its `Op::source_arguments` names the distinct origins in ispan
    /// order); a caller driving REINSTATE directly owes its own.
    ///
    /// **Duplicates are admitted** (the record's edge 1 under the wide reach):
    /// an ispan already arranged elsewhere in `doc` is placed again, as a
    /// self-COPY places a duplicate — the arrangement keeps the multiplicity
    /// (S5), and no `arranges_any` test gates it.
    ///
    /// `ispans` is borrowed: each ispan is cloned into the placement, and the
    /// client's list is kept whole for a caller that reports it.
    ///
    /// **Cost, and who owns it.** The probe covers every address of every
    /// ispan, ispan by ispan — one predecessor lookup per ispan, then a step per
    /// stored piece, at most `Σ width` of the request, an ispan named twice
    /// walked twice — under M2's applier lock. The wire caps the ispan count
    /// (`MAX_WIRE_LIST`) and not an ispan's width, as it caps a shot's; a route
    /// that carries this op owes that number, as the shot's does.
    ///
    /// **Locks.** `content_lock_key(doc)` alone, as COPY. No origin is locked
    /// — the placed addresses stay valid forever by content immutability (S0)
    /// — and the chain's head key is not taken: REINSTATE reads no origin's
    /// arrangement, and of its own only the content count its bounds check
    /// asks, so it never asks where a head is.
    ///
    /// **The body is [`stage_reinstate_at`]**, the closure this method opens
    /// its transaction for: a caller composing the placement with other
    /// stagings under one transaction calls it over a staging of its own,
    /// under the union of the keys.
    ///
    /// # Errors
    ///
    /// Each refusal comes as `TxnError::Rejected`, in this order (which error
    /// wins). Destination first, as COPY: `DocNotRegistered` → `NotOwner` (the
    /// ω gate on the destination only) → `PublishedTarget` (PUB-2.11 on the
    /// destination's document, PUB-2.15 projected; a re-placement is an
    /// in-place edit and carries no deposit exemption) → `ArrangementMoved`
    /// (`as_of` names a state of the destination older than its
    /// arrangement's last change — the stale-edit refusal, skep #442, keyed
    /// on [`AsOf`] and judged ahead of every shape check, so a stale undo
    /// never meets `OutOfBounds` for a position that was true when it was
    /// typed; the origins are not judged for it, and [`AsOf::Unchecked`]
    /// skips it) → `NotContentSubspace`
    /// → `OutOfBounds`. Then, per ispan, in the order given, the first defective
    /// ispan deciding (COPY's "which spec speaks" rule): `BadIspan` (the start is
    /// no content element, or the stated `origin` does not project to the
    /// document the start settles — `ispan_origin_document`, the shot's own
    /// arithmetic) → `SourceNotRegistered` (that origin document is
    /// unregistered) → `DanglingSource` (an address the ispan names holds no
    /// value — every address of the ispan is probed through the content store's
    /// run read, `pieces` and then `covered`, not its start alone, since a
    /// client-named ispan was resolved from no arrangement and S3★'s induction
    /// does not cover its interior; the shot's rule for a by-reference ispan) →
    /// `TooManyIspans` ([`MAX_PLACED_ISPANS`], measured as each ispan is
    /// accumulated, so an over-budget list stops at the cap); then
    /// `EmptyResult` when `ispans` is empty — an `Ispan` has width ≥ 1 by standing
    /// invariant, so an empty placement is exactly an empty list; and last
    /// `ListTooLong`, the list cap: the placement would leave the
    /// destination's content list longer than
    /// [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS), read off the
    /// transaction's working state once the placement is staged — the
    /// refusal ends the transaction, which discards the record, so nothing
    /// is written. Cross-origin
    /// ispans never coalesce (the accumulator's I-adjacency guard), preserving
    /// the origin multiset (CP11). The kernel's own failures — `OverBudget`,
    /// `Unencodable`, `Durability`, `Poisoned` — come back as `transact`
    /// returns them.
    pub fn reinstate(
        &self,
        caller: Caller,
        doc: &Address,
        at: VPos,
        ispans: &[ShotIspan],
        as_of: AsOf,
    ) -> Result<Seq, TxnError<ReinstateError>> {
        let key = M3State::content_lock_key(doc);
        self.kernel
            .transact(&[key], |stg| stage_reinstate_at(stg, caller, doc, at, ispans, as_of))
            .map(|((), seq)| seq)
    }
}

/// Stages `reinstate`'s body into the caller's transaction.
///
/// It is [`Vstream::reinstate`]'s closure as a function over a caller-opened
/// [`Staging`]: it places `ispans` into `doc`'s content subspace at `at` by
/// identity — every check in the order `reinstate` states, every refusal,
/// and the one [`M5Rec::ContentPlace`] it pushes, `reinstate`'s own. Offered
/// so a caller can compose the placement with other stagings under ONE
/// transaction, which the public ops cannot, each opening a transaction of
/// its own and the kernel refusing a nested one. With
/// [`stage_delete_at`](crate::stage_delete_at) it is the pair the link-sets
/// design re-windows a draft at a kept place by — "a `reinstate` of the
/// fresh ispan at the ispan's place and a `delete` of the draft-native ispan,
/// staged in the same commit and applied in turn so positions stay true"
/// (§5.7) — which the publication stages for every kept place of a draft as
/// one record ([`stage_substitute`](crate::stage_substitute)), leaving the
/// draft as the pair leaves it.
///
/// It reads the transaction's working world, `stg.working()`: the registry
/// for the gate, the publication bit and each origin's registration; the
/// content slice for the existence probe, so an ispan minted earlier in the
/// SAME staging is covered; and the arrangement as the records staged so far
/// left it, so the boundary it admits is the one an earlier staging's
/// placement moved to. It opens no transaction and takes no lock: the
/// kernel's lock keys are the caller's, `reinstate`'s own being
/// `content_lock_key(doc)` alone — a caller composing several stagings under
/// one transaction supplies the union of their keys. `reinstate`'s
/// precondition on the origins' readability is the caller's here as there.
///
/// `as_of` is the state the placement was typed against, checked as
/// `reinstate` checks it. A caller staging the placement behind a check of
/// its own passes [`AsOf::Unchecked`], and is never refused for a position
/// the stagings before it moved.
///
/// # Errors
///
/// `reinstate`'s refusals, in the order it states — `DocNotRegistered`
/// through `ListTooLong` — as the bare `ReinstateError` the caller's
/// transaction answers as `TxnError::Rejected`; an `Err` commits nothing of
/// that transaction, the records this staged and every other staging's alike.
/// Every refusal but the last is answered with no record staged.
/// `ListTooLong` is answered with the placement staged, its count being the
/// working state's, so the caller's transaction ends on it and may not go on
/// to commit.
pub fn stage_reinstate_at<W>(
    stg: &mut Staging<W>,
    caller: Caller,
    doc: &Address,
    at: VPos,
    ispans: &[ShotIspan],
    as_of: AsOf,
) -> Result<(), ReinstateError>
where
    W: WorldState + HasM5 + HasM3 + HasContent,
    W::Record: From<M5Rec>,
{
    let world = stg.working();
    gate_write(
        world.m3(),
        caller,
        doc,
        ReinstateError::DocNotRegistered,
        ReinstateError::NotOwner,
    )?;
    // PUB-6.36 slot 5: the in-place advance refusal on the
    // destination (PUB-2.11) — the edition is append-only, and
    // a re-placement is an edit in place.
    if published_target(world.m3(), doc) {
        return Err(ReinstateError::PublishedTarget);
    }
    // The stale-edit refusal (skep #442) on the destination, ahead of
    // every shape check.
    if let Some((as_of, current)) = arrangement_moved(world.m5(), doc, as_of) {
        return Err(ReinstateError::ArrangementMoved { as_of, current });
    }
    if !at.is_content() {
        return Err(ReinstateError::NotContentSubspace);
    }
    if !world.m5().admits_content_boundary(doc, &at.ordinal) {
        return Err(ReinstateError::OutOfBounds);
    }
    let (m3, content) = (world.m3(), world.content());
    let mut placement: Vec<Ispan> = Vec::new();
    for ShotIspan { origin, ispan } in ispans {
        // The shape, settled from the ispan's own start and
        // checked against the client's statement (the shot's
        // `BadIspan`): address arithmetic, disclosing nothing.
        let origin_doc = ispan_origin_document(ispan).ok_or(ReinstateError::BadIspan)?;
        if origin_doc != trunk_of(origin) {
            return Err(ReinstateError::BadIspan);
        }
        if !m3.is_registered_document(&origin_doc) {
            return Err(ReinstateError::SourceNotRegistered);
        }
        // Existence (S3★) at every address: the ispan is the
        // client's I-extent and no arrangement's, so nothing
        // vouches for its interior but the probe itself — M4's run
        // read, which walks the extent piece by piece and says
        // whether every address of it is covered.
        if !content.pieces(ispan.i_start().tumbler(), ispan.width()).covered() {
            return Err(ReinstateError::DanglingSource);
        }
        extend_or_push_ispan(&mut placement, ispan.clone());
        // Measured where the ispan is accumulated, as COPY's and
        // the shot's placements are, so an over-budget list is
        // refused at the cap and never built past it.
        if placement.len() > MAX_PLACED_ISPANS {
            return Err(ReinstateError::TooManyIspans);
        }
    }
    if placement.is_empty() {
        return Err(ReinstateError::EmptyResult);
    }
    stg.push(M5Rec::ContentPlace { doc: doc.clone(), at: at.ordinal, ispans: placement }.into());
    // The list cap, on the list the placement leaves.
    if let Some(ispans) = past_list_cap(stg.working().m5(), doc) {
        return Err(ReinstateError::ListTooLong { doc: doc.clone(), ispans });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
