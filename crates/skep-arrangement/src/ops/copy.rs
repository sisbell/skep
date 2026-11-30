//! COPY (ASN-0118; §5): transclusion by reference.
//!
//! Existing content is resolved from its sources and placed, allocating none.

use skep_address::Address;
use skep_content::HasContent;
use skep_kernel::{Seq, TxnError, WorldState};
use skep_namespace::{HasM3, M3State};

use super::{arrangement_moved, past_list_cap, AsOf, Vstream, MAX_PLACED_ISPANS};
use crate::chain::published_target;
use crate::error::CopyError;
use crate::ownership::{gate_write, Caller};
use crate::ispan::Ispan;
use crate::ispan_list::extend_or_push_ispan;
use crate::state::M5Rec;
use crate::vspace::{as_ordinal_vspan, VPos, VSpec};
use crate::HasM5;

impl<W> Vstream<'_, W>
where
    W: WorldState + HasM5 + HasM3 + HasContent, // reads M3 (registration) + M4 (`contains` gate) + M5
    W::Record: From<M5Rec>,                     // stages only M5Rec (no mint, no byte write)
{
    /// Transcludes existing content by reference (ASN-0118; §5).
    ///
    /// It resolves `specs` against source arrangements off the transaction's
    /// working state, splices into doc's content subspace at `at`, and records
    /// provenance for the placed ispans. Allocates no content (CP1/CP2); the
    /// resolved addresses stay valid forever by content immutability (S0), so
    /// no source lock is needed.
    ///
    /// **Sources are read as named** — no head-float (wire.md pins this
    /// seam): a spec naming a bare published document with members resolves
    /// against that document's own pre-chain arrangement, which the chain has
    /// superseded, never against the trunk head its readers answer from;
    /// `EmptySource` and the clipping are judged against that same
    /// arrangement. A caller wanting what a reader of the bare address sees
    /// names the head — [`trunk_head`](crate::trunk_head), or
    /// [`reading_surface`](crate::reading_surface) of the address — as a
    /// stager's copy names the member it stages from (PUB-2.27). Contrast
    /// [`version`](Vstream::version), which snapshots the reading surface.
    ///
    /// **Precondition.** The caller has established that the principal it
    /// writes for may read every `specs[].source` (PUB-6.23's source gate). M5
    /// knows no principal's read rights and takes no consult for COPY, so
    /// nothing here checks it: a caller that skips it transcludes a document
    /// its principal may not read into one that principal owns, and the
    /// destination's ω — the only question COPY asks of its caller — admits
    /// the write. On the wire route M10's pre-dispatch consult discharges it;
    /// a caller driving COPY directly owes its own.
    ///
    /// `specs` is borrowed: COPY reads each spec's source and span and keeps
    /// neither, so a caller that holds its spec list behind a reference is not
    /// made to clone it.
    ///
    /// # Errors
    ///
    /// Each refusal comes as `TxnError::Rejected`, in this order (which error
    /// wins). Destination first, as INSERT: `DocNotRegistered` → `NotOwner`
    /// (the ω gate on the destination only; source spans are unrestricted by
    /// ownership, transclusion of another's content being the point of the
    /// medium, and are not judged for readability here — the precondition
    /// above) → `PublishedTarget` (PUB-2.11 on the destination's document,
    /// PUB-2.15 projected; copy-into is an in-place edit and carries no
    /// deposit exemption — the sources, published or private, are never what
    /// this refuses on) → `ArrangementMoved` (`as_of` names a state of the
    /// destination older than its arrangement's last change — the stale-edit
    /// refusal, skep #442, keyed on [`AsOf`] and judged ahead of every shape
    /// check, so a stale paste never meets `OutOfBounds` for a position that
    /// was true when it was typed; the sources are not judged for it, and
    /// [`AsOf::Unchecked`] skips it) → `NotContentSubspace` → `OutOfBounds`.
    /// Then, per
    /// spec: `SourceNotRegistered` → `NotOrdinalVSpan` (the span fails
    /// [`is_ordinal_vspan`](crate::is_ordinal_vspan) — the one shape `resolve`
    /// folds on, so a span COPY rejects is exactly a span `resolve` would
    /// refuse to serve, Conflicts #7) → `SourceNotContentSubspace` (that
    /// span's subspace ≠ s_C) → `EmptySource` (ASN-0118 enabled(COPY)) →
    /// per-ispan `DanglingSource` (`M4::contains` on the ispan start — S3★, Open
    /// decision #5 default) → `TooManyIspans` ([`MAX_PLACED_ISPANS`], measured
    /// after each ispan is accumulated; the resolution is pulled lazily, so
    /// an over-budget spec stops the source walk at the cap rather than
    /// being resolved in full and measured afterwards); then
    /// `EmptyResult` when nothing survives clipping; and last `ListTooLong`,
    /// the list cap: the placement would leave the destination's content
    /// list longer than [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS),
    /// read off the transaction's working state once the placement is
    /// staged — the refusal ends the transaction, which discards the
    /// record, so nothing is written.
    ///
    /// **What a spec costs** under M2's applier lock is a descent of its
    /// source's ispan-list to the span's first position — a node a level of
    /// the list's tree and the ispans of one leaf, whatever the source holds
    /// — and then the ispans it yields, each accumulated and counted against
    /// [`MAX_PLACED_ISPANS`] as it is pulled. A spec aimed past its source's
    /// end reads no ispan. So the placement budget and the request's own spec
    /// count bound the whole of the resolving: no charge is taken for a walk
    /// to the span.
    /// Cross-origin ispans never coalesce (the placement accumulator's
    /// I-adjacency guard), preserving the origin multiset (CP11). The kernel's
    /// own failures — `OverBudget`, `Unencodable`, `Durability`, `Poisoned` —
    /// come back as `transact` returns them.
    ///
    /// **Which spec speaks**, when more than one is defective: the specs are
    /// examined in the order given and the first spec to fail any of its
    /// guards decides, with the per-spec order above applying within that
    /// spec. So a mis-shaped span in an earlier spec outranks an unregistered
    /// source in a later one — the list is walked, not the guards.
    ///
    /// The two guards whose subject is not the request's shape but an
    /// invariant, stated so that widening what they gate obliges widening
    /// them:
    ///
    /// * `SourceNotContentSubspace` keeps link addresses out of content
    ///   V-positions. It is not a formality: `resolve` serves whichever
    ///   ispan-list the span's subspace numeral selects, so a link-subspace span
    ///   resolves against the source's link ispans, and placing those here would
    ///   bind link addresses at content positions — links seated under an
    ///   origin that is not this document, which CL-OWN forbids and no read
    ///   downstream would report.
    /// * `DanglingSource` is S3★ on the content side, and it is checked on ispan
    ///   starts alone. Sound for the interior by induction over the ways an
    ///   address enters a content arrangement, each of which either admits a
    ///   present address or inherits one: an ispan this gate admits was arranged
    ///   in its source, whose interior is present by the same induction;
    ///   INSERT and the shot's re-insert write every address they place, in
    ///   the composite that places it (`allocate_for_placement` and
    ///   `allocate_stretch_for_placement`, J0's two steps); the shot's
    ///   by-reference ispans are probed at every address before placement (they
    ///   were not resolved from any arrangement), and so are REINSTATE's ispans,
    ///   client-named like them (`ops/reinstate.rs`); the shot's carried tail
    ///   is read off the base's own arrangement, already inside the
    ///   induction; VERSION shares an arrangement already inside it. Outside
    ///   the induction is a record staged past the ops or decoded from a
    ///   corrupt store — [`M5Rec`]'s seals and
    ///   [`M5State::apply_m5`](crate::M5State::apply_m5)'s input class say
    ///   how, and that is M2's integrity, not this gate's. A new way in joins
    ///   this list, or this gate is re-examined.
    pub fn copy(
        &self,
        caller: Caller,
        doc: &Address,
        at: VPos,
        specs: &[VSpec],
        as_of: AsOf,
    ) -> Result<Seq, TxnError<CopyError>> {
        let key = M3State::content_lock_key(doc);
        self.kernel
            .transact(&[key], |stg| {
                let world = stg.working();
                gate_write(
                    world.m3(),
                    caller,
                    doc,
                    CopyError::DocNotRegistered,
                    CopyError::NotOwner,
                )?;
                // PUB-6.36 slot 5: the in-place advance refusal on the
                // destination (PUB-2.11).
                if published_target(world.m3(), doc) {
                    return Err(CopyError::PublishedTarget);
                }
                // The stale-edit refusal (skep #442) on the destination,
                // ahead of every shape check.
                if let Some((as_of, current)) = arrangement_moved(world.m5(), doc, as_of) {
                    return Err(CopyError::ArrangementMoved { as_of, current });
                }
                if !at.is_content() {
                    return Err(CopyError::NotContentSubspace);
                }
                if !world.m5().admits_content_boundary(doc, &at.ordinal) {
                    return Err(CopyError::OutOfBounds);
                }
                let mut ispans: Vec<Ispan> = Vec::new();
                for spec in specs {
                    if !world.m3().is_registered_document(&spec.source) {
                        return Err(CopyError::SourceNotRegistered);
                    }
                    let span = &spec.span;
                    let Some(vspan) = as_ordinal_vspan(span) else {
                        return Err(CopyError::NotOrdinalVSpan);
                    };
                    if !vspan.is_content() {
                        return Err(CopyError::SourceNotContentSubspace);
                    }
                    if world.m5().content_is_empty(&spec.source) {
                        return Err(CopyError::EmptySource);
                    }
                    // Resolved before staging ⇒ a self-copy sees the pre-edit
                    // arrangement. Resolved lazily, so what one spec makes
                    // this closure hold live is the accumulator (capped
                    // below) and not the source's whole ispan-list, whose size
                    // the request does not choose.
                    for ispan in world.m5().iter_resolve(&spec.source, span) {
                        if !world.content().contains(ispan.i_start().tumbler()) {
                            return Err(CopyError::DanglingSource);
                        }
                        extend_or_push_ispan(&mut ispans, ispan);
                        // Measured where the ispan is produced, not after the
                        // whole spec list has been folded: the accumulator is
                        // what a request's spec count multiplies, and a
                        // refusal that arrives at the end has already been
                        // paid for. With the resolution pulled lazily, this
                        // return also ends the source walk, so an over-budget
                        // spec is not resolved past the cap.
                        if ispans.len() > MAX_PLACED_ISPANS {
                            return Err(CopyError::TooManyIspans);
                        }
                    }
                }
                // Every `Ispan` has `width ≥ 1` by standing invariant, so a
                // nonempty accumulator places at least one position: the net
                // placement is empty exactly when nothing survived clipping.
                if ispans.is_empty() {
                    return Err(CopyError::EmptyResult);
                }
                stg.push(
                    M5Rec::ContentPlace {
                        doc: doc.clone(),
                        at: at.ordinal,
                        ispans,
                    }
                    .into(),
                );
                // The list cap, on the list the placement leaves.
                if let Some(ispans) = past_list_cap(stg.working().m5(), doc) {
                    return Err(CopyError::ListTooLong { doc: doc.clone(), ispans });
                }
                Ok(())
            })
            .map(|((), seq)| seq)
    }
}

#[cfg(test)]
mod tests;
