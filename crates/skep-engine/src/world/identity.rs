//! The identity slice's seat in the World (AUTH-2.79–2.82).
//!
//! It holds the fold hook `World::apply` runs after every link deposit and
//! the fold's seam — [`Values`], [`FoldCtx`], [`HasIdentity`] — implemented
//! over the assembled world, so `skep-identity`'s pure fold reads every fact
//! it needs off one `World` and the engine implements the record read zero
//! times. The slice's bytes are read where every slice's are, at the World's
//! own door (`slice`), and nothing here reads a body.
//!
//! The fold's decisions are the fold's (`skep-identity`'s `IdentityState`,
//! AUTH-2.56–2.78); what this module decides is *when* the fold runs and over
//! *which* facts: at the deposit's own commit, over the world the deposit has
//! just entered (AUTH-2.66's "evaluated at the deposit's commit"), live and on
//! every replay alike — which is what makes the table a checkpoint carries
//! the table the live fold answered, and why no rebuild of it from the
//! deposit set exists anywhere: the verdicts depend on the commit order, and
//! the journal is the one record of that order.

use skep_address::{document_of, validate, Address, Span, Tumbler};
use skep_identity::{FoldCtx, HasIdentity, IdentityState, LinkDeposit, Owner, Values};
use skep_links::LinkRec;
use skep_namespace::BOOTSTRAP_PRINCIPAL;

use super::World;
use crate::types::IDENTITY_TYPES;

/// Steps the identity slice of `w` by the link deposit `rec` (AUTH-2.80).
///
/// `w` is the world the deposit has just entered; where the deposit is no
/// credential, `w` comes back un-folded. Two fast exits, both inside
/// `kind_of` (AUTH-2.22): a type slot that is not exactly one span, decided
/// in at most two steps of the slot's walk with no allocation, and a span
/// `Equal` to none of the three precomputed credential spans, at most three
/// comparisons, each deriving both spans' endpoints (`classify_spans`) —
/// which is nearly every link deposit. Slots are materialized only for a
/// recognized kind.
///
/// **The deposit's address is read once.** It is lifted through `validate`
/// then `document_of` (AUTH-2.82), both unreachable to fail for a minted link
/// address — T4-valid and element-level by construction.
///
/// The verdict is dropped: the daemon's precheck classified this deposit
/// before it committed (the fold's `classify`, AUTH-2.57), and the fold reads
/// every deposit that reached the journal — honored or inert — as the audit
/// view it is (AUTH-2.78): an inert deposit leaves the slice as it was.
///
/// # Panics
///
/// Panics in a debug build at a defect of its own, unreachable by
/// construction: a deposit's address that fails that lift. A debug build
/// says so at its `debug_assert!` rather than dropping the deposit silently;
/// a release build returns the un-folded world there, never a panic (M2
/// requires `apply` total), and says nothing.
///
/// A debug build also panics inside `IdentityState::step`, at its assertion
/// that no value an enrollment's or a retirement's `from` covers is empty.
/// That one is reachable: this world's [`Values`] answers whatever value it
/// holds, and only the wire codec keeps a zero-byte value out (its impl's
/// card below says so).
pub(super) fn fold(w: World, rec: &LinkRec) -> World {
    // M7's record enum is `#[non_exhaustive]` from here: a variant it has not
    // written yet deposits nothing the fold reads.
    let (addr, value) = match rec {
        LinkRec::Deposit { addr, value, .. } => (addr, value),
        _ => return w,
    };
    if IDENTITY_TYPES.kind_of(value.type_slot().spans()).is_none() {
        return w;
    }
    let home = match validate(addr.clone()).ok().and_then(|a| document_of(&a)) {
        Some(home) => home,
        None => {
            debug_assert!(false, "a minted link address validates and has a document (AUTH-2.82)");
            return w;
        }
    };
    let from: Vec<Span> = value.from_slot().spans().cloned().collect();
    let to: Vec<Span> = value.to_slot().spans().cloned().collect();
    let ty: Vec<Span> = value.type_slot().spans().cloned().collect();
    let dep = LinkDeposit { home: &home, from: &from, to: &to, ty: &ty };
    let (next, _verdict) = w.identity.step(&IDENTITY_TYPES, &w, &dep);
    World { identity: next, ..w }
}

/// The slice, read off the world (AUTH-2.60).
///
/// The world is the host that seats it, in AUTH-2.79's cast, and every world
/// holds it: the field is the table itself, which genesis builds and a
/// checkpoint body carries or is refused for want of.
impl HasIdentity for World {
    fn identity(&self) -> &IdentityState {
        &self.identity
    }
}

/// The whole world side of the payload read (AUTH-2.29).
///
/// It is the only line of that read that is engine-specific: one M4 lookup at
/// one I-address, keyed by the walk's own `Tumbler` as M4 keys it, as of this
/// world — which, at the fold hook, is the deposit's own commit (I-bytes are
/// immutable, so the bytes at a covered address never move; coverage advances
/// with the home's mint frontier, which is why the read is this world's and
/// not the head's). The endset-order concatenation, the per-span checks, the
/// reach walk and the byte cap are `skep-identity`'s `record_bytes`,
/// implemented once there. AUTH-1.22's "at least one byte" is the daemon's
/// wire codec's, which cannot express a zero-byte atom, upstream of M5's
/// write gate, which refuses an empty value list and not a zero-byte value.
impl Values for World {
    fn value_at(&self, at: &Tumbler) -> Option<&[u8]> {
        // A borrowed piece either way: a value's bytes, or the one byte at a
        // position inside a stretch — one O(log n) read per position, whichever
        // the piece.
        self.content.value_at(at).map(|piece| piece.as_bytes())
    }
}

/// The fold's four facts, every one answered off this world (AUTH-2.31).
///
/// Each is AUTH-2.66's commit-time reading: ω from M3, unprojected, with
/// the bootstrap comparison made here where the principal ids live
/// (AUTH-2.32, AUTH-2.108); account-hood from M3's registry (AUTH-2.33); and
/// publication from the engine's exception set — `doc ∉ exception_set` and
/// nothing else (AUTH-2.34; PUB-7.5, PUB-kickoff D1: one publication
/// definition), the document's birth state and so constant over every
/// record's life. The daemon's publish-class gate reads the same set after
/// PUB-2.15's version-member projection; the fold reads the member's own bit,
/// and the one cell where the two differ (a private member under a published
/// document, PUB-2.7) both refuse, by different tokens.
impl FoldCtx for World {
    fn owner_of(&self, a: &Address) -> Option<Owner> {
        let prefix = self.namespace.effective_owner_prefix(a)?.clone();
        Some(Owner { prefix, is_bootstrap: self.namespace.is_effective_owner(BOOTSTRAP_PRINCIPAL, a) })
    }

    fn is_account(&self, a: &Address) -> bool {
        self.namespace.is_registered_account(a)
    }

    fn is_published(&self, doc: &Address) -> bool {
        self.published(doc)
    }
}

#[cfg(test)]
mod tests;
