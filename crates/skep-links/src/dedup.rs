//! The idempotence identity (§3) and the lock section it encodes.
//!
//! [`DedupKey`] knows what dedup class a link value lands in and how that
//! class serializes into M2's opaque `LockKey`.

use skep_kernel::{LockKey, Space};

use crate::class::{classify, coverage_class, Classified, CoverageClass};
use crate::endset::{Endset, Link};

/// The idempotence identity `I0 = (cov(F), cov(G))` within a type class.
///
/// It is ASN-0128's I0/I1 key: the dedup hint key, the in-txn check's lookup
/// and, serialized, the `LockKey`'s payload. Crate-internal: it never crosses
/// a seam (the interface exposes only the opaque `LockKey` bytes). Its fields
/// are private to this file, so [`DedupKey::of`] is the only way to make one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct DedupKey {
    ty: CoverageClass,
    from: CoverageClass,
    to: CoverageClass,
}

impl DedupKey {
    /// Returns the I0 of a link value — the one derivation.
    ///
    /// The pre-transact lock, the in-txn incumbent lookup and the hint fold
    /// all state the identity through this constructor, so the section M2
    /// serializes is by construction the section the check reads and the
    /// fold indexes.
    ///
    /// # Panics
    ///
    /// Panics if a slot of `value` holds a span that is not level-uniform:
    /// [`coverage_class`] classifies all three slots.
    pub(crate) fn of(value: &Link) -> DedupKey {
        DedupKey::of_slots(value.from_slot(), value.to_slot(), value.type_slot())
    }

    /// Returns the I0 of a link value read slot by slot — [`DedupKey::of`]
    /// for a link whose two ends are held in a form of the store's own.
    ///
    /// The hint fold states the identity through here: of a deposit's
    /// record its slots are the record's endsets, and of a stored link the
    /// ends as the store holds them. One class a slot either way, so the
    /// key the fold indexes is the key [`DedupKey::of`] gives the value.
    ///
    /// # Panics
    ///
    /// Panics where [`DedupKey::of`] does.
    pub(crate) fn of_slots(from: &impl Classified, to: &impl Classified, ty: &Endset) -> DedupKey {
        DedupKey {
            ty: coverage_class(ty),
            from: classify(from),
            to: classify(to),
        }
    }

    /// Returns the idem⊤ key as M2's opaque `LockKey`.
    ///
    /// The key is the `Space::CoverageClass` tag byte, then the three classes
    /// as length-prefixed minimal antichains. Same I0-class ⇒ same bytes ⇒ M2
    /// serializes the check-and-deposit (I1a/I4); different class ⇒ no
    /// contention. Partitioned by class, never by home (§3).
    ///
    /// # Panics
    ///
    /// Panics if any of the three classes is a content-extent class: the lock
    /// format serializes denoted classes only (`push_class`).
    pub(crate) fn lock_key(&self) -> LockKey {
        let mut buf = Vec::new();
        push_class(&mut buf, &self.ty);
        push_class(&mut buf, &self.from);
        push_class(&mut buf, &self.to);
        LockKey::new(Space::CoverageClass, &buf)
    }
}

/// Appends one class to the lock's payload, length-prefixed.
///
/// What it appends is the class's ≼-minimal denoted antichain.
///
/// # Panics
///
/// Panics if `class` is a content-extent class. The format serializes
/// denoted classes only, and an extent class reaching it fail-stops rather
/// than being skipped — a skipped slot would collapse two distinct I0
/// identities onto one section, silently voiding the check-and-deposit
/// serialization (I1a/I4) the section exists to provide.
///
/// What keeps an extent class out is the construction of the three ops that
/// take a section — `emit`, `nullify` and `assert_sup` build F and G through
/// `enc`; `emit` validates `ty` address-denoting, and the other two type
/// their tuples with a shipped class's `enc`-built endset — asserted at
/// `deposit_lock_set`, which is where the decision to take one is made. It is
/// not the registered-idem⊤ test beside that assertion, which reads the type
/// slot alone: the open surface does deposit extent-classed F and G into
/// registered idem⊤ classes, and the hint fold keys those values as it keys
/// any other, so extent-classed dedup keys are live in the hint map. They
/// take no lock section, MAKELINK facing no dedup check at all (§3).
fn push_class(buf: &mut Vec<u8>, class: &CoverageClass) {
    let Some(denoted) = class.denoted() else {
        unreachable!(
            "the I0 lock format serializes denoted classes only; an extent-classed slot is \
             refused at the section decision, never skipped here (§3)"
        )
    };
    buf.extend_from_slice(&(denoted.len() as u64).to_be_bytes());
    for t in denoted.iter() {
        buf.extend_from_slice(&(t.len() as u64).to_be_bytes());
        for component in t {
            let bytes = component.to_bytes_be();
            buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            buf.extend_from_slice(&bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use skep_address::{validate, Address, Nat, Span, Tumbler};

    use super::*;
    use crate::endset::{enc, Endset};

    fn addr(comps: &[u32]) -> Address {
        validate(Tumbler::new(comps.iter().map(|&c| Nat::from(c))).expect("nonempty"))
            .expect("T4-valid")
    }

    fn link<'a>(
        from: impl IntoIterator<Item = &'a Address>,
        to: impl IntoIterator<Item = &'a Address>,
        ty: impl IntoIterator<Item = &'a Address>,
    ) -> Link {
        Link::triple(enc(from), enc(to), enc(ty))
    }

    #[test]
    fn key_is_the_coverage_identity_and_the_lock_section_follows_it() {
        let a = addr(&[1, 0, 1, 0, 1, 0, 1, 1]);
        let b = addr(&[1, 0, 1, 0, 1, 0, 1, 2]);
        let ty = addr(&[1, 1, 0, 1, 0, 1, 0, 1, 1]); // pred_def's ghost tumbler
        // Span order is decomposition, never identity: two structurally
        // distinct values of one coverage are one I0 class, and — because
        // the lock is derived from the key — one M2 section.
        let ab = link([&a], [&a, &b], [&ty]);
        let ba = link([&a], [&b, &a], [&ty]);
        assert_ne!(ab, ba);
        assert_eq!(DedupKey::of(&ab), DedupKey::of(&ba));
        assert_eq!(DedupKey::of(&ab).lock_key(), DedupKey::of(&ba).lock_key());

        // A distinct class contends with neither.
        let other = link([&b], [&a, &b], [&ty]);
        assert_ne!(DedupKey::of(&ab), DedupKey::of(&other));
        assert_ne!(DedupKey::of(&ab).lock_key(), DedupKey::of(&other).lock_key());

        // The three slots are distinguishable positions of the key, not a
        // bag: swapping F and G is a different section.
        let swapped = link([&a, &b], [&a], [&ty]);
        assert_ne!(DedupKey::of(&ab).lock_key(), DedupKey::of(&swapped).lock_key());
    }

    /// An extent class reaching the I0 lock format fail-stops.
    ///
    /// The format serializes denoted classes only. The tempting repair —
    /// skipping such a slot, or dropping the section — is what this refuses:
    /// an extent-classed key is a live entry in the dedup hint map (the open
    /// surface deposits extent-classed F and G into registered idem⊤
    /// classes), so a skip would collapse two distinct I0 identities onto one
    /// section and silently void the check-and-deposit serialization the
    /// section exists to provide.
    #[test]
    #[should_panic(expected = "denoted classes only")]
    fn a_lock_key_over_an_extent_classed_slot_fail_stops() {
        let ty = addr(&[1, 1, 0, 1, 0, 1, 0, 1, 1]); // pred_def — registered idem⊤
        let extent = Endset::from_spans([Span::from_endpoints(
            addr(&[1, 0, 1, 0, 1, 0, 1, 1]).tumbler().clone(),
            addr(&[1, 0, 1, 0, 1, 0, 1, 4]).tumbler(),
        )
        .expect("a content extent")]);
        let value = Link::triple(extent, Endset::empty(), enc([&ty]));
        assert!(
            DedupKey::of(&value).from.denoted().is_none(),
            "the F slot really is extent-classed, so the key reaches the format constraint"
        );
        let _ = DedupKey::of(&value).lock_key();
    }
}
