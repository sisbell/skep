//! Which commits an attestation lands in, read back off the journal. Three
//! modules decide it together — the transport sets the value, M10 hands it
//! to every M3, M5 and M7 driver a write acquires, and each store signs the
//! transactions its handle states — and this is the one place all three are
//! observed at once. M10 holds no copy of the checked set — skepd's name for
//! the writes an attestation is admitted on — so the set is pinned here, over
//! the seventeen writes a draft takes and, beside them, the well-known
//! creation at each of its four slots; the partition's last two,
//! `set_arrangement` and `edit` — one operation under two names — are
//! outside the checked set as `stage` is and take no `attest` member at all
//! (wire.md §Arrangement), so no commit of either is observed here.

use std::sync::Arc;

use crate::common;

use common::*;
use skep_address::{elem_addr, ElemPos};
use skep_febe::{Attestation, Op, OpKind, Request, Ispan, ShotIspan};
use tempfile::tempdir;

/// THE CHECKED SET, at the seam where it is observable (SO-I4: every
/// publishing act above the claim is signed): every one of the sixteen
/// writes carries one attestation, and it lands in the commit marker of the
/// ELEVEN publish-class kinds alone — `create_new_document`, `fork`,
/// `version`, `create_well_known_document`, `insert`, `publish`,
/// `make_link`, `emit`, `nullify`, `assert_sup`, `edit_link` — every other
/// write (`delete`, `copy`, `reinstate`, `rearrange`, `delegate`,
/// `register_node`) committing an empty signature slot. The eleventh is
/// signed by its slot: a creation at the bio's, the link page's or the
/// policy document's slot lands the attestation, and one at the mailbox's,
/// whose document is private, commits an empty slot whatever the request
/// carried. Over a journaled kernel, since an in-memory one keeps no marker;
/// and each write must commit a transaction of its own, or the marker read
/// at its `at` would be another write's. Sixteen run as the fixture's one
/// chain (`commit_every_write`), the staging act among them — a stage's
/// draft is never publish-class, so its slot stays empty whatever the
/// request carried; the seventeenth, the write by identity, is committed
/// beside it over a draft of its own.
#[test]
fn an_attestation_lands_in_the_marker_of_the_eleven_publish_class_kinds_alone() {
    let dir = tempdir().expect("a temporary directory");
    let kernel = journaled_kernel(dir.path());
    let fx = fixture_on(surface_over(Arc::clone(&kernel)));
    let attestation =
        Attestation::new(1, vec![0xA5]).expect("a non-zero tag over a non-empty blob");

    // The sixteenth write, `reinstate`: a draft's second position removed
    // and re-placed by its own address, the attestation riding the request
    // — and dropped unread, the kind being outside the checked set, so the
    // marker slot of the commit it makes is empty.
    let draft = create_doc(&fx);
    insert3(&fx, &draft);
    ack(ex(&fx.febe, fx.user, Op::Delete { doc: draft.clone(), p: vp(1, 2), width: nat(1), as_of: head(&fx) }));
    let second = elem_addr(ElemPos { doc: draft.clone(), subspace: nat(1), ordinal: nat(2) })
        .unwrap_or_else(|_| panic!("valid element position"));
    let before = fx.febe.log_position();
    let reinstate = Op::Reinstate {
        doc: draft.clone(),
        at: vp(1, 2),
        ispans: vec![ShotIspan {
            origin: draft,
            ispan: Ispan::new(second, nat(1)).expect("a content ispan"),
        }],
        as_of: head(&fx),
    };
    let at = ack(
        fx.febe
            .execute(fx.user, Request { attest: Some(attestation.clone()), ..Request::from(reinstate) }),
    );
    assert!(at > before, "reinstate committed a transaction of its own");
    assert_eq!(
        kernel.attestation_at(at).expect("a journaled kernel reads its own markers"),
        None,
        "reinstate: outside the checked set, its marker's signature slot stays empty"
    );

    let mut seen: Vec<OpKind> = Vec::new();
    commit_every_write(&fx, Some(&attestation), |kind, before, r| {
        let at = at_of(kind, r);
        assert!(at > before, "{kind:?} committed no transaction of its own");
        let signed = matches!(
            kind,
            OpKind::CreateNewDocument
                | OpKind::Fork
                | OpKind::Version
                | OpKind::Insert
                | OpKind::Publish
                | OpKind::MakeLink
                | OpKind::Emit
                | OpKind::Nullify
                | OpKind::AssertSup
                | OpKind::EditLink
        );
        assert_eq!(
            kernel.attestation_at(at).expect("a journaled kernel reads its own markers"),
            signed.then(|| attestation.clone()),
            "{kind:?}: its marker's signature slot"
        );
        seen.push(kind);
    });
    assert_eq!(seen.len(), 16, "the fixture's chain is 16 of the partition's 20 writes (reinstate above, create_well_known_document below; set_arrangement and edit outside the checked set, not observed here): {seen:?}");
    let empty: Vec<&OpKind> = seen
        .iter()
        .filter(|k| matches!(k, OpKind::Delete | OpKind::Copy | OpKind::Reinstate | OpKind::Rearrange | OpKind::Delegate | OpKind::RegisterNode | OpKind::Stage))
        .collect();
    assert_eq!(
        empty.len(),
        6,
        "the chain's six unsigned kinds each committed once (the seventh, reinstate, above): {seen:?}"
    );

    // The eleventh kind, the well-known creation, at each of its slots, on
    // an account holding no document: the fixture's account holds its
    // mailbox from its first mint's commit, and at this layer the store
    // creates every slot of an empty account (refusing one ahead of the home
    // is the daemon's door's). The attestation rides every request, and the
    // store signs the creation of a published document and never the private
    // mailbox's.
    let (prefix, _) = maybe_addr(ex(&fx.febe, fx.boot, Op::NextAccountPrefix { parent: node1() }));
    let prefix = prefix.expect("the genesis node has a delegable next-form prefix");
    let (empty, _) = ack_addr(ex(
        &fx.febe,
        fx.boot,
        Op::Delegate { new_prefix: prefix.tumbler().clone(), new_id: OTHER },
    ));
    let other = fx.febe.open_session(OTHER);
    for slot in skep_namespace::WellKnownSlot::ALL {
        let before = fx.febe.log_position();
        let create = Op::CreateWellKnownDocument { account: empty.clone(), slot };
        let (_, at) = ack_addr(
            fx.febe
                .execute(other, Request { attest: Some(attestation.clone()), ..Request::from(create) }),
        );
        assert!(at > before, "{slot:?}: the creation committed a transaction of its own");
        assert_eq!(
            kernel.attestation_at(at).expect("a journaled kernel reads its own markers"),
            slot.born_published().then(|| attestation.clone()),
            "{slot:?}: a published slot's creation is signed, the mailbox's never"
        );
    }
}
