//! The two static dispatch tables (§1–§4).
//!
//! Between them, every [`Op`] is handed to the store or query module that
//! owns it. The write half runs under the proven-bound [`WriteCtx`] and
//! lowers every store refusal through the `lower` table; the read half
//! answers off the one snapshot it pins, through the request's one read
//! predicate. Each table's complement arm rejects the other half's
//! operations `Malformed`, so a new `Op` variant is classified at both before
//! it compiles.

// `FebeWorld` names the accessor bound set, and its supertraits carry the
// `m3()`/`m5()`/`links()`/`content()` methods the read arms call, so no
// accessor trait is imported here by name.
use skep_address::{ordinal, shift, validate, Address, Nat};
use skep_arrangement::{published_target, reading_surface, trunk_head, trunk_of, AsOf, Caller, Edited, M5Rec};
use skep_content::{ContentStore, ContentStretch, ContentWrite, Piece};
use skep_discovery::{
    addressably_discoverable_from_on, count_ftt_on, count_v_by_home_on, count_v_on,
    delete_orphans_on, find_links_v_history_on, findlinks_ftt_on, findlinks_v_on, image_page_on,
    in_claims_on, out_claims_on, project_on, retracted_at_on, retrieve_endsets_on, window_ftt_on,
    window_ftt_values_on, window_v_on, window_v_values_on, DiscoverablePage, HomeCounts, ImagePage,
    LinkRows, LinkValuePage, LinkValueRow, ProjectPage, TooManyLinks,
};
use skep_kernel::{Attestation, Seq};
use skep_links::{price_publication_reads, Deposited, Invalid, LinkRec};
use skep_namespace::{M3Rec, PrincipalId, WellKnown};
use skep_retrieval::{ComparePage, DeliveryItem, Overweight, Query, MAX_DELIVERY_ITEMS};

use super::door::{consult_entries, consult_read, home_readable};
use super::{OperationSurface, WriteCtx};
use crate::lower::{lower_paged_read, lower_read, lower_txn};
use crate::publication::{birth_version, is_an_account, issued_page, require_registered_document, universal_page, Page};
use crate::reject::{rejection, FaultSite, RejectCode, Rejection};
use crate::request::{AskedIspan, Op};
use crate::response::{
    cursor_weight, delivery_item_weight, i_item_weight, row_weight, DeliveryBudget, DocumentMetadata, IItem, IValue, LinkRead, Response,
};
use crate::successor::successor_link;
use crate::world::FebeWorld;

impl<W> OperationSurface<W>
where
    W: FebeWorld,
    W::Record: From<M3Rec> + From<M5Rec> + From<LinkRec> + From<ContentWrite> + From<ContentStretch>,
{
    // ── write dispatch (§1/§3/§4) ──

    /// Dispatches a write to the store that owns it: the write half's table.
    ///
    /// Every arm acquires a driver per-op from the factory, returns only its
    /// post-commit value (A7 is upheld structurally — M10 has nothing to put
    /// on the wire until the driver returns at/after `lin(op)`), classifies
    /// `TxnError<E>` through the `lower` table, and stamps the committed
    /// `Seq`. Exhaustive over `Op` with no `_` wildcard: the complementary
    /// (read) half is one explicit `|`-list arm rejecting `Malformed` — never
    /// a panic — so a newly added `Op` variant is a compile-time
    /// non-exhaustiveness error here, at `is_read`, and at `dispatch_read`.
    ///
    /// The coordinate a driver hands back is `committed_at` — the design's own
    /// word for it — in the three arms whose operation carries an `at` of its
    /// own (a `VPos`), and `at` in every other arm, the edit's
    /// included, whose ack carries the trunk's head beside it. Those are the
    /// only two spellings; a third would make one concept read as two.
    ///
    /// **The attestation (signed ops).** It rides every M5 and M7 driver a
    /// write acquires (save `stage`'s, which takes the plain M5 driver), and
    /// the M3 driver of `create_new_document`, `fork` and
    /// `create_well_known_document`
    /// — [`Stores::namespace_attested`], [`Stores::vstream_attested`] and
    /// [`Stores::linkstore_attested`] — and which of a store's transactions it
    /// signs is that store's alone, stated on its handle's `attest` field: a
    /// handle built with a value fills no signature slot outside the
    /// transactions its store signs. So this table holds no copy of the
    /// checked set — skepd's name for the writes an attestation is admitted
    /// on, the eleven publish-class kinds — and widening it is the stores'
    /// and the transport's work. `delegate` and `register_node` acquire the
    /// plain namespace driver, so there it is dropped; and M3 drops it at a
    /// `create_well_known_document` naming the mailbox's slot, whose
    /// document is private. Nothing is classified, verified or filtered
    /// here: the value arrives admitted by the dispatched write path's
    /// check, or not at all.
    ///
    /// # Errors
    ///
    /// In this order, the first that holds answering: the door's refusal
    /// (`consult_write`'s); for `edit_link`, the successor build's
    /// ([`successor_link`]'s); then the store's own, lowered through
    /// [`lower_txn`] beside the kernel's transaction outcomes (`Durability`,
    /// `TxnUnencodable`, `TxnOverBudget`, `Poisoned`). A read handed here is
    /// answered `Malformed`.
    ///
    /// [`Stores::namespace_attested`]: crate::Stores::namespace_attested
    /// [`Stores::vstream_attested`]: crate::Stores::vstream_attested
    /// [`Stores::linkstore_attested`]: crate::Stores::linkstore_attested
    pub(super) fn dispatch_write(
        &self,
        wc: WriteCtx,
        op: Op,
        attest: Option<&Attestation>,
    ) -> Result<Response, Rejection> {
        let kind = op.kind();
        // One snapshot for the door's own pre-dispatch reads (the write side's
        // consult below, and the EDITLINK successor build) — a prior
        // snapshot, deliberately not the write transaction's base (§4); the
        // store's own gates re-run against the base they commit on.
        let snap = self.stores.kernel().snapshot();
        // `judgment` is whether the door judged this write's sources, off that
        // snapshot; where it did not, nothing built from them below may speak
        // ahead of the store.
        let judgment = self.consult_write(&wc, &op, snap.world())?;
        // The visibility class of this write (PUB-6.25), the read predicate's
        // sibling: one value per request, from the same proven-bound
        // principal, lent to whichever store gates this write inside its own
        // transaction. Bound once here, so every such gate is handed the one
        // closure.
        let visibility = self.visible_to(wc.principal);
        match op {
            // ── namespace writes (→ M3) ──
            // The three-valued publication flag rides the op verbatim
            // (PUB-8.16); M3's create path resolves the absent arm — the
            // account's first document born published, every later flagless
            // one private (PUB-8.21) — and creates the account's mailbox in
            // the commit that mints its first document (the mailbox design
            // §3), so this ack names the home and its `at` dates both. The
            // explicit-false first-mint refusal is the daemon's door
            // (PUB-8.20, PUB-kickoff D2c), not this dispatch's.
            Op::CreateNewDocument { account, published } => {
                let (addr, at) = self
                    .stores
                    .namespace_attested(attest)
                    .create_new_document(wc.principal, &account, published)
                    .map_err(|e| lower_txn(kind, e))?;
                Ok(Response::AckAddr { addr, at, committed: true, head_moved: None })
            }
            Op::Delegate { new_prefix, new_id } => {
                let (addr, at) = self
                    .stores
                    .namespace()
                    .delegate(wc.principal, new_prefix, new_id)
                    .map_err(|e| lower_txn(kind, e))?;
                Ok(Response::AckAddr { addr, at, committed: true, head_moved: None })
            }
            // No principal: the node addr is supplied by provisioning, and
            // M3's `register_node` takes none. The step-(b) bound-session
            // gate applied, uniformly (§6) — and it is the whole authority
            // check this path gets here or in M3: the daemon's admission
            // gates the op to the board's registrar ahead of this call
            // (REG-2.1; see `Op::RegisterNode`).
            Op::RegisterNode { addr } => {
                let (addr, at) =
                    self.stores.namespace().register_node(addr).map_err(|e| lower_txn(kind, e))?;
                Ok(Response::AckAddr { addr, at, committed: true, head_moved: None })
            }
            // Fork ≠ Version (§3): mints an empty account-tier document,
            // sharing no content; the content-sharing fork is Op::Version.
            // The three-valued flag (PUB-8.16) rides through verbatim:
            // `Namespace::fork` resolves it at M3's create path exactly as
            // `create_new_document` does — one rule, one place.
            Op::Fork { published } => {
                let (addr, at) = self
                    .stores
                    .namespace_attested(attest)
                    .fork(wc.principal, published)
                    .map_err(|e| lower_txn(kind, e))?;
                Ok(Response::AckAddr { addr, at, committed: true, head_moved: None })
            }
            // The well-known creation (the mailbox design §2, §3;
            // REG-4.131): M3 creates the account's document at the slot the
            // op names, in the slot's own state and holding nothing, under ω
            // judged inside the creation's own transaction — this door
            // decides nothing of ownership or of the state, and the store's
            // refusals lower as `create_new_document`'s do, its refusal of
            // the system account among them. The attested driver, as
            // `create_new_document`'s: which creation the attestation signs
            // is M3's to say — one at a published slot, never the mailbox's,
            // where a value the request carried is dropped unwritten. A call
            // that finds the slot's document standing is acknowledged as M3
            // answers it: the standing address beside the position it read,
            // no commit made, and `committed: false` — as `emit`'s dedup hit
            // is below. Every call at the mailbox's slot on an account that
            // holds its home is such a call: the mailbox stands from the
            // home's own commit.
            Op::CreateWellKnownDocument { account, slot } => {
                let (document, at) = self
                    .stores
                    .namespace_attested(attest)
                    .create_well_known_document(wc.principal, &account, slot)
                    .map_err(|e| lower_txn(kind, e))?;
                let committed = matches!(document, WellKnown::Minted(_));
                Ok(Response::AckAddr { addr: document.into_address(), at, committed, head_moved: None })
            }
            // ── arrangement writes (→ M5; ω-gated in-store under the
            //    session caller; the version-chain refusals in-store too,
            //    PUB-kickoff D2b) ──
            // The deposit declaration rides the op as M5's own value
            // (PUB-9.13), class type and all (PUB-2.64), so the exemption is
            // claimed only by the `Deposit::Declared` the client sent: M10
            // converts nothing and tests nothing — the class test is M5's.
            // The typed state rides the same way (skep #442): the frame's
            // `as_of` is the checked arm of M5's `AsOf`, and the store's
            // check — behind `published_target`, ahead of every shape check
            // — is the one judgment of it; this door decides nothing of it,
            // on any of the five.
            Op::Insert { doc, at, values, deposit, as_of } => {
                let (start, committed_at) = self
                    .stores
                    .vstream_attested(attest)
                    .insert(wc.caller(), &doc, at, values, deposit, AsOf::Typed(as_of))
                    .map_err(|e| lower_txn(kind, e))?; // returns post-commit
                Ok(Response::AckAddr { addr: start, at: committed_at, committed: true, head_moved: None }) // the exact V1 coordinate
            }
            Op::Delete { doc, p, width, as_of } => {
                let at = self
                    .stores
                    .vstream_attested(attest)
                    .delete(wc.caller(), &doc, p, width, AsOf::Typed(as_of))
                    .map_err(|e| lower_txn(kind, e))?;
                Ok(Response::Ack { at, head_moved: None })
            }
            Op::Copy { doc, at, specs, as_of } => {
                let committed_at = self
                    .stores
                    .vstream_attested(attest)
                    .copy(wc.caller(), &doc, at, &specs, AsOf::Typed(as_of))
                    .map_err(|e| lower_txn(kind, e))?;
                Ok(Response::Ack { at: committed_at, head_moved: None })
            }
            // The write by identity (the replacement act's record): the
            // client's ispans placed as given. Its origins were consulted at
            // the door above, as `copy`'s sources were (`Op::source_arguments`,
            // the distinct origins in ispan order), so the store takes no
            // predicate; the handle drops the attestation for a kind outside
            // its three.
            Op::Reinstate { doc, at, ispans, as_of } => {
                let committed_at = self
                    .stores
                    .vstream_attested(attest)
                    .reinstate(wc.caller(), &doc, at, &ispans, AsOf::Typed(as_of))
                    .map_err(|e| lower_txn(kind, e))?;
                Ok(Response::Ack { at: committed_at, head_moved: None })
            }
            Op::Rearrange { doc, cuts, as_of } => {
                let at = self
                    .stores
                    .vstream_attested(attest)
                    .rearrange(wc.caller(), &doc, &cuts, AsOf::Typed(as_of))
                    .map_err(|e| lower_txn(kind, e))?;
                Ok(Response::Ack { at, head_moved: None })
            }
            // The edit, under either of its two names: a list of positional
            // changes to one draft in one commit, each minting values or
            // placing ispans by identity, decided in the store with the
            // request's head, base and merge (the landing lane; skep #764) —
            // each change's shape, the chain checks, the fork gate, what
            // moves. The two arms are one call: the name a frame came under
            // rides `kind`, which words a refusal and, at the transport,
            // picks the change feed's row. The origins of the ispans it places
            // were consulted at the door above as `reinstate`'s were
            // (`Op::source_arguments`), so the store takes no predicate; the
            // handle drops the attestation for a kind outside its three.
            // The ack names the first address minted, where the call minted
            // — every value of the call stands from there in the frame's
            // order — and carries the trunk's current head where the head
            // named is no longer it: the tell (R5), which M10 passes through.
            Op::SetArrangement { doc, arrangement: edit, as_of } | Op::Edit { doc, edit, as_of } => {
                let Edited { at, minted, head_moved } = self
                    .stores
                    .vstream_attested(attest)
                    .edit(wc.caller(), &doc, edit, AsOf::Typed(as_of))
                    .map_err(|e| lower_txn(kind, e))?;
                Ok(match minted {
                    Some(addr) => Response::AckAddr { addr, at, committed: true, head_moved },
                    None => Response::Ack { at, head_moved },
                })
            }
            Op::Version { d_src, published } => {
                let (addr, at) = self
                    .stores
                    .vstream_attested(attest)
                    // M5 does the owned/cross-owner branch and resolves the
                    // three-valued flag: None ⇒ inherit published(d_src),
                    // off its own working state (PUB-8.17/8.18).
                    .version(wc.principal, &d_src, published)
                    .map_err(|e| lower_txn(kind, e))?;
                Ok(Response::AckAddr { addr, at, committed: true, head_moved: None })
            }
            // The staging act (B3-S10): M5 mints the private draft in the
            // caller's own account, shares `from`'s surface into it and
            // records its base, in one commit. `from` was consulted at the
            // door above (`Op::source_arguments`, `withheld`); the draft is
            // never publish-class, so the PLAIN driver — the handle takes no
            // attestation, as `delegate`'s and `register_node`'s take none.
            // The ack is the draft's address.
            Op::Stage { from } => {
                let (addr, at) = self
                    .stores
                    .vstream()
                    .stage(wc.principal, &from)
                    .map_err(|e| lower_txn(kind, e))?;
                Ok(Response::AckAddr { addr, at, committed: true, head_moved: None })
            }
            // The shot (PUB-2.33, PUB-8.1), as THE PUBLICATION (the
            // link-sets design §5.7): M7's composite stages M5's shot — which
            // decides the destination, places the ispans by origin, each draft
            // identity once, and runs the source gate — and, for every piece
            // of draft identity the shot minted, one correspondence record
            // homed in the draft whose identity it was, and every named
            // draft's re-window at the kept places the request carries for
            // it — the rendering draft's in `places`, each `also` draft's in
            // its `also_places` entry — in ONE transaction, behind the twin
            // fence that refuses an ispan a record already names. What M10 adds
            // is the session's visibility class (`visible_to`) — the same
            // value the five link writes lend M7 — which M5 evaluates per
            // origin over the shot's own working world, the world in which
            // it has just found each origin registered (PUB-6.37), and M7
            // lends the records' deposit gate; both lists of places pass
            // through verbatim. The ack is the member's address (PUB-2.37);
            // the records and the re-windowed drafts are their owner's to
            // read back.
            Op::Publish { target, shot, places, also_places, deposits } => {
                let (addr, at) = self
                    .stores
                    .linkstore_attested(&visibility, attest)
                    .publication(wc.caller(), &target, &shot, &places, &also_places, &deposits)
                    .map_err(|e| lower_txn(kind, e))?;
                Ok(Response::AckAddr { addr, at, committed: true, head_moved: None })
            }
            // ── link writes (→ M7; ω-gated in-store on each written home;
            //    the value-keyed gates at the session principal's visibility
            //    class, the writer built per write over `visible_to`) ──
            Op::MakeLink { home, from, to, ty, replaces } => {
                // M7 handles both slot forms inside its transact: Resolve
                // V-specs off the txn base, Addrs deposited verbatim. The
                // `replaces` member (PUB-5.15) picks the composite: absent,
                // the record alone; present, the record and its `replaces`
                // link in one transaction under the one attestation. The ack
                // is the record's address either way.
                let writer = self.stores.linkstore_attested(&visibility, attest);
                let (addr, at) = match replaces {
                    None => writer.makelink(wc.caller(), &home, from, to, ty),
                    Some(replaces) => {
                        writer.makelink_replacing(wc.caller(), &home, from, to, ty, &replaces)
                    }
                }
                .map_err(|e| lower_txn(kind, e))?;
                Ok(Response::AckAddr { addr, at, committed: true, head_moved: None })
            }
            // The idempotent zero-step ops (§3): a dedup hit answers the
            // incumbent with the base `Seq` (ASN-0134 §A1) and commits
            // nothing, and M7 says so (`Deposited::Incumbent`), which the ack
            // carries as `committed: false` ([`deposit_ack`]). The incumbent
            // a hit names is one this principal can read (PUB-6.25,
            // PUB-6.26).
            Op::Emit { home, ty, from, to } => {
                let deposited = self
                    .stores
                    .linkstore_attested(&visibility, attest)
                    .emit(wc.caller(), &home, &ty, &from, &to)
                    .map_err(|e| lower_txn(kind, e))?;
                Ok(deposit_ack(deposited))
            }
            Op::Nullify { home, target } => {
                let deposited = self
                    .stores
                    .linkstore_attested(&visibility, attest)
                    .nullify(wc.caller(), &home, &target)
                    .map_err(|e| lower_txn(kind, e))?;
                Ok(deposit_ack(deposited))
            }
            Op::AssertSup { home, old, new } => {
                let deposited = self
                    .stores
                    .linkstore_attested(&visibility, attest)
                    .assert_sup(wc.caller(), &home, &old, &new)
                    .map_err(|e| lower_txn(kind, e))?;
                Ok(deposit_ack(deposited))
            }
            // The one read-assembled request (§4): the successor's content
            // V-specs resolve through M5 off a prior snapshot — deliberately
            // not in editlink's write transaction (recorded I-addresses are
            // permanent, so a source's arrangement may move underneath with no
            // hazard). One operation ⇒ still one M2 transaction. The
            // visibility class rides the writer as on every link write; the
            // claim's dedup is a guaranteed miss (PUB-6.27), so no ack here
            // can name an address this principal could not read. Where the
            // door judged the write, the successor's sources were consulted
            // above, before this build reads their arrangements (PUB-6.38);
            // where it deferred to the store's own gate they were not, and the
            // build, told so by `judgment`, issues no verdict their
            // arrangements decide — the store's home gate speaks first.
            Op::EditLink { original, successor, d_s, d_a } => {
                let link =
                    successor_link(snap.world().m3(), snap.world().m5(), &successor, judgment)?;
                let (edit, at) = self
                    .stores
                    .linkstore_attested(&visibility, attest)
                    .editlink(wc.caller(), &original, link, &d_s, &d_a)
                    .map_err(|e| lower_txn(kind, e))?;
                Ok(Response::AckEdit { successor: edit.successor, claim: edit.claim, at })
            }
            // Complementary half — unreachable under the is_write partition
            // that selected this function; written as an explicit |-list (no
            // `_`) so a new Op variant fails to compile here, and rejecting
            // (never panicking) so execute's Total contract holds regardless
            // of the partition's correctness (§1).
            Op::NextAccountPrefix { .. }
            | Op::PrincipalPrefix { .. }
            | Op::EffectiveOwner { .. }
            | Op::ReadLink { .. }
            | Op::FollowLink { .. }
            | Op::RetrieveV { .. }
            | Op::RetrieveI { .. }
            | Op::ContentFrontier { .. }
            | Op::RetrieveDocVSpan { .. }
            | Op::RetrieveDocVSpanSet { .. }
            | Op::LineNumbers { .. }
            | Op::ShowOrigin { .. }
            | Op::ShowDeletions { .. }
            | Op::Compare { .. }
            | Op::FindDocsContaining { .. }
            | Op::Image { .. }
            | Op::FindLinksV { .. }
            | Op::FindLinksFtt { .. }
            | Op::CountV { .. }
            | Op::CountFtt { .. }
            | Op::WindowV { .. }
            | Op::WindowFtt { .. }
            | Op::CountVByHome { .. }
            | Op::FindLinksVHistory { .. }
            | Op::RetrieveEndsets { .. }
            | Op::Project { .. }
            | Op::DiscoverableFrom { .. }
            | Op::DeleteOrphans { .. }
            | Op::InClaims { .. }
            | Op::OutClaims { .. }
            | Op::DocMetadata { .. }
            | Op::EditionClaims { .. }
            | Op::PublishCost { .. }
            | Op::UniversalGrants { .. }
            | Op::IssuedGrants { .. } => Err(rejection(kind, RejectCode::Malformed)),
        }
    }

    // ── read dispatch (§1/§2) ──

    /// Dispatches a read to the module that owns it: the read half's table.
    ///
    /// This function pins the one snapshot every arm answers against, and
    /// takes `as_of` from it once: a read is a single linearization point,
    /// M10 reports exactly that point (V1), and any multi-constituent verdict
    /// discharges MIC clause 6 by construction (A3/V2) — properties of the
    /// pinning, not of each arm remembering to do it.
    ///
    /// With the snapshot in hand the arms reach only the snapshot-based
    /// surfaces: `Query::new` for M6, M8's `*_on` reads over that same
    /// snapshot (Conflicts resolved #5), and the snapshot's own world for
    /// every other arm, so no answer comes from a position other than the one
    /// `as_of` names. Reads hold no lock against writers, are zero-step (A1),
    /// and have no commit-before-ack obligation.
    ///
    /// No arm takes a session gate. What `principal` (`None` is the guest)
    /// shapes is decided in exactly two places. One is the per-request read
    /// predicate this function builds once off it, which every masking arm
    /// answers through — and which, at the doc-argument consult below,
    /// refuses a request naming — or, reading by identity, deriving — a
    /// document this caller may not read. The
    /// other is the any-principal arm, which asks the principal itself:
    /// grants reach principals alone (PUB-5.109), so the guest is answered no
    /// rows — the one per-caller rule on this path that is not the predicate,
    /// decided here because this is where the caller is known. The three
    /// registry reads answer through neither, their data being public and the
    /// same for every caller.
    ///
    /// Exhaustive over `Op` with the complementary (write) half as one
    /// explicit rejecting |-list — see `dispatch_write`.
    ///
    /// # Errors
    ///
    /// In this order, the first that holds answering: the doc-argument
    /// consult's refusal ([`consult_read`]'s); then the arm's own — the read
    /// by identity's `TooManyItems` where its spans' widths, summed, pass
    /// `MAX_DELIVERY_ITEMS`; the link list's where the spans its values
    /// would carry, summed, pass it, or its entries weigh more than an
    /// answer may; the whole find's where its answer would name more links
    /// than M8's bound; a page of values' where its first row alone weighs
    /// more than an answer may; `DocNotRegistered`, raised here, where
    /// the content-frontier or edition-claim read names no registered
    /// document; or the reader's refusal, lowered through `lower_read`. The
    /// doc-metadata list refuses none of these whole: a document's
    /// `Withheld` ([`consult_entries`]'s) or `DocNotRegistered` answers in
    /// its own entry's place. A write handed here is answered `Malformed`.
    ///
    /// # Panics
    ///
    /// Panics if the read by identity's shifted element ordinal stops being a
    /// T4-valid address, or a registered document's content chain answers no
    /// next address — two states no input reaches.
    pub(super) fn dispatch_read(
        &self,
        op: Op,
        principal: Option<PrincipalId>,
    ) -> Result<Response, Rejection> {
        let kind = op.kind();
        let snap = self.stores.kernel().snapshot();
        let as_of = snap.seq();
        let world = snap.world();
        // The read predicate of this request (`readable_by`), bound off this
        // read snapshot — or off the supplied `ReadPredicate`, which a
        // historical front door closes over one head snapshot (PUB-6.48) — and
        // threaded to every arm below that masks.
        let readable = self.readable_by(world, principal);
        // The doc-argument consult (PUB-6.12), off that same predicate and
        // ahead of every arm, so no read validates an argument it may not
        // describe: the first unreadable named document — then derived one —
        // answers withheld. A list read's documents are judged one an entry
        // instead, each verdict the entry's own (`consult_entries`), and
        // ahead of that entry's arm too.
        consult_read(&op, &readable)?;
        let entries = consult_entries(&op, &readable);
        match op {
            // ── namespace reads (→ M3, §2): the M3-internal frontier/
            //    registry values Delegate/CreateNewDocument demand, and ω's
            //    whole entry. Total — an `Option` each, no fault path.
            Op::NextAccountPrefix { parent } => {
                let addr = world.m3().next_account_prefix(&parent);
                Ok(Response::MaybeAddr { addr, as_of })
            }
            // Takes an explicit wire id, not the session's bound principal —
            // deliberate (§2): a prefix is public, immutable registry data, so
            // the answer is the same for every caller and the wire id is what
            // is being asked about.
            Op::PrincipalPrefix { id } => {
                let addr = world.m3().principal_prefix(id).cloned();
                Ok(Response::MaybeAddr { addr, as_of })
            }
            // AUTH-6.37: ω's whole entry off one walk of M3's registry
            // (`effective_owner_pair`); the two projections composed would
            // walk it twice. `addr` is a registry probe, not a doc-argument, so
            // the consult above passed it by. What the entry means to a caller
            // — the allocation test included — is `Op::EffectiveOwner`'s
            // contract.
            Op::EffectiveOwner { addr } => {
                let owner =
                    world.m3().effective_owner_pair(&addr).map(|(prefix, id)| (prefix.clone(), id));
                Ok(Response::EffectiveOwner { owner, as_of })
            }
            // ── raw link reads (→ M7, §2): no driver handle — straight off
            //    the one snapshot.
            Op::ReadLink { links } => {
                // Each address is the read of it alone, answered in its place
                // off this one snapshot. A link homed in an unreadable
                // document reads as absent (PUB-6.6): `⊥`, exactly as a
                // never-deposited address — its age with it, so absence says
                // nothing a link's position would.
                let views: Vec<_> = links
                    .iter()
                    .map(|a| if home_readable(a, &readable) { world.links().readlink(a) } else { None })
                    .collect();
                // The work's bound first (P29), as the read by identity's:
                // the spans the values would carry — every slot of every link
                // read, an absent address none — counted off the store's own
                // views, no value built to count them, and refused whole past
                // `MAX_DELIVERY_ITEMS` before the first value is built. It
                // bounds what one list may make this read build; what the
                // list may WEIGH is the budget below.
                let spans: u64 = views.iter().flatten().flat_map(|view| view.slots()).map(|end| end.len() as u64).sum();
                if spans > MAX_DELIVERY_ITEMS as u64 {
                    return Err(rejection(kind, RejectCode::TooManyItems));
                }
                // Where the link is read, `at` is the position M3's position
                // map keeps for its mint (D6: the position in the world,
                // never an index over the feed), `None` for a link a build
                // before the map minted; the time is the transport's to add
                // (`Response::mint_mut`). Its state beside it: the position
                // of its earliest retraction, M8's lookup by the link's own
                // address — asked only for a link read, so past the home
                // rule above, and `None` wherever `link` is: an address this
                // reader may not read answers nothing of a link's state, as
                // it answers nothing of its age.
                //
                // The answer's budget, in bytes: each entry is weighed as it
                // is built (`LinkRead::weight`), its time's room counted
                // though the transport fills it later, and the list is
                // refused whole — `too_many_items`, nothing answered — at
                // the entry that takes it past `Response::MAX_ANSWER_BYTES`:
                // an answer its reader could not read is never built past
                // that entry, and a list this admits is one a transport that
                // keeps the frames renders within what a client reads. The
                // caller chose the list's length, so a refused list is its
                // to shorten; no part of it is answered.
                let mut weight = Response::EMPTY_WEIGHT;
                let mut entries = Vec::with_capacity(links.len());
                for (a, view) in links.iter().zip(views) {
                    let link = view.map(|view| view.to_link());
                    let at = link.as_ref().and_then(|_| world.m3().minted_at(a));
                    let retracted_at = link.as_ref().and_then(|_| retracted_at_on(&snap, a));
                    let entry = LinkRead { link, at, time: None, retracted_at };
                    weight += entry.weight();
                    if weight > Response::MAX_ANSWER_BYTES {
                        return Err(rejection(kind, RejectCode::TooManyItems));
                    }
                    entries.push(entry);
                }
                Ok(Response::LinkValue { links: entries, as_of })
            }
            // Carries its own Result in-band, deliberately (§2): M7 defines
            // ⟨⟩ ≠ ⊥ as two answers of FOLLOWLINK; lowering Invalid to a
            // Rejection would erase an unforgeable distinction. Contrast
            // Project, where M8's NotALink is a precondition failure.
            Op::FollowLink { a, slot } => {
                // Absence for an unreadable home (PUB-6.6): `⊥`, the same
                // `Err(Invalid)` a non-link answers — never ⟨⟩, which is a
                // present link's empty slot.
                let result = if home_readable(&a, &readable) {
                    world.links().followlink(&a, slot)
                } else {
                    Err(Invalid)
                };
                Ok(Response::Follow { result, as_of })
            }
            // ── content/provenance reads (→ M6, §2; the read by identity and
            //    the frontier read the world directly) ──
            Op::RetrieveV { specs, longest_value } => {
                // The delivery masks per ispan through the threaded predicate
                // (PUB-6.41): each spec's named doc was consulted above; the
                // ispans its arrangement windows are masked here, a masked ispan
                // emitted as the withheld arm at its own position. And it is
                // weighed as it is built, by the one budget of an answer's
                // bytes: M6 holds neither its figure nor its weights
                // (ENG-2471).
                let mut budget = DeliveryBudget::new();
                let mut weigh = |item: &DeliveryItem| {
                    budget
                        .admit(delivery_item_weight(item))
                        .map_err(|fits| Overweight { budget: Response::MAX_ANSWER_BYTES as u64, fits })
                };
                let items = Query::new(&snap)
                    .retrieve_v_masked(&specs, &readable, longest_value, &mut weigh)
                    .map_err(|e| lower_read(kind, e))?;
                Ok(Response::Delivery { items, as_of })
            }
            // The read by identity (AUTH-6.38–6.40; M-I2 (a), (h)): every
            // span's derived document passed the consult above — its shape
            // too, so each start is an element position and each width at
            // least one — and what remains is M4's read of each span,
            // keyed by I-address and blind to arrangement. The budget first
            // (P29): the widths summed are the positions read, request
            // arithmetic, refused whole past `MAX_DELIVERY_ITEMS` before the
            // first address is read, as RETRIEVEV's delivery is held to the
            // same number; no value is seen there, so what that refusal says
            // fits is the budget itself (ENG-2344). Then the bytes, by the
            // budget RETRIEVEV's delivery is held to: each item weighed before
            // it is kept, and what fits counted over the spans before, at
            // their widths, and this one's positions before the item refused.
            Op::RetrieveI { spans, longest_value } => {
                let refused = |budget: u64, fits: u64| {
                    let site = FaultSite::of_delivery(budget, &Nat::from(fits));
                    Rejection::classified(kind, RejectCode::TooManyItems, Some(site))
                };
                let widths: Option<Vec<u64>> = spans.iter().map(|span| u64::try_from(&span.width).ok()).collect();
                let total = widths.as_ref().and_then(|widths| widths.iter().try_fold(0u64, |sum, width| sum.checked_add(*width)));
                let positions = MAX_DELIVERY_ITEMS as u64;
                let Some(widths) = widths.filter(|_| total.is_some_and(|total| total <= positions)) else {
                    return Err(refused(positions, positions));
                };
                let (mut budget, mut items) = (DeliveryBudget::new(), Vec::new());
                for (at, span) in spans.iter().enumerate() {
                    identity_items(world.content(), span, longest_value, &mut budget, &mut items).map_err(|fits| {
                        refused(Response::MAX_ANSWER_BYTES as u64, widths[..at].iter().sum::<u64>() + fits)
                    })?;
                }
                Ok(Response::IDelivery { items, as_of })
            }
            // The content frontier (AUTH-6.38): `doc` passed the consult
            // above, so a draft's mint count is told to no reader the draft
            // does not admit; registration is M10's own refusal, as the
            // doc-metadata read's is, since the chain's peek answers nothing
            // for a document M3 never registered. The peek is M3's content
            // chain's — the next address the mint would issue, read and not
            // staged — and its ordinal is the frontier plus one.
            Op::ContentFrontier { doc } => {
                let m3 = world.m3();
                require_registered_document(m3, kind, &doc)?;
                let next = m3
                    .next_content_address(&doc)
                    .expect("a registered document's content chain has a next address");
                Ok(Response::Frontier { next: ordinal(next.tumbler()).clone(), as_of })
            }
            Op::RetrieveDocVSpan { doc } => {
                let set = Query::new(&snap).doc_vspan(&doc).map_err(|e| lower_read(kind, e))?;
                Ok(Response::SpanSet { set, as_of })
            }
            Op::RetrieveDocVSpanSet { doc } => {
                let set = Query::new(&snap).doc_vspanset(&doc).map_err(|e| lower_read(kind, e))?;
                Ok(Response::SpanSet { set, as_of })
            }
            // The line read: `doc` was consulted above; the ispans its reading
            // surface windows are masked here through the threaded predicate
            // (PUB-6.41), a masked ispan counting no line break and flagging
            // each number it lies at or before.
            Op::LineNumbers { doc, positions, lines } => {
                let numbers = Query::new(&snap)
                    .line_numbers_masked(&doc, &positions, &lines, &readable)
                    .map_err(|e| lower_read(kind, e))?;
                Ok(Response::LineNumbers { numbers, as_of })
            }
            Op::ShowOrigin { doc, span } => {
                let addrs = Query::new(&snap)
                    .show_origin_v(&doc, &span)
                    .map_err(|e| lower_read(kind, e))?;
                Ok(Response::Addrs { addrs, as_of })
            }
            Op::ShowDeletions { d_a, d_b } => {
                let rep = Query::new(&snap)
                    .show_deletions(&d_a, &d_b)
                    .map_err(|e| lower_read(kind, e))?;
                Ok(Response::Deletions { rep, as_of })
            }
            // Each region reads where its flag says: its reading surface, or
            // the address it names. Every region's document was consulted
            // above, whichever arrangement it reads.
            // In pages: a compare that fits one page of each operand is
            // `Compare`; one cut short at the operand budget is the page
            // under its own shape, the go-on beside it. A continuation is
            // held by M6 to the state its first page read.
            Op::Compare { rho1, rho2, cur } => {
                let ComparePage { rep, next } = Query::new(&snap)
                    .compare_page(&rho1, &rho2, cur.as_ref())
                    .map_err(|e| lower_read(kind, e))?;
                Ok(match next {
                    None => Response::Compare { rep, as_of },
                    Some(next) => Response::ComparePage { rep, next, as_of },
                })
            }
            Op::FindDocsContaining { regions } => {
                // The container filter: a candidate the reader may not read is
                // dropped at its identity; the region-spec docs were consulted
                // above.
                let addrs = Query::new(&snap)
                    .find_docs_containing_filtered(&regions, &readable)
                    .map_err(|e| lower_read(kind, e))?;
                Ok(Response::Addrs { addrs, as_of })
            }
            // ── link discovery reads (→ M8, §2): M8's *_on reads over M10's
            //    one snapshot.
            // `own` picks the arrangement: `d`'s reading surface, or `d`'s
            // own; a continuation names the one its first page read, which
            // M8 holds to `d`'s own or a member of `d`'s chain, so `d`,
            // consulted above, is the one document read either way (a member
            // reads as its document does, PUB-2.15). An image that fits is
            // `Ispans`; one cut short at the ispan budget is the page under its
            // own shape, the go-on beside it.
            Op::Image { d, region, own, cur } => {
                let ImagePage { ispans, next } = image_page_on(&snap, &d, &region, own, cur.as_ref())
                    .map_err(|e| lower_paged_read(kind, e, &d))?;
                Ok(match next {
                    None => Response::Ispans { ispans, as_of },
                    Some(next) => Response::ImagePage { ispans, next, as_of },
                })
            }
            // The result-set family: every reader drops each link whose home
            // the reader may not read, threaded the predicate. `d` was
            // consulted above; the filter is on the result links' homes.
            Op::FindLinksV { d, region } => {
                let addrs = findlinks_v_on(&snap, &d, &region, &readable)
                    .map_err(|e| lower_read(kind, e))?;
                Ok(Response::Addrs { addrs, as_of })
            }
            // The whole find is bounded (M8's `MAX_FOUND_LINKS`), and M8
            // judges the bound before it builds the answer: a descriptor
            // matching more links than one answer names is refused
            // `too_many_items`, and its caller pages it with `window_ftt`.
            Op::FindLinksFtt { q } => {
                let addrs = findlinks_ftt_on(&snap, &q, &readable).map_err(|TooManyLinks| rejection(kind, RejectCode::TooManyItems))?;
                Ok(Response::Addrs { addrs, as_of })
            }
            Op::CountV { d, region } => {
                let n =
                    count_v_on(&snap, &d, &region, &readable).map_err(|e| lower_read(kind, e))?;
                Ok(Response::Count { n, as_of })
            }
            Op::CountFtt { q } => {
                let n = count_ftt_on(&snap, &q, &readable); // total
                Ok(Response::Count { n, as_of })
            }
            // A window answers its links' addresses, or with `values` the
            // links themselves: M8's page of values, each row weighed as M8
            // builds it and the page ended before the row that would take
            // the answer past `Response::MAX_ANSWER_BYTES` (`page_of_values`).
            Op::WindowV { d, region, cur, n, values: false } => {
                let window = window_v_on(&snap, &d, &region, cur, n, &readable)
                    .map_err(|e| lower_read(kind, e))?;
                Ok(Response::Page { window, as_of })
            }
            Op::WindowV { d, region, cur, n, values: true } => {
                let mut budget = PageBudget::new();
                let page = window_v_values_on(&snap, &d, &region, cur, n, &readable, &mut |row| budget.admits(row))
                    .map_err(|e| lower_read(kind, e))?;
                page_of_values(kind, page, as_of)
            }
            Op::WindowFtt { q, cur, n, values: false } => {
                let window = window_ftt_on(&snap, &q, cur, n, &readable); // total
                Ok(Response::Page { window, as_of })
            }
            Op::WindowFtt { q, cur, n, values: true } => {
                let mut budget = PageBudget::new();
                let page = window_ftt_values_on(&snap, &q, cur, n, &readable, &mut |row| budget.admits(row));
                page_of_values(kind, page, as_of)
            }
            // The count by home (the link-sets design §7, W10 (a)): `d` was
            // consulted above; the rows are the readable homes' counts, the
            // homes `except` names passed unasked.
            Op::CountVByHome { d, region, n, except } => {
                let HomeCounts { homes, exhausted } =
                    count_v_by_home_on(&snap, &d, &region, n, &except, &readable)
                        .map_err(|e| lower_read(kind, e))?;
                Ok(Response::Homes { homes, exhausted, as_of })
            }
            // The retracted-links read (the link-sets design §7, lane 7): `d`
            // was consulted above; the rows are the readable homes' audit
            // hits, each with its position and its earliest retraction's.
            Op::FindLinksVHistory { d, region, cur, n } => {
                let LinkRows { links, next, exhausted } =
                    find_links_v_history_on(&snap, &d, &region, cur, n, &readable)
                        .map_err(|e| lower_read(kind, e))?;
                Ok(Response::Links { links, next, exhausted, as_of })
            }
            Op::RetrieveEndsets { d, region } => {
                let pairs = retrieve_endsets_on(&snap, &d, &region, &readable)
                    .map_err(|e| lower_read(kind, e))?;
                Ok(Response::Endsets { pairs, as_of })
            }
            // `project` and `discoverable_from`: `d` is in the consult above
            // (the dual row, PUB-6.8); the absence of a link `a` homed in an
            // unreadable document (PUB-6.6) is M8's to answer, through the
            // predicate, and both answer it `NotALink` — which is also what
            // each gives for an address no link occupies, so the two are
            // indistinguishable as the rule requires. An admitted `project`
            // is unfiltered at origin (PUB-6.15); an admitted `a` that is
            // retracted answers `discoverable_from` `false`. Both answer in
            // pages over the region asked, as `image` does: a continuation
            // names the arrangement its first page read, which M8 holds to
            // `d`'s own or a member of `d`'s chain, so `d`, consulted above,
            // is the one document read. A projection that fits is `SpanSet`
            // and a discoverability read's answer `Bool`; a page that ends
            // neither is its own shape, the go-on beside it.
            Op::Project { a, slot, d, region, cur } => {
                let ProjectPage { set, next } =
                    project_on(&snap, &a, slot, &d, &region, cur.as_ref(), &readable)
                        .map_err(|e| lower_paged_read(kind, e, &d))?;
                Ok(match next {
                    None => Response::SpanSet { set, as_of },
                    Some(next) => Response::ProjectPage { set, next, as_of },
                })
            }
            Op::DiscoverableFrom { a, d, region, cur } => {
                let DiscoverablePage { val, next } =
                    addressably_discoverable_from_on(&snap, &a, &d, &region, cur.as_ref(), &readable)
                        .map_err(|e| lower_paged_read(kind, e, &d))?;
                Ok(match next {
                    None => Response::Bool { val, as_of },
                    Some(next) => Response::DiscoverablePage { next, as_of },
                })
            }
            Op::DeleteOrphans { d, p, width } => {
                let report = delete_orphans_on(&snap, &d, &p, &width, &readable)
                    .map_err(|e| lower_read(kind, e))?;
                Ok(Response::Orphans { report, as_of })
            }
            Op::InClaims { y, view } => {
                let claims = in_claims_on(&snap, &y, view, &readable); // total
                Ok(Response::Claims { claims, as_of })
            }
            Op::OutClaims { x, view } => {
                let claims = out_claims_on(&snap, &x, view, &readable); // total
                Ok(Response::Claims { claims, as_of })
            }
            // ── publication reads (PUB-8.47): answers M10 composes; what
            //    they need that no store computes is `crate::publication`'s ──
            // PUB-8.12, one entry a document, each the read of it alone and
            // answered in its place, a refused one with its refusal: each
            // `doc` was judged by the entry consult above, so an unreadable
            // one is answered `withheld` before the registration refusal
            // below could describe it. The argument projects to its trunk (PUB-2.15)
            // and every document field is read off that one address: M5's own
            // `published_target` (the bit every gate keys on), M3's ω, the
            // birth version, and the head: the newest member of the trunk's
            // own chain, M5's `trunk_head`, one frontier lookup, the same
            // member whichever address of the document is named and none
            // while the chain is empty. The shot terms, the fork source and the draft
            // base are read off the address named (signed-ops D25, the
            // fork-source record and the staging act, B3-S10, each served as
            // a member read): a version member the shot minted answers its
            // own terms, the base its shot recorded among them (skep #1111),
            // a document a `version` or a `stage` minted answers its own
            // source and the count of it its copy took — noted at the mint,
            // never the source's count now — a draft the board records a
            // base for answers that base with the extent its copy took, and
            // everything else — a trunk no `version` minted included —
            // answers none. The
            // source and the base take no gate of their own: whoever may
            // read the draft reads the addresses it was born sharing and
            // stands on (the record's decision 2), and nothing else of
            // either rides with them. The mint position is read off the
            // address named too (M3's position map; D6): a member answers
            // its own mint, the document its own, and the time is the
            // transport's to add. So is the own count: M5's `content_count`
            // of the address named, which never floats, so a bare published
            // document whose chain has a member answers the count of the
            // arrangement it held before its first version (PUB-2.66) — the
            // one field here whose read walks ispans. The arranged-at position
            // is the one field that floats: M5's `arranged_at` asked of the
            // arrangement a reader of the address named reads, which
            // `reading_surface` decides (PUB-2.49, PUB-2.50, PUB-2.53) — a
            // version member, a private document and a memberless published
            // document answer their own entry, a bare published document
            // whose chain has a member its trunk head's. The float is asked
            // behind the registration refusal, its precondition, and off this
            // snapshot, so the entry is never above `as_of`. It takes no gate
            // of its own: the head reads as its document does.
            Op::DocMetadata { docs } => {
                let m3 = world.m3();
                let read = |doc: &Address| -> Result<DocumentMetadata, Rejection> {
                    require_registered_document(m3, kind, doc)?;
                    let own_count = world.m5().content_count(doc);
                    let terms = world.m5().shot_terms(doc).cloned();
                    let source = world.m5().fork_source(doc).cloned();
                    let source_copied = world.m5().fork_source_copied(doc).cloned();
                    let standing = world.m5().draft_base(doc);
                    let base = standing.map(|b| b.base.clone());
                    let base_copied = standing.map(|b| b.extent.clone());
                    // The merge the draft carries, beside the base it travels
                    // with (the landing lane): served to whoever reads the
                    // draft, as the base is.
                    let merge = standing.and_then(|b| b.merge.clone());
                    let arranged_at = world.m5().arranged_at(&reading_surface(m3, doc));
                    let at = m3.minted_at(doc);
                    let trunk = trunk_of(doc);
                    let published = published_target(m3, &trunk);
                    let owner = m3.effective_owner_prefix(&trunk).cloned();
                    let birth = birth_version(m3, world.m5(), &trunk);
                    let head = trunk_head(m3, &trunk);
                    Ok(DocumentMetadata {
                        doc: trunk,
                        published,
                        owner,
                        birth,
                        head,
                        terms,
                        source,
                        source_copied,
                        base,
                        base_copied,
                        merge,
                        own_count,
                        arranged_at,
                        at,
                        time: None,
                    })
                };
                let docs =
                    docs.iter().zip(entries).map(|(doc, verdict)| verdict.and_then(|()| read(doc))).collect();
                Ok(Response::DocMetadata { docs, as_of })
            }
            // PUB-8.46: the world answers the class unfiltered, in
            // link-address order; the home rule (PUB-6.13) keeps each row whose
            // home this request's predicate admits, so the order survives the
            // filter. The registration refusal is what confines the world's
            // `to` range to one document's subtree.
            Op::EditionClaims { target } => {
                require_registered_document(world.m3(), kind, &target)?;
                let claims = world
                    .edition_claims(&target)
                    .into_iter()
                    .filter(|claim| readable(&claim.home))
                    .collect();
                Ok(Response::EditionClaims { claims, as_of })
            }
            // PUB-8.47: the guest is answered before the index is asked, so it
            // is not walked for a requester no grant reaches (PUB-2078). For a
            // bound principal: a lazy walk off this snapshot, which
            // `universal_page` narrows, with ω asked of the same snapshot's
            // registry, and ends. Places of the index and served rows are two
            // types, so the index cannot reach the wire unnarrowed. Whoever
            // names no page is given all or is refused, never a part. What the
            // answer promises is `Op::UniversalGrants`'s contract.
            Op::UniversalGrants { cur, n } => {
                let Page { rows, next, exhausted } = match principal {
                    None => Page { rows: Vec::new(), next: cur, exhausted: true },
                    Some(_) => universal_page(world, cur, n.unwrap_or(usize::MAX)),
                };
                if n.is_none() && !exhausted {
                    return Err(rejection(kind, RejectCode::TooManyItems));
                }
                Ok(Response::UniversalGrants { rows, next, exhausted, as_of })
            }
            // PUB-1289: the world walks the one account's records with the
            // fold's states, lazily; the page, and who owns what a grant
            // names, are `issued_page`'s. Nobody is asked who they are: the
            // answer is one for the guest and for every principal (PUB-3050).
            Op::IssuedGrants { account, cur, n } => {
                let m3 = world.m3();
                if !is_an_account(m3, &account) {
                    return Err(rejection(kind, RejectCode::NotAnAccount));
                }
                let links = world.issued_grants(&account, cur.as_ref());
                let Page { rows, next, exhausted } = issued_page(m3, &account, links, cur, n);
                Ok(Response::IssuedGrants { rows, next, exhausted, as_of })
            }
            // ── the publication's price (→ M7) ──
            // The price of a publication: M7's own price over this snapshot
            // as the caller — the one function the transport's refusal ahead
            // of its lock calls — handed back whole, past a budget or inside
            // both. The named drafts and each original's home passed the
            // consult above, and the price is taken AT THIS REQUEST's READ
            // PREDICATE, the class its own commit would read at: a stray
            // place counts the correspondence records this caller may read
            // and no other, so no figure describes — or counts anything in
            // — a document this caller may not read. A guest holds no
            // account: it is priced as the caller with no homes, at the
            // guest's class, an answer and never a refusal, as the
            // any-principal read answers it no rows.
            Op::PublishCost { target, shot, places, also_places, deposits } => {
                let caller = principal.map_or(Caller::System, Caller::Principal);
                // The predicate is bound to this snapshot, the one world
                // the price is handed.
                let class = |_: &W, doc: &skep_address::Address| readable(doc);
                let price = price_publication_reads(world, caller, &class, &target, &shot, &places, &also_places, &deposits, &mut |_| {});
                Ok(Response::PublishCost { price, as_of })
            }
            // Complementary half — see dispatch_write's twin arm (§1).
            Op::CreateNewDocument { .. }
            | Op::Delegate { .. }
            | Op::RegisterNode { .. }
            | Op::Fork { .. }
            | Op::CreateWellKnownDocument { .. }
            | Op::Insert { .. }
            | Op::Delete { .. }
            | Op::Copy { .. }
            | Op::Reinstate { .. }
            | Op::Rearrange { .. }
            | Op::SetArrangement { .. }
            | Op::Edit { .. }
            | Op::Version { .. }
            | Op::Stage { .. }
            | Op::Publish { .. }
            | Op::MakeLink { .. }
            | Op::Emit { .. }
            | Op::Nullify { .. }
            | Op::AssertSup { .. }
            | Op::EditLink { .. } => Err(rejection(kind, RejectCode::Malformed)),
        }
    }
}

/// What a page of links' values may still weigh, as its rows are admitted.
///
/// It is the answer's budget, [`Response::MAX_ANSWER_BYTES`], counted as
/// [`Response::weight`] counts a page: the answer's own frame, each admitted
/// row, and the cursor the page would end on — the last admitted row's
/// address, spelled a second time.
struct PageBudget {
    /// The frame and the rows admitted so far.
    weight: usize,
}

impl PageBudget {
    /// Returns the budget of a page with no row yet.
    fn new() -> PageBudget {
        PageBudget { weight: Response::EMPTY_WEIGHT }
    }

    /// Returns whether the page may carry `row` after the rows it holds,
    /// and counts it where it may.
    ///
    /// A page ending on `row` weighs its rows and `row`'s address as its
    /// cursor; a row that would take that past the budget is refused, and
    /// M8 ends the page before it.
    fn admits(&mut self, row: &LinkValueRow) -> bool {
        let with_row = self.weight + row_weight(row);
        if with_row + cursor_weight(Some(&row.a)) > Response::MAX_ANSWER_BYTES {
            return false;
        }
        self.weight = with_row;
        true
    }
}

/// Answers a page of links' values M8 built under this surface's budget.
///
/// A page with a row, or one the walk exhausted, is the answer. A page with
/// no row that is not exhausted is one whose FIRST row the budget refused —
/// one link whose value alone weighs more than an answer may — and no later
/// page could pass that row, so it is refused `TooManyItems`, as a
/// `read_link` of that one link is: the page never answers a cursor that
/// cannot advance.
fn page_of_values(kind: crate::request::OpKind, page: LinkValuePage, as_of: Seq) -> Result<Response, Rejection> {
    let LinkValuePage { links, next, exhausted } = page;
    if links.is_empty() && !exhausted {
        return Err(rejection(kind, RejectCode::TooManyItems));
    }
    Ok(Response::LinkValuePage { links, next, exhausted, as_of })
}

/// Acknowledges a managed link write with what M7 deposited.
///
/// It is `emit`'s, `nullify`'s and `assert_sup`'s ack, naming the tuple's
/// address either way: `committed` where this call minted it
/// (`Deposited::Fresh`), whose `at` is its commit's, and not where it
/// answered the incumbent (`Deposited::Incumbent`), whose `at` is the base
/// that incumbent was found in (PUB-6.25; ASN-0134 §A1).
fn deposit_ack((deposited, at): (Deposited, Seq)) -> Response {
    let committed = matches!(deposited, Deposited::Fresh(_));
    Response::AckAddr { addr: deposited.into_address(), at, committed, head_moved: None }
}

/// Reads the positions of one span of a read by identity onto `items`, as
/// M4 holds them, coalesced (AUTH-6.38–6.40).
///
/// The span's addresses are walked from its start by M4's range read
/// (`ContentStore::pieces`): a run of single bytes inside a stored stretch
/// and a one-byte value join the stretch of bytes being gathered, whichever
/// stored entries hold them; a value of any other length ends that stretch
/// and is an item of its own; and where the walk stops short of the span,
/// no entry holding the next address, the positions are counted on, one
/// point read each, to the next that holds a value or to the span's end,
/// and are one item holding nothing. Every item's `at` is the address its
/// first position has in the span and its `width` its positions, so the
/// widths pushed sum to the span's. No item joins a position of another
/// span: a stretch is gathered and pushed within the one call.
///
/// A composite value of more than `longest_value` bytes is pushed as its
/// length ([`IValue::LongValue`]). Each item is asked of `budget` before it
/// is pushed, and the first refused ends the read, no entry past it read.
///
/// **Precondition.** `span`'s start is an element position and its width at
/// least one, which the consult's shape check holds; an element position's
/// last component only grows as the walk advances, so each address formed
/// is T4-valid.
///
/// # Errors
///
/// How many of the span's positions the budget lets by: those of the items
/// before the one refused, and of a stretch refused as many as still fit.
fn identity_items(
    content: &ContentStore,
    span: &AskedIspan,
    longest_value: Option<u64>,
    budget: &mut DeliveryBudget,
    items: &mut Vec<IItem>,
) -> Result<(), u64> {
    let (zero, one) = (Nat::from(0u32), Nat::from(1u32));
    // The address of the next position to read, and the positions left.
    let mut at = span.start.tumbler().clone();
    let mut left = span.width.clone();
    // The stretch of single bytes being gathered, and where it began.
    let mut bytes: Vec<u8> = Vec::new();
    let mut began = at.clone();
    let address = |t: &skep_address::Tumbler| validate(t.clone()).expect("a shifted element ordinal stays a T4-valid address");
    // The positions of the items pushed, and the one door an item is pushed
    // by: it is weighed first.
    let mut pushed = 0u64;
    let mut push = |began: &skep_address::Tumbler, width: u64, value: IValue| -> Result<(), u64> {
        let item = IItem { at: address(began), width: Nat::from(width), value };
        budget.admit(i_item_weight(&item)).map_err(|fits| pushed + fits)?;
        pushed += width;
        items.push(item);
        Ok(())
    };
    while left > zero {
        // The entries that hold the span from here on, piece by piece.
        let mut reached = Nat::from(0u32);
        for piece in content.pieces(&at, &left) {
            let here = shift(&at, &reached);
            match piece {
                Piece::Bytes(run) => {
                    if bytes.is_empty() {
                        began = here;
                    }
                    bytes.extend_from_slice(run);
                    reached += Nat::from(run.len() as u64);
                }
                Piece::Value(value) => {
                    if let [byte] = value.as_bytes() {
                        if bytes.is_empty() {
                            began = here;
                        }
                        bytes.push(*byte);
                    } else {
                        if !bytes.is_empty() {
                            push(&began, bytes.len() as u64, IValue::Bytes(std::mem::take(&mut bytes)))?;
                        }
                        let long = value.len() as u64;
                        let value = if longest_value.is_some_and(|longest| long > longest) {
                            IValue::LongValue { bytes: long }
                        } else {
                            IValue::Atom(value.clone())
                        };
                        push(&here, 1, value)?;
                    }
                    reached += &one;
                }
            }
        }
        at = shift(&at, &reached);
        left -= &reached;
        if left == zero {
            break;
        }
        // Nothing holds `at`, the walk having stopped there: it, and the
        // positions on from it that hold nothing.
        if !bytes.is_empty() {
            push(&began, bytes.len() as u64, IValue::Bytes(std::mem::take(&mut bytes)))?;
        }
        let (gap_at, mut gap) = (at.clone(), 0u64);
        loop {
            gap += 1;
            left -= &one;
            at = shift(&at, &one);
            if left == zero || content.value_at(&at).is_some() {
                break;
            }
        }
        push(&gap_at, gap, IValue::Absent)?;
    }
    if !bytes.is_empty() {
        push(&began, bytes.len() as u64, IValue::Bytes(bytes))?;
    }
    Ok(())
}
