//! INSERT (ASN-0116; §3): fresh content placed in one composite.
//!
//! Its mints, its writes, its placement and its provenance ride that one
//! composite — and here too is the one insert a published document admits,
//! a declared deposit at a fresh position.

use skep_address::Address;
use skep_content::{ContentStretch, ContentWrite, HasContent, Val};
use skep_kernel::{Seq, TxnError, WorldState};
use skep_namespace::{HasM3, M3Rec, M3State};

use super::{allocate_values_for_placement, arrangement_moved, head_lock_key, past_list_cap, AsOf, Vstream};
use crate::chain::{deposit_surface, published_target};
use crate::deposit::{deposit_class_types, Deposit};
use crate::error::InsertError;
use crate::ownership::{gate_write, Caller};
use crate::ispan::Ispan;
use crate::state::M5Rec;
use crate::vspace::VPos;
use crate::HasM5;

impl<W> Vstream<'_, W>
where
    W: WorldState + HasM5 + HasM3 + HasContent, // reads M3 (registration, mints) + M4 (writes) + M5
    W::Record: From<M5Rec> + From<M3Rec> + From<ContentWrite> + From<ContentStretch>, // stages M3Rec + ContentWrite/ContentStretch + M5Rec
{
    /// Inserts fresh content into `doc` in one composite (ASN-0116; §3).
    ///
    /// It mints n fresh content addresses (M3), writes their bytes (M4) — a
    /// maximal run of single-byte values as one range mint and one stretch, an
    /// atom as its own mint and write — splices the ispan at `at` (content
    /// subspace) and records provenance, in one M2 composite under
    /// `M3State::content_lock_key(doc)` and, for a declared deposit, the
    /// chain's head key (`head_lock_key`: the trunk's `version_lock_key`).
    /// Returns the inserted ispan's start address (the predicate-def identity
    /// for M9) and the commit `Seq`.
    ///
    /// **The published target, and the deposit that clears it** (PUB-2.11,
    /// PUB-2.59, PUB-2.61; PUB-9.13's declared horn). When the document `doc`
    /// projects to (PUB-2.15) is published, an insert is an in-place edit
    /// (PUB-2.11's in-place advance) and refuses `PublishedTarget` — unless
    /// `deposit` is [`Deposit::Declared`], the type it carries is a member of
    /// [`deposit_class_types`], and the insert is deposit-shaped: `at` names a
    /// fresh content position past the arranged extent, so the placement
    /// appends and disturbs no arrangement. The declaration exempts nothing by
    /// itself — the deposit class must hold its type and the shape must bear
    /// it out — and is never a bypass: a declaration naming a type the
    /// deposit class does not hold (the grant's, the edition claim's, any
    /// other address) refuses with the same code wherever it lands (PUB-2.11;
    /// RES-249, RES-261), a declared insert at an arranged position refuses
    /// with it too, and an undeclared append refuses as well (closing the cost
    /// RES-209 item 5 names). The test is a membership compare against a
    /// build-time set: it reads nothing, and what the bytes *are* it cannot
    /// tell — prose declared under a held type is admitted, a malformed record
    /// atom of the class it names, which is PUB-2.60's accepted residue. Into
    /// a private document the declaration is inert, whatever it names — every
    /// insert is admitted there. A declared deposit whose fresh position lies
    /// past the append boundary clears this refusal and meets `OutOfBounds`
    /// below, so it is told its position is bad rather than that its target is
    /// published. `Caller::System` is not exempt (PUB-6.28): a rule fire never
    /// advances a published arrangement in place.
    ///
    /// So a published document admits exactly one insert: a deposit declared
    /// under a held type, at `[s_C, n_C + 1]` of the arrangement it lands
    /// in — the one position both fresh and inside the append boundary. A
    /// caller builds that position by asking [`deposit_surface`] for the
    /// arrangement and [`content_count`](crate::M5State::content_count) of it
    /// for `n_C`. A position read before another deposit lands there is not
    /// fresh once that deposit has landed, and the deposit carrying it is
    /// refused `PublishedTarget` like any in-place edit — the remedy being a
    /// fresh position, not the draft the refusal's face proposes.
    ///
    /// **An account's home is such a target.** The flagless first mint into
    /// an empty account is born published — M3's own create path resolves
    /// that bit (PUB-8.21), not a flag the caller sent — so content enters
    /// doc 1 only by a declared deposit at a fresh position: the record atoms
    /// that accrete there outside the version discipline (PUB-2.4, PUB-2.60),
    /// its prose advancing by shots like any edition's (PUB-2.58). A client or
    /// fixture that mints a home and then inserts into it undeclared meets
    /// this refusal, and that is the rule working; the account's later
    /// flagless mints are private by default (PUB-1.1) and take an ordinary
    /// insert.
    ///
    /// **Which arrangement the deposit lands in** (PUB-2.65, PUB-2.66): the
    /// head member's, alone — the version-chain reads' own answer
    /// ([`deposit_surface`]), which is the trunk head once the chain has one
    /// ([`trunk_head`](crate::trunk_head)), whichever address of the chain
    /// the caller named: the bare document, the head itself, or a pinned
    /// member, whose content arrangement never grows. It differs from the
    /// [`reading_surface`](crate::reading_surface) at exactly that pinned
    /// member, whose readers answer the member itself. `at` is therefore
    /// judged fresh against the head's extent, and the placement record names
    /// the head. While the document has no member the deposit lands in its
    /// own arrangement, which is what its readers answer from until a head
    /// exists (PUB-2.66's memberless reading). The atom's identity is minted
    /// under the content chain of the address the caller named
    /// (`mint_content(doc)`) — the document's own for a bare address, a
    /// member's own for a member (PUB-2.52) — so the start returned lies under
    /// the named address's content chain whichever arrangement the deposit
    /// lands in; only the placement floats.
    ///
    /// **The state the insert was typed against** (`as_of`; skep #442). Its
    /// positions are true of one state of the arrangement it lands in, and
    /// [`AsOf::Typed`] names it: the `as_of` of the read the text came from,
    /// raised by the `at` of each of the writer's own acks. Where that
    /// arrangement — the surface decided above, so for a declared deposit the
    /// head member's — last changed at a position past it, the insert is
    /// refused `ArrangementMoved` carrying both positions, behind the
    /// published-target refusal and ahead of every shape check, so a stale
    /// insert never meets `OutOfBounds` for positions that were true when it
    /// was typed. One lookup off the working state (the ops' shared
    /// `arrangement_moved`); [`AsOf::Unchecked`] skips it, and says on its
    /// own card which three writers pass it.
    ///
    /// **Cost, and who owns it.** This op admits any `values` length: there is
    /// no analogue of COPY's [`MAX_PLACED_ISPANS`](crate::MAX_PLACED_ISPANS) here,
    /// and none is owed, because the size of an INSERT is the size of the
    /// request that carries it rather than a source document's fragmentation
    /// multiplied by a spec count. What the values cost is `2 × (maximal
    /// single-byte runs + atoms) + 1` staged records — a mint and a content
    /// record per run or atom, plus one placement; a run of a million typed
    /// bytes is two records — and `n` content addresses that are allocated
    /// permanently, M5 having no reclamation path. M2's `MAX_TXN_BYTES`
    /// refuses the transaction past its own ceiling, but it refuses after the
    /// mints and writes are staged, so a caller that wants the refusal to
    /// arrive before that work owes its own cap: skep-core's codec, M10's
    /// production `Codec`, sets one on the wire route (`MAX_INSERT_VALUES`),
    /// and a route that carries this op without one owes the number.
    ///
    /// J0/J1★ by construction: mint + write + place + provenance ride one
    /// transaction, each ispan through `allocate_stretch_for_placement` and
    /// each atom through `allocate_for_placement` — J0's two steps, shared
    /// with the shot's re-insert, whose own docs state why the placement they
    /// accumulate is never widened over addresses nobody allocated. **The
    /// coalescing** (`allocate_values_for_placement`, the walk the edit
    /// shares): `values` is walked in order, every one-byte value joining
    /// a pending byte-run, and the run is flushed as one stretch at the next
    /// atom and at the end — every one-byte value the codec hands in is a
    /// per-byte value (the wire canonicalizes a one-byte atom to its per-byte
    /// form), so one code path stores every per-byte value one way, a run of
    /// one included. INSERT's runs and atoms are minted one after another
    /// under the held content key, so they are I-adjacent and INSERT places
    /// exactly one ispan, whose start is the first address minted.
    ///
    /// # Errors
    ///
    /// Each refusal comes as `TxnError::Rejected`, in this order (which error
    /// wins): `DocNotRegistered` → `NotOwner` (the in-txn ω gate) →
    /// `PublishedTarget` (above) → `ArrangementMoved` (the typed state is
    /// below the landing arrangement's last change, above) → `EmptyContent`
    /// → `NotContentSubspace`
    /// (`at.subspace ≠ s_C`) → `OutOfBounds` (the arrangement does not admit
    /// `at.ordinal` as a placement boundary — Valid(First)InsertionPosition,
    /// so ordinal = 1 when n_C = 0). Then, per maximal run of single-byte
    /// values or atom in the order given, `Mint` (the content mint, a range
    /// for an ispan) → `Content` (the byte write, a stretch for an ispan), with the
    /// first to fail deciding. Last, `ListTooLong`: the placement would
    /// leave the content list it lands in longer than
    /// [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS) — the list cap, read
    /// off the transaction's working state once the placement is staged,
    /// so the count is the one the fold made; the refusal ends the
    /// transaction, which discards the mints, the writes and the placement
    /// together, and nothing is written. The kernel's own failures —
    /// `OverBudget`, `Unencodable`, `Durability`, `Poisoned` — come back as
    /// `transact_attested` returns them.
    ///
    /// Neither per-value verdict is one an honest request can earn on a
    /// correct store: `Mint(MintError::HomeNotRegistered)` cannot arrive past
    /// the gate above and is M3's own boundary discharge;
    /// `Mint(MintError::Gate)` is the inc gate M3 routes defensively, which M3
    /// states no input and no state reaches, corrupted or not;
    /// `Content(AlreadyStored)`, and a stretch's `Content(Overlap)`, cannot
    /// occur in production at all — M3 mints fresh and M5 writes once, which
    /// is the argument `stage_write` and `stage_stretch` make for keeping the
    /// guard; and `Content(EmptyStretch)` never arrives, since no empty ispan is
    /// flushed. All are defensive, as the shot's and VERSION's mints are.
    pub fn insert(
        &self,
        caller: Caller,
        doc: &Address,
        at: VPos,
        values: Vec<Val>,
        deposit: Deposit,
        as_of: AsOf,
    ) -> Result<(Address, Seq), TxnError<InsertError>> {
        // The content chain's key, and — for a declared deposit, which reads
        // the version chain's frontier to find where it lands — the head's
        // (`head_lock_key`), so the landing decided inside cannot move under
        // it. Both are arithmetic on the request.
        let mut keys = vec![M3State::content_lock_key(doc)];
        let declared_type = match &deposit {
            Deposit::Undeclared => None,
            Deposit::Declared(ty) => {
                keys.push(head_lock_key(doc));
                Some(ty)
            }
        };
        // The attested arm (signed ops): `transact` itself where this handle
        // carries no attestation, else the same commit with its marker's
        // signature slot filled.
        self.kernel.transact_attested(&keys, self.attest, |stg| {
            gate_write(
                stg.working().m3(),
                caller,
                doc,
                InsertError::DocNotRegistered,
                InsertError::NotOwner,
            )?;
            // PUB-6.36 slot 5: on a registered, owned target, the
            // published-target refusal — cleared only by a deposit declared
            // under a type the deposit class holds (PUB-2.11, RES-249/261) at
            // a fresh position (PUB-2.59, PUB-9.13) of the arrangement the
            // deposit lands in: the head member's, or the document's own
            // while it has none (PUB-2.66). Which arrangement the insert
            // lands in is decided with the refusal, one case at a time.
            let surface = {
                let world = stg.working();
                let m3 = world.m3();
                if !published_target(m3, doc) {
                    // Private: the declaration is inert, whatever it names,
                    // and the insert edits the arrangement named.
                    doc.clone()
                } else if let Some(ty) = declared_type {
                    // The class test: a membership compare against M5's own
                    // build-time set, reading nothing. A declaration naming
                    // any other type answers as an undeclared append does.
                    if !deposit_class_types().contains(ty) {
                        return Err(InsertError::PublishedTarget);
                    }
                    // The chain's frontier, read under the head key pushed
                    // above — the one insert a published document admits.
                    let surface = deposit_surface(m3, doc);
                    if !world.m5().names_fresh_content_position(&surface, &at) {
                        return Err(InsertError::PublishedTarget);
                    }
                    surface
                } else {
                    return Err(InsertError::PublishedTarget);
                }
            };
            // The stale-edit refusal (skep #442), keyed on the arrangement
            // the insert lands in, ahead of every shape check.
            if let Some((as_of, current)) =
                arrangement_moved(stg.working().m5(), &surface, as_of)
            {
                return Err(InsertError::ArrangementMoved { as_of, current });
            }
            if values.is_empty() {
                return Err(InsertError::EmptyContent);
            }
            if !at.is_content() {
                return Err(InsertError::NotContentSubspace);
            }
            if !stg.working().m5().admits_content_boundary(&surface, &at.ordinal) {
                return Err(InsertError::OutOfBounds);
            }
            // The coalescing walk (the op's doc), which the edit shares: a
            // one-byte value joins the pending run; an atom flushes the run
            // as one stretch, then stages its own pair; the ispan left at the
            // end flushes too.
            let mut ispans: Vec<Ispan> = Vec::new();
            allocate_values_for_placement::<_, InsertError>(stg, doc, values, &mut ispans)?;
            // The placement's start is the first address minted: the
            // accumulator only ever widens an ispan rightwards or opens a new
            // one after it, so the first ispan's start is the first mint.
            let start = ispans
                .first()
                .expect("EmptyContent guard ⇒ at least one value ⇒ at least one ispan")
                .i_start()
                .clone();
            stg.push(
                M5Rec::ContentPlace {
                    doc: surface.clone(),
                    at: at.ordinal,
                    ispans,
                }
                .into(),
            );
            // The list cap, on the list the placement leaves.
            if let Some(ispans) = past_list_cap(stg.working().m5(), &surface) {
                return Err(InsertError::ListTooLong { doc: surface, ispans });
            }
            Ok(start)
        })
    }
}
