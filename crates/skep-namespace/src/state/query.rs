//! §C, beneath [`M3State`]: the queries — pure reads off any M2 snapshot.
//!
//! They write nothing, and all of them live here but the two peeks, which
//! call a mint and so live in `mint`, and the addresses `ns` builds: the
//! two slots a chain opens at, and an account's well-known slots. Entity
//! membership (§2), the two chain-end reads that
//! read a frontier directly (`has_documents`, `latest_version`), the
//! publication map's point read and its walk, the principal registry's
//! reads, its walk and the ω resolver (§5), and [`prefix_contains`], which
//! answers where an address sits and never who may write it. An
//! `impl M3State` child of `state`: it reads the slice's private fields the
//! way a child does, and keeps the one chain-membership decision
//! (`is_chain_member`) and the one ω walk (`omega`) private to itself, so
//! every other reader goes through a method that states its contract.

use std::ops::Bound::{Excluded, Unbounded};

use num_traits::Zero;
use skep_address::{is_prefix, ordinal, validate, Address, Level, Tumbler};

use super::M3State;
use crate::ghost::ghost_floor;
use crate::ns::{
    document_ns, is_document_ns, is_named_slot, is_reserved_slot, namespace_of, nth_in, version_ns,
};
use crate::record::PrincipalId;

// ---------------------------------------------------------------------------
// §C Queries (pure; read off any M2 snapshot; write nothing) + §2 membership.
// ---------------------------------------------------------------------------

/// Returns whether `prefix ≼ a`: the containment test (O1).
///
/// It is pure, total, decidable from the two addresses alone, consulting no
/// registry state and needing no coordination. It answers where an address
/// *sits*, not who may write it: authorization is
/// [`M3State::is_effective_owner`] (ω, longest match), because several
/// principals' prefixes contain the same address — §5.
pub fn prefix_contains(prefix: &Address, a: &Address) -> bool {
    is_prefix(prefix.tumbler(), a.tumbler())
}

impl M3State {
    /// Returns whether `a` is a member of its own chain.
    ///
    /// It is the §2 decision behind [`M3State::is_allocated`] (and so behind
    /// [`M3State::entity_level`]), settled by decomposing and comparing
    /// against the frontier. The membership-correctness invariant: every
    /// T4-valid `a` with a parent is *exactly* the slot `c_{ordinal(a)}` of
    /// its decomposed `(parent, g)` namespace (ASN-0040 `S(p, d)` canonical
    /// form; T4b unique-parse), so `a` is a member — `a ∈ {c_{floor+1}..cₘ}` —
    /// iff `floor < ordinal(a) ≤ m`, where the floor is 0 everywhere but the
    /// ghost content namespace — genuine chain membership with no false
    /// positives, not an approximation.
    /// The code spells that interval, and both of its ends absorb their edge
    /// case: where the floor is zero the lower bound is free, because T4
    /// forbids a trailing zero and `ordinal` reads the last component, so the
    /// [`Address`] type carries a positive ordinal; and an absent frontier is
    /// `m = 0`, which no positive ordinal is ≤. The ghost exclusion is
    /// permanent: the five ghost tumblers answer unallocated on every board
    /// forever ([`ghost_floor`] — nothing exists at a reserved type address),
    /// however far the chain past them has advanced.
    ///
    /// One part of one chain family is answered off another map. A document
    /// number of the reserved block — a slot of an account's document chain
    /// past its doc 1 and below [`FIRST_ORDINARY_DOCUMENT`] — is never
    /// answered by the count, which steps over the block: under a count at
    /// or past the block's end the interval would call every slot a member.
    /// A slot is a member iff it is a named slot and the publication map
    /// holds its document — the entry the fold writes in the step that
    /// places a document there, and writes for nothing else at that address
    /// ([`M3State::apply_m3`]). So a slot no record filled answers
    /// unregistered, a filled one registered, and a slot that is not named
    /// unregistered on every slice, one decoded from a corrupted checkpoint
    /// included: the name is tested ahead of the map. Doc 1 and every number
    /// from [`FIRST_ORDINARY_DOCUMENT`] on are answered by the interval, as
    /// every other chain's slots are.
    ///
    /// [`FIRST_ORDINARY_DOCUMENT`]: crate::FIRST_ORDINARY_DOCUMENT
    fn is_chain_member(&self, a: &Address) -> bool {
        let Some(key) = namespace_of(a) else {
            return false; // parentless only for a 1-component node — the callers' Node arm
        };
        let n = ordinal(a.tumbler()); // &Nat — compare BY REFERENCE (BigUint is not Copy)
        if is_document_ns(&key) && is_reserved_slot(n) {
            return is_named_slot(n) && self.publication.contains_key(a);
        }
        *n > ghost_floor(&key) && self.frontiers.get(&key).is_some_and(|m| n <= m)
    }

    /// Returns whether `a` exists in the name space (§2).
    ///
    /// It is the allocation oracle: `true` iff `a` was minted on the chain of
    /// any namespace, content/link included, or, for a node, is held in the
    /// node registry: Σ₀'s root `[1]`, the system node genesis's seed admits,
    /// and every node `register_node` admitted (node addresses are never
    /// minted here — ASN-0047 NodeBaptism originates them outside the
    /// docuverse). Ghost principle (B3): it reflects *allocation*, never
    /// byte-presence — a registered-empty document is a valid, addressable
    /// ghost; content existence is M4's separate axis, and a check that
    /// content exists asks M4, never this read. E is append-only, so a `true`
    /// answer is permanent (B0/P1) on every slice the fold produces: the one
    /// record that could set a frontier back — an `Allocate` or a range staged
    /// where [`M3Rec::Allocate`] forbids — [`M3State::apply_m3`] refuses, on
    /// every build, and a publication entry, which is what registers a
    /// document at a well-known slot, is never removed.
    ///
    /// A document number of the reserved block — past an account's doc 1 and
    /// below [`crate::FIRST_ORDINARY_DOCUMENT`] — is allocated only where a
    /// record placed a document at it, and only a named slot can hold one
    /// (the mailbox design §2). A slot nothing has filled answers `false`
    /// however many documents the account has minted past the block, so an
    /// address there can be named, and linked to, before anything stands at
    /// it.
    ///
    /// An element is allocated only on one of two chains: its document's
    /// content chain, `d·0·1·n`, or its link chain, `d·0·2·n` — the only
    /// element chains any mint builds, and the allocator refuses to issue any
    /// other element. Every other element address — subspace 3 and above, a
    /// subspace base `d·0·s`, a deeper field `d·0·s·x·n` — answers `false` on
    /// every slice M3's own ops produce, on every board running this format.
    /// Type names are spelled there — the commons vocabulary's, in subspace 3
    /// of [`crate::ghost_home_document`] (AUTH-7.1 horn B), and any a client
    /// spells in a document's subspace 3 — and their unreachability
    /// (AUTH-3.70) rests on it, as the five ghost tumblers rest on the floor.
    ///
    /// [`M3Rec::Allocate`]: crate::M3Rec::Allocate
    pub fn is_allocated(&self, a: &Address) -> bool {
        match a.level() {
            Level::Node => self.nodes.contains(a),
            // The general decompose-and-compare over all non-node levels
            // (incl. Element): a content/link element [d.0.s.n] has parent
            // b_C(d)/b_L(d) at the same tier, so g = 1 and the key is its
            // true content/link namespace.
            Level::Account | Level::Document | Level::Element => self.is_chain_member(a),
        }
    }

    /// Returns `Some(level)` iff `a` is a registered *entity* (zeros ≤ 2).
    ///
    /// `None` for an element or an unregistered address. An entity is an
    /// allocated address below the element tier: content and link elements
    /// *are* allocated but are not in E, so ask [`M3State::is_allocated`]
    /// about those. [ASN-0047 E]
    pub fn entity_level(&self, a: &Address) -> Option<Level> {
        (a.level() != Level::Element && self.is_allocated(a)).then_some(a.level())
    }

    /// Returns whether `entity_level(a) == Some(Document)`.
    ///
    /// It is the edit/home precondition seam for M5/M7, and the ⟨⟩-vs-fail
    /// bool for M6/M8.
    pub fn is_registered_document(&self, a: &Address) -> bool {
        self.entity_level(a) == Some(Level::Document)
    }

    /// Returns whether `entity_level(a) == Some(Account)` (P8/CND.pre).
    ///
    /// It is the account-hood precondition: what [`M3State::mint_document`]
    /// gates on, what `create_new_document` and `fork` reach through it, and
    /// the account-hood test the credential fold (AUTH-2.33) and the key-set
    /// read (AUTH-6.19) ask. It is not `delegate`'s parent gate, which is the
    /// account mint's own and admits a registered node or account — a node
    /// parent being the ordinary case, since the first delegate under a node
    /// has one. The account twin of [`M3State::is_registered_document`],
    /// published for the same reason: the question is asked from outside M3,
    /// and spelling it as a comparison against an `Option<Level>` makes every
    /// caller import M1's tier enum and choose between `.is_some()` (any
    /// entity — what `register_node`'s freshness gate wants) and this.
    pub fn is_registered_account(&self, a: &Address) -> bool {
        self.entity_level(a) == Some(Level::Account)
    }

    /// Returns whether `account` holds a document its counter handed out.
    ///
    /// That is whether it holds its doc 1, the first the counter hands out:
    /// AUTH-3.68's `has_documents(account)`, and the premise of the create
    /// path's two first-mint rules — the empty-account rule (PUB-8.21), and
    /// the mailbox rule, an account's first mint creating its mailbox in the
    /// same commit (the mailbox design §3). The frontier of the account's
    /// `(account, 2)` chain is the last number its counter handed out, so the
    /// account holds its doc 1 iff that frontier exists and is nonzero — one
    /// lookup on the key [`M3State::mint_document`] reads; a zero count,
    /// representable only off a corrupted checkpoint, is an empty chain, as
    /// [`M3State::latest_version`] reads it. A document at a well-known slot
    /// moves no count, so an account that holds a slot and no doc 1 answers
    /// `false`, and its next create is still its doc 1, born published by that
    /// rule. `false` off the account tier, where no document chain is anchored
    /// — the tier gate is what makes the key the document chain's, since
    /// `(N, 2)` under a node is the account chain — and, on every state M3's
    /// own ops produce, for an unregistered account, whose chain is empty
    /// because `mint_document` refuses one (P8). It reads the chain and not the
    /// registry, like `latest_version`: P8 is a producer invariant the fold
    /// does not re-check, so off it — a document folded under an account no op
    /// registered — this answers the chain, and whether the account is
    /// registered stays the caller's question
    /// ([`M3State::is_registered_account`]). Asked by
    /// [`crate::Namespace::create_new_document`] under the held document-chain
    /// key, once for both of its rules, and by the daemon's gates off a
    /// snapshot — its three mint doors, the publish-class gate and the
    /// pre-claim gate; answered here so that neither reassembles it.
    pub fn has_documents(&self, account: &Address) -> bool {
        account.level() == Level::Account
            && self
                .frontiers
                .get(&document_ns(account))
                .is_some_and(|m| !m.is_zero())
    }

    /// Returns the latest member of `source`'s version chain `(source, 1)`.
    ///
    /// It is `c_m` for the chain's frontier `m`, spelled by the one
    /// slot-by-ordinal helper (`nth_in`) at `m` — or `None` when the chain
    /// holds no member yet. [M5: the trunk head a bare document address
    /// floats to, PUB-2.49/PUB-2.53, and the head/older distinction the
    /// publish shot decides at commit, PUB-2.39] A pure frontier read off any
    /// snapshot: the chain is contiguous from 1 (B1) and never loses a member
    /// (B0), so a `Some` never regresses across snapshots — a later read
    /// answers the same member or a later one. The chain's other end, the
    /// slot it opens at, is [`first_version_address`].
    ///
    /// Total. `None` off the document tier, because no other tier anchors a
    /// version chain — the same key under an account is the sub-account chain
    /// (Conflicts §8), whose members are not versions of anything — and for
    /// a document-tier address whose chain has no member, registered or not.
    /// PUB-6.37's polarity — registration precedes every chain read — stays
    /// the caller's for the reason it is on [`M3State::published`]: an
    /// unregistered address is answered by the registration check, and a
    /// `None` here says only that the chain is empty.
    ///
    /// [`first_version_address`]: crate::first_version_address
    pub fn latest_version(&self, source: &Address) -> Option<Address> {
        if source.level() != Level::Document {
            return None;
        }
        let key = version_ns(source);
        let m = self.frontiers.get(&key).filter(|m| !m.is_zero())?;
        Some(nth_in(&key, m).expect("k = 1 passes TA5a on every anchor"))
    }

    /// Returns `published(doc)`, the bit `doc`'s minting `Allocate` journaled.
    ///
    /// This is the engine's one definition of a document's publication state
    /// (PUB-kickoff D1; PUB-1.68, PUB-7.8), read off the publication map at
    /// one point lookup — the record-lookup cost the PUB pack names for a
    /// build answering off M3's document records (§5.5), and the map the
    /// engine's derived exception set (PUB-7.5) is a membership index over. A
    /// version address answers its own member's bit; projecting a member to
    /// its document ahead of a gate (PUB-2.15) is the caller's address
    /// arithmetic, not this read's.
    ///
    /// **Precondition.** `doc` is a registered document: callers gate on
    /// [`M3State::is_registered_document`] first (PUB-6.37: registration
    /// precedes publication, and an unregistered address is answered by the
    /// registration check and by nothing here). On any slice M3's own fold
    /// produced, every registered document has an entry: the allocation
    /// record that registers it carries the bit, the fold writes both in one
    /// step, and it refuses, on every build, the jumped `Allocate` that would
    /// register documents no record names.
    ///
    /// `false` for a missing entry is the fail-private direction (PUB-1.1),
    /// and it answers two different absences. An unregistered address has no
    /// allocation record, so what this returns for one is no answer at all —
    /// a caller that reads it has skipped the gate. A registered document with
    /// no entry is the other, and it is not a caller's bug: it is reachable
    /// only off a decoded checkpoint, a document chain whose count runs past
    /// the documents this map holds — the fold refuses, on every build, the
    /// jumped `Allocate` that would build one live — and is the case
    /// [`M3State::documents`] states has no remedy here. This read answers it
    /// private. A derived index that stores the unpublished side and answers
    /// by membership miss inverts that, and should say so where it is built.
    ///
    /// **Immutable.** No M3 function changes a document's bit after its mint —
    /// there is no publication transition, in either direction (PUB-1.9,
    /// PUB-1.68), and the publish shot changes none either: it mints a new
    /// member of a version chain, born published.
    pub fn published(&self, doc: &Address) -> bool {
        self.publication.get(doc).copied().unwrap_or(false)
    }

    /// Returns each registered document with its publication bit.
    ///
    /// They come in address order: the enumeration of the publication map
    /// [`M3State::published`] reads one entry of. One entry per registered
    /// document, versions included, on any slice M3's own fold produced: the
    /// allocation record that registers a document carries its bit,
    /// [`M3State::apply_m3`] writes both in one step and refuses, on every
    /// build, the jumped `Allocate` that would register documents no record
    /// names, and nothing else writes here. A checkpoint is bytes, so a reader
    /// that must not fail-stop on a corrupted one re-asks
    /// [`M3State::is_registered_document`] per entry, as the engine's seed
    /// does. The order is the `OrdMap`'s — a function of the contents, so two
    /// boards with one history enumerate alike, and the walk's back end is
    /// the address-greatest entry, which address order does not make the
    /// newest: a version of doc 1 sorts between doc 1 and doc 2, whichever
    /// was minted first. Double-ended and exact-size, as a map walk is in std
    /// — `.rev()` and `.len()` are the hidden type's own, promised rather
    /// than hidden, so that end and the document count each cost one call
    /// and no walk.
    ///
    /// The fold-produced scope is load-bearing in one direction only. A
    /// decoded checkpoint can hold a registered document with no entry — a
    /// document chain whose count runs past the documents this map holds —
    /// and that direction has no remedy here: the claim relates the frontier
    /// map to this one, which no per-entry door can settle, and checking it at
    /// load would mean expanding every document chain to its members, the
    /// Θ(documents) cost B1's compression exists to avoid. What a reader owes
    /// is the polarity.
    /// [`M3State::published`] answers `false` for a missing entry, which is
    /// fail-private; an index that stores the unpublished side and answers by
    /// membership miss inverts that, so a document this walk omits reads
    /// published there. A derived index built by addition over this walk
    /// inherits the open direction and should say so where it is built.
    ///
    /// Published for the reader that cannot ask per address: a derived index
    /// over the bit (the engine's exception set, PUB-7.5 — PUB-7.7's seed
    /// half) and a rendering of the map. Both would otherwise rebuild this
    /// walk from the slice's serde form by a private field name, which no
    /// compiler edge protects. A third reader walks it too: the daemon's
    /// commit classifier, naming the version member a commit minted.
    pub fn documents(
        &self,
    ) -> impl DoubleEndedIterator<Item = (&Address, bool)> + ExactSizeIterator + '_ {
        self.publication
            .iter()
            .map(|(doc, published)| (&**doc, *published))
    }

    /// Returns the Π entry with the longest prefix covering `a` (§5).
    ///
    /// It is ω's resolution step — the one walk. [`M3State::effective_owner`]
    /// projects the id, [`M3State::effective_owner_prefix`] the prefix,
    /// [`M3State::effective_owner_pair`] hands the entry back whole, and
    /// [`M3State::is_effective_owner`] compares. `effective_owner` states the
    /// walk's cost and filter as a guarantee and the other three inherit
    /// them; the `principals` range-walk upgrade lands here once, serving all
    /// four, and the reasons for the walk's shape are below.
    ///
    /// The walk is over Π, keeping the longest covering prefix — the reference
    /// form the design names — and never over `a`'s own reconstructed
    /// prefixes. That is a cost decision, and it is load-bearing: `a` arrives
    /// from a caller, and T4 bounds its zero pattern but not its depth, so a
    /// per-candidate walk would do work quadratic in a length the caller
    /// chooses (an account-tier `[1, 0, 1, 1, …]` has an admissible candidate
    /// at every length, and rebuilding each one clones its components), while
    /// `create_new_document` and `delegate` both evaluate ω in-closure under
    /// the held global `M3State::principals_lock_key`. Here the work is
    /// `Σ_{p ∈ Π} |p|` component comparisons, and the walk's only heap use is
    /// its iterator's path through Π's tree — never a copy of `a` — so a deep
    /// probe costs no more than a shallow one and neither costs O(#allocated).
    ///
    /// But the walk visits every seat, and the gates that admit a seat do not
    /// bound how many there are. Every account holder is ω of its own
    /// sub-account chain, and a session as an account that holds no keys of
    /// its own opens with the keys of the nearest keyed account above it
    /// (AUTH-4.30 (i)), so one key holder can seat principals in breadth and
    /// in depth — one durable delegation each, with no other party's consent,
    /// and permanently (O12). The walk is therefore Θ(|Π|) per call, with |Π|
    /// a number any key holder can raise, and a reader that takes ω per
    /// request pays it per request; nothing in M3 bounds |Π|
    /// ([`crate::Namespace::delegate`] names whose bound it is). And the cost
    /// is per call, so a caller that takes one ω per entry of a walk pays the
    /// product — an index built that way over [`M3State::documents`] costs
    /// Θ(entries · |Π|) each time it is built — which is why a registered
    /// document's owner has a read of its own, [`M3State::account_seat`], one
    /// lookup where this is a walk. The rest lands with the `principals`
    /// range-walk upgrade, which must not stand on `OrdMap::get_prev` or
    /// `get_next`: im 15.1.0's `lookup_prev`/`lookup_next` return a child
    /// node's answer as-is, so once Π outgrows one 64-key leaf, a child holding
    /// no key on the near side answers `None` where the parent's separator key
    /// is the neighbour — a false `None` in an ownership oracle. The
    /// integration suite holds ω to [`M3State::account_seat`]'s exact lookup
    /// over a Π past one leaf, at every seated account's doc-1 slot `A·0·1` —
    /// the first address past that seat in key order, where such a `None`
    /// falls when the seat is a separator.
    ///
    /// The tier filter is O1a, and it is a refusal rather than an
    /// optimisation. O1a is a producer invariant (genesis plus `delegate`'s
    /// hoisted `NotAccountTier` gate), so a below-tier entry is unreachable
    /// through the ops and representable only in a corrupted checkpoint — and
    /// ω is the one reader whose answer to such an entry would be a pass,
    /// which is why ω is the one reader that refuses it. The other readers of
    /// Π need no filter: [`M3State::has_principal_strictly_under`] already
    /// answers a rejection when it sees one, [`M3State::account_seat`] looks
    /// up an account-tier key and so never meets one, and
    /// [`M3State::principal_prefix`] and [`M3State::principals`] answer the
    /// registry verbatim — a prefix every mint that could receive it then
    /// refuses on its own tier gate. No tie is possible here: two prefixes of
    /// one address have different lengths, and Π is prefix-injective.
    fn omega(&self, a: &Address) -> Option<(&Address, PrincipalId)> {
        self.principals
            .iter()
            .filter(|(p, _)| {
                matches!(p.level(), Level::Node | Level::Account) && prefix_contains(p, a)
            })
            .max_by_key(|(p, _)| p.tumbler().len())
            .map(|(p, id)| (&**p, *id))
    }

    /// Returns ω(a), *who* owns `a`, as the owning id (§5; ASN-0042 O2/O3/O5).
    ///
    /// It is the longest-prefix match over Π. A pure prefix query — valid even
    /// when `a` is not (yet) allocated. One projection of the single Π walk
    /// [`M3State::effective_owner_prefix`] shares, and the authorization
    /// predicate [`M3State::is_effective_owner`] is stated in terms of this
    /// one.
    ///
    /// **Cost.** One walk of Π: `Σ_{p ∈ Π} |p|` component comparisons, and
    /// heap use that does not grow with `a`, however deep it is, so a probe a
    /// caller made deep costs no more than a shallow one — but every call is
    /// Θ(|Π|), and |Π| is a number any account holder can raise
    /// ([`crate::Namespace::delegate`] says how); the bound is per call, so
    /// one ω per entry of a walk pays the product. A seat below the account
    /// tier — representable only off a corrupted checkpoint — is never the
    /// answer (O1a). Who owns a registered document or account is
    /// [`M3State::account_seat`]'s question: the same seat by one lookup.
    ///
    /// For *whether* a given id owns `a` — the authorization question — ask
    /// [`M3State::is_effective_owner`], which settles it without naming the
    /// owner.
    pub fn effective_owner(&self, a: &Address) -> Option<PrincipalId> {
        self.omega(a).map(|(_, id)| id)
    }

    /// Returns ω(a) as the prefix rather than the id.
    ///
    /// It is the node or account address the effective owner is seated at
    /// (§5; ASN-0042 O2/O3). Same walk, same tier filter, same cost as
    /// [`M3State::effective_owner`] — this is its other projection, and it is
    /// published because the composition a caller would otherwise write,
    /// `principal_prefix(effective_owner(a))`, is two scans and is the same
    /// answer only while Π is id-injective, which is a producer invariant
    /// (`delegate`'s `DuplicateId` gate) that [`M3State::apply_m3`] does not
    /// re-check. Here the prefix *is* the entry ω matched, so the two cannot
    /// come apart. A caller that needs the principal as well asks
    /// [`M3State::effective_owner_pair`], which answers both off this one
    /// walk.
    ///
    /// **For a registered document, its own account.** ASN-0042's O6 promises
    /// only containment — every owner sits at or above an address's account,
    /// `pfx(ω(a)) ≼ acct(a)` — and its own worked example owns a document
    /// element from above its account, under a sub-account baptized with no
    /// principal of its own (ASN-0042's "organizational namespace"). M3 makes
    /// the containment an equality for every registered document, on any
    /// state its own ops produce: the document's own account holds a seat
    /// ([`M3State::account_seat`] states why), and no node- or account-tier
    /// prefix of the document is longer than its account. So for a registered
    /// document this answers the account it lies in — never `None`, never the
    /// node above it, never an ancestor account. That account is the
    /// document's owner account, and [`M3State::account_seat`] is its read:
    /// the same seat by one lookup, answering `None` rather than an ancestor
    /// where the account holds no seat. Ask ω for the covering owner of an
    /// arbitrary address.
    pub fn effective_owner_prefix(&self, a: &Address) -> Option<&Address> {
        self.omega(a).map(|(prefix, _)| prefix)
    }

    /// Returns ω(a) unprojected: the Π entry ω matched, as the pair.
    ///
    /// It is the node or account address the effective owner is seated at and
    /// the principal seated there (§5; ASN-0042 O2/O3). Same walk, same tier
    /// filter, same cost as [`M3State::effective_owner`]: this is that one
    /// walk's whole answer, where the two projections beside it each keep
    /// half.
    ///
    /// The read for any caller that needs both halves of one entry — the seat
    /// and who sits there, or whether a given id does. Asking
    /// [`M3State::effective_owner_prefix`] and then
    /// [`M3State::effective_owner`] or [`M3State::is_effective_owner`] gets
    /// the same answer off one snapshot but walks Π twice — twice the cost
    /// [`M3State::effective_owner`] states. `None` is exactly the projections'
    /// `None`: no node- or account-tier seat contains `a`, so the two halves
    /// are absent together by construction.
    ///
    /// The owner-of-address read (AUTH-6.37) is one such caller: it reads
    /// `prefix == a` as an account's allocation test and needs the principal
    /// seated *at* that prefix. For an account the test is sound because its
    /// seat is its allocation ([`crate::Namespace::delegate`]); at every other
    /// tier it is no allocation test, since a node `register_node` admitted
    /// and every minted document are seated nowhere. A caller holding a
    /// registered document or account and asking who owns it asks
    /// [`M3State::account_seat`] instead: the same pair by one lookup, where
    /// this walks Π.
    pub fn effective_owner_pair(&self, a: &Address) -> Option<(&Address, PrincipalId)> {
        self.omega(a)
    }

    /// Returns the owner of a registered document or account, by one lookup.
    ///
    /// It is the seat at `a`'s own account, `acct(a)` — the prefix of `a`
    /// through its user field, `N·0·U` — and the principal seated there, found
    /// by one point lookup in Π. `None` when no principal is seated exactly
    /// there, and for a node address, which has no account. Never a walk: the
    /// work is one copy of `acct(a)` — none of the document or element fields
    /// past it — and O(log |Π|) comparisons, where every ω reader pays
    /// Θ(|Π|).
    ///
    /// It answers for every registered document and every registered account,
    /// on every state M3's own ops produce, because M3 allocates no account
    /// without its seat — an account's seat is its allocation
    /// ([`crate::Namespace::delegate`]) — and every registered document, a
    /// version included, lies in a registered account:
    /// [`M3State::mint_document`] mints only under a registered account (P8)
    /// and [`M3State::mint_version`] only under a registered document. So
    /// this is a document's owner account and the principal seated there —
    /// what the doc-metadata read reports (PUB-8.12), the engine's draft memo
    /// keeps (PUB-7.5) and its grant admission names as issuer (PUB-5.19) —
    /// and it is the read for that question whether a reader asks it once or
    /// once per entry of a walk over the store, where one ω per entry would
    /// cost Θ(entries · |Π|), each factor grown by one write apiece.
    ///
    /// Wherever it answers, it answers ω: no node- or account-tier prefix of
    /// `a` is longer than `acct(a)`, so a seat *at* `acct(a)` is the longest
    /// covering one, and this equals [`M3State::effective_owner_pair`]. Where
    /// the two differ, `a` is a node or `acct(a)` holds no seat, and this
    /// answers `None` where ω climbs to an ancestor account or to the node:
    /// the fail-closed side, so an owner read from it is always the account
    /// `a` lies in. Where the question *is* the covering owner of an address
    /// whose own account holds no seat — `create_new_document`'s and
    /// `delegate`'s authorization — ask ω.
    pub fn account_seat(&self, a: &Address) -> Option<(&Address, PrincipalId)> {
        let user = a.account_field()?;
        // `acct(a)` is the prefix of `a` through its user field: the node
        // field, its separator, then `U`.
        let len = a.node_field().len() + 1 + user.len();
        // That prefix of a T4-valid address is a T4-valid account — one
        // separator, both fields nonempty and zero-free, no trailing zero —
        // so the `Address` invariant discharges both `expect`s below. One
        // firing is a defect in this derivation and is reported as one: it is
        // never answered `None`, which here means no seat.
        let prefix = Tumbler::new(a.tumbler().iter().take(len).cloned())
            .expect("acct(a) is nonempty: a node field, its separator, then a user field");
        let account =
            validate(prefix).expect("acct(a) of a T4-valid address is a T4-valid account");
        self.principals
            .get_key_value(&account)
            .map(|(seat, id)| (&**seat, *id))
    }

    /// Returns whether the account seated at `seat` is ω of `a`, by one
    /// lookup where [`M3State::effective_owner_prefix`] walks Π.
    ///
    /// It is the question of a reader that holds the account and asks whether
    /// an address is its own, once for each of many addresses: the seat covers
    /// `a`, and no account is seated between the two. One lookup settles the
    /// second half, whatever the depth of `a`: an account is seated only under
    /// a registered parent ([`crate::Namespace::delegate`]), and every
    /// registered account holds its seat, so where the seat's own child on the
    /// way to `a` holds none, nothing beneath that child does. It agrees with
    /// ω on every state M3's own ops produce, and the suite holds it to that.
    ///
    /// **Precondition.** `seat` is an account that holds a seat.
    pub fn is_owned_from(&self, seat: &Address, a: &Address) -> bool {
        if !prefix_contains(seat, a) {
            return false;
        }
        let (depth, user) = (seat.tumbler().len(), a.account_field().unwrap_or_default());
        if a.node_field().len() + 1 + user.len() <= depth {
            return true; // `a`'s own account is the seat
        }
        let child = Tumbler::new(a.tumbler().iter().take(depth + 1).cloned()).expect("a seat's tumbler is nonempty");
        let child = validate(child).expect("an account's prefix of an account is an account, one component longer");
        !self.principals.contains_key(&child)
    }

    /// Returns whether `id` is the effective owner ω of `a`.
    ///
    /// This is the authorization predicate. An absent ω is not-owner, never a
    /// pass (§5; ASN-0042 O5).
    ///
    /// Every ω-gated op asks this rather than reassembling it from
    /// [`M3State::effective_owner`], and never [`prefix_contains`] — the
    /// ownership-divergence trap: π₀'s prefix `[1]` contains every account
    /// delegated under it, so containment is true for several principals at
    /// once, and only the longest match arbitrates. O2
    /// exclusivity is then a theorem given prefix-injectivity, which Π's key
    /// makes structural (O1b); id-injectivity (`DuplicateId`) makes the id
    /// comparison equivalent to comparing the principals themselves.
    pub fn is_effective_owner(&self, id: PrincipalId, a: &Address) -> bool {
        self.effective_owner(a) == Some(id)
    }

    /// Returns `pfx(id)`, the prefix the principal with `id` is seated at.
    ///
    /// It is the projection the id-centric ops (`fork`, `delegate`) and the
    /// M5→M3 cross-owner-VERSION seam need, since `principals` is keyed by
    /// prefix, not id: an O(|Π|) scan, not a point lookup (the §5 scan) — and
    /// |Π| is unbounded, since O1a bounds a seat's tier and not how many seats
    /// one holder can create ([`crate::Namespace::delegate`] says how). The
    /// answer is the registry's own key, so the prefix a principal is seated
    /// at and the prefix it is reported at are one value. Single-valued
    /// because `delegate` enforces id-freshness (`DuplicateId`), so at most
    /// one principal carries any id (§5/§6). Value-stable across snapshots:
    /// prefixes are immutable (O13) and principals persist (O12), and the
    /// fold writes a seat only where none is held — so a caller that needs
    /// the prefix as a value says `.cloned()`, and one that only probes or
    /// forwards it pays nothing.
    pub fn principal_prefix(&self, id: PrincipalId) -> Option<&Address> {
        self.principals
            .iter()
            .find(|(_, pid)| **pid == id)
            .map(|(prefix, _)| &**prefix)
    }

    /// Returns every seat in Π (§5) with the principal seated there.
    ///
    /// They come in address order: the enumeration of the principal registry
    /// that ω walks, [`M3State::account_seat`] probes one entry of and
    /// [`M3State::principal_prefix`] scans by id. Verbatim, as
    /// `principal_prefix` answers: π₀'s node-tier seat at `[1]`, the system
    /// account genesis seats, every account [`crate::Namespace::delegate`]
    /// seated — and, off a corrupted checkpoint, a below-tier entry, which ω's
    /// O1a filter refuses and this walk does not. The order is the `OrdMap`'s,
    /// a function of the contents, so two boards with one history enumerate
    /// alike; double-ended and exact-size, as [`M3State::documents`] is, so
    /// `.len()` is |Π| at one call and no walk.
    ///
    /// The read for a caller that holds neither an address nor an id — one
    /// that names the seat a commit made by comparing this walk on the worlds
    /// either side of it, or one that renders the registry. Such a caller
    /// otherwise rebuilds Π from the account chains' frontiers and misses
    /// every seat beneath a node [`crate::Namespace::register_node`] admitted,
    /// which no frontier walk from the genesis seats reaches, since M3
    /// enumerates no nodes. Each walk is Θ(|Π|), and |Π| is a number any key
    /// holder can raise ([`crate::Namespace::delegate`] says how); the
    /// covering owner of an address is ω's question, the owner of a
    /// registered document or account [`M3State::account_seat`]'s, and where
    /// an id is seated `principal_prefix`'s.
    ///
    /// A comparison of two walks is one pass, never a search: both run in
    /// address order, and across a commit the later registry holds every seat
    /// of the earlier — the fold writes a seat once and removes none
    /// (O12/O13) — so the two walked in step leave exactly the seats the
    /// commit added, in Θ(|Π|). Searching one walk once per entry of the other
    /// gives the same answer at Θ(|Π|²), in a number any key holder raises one
    /// delegation at a time.
    pub fn principals(
        &self,
    ) -> impl DoubleEndedIterator<Item = (&Address, PrincipalId)> + ExactSizeIterator + '_ {
        self.principals.iter().map(|(prefix, id)| (&**prefix, *id))
    }

    /// Returns whether a registered principal sits strictly under `p`.
    ///
    /// It is §6 (iv)'s test. The extensions of `p` sort as one block
    /// immediately after `p` (T5), so one probe settles it: the first key
    /// after `p` is a strict extension iff any key is. No full scan, and no
    /// precondition: whether `p` is itself seated does not move the answer.
    pub(crate) fn has_principal_strictly_under(&self, p: &Address) -> bool {
        self.principals
            .range::<_, Address>((Excluded(p), Unbounded))
            .next()
            .is_some_and(|(first, _)| prefix_contains(p, first))
    }
}
