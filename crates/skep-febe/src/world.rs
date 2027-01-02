//! What M10 requires of the engine that assembles it.
//!
//! That is the world it reads — [`FebeWorld`] and its two capabilities,
//! [`ReadableWorld`] and [`PublicationWorld`] — and the factory it writes
//! through, [`Stores`]. The engine implements the two capabilities and the
//! four store accessors for its `World`, which the blanket impl below then
//! makes a `FebeWorld`; the binary supplies the one `Stores`.

use skep_address::Address;
use skep_arrangement::{HasM5, Vstream};
use skep_content::HasContent;
use skep_kernel::{Attestation, Kernel, WorldState};
use skep_links::{HasLinks, LinkWriter, Visibility};
use skep_namespace::{HasM3, Namespace, PrincipalId};

use crate::response::{EditionClaim, IssuedState};

/// *The* read predicate as a capability of M10's world (PUB-1.31, PUB-6.39).
///
/// M10 is generic over `W` and names no concrete `World`, so it reaches the
/// engine's derived predicate — published ∨ subtree ∨ grant — through this
/// one accessor.
///
/// `principal` is `None` for the guest (published alone). Implemented by the
/// engine's `World` (the exception set beside the grant fold). The struck
/// second form — handing readers the principal's account and grant set — is
/// deliberately absent: what threads down is this opaque `bool`, never the
/// sets behind it.
pub trait ReadableWorld {
    /// Returns whether `principal` may read `doc`, off this world.
    ///
    /// It is the world's own [`ReadPredicate`]: `readable(doc, principal)`
    /// off the world it is handed — the snapshot a read or the write door
    /// pins, or the working world a write's store hands its gate. `None` ⟹
    /// the guest (published documents only). Its whole contract — who asks it
    /// and how often, what it owes for an address no store has registered,
    /// the one departure the engine's `World` records, and where it is
    /// evaluated — is stated once, on [`ReadPredicate`].
    ///
    /// [`ReadPredicate`]: crate::ReadPredicate
    fn readable(&self, principal: Option<PrincipalId>, doc: &Address) -> bool;
}

/// The publication vocabulary as a capability of the world M10 reads.
///
/// It is classes whose membership is decided by a pinned type address, which
/// is the engine's knowledge and not this module's. Its own seam, beside
/// [`ReadableWorld`] rather than inside it, because the two answer unrelated
/// questions — one is the predicate the whole operation surface answers
/// through, these are class lookups each asked by one operation — and each
/// should be nameable by a consumer that wants only it. Three lookups: the
/// edition-claim class over a target, [`Op::EditionClaims`]'s input; the
/// grant fold's live any-principal index (PUB-8.47),
/// [`Op::UniversalGrants`]'s; and the grants one account wrote, each with the
/// fold's state (PUB-1289), [`Op::IssuedGrants`]'s.
///
/// [`Op::IssuedGrants`]: crate::Op::IssuedGrants
/// [`Op::EditionClaims`]: crate::Op::EditionClaims
/// [`Op::UniversalGrants`]: crate::Op::UniversalGrants
pub trait PublicationWorld {
    /// Returns the audit-view edition-claim lookup over `target` (PUB-8.46).
    ///
    /// It is every link of the edition-claim class whose `to` slot overlaps
    /// `target`'s subtree, unsuperseded (no operative ⟦supersedes⟧ successor,
    /// PUB-6.32), whether or not retracted, in link-address order.
    ///
    /// The two slots are judged by different regimes, which is why one word
    /// cannot serve for both. The `to` slot matches by overlap against the
    /// subtree, which is wider than denotation: asking about a document
    /// yields the claims on it and on its versions, and a `to` slot spanning
    /// the subtree without denoting an address in it is still a row. That
    /// width is the containment the lookup is for. Class membership is the
    /// other way, by denotation: the type slot is address-denoting and every
    /// address it denotes lies under the pinned edition type by prefix, so a
    /// slot that merely overlaps the class range is no member. A caller
    /// sizing this answer therefore reads the overlap and not a denotation
    /// count.
    ///
    /// **Precondition.** `target` is a registered document. M10 checks it and
    /// answers `DocNotRegistered` otherwise, so an implementer may assume
    /// document tier — and needs to, since the `to` range is `target`'s whole
    /// subtree and nothing narrows it by level: an account-tier target would
    /// range over every document under it, and a node-tier one over the
    /// store.
    ///
    /// Unfiltered by principal: M10 applies the home rule (PUB-6.13) per row,
    /// through the request's read predicate — off the same snapshot, unless a
    /// supplied [`ReadPredicate`] answers in the world's place — so the world
    /// answers the class and the front door the class the caller reads. The
    /// engine composes M7's own audit reads for it (`match_links`, `succs`,
    /// `is_active`) and names no type-vocabulary semantics of its own beyond
    /// the pinned address.
    ///
    /// [`ReadPredicate`]: crate::ReadPredicate
    fn edition_claims(&self, target: &Address) -> Vec<EditionClaim>;

    /// Returns each address past `past` at which the live any-principal index
    /// has something to answer, in address order, each once (PUB-8.47,
    /// PUB-3073, PUB-3076).
    ///
    /// Two things put an address among them: a standing share with every
    /// account stored there, whoever wrote it; and a share stored above it,
    /// over a prefix wider than its giver's own account, where the address is
    /// that account. The walk is read as it is taken, so that a page pays for
    /// the addresses it takes and for none behind them (PUB-3078), and `past`
    /// is cut at and never looked up. Principal-blind: the guest's empty answer
    /// is the front door's, which takes no walk for one.
    ///
    /// **The index, and never the answer set** (RES-258). An address that the
    /// first alone puts there is a row only where its ω owner is one of those
    /// who shared it, which the front door asks
    /// ([`PublicationWorld::nearest_who_shared_with_all`]; [`Op::UniversalGrants`]
    /// states the compare). Any account may write a share over what is not
    /// theirs, and such a record handed to a client as it stands would read as
    /// though a stranger had opened it (PUB-5.21's "must never").
    ///
    /// **What an implementer owes.** The rows are served in the order of this
    /// walk and each from one address of it, so both its order and that no
    /// address comes twice are relied on. So is this: every giver is a
    /// registered seat, a prefix M3's principal registry holds, and ω answers
    /// it at its own address. The fold takes each giver as ω of a grant's home
    /// and the registry only grows, so the engine meets it by construction;
    /// nothing on this side of the seam checks it.
    ///
    /// [`Op::UniversalGrants`]: crate::Op::UniversalGrants
    fn universal_places<'w>(&'w self, past: Option<&Address>) -> Box<dyn Iterator<Item = UniversalPlace<'w>> + 'w>;

    /// Returns, of the accounts with a standing share of exactly `prefix` with
    /// every account, the nearest that `prefix` is or lies in; `None` where none
    /// of them is one.
    ///
    /// The index's word, and a few looks in it, however many accounts have
    /// shared over the one address. Each of them is a registered seat, so ω of
    /// `prefix` is this one or none of them; which of the two is the front
    /// door's to ask.
    fn nearest_who_shared_with_all(&self, prefix: &Address) -> Option<&Address>;

    /// Returns the grants-class links of `account`'s doc 1 past `past`, in
    /// address order, each with the grant it is and the fold's state of it
    /// (PUB-1289).
    ///
    /// A link of the class that is no grant by its form is handed over too,
    /// with no grant, since a page is ended by the links it looked at
    /// (PUB-3051); a link of another type is not. The walk is read as it is
    /// taken, so that a page pays for its own links and for none behind them,
    /// and it is empty where the account has no doc 1. The state is the fold's
    /// word alone: whether the issuer owns what a grant names is M10's to ask,
    /// as it is of the index above. Principal-blind.
    fn issued_grants<'w>(&'w self, account: &Address, past: Option<&Address>) -> Box<dyn Iterator<Item = IssuedLink> + 'w>;
}

/// One link of the grants class in an account's doc 1, as
/// [`PublicationWorld::issued_grants`] hands it over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedLink {
    /// The link's address.
    pub at: Address,
    /// The grant it is; `None` where its form is no grant's: a withdrawal, or
    /// a record of neither kind.
    pub grant: Option<IssuedGrantRecord>,
}

/// What a grant of an account's doc 1 says, and the fold's state of it.
///
/// A record as it was written, and never an answer: M10 narrows it by who owns
/// what it names before a client sees it, as it does a [`UniversalPlace`], and
/// serves an [`IssuedGrant`](crate::IssuedGrant).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedGrantRecord {
    /// The document or the account that the grant names.
    pub content_prefix: Address,
    /// The one account it is to; `None` for every principal.
    pub grantee: Option<Address>,
    /// The state its `replaces` names: the withdrawal it follows. `None` where
    /// it names none, and where what stands there names no one state.
    pub replaces: Option<Address>,
    /// What the fold makes of it.
    pub state: IssuedState,
}

/// One address at which the grant fold's live any-principal index has
/// something to answer, as [`PublicationWorld::universal_places`] hands it
/// over.
///
/// A place in the index, never a row of an answer (RES-258): what is served is
/// [`UniversalGrant`](crate::UniversalGrant), and a place becomes one only by
/// who owns it. Borrowed, since an address may be as long as a request can
/// carry and a page looks at many that are no rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UniversalPlace<'w> {
    /// The address: a document's or an account's.
    pub at: &'w Address,
    /// Whether the address is an account that has shared something wider than
    /// itself, which opens what that account owns and is answered here. A share
    /// may be stored at the address as well.
    pub from_above: bool,
}

/// The world the front door dispatches over.
///
/// It is M2's fold contract plus every upstream accessor, since M10 reaches
/// all four store slices — the widest bound set in the engine, and M10's own
/// slice count is zero (Engine Composition Contract — no state, no record
/// variant, no fold). The two publication seams join the set:
/// [`ReadableWorld`], off which every read builds its per-request
/// `Fn(&Address) -> bool` unless a [`ReadPredicate`] is supplied, and
/// [`PublicationWorld`], which the edition-claim and any-principal reads ask
/// (PUB-8.47).
///
/// Named for the reason M6 names `RetrievalWorld` and M7 `LinkWorld`: one
/// word for the seam, so a consumer generic over the same world writes one
/// bound rather than every trait beneath it. Blanket-implemented, so an
/// engine that implements the accessors gets this for free; the record lift
/// each write path needs (`W::Record: From<M3Rec>` and its four siblings)
/// stays on the impl that requires it.
///
/// [`ReadPredicate`]: crate::ReadPredicate
pub trait FebeWorld:
    WorldState + HasM3 + HasM5 + HasLinks + HasContent + ReadableWorld + PublicationWorld
{
}
impl<
        W: WorldState + HasM3 + HasM5 + HasLinks + HasContent + ReadableWorld + PublicationWorld,
    > FebeWorld for W
{
}

/// The injected acquisition path for the three transact-driving store drivers.
///
/// Each is a store-driver handle (§Public interface). The binary/engine
/// builds the one production impl; M10 names only this trait and the
/// published handle *types*, acquiring a driver per-op. Reads, snapshots,
/// `current_seq`, and the latent composite go through [`Stores::kernel`]. The
/// one question a write asks of the factory before it acquires a driver —
/// whether the kernel still accepts writes — is [`Stores::is_poisoned`].
///
/// **An implementer supplies the kernel, and nothing else.** All three
/// drivers follow from it: `Namespace::new`, `Vstream::new` and
/// `LinkWriter::new` are each bound by `W: WorldState` alone — exactly this
/// trait's bound — and each handle holds the borrows it is handed and no
/// state, M7's taking the caller's visibility class beside the kernel, which
/// is already this method's parameter. So all three are given here rather
/// than transcribed identically into every impl, and so is the poison report,
/// which is the kernel's own answer.
///
/// **Precondition.** It is on the implementer: **[`Stores::kernel`] answers
/// with the same `Kernel<W>` on every call.** The signature does not force it
/// — it is called afresh per request, so an impl that opened a kernel per
/// call would compile — and every coordinate M10 reports rests on it:
/// `OperationSurface::log_position` and every read's `as_of` come from
/// `kernel()`, while the writes commit through the drivers this trait hands
/// out. Two kernels leave those coordinates describing different logs, each
/// store still committing before it acknowledges and the reported positions
/// not meaning what this module promises. The provided bodies, the drivers
/// and the poison report alike, are each built over `kernel()`, so an
/// implementer that supplies only the kernel cannot violate that half — which
/// is why the precondition is stated on the one method such an implementer
/// writes. An implementer that *overrides* one of them takes the obligation
/// back on, and owes the same single-kernel guarantee for whatever it
/// returns.
///
/// The design names the engine-facing store-driver constructors a required
/// upstream interface amendment (Conflicts resolved #6), and the crates
/// publish them — `Namespace::new(&Kernel<W>)`, `Vstream::new(&Kernel<W>)`,
/// and `LinkWriter::new(&Kernel<W>, &Visibility<W>)` — which is what lets the
/// three bodies live here. What the binary supplies is the kernel it
/// recovered through M2; M10 takes that injected for decoupling/testability
/// (an in-memory-kernel-backed `Stores` exercises the whole lifecycle with no
/// disk/recovery), not because the constructors are unreachable.
pub trait Stores<W: WorldState>: Send + Sync {
    /// Returns the kernel (M2).
    ///
    /// It serves reads, snapshots, `current_seq` and the latent composite
    /// `transact`.
    fn kernel(&self) -> &Kernel<W>;
    /// Returns whether this factory's kernel has halted its write paths.
    ///
    /// It is M2's [`Kernel::is_poisoned`] for the kernel behind these
    /// drivers. `OperationSurface::execute` asks this at step (c), before any
    /// write reaches a driver. M2's word for the answer holds here: a `true`
    /// is actionable without a race, and a `false` may age, the refusal
    /// `transact` returns staying authoritative. The answer being the
    /// kernel's, the poison gate it serves holds whichever writer poisoned
    /// the kernel — M10's own, M9's rule fires, or a transport's writer of
    /// its own.
    ///
    /// Provided over `kernel()`, as the drivers are, and an implementer that
    /// overrides it owes M2's answer for that same kernel. The one exception
    /// is a test's: M2 offers no way to poison an in-memory kernel, so a test
    /// overrides this to stand a write in front of a poisoned one.
    fn is_poisoned(&self) -> bool {
        self.kernel().is_poisoned()
    }
    /// Returns the M3 driver, which borrows the held kernel for the call.
    fn namespace(&self) -> Namespace<'_, W> {
        Namespace::new(self.kernel())
    }
    /// Returns the attested M3 driver (signed ops).
    ///
    /// It is [`Stores::namespace`] with the attestation beside the kernel,
    /// built by `Namespace::attested`, whose signed transactions M3 states
    /// there: the three checked-set document mints, a mint born published
    /// and a well-known creation at a published slot each being a
    /// publish-class act (the mailbox's mint is plain and signs nothing).
    /// The same producer-set discipline as
    /// [`Stores::vstream_attested`]; `None` is [`Stores::namespace`] exactly.
    fn namespace_attested<'a>(&'a self, attest: Option<&'a Attestation>) -> Namespace<'a, W> {
        Namespace::attested(self.kernel(), attest)
    }
    /// Returns the M5 driver, which borrows the held kernel for the call.
    fn vstream(&self) -> Vstream<'_, W> {
        Vstream::new(self.kernel())
    }
    /// Returns the M7 driver at the caller's visibility class (PUB-6.25).
    ///
    /// It borrows the held kernel for the call. M10 builds `visibility` per
    /// link write from the session's principal — `readable(doc, principal)`
    /// — and M7 applies it inside the write transaction, to the working
    /// world, at link-home identity, so its idempotency and dedup lookups see
    /// only the incumbents this principal could read.
    fn linkstore<'a>(&'a self, visibility: &'a Visibility<'a, W>) -> LinkWriter<'a, W> {
        LinkWriter::new(self.kernel(), visibility)
    }
    /// Returns the attested M5 driver (signed ops).
    ///
    /// The attestation rides the driver handle: a `Vstream` built by
    /// `Vstream::attested` — the transactions it signs are M5's to state
    /// there, and it fills no signature slot outside them. A handle serves
    /// exactly one call, which is exactly one transaction, so the value can
    /// neither outlive the arm (a borrow) nor reach a second commit. `None` is
    /// [`Stores::vstream`] exactly.
    ///
    /// **Who calls this.** Its callers are the signature slot's producer set
    /// (the design record §5.5): M10's `dispatch_write`, with a value the
    /// daemon's check admitted, and no other writer — the head writer builds
    /// through `vstream` and M9 through `Vstream::new`, and every plain handle
    /// passes `None` by construction.
    fn vstream_attested<'a>(&'a self, attest: Option<&'a Attestation>) -> Vstream<'a, W> {
        Vstream::attested(self.kernel(), attest)
    }
    /// Returns the attested M7 driver.
    ///
    /// It is [`Stores::linkstore`] with the attestation beside the visibility
    /// class, built by `LinkWriter::attested`, whose signed transactions M7
    /// states there; the same producer-set discipline as
    /// [`Stores::vstream_attested`].
    fn linkstore_attested<'a>(
        &'a self,
        visibility: &'a Visibility<'a, W>,
        attest: Option<&'a Attestation>,
    ) -> LinkWriter<'a, W> {
        LinkWriter::attested(self.kernel(), visibility, attest)
    }
}
