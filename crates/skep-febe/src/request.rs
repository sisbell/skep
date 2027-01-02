//! The parsed request model, from the request down to its operation's kind.
//!
//! It holds [`Request`]/[`ReqId`], the [`Op`] enum (one variant per FEBE
//! operation), the [`OpKind`] fieldless echo, and the read/write partition
//! the lifecycle gates on (§1).

use skep_address::{document_of, Address, Level, Nat, Span, Tumbler};
use skep_arrangement::{trunk_of, Deposit, Edit, Shot, ShotIspan, VPos, VSpec};
use skep_content::Val;
use skep_discovery::{Cursor, FourSet, GoOn};
use skep_kernel::{Attestation, Seq};
use skep_links::{AlsoPlaces, Endset, PublishDeposits, PublishTarget, SlotArg, View};
use skep_namespace::{PrincipalId, WellKnownSlot};
use skep_retrieval::{CompareGoOn, CompareRegion, RegionSpec, Spec};

/// One parsed FEBE request: its operation, idempotency key and attestation.
///
/// The key and the attestation are optional, and the attestation (signed
/// ops) is what the write's store writes into the commit marker of each
/// transaction it signs. `id` is used only to key the retry memo
/// (§1(a)/§7); it is never echoed on the response path (§8).
///
/// A value, with [`Op`]'s traits and for [`Op`]'s reason: `execute` consumes
/// a request, so a transport that records, reorders or reissues what it
/// dispatched keeps a clone of one.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Request {
    /// The client's idempotency key, optional.
    ///
    /// A token the client chooses, naming one request within its own session
    /// — reused, after a write committed under it, for a different write of
    /// the same kind, it is answered from the memo and that write does not
    /// run ([`ReqId`]).
    pub id: Option<ReqId>,
    /// The parsed operation.
    pub op: Op,
    /// The attestation (signed ops).
    ///
    /// The design record §7.3 (ii) places it: "the value rides `Request`
    /// beside `id`". It is the entry signature the daemon's write-path check
    /// admitted for this write, lifted from the op frame's top-level `attest`
    /// member by the codec and carried here, one field on the object
    /// `execute` already takes, so no `Op` variant and neither exhaustive
    /// classifier is asked about it. M10 hands it to every M5 and M7 driver
    /// the write acquires, and to the namespace driver of the two document
    /// mints; the store fills the commit marker's signature slot on the
    /// transactions it signs — each store states which on its handle — and
    /// on every other write, `delegate`'s and `register_node`'s included, the
    /// value is dropped, unwritten.
    ///
    /// **Who sets it.** It is set by the dispatched write path alone, after
    /// its check: a transport that lifts the member sets it only where the
    /// check admitted the signature, which is what bounds the signature
    /// slot's producer set (the design record §5.5) — M10 classifies nothing
    /// about it and verifies nothing, the kernel writes it opaquely.
    pub attest: Option<Attestation>,
}

/// Converts `op` into a request with no idempotency key and no attestation.
///
/// It is what an in-process caller with neither builds, and the base a
/// caller with one writes over
/// (`Request { id: Some(id), ..Request::from(op) }`).
impl From<Op> for Request {
    fn from(op: Op) -> Request {
        Request { id: None, op, attest: None }
    }
}

/// The client's idempotency key, scoped to its own session (§7).
///
/// The client chooses it, and it is half of the memo's key, which pairs it
/// with the session that committed under it.
///
/// What the key buys is the answer to a retry sent *after* the original's
/// acknowledgment was lost. Two requests carrying one id concurrently are two
/// operations, since the memo is read before dispatch and written after
/// it, and a restart empties it — so this is a hint that saves a duplicate
/// commit, never a guarantee against one.
///
/// **The caller's two obligations.** An id names one request: a retry
/// re-presents the request it was first sent with. The memo compares the op's
/// kind and nothing else of it — not its arguments, not its `attest` — so a
/// write reusing an id under which this session already committed a write of
/// the same kind is answered with that write's acknowledgment — its `at` and
/// whatever addresses it names — and is not executed, for as long as the
/// entry lives (until eviction, the session's close, or a restart). Nothing
/// reports the reuse, so the obligation is the caller's alone. And a key
/// longer than [`MAX_REQ_ID_BYTES`] is accepted and simply not memoized, so a
/// retry under it re-executes and is never told; a caller choosing a
/// structured key — a URL, a serialized blob — should measure it against
/// that bound.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct ReqId(pub Vec<u8>);

/// The most bytes one idempotency key may carry into the memo.
///
/// The bill this bounds is M10's, so the number is M10's. A committed write's
/// key stays resident for the life of its memo entry — until eviction, or
/// until [`OperationSurface::close_session`] purges the session — so the
/// memo's key retention is (memo capacity) × (this cap), and both factors
/// have to be finite for the product to be. With this one uncapped the other
/// factor would be whatever body size the transport admits: one session's
/// worth of committed writes retaining gigabytes that do not clear when the
/// caller stops, unlike every CPU cost on this surface.
///
/// 256 bytes is far above any key a client needs — a UUID is 36 characters,
/// a hex-encoded 256-bit value 64 — and puts the retained key bill at a
/// quarter megabyte against the daemon's 1024-entry memo; the acknowledgment
/// beside each key is the store's, sized by the addresses it carries, and no
/// part of this cap's bill.
///
/// A transport may refuse an over-long id at parse, as skepd's does: that is
/// the first check, and the one that tells the client.
/// [`crate::OperationSurface`] holds the second: a key past this bound is
/// simply not memoized, so a hand-assembled [`Request`] cannot enlarge the
/// bill by skipping the parser.
///
/// [`OperationSurface::close_session`]: crate::OperationSurface::close_session
pub const MAX_REQ_ID_BYTES: usize = 256;

/// The parsed request, one variant per FEBE operation.
///
/// Its args are in M1/M5/M7/M8 types, in the namespace's, the content
/// store's and the retrieval queries' (`PrincipalId`, `Val`, `Spec`,
/// `RegionSpec`, `CompareRegion`), and in this crate's own [`SuccessorSpec`]
/// and [`AskedIspan`];
/// the principal comes from the session, never the wire.
///
/// A value, because [`OperationSurface::execute`] consumes one: a transport
/// that wants to hold what it dispatched — to log it, to buffer it for
/// reorder, to reissue it under [`Request::id`] — keeps a clone, and one that
/// classifies a request through [`Op::is_read`] before dispatching it can
/// then still dispatch it. Comparison for the same callers: a harness pins
/// the request it built against the one a parser produced.
///
/// [`OperationSurface::execute`]: crate::OperationSurface::execute
///
/// `Debug` by hand, in `request/debug.rs`, so an `Insert`'s values render as
/// their count — one short field however many values the insert carries,
/// where a derive would list one byte length per value — and never a byte
/// (M4's `Val`, M6's `DeliveryItem` and M2's `Attestation` redact theirs the
/// same way), and every other field by its own `Debug`. Not `Hash`: M4's
/// `Val` has none.
///
/// Deliberately not `#[non_exhaustive]`, and nor are [`OpKind`],
/// [`RejectCode`] and [`Response`]: a consumer's exhaustive match over each is
/// what forces a new variant to be given a wire name and a marshaling, where
/// the `_` arm `#[non_exhaustive]` demands of an outside crate would silently
/// absorb it. Every variant of the four is therefore semver surface, and adding
/// one breaks such a match on purpose.
///
/// [`RejectCode`]: crate::RejectCode
/// [`Response`]: crate::Response
#[derive(Clone, PartialEq, Eq)]
pub enum Op {
    // ── namespace writes (→ M3) ──
    /// CREATENEWDOCUMENT (ASN-0103), which baptizes a fresh empty document.
    ///
    /// `published` is the three-valued publication flag (PUB-8.16:
    /// `absent | true | false`, `None` being absent). The wire default is
    /// private (PUB-1.1); the `absent` arm resolves at M3's create path — the
    /// account's first document born published, every later flagless one
    /// private (PUB-8.21). M10 passes it through verbatim; the explicit-false
    /// first-mint refusal is the daemon's door alone (PUB-8.20, PUB-kickoff
    /// D2c), never this type's.
    CreateNewDocument { account: Address, published: Option<bool> },
    /// Delegation (ASN-0042 O15) of an account prefix and its principal.
    ///
    /// It baptizes the prefix and registers its principal atomically.
    Delegate { new_prefix: Tumbler, new_id: PrincipalId },
    /// NodeBaptism admission (ASN-0047).
    ///
    /// The address is supplied by provisioning, not minted. A bound session
    /// is the only authority gate this surface and M3 hold on the path. Step
    /// (b) proves that some session is bound and nothing further;
    /// `Namespace::register_node` takes no principal, so this arm passes
    /// none, and `RegisterNodeError` carries no authority variant, so M3
    /// makes no ownership check and no check of the caller's tier either —
    /// its one tier check is the address's own (`NotNode`). Any bound
    /// session, speaking for any principal, may therefore register a
    /// node-tier entity at this surface. Confining the op to the board's
    /// registrar is the daemon's admission, which gates it ahead of
    /// `execute` (REG-2.1; skep-core's `auth::policy`); a transport that
    /// reaches `execute` without that admission admits any session's.
    RegisterNode { addr: Tumbler },
    /// Denial-as-fork (O10, account tier): a fresh empty document.
    ///
    /// It lands in the caller's own account and shares no content (the
    /// content-sharing fork is [`Op::Version`]; §3).
    ///
    /// `published` is the three-valued flag (PUB-8.16), handed through
    /// verbatim to `Namespace::fork`, which resolves it at M3's create path
    /// exactly as [`Op::CreateNewDocument`]'s is (fork reduces to a create in
    /// the caller's own account — one rule, one place). A first fork into an
    /// empty account is refused `mint_home_first` at the daemon (PUB-8.22)
    /// before the flag is read.
    Fork { published: Option<bool> },
    /// The well-known creation: one of `account`'s well-known documents.
    ///
    /// It creates the account's document at the well-known slot `slot`
    /// names (the mailbox design §2, §3; REG-4.131) — the mailbox, the bio,
    /// the link page or the account's policy document — once, holding
    /// nothing: `Namespace::create_well_known_document` answers a later call
    /// at that slot with the same address and commits nothing. `account` is
    /// named, as [`Op::CreateNewDocument`]'s is, and M3 judges its owner
    /// inside the creation's own transaction; M10 decides nothing about
    /// ownership. `slot` is M3's own type, so a request names one of the
    /// four slots or does not parse into this variant, and the slot fixes
    /// the state the document is created in — the mailbox private, the
    /// other three published. No `published` flag rides the op: the codec
    /// refuses the member. At a published slot the creation is publish-class
    /// on a claimed board and its `attest` signs the slot document's own
    /// address; at the mailbox's slot it is never publish-class, and an
    /// `attest` a request carries there is dropped unread. The refusal of an
    /// account whose home page is not yet minted is the daemon's door's
    /// alone, never this type's; the system account's, which has no
    /// well-known document to create, is the door's first and the store's
    /// own behind it.
    CreateWellKnownDocument { account: Address, slot: WellKnownSlot },
    // ── namespace reads (→ M3) ──
    /// M3's next-form delegable prefix — what [`Op::Delegate`] demands (§2).
    NextAccountPrefix { parent: Address },
    /// Any principal's seat — what [`Op::CreateNewDocument`] demands.
    ///
    /// It is public, immutable registry data, and an account address for
    /// every principal but the bootstrap principal, whose seat is the node
    /// `[1]`. Deliberately an explicit wire id, not the session principal
    /// (§2).
    PrincipalPrefix { id: PrincipalId },
    /// The owner-of-address read (AUTH-6.37): ω unprojected.
    ///
    /// It answers the longest registered prefix containing `addr` and the
    /// principal seated at it, from one walk of M3's principal registry
    /// (`M3State::effective_owner_pair`). `addr` rides in the serving board's
    /// own local form — the form [`Op::Delegate`] takes and
    /// [`Op::PrincipalPrefix`] answers — and need not be allocated: ω is a
    /// pure prefix query. There is no document argument, so nothing is
    /// consulted and nothing withheld: like its two siblings above this is
    /// public, append-only registry data, the same answer for every caller
    /// and for none (no session is needed).
    ///
    /// An account is allocated — a seat of its own — iff the answer's prefix
    /// equals the address asked, the one test every caller makes. Any other
    /// prefix names the nearest seat *above* `addr`, so an unallocated
    /// `inc(X, 1)` answers `X`'s own principal and never none under the
    /// node; `Some` alone is therefore not the allocation test (AUTH-5.87 op
    /// (1)'s resume reads the equality and nothing else). Both halves are
    /// absent, together, only where no registered principal's prefix contains
    /// `addr`. Total — no fault path, as the two reads above have none.
    EffectiveOwner { addr: Address },
    // ── arrangement writes (→ M5) ──
    /// INSERT (ASN-0116).
    ///
    /// `Val` is M4's, carried in the payload verbatim — M10 names M4's types,
    /// and calls M4 only at the read by identity's arm ([`Op::RetrieveI`]).
    ///
    /// `deposit` is the deposit declaration (PUB-9.13's declared horn;
    /// PUB-2.59, PUB-2.63): the deposit-class record atom's first `insert`
    /// names its class — the declaration carries the class's type address,
    /// the one the pair's `make_link` then carries (PUB-2.11, PUB-2.64;
    /// RES-249) — and M5 clears a [`Deposit::Declared`] insert into a
    /// published document of the `published_target` refusal iff that type is
    /// one its deposit class holds and the insert is deposit-shaped — fresh
    /// positions past the arranged extent — where an [`Deposit::Undeclared`]
    /// one, a declared one naming any other type, or a declared one touching
    /// an arranged position, refuses `published_target` (PUB-2.11). Absent on
    /// the wire is `Undeclared`; into a draft the declaration is inert. It is
    /// M5's own two-variant type, carried verbatim: M10 decides nothing about
    /// it, the class test included.
    ///
    /// `as_of` is the document state the edit was typed against (skep
    /// #442), the wire's required member of the same name on all five
    /// in-place edits: the position of the state its positions are true of —
    /// the `as_of` of the read the text came from, raised by the `at` of
    /// each of the writer's own acks on the document. M10 hands it to the
    /// store as the checked arm of M5's `AsOf`, where an edit typed against
    /// a state older than the arrangement's last change is refused
    /// `arrangement_moved` with both positions, behind `published_target`
    /// and ahead of every shape check; M10 reads nothing of it, and the
    /// signed entry's body never carries it.
    Insert { doc: Address, at: VPos, values: Vec<Val>, deposit: Deposit, as_of: Seq },
    /// DELETE (ASN-0117).
    ///
    /// `as_of` is the typed state, as on [`Op::Insert`].
    Delete { doc: Address, p: VPos, width: Nat, as_of: Seq },
    /// COPY / transclusion (ASN-0118).
    ///
    /// `as_of` is the destination's typed state, as on [`Op::Insert`]; the
    /// sources are not judged for it.
    Copy { doc: Address, at: VPos, specs: Vec<VSpec>, as_of: Seq },
    /// REINSTATE, the write by identity (the replacement act's record).
    ///
    /// `ispans` are content ispans the client names beside the document each
    /// states minted it — the publish shot's ispan form — placed into `doc` at
    /// `at` by identity, whether or not any arrangement holds them now, so an
    /// ispan a `delete` un-arranged comes back at its own addresses and every
    /// link on them returns; `retrieve_i`'s twin as `copy` is `retrieve_v`'s.
    /// A draft's write, owner-gated on `doc`.
    ///
    /// **The reach is wide.** An ispan's origin may be any document the session
    /// principal may read, consulted at the write door per distinct origin in
    /// ispan order ([`Op::source_arguments`]), the destination's own I-space
    /// excepted, as the shot's gate excepts it. M5's gates are the shot's on a
    /// client-named ispan — every address probed — and M10 hands the ispans
    /// through verbatim. `as_of` is the destination's typed state, as on
    /// [`Op::Insert`]; the origins are not judged for it.
    Reinstate { doc: Address, at: VPos, ispans: Vec<ShotIspan>, as_of: Seq },
    /// REARRANGE (pivot/swap).
    ///
    /// `as_of` is the typed state, as on [`Op::Insert`].
    Rearrange { doc: Address, cuts: Vec<VPos>, as_of: Seq },
    /// SET_ARRANGEMENT (the landing lane; skep #764): the edit
    /// ([`Op::Edit`]) under the name a merge's landing into a draft, its
    /// undo, a withdrawal and a restore are sent by.
    ///
    /// It is one operation with [`Op::Edit`], M5's `edit`, and `arrangement`
    /// is the same request value ([`Edit`]), carried verbatim: a list of
    /// positional changes to the draft, typed against one state of it, each
    /// placing ispans by identity in [`Op::Reinstate`]'s ispan form where the
    /// frame came off the wire; the head the merge was composed on at the
    /// extent read, where the write is a merge's landing; the base to
    /// record, where the draft's recorded base is to move; and the merge's
    /// sides, where the draft is to carry a marker beside that base, with
    /// the position of a marker put back where the write is a take-back's
    /// undo (skep #870). M5 decides everything of them — each change's
    /// shape, the head and the base against the draft's chain, the fork
    /// gate, whether a position names a marker the board stamped on the
    /// draft, what moves and what stands — and M10 hands them through; a
    /// `merge` carried without a `head`, or a `merge.at` without a `base`,
    /// is the codec's `malformed`. What the name decides is the row the
    /// commit writes on the change feed, which a landing's readers find it
    /// by. A draft's write, owner-gated on `doc`, and never publish-class:
    /// no `attest` rides it, the codec refusing the member as on `stage`.
    ///
    /// **The reach is wide**, as `reinstate`'s: an ispan's origin may be any
    /// document the session principal may read, consulted at the write
    /// door per distinct origin in the changes' order
    /// ([`Op::source_arguments`]), the destination's own I-space excepted.
    /// `as_of` is the draft's typed state, as on [`Op::Insert`], REQUIRED: a
    /// frame typed against an older arrangement is refused
    /// `arrangement_moved` with nothing changed — the one refusal that
    /// keeps a landing from landing over an edit made since it was
    /// composed.
    SetArrangement { doc: Address, arrangement: Edit, as_of: Seq },
    /// EDIT: a list of positional changes to one draft, made in one commit.
    ///
    /// `edit` is M5's own request value, carried verbatim ([`Edit`]): the
    /// changes, each a content position of the state the call is typed
    /// against, a width removed there and what is put in its place —
    /// values, minted as [`Op::Insert`] mints them, where the frame came
    /// off the wire — ascending and apart; and the three optional members
    /// [`Op::SetArrangement`] carries, with its checks. All the changes
    /// land or none does, and the commit writes one row on the change feed
    /// under this op's name. A draft's write, owner-gated on `doc`: the
    /// store refuses it into a published document, so it is never
    /// publish-class and no `attest` rides it, the codec refusing the
    /// member.
    ///
    /// The ack names the first address the call minted, the values of every
    /// change minted in the frame's order from there, and none where it
    /// minted nothing; beside either, the trunk's head where the frame
    /// named a head that is no longer it. `as_of` is the draft's typed
    /// state, as on [`Op::Insert`], REQUIRED.
    Edit { doc: Address, edit: Edit, as_of: Seq },
    /// CREATENEWVERSION (ASN-0123) — the content-sharing, copy-on-write fork.
    ///
    /// `published` is the three-valued flag with `None` ⇒ inherit
    /// `published(d_src)` (PUB-8.17). M5's `version` composite resolves the
    /// inheritance off its own working state and passes the resolved bit
    /// down (PUB-8.18); M10 hands the flag through unresolved.
    Version { d_src: Address, published: Option<bool> },
    /// STAGE, the staging act (B3-S10): a private draft of `from`, its base
    /// recorded.
    ///
    /// One commit mints a fresh document in the caller's own account — as
    /// [`Op::Fork`] mints one, private whatever `from`'s state — shares
    /// `from`'s reading surface into it as [`Op::Version`] shares, and
    /// records in M5's own state where the draft began: its base (`from`'s
    /// surface, or an alternative's inherited base), the extent the copy
    /// took and its source, which `doc_metadata` serves as `base`,
    /// `base_copied` and `source` and the shot moves to each member the draft
    /// renders. `from` is a source argument, consulted at the write door
    /// ([`Op::source_arguments`]); the draft lands in the caller's account,
    /// so no destination gate precedes it. Never publish-class: no `attest`
    /// rides it, and the codec refuses the member as it refuses `published`.
    Stage { from: Address },
    /// PUBLISH, the shot (PUB-2.33, PUB-8.1).
    ///
    /// It appends the next member of `doc`'s chain, born published, in one
    /// commit, from the client-supplied ispans of `shot` — the member's whole
    /// arrangement, or, where the shot names its stretch list
    /// (`Shot::stretches`), the ispans of its change, the member then its
    /// base with those stretches replaced; M10 hands either form through as
    /// the codec parsed it. M5's composite
    /// decides the destination at commit (the trunk's next member, or the
    /// base's daughter — PUB-2.39; a request whose deposits set
    /// `require_head` is refused whole, `HeadMoved`, before it would mint a
    /// daughter), places the ispans by their origin
    /// (PUB-2.40) and runs the source gate (PUB-6.23) under the session's
    /// visibility class, which M10 lends it for this one write — the value
    /// the five link writes lend M7; M10 hands the shot through verbatim and
    /// names no policy of its own.
    ///
    /// **The kept places** (the link-sets design §5.7). `places` is parallel
    /// to `shot.ispans` by index: for an ispan of any named draft's identity —
    /// the rendering draft's own, or an `also` draft's, which the rendering
    /// draft holds by identity — the V-position it held in the RENDERING
    /// draft when the client composed the request, read off that draft's
    /// image — or, for a STRAY ispan, one of published identity the client
    /// re-composed by reference to a correspondence record's published words
    /// where the draft still arranges the record's draft words, the place
    /// those words hold — or `None`; empty where the request carries none,
    /// which is today's shot, writing nothing of the draft. `also_places`
    /// carries, per draft `also` names, THAT draft's own kept places
    /// ([`AlsoPlaces`]: the draft and a list parallel to `ispans` the same
    /// way, a place beside an ispan of that draft's identity or beside a stray
    /// ispan), one entry per draft that is re-windowed; empty where none is.
    /// The composite re-windows every named draft at its own places in the
    /// shot's one commit — the rendering draft at `places`, then each
    /// `also` draft at its entry, in `also`'s order — checking that each
    /// draft still arranges each such ispan's draft words at its place there
    /// and replacing them by the published identity, refusing the whole
    /// publication where it does not (`KeptPlaceMoved`, `site.index` the
    /// entry and `site.addr` the draft) or where no record the caller may
    /// read, wherever homed, names a stray ispan's identity whole
    /// (`StrayPlaceUnrecorded`, the same site). Both lists ride BESIDE the
    /// shot and not in it: the shot is the member's arrangement, what the
    /// entry signature is composed over, and a place is a fact about a
    /// draft, outside the signed preimage as `draft` and `also` are — so the
    /// composer reads `shot` and `doc` alone, and every builder of a `Shot`
    /// stands. The wire's codec holds each list to `ispans`' length and each
    /// place to the content subspace, padded with `None` to `ispans`' length
    /// where any place is present; it admits a place in `places` beside any
    /// ispan in a request naming a `draft`, and a place in an `also` draft's
    /// list beside an ispan of that draft's identity or of no named draft's,
    /// refusing one beside the rendering draft's or another `also` draft's
    /// ispan; M10 hands both through verbatim.
    ///
    /// **The target and the deposits** (the link-sets design §5.7; lane
    /// S3). `target` is where the publication lands: a published document
    /// of the caller's — today's `doc` — or, at the mint form, the parent
    /// account the commit mints an edition under (`mint: true` with
    /// `account`, `doc` absent) — M7's [`PublishTarget`], an enum over the
    /// two forms so a request names exactly one. `deposits` is the edition
    /// claim's flag (`claim: true`, at either form: the claim homed in the
    /// edition the commit mints or the one `doc` names, which must hold no
    /// member yet — skep #692), the request's optional lists beside the shot
    /// — `links`, `retract`, `read_with` and `supersede` — whose public
    /// deposits the one commit stages after the records and before the
    /// re-window, the private rider `originals`, and `require_head`, which
    /// deposits nothing and asks that the member be the trunk's next (M7's
    /// [`PublishDeposits`]); empty where the request sends none of them,
    /// which with the document form is today's shot. The public deposits lie
    /// INSIDE the signed preimage: the body is the shot's rows then each
    /// public deposit's, in the one order M7's plan gives them. The rider
    /// and `require_head` are outside it. M10 hands both through verbatim;
    /// the shape of each member is the codec's, and what is refused of them
    /// is M7's plan's, lowered here: an entry with its index, a moved head
    /// under `require_head` with the head's address.
    ///
    /// **Size.** Its work is not bounded by its request's size;
    /// [`Codec::parse`] says why and what a route owes.
    ///
    /// [`Codec::parse`]: crate::Codec::parse
    Publish {
        target: PublishTarget,
        shot: Shot,
        places: Vec<Option<VPos>>,
        also_places: Vec<AlsoPlaces>,
        deposits: PublishDeposits,
    },
    // ── link writes (→ M7) ──
    /// MAKELINK (ASN-0120): an open link from three three-form slots.
    ///
    /// Each slot is content V-specs (resolved by M7 inside its transact),
    /// address names deposited verbatim, or content I-spans deposited
    /// verbatim (`SlotArg` is M7's). The two name forms name no source: the
    /// door consults nothing for them and M7 reads nothing of the document
    /// they name — an I-span's shape is held by request arithmetic alone,
    /// `not_content_subspace` by slot and index (M7's content clause).
    ///
    /// `replaces` is the op's optional member naming the state the record
    /// replaces (PUB-5.15 (iii), (iv); RES-308): `None` — the member absent —
    /// is the empty state, and the record deposits alone; `Some` deposits the
    /// record and its `replaces` link in one transaction (M7's
    /// `LinkWriter::makelink_replacing`), the link's `to` this address. At
    /// the grant it names the revocation a re-share follows, and the grant
    /// fold honors the grant only where that is its key's current state. A
    /// name, as an address-form slot is: M10 consults nothing for it and
    /// checks nothing of it — whether it is current is the fold's question.
    /// Inside the entry frame's signed body (`skep_identity`'s `make_link`
    /// row), so the member a signature covers is the one that is deposited.
    MakeLink { home: Address, from: SlotArg, to: SlotArg, ty: SlotArg, replaces: Option<Address> },
    /// Emit_K: gated typed-relation emission (ASN-0126).
    Emit { home: Address, ty: Endset, from: Address, to: Vec<Address> },
    /// Nullify_Binary — the sole retraction path.
    Nullify { home: Address, target: Address },
    /// assert_sup: "old is superseded by new".
    AssertSup { home: Address, old: Address, new: Address },
    /// editlink: successor + supersession claim, one composite (§4).
    ///
    /// **Refusal order across the three layers that may answer it.** Where
    /// both `d_s` and `d_a` are registered documents the caller owns, the door
    /// speaks first — `original` homed where the caller cannot read answers
    /// `OriginalNotResident`, exactly as a never-deposited link, and an
    /// unreadable successor source `Withheld` — then the successor's own
    /// refusals ([`SuccessorSpec`]), then M7's. Where they are not, the door
    /// judges nothing: the successor's request-shape and registration
    /// refusals still speak, ahead of M7's home gate, which then answers
    /// `HomeNotRegistered`, or `NotOwner` naming the home that failed — at
    /// the commit base, so a home registered after the door's snapshot passes
    /// it ([`OperationSurface::execute`]).
    ///
    /// [`OperationSurface::execute`]: crate::OperationSurface::execute
    EditLink { original: Address, successor: SuccessorSpec, d_s: Address, d_a: Address },
    // ── raw link reads (→ M7) ──
    /// Σ.L(a) verbatim, for each link address `a` of `links`, in order.
    ///
    /// One read at one snapshot, each address answered in its place as a
    /// read of it alone answers it. A link whose home document this caller
    /// may not read answers absent there — `None`, exactly as an address no
    /// link occupies (PUB-6.6) — never a rejection, which would confirm the
    /// link is there. So `None` does not distinguish "no link" from "not
    /// yours to see", and a client must not read it as the former. No entry
    /// fails the list: the one refusal is the whole list's, `TooManyItems`
    /// where the link values it would answer carry more than
    /// `MAX_DELIVERY_ITEMS` spans in all — every slot's spans of every
    /// address answered with a link, counted off the store before any value
    /// is built, an absent address counting none. An address named twice is
    /// answered, and counted, twice; an empty list answers an empty list.
    ReadLink { links: Vec<Address> },
    /// Slot coverage, carrying its own in-band `Result` (⟨⟩ ≠ ⊥ — §2).
    ///
    /// A link whose home document this caller may not read answers absent,
    /// on the `⊥` side of that very distinction: `Err(Invalid)`, exactly as
    /// an address no link occupies (PUB-6.6), never `Ok(⟨⟩)`, which stays a
    /// present link's empty slot.
    ///
    /// `slot` is M7's 1-based numbering — [`FROM`], [`TO`], [`TYPE`] on a
    /// triple — and a slot outside the link's arity, `0` and `usize::MAX`
    /// among them, is `⊥` too: `Err(Invalid)`, an answer and never a fault.
    ///
    /// [`FROM`]: crate::FROM
    /// [`TO`]: crate::TO
    /// [`TYPE`]: crate::TYPE
    FollowLink { a: Address, slot: usize },
    // ── content/provenance reads (→ M6; the read by identity and the
    //    frontier read ask the world directly) ──
    /// RETRIEVEV (ASN-0115).
    ///
    /// Each spec's named `doc` is consulted, so an unreadable one answers
    /// `Withheld`; but an ispan whose origin the caller may not read comes back
    /// as the withheld `DeliveryItem` at its own position (PUB-6.41) —
    /// neither dropped from the delivery nor raised as a rejection — so
    /// positions are preserved and a caller handles that arm.
    ///
    /// **Size.** Its work is not bounded by its request's size;
    /// [`Codec::parse`] says why. The delivery is held to two budgets as it is
    /// built, and refused whole past either (`TooManyItems`): to
    /// `skep_retrieval::MAX_DELIVERY_ITEMS` positions, and to the bytes an
    /// answer may weigh ([`Response::MAX_ANSWER_BYTES`]), its first position
    /// let in whatever that weighs. The refusal's site says which budget it
    /// met and how many of the positions asked that budget lets by
    /// ([`FaultSite::fits`]).
    ///
    /// [`Codec::parse`]: crate::Codec::parse
    /// [`Response::MAX_ANSWER_BYTES`]: crate::Response::MAX_ANSWER_BYTES
    /// [`FaultSite::fits`]: crate::FaultSite::fits
    RetrieveV {
        /// The spans to deliver, each of one document, in order.
        specs: Vec<Spec>,
        /// The longest composite value, in bytes, whose bytes the reader
        /// wants; `None` where it wants every value whole (DAEMON-1248).
        ///
        /// A longer one is answered by its length, as
        /// `DeliveryItem::LongValue`, and weighs as that mark. It speaks of
        /// composite values alone: a run of single bytes comes whole whatever
        /// it says, so 0 and 1 ask for the same.
        longest_value: Option<u64>,
    },
    /// RETRIEVEI, the read by identity (AUTH-6.38–6.40).
    ///
    /// It answers the values at I-addresses (the media record's "the read by
    /// identity"; the register M-I2 (a), (h)), the positions of each
    /// [`AskedIspan`] in span order, as M4 holds them, coalesced as
    /// RETRIEVEV's delivery is: one item a maximal stretch of single-byte
    /// values, one a composite value, and one a stretch of positions holding
    /// none — never minted, or link positions, M4 holding content-subspace
    /// elements alone — each item with its first I-address and its width,
    /// none crossing from one span into the next. Its reach is every value the document
    /// minted, arranged or not, under no floor: `value_at` is keyed by
    /// I-address and blind to arrangement, so a value deleted from a draft is
    /// read here by a reader the draft admits, however late admitted.
    ///
    /// **Its argument is derived (PUB-6.38).** No span names a document —
    /// each derives one, `document_of` of its start, by address arithmetic on
    /// the op's own fields — so the consult walks [`Op::derived_doc_arguments`]
    /// after the named list, and the first unreadable derived document
    /// answers `Withheld` naming it, before dispatch (PUB-6.5's order,
    /// PUB-8.4's shape) — never a per-address withheld item, whose count
    /// would be the extent PUB-6.5 withholds. A span whose start has no
    /// derived document — a node's, an account's or a document's own address
    /// — or whose width is zero is refused at the op's shape, by that same
    /// arithmetic and before any consult, so the derived list is bounded by
    /// the span count the parser caps (PATTERNS P29). Each span is confined
    /// to one derived document by construction: a span advances its start's
    /// last component alone, and the document prefix never moves.
    ///
    /// **Size.** The delivery is held by the positions it reads — the widths
    /// summed, request arithmetic — to `skep_retrieval::MAX_DELIVERY_ITEMS`,
    /// as RETRIEVEV's is held by its positions, and refused whole past it
    /// (`TooManyItems`), before the first address is read; its items are
    /// never more than those positions, and for text far fewer. And it is
    /// held to the bytes an answer may weigh as its items are built, as
    /// RETRIEVEV's delivery is, its first position let in. A refusal at the
    /// positions reads nothing, so what it says fits is that budget itself
    /// and says nothing of the bytes.
    /// The grammar is interim; AUTH's docket pins the final.
    RetrieveI {
        /// The I-spans to read, in order.
        spans: Vec<AskedIspan>,
        /// The longest composite value whose bytes the reader wants, as
        /// [`Op::RetrieveV`]'s; a longer one is [`IValue::LongValue`].
        ///
        /// [`IValue::LongValue`]: crate::IValue::LongValue
        longest_value: Option<u64>,
    },
    /// The content-frontier read (AUTH-6.38): `doc`'s content mint frontier.
    ///
    /// It is the next unminted content ordinal — a draft's mint count plus
    /// one — read off M3's content chain for the document (the media record's
    /// "the frontier read is a doc-argument op of its own"). `doc` is a
    /// doc-argument (PUB-6.1, by PUB-6.12's rule): unreadable ⟹ `withheld`
    /// before dispatch, so a draft's mint count is never told to a reader
    /// the draft does not admit; unregistered ⟹ `DocNotRegistered`, M10's
    /// own refusal, as the doc-metadata read answers it. Served on `/op-at`
    /// for "as of N" as every read is.
    ContentFrontier { doc: Address },
    /// RETRIEVEDOCVSPAN (ASN-0112).
    RetrieveDocVSpan { doc: Address },
    /// RETRIEVEDOCVSPANSET (ASN-0113).
    RetrieveDocVSpanSet { doc: Address },
    /// The line read: `doc`'s line numbers, with no text moved.
    ///
    /// It answers the line each of `positions` lies on, the position each of
    /// `lines` starts at, and `doc`'s line count, counted off M4's line-break
    /// counts along the document's reading surface. M6's `LineNumbers`
    /// states the rule that counts a line, and its `LinesError` what is
    /// refused: a position outside the content subspace, or outside the
    /// document's positions and the one past its end, by index. A listed
    /// line that names none is answered as none, never refused.
    ///
    /// `doc` is the doc-argument (PUB-6.1): unreadable ⟹ `withheld` before
    /// dispatch. An ispan whose origin the caller may not read is neither
    /// dropped nor raised as a rejection: it counts no line break, and each
    /// number it lies at or before carries the masked flag (PUB-6.41), so a
    /// number is the caller's own count and never a name two readers share.
    ///
    /// **Size.** One walk of the document's content ispans, whatever the two
    /// lists hold, held to M6's walk budget and refused whole past it
    /// (`TooManyItems`). The lists' own length is the transport's to cap.
    LineNumbers { doc: Address, positions: Vec<VPos>, lines: Vec<Nat> },
    /// SHOWORIGIN, V-arity (ASN-0077).
    ShowOrigin { doc: Address, span: Span },
    /// SHOWDELETIONS (ASN-0075).
    ShowDeletions { d_a: Address, d_b: Address },
    /// COMPARE / SHOWRELATIONOF2VERSIONS (ASN-0122).
    ///
    /// Each region carries its own flag ([`CompareRegion`]): unset, the
    /// region reads its document's reading surface, as every COMPARE region
    /// floats (PUB-2.49); set, the arrangement of the address it names — at a
    /// bare published document whose chain has a member, the arrangement it
    /// held before its first version (PUB-2.66), the base a draft begun
    /// before version 1 was copied from. The flag rides the region it reads,
    /// so it cannot name a region the operand does not hold. Each region's
    /// document is consulted whichever arrangement it reads
    /// ([`Op::doc_arguments`]): whoever may read the document reads either.
    ///
    /// **In pages.** An operand resolving more blocks than M6's operand
    /// budget is read a page at a time, a call joining one page of each
    /// operand, and the answer is the call's pairs and where the rest begins
    /// ([`Response::ComparePage`](crate::Response::ComparePage)), never a
    /// refusal for the blocks. `cur` is the continuation: the go-on of the
    /// page before, whole — one go-on an operand — with both operands as
    /// first sent. It is refused `PageMoved` where an arrangement either
    /// operand reads has changed since the first page, so a page set is one
    /// state's (M6's `compare_page`).
    Compare { rho1: Vec<CompareRegion>, rho2: Vec<CompareRegion>, cur: Option<CompareGoOn> },
    /// FINDDOCSCONTAINING (ASN-0124).
    FindDocsContaining { regions: Vec<RegionSpec> },
    // ── link discovery reads (→ M8) ──
    /// V→I image of a region (ASN-0098 companion).
    ///
    /// `own` picks the arrangement the region resolves through: unset, `d`'s
    /// reading surface, as every region read floats (PUB-2.49, PUB-2.53);
    /// set, `d`'s own arrangement — at a bare published `d` whose chain has a
    /// member, the arrangement it held before its first version (PUB-2.66),
    /// and everywhere else the same answer the unset flag gives. `d` is the
    /// doc-argument either way, so whoever may read `d` reads both.
    ///
    /// **In pages.** A region resolving more ispans than M8's ispan budget is
    /// answered the ispans that fit and where the rest begins
    /// ([`Response::ImagePage`](crate::Response::ImagePage)), never refused
    /// for them. `cur` is the continuation: the go-on of the page before,
    /// whole, with `region` the rest of the region from where it names. The
    /// page is then read from the arrangement the go-on names — `d`'s own,
    /// or the member a bare published `d` floated to at the first page —
    /// and refused `PageMoved` where that arrangement takes in-place edits
    /// and has changed since, so a page set is one state's (M8's
    /// `image_page_on`). `d` is the one doc-argument still: a member reads
    /// as its document does (PUB-2.15), and no other arrangement is one a
    /// continuation of `d` may name.
    Image { d: Address, region: Vec<Span>, own: bool, cur: Option<GoOn> },
    /// Content-region link discovery (foundation ∩ active).
    FindLinksV { d: Address, region: Vec<Span> },
    /// Four-set descriptor query (ASN-0121).
    FindLinksFtt { q: FourSet },
    /// Present-tense census over a region.
    CountV { d: Address, region: Vec<Span> },
    /// Descriptor census (ASN-0132).
    CountFtt { q: FourSet },
    /// Windowed region enumeration (ASN-0108).
    ///
    /// `values` picks what a page carries. Unset, the links' addresses
    /// ([`Response::Page`](crate::Response::Page)), at most `n` of them. Set,
    /// the links themselves ([`Response::LinkValuePage`](crate::Response::LinkValuePage)):
    /// a row a link, its address, its whole value and the position that
    /// minted it — what a `read_link` of each address would answer this
    /// caller at this state — the rows a prefix of the batch the unset form
    /// answers the same request. A page of values holds no more rows than
    /// M8's row bound whatever `n` says, and ends before the row that would
    /// take it past M8's span budget or past what an answer may weigh
    /// ([`Response::MAX_ANSWER_BYTES`](crate::Response::MAX_ANSWER_BYTES)),
    /// saying `exhausted: false` with its cursor on the last row carried;
    /// it is refused `TooManyItems` only where the one row it would begin
    /// with weighs more than an answer may, as a `read_link` of that link is.
    /// The home rule, the cursor and the document consulted are the unset
    /// form's.
    WindowV { d: Address, region: Vec<Span>, cur: Cursor, n: usize, values: bool },
    /// Windowed descriptor enumeration (ASN-0108, FTT reading).
    ///
    /// `values` is [`Op::WindowV`]'s: unset, a page of addresses; set, a
    /// page of the links' values, bounded and cut as that op states.
    WindowFtt { q: FourSet, cur: Cursor, n: usize, values: bool },
    /// The count by home that lifts no link (the link-sets design §7,
    /// W10 (a)): per readable home holding a link that touches the region,
    /// in address order, the number of its distinct links there, counted
    /// and never lifted, stopping at the budget `n` with `exhausted`
    /// answering whether the walk ended under it; `except` names the homes
    /// passed unstabbed and uncounted — the applied sets', which the page
    /// reads by home. `d` is the doc-argument, as `count_v`'s is: unreadable
    /// ⟹ `withheld` before dispatch (PUB-6.12); a home in `except` is
    /// never consulted and never answers anything.
    CountVByHome { d: Address, region: Vec<Span>, n: usize, except: Vec<Address> },
    /// The retracted-links read (the link-sets design §7, lane 7; the
    /// owner's rulings of 2026-10-28): every link ever made whose endsets
    /// touch the region, active or RETRACTED — the AUDIT view, where every
    /// other region read answers the active one — windowed over homes as
    /// `window_v` is, each row the link with the position of the commit that
    /// minted it and, where retracted, its earliest retraction's position;
    /// positions only, no time. `d` is the doc-argument, as `window_v`'s is:
    /// unreadable ⟹ `withheld` before dispatch (PUB-6.12); the rows are
    /// filtered at each LINK's home, and a retraction homed where the caller
    /// may not read crosses as its position alone, never its address
    /// (PUB-6.47).
    FindLinksVHistory { d: Address, region: Vec<Span>, cur: Cursor, n: usize },
    /// RETRIEVEENDSETS (ASN-0131).
    RetrieveEndsets { d: Address, region: Vec<Span> },
    /// I→V projection of a link slot into a document (ASN-0098).
    ///
    /// The dual row (PUB-6.8): `d` is the doc-argument, so an unreadable `d`
    /// answers `Withheld` naming `d`; the link `a` is not one, so a link homed
    /// where the caller cannot read takes the reader's own absence answer
    /// instead. A `Withheld` here is therefore always about `d`, and never a
    /// statement about `a`.
    ///
    /// `slot` is numbered as [`Op::FollowLink`]'s, and a slot outside the
    /// link's arity answers `NotALink`, as an absent link does — M8 answers
    /// the two alike.
    ///
    /// **Over a stretch, in pages.** `region` names the content V-spans of
    /// `d` the projection is asked about, as [`Op::Image`]'s does, and the
    /// answer is the footprint among the ispans it resolves. Where the
    /// region resolves more ispans than one page of the join holds — M8's
    /// ispan budget, or fewer for a wide slot — the answer is the page's
    /// footprint and where the rest begins
    /// ([`Response::ProjectPage`](crate::Response::ProjectPage)), never a
    /// refusal for the ispans. `cur` is the continuation, as `Op::Image`'s
    /// is: the go-on of the page before, whole, with `region` the rest from
    /// where it names, held to the arrangement and the state that page read
    /// (M8's `project_on`).
    Project { a: Address, slot: usize, d: Address, region: Vec<Span>, cur: Option<GoOn> },
    /// Compound "arrangement-reachable and active".
    ///
    /// The dual row, as [`Op::Project`]'s: `d` is the doc-argument and an
    /// unreadable one answers `Withheld` naming `d`, while the link `a` is not
    /// one and so never answers `Withheld` (PUB-6.8).
    ///
    /// **What `a` answers instead.** It is the absence its three siblings
    /// answer, each in its own shape: a link homed where the caller cannot
    /// read is absent and answers `NotALink` — exactly what an address no link
    /// occupies answers — so, as at [`Op::ReadLink`], [`Op::FollowLink`] and
    /// [`Op::Project`], the answer never distinguishes an occupied address from
    /// an unoccupied one (PUB-6.6's table: `not_a_link` here). Never `false`,
    /// which is the retracted link's answer and would tell the caller that a
    /// link occupies the address. A retracted link in a home the caller *may*
    /// read is present to them, and still answers `false`.
    ///
    /// **Over a stretch of both subspaces, in pages.** `region` names the
    /// V-spans of `d` the read ranges over: content spans and then link
    /// spans. It answers `true` at the first page that finds a touch and
    /// `false` after the region's last ispan; a page that finds none with
    /// more to read answers where the rest begins
    /// ([`Response::DiscoverablePage`](crate::Response::DiscoverablePage)).
    /// `cur` is the continuation, as [`Op::Project`]'s is (M8's
    /// `addressably_discoverable_from_on`).
    DiscoverableFrom { a: Address, d: Address, region: Vec<Span>, cur: Option<GoOn> },
    /// Pre-edit link-survival what-if (ASN-0117 preview).
    DeleteOrphans { d: Address, p: VPos, width: Nat },
    /// Archival supersession lineage: claims with `old = y`.
    InClaims { y: Address, view: View },
    /// Archival supersession lineage: claims with `new = x`.
    OutClaims { x: Address, view: View },
    // ── publication reads (PUB-8.47): answers M10 composes rather than
    //    forwards to one store — what they need that no store computes is
    //    the `publication` card's ──
    /// The doc-metadata read (PUB-8.12), for each document of `docs`, in
    /// order.
    ///
    /// One read at one snapshot, each document answered in its place as a
    /// read of it alone answers it — its metadata, or that read's refusal —
    /// and no entry fails the list. An address named twice is answered
    /// twice; an empty list answers an empty list.
    ///
    /// It answers a document's publication state, its owner account, and its
    /// birth version with that version's birth extent — what a client's own
    /// PUB-3.19 admission test needs — and, of the address named, its shot
    /// terms, its fork source (below) and its own content count, never
    /// floated: for a bare published document whose chain has a member, the
    /// count of the arrangement it held before its first version (PUB-2.66).
    /// That count is a sum over the address's content ispans, the one part of
    /// this answer whose cost grows with the document's fragmentation — what
    /// the span-set read pays for its content extent. Beside them it answers
    /// the position the arrangement a reader of the address named reads last
    /// changed at, the one part of the answer that floats (M5's
    /// `arranged_at` of that arrangement, which `reading_surface` decides): a
    /// bare published document whose chain has a member answers its trunk
    /// head's (PUB-2.53), every other address its own. Each document is a
    /// doc-argument (PUB-6.1), judged in its own entry's place
    /// ([`consult_entries`]): unreadable ⟹ that entry is `withheld`
    /// (fail-open at the consult, PUB-6.12). It must
    /// also be a registered document: unregistered, or any other tier, ⟹
    /// that entry is `DocNotRegistered` — M10's own refusal, like
    /// [`Op::EditionClaims`]'s, since this read composes its answer from
    /// more than one store and so reaches none that could raise one — the
    /// consult first, as a read of the one document answers. A version
    /// member answers its
    /// document's state (PUB-2.15) — and, beside it, its own shot terms where
    /// the shot minted it (signed-ops D25: the count the client placed and
    /// the base extent its copy took, what a verifier of the member's entry
    /// signature reads off the member), and its own fork source where a
    /// `version` minted it (the fork-source design record).
    ///
    /// [`consult_entries`]: crate::consult_entries
    DocMetadata { docs: Vec<Address> },
    /// The audit-view edition-claim lookup (PUB-8.46).
    ///
    /// It answers every unsuperseded claim of the edition-claim class whose
    /// `to` slot overlaps `target`'s subtree, whether or not retracted, each
    /// with its home (the edition) and its retraction stated. Overlap is
    /// wider than denotation, and that width is the containment the lookup is
    /// for: asking about a document yields the claims on it and on its
    /// versions, and a `to` slot spanning the subtree without denoting an
    /// address in it is still a row. Class membership is the other way — by
    /// denotation over the type slot — so the two slots are read by different
    /// regimes.
    ///
    /// `target` is a doc-argument (unreadable ⟹ `withheld`) and must be a
    /// registered document: unregistered, or any other tier, ⟹
    /// `DocNotRegistered` — M10's own refusal, since this read composes a
    /// world capability rather than calling one store operation, and the
    /// check is what confines the lookup to one document's claims. Each
    /// surviving row is then kept only where the caller can read its home
    /// (PUB-6.13), so a draft edition's claim is invisible to a stranger.
    /// The client's PUB-3.19 admission test over each home is its own,
    /// through [`Op::DocMetadata`].
    ///
    /// **Order.** The rows come back in link-address order — the order the
    /// world answers the class in, preserved through the home filter — so
    /// dropping a row never reorders its neighbours and a client may page or
    /// diff the answer without sorting it first.
    EditionClaims { target: Address },
    /// The any-principal discovery read (PUB-8.47; RES-224).
    ///
    /// It is the grant fold's live universal set, exposed to a bound
    /// principal — one row per content prefix with the issuers who granted it
    /// to every principal, in prefix order — and empty for the guest
    /// (PUB-5.109): an answer, never a refusal, since grants reach principals
    /// alone. It takes how many rows and from where, and no account
    /// (PUB-2079): the set is a board population, and the answer does not
    /// depend on which principal asks, only on guest against bound. It names
    /// no document, so nothing is consulted and nothing withheld: `cur` is a
    /// place in an order, and says nothing of what stands there.
    ///
    /// **A page ends** at `n` rows, `0` read as `1`; at the row or the address
    /// that would take it past what an answer may weigh
    /// ([`Response::MAX_ANSWER_BYTES`](crate::Response::MAX_ANSWER_BYTES)), the
    /// first always let in, and one that is no row weighed as a row's is; or once it has looked at
    /// [`MAX_UNIVERSAL_PLACES`](crate::MAX_UNIVERSAL_PLACES) addresses, rows or
    /// none. Any account may share over what is not theirs, which is stored and
    /// is no row, so a page may be short, or empty, and not be the last
    /// (PUB-3074). The next page is what is answered past the address that the
    /// last one gave, whether or not anything stands there (PUB-3076).
    ///
    /// **`n` of `None` asks for no page**: for all that is answered past `cur`,
    /// in one answer. It is that, where one page holds it, and is refused
    /// `TooManyItems` where one does not, and never a part: whoever asks so
    /// reads no word that there is more.
    ///
    /// The served row is fold-filtered, never raw (RES-231, RES-264,
    /// RES-273, RES-298): each stored row is narrowed to the prefix its issuer
    /// ω-owns, so a client is handed the set the fold *answers* from and
    /// never the index it keys on (RES-258). The compare is ω's (RES-298) —
    /// the registry's `effective_owner_prefix` of the stored prefix against
    /// each issuer of the row — in three arms:
    ///
    /// * where ω of the stored prefix *is* the issuer's account, the stored
    ///   prefix, unchanged: that account, a document of it, or a sub-prefix
    ///   of it no delegation has seated (RES-298's named residue — ω answers
    ///   the issuer there until a delegation seats the sub-prefix, and the row
    ///   drops at the next read after);
    /// * where the stored prefix contains the issuer's account and is not it —
    ///   wider, an agent's share over its hirer's prefix (RES-264) — the
    ///   issuer's own account, which is every document the issuer owns under
    ///   the stored prefix and exactly what the fold's probe answers `true`
    ///   for;
    /// * otherwise no row: a stranger's record over a stranger's document
    ///   (RES-231's cell), and a hirer's grant beneath its registered
    ///   sub-account — inside the hirer's account by address, the
    ///   sub-account's by ω, so the issuer is not the owner and the fold
    ///   honors the grant for no document.
    ///
    /// The compare is M3's own walk, one per address looked at, off the read's
    /// snapshot: no read class and no index is added (PUB-3.48), the fold's
    /// own universal index is what is read, and a page's price is the
    /// addresses it looks at (PUB-3078).
    ///
    /// What it serves is the client's — the arrival face, the any-principal
    /// arm, the back-fill — and never what the daemon *serves*: the feed
    /// applies the same live set itself at serve, so this read changes what a
    /// client may display and nothing about what it can read (PUB-8.42's
    /// list, not PUB-8.43's bound). Total, like every read that neither names
    /// nor derives a document.
    UniversalGrants { cur: Cursor, n: Option<usize> },
    /// What one account has shared (PUB-1289, PUB-3047 to PUB-3055).
    ///
    /// It is every grant that `account` wrote in its doc 1, each with the
    /// state the grant fold gives it, in the order of the grants' addresses,
    /// which is the order they were written in; a page at a time, as a
    /// window's is: up to `n` of them past `cur`, `0` read as `1`. The answer
    /// is [`Response::IssuedGrants`](crate::Response::IssuedGrants), and what
    /// a row says [`IssuedGrant`](crate::IssuedGrant).
    ///
    /// **A page ends** at `n` rows; at the row that would take it past what an
    /// answer may weigh
    /// ([`Response::MAX_ANSWER_BYTES`](crate::Response::MAX_ANSWER_BYTES)),
    /// its first row let in whatever that weighs; or once it has looked at
    /// [`MAX_ISSUED_LINKS`](crate::MAX_ISSUED_LINKS) links of the class, grants
    /// or none. Whoever once held a key of the account may have left any number
    /// of records there that are no grants, and nobody can take one away
    /// (PUB-3051), so a page may be short, or empty, and not be the last.
    ///
    /// **Anybody is answered alike**, a guest among them, of any account, so
    /// nothing is consulted and nothing withheld (PUB-3050): the records are
    /// links of a published document, which everybody may read. A row names a
    /// document by its address and says nothing of it: not that it stands, nor
    /// whether it is published (PUB-3049).
    ///
    /// **The state is the fold's**, but in one place: a grant that nothing has
    /// taken back and whose issuer ω-owns nothing of what it names counts for
    /// nothing, where the fold, which asks who owns a document only as it is
    /// read, holds it as standing. Where the prefix is wider than the issuer's
    /// own account the row says so beside it.
    ///
    /// An `account` that holds no seat, a document's address and a node's
    /// among them, is refused `NotAnAccount`; one that has shared nothing is
    /// answered an empty last page, also before its doc 1 stands (PUB-3055).
    IssuedGrants { account: Address, cur: Cursor, n: usize },
    // ── the publication's price (→ M7): a read that carries a write's
    //    members and forwards them to the one function that prices them ──
    /// The price of a publication, asked before the act (the link-sets
    /// design §5.7, EVERY IN-LOCK READ IS BOUNDED BY A REFUSAL AHEAD OF THE
    /// LOCK).
    ///
    /// It carries a [`Op::Publish`]'s five members, as the codec parses
    /// them for that write, and writes nothing. It answers what the
    /// publication is priced at over the snapshot the read pins: M7's
    /// `price_publication_reads`, the one function the transport's refusal
    /// ahead of its lock calls, so the figures are the ones
    /// `publication_over_budget` would name — answered whether or not
    /// either budget is passed, with both budgets beside them — and, beside
    /// those, the units the shot's re-insert comes to with the two budgets
    /// the store holds a re-insert to ([`Response::PublishCost`]). The
    /// price is read off a snapshot no write lock covers, as the refusal's
    /// is: the board may move before a `publish` of the same members is
    /// priced again.
    ///
    /// The caller's link-holding homes are the documents under the
    /// session's principal's seat that hold a link and that the principal
    /// may read: every one under its account, for a principal seated at
    /// one, and for the node's own principal — seated at the node, above
    /// every account — those it may read and no other. A guest holds no
    /// account and is priced with none. THE CLASS the price
    /// is taken at is this request's read predicate — the principal's, or
    /// the guest's — which is the class a `publish` of the same members
    /// would be committed at: nothing is counted in a document the caller
    /// may not read, and no home it may not read is counted.
    ///
    /// **The documents consulted.** The named drafts — the rendering
    /// `draft`, then each `also` draft, in the request's order — are
    /// doc-arguments ([`Op::doc_arguments`]): the price states the ispan
    /// count of each one a list re-windows, so an unreadable one answers
    /// `withheld`. The home of each `originals` entry is a derived one
    /// ([`Op::derived_doc_arguments`]): the price reads that original's
    /// stored type. The named drafts' stored values are read too, for the
    /// units, by M5's one count of them — nothing past its positions
    /// budget, which is arithmetic. Every other member is priced by request
    /// arithmetic, the caller's own home count and one stab of the
    /// correspondence records per stray place, wherever homed, counting
    /// those the read predicate admits the home of and no other — the
    /// count the refusal's detail states of the same request at the same
    /// class.
    ///
    /// [`Response::PublishCost`]: crate::Response::PublishCost
    PublishCost {
        target: PublishTarget,
        shot: Shot,
        places: Vec<Option<VPos>>,
        also_places: Vec<AlsoPlaces>,
        deposits: PublishDeposits,
    },
}

/// EditLink's successor, assembled by M10 from content V-specs or I-spans
/// (§4).
///
/// `from`/`to` take two of M7's three slot forms: content V-specs, resolved
/// here off the snapshot, or content I-spans, deposited verbatim (W6 (a) —
/// the re-made end of an accepted link is the original's own I-spans, cut
/// in I-space, and names no source). The address form is refused on them —
/// a deliberate narrowing, kept: an address-denoting successor endpoint is
/// `ill_formed_successor` at the build, naming the slot, and the wire's
/// parse admits no `addrs` object there; supersession of managed tuples goes
/// via [`Op::Emit`] + [`Op::AssertSup`]. The type slot is M7's three-form
/// [`SlotArg`], which [`Op::MakeLink`]'s three slots share.
///
/// **Refusal precedence.** A successor may be wrong in several places at once
/// and exactly one answer comes back, so the order decides it: the slots are
/// built `from`, then `to`, then `ty`, and the first that refuses speaks.
/// Within a slot the first offending spec speaks, `IllFormedSpec` ahead of
/// `SourceNotRegistered` on it; within an I-span slot the first span that is
/// no content I-span, `NotContentSubspace`. [`crate::FaultSite`] localizes
/// the refusal in two fields: `slot` names which of the three refused, in
/// M7's numbering ([`FROM`]/[`TO`]/[`TYPE`], the numbering
/// [`Op::FollowLink`]'s `slot` is already in), and `index` the offending
/// spec's or span's position within it.
///
/// A slot is also held to M7's per-slot budget — the spans it keeps
/// ([`MAX_SLOT_SPANS`]) — and
/// over it answers `SlotTooLarge`, naming the slot and no index, the slot
/// rather than one spec being at fault. Where both homes are registered
/// documents the caller owns — the write the door judges — the refusal is
/// M10's, raised as the slot crosses, once every spec reached so far has
/// passed its two checks, so a spec after the crossing is never reached.
/// Where they are not, the budget is M7's, answered after M7's home gate, so
/// the store's `HomeNotRegistered`/`NotOwner` speaks first and the answer
/// never turns on what a source the caller may not read holds; should that
/// gate pass after all — a home registered in the window between M10's
/// snapshot and the commit — it is M7 that answers `SlotTooLarge`, with no
/// site, and a successor under the budget commits as built, its sources
/// never consulted ([`OperationSurface::execute`] states that window). The
/// two name forms are the exception: an address-form type slot's count and
/// an I-span slot's count are the request's own, so each is held to the span
/// budget whoever asks.
///
/// [`FROM`]: crate::FROM
/// [`TO`]: crate::TO
/// [`TYPE`]: crate::TYPE
/// [`MAX_SLOT_SPANS`]: crate::MAX_SLOT_SPANS
/// [`OperationSurface::execute`]: crate::OperationSurface::execute
///
/// `Debug` by derive, where the [`Op`] that carries it writes its own: no
/// `Val` reaches this payload. So a client that meets an [`IllFormedSpec`] at
/// some `slot`/`index` can render the successor it sent, and a harness
/// comparing a built successor against a parsed one can write the
/// `assert_eq!` its [`PartialEq`] is for.
///
/// [`IllFormedSpec`]: crate::RejectCode::IllFormedSpec
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuccessorSpec {
    /// The successor's `from` slot: content V-specs, or content I-spans.
    ///
    /// A `Vec<VSpec>` converts into the first form (`SlotArg`'s `From`); the
    /// address form is refused at the build.
    pub from: SlotArg,
    /// The successor's `to` slot: content V-specs, or content I-spans.
    pub to: SlotArg,
    /// The successor's type slot, in any of [`SlotArg`]'s three forms.
    pub ty: SlotArg,
}

/// One I-span of [`Op::RetrieveI`]: `width` consecutive positions from `start`.
///
/// `start` is an I-address, and the positions are I-positions — element
/// positions of one document, which the op's shape holds to no subspace; in
/// the content subspace they are the positions a document's mint issues in
/// order, so a span over them is the chain's own ispan. A value, with [`Op`]'s
/// derives and for its reason; `Hash` because its two fields carry one, so a
/// caller may key a cache by the span it asked.
///
/// Its document is derived, never named: `document_of(start)` (PUB-6.38),
/// which [`Op::derived_doc_arguments`] computes and the consult walks. A
/// start that is no element position derives none, and the op's shape
/// refuses it ([`AskedIspanFault::NoElementPosition`]) ahead of any consult.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AskedIspan {
    /// The first I-address of the span — an element position.
    pub start: Address,
    /// How many consecutive positions from it, at least one.
    pub width: Nat,
}

/// How an [`AskedIspan`] fails the op's shape.
///
/// These are the two faults [`Op::derived_doc_arguments`] refuses, by
/// address arithmetic on the span's own fields and before any consult. Named
/// here, beside the list it refuses, and lowered to its rejection by the
/// consult that walks the list: the first to `NotContentSubspace`, the second
/// to `EmptyWidth`, each naming the span's index as its site, as a malformed
/// RETRIEVEV spec names its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AskedIspanFault {
    /// The start names no element position, so no document derives from it.
    ///
    /// It is a node's, an account's or a document's own address.
    NoElementPosition,
    /// The width is zero: a span over no position.
    EmptyWidth,
}

/// The fieldless echo of [`Op`], plus [`OpKind::LandPreview`],
/// [`OpKind::Land`] and [`OpKind::Unparseable`].
///
/// It has one unit variant per operation, one for the question what a
/// landing would make and one for the write that makes it. Those two a
/// transport answers itself, and their refusals are this crate's all the
/// same. `execute` only ever sees an
/// already-parsed [`Request`], so a `Codec::parse` failure has produced no
/// `Op`; the transport builds that one `Response::Rejected` itself, around
/// [`Rejection::unparseable`], which stamps it `OpKind::Unparseable`
/// (§Public interface/Codec). [`Op::kind`] produces every variant except
/// those three. `Copy + PartialEq` so `execute` captures it before dispatch
/// moves the op and threads it to both idempotency steps and its own two
/// gates' rejections — every other rejection takes its own copy off the op,
/// save the successor build's, which names `OpKind::EditLink` itself — and
/// the retry memo's lookup can match it (§7); `Hash` so a caller may key by
/// it — per-operation counters and sets are what a transport instruments
/// this surface with, and only this crate can supply the impl. Not
/// `#[non_exhaustive]`, for [`Op`]'s reason.
///
/// [`Rejection::unparseable`]: crate::Rejection::unparseable
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum OpKind {
    /// The kind of [`Op::CreateNewDocument`].
    CreateNewDocument,
    /// The kind of [`Op::Delegate`].
    Delegate,
    /// The kind of [`Op::RegisterNode`].
    RegisterNode,
    /// The kind of [`Op::Fork`].
    Fork,
    /// The kind of [`Op::CreateWellKnownDocument`].
    CreateWellKnownDocument,
    /// The kind of [`Op::NextAccountPrefix`].
    NextAccountPrefix,
    /// The kind of [`Op::PrincipalPrefix`].
    PrincipalPrefix,
    /// The kind of [`Op::EffectiveOwner`].
    EffectiveOwner,
    /// The kind of [`Op::Insert`].
    Insert,
    /// The kind of [`Op::Delete`].
    Delete,
    /// The kind of [`Op::Copy`].
    Copy,
    /// The kind of [`Op::Reinstate`].
    Reinstate,
    /// The kind of [`Op::Rearrange`].
    Rearrange,
    /// The kind of [`Op::SetArrangement`].
    SetArrangement,
    /// The kind of [`Op::Edit`].
    Edit,
    /// The kind of [`Op::Version`].
    Version,
    /// The kind of [`Op::Stage`].
    Stage,
    /// The kind of [`Op::Publish`].
    Publish,
    /// The kind of [`Op::MakeLink`].
    MakeLink,
    /// The kind of [`Op::Emit`].
    Emit,
    /// The kind of [`Op::Nullify`].
    Nullify,
    /// The kind of [`Op::AssertSup`].
    AssertSup,
    /// The kind of [`Op::EditLink`].
    EditLink,
    /// The kind of [`Op::ReadLink`].
    ReadLink,
    /// The kind of [`Op::FollowLink`].
    FollowLink,
    /// The kind of [`Op::RetrieveV`].
    RetrieveV,
    /// The kind of [`Op::RetrieveI`].
    RetrieveI,
    /// The kind of [`Op::ContentFrontier`].
    ContentFrontier,
    /// The kind of [`Op::RetrieveDocVSpan`].
    RetrieveDocVSpan,
    /// The kind of [`Op::RetrieveDocVSpanSet`].
    RetrieveDocVSpanSet,
    /// The kind of [`Op::LineNumbers`].
    LineNumbers,
    /// The kind of [`Op::ShowOrigin`].
    ShowOrigin,
    /// The kind of [`Op::ShowDeletions`].
    ShowDeletions,
    /// The kind of [`Op::Compare`].
    Compare,
    /// The kind of [`Op::FindDocsContaining`].
    FindDocsContaining,
    /// The kind of [`Op::Image`].
    Image,
    /// The kind of [`Op::FindLinksV`].
    FindLinksV,
    /// The kind of [`Op::FindLinksFtt`].
    FindLinksFtt,
    /// The kind of [`Op::CountV`].
    CountV,
    /// The kind of [`Op::CountFtt`].
    CountFtt,
    /// The kind of [`Op::WindowV`].
    WindowV,
    /// The kind of [`Op::WindowFtt`].
    WindowFtt,
    /// The kind of [`Op::CountVByHome`].
    CountVByHome,
    /// The kind of [`Op::FindLinksVHistory`].
    FindLinksVHistory,
    /// The kind of [`Op::RetrieveEndsets`].
    RetrieveEndsets,
    /// The kind of [`Op::Project`].
    Project,
    /// The kind of [`Op::DiscoverableFrom`].
    DiscoverableFrom,
    /// The kind of [`Op::DeleteOrphans`].
    DeleteOrphans,
    /// The kind of [`Op::InClaims`].
    InClaims,
    /// The kind of [`Op::OutClaims`].
    OutClaims,
    /// The kind of [`Op::DocMetadata`].
    DocMetadata,
    /// The kind of [`Op::EditionClaims`].
    EditionClaims,
    /// The kind of [`Op::UniversalGrants`].
    UniversalGrants,
    /// The kind of [`Op::IssuedGrants`].
    IssuedGrants,
    /// The kind of [`Op::PublishCost`].
    PublishCost,
    /// A frame that never parsed into an `Op`.
    ///
    /// [`Rejection::unparseable`] stamps it, on the transport's parse
    /// failure, and [`Op::kind`] never does.
    ///
    /// [`Rejection::unparseable`]: crate::Rejection::unparseable
    Unparseable,
    /// The question what a landing would make, which no [`Op`] asks.
    ///
    /// The daemon answers it by the landing's own steps, ahead of which it
    /// has checks of its own; a store's refusal of one of those steps is
    /// lowered under this kind ([`lower_txn`](crate::lower_txn)).
    LandPreview,
    /// The write of a whole landing, which no [`Op`] asks for either.
    ///
    /// The daemon commits it itself, by the same steps, and its
    /// acknowledgment is kept in this crate's memo under this kind
    /// ([`OperationSurface::remember`](crate::OperationSurface::remember)).
    Land,
}

impl Op {
    /// Returns whether this op is a read: one half of `Op`'s partition (§1).
    ///
    /// Reads and writes partition `Op` exhaustively (`is_write == !is_read`),
    /// keyed to the grouping in `Op`'s definition. `execute` gates on this
    /// split (writes get a proven-bound principal; reads don't), and it
    /// selects the dispatch function. Exhaustive match with no `_` arm — a
    /// new `Op` variant fails to compile here (and at both dispatch
    /// functions) until classified, never silently defaulting into either
    /// half.
    ///
    /// Public because the partition is a fact about the request, not an
    /// implementation detail of the lifecycle: a transport that serializes
    /// or records writes must know which side an `Op` falls on *before*
    /// [`OperationSurface::execute`] takes it, and this is the one answer.
    ///
    /// [`OperationSurface::execute`]: crate::OperationSurface::execute
    //
    // The two-arm shape is load-bearing (compile-time non-exhaustiveness on a
    // new variant), so the `matches!` rewrite clippy suggests is refused.
    #[allow(clippy::match_like_matches_macro)]
    pub fn is_read(&self) -> bool {
        match self {
            Op::NextAccountPrefix { .. }
            | Op::PrincipalPrefix { .. }
            | Op::EffectiveOwner { .. }
            | Op::DocMetadata { .. }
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
            | Op::EditionClaims { .. }
            | Op::PublishCost { .. }
            | Op::UniversalGrants { .. }
            | Op::IssuedGrants { .. } => true,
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
            | Op::EditLink { .. } => false,
        }
    }

    /// Returns whether this op is a write: the other side of [`Op::is_read`].
    ///
    /// It is defined as that answer's absence, so the two cannot disagree
    /// about a variant.
    pub fn is_write(&self) -> bool {
        !self.is_read()
    }

    /// Returns the op's fieldless echo, never [`OpKind::LandPreview`],
    /// [`OpKind::Land`] nor [`OpKind::Unparseable`].
    pub fn kind(&self) -> OpKind {
        match self {
            Op::CreateNewDocument { .. } => OpKind::CreateNewDocument,
            Op::Delegate { .. } => OpKind::Delegate,
            Op::RegisterNode { .. } => OpKind::RegisterNode,
            Op::Fork { .. } => OpKind::Fork,
            Op::CreateWellKnownDocument { .. } => OpKind::CreateWellKnownDocument,
            Op::NextAccountPrefix { .. } => OpKind::NextAccountPrefix,
            Op::PrincipalPrefix { .. } => OpKind::PrincipalPrefix,
            Op::EffectiveOwner { .. } => OpKind::EffectiveOwner,
            Op::DocMetadata { .. } => OpKind::DocMetadata,
            Op::Insert { .. } => OpKind::Insert,
            Op::Delete { .. } => OpKind::Delete,
            Op::Copy { .. } => OpKind::Copy,
            Op::Reinstate { .. } => OpKind::Reinstate,
            Op::Rearrange { .. } => OpKind::Rearrange,
            Op::SetArrangement { .. } => OpKind::SetArrangement,
            Op::Edit { .. } => OpKind::Edit,
            Op::Version { .. } => OpKind::Version,
            Op::Stage { .. } => OpKind::Stage,
            Op::Publish { .. } => OpKind::Publish,
            Op::MakeLink { .. } => OpKind::MakeLink,
            Op::Emit { .. } => OpKind::Emit,
            Op::Nullify { .. } => OpKind::Nullify,
            Op::AssertSup { .. } => OpKind::AssertSup,
            Op::EditLink { .. } => OpKind::EditLink,
            Op::ReadLink { .. } => OpKind::ReadLink,
            Op::FollowLink { .. } => OpKind::FollowLink,
            Op::RetrieveV { .. } => OpKind::RetrieveV,
            Op::RetrieveI { .. } => OpKind::RetrieveI,
            Op::ContentFrontier { .. } => OpKind::ContentFrontier,
            Op::RetrieveDocVSpan { .. } => OpKind::RetrieveDocVSpan,
            Op::RetrieveDocVSpanSet { .. } => OpKind::RetrieveDocVSpanSet,
            Op::LineNumbers { .. } => OpKind::LineNumbers,
            Op::ShowOrigin { .. } => OpKind::ShowOrigin,
            Op::ShowDeletions { .. } => OpKind::ShowDeletions,
            Op::Compare { .. } => OpKind::Compare,
            Op::FindDocsContaining { .. } => OpKind::FindDocsContaining,
            Op::Image { .. } => OpKind::Image,
            Op::FindLinksV { .. } => OpKind::FindLinksV,
            Op::FindLinksFtt { .. } => OpKind::FindLinksFtt,
            Op::CountV { .. } => OpKind::CountV,
            Op::CountFtt { .. } => OpKind::CountFtt,
            Op::WindowV { .. } => OpKind::WindowV,
            Op::WindowFtt { .. } => OpKind::WindowFtt,
            Op::CountVByHome { .. } => OpKind::CountVByHome,
            Op::FindLinksVHistory { .. } => OpKind::FindLinksVHistory,
            Op::RetrieveEndsets { .. } => OpKind::RetrieveEndsets,
            Op::Project { .. } => OpKind::Project,
            Op::DiscoverableFrom { .. } => OpKind::DiscoverableFrom,
            Op::DeleteOrphans { .. } => OpKind::DeleteOrphans,
            Op::InClaims { .. } => OpKind::InClaims,
            Op::OutClaims { .. } => OpKind::OutClaims,
            Op::EditionClaims { .. } => OpKind::EditionClaims,
            Op::UniversalGrants { .. } => OpKind::UniversalGrants,
            Op::IssuedGrants { .. } => OpKind::IssuedGrants,
            Op::PublishCost { .. } => OpKind::PublishCost,
        }
    }

    /// Returns a read's doc-argument list, in declaration order.
    ///
    /// They are the named documents the doc-argument consult tests (PUB-6.1,
    /// PUB-6.4), so the first unreadable one is the `site.addr` a `Withheld`
    /// rejection carries. Within a list, in index order; across an op's
    /// lists, in declaration order (a spec-set's docs, then ρ₁'s regions
    /// before ρ₂'s, `d_a` before `d_b`, and `project`/`discoverable_from`'s
    /// `d` — the dual row's first, PUB-6.8). Every other read — the FTT
    /// descriptor family (its `home` is a coverage constraint, not a named
    /// document), the raw link reads (link-address absence, PUB-6.6, never
    /// withheld), the lineage probes (`y`/`x` are probe keys, PUB-6.12), the
    /// namespace reads (the owner-of-address read among them: its `addr` is a
    /// registry probe, never a document argument, AUTH-6.37), the any-principal
    /// discovery read (its cursor is a place in an order, and its rows are
    /// fold-filtered at its own arm, PUB-8.47), the read by identity (each span derives its document
    /// rather than naming one, [`Op::derived_doc_arguments`]), the
    /// doc-metadata list (each document judged in its own entry's place,
    /// [`consult_entries`], so one it may not read refuses that entry and
    /// never the request) — names no document to withhold and answers the
    /// empty list; and every write answers it too, its source consult being
    /// the write door's own list, [`Op::source_arguments`] (PUB-6.23).
    ///
    /// Public as a fact about the request: it is what a caller reads, with
    /// [`Op::derived_doc_arguments`], to know which documents a read's
    /// `Withheld` may name. The consult over it is [`consult_read`], shared by
    /// both front doors that run it — [`OperationSurface::execute`] over the
    /// snapshot it pins, and a transport answering a historical read over the
    /// head before any reconstruction (PUB-6.49) — so the list, its order and
    /// the verdict have one spelling.
    ///
    /// [`consult_entries`]: crate::consult_entries
    /// [`consult_read`]: crate::consult_read
    /// [`OperationSurface::execute`]: crate::OperationSurface::execute
    pub fn doc_arguments(&self) -> Vec<&Address> {
        match self {
            Op::RetrieveV { specs, .. } => specs.iter().map(|s| &s.doc).collect(),
            Op::RetrieveDocVSpan { doc }
            | Op::RetrieveDocVSpanSet { doc }
            | Op::LineNumbers { doc, .. } => vec![doc],
            Op::ShowOrigin { doc, .. } => vec![doc],
            Op::ShowDeletions { d_a, d_b } => vec![d_a, d_b],
            Op::Compare { rho1, rho2, .. } => rho1.iter().chain(rho2).map(|r| &r.region.doc).collect(),
            Op::FindDocsContaining { regions } => regions.iter().map(|r| &r.doc).collect(),
            Op::Image { d, .. }
            | Op::FindLinksV { d, .. }
            | Op::CountV { d, .. }
            | Op::WindowV { d, .. }
            | Op::CountVByHome { d, .. }
            | Op::FindLinksVHistory { d, .. }
            | Op::RetrieveEndsets { d, .. }
            | Op::DeleteOrphans { d, .. }
            | Op::Project { d, .. }
            | Op::DiscoverableFrom { d, .. } => vec![d],
            // The edition lookup's `target` is a named document, not a probe
            // key, and the consulted one (PUB-8.46; the H1 row: unreadable ⟹
            // withheld). `doc_metadata` names its documents too, and answers
            // nothing about one the caller cannot read (PUB-8.12) — but each
            // in its own entry's place, so its list is judged there
            // ([`consult_entries`]) and named among the reads below.
            Op::EditionClaims { target } => vec![target],
            // The frontier read names its document (the media record: "a
            // doc-argument op of its own"), and on a draft its answer is the
            // draft's mint count plus one, so it takes PUB-6.1's row by
            // PUB-6.12's rule.
            Op::ContentFrontier { doc } => vec![doc],
            // The price read names its drafts — the rendering draft, then
            // each `also` draft, in the request's order — and its answer
            // states the ispan count of each one a list re-windows, so each
            // is consulted by the same rule.
            Op::PublishCost { shot, .. } => shot.draft.iter().chain(&shot.also).collect(),
            // No named document to withhold (see above); written out rather
            // than wildcarded so a new read variant is classified here on
            // purpose, never defaulted to "consults nothing". The read by
            // identity is among them by design: it names no document — each
            // span derives one, and the derived list is
            // [`Op::derived_doc_arguments`], walked by the same consult. So
            // is the doc-metadata list: its documents are judged one an
            // entry, never the request's ([`consult_entries`]).
            Op::RetrieveI { .. }
            | Op::DocMetadata { .. }
            | Op::NextAccountPrefix { .. }
            | Op::PrincipalPrefix { .. }
            | Op::EffectiveOwner { .. }
            | Op::ReadLink { .. }
            | Op::FollowLink { .. }
            | Op::FindLinksFtt { .. }
            | Op::CountFtt { .. }
            | Op::WindowFtt { .. }
            | Op::InClaims { .. }
            | Op::OutClaims { .. }
            | Op::UniversalGrants { .. }
            | Op::IssuedGrants { .. }
            | Op::CreateNewDocument { .. }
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
            | Op::EditLink { .. } => Vec::new(),
        }
    }

    /// Returns the documents a read derives rather than names (PUB-6.38).
    ///
    /// This derived-argument list is the documents a read consults that it
    /// does not name but derives by address arithmetic on its own fields (the
    /// media record's "each I-span confined to one derived document";
    /// PATTERNS P29) — [`Op::RetrieveI`]'s, `document_of` of each span's
    /// start, in span order, and [`Op::PublishCost`]'s, the home of each
    /// `originals` entry, in the list's order — which [`consult_read`] walks *after*
    /// [`Op::doc_arguments`]'s named ones, so the first unreadable derived
    /// document answers `Withheld` naming it before dispatch, and the
    /// historical door walks it the same way (PUB-6.49). Owned, where the
    /// named list lends borrows: a derived document is no field of the op.
    ///
    /// A span never crosses a document: it advances its start's last
    /// component alone, and the document prefix is invariant under that, so
    /// confinement holds by construction and no check is needed for it.
    ///
    /// Every other op answers the empty list, written out with no wildcard
    /// for [`Op::doc_arguments`]'s reason: a new read decides here whether
    /// its argument is derived.
    ///
    /// # Errors
    ///
    /// The shape refusal rides the derivation, by the span's index: a span of
    /// zero width spans nothing ([`AskedIspanFault::EmptyWidth`]), and one whose
    /// start names no element position — a node's, an account's or a
    /// document's own address — derives nothing
    /// ([`AskedIspanFault::NoElementPosition`]). The first such span answers, its
    /// width judged ahead of its start. Either is refused here, *before* any
    /// document is consulted and before any store is asked, so the list is
    /// bounded by the span count the parser caps and a prober learns nothing a
    /// span's shape did not already say.
    ///
    /// [`consult_read`]: crate::consult_read
    pub fn derived_doc_arguments(&self) -> Result<Vec<Address>, (usize, AskedIspanFault)> {
        match self {
            Op::RetrieveI { spans, .. } => spans
                .iter()
                .enumerate()
                .map(|(index, span)| {
                    if span.width == Nat::from(0u32) {
                        return Err((index, AskedIspanFault::EmptyWidth));
                    }
                    if span.start.level() != Level::Element {
                        return Err((index, AskedIspanFault::NoElementPosition));
                    }
                    document_of(&span.start).ok_or((index, AskedIspanFault::NoElementPosition))
                })
                .collect(),
            // The price reads each original's stored type where its entry
            // names a rest, so the original's home is consulted: the
            // document of the link's address, an address that is no
            // element's deriving none — the write's plan refuses that entry.
            Op::PublishCost { deposits, .. } => {
                Ok(deposits.originals.iter().filter_map(|entry| document_of(&entry.old)).collect())
            }
            Op::ContentFrontier { .. }
            | Op::NextAccountPrefix { .. }
            | Op::PrincipalPrefix { .. }
            | Op::EffectiveOwner { .. }
            | Op::ReadLink { .. }
            | Op::FollowLink { .. }
            | Op::RetrieveV { .. }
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
            | Op::UniversalGrants { .. }
            | Op::IssuedGrants { .. }
            | Op::CreateNewDocument { .. }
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
            | Op::EditLink { .. } => Ok(Vec::new()),
        }
    }

    /// Returns a write's source-argument list, in declaration order.
    ///
    /// They are the documents whose arrangement — or, for `reinstate`,
    /// `set_arrangement` and `edit`, whose minted content — the write reads
    /// before it
    /// writes (PUB-6.23, PUB-6.24, PUB-6.4), so the first unreadable one is
    /// the `site.addr` the write door's `Withheld` rejection carries. `copy`
    /// names each `specs[].source` by index; `reinstate` each distinct
    /// `ispans[].origin` in ispan order, and `set_arrangement` and `edit` each
    /// distinct origin of the ispans their changes place, in the changes'
    /// order, the destination's own I-space excepted (the shot's rule: the document's
    /// own needs no consult — address arithmetic on the stated origin,
    /// PUB-2.15); `version` its `d_src`; `stage` its `from`, the surface it
    /// copies; `make_link` and `edit_link`
    /// the document of every `Resolve`-form slot's V-spec — slots in the
    /// wire's declared order `from`, `to`, `ty`, specs by index within a slot.
    /// An address-form or I-span slot names no source: an address is not
    /// secret and needs no read to write (PUB-1.13, PUB-6.24), and an I-span
    /// is an address with a width, so both are ungated and contribute nothing
    /// here — which is the read check's door channel (W6 (a)).
    ///
    /// `fork` reads no source (PUB-6.23) and answers the empty list, as does
    /// every other write — `publish`'s source gate is the composite's own,
    /// threaded per origin through the predicate M10 hands M5 (PUB-8.1), and
    /// `emit`'s endpoints are address-form (PUB-6.11) — and every read, whose
    /// consult is [`Op::doc_arguments`] (and, for the read by identity,
    /// [`Op::derived_doc_arguments`]). Written out, no wildcard, so a new
    /// variant is classified here on purpose.
    ///
    /// Public for the reason [`Op::doc_arguments`] is: the list is a fact
    /// about the request, and a transport that wants to know which documents
    /// a write will read before it dispatches it reads the same list.
    pub fn source_arguments(&self) -> Vec<&Address> {
        /// Appends a `Resolve`-form slot's source documents to `out`.
        ///
        /// It reads no arrangement: a `Resolve` slot names its sources, and
        /// resolving them is M5's act, on the far side of the consult this
        /// list feeds. The two name forms have none (`SlotArg::specs`).
        fn push_resolve_sources<'a>(slot: &'a SlotArg, out: &mut Vec<&'a Address>) {
            out.extend(slot.specs().iter().map(|s| &s.source));
        }
        /// Returns the distinct origins the ispans state, in ispan order, as
        /// the client states them — the address a `withheld` names — the
        /// destination's own I-space excepted: a stated origin projecting
        /// to `doc`'s trunk (PUB-2.15) is the writer's own, which the
        /// deferral has just found it owns. The one arm the two writes by
        /// identity share.
        fn distinct_origins<'a>(
            doc: &Address,
            ispans: impl IntoIterator<Item = &'a ShotIspan>,
        ) -> Vec<&'a Address> {
            let own = trunk_of(doc);
            let mut out: Vec<&Address> = Vec::new();
            for ShotIspan { origin, .. } in ispans {
                if trunk_of(origin) != own && !out.contains(&origin) {
                    out.push(origin);
                }
            }
            out
        }
        match self {
            Op::Copy { specs, .. } => specs.iter().map(|s| &s.source).collect(),
            Op::Reinstate { doc, ispans, .. } => distinct_origins(doc, ispans),
            // The ispans an edit places by identity are REINSTATE's, consulted
            // as REINSTATE's are, over every change in the changes' order —
            // under either of the edit's two names, whose request is one
            // type: a change that mints names no source. The head, the base
            // and the sides are names, not sources — an address is not
            // secret (PUB-1.13). That holds while M5 reads nothing of a
            // named document but a published chain's and a registration: it
            // judges the head and the base against the draft's chain, a
            // published document's, and asks the head of a draft with none
            // its registration alone, a document's existence being visible
            // (PUB-1.14).
            Op::SetArrangement { doc, arrangement: edit, .. } | Op::Edit { doc, edit, .. } => {
                distinct_origins(doc, edit.ispans())
            }
            Op::Version { d_src, .. } => vec![d_src],
            Op::Stage { from } => vec![from],
            Op::MakeLink { from, to, ty, .. } => {
                let mut out = Vec::new();
                push_resolve_sources(from, &mut out);
                push_resolve_sources(to, &mut out);
                push_resolve_sources(ty, &mut out);
                out
            }
            // The successor's three slots in declared order, each
            // contributing its `Resolve` sources and nothing in the two name
            // forms ([`SuccessorSpec`]).
            Op::EditLink { successor, .. } => {
                let mut out = Vec::new();
                push_resolve_sources(&successor.from, &mut out);
                push_resolve_sources(&successor.to, &mut out);
                push_resolve_sources(&successor.ty, &mut out);
                out
            }
            // No source to consult (see above); written out rather than
            // wildcarded so a new write variant decides whether it reads one.
            Op::CreateNewDocument { .. }
            | Op::Delegate { .. }
            | Op::RegisterNode { .. }
            | Op::Fork { .. }
            | Op::CreateWellKnownDocument { .. }
            | Op::Insert { .. }
            | Op::Delete { .. }
            | Op::Rearrange { .. }
            | Op::Publish { .. }
            | Op::Emit { .. }
            | Op::Nullify { .. }
            | Op::AssertSup { .. }
            | Op::NextAccountPrefix { .. }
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
            | Op::IssuedGrants { .. } => Vec::new(),
        }
    }
}

// `Op`'s hand-written `Debug`, which renders an `Insert`'s values by count.
mod debug;

#[cfg(test)]
pub(crate) mod tests;
