//! THE DEPOSIT PLAN (the link-sets design §5.7): the request members a
//! publication carries beside its shot, the one function that validates
//! them in the design's order and returns the deposits the commit will stage
//! — read twice on one world, by the daemon's composer to build the body
//! the signature is checked against and by the composite to stage exactly
//! that — and the one function the member-position end form is spelled and
//! stored through.
//!
//! **The members** (THE REQUEST): [`PublishTarget`], where the publication
//! lands — a published document of the caller's, or an edition minted under
//! an account in the commit (`mint: true` with `account`, `doc` absent);
//! [`PublishDeposits`], the edition claim's flag (`claim: true`, at either
//! form), the four lists — `links`, one [`LinkEntry`] per accepted link,
//! `retract`, the held removals' marks by address, `read_with`, the sets
//! the document is newly read with, and `supersede`, the daughters the
//! member takes in, by address (the merge bridge lane, brief A: skep #805)
//! — and, beside `retract`, THE PRIVATE RIDER `originals` (§5.7 (vi′)):
//! one [`OriginalEntry`] per original the commit ends — a private link of
//! the caller's whose copy this request's `retract` list retracts, by
//! address, and the REST where one stands, the original's words no copy of
//! it ever covered, as content I-spans — and the flag `require_head`, which
//! deposits nothing: it asks that the publication land as the trunk's next
//! member or be refused whole. The rider and the flag are outside the
//! signed preimage and no term of the count: the rider's writes are
//! private, in the original's home, and the flag has none. An entry names
//! an address the commit mints by TAG ([`NamedAddress`]): the member by
//! `member`, the edition by `edition`. An end is one of three forms
//! ([`EndArg`]): the address form, the I-span form, or THE MEMBER-POSITION
//! FORM — spans of the member's positions inside `[1, placed]`
//! ([`MemberSpan`]), the form an end on this shot's own new words takes,
//! spelled in the signed row as the request spells it and stored as the
//! I-spans the commit mints.
//!
//! **The plan** ([`plan_deposits`]) runs THE VALIDATION's (3), (4), (4′),
//! (5) and (6) over a world — never a staging — and answers a
//! [`DepositPlan`]: the deposits per home in THE SIGNED ENTRY's order (the
//! member first, then a minted edition, then every other home in address
//! order; inside a home the edition claim, then the copies, then the
//! retractions, then the read-withs, then the supersession claims, each
//! list in declared order), each skip decided — a retraction whose target
//! is already retracted, a read-with that stands in a published home of the
//! caller's, a daughter a claim of the caller's own already names — each
//! copy's private claim beside it, outside the signed set, and, in a list
//! of its own that is in no home ([`DepositPlan::originals`]), the
//! originals the rider ends ([`PlannedOriginal`]), each with the fresh mark
//! its rest takes, an original already retracted skipped. A fault refuses
//! the whole ([`PlanFault`]): under `require_head`, a base the trunk has
//! moved past, naming the trunk's head, ahead of the lists; then the first
//! fault in list order, naming the entry. The edition claim is homed in
//! the edition whichever form names it — the tag `edition` at the mint
//! form, the trunk's own address at the document form, where it sorts among
//! the other homes — and the plan plans the row either way: whether the
//! document form may carry it at all (the edition holding no member yet) is
//! the composite's step, judged on the same base ahead of the plan.
//!
//! **Where the shot lands.** Where a member stands and the base is not the
//! trunk's head, M5 mints the base's daughter (PUB-2.39). Two members of
//! the request ask the plan that the shot mint the trunk's next member
//! instead. `require_head` asks it for the publication, whatever it
//! deposits, and the request is refused whole ([`PlanFault::HeadMoved`]). A
//! `supersede` list asks it for its claims, which name the member by tag:
//! without the flag the list is refused whole as `head_moved`, so every
//! claim the plan holds names the trunk's next member. A request with
//! neither lands as the daughter. The plan restates M5's destination rule
//! through M5's own head read, and `tests/it/publication.rs` holds the two
//! to each other over a kernel.
//!
//! **One world, one plan.** Under the daemon's serialization lock the
//! snapshot the admission reads IS the base the transaction opens on (the
//! survey's C8), and the plan is a pure function of that world and the
//! request, so the body the composer signs against and the deposits the
//! composite stages agree by construction; `tests/it/publication.rs` pins
//! the purity. The one read the plan takes from outside that world is the
//! request's own [`PublishDeposits::base_ispans`] — the words version ⟨k⟩
//! holds, read by the daemon ahead of the lock ([`base_ispans`]) and carried
//! on the request to both planners, a published member's positions being
//! the same on every snapshot — so (3) applies the panel filter's rule
//! against the request's own base and the in-lock read price gains no
//! term.

use std::collections::{BTreeMap, BTreeSet};

use skep_address::{
    content_subspace, document_of, is_prefix, subtree_of, validate, Address, Level, Nat, Span,
    SpanSet, Tumbler,
};
use skep_arrangement::{ordinal_vspan, trunk_head, trunk_of, Caller, HasM5, MintedIspan, Pairing, Ispan, Shot, VPos};
use skep_namespace::M3State;
use std::sync::{LazyLock, OnceLock};

use super::super::makelink::SlotArg;
use super::super::{is_correspondence_class, is_replaces_class};
use crate::budget::MAX_SLOT_SPANS;
use crate::class::coverage_class;
use crate::endset::{enc, Endset, Link};
use crate::registry::{registry, ShippedType};
use crate::error::{OldCause, OriginalCause, PlanFault, ReadWithCause, RetractCause, SupersedeCause};
use crate::state::{LinkState, LinkView, SpanView, View, FROM, TO, TYPE};
use crate::LinkWorld;

// ───────────────────────────── the members ─────────────────────────────

/// Where a publication lands.
///
/// The document form is today's: `doc`, a published document of the
/// caller's (a member names its document). The mint form (the design's (iv);
/// sweep 6 W16) names the PARENT ACCOUNT alone — `doc` absent — the commit
/// minting the edition under it and its first member beside it. An enum and
/// not an `Option<doc>` beside a flag: the two forms are two values with
/// their own readers — the trunk of `doc` at the one, the account at the
/// other — and every exhaustive match decides its mint arm, where an option
/// would let a request carry both or neither and leave each reader to
/// re-derive the form from two fields. Whether the commit writes the edition
/// claim is no part of the target: the claim is a deposit, carried once on
/// [`PublishDeposits::claim`] for either form.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PublishTarget {
    /// A published document of the caller's: the shot appends its chain.
    Document(Address),
    /// An edition minted in the commit under `account`, the shot its birth
    /// version.
    Mint {
        /// The parent account the edition is minted under.
        account: Address,
    },
}

impl PublishTarget {
    /// Returns the document the shot appends, at the document form.
    pub fn document(&self) -> Option<&Address> {
        match self {
            PublishTarget::Document(doc) => Some(doc),
            PublishTarget::Mint { .. } => None,
        }
    }

    /// Returns the parent account, at the mint form.
    pub fn account(&self) -> Option<&Address> {
        match self {
            PublishTarget::Document(_) => None,
            PublishTarget::Mint { account, .. } => Some(account),
        }
    }

    /// Returns whether the commit mints an edition.
    pub fn mints(&self) -> bool {
        matches!(self, PublishTarget::Mint { .. })
    }

    /// Returns the frame's `doc` term: the document's trunk, or the account.
    ///
    /// It is the address the shot's address form classes runs against too —
    /// at the mint form no ispan is the edition's own, the edition having no
    /// I-space before the commit, so an account there classes every ispan of
    /// another document as a window, as the commit will keep it.
    pub fn term(&self) -> Address {
        match self {
            PublishTarget::Document(doc) => trunk_of(doc),
            PublishTarget::Mint { account, .. } => account.clone(),
        }
    }
}

/// An address inside a publication's entries, or a tag standing for one the
/// commit mints.
///
/// The tags are the strings `member` and `edition` where an address is
/// expected — a `home`, an address-form end, a read-with's `from` at a mint
/// — each resolved by the daemon to the address it mints, the verifier
/// deriving both from the committed row (the design's M2: never a predicted
/// address). Ordered as the signed entry orders homes: the member first,
/// then the edition, then every address in address order.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum NamedAddress {
    /// The member the commit mints: the tag `member`.
    Member,
    /// The edition the commit mints: the tag `edition`.
    Edition,
    /// An address standing before the commit.
    Address(Address),
}

/// One span of the member's positions: the member-position end form.
///
/// `ordinal` is the first position, 1-based, and `width` the count, at
/// least one, the span inside `[1, placed]`. Canonical by THE LOWEST MEMBER
/// POSITIONS holding each value (the design's W3 (a)) — [`member_end`]'s
/// rule — so one body stands against one signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MemberSpan {
    /// The first position, 1-based.
    pub ordinal: u64,
    /// The count of positions, at least one.
    pub width: u64,
}

/// One end of a `links` entry, in one of the three forms a publication
/// admits.
///
/// A V-spec is admitted in no entry (the survey's ruling 7): the ceremony
/// sends I-spans, and the wire's codec refuses the form.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EndArg {
    /// The address form, the tags admitted among the addresses.
    Addrs(Vec<NamedAddress>),
    /// The I-span form: content I-spans recorded verbatim.
    Spans(Vec<Span>),
    /// The member-position form.
    Member(Vec<MemberSpan>),
}

/// One `links` entry: an accepted link's public copy, and the original it
/// stands for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LinkEntry {
    /// The copy's home: the member by tag, or a published document of the
    /// caller's by address.
    pub home: NamedAddress,
    /// The copy's `from`.
    pub from: EndArg,
    /// The copy's `to`.
    pub to: EndArg,
    /// The copy's type: the address form (no tag), or the I-span form.
    pub ty: EndArg,
    /// The original's address, where a private original stands behind the
    /// copy — in v1 on every entry; the daemon deposits the claim in its
    /// home.
    pub old: Option<Address>,
}

/// One entry of a publication's `originals` rider: an original the commit
/// ends, and the rest it keeps formatted (the link-sets design §5.7 (vi′);
/// §2).
///
/// `old` is a private link of the caller's whose copy — the `new` of an
/// active claim of the caller's naming `old` — this request's `retract`
/// list retracts; the commit retracts `old` at its own home in the same
/// transaction, so the mark taken off is drawn nowhere after. `rest` is the
/// original's words NO COPY OF IT HAS EVER COVERED — a cut copy's rest,
/// words a selection left out — as content I-spans; where it holds a span
/// the commit first writes a fresh mark of the original's type over exactly
/// those words in the original's home, so they keep the formatting as the
/// draft's own, then retracts the original. Empty where no rest stands.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OriginalEntry {
    /// The original: a private link of the caller's, by address.
    pub old: Address,
    /// The rest's spans, content I-spans within the original's own ends;
    /// empty where no rest stands.
    pub rest: Vec<Span>,
}

/// The deposits a publication carries beside its shot: the edition claim's
/// flag, the four optional lists and the private rider.
///
/// The claim is the first deposit of the edition's group whichever form
/// minted or named the edition, so its flag lives here, once, beside the
/// lists — never on the target. At the mint form the commit writes it homed
/// in the edition it mints; at the document form homed in `doc`'s trunk,
/// which must hold no member yet (the composite's refusal, `ClaimRefused`).
/// Either way it names the staging draft, which the request must then carry.
///
/// `supersede` (the merge bridge lane, brief A; skep #805) names the
/// DAUGHTERS the member takes in — members of `doc`'s own chain, a merged
/// version's sides — each deposited as one supersession claim, `old` the
/// daughter and `new` THE MEMBER THIS COMMIT MINTS, typed as `assert_sup`
/// types it, homed in `doc`'s trunk as the edition claim is at the document
/// form, in the shot's one commit. The two claims never land together: the
/// edition claim is a first version's, and a daughter exists only once a
/// member stands.
///
/// `originals` (the link-sets design §5.7 (vi′)) is THE PRIVATE RIDER
/// beside `retract`: the originals the commit ends, one [`OriginalEntry`]
/// each. Its writes are private — a retraction at the original's own home
/// and, over a rest, a fresh mark there — so it is outside the signed
/// preimage and no term of the count, as the correspondence records and the
/// re-window are; it rides the request as the four lists do, and is a
/// member of it, so a request carrying the rider alone is not empty and is
/// planned.
///
/// `require_head` is NO DEPOSIT: it asks that the publication land as the
/// trunk's next member or be refused whole. Set, at the document form, a
/// base the trunk has moved past is refused [`PlanFault::HeadMoved`] with
/// the head and nothing is kept, where without it the shot lands as that
/// base's daughter. It is outside the signed preimage, as the rider is, so
/// whoever sends a signed shot again may leave it out. At the mint form it
/// asks nothing: the edition has no chain before the commit. A request
/// carrying it alone is not empty and is planned, so the daemon's composer
/// meets the moved head ahead of the signature check.
///
/// `base_ispans` is THE BOARD'S OWN MEMBER, never the wire's: the ispans
/// VERSION ⟨k⟩ — the member the shot's base names — arranges over its
/// positions `1 ..= extent` ([`base_ispans`]), which THE VALIDATION's (3)
/// leaves out of what a successor must cover (§5.1's key (iii); E4 2.1).
/// The daemon reads them off the snapshot it prices the request on, ahead
/// of the serialization lock, and sets them here, so the composer and the
/// composite plan on one value; the codec never fills the member and
/// refuses a frame naming it. Empty, the plan holds no word as the base's:
/// every published content span is a successor's to cover.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct PublishDeposits {
    /// Whether the commit writes the edition claim (`claim: true`): typed the
    /// edition class, `from` the edition, `to` the staging draft.
    pub claim: bool,
    /// One entry per accepted link.
    pub links: Vec<LinkEntry>,
    /// The held removals' marks, by address.
    pub retract: Vec<Address>,
    /// The sets the document is newly read with, by address.
    pub read_with: Vec<Address>,
    /// The daughters the member supersedes, by address — version members of
    /// `doc`'s own chain; absent and empty alike on the wire.
    pub supersede: Vec<Address>,
    /// The originals the commit ends, one entry each — the private rider;
    /// absent and empty alike on the wire.
    pub originals: Vec<OriginalEntry>,
    /// Whether the publication lands as the trunk's next member or is
    /// refused whole (`require_head: true`): no deposit, and outside the
    /// signed preimage.
    pub require_head: bool,
    /// The ispans version ⟨k⟩ arranges over its positions `1 ..= extent`, in
    /// V-order — the daemon's read ahead of the lock ([`base_ispans`]), no
    /// member of the wire's; empty where none was read.
    pub base_ispans: Vec<Ispan>,
}

impl PublishDeposits {
    /// Returns whether the request asks nothing of the plan: no claim, none
    /// of the four lists, no original, and no `require_head`. That flag is no
    /// deposit, and is counted all the same: a request that sets it must be
    /// planned, the plan being where a moved head is refused. The base's
    /// ispans are not counted: they key (3)'s check of a `links` entry, and
    /// ask nothing.
    ///
    /// Every field is named, with no `..`, so a field added to the struct
    /// fails to compile here until it is counted.
    pub fn is_empty(&self) -> bool {
        let Self {
            claim,
            links,
            retract,
            read_with,
            supersede,
            originals,
            require_head,
            // The board's own read of the base, no member of the request.
            base_ispans: _,
        } = self;
        !*claim
            && !*require_head
            && links.is_empty()
            && retract.is_empty()
            && read_with.is_empty()
            && supersede.is_empty()
            && originals.is_empty()
    }
}

/// Returns the ispans VERSION ⟨k⟩ arranges — the member `shot`'s base names —
/// over its positions `1 ..= extent`, in V-order: the words it holds, its
/// own and its windows onto other documents alike, which THE VALIDATION's
/// (3) leaves out of what a successor must cover (§5.1's key (iii); E4 2.1).
///
/// A published member's positions `1 ..= extent` never change — its content
/// grows only by exempt deposits past them (PUB-2.43) — so the daemon reads
/// them off the snapshot it prices the request on, ahead of the
/// serialization lock, and the ispans read there are the ispans the commit's
/// base arranges. Empty where the shot has no base, or its base is no
/// version member: the bare document keys no save (E4 1.1). A base the
/// world does not hold reads empty, and the shot's own admission refuses
/// it.
///
/// The ispans are M5's own resolution of the member's content positions
/// `1 ..= extent` ([`M5State::resolve`](skep_arrangement::M5State::resolve)):
/// the ispans the range covers, owned, the one the extent ends inside clipped
/// there by the arrangement's own clip. An extent of no position names no
/// span and reads empty.
pub fn base_ispans<W: HasM5>(world: &W, shot: &Shot) -> Vec<Ispan> {
    let Some(base) = &shot.base else { return Vec::new() };
    if trunk_of(&base.member) == base.member {
        return Vec::new();
    }
    let positions = ordinal_vspan(VPos::content(Nat::from(1u32)), base.extent.clone());
    positions.map_or_else(Vec::new, |span| world.m5().resolve(&base.member, &span))
}

/// The words VERSION ⟨k⟩ holds, as THE VALIDATION's (3) subtracts them: the
/// base's ispans as I-spans, merged per level class into disjoint spans in
/// address order.
struct BaseWords(BTreeMap<usize, Vec<Span>>);

impl BaseWords {
    /// Returns the words `ispans` hold: each ispan's I-extent, its class merged.
    fn of(ispans: &[Ispan]) -> BaseWords {
        let all: SpanSet = ispans.iter().map(Ispan::iextent).collect();
        let classes = all.by_level_class().into_iter().filter_map(|(len, class)| Some((len, class.normalize().ok()?.iter().cloned().collect())));
        BaseWords(classes.collect())
    }

    /// Returns `spans` less every position the base holds, each span cut on
    /// its own: the published positions version ⟨k⟩ did not arrange, the
    /// pieces in order.
    fn unheld(&self, spans: &[Span]) -> Vec<Span> {
        spans.iter().flat_map(|s| self.unheld_of(s)).collect()
    }

    /// Returns `s` less every position the base holds: the pieces left.
    fn unheld_of(&self, s: &Span) -> Vec<Span> {
        let Some(class) = self.0.get(&s.start().len()).filter(|_| s.is_level_uniform()) else { return vec![s.clone()] };
        let reach = s.reach();
        let first = class.partition_point(|held| held.reach() <= *s.start());
        let mut out = Vec::new();
        let mut from = s.start().clone();
        for held in class[first..].iter().take_while(|held| *held.start() < reach) {
            if *held.start() > from {
                out.extend(Span::from_endpoints(from.clone(), held.start()).ok());
            }
            from = from.max(held.reach());
        }
        if from < reach {
            out.extend(Span::from_endpoints(from, &reach).ok());
        }
        out
    }
}

// ─────────────────────────── the commons values ───────────────────────────

/// Returns the read-with type — the commons value `1.1.0.1.0.1.0.3.71`.
///
/// It is the type of the read-with a publication writes through its one
/// door, `read_with` (the design's (vii)), and the type a `links` entry may
/// not carry. M7's own spelling, as [`super::super::correspondence_type`] is;
/// the engine's ledger pins the same address and its tests hold the two
/// equal.
pub fn read_with_type() -> &'static Address {
    static ADDR: LazyLock<Address> = LazyLock::new(|| commons(&[71]));
    &ADDR
}

/// Returns the edition-claim type — the commons value `1.1.0.1.0.1.0.3.14`
/// (R20).
///
/// It is the type of the claim a minting publication writes homed in the
/// edition, `to` the origin draft, the shape the class's reader
/// `edition_claims` reads. M7's own spelling, as [`read_with_type`] is.
pub fn edition_type() -> &'static Address {
    static ADDR: LazyLock<Address> = LazyLock::new(|| commons(&[14]));
    &ADDR
}

/// Returns the commons type at `tail` under `1.1.0.1.0.1.0.3`.
fn commons(tail: &[u32]) -> Address {
    validate(
        Tumbler::new([1u32, 1, 0, 1, 0, 1, 0, 3].into_iter().chain(tail.iter().copied()).map(Nat::from))
            .expect("the commons type components are nonempty"),
    )
    .expect("a subspace-3 element of the ghost document is T4-valid by construction")
}

/// Returns whether the type slot `ty` names the read-with type: some
/// denoted address lies under `3.71` by prefix.
///
/// The test every reader of the read-with applies — the design's "exact"
/// stored-type test, over every address the slot denotes, so a slot naming
/// the type beside another is a read-with to this test as it is to a
/// `find_links_ftt` over the type.
pub fn names_read_with(ty: &Endset) -> bool {
    ty.addrs().any(|t| is_prefix(read_with_type().tumbler(), t))
}

// ───────────────────────────── the plan ─────────────────────────────

/// One public deposit's end as the plan holds it: the stored endset where
/// the request names it, the tags where it names an address the commit
/// mints, the member's positions where it names the shot's own words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlannedEnd {
    /// The endset as the store will hold it.
    Stored(Endset),
    /// The address form with a tag among its elements: resolved to unit
    /// spans at the commit, the tags to the addresses it mints.
    Named(Vec<NamedAddress>),
    /// The member-position form, canonical: resolved to the I-spans the
    /// member holds at those positions, once the member is minted.
    Member(Vec<MemberSpan>),
}

/// A copy's private claim: `old` superseded by the copy, homed in `old`'s
/// home.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedClaim {
    /// The original.
    pub old: Address,
    /// The original's home, a private document of the caller's.
    pub home: Address,
}

/// One deposit the commit stages, as planned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlannedDeposit {
    /// The edition claim: typed the edition class, `from` the edition by
    /// tag, `to` the origin draft.
    EditionClaim {
        /// The staging draft `D` the claim names.
        origin: Address,
    },
    /// A `links` entry's public copy, its private claim beside it.
    Copy {
        /// The entry's position in `links`.
        index: usize,
        /// The type slot as the store will hold it.
        ty: Endset,
        /// The `from` end.
        from: PlannedEnd,
        /// The `to` end.
        to: PlannedEnd,
        /// The claim deposited in `old`'s home, where the entry names one.
        claim: Option<PlannedClaim>,
    },
    /// A `retract` entry's retraction tuple at its target's home.
    Retraction {
        /// The entry's position in `retract`.
        index: usize,
        /// The link retracted.
        target: Address,
    },
    /// A `read_with` entry's read-with, homed in the set.
    ReadWith {
        /// The entry's position in `read_with`.
        index: usize,
        /// The set `S`.
        set: Address,
    },
    /// A `supersede` entry's claim: typed the supersedes class, `from` the
    /// daughter, `to` the member the commit mints — homed in `doc`'s trunk,
    /// by address.
    Supersede {
        /// The entry's position in `supersede`.
        index: usize,
        /// The daughter superseded: a version member of `doc`'s own chain.
        old: Address,
    },
}

/// One home's deposits, in the order the daemon mints them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedHome {
    /// The home, by tag or address.
    pub home: NamedAddress,
    /// Its deposits: the edition claim, the copies, the retractions, the
    /// read-withs, the supersession claims, each list in declared order.
    pub deposits: Vec<PlannedDeposit>,
}

/// One original the commit ends, as planned (the link-sets design §5.7
/// (vi′)): the private rider's staged writes, in no home of the signed
/// entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedOriginal {
    /// The entry's position in `originals`.
    pub index: usize,
    /// The original, a private link of the caller's.
    pub old: Address,
    /// Its home, a private document of the caller's: where both writes land.
    pub home: Address,
    /// The fresh mark over the rest, where one stands: the original's type
    /// slot, and the rest's spans in the end of the original each lies
    /// within — staged, seated, ahead of the original's retraction. `None`
    /// where the entry names no rest.
    pub rest: Option<Link>,
}

/// The deposits a publication stages, per home in the signed entry's order,
/// and beside them the originals the private rider ends.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DepositPlan {
    /// The homes written, the member first, then a minted edition, then
    /// every other in address order; a home with no deposit is absent.
    pub homes: Vec<PlannedHome>,
    /// The originals the commit ends, in declared order, each with its
    /// fresh mark where a rest stands — never among `homes`, from which the
    /// signed rows are built: the rider is outside the preimage by
    /// construction. An original already retracted is absent, skipped.
    pub originals: Vec<PlannedOriginal>,
}

impl DepositPlan {
    /// Returns whether the plan stages nothing: no deposit, no original.
    pub fn is_empty(&self) -> bool {
        self.homes.is_empty() && self.originals.is_empty()
    }
}

/// Plans a publication's deposits over `world`: THE VALIDATION's (3), (4),
/// (4′), (5) and (6) in the design's order, the deposits per home in the
/// signed entry's order, and the originals the rider ends beside them.
///
/// `caller` is the writer, whose homes the reads range over; `target` the
/// request's form; `shot` the request's shot, read for its draft, for its
/// base and for the member's positions a member-position end names;
/// `deposits` the claim's flag, the four lists, the rider and
/// `require_head`. The reads are the design's in-lock reads,
/// composed from M7's own primitives (the survey's C16): (3)'s claims
/// naming `old` over the caller's homes alone — `homes_under` of the
/// caller's account, then one typed stab per home — never another hand's;
/// `old`'s residence, activity and ownership off the store and the
/// registry; (4′)'s claims naming the original over the caller's homes,
/// as (3)'s; (5)'s presence over the caller's PUBLISHED homes, each row kept
/// where its stored `from` is the edition's own unit span and its stored
/// `to` the set's, exactly; (6)'s claims naming the daughter over the
/// caller's homes, as (3)'s.
///
/// Ahead of every entry, where the request sets `require_head`: at the
/// document form a member standing and a base that is not the trunk's head
/// refuse the whole as `HeadMoved`, naming the head, since the shot would
/// mint the base's daughter. The mint form is asked nothing, its edition
/// having no chain before the commit.
///
/// Then in order, per entry, the first fault refusing the whole:
///
/// 3. each `links` entry: its home registered, then the caller's (ω), then
///    the tag `member` or a published trunk document; the slot forms — the
///    I-span form's content clause by slot, the budget, an empty type —
///    and the class fences on `ty`; a type naming the read-with refused;
///    then `old` where present — resident, owned, private and active,
///    judged before any span of the entry is resolved; then a
///    member-position end that resolves to more published spans than a
///    slot holds, refused `SlotTooLarge` here as the commit's own
///    resolution would refuse it, each end resolved once and no further
///    than a slot's budget and one (`published_words`); then `old`
///    standing on the words the shot publishes through a content span (an
///    original reaching them through a whole-work end alone — a unit span
///    at a document's address or an ancestor's — is the corner's link, no
///    panel's, and is refused); not superseded by an active claim of the
///    caller's naming a public successor homed in a published document of
///    the caller's whose ends cover every published content span of this
///    entry that VERSION ⟨k⟩ — the member the shot's base names — does not
///    hold ([`PublishDeposits::base_ispans`]; every span held, none is left
///    to cover and the claim supersedes it: E4 2.1's save fires only at a
///    version that brings in words its copy does not reach), an entry with
///    a member-position end on the shot's own new words never so
///    superseded, as nothing standing covers fresh words (§5.1's key (iii),
///    PUB-3.9); nor, where `old` is itself a successor,
///    its original superseded by such a claim over the entry's published
///    content spans, whatever new words the entry holds; a second entry
///    naming one `old` refused at the second;
/// 4. each `retract` entry: the target resident, the caller's own, homed in
///    a published document of the caller's; already retracted → SKIPPED;
///
/// 4′. each `originals` entry (the private rider, §5.7 (vi′)): the
///    original resident (`absent`), the caller's own (`not_owner`), homed
///    in a private document (`public`), named once (`duplicate` at the
///    second); where a rest stands, its spans content I-spans by the
///    content clause (`not_content_span`), within the slot budget
///    (`too_large`), the original's type no class the open surface never
///    writes — the retraction, supersession, `replaces` and correspondence
///    classes, whose one writer each is never a fresh mark (`fenced_type`)
///    — and each span within some content span of the original's two ends
///    (`rest_outside`), the fresh mark then the original's type over the
///    rest's spans, each in the end of the original it lies within; then
///    an ACTIVE claim of the caller's — one typed stab of the supersession
///    class at `FROM` per own home, as (3)'s — naming the original as `old`
///    and, as `new`, an address of THIS REQUEST's `retract` list, as sent
///    (`unclaimed`): so only the original of a mark taken off in this
///    commit can ride, never an arbitrary private retraction. Membership in
///    the list, not a landed retraction, is the test: the daemon's composer
///    runs this plan ahead of the signature check, and a copy retracted on
///    another device since the panel is a skipped `retract` entry the
///    client's one re-sign drops with the original paired to it — a test on
///    the landing would turn that benign race into a refusal. Last, an
///    original already retracted → SKIPPED, nothing planned for it, as (4)
///    skips its target;
/// 5. each `read_with` entry: `S` a registered trunk document, the
///    caller's, published; a read-with from the edition to `S` standing in
///    a published home of the caller's → SKIPPED, the maker's published
///    homes only; at the mint form the edition is the tag, no presence can
///    stand, and the read-with is written;
/// 6. the `supersede` list (the merge bridge lane, brief A): first, at the
///    document form, the shot landing on the trunk — where a member stands
///    and the base is not the trunk's head, the shot would mint the base's
///    daughter (PUB-2.39), and the list is refused whole at its first
///    entry, `head_moved` with the head, ahead of every entry's own check;
///    then each entry: the daughter a registered VERSION MEMBER of `doc`'s
///    own chain — the trunk itself, a document or member outside the chain,
///    an element address, a member not yet minted, and every entry at the
///    mint form, whose edition has no chain before the commit, are
///    `not_member`; the member the shot appends to, its base, is `base`; a
///    second entry naming one daughter is `duplicate` at the second — then
///    a daughter an ACTIVE claim of the caller's own already names as its
///    `old`, in any home the caller owns and whatever its `new` → SKIPPED,
///    never refused (the design's "dropped where a claim of the person's own
///    already names it, never refused"). The claim is homed in `doc`'s trunk
///    by address, where the edition claim lands at the document form, so one
///    home holds every daughter's claim, its key stands before the commit,
///    the signer spells it from the request's `doc` alone and the feed row
///    names it as it names the edition; its `new` is the member BY TAG, the
///    one address of the claim no signer holds before the commit, and that
///    member is the trunk's next — the head check refuses every shot that
///    would mint another — so the claim names the version that takes the
///    daughter in, never a side version.
///
/// The edition claim, where the deposits claim, leads the edition's home,
/// `to` the shot's draft: the tag `edition` at the mint form, the trunk of
/// `doc` by its ADDRESS at the document form (the tag is for a home the
/// commit mints), that home sorting among the other homes in address order.
/// The plan does not ask whether the document form may carry it — that the
/// trunk holds no member yet is the composite's refusal ahead of the plan,
/// on the same base — so the row it plans is the row a signer composes.
///
/// # Errors
///
/// [`PlanFault`], the first in the order above; `ClaimWithoutDraft` ahead
/// of them all, where the claim's flag is set and the shot names no draft.
pub fn plan_deposits<W: LinkWorld + HasM5>(
    world: &W,
    caller: Caller,
    target: &PublishTarget,
    shot: &Shot,
    deposits: &PublishDeposits,
) -> Result<DepositPlan, PlanFault> {
    let (m3, links) = (world.m3(), world.links());
    let mut homes: BTreeMap<NamedAddress, Vec<PlannedDeposit>> = BTreeMap::new();
    // The edition claim, first of the edition's deposits: the edition by tag
    // where the commit mints it, by address where `doc` names it.
    if deposits.claim {
        let origin = shot.draft_document().ok_or(PlanFault::ClaimWithoutDraft)?;
        let edition = match target {
            PublishTarget::Document(doc) => NamedAddress::Address(trunk_of(doc)),
            PublishTarget::Mint { .. } => NamedAddress::Edition,
        };
        homes.entry(edition).or_default().push(PlannedDeposit::EditionClaim { origin });
    }
    // The chain the shot lands in and the member it lands on: none at the
    // mint form, whose edition the commit mints.
    let edition = target.document().map(trunk_of);
    let base = shot.base.as_ref().map(|base| &base.member);
    // `require_head`: the trunk's next member or nothing, asked before any
    // ispan of the shot or entry of a list is read.
    if deposits.require_head {
        if let Some(head) = edition.as_ref().and_then(|trunk| moved_head(m3, trunk, base)) {
            return Err(PlanFault::HeadMoved(head));
        }
    }
    let image = PositionImage::of(request_image(shot));
    let base_words = BaseWords::of(&deposits.base_ispans);
    let mut originals: BTreeSet<&Address> = BTreeSet::new();
    // Which of the image's chains are a named draft's, read at the first
    // entry that names an original beside a member-position end.
    let mut native_chains: Option<Vec<bool>> = None;
    // (3) each link.
    for (index, entry) in deposits.links.iter().enumerate() {
        match &entry.home {
            NamedAddress::Member => {}
            NamedAddress::Edition => return Err(PlanFault::LinkHome { index }),
            NamedAddress::Address(home) => {
                if !m3.is_registered_document(home) {
                    return Err(PlanFault::LinkHome { index });
                }
                if !caller.is_owner(m3, home) {
                    return Err(PlanFault::NotOwner(home.clone()));
                }
                if trunk_of(home) != *home || !m3.published(home) {
                    return Err(PlanFault::LinkHome { index });
                }
            }
        }
        let ty = planned_type(&entry.ty, index)?;
        let from = planned_end(&entry.from, &image, index, FROM)?;
        let to = planned_end(&entry.to, &image, index, TO)?;
        if names_read_with(&ty) {
            return Err(PlanFault::ReadWithInLinks { index });
        }
        let claim = match &entry.old {
            None => None,
            Some(old) => {
                if !originals.insert(old) {
                    return Err(PlanFault::DuplicateOriginal { index });
                }
                // The original's own standing first, which reads no span of
                // the entry: an entry naming no link, another's, a public
                // or a retracted one resolves nothing of its ends.
                let (link, home) = standing_old(world, caller, old).map_err(|cause| PlanFault::Old { index, cause })?;
                // Then the words the entry publishes, each end resolved
                // once and no further than a slot's budget and one: an end
                // of more published spans than a slot holds is refused here
                // as the commit would refuse it.
                let native = native_chains.get_or_insert_with(|| image.chains_where(|start| starts_on_named_draft(start, shot)));
                let Some(words) = published_words(&from, &to, &image, native, shot) else {
                    return Err(PlanFault::SlotTooLarge { index });
                };
                check_old(world, caller, old, link, image.ispans(), &words.spans, words.new_words, &base_words)
                    .map_err(|cause| PlanFault::Old { index, cause })?;
                Some(PlannedClaim { old: old.clone(), home })
            }
        };
        homes
            .entry(entry.home.clone())
            .or_default()
            .push(PlannedDeposit::Copy { index, ty, from, to, claim });
    }
    // (4) each retraction.
    for (index, target_link) in deposits.retract.iter().enumerate() {
        let Some(home) = check_retract(m3, links, caller, target_link)
            .map_err(|cause| PlanFault::Retract { index, cause })?
        else {
            continue; // already retracted: the entry commits nothing
        };
        homes
            .entry(NamedAddress::Address(home))
            .or_default()
            .push(PlannedDeposit::Retraction { index, target: target_link.clone() });
    }
    // (4′) each original the rider ends: resident, the caller's own, private,
    // named once, its rest within it, and claimed onto a mark this request
    // retracts; one already retracted is skipped, as (4) skips its target.
    let mut originals: Vec<PlannedOriginal> = Vec::new();
    let mut ended: BTreeSet<&Address> = BTreeSet::new();
    let own = (!deposits.originals.is_empty()).then(|| own_homes(m3, links, caller));
    let marks: BTreeSet<&Address> = deposits.retract.iter().collect();
    for (index, entry) in deposits.originals.iter().enumerate() {
        let fault = |cause| PlanFault::Original { index, cause };
        let Some(link) = links.readlink(&entry.old) else {
            return Err(fault(OriginalCause::Absent));
        };
        let home = document_of(&entry.old).ok_or(fault(OriginalCause::Absent))?;
        if !caller.is_owner(m3, &entry.old) {
            return Err(fault(OriginalCause::NotOwner));
        }
        if m3.published(&home) {
            return Err(fault(OriginalCause::Public));
        }
        if !ended.insert(&entry.old) {
            return Err(fault(OriginalCause::Duplicate));
        }
        let rest = rest_mark(link, &entry.rest).map_err(fault)?;
        if !claimed_onto_a_mark(links, own.as_deref().unwrap_or(&[]), &entry.old, &marks) {
            return Err(fault(OriginalCause::Unclaimed));
        }
        if !links.is_active(&entry.old) {
            continue; // already retracted: the entry commits nothing
        }
        originals.push(PlannedOriginal { index, old: entry.old.clone(), home, rest });
    }
    // (5) each read-with.
    for (index, set) in deposits.read_with.iter().enumerate() {
        check_read_with(m3, caller, set).map_err(|cause| PlanFault::ReadWith { index, cause })?;
        if let Some(edition) = &edition {
            if read_with_stands(world, caller, edition, set) {
                continue; // present in a published home of the maker's
            }
        }
        homes
            .entry(NamedAddress::Address(set.clone()))
            .or_default()
            .push(PlannedDeposit::ReadWith { index, set: set.clone() });
    }
    // (6) each daughter superseded: the shot landing on the trunk, then each
    // a member of the chain, not the base, named once; one a claim of the
    // caller's own already names is skipped.
    if !deposits.supersede.is_empty() {
        if let Some(head) = edition.as_ref().and_then(|trunk| moved_head(m3, trunk, base)) {
            return Err(PlanFault::Supersede { index: 0, cause: SupersedeCause::HeadMoved(head) });
        }
    }
    let mut daughters: BTreeSet<&Address> = BTreeSet::new();
    let own = (!deposits.supersede.is_empty()).then(|| own_homes(m3, links, caller));
    for (index, daughter) in deposits.supersede.iter().enumerate() {
        let fault = |cause| PlanFault::Supersede { index, cause };
        let Some(trunk) = &edition else {
            return Err(fault(SupersedeCause::NotMember)); // the mint form: no chain yet
        };
        if !is_chain_member(m3, trunk, daughter) {
            return Err(fault(SupersedeCause::NotMember));
        }
        if base == Some(daughter) {
            return Err(fault(SupersedeCause::Base));
        }
        if !daughters.insert(daughter) {
            return Err(fault(SupersedeCause::Duplicate));
        }
        if claimed_by_own(links, own.as_deref().unwrap_or(&[]), daughter) {
            continue; // the caller's own claim names it: the entry commits nothing
        }
        homes
            .entry(NamedAddress::Address(trunk.clone()))
            .or_default()
            .push(PlannedDeposit::Supersede { index, old: daughter.clone() });
    }
    Ok(DepositPlan {
        homes: homes.into_iter().map(|(home, deposits)| PlannedHome { home, deposits }).collect(),
        originals,
    })
}

/// Returns the fresh mark an `originals` entry's rest takes, or `None` for
/// an entry naming no rest (THE VALIDATION's (4′); the link-sets design §2,
/// a cut copy's rest).
///
/// The mark is the original's type slot over the rest's spans, each span
/// placed in the end of the original it lies within — `from` where a span
/// of the original's `from` contains it, else `to` — so a formatting mark,
/// whose one content end holds its words, yields a mark of the same shape
/// over exactly the rest, and no other end is carried.
///
/// # Errors
///
/// In order: `NotContentSpan` for a rest span that is no content I-span —
/// the content clause every I-span slot passes ([`SlotArg::ill_formed_span`]);
/// `TooLarge` past the slot budget; `FencedType` where the original's type
/// is the retraction, supersession, `replaces` or correspondence class,
/// each with one writer that is never a fresh mark — of the four only a
/// correspondence record has content ends a rest could lie within, and the
/// daemon's class cell refuses it ahead of the store, so this is the plan's
/// own backstop; `RestOutside` for a span within no content span of the
/// original's two ends.
fn rest_mark(original: LinkView<'_>, rest: &[Span]) -> Result<Option<Link>, OriginalCause> {
    if rest.is_empty() {
        return Ok(None);
    }
    if SlotArg::ill_formed_span(rest).is_some() {
        return Err(OriginalCause::NotContentSpan);
    }
    if rest.len() > MAX_SLOT_SPANS {
        return Err(OriginalCause::TooLarge);
    }
    let ty = original.type_slot();
    // The two reserved classes are address-denoting, so a type that is not
    // names neither and is never classified here; the two commons fences
    // are total.
    let reserved = ty.is_address_denoting() && {
        let class = coverage_class(ty);
        class == *registry().shipped_class(ShippedType::Retraction)
            || class == *registry().shipped_class(ShippedType::Supersedes)
    };
    if reserved || is_replaces_class(ty) || is_correspondence_class(ty) {
        return Err(OriginalCause::FencedType);
    }
    let (mut from, mut to) = (Vec::new(), Vec::new());
    for span in rest {
        if original.from_slot().spans().any(|end| lies_within(span, end)) {
            from.push(span.clone());
        } else if original.to_slot().spans().any(|end| lies_within(span, end)) {
            to.push(span.clone());
        } else {
            return Err(OriginalCause::RestOutside);
        }
    }
    Ok(Some(Link::triple(Endset::from_spans(from), Endset::from_spans(to), ty.clone())))
}

/// Returns whether the content span `s` lies within the content span `end`,
/// a span of a stored link's end: one depth, and `s`'s positions among
/// `end`'s. The stored span is compared where it stands, its start and its
/// reach each against a tumbler of `s`.
fn lies_within(s: &Span, end: SpanView<'_>) -> bool {
    end.start_len() == s.start().len() && end.cmp_start(s.start()).is_le() && end.cmp_reach(&s.reach()).is_ge()
}

/// Returns whether an ACTIVE claim homed in one of `homes` — the caller's
/// own — names `old` as its `old` and one of `marks` as its `new`: the
/// claim (4′) admits an original on, `marks` the request's `retract` list
/// as sent. One typed stab of the supersession class at `FROM` over the
/// original's unit span per home, as [`claimed_by_own`] makes it, each claim
/// kept where its `from` denotes the original itself and its `to` denotes a
/// mark of the list.
fn claimed_onto_a_mark(links: &LinkState, homes: &[Address], old: &Address, marks: &BTreeSet<&Address>) -> bool {
    let sup = registry().shipped_class(ShippedType::Supersedes);
    let probe = subtree_of(old.tumbler());
    homes.iter().any(|home| {
        links.stab_typed_in(sup, home, FROM, [&probe], View::Active).iter().any(|claim| {
            claim.from.single_denoted().as_ref() == Some(old.tumbler())
                && claim
                    .to
                    .single_denoted()
                    .and_then(|t| validate(t).ok())
                    .is_some_and(|new| marks.contains(&new))
        })
    })
}

/// Returns the trunk's head where a shot off `base` would not mint the
/// trunk's next member (THE VALIDATION's (6); PUB-2.39's head/older).
///
/// It is asked for `require_head`, whose request is then refused whole, and
/// for a `supersede` list, whose claims must name the trunk's next member.
///
/// A member stands and the base is not it: an older member or a daughter,
/// whose own daughter the shot mints; the bare document, which lands as the
/// first member's daughter; or no base, which the shot's own table refuses
/// `BaseSuperseded` ahead of the plan. `None` where the shot mints the
/// trunk's next member — off the head, or into a chain with no member yet.
/// It is M5's destination rule read through M5's own head ([`trunk_head`]),
/// the head the shot's admission judges its base against.
fn moved_head(m3: &M3State, trunk: &Address, base: Option<&Address>) -> Option<Address> {
    trunk_head(m3, trunk).filter(|head| base != Some(head))
}

/// Returns whether `a` is a registered version member of the chain `trunk`
/// anchors (THE VALIDATION's (6)): a document-tier address other than the
/// trunk itself whose trunk is `trunk` — address arithmetic, `trunk_of` —
/// and registered with M3, so a member not yet minted is no member. An
/// element address, an account and a document outside the chain project to
/// themselves or to another trunk and fail the arithmetic before M3 is
/// asked.
fn is_chain_member(m3: &M3State, trunk: &Address, a: &Address) -> bool {
    a.level() == Level::Document && a != trunk && trunk_of(a) == *trunk && m3.is_registered_document(a)
}

/// Returns whether an ACTIVE claim homed in one of `homes` — the caller's
/// own — names `daughter` as its `old`, whatever its `new`: the skip (6)
/// decides on. One typed stab of the supersession class at `FROM` over the
/// daughter's unit span per home, each claim kept where its `from` denotes
/// the daughter itself — the read the design's resume makes through
/// `in_claims{y: the daughter, view: active}`, cut to the caller's homes.
fn claimed_by_own(links: &LinkState, homes: &[Address], daughter: &Address) -> bool {
    let sup = registry().shipped_class(ShippedType::Supersedes);
    let probe = subtree_of(daughter.tumbler());
    homes.iter().any(|home| {
        links
            .stab_typed_in(sup, home, FROM, [&probe], View::Active)
            .iter()
            .any(|claim| claim.from.single_denoted().as_ref() == Some(daughter.tumbler()))
    })
}

/// Returns whether an active supersession claim `old → new` is homed in
/// `home`: a row of the supersedes class whose stored `from` is `old`'s
/// unit span and whose stored `to` is `new`'s, exactly — the test the
/// daemon's feed row applies over the commit's post-world to say whether a
/// `supersede` entry's claim landed in `doc`'s trunk or was skipped, as
/// [`read_with_in`] is for a `read_with` entry. One index probe: the home's
/// rows driven by `from` over `old`'s unit span, the two other slots as
/// constraints.
///
/// # Panics
///
/// Panics where `home` is not a document address, as
/// [`LinkState::match_links_in`] does; the claim's home is `doc`'s trunk.
pub fn supersession_claim_in(links: &LinkState, home: &Address, old: &Address, new: &Address) -> bool {
    let (from, to) = (enc([old]), enc([new]));
    let sup = registry().reserved_type(ShippedType::Supersedes);
    let from_span = subtree_of(old.tumbler());
    links
        .match_links_in(home, (FROM, [&from_span]), &[(TO, &to), (TYPE, sup)], View::Active)
        .into_iter()
        .filter_map(|hit| links.readlink(&hit))
        .any(|link| link.from_slot() == from && link.to_slot() == to && *link.type_slot() == *sup)
}

/// Returns a `links` entry's type slot as the store will hold it, under the
/// slot forms' checks and the class fences.
///
/// # Errors
///
/// `NotContentSpan` for an I-span that is no content I-span, `SlotTooLarge`
/// past the budget, `EmptyType` for an empty slot, then the four fences;
/// `MemberSpan` for the member-position form, which no type slot takes.
fn planned_type(ty: &EndArg, index: usize) -> Result<Endset, PlanFault> {
    let endset = match ty {
        EndArg::Addrs(named) => {
            let mut addrs = Vec::with_capacity(named.len());
            for element in named {
                match element {
                    NamedAddress::Address(a) => addrs.push(a),
                    // A type slot names a type: the tags stand for documents
                    // the commit mints, which no type slot is — the codec's
                    // refusal, a backstop here.
                    NamedAddress::Member | NamedAddress::Edition => {
                        return Err(PlanFault::MemberSpan { index })
                    }
                }
            }
            if addrs.len() > MAX_SLOT_SPANS {
                return Err(PlanFault::SlotTooLarge { index });
            }
            enc(addrs)
        }
        EndArg::Spans(spans) => stored_spans(spans, index, TYPE)?,
        EndArg::Member(_) => return Err(PlanFault::MemberSpan { index }),
    };
    if endset.is_empty() {
        return Err(PlanFault::EmptyType { index });
    }
    let class = coverage_class(&endset);
    if class == *registry().shipped_class(ShippedType::Retraction) {
        return Err(PlanFault::RetractionClass { index });
    }
    if class == *registry().shipped_class(ShippedType::Supersedes) {
        return Err(PlanFault::SupersessionClass { index });
    }
    if is_replaces_class(&endset) {
        return Err(PlanFault::ReplacesClass { index });
    }
    if is_correspondence_class(&endset) {
        return Err(PlanFault::CorrespondenceClass { index });
    }
    Ok(endset)
}

/// Returns an I-span slot as stored, under the content clause and the budget.
fn stored_spans(spans: &[Span], index: usize, slot: usize) -> Result<Endset, PlanFault> {
    if SlotArg::ill_formed_span(spans).is_some() {
        return Err(PlanFault::NotContentSpan { index, slot });
    }
    if spans.len() > MAX_SLOT_SPANS {
        return Err(PlanFault::SlotTooLarge { index });
    }
    Ok(Endset::from_spans(spans.iter().cloned()))
}

/// Returns a `links` entry's `from` or `to` as the plan holds it.
///
/// The address form with no tag is stored outright, `enc`'s unit spans; with
/// a tag it stays named, resolved at the commit; the I-span form is stored
/// under the content clause; the member-position form is held to its
/// canonical spelling ([`PositionImage::is_canonical`] over the request's
/// image: a search a span, no row and no endset built) and kept as
/// positions, resolved once the member is minted.
fn planned_end(end: &EndArg, image: &PositionImage, index: usize, slot: usize) -> Result<PlannedEnd, PlanFault> {
    Ok(match end {
        EndArg::Addrs(named) => {
            if named.len() > MAX_SLOT_SPANS {
                return Err(PlanFault::SlotTooLarge { index });
            }
            if named.iter().all(|n| matches!(n, NamedAddress::Address(_))) {
                PlannedEnd::Stored(enc(named.iter().filter_map(|n| match n {
                    NamedAddress::Address(a) => Some(a),
                    NamedAddress::Member | NamedAddress::Edition => None,
                })))
            } else {
                PlannedEnd::Named(named.clone())
            }
        }
        EndArg::Spans(spans) => PlannedEnd::Stored(stored_spans(spans, index, slot)?),
        EndArg::Member(spans) => {
            if spans.len() > MAX_SLOT_SPANS {
                return Err(PlanFault::SlotTooLarge { index });
            }
            if image.is_canonical(spans) != Some(true) {
                return Err(PlanFault::MemberSpan { index });
            }
            PlannedEnd::Member(spans.clone())
        }
    })
}

/// The words an entry's two ends publish, as (3) reads them against an
/// original: its published content spans, and whether an end lies on the
/// shot's own new words.
#[derive(Debug, Default, PartialEq, Eq)]
struct PublishedWords {
    /// The content spans of the two ends that lie on published identity —
    /// the spans a standing successor could cover — `from`'s then `to`'s,
    /// each end's in its own order.
    spans: Vec<Span>,
    /// Whether a member-position end lies on the shot's own new words:
    /// some piece it resolves to through the request's image lies on a
    /// named draft.
    new_words: bool,
}

/// Returns the words an entry's two ends publish, or `None` where a
/// member-position end resolves to more published spans than a slot holds.
///
/// THE SPANS. An I-span end's spans as given, any named draft's own left
/// out ([`starts_on_named_draft`]), the shot re-minting every one of them,
/// its member-position form the entry's spelling; a member-position end's
/// spans at positions the shot places by reference, resolved through the
/// request's image, where a span at a draft-native position — the shot's own
/// new words, fresh at the commit — is left out, nothing standing before the
/// commit could cover it (the request's image maps such a position to the
/// draft's own address, which names a named draft). An address-form end
/// names no content span.
///
/// THE NEW WORDS. Some piece a member-position end resolves to lies on a
/// named draft: a draft-native position, which the commit mints fresh and
/// no successor standing before it covers (§5.1's key (iii)). The
/// member-position form alone, the form an end on the shot's new words
/// takes (§5.7): an I-span end on a named draft's words is stored as the
/// draft's own identity, the far end of an original on words the shot
/// leaves out.
///
/// **A member-position end is resolved once, and no further than its
/// refusal needs.** One walk of the rows under the end's spans answers
/// both: it builds the pieces on published identity alone, and stops at the
/// one that would be a slot's budget and one
/// (`PositionImage::published_up_to` of [`MAX_SLOT_SPANS`]). Such an end
/// is refused: the member the commit mints holds every by-reference
/// position at the address the request names, and no two of the end's
/// published pieces can join there — a piece is joined to the one before it
/// only where their addresses run on, which the request's image has joined
/// already, and no fresh word's address runs on into words that stood
/// before the commit — so the commit would resolve the end to more spans
/// than a slot holds and refuse it too ([`resolve_end`]). The pieces on a
/// named draft are counted toward no budget here and built by no one: the
/// commit mints them as one run of fresh addresses or as many, which only
/// the commit's own resolution can tell.
///
/// `native` answers, by chain of the image, whether the chain is a named
/// draft's ([`PositionImage::chains_where`] of [`starts_on_named_draft`]).
fn published_words(from: &PlannedEnd, to: &PlannedEnd, image: &PositionImage, native: &[bool], shot: &Shot) -> Option<PublishedWords> {
    let mut words = PublishedWords::default();
    for end in [from, to] {
        match end {
            PlannedEnd::Stored(endset) => {
                words.spans.extend(endset.spans().filter(|s| !is_unit_depth(s) && !starts_on_named_draft(s.start(), shot)).cloned());
            }
            PlannedEnd::Named(_) => {}
            PlannedEnd::Member(spans) => {
                // An end the plan holds resolves: its canonical spelling was
                // checked over this image. One that does not publishes
                // nothing here, as the whole resolution answered none.
                let Some(published) = image.published_up_to(spans, MAX_SLOT_SPANS, native) else { continue };
                if published.more {
                    return None;
                }
                words.new_words |= published.new_words;
                words.spans.extend(published.spans);
            }
        }
    }
    Some(words)
}

/// Returns whether the address `start` lies on a named draft's own words.
///
/// The rendering draft's or an `also` draft's alike (`Shot::is_draft_native`):
/// the words the shot re-mints wherever it places them.
fn starts_on_named_draft(start: &Tumbler, shot: &Shot) -> bool {
    validate(start.clone())
        .ok()
        .and_then(|a| document_of(&a))
        .map(|d| trunk_of(&d))
        .is_some_and(|d| shot.is_draft_native(&d))
}

/// Returns whether `s` is a unit-depth span: an address's own subtree span.
fn is_unit_depth(s: &Span) -> bool {
    *s == subtree_of(s.start())
}

/// Checks that a `links` entry's `old` stands as an original of the
/// caller's: THE VALIDATION's (3), the part that reads the original alone
/// and no span of the entry.
///
/// Answers the stored link and its home, the claim's.
///
/// # Errors
///
/// In order: `Absent` where no link stands at `old`, or it derives no
/// home; `NotOwner` where the caller does not own it; `Public` where its
/// home is published; `Retracted` where it is off the active view.
fn standing_old<'w, W: LinkWorld>(world: &'w W, caller: Caller, old: &Address) -> Result<(LinkView<'w>, Address), OldCause> {
    let (m3, links) = (world.m3(), world.links());
    let Some(link) = links.readlink(old) else {
        return Err(OldCause::Absent);
    };
    let home = document_of(old).ok_or(OldCause::Absent)?;
    if !caller.is_owner(m3, old) {
        return Err(OldCause::NotOwner);
    }
    if m3.published(&home) {
        return Err(OldCause::Public);
    }
    if !links.is_active(old) {
        return Err(OldCause::Retracted);
    }
    Ok((link, home))
}

/// Checks a `links` entry's `old` against the words the entry publishes, by
/// the panel filter's rule (PUB-3.9).
///
/// THE VALIDATION's (3), read at the commit's position, past the original's
/// own standing ([`standing_old`], which answered `link`). `image` is the
/// shot's ispans as the request states them ([`request_image`]), the words
/// the publication publishes; `spans` are the entry's published content
/// spans and `new_words` whether a member-position end lies on the shot's
/// own new words (`published_words`); `base` the words version ⟨k⟩ holds
/// ([`PublishDeposits::base_ispans`]). A claim naming `old` supersedes it
/// only where `new_words` is false, no successor covering fresh words, and
/// then by covering every span of `spans` the base does not hold (§5.1's
/// key (iii), the panel filter's rule as E4 2.1 re-says it); where `old` is
/// a revision, a claim naming its original supersedes it over `spans`
/// whole, whatever new words the entry holds — the panel offers no revision
/// of a published original at all (W17).
///
/// # Errors
///
/// In order: `WholeWork` where the original reaches the published words
/// through a whole-work end alone; `Superseded` by the rule above.
#[allow(clippy::too_many_arguments)]
fn check_old<W: LinkWorld + HasM5>(
    world: &W,
    caller: Caller,
    old: &Address,
    link: LinkView<'_>,
    image: &[Ispan],
    spans: &[Span],
    new_words: bool,
    base: &BaseWords,
) -> Result<(), OldCause> {
    let (m3, links) = (world.m3(), world.links());
    if reaches_by_whole_work_end_alone(link, image) {
        return Err(OldCause::WholeWork);
    }
    let own_homes = own_homes(m3, links, caller);
    if !new_words && superseded_by_own_claim(m3, links, caller, &own_homes, old, spans, &base.unheld(spans)) {
        return Err(OldCause::Superseded);
    }
    // Where `old` is itself a successor — a revision of an original — its
    // own original not superseded by an accept's claim of the caller's,
    // whatever new words the entry holds.
    for original in originals_of(links, &own_homes, old) {
        if superseded_by_own_claim(m3, links, caller, &own_homes, &original, spans, spans) {
            return Err(OldCause::Superseded);
        }
    }
    Ok(())
}

/// Returns whether `link`'s stored endset reaches the published words
/// through a whole-work end alone — THE STORED-ENDSET TEST at the door (the
/// link-sets design §5.1): some end is a unit-depth span at a document's
/// address or an ancestor's, no content position, whose start is a prefix
/// of an ispan of `image`, and no content span of either end shares a position
/// with an ispan. Such a link is the corner's, which no panel offers. A link
/// whose ends reach the words through nothing at all is not this test's.
fn reaches_by_whole_work_end_alone(link: LinkView<'_>, image: &[Ispan]) -> bool {
    // Each end span of the link with its start, built once, and whether it
    // is a content span.
    let ends: Vec<(SpanView<'_>, Tumbler, bool)> = link
        .from_slot()
        .spans()
        .chain(link.to_slot().spans())
        .map(|end| {
            let start = end.start();
            let content = is_content_start(&start);
            (end, start, content)
        })
        .collect();
    // Each ispan of the image as its I-extent's two bounds, derived once.
    let ispans: Vec<(Tumbler, Tumbler)> = image
        .iter()
        .map(|ispan| {
            let extent = ispan.iextent();
            (extent.start().clone(), extent.reach())
        })
        .collect();
    let by_content = ends
        .iter()
        .filter(|(_, _, content)| *content)
        .any(|(end, _, _)| ispans.iter().any(|(start, reach)| share_a_position(*end, start, reach)));
    if by_content {
        return false;
    }
    ends.iter()
        .filter(|(end, start, content)| !content && *end == subtree_of(start))
        .any(|(_, start, _)| ispans.iter().any(|(ispan_start, _)| is_prefix(start, ispan_start)))
}

/// Returns whether `start` is a content position: an address in the
/// content subspace.
fn is_content_start(start: &Tumbler) -> bool {
    validate(start.clone()).is_ok_and(|a| a.subspace() == Some(&content_subspace()))
}

/// Returns whether the content span `a`, a span of a stored link's end,
/// shares a position with the content span `[start, reach)` of one chain:
/// the same depth, and the half-open ranges intersecting.
fn share_a_position(a: SpanView<'_>, start: &Tumbler, reach: &Tumbler) -> bool {
    a.start_len() == start.len() && a.cmp_start(reach).is_lt() && a.cmp_reach(start).is_gt()
}

/// Returns the homes under the caller's account holding links, the caller's
/// own: `homes_under` of the account, each kept where ω answers the caller.
///
/// The walk costs one seek and one ω a link-holding home under the seat. A
/// caller seated at no account walks nothing and owns no home: a link's
/// home is a registered document (the deposit's home gate refuses any
/// other), and a registered document's owner is its own account's seat,
/// which a node-tier seat is not. So the node's principal, seated above
/// every account, is answered no homes without visiting the board's.
fn own_homes(m3: &M3State, links: &LinkState, caller: Caller) -> Vec<Address> {
    own_homes_counted(m3, links, caller, &mut |_| {})
}

/// [`own_homes`], calling `steps(1)` for each home the walk visits.
fn own_homes_counted(
    m3: &M3State,
    links: &LinkState,
    caller: Caller,
    steps: &mut impl FnMut(u64),
) -> Vec<Address> {
    let Caller::Principal(p) = caller else { return Vec::new() };
    let Some(account) = m3.principal_prefix(p) else { return Vec::new() };
    if account.level() != Level::Account {
        return Vec::new();
    }
    links
        .homes_under(&enc([account]))
        .into_iter()
        .inspect(|_| steps(1))
        .filter(|home| caller.is_owner(m3, home))
        .collect()
}

/// Returns whether an active claim of the caller's supersedes `y` by a
/// public successor covering `to_cover`, the part of `spans` it must cover.
///
/// Over the caller's homes alone (`homes`): one typed stab per home of the
/// supersession class at `FROM` over `y`'s unit span, each claim kept where
/// its `from` denotes `y` itself; its `new` a resident link homed in a
/// published document of the caller's; and `new`'s content ends covering
/// every span of `to_cover` — none where `spans`, the entry's published
/// content spans, is empty, the entry publishing no span a successor could
/// cover, and vacuously where `to_cover` is: every published span held by
/// the base (E4 2.1). No liveness of `new` is asked (§5.1's keys (i) and
/// (iii)); the entry's new words, which key (iii) never covers, are
/// [`check_old`]'s to weigh.
fn superseded_by_own_claim(
    m3: &M3State,
    links: &LinkState,
    caller: Caller,
    homes: &[Address],
    y: &Address,
    spans: &[Span],
    to_cover: &[Span],
) -> bool {
    if spans.is_empty() {
        return false;
    }
    let sup = registry().shipped_class(ShippedType::Supersedes);
    let probe = subtree_of(y.tumbler());
    for home in homes {
        for claim in links.stab_typed_in(sup, home, FROM, [&probe], View::Active) {
            if claim.from.single_denoted().as_ref() != Some(y.tumbler()) {
                continue;
            }
            let Some(new) = claim.to.single_denoted().and_then(|t| validate(t).ok()) else {
                continue;
            };
            let Some(new_home) = document_of(&new) else { continue };
            if !(m3.is_registered_document(&new_home) && m3.published(&new_home) && caller.is_owner(m3, &new_home)) {
                continue;
            }
            let Some(successor) = links.readlink(&new) else { continue };
            if covers_all(successor, to_cover) {
                return true;
            }
        }
    }
    false
}

/// Returns the originals `y` is a successor of, by the claims of the
/// caller's own homes naming `y` as `new`.
fn originals_of(links: &LinkState, homes: &[Address], y: &Address) -> Vec<Address> {
    let sup = registry().shipped_class(ShippedType::Supersedes);
    let probe = subtree_of(y.tumbler());
    let mut out = Vec::new();
    for home in homes {
        for claim in links.stab_typed_in(sup, home, TO, [&probe], View::Active) {
            if claim.to.single_denoted().as_ref() != Some(y.tumbler()) {
                continue;
            }
            if let Some(old) = claim.from.single_denoted().and_then(|t| validate(t).ok()) {
                out.push(old);
            }
        }
    }
    out
}

/// Returns whether every span of `spans` lies within some content span of
/// `link`'s `from` or `to`.
fn covers_all(link: LinkView<'_>, spans: &[Span]) -> bool {
    let ends: Vec<SpanView<'_>> = link.from_slot().spans().chain(link.to_slot().spans()).collect();
    spans.iter().all(|s| ends.iter().any(|end| lies_within(s, *end)))
}

/// Checks a `retract` entry (THE VALIDATION's (4)); answers the target's
/// home, or `None` where the target is already retracted and the entry is
/// skipped.
fn check_retract(
    m3: &M3State,
    links: &LinkState,
    caller: Caller,
    target: &Address,
) -> Result<Option<Address>, RetractCause> {
    if links.readlink(target).is_none() {
        return Err(RetractCause::Absent);
    }
    if !caller.is_owner(m3, target) {
        return Err(RetractCause::NotOwner);
    }
    let home = document_of(target).ok_or(RetractCause::Absent)?;
    if !(m3.is_registered_document(&home) && m3.published(&home) && caller.is_owner(m3, &home)) {
        return Err(RetractCause::NotPublished);
    }
    Ok(links.is_active(target).then_some(home))
}

/// Checks a `read_with` entry's `S` (THE VALIDATION's (5)): a registered
/// trunk document, the caller's, published.
fn check_read_with(m3: &M3State, caller: Caller, set: &Address) -> Result<(), ReadWithCause> {
    if !m3.is_registered_document(set) {
        return Err(ReadWithCause::NotRegistered);
    }
    if trunk_of(set) != *set {
        return Err(ReadWithCause::NotDocument);
    }
    if !caller.is_owner(m3, set) {
        return Err(ReadWithCause::NotOwner);
    }
    if !m3.published(set) {
        return Err(ReadWithCause::NotPublished);
    }
    Ok(())
}

/// Returns whether an active read-with of the caller's from `edition` to
/// `set` stands in a PUBLISHED home the caller owns — the presence (5)
/// skips on: the maker's published homes only, each row kept where its
/// stored `from` is the edition's own unit span and its stored `to` the
/// set's, exactly, and its type names the read-with.
fn read_with_stands<W: LinkWorld + HasM5>(world: &W, caller: Caller, edition: &Address, set: &Address) -> bool {
    let (m3, links) = (world.m3(), world.links());
    own_homes(m3, links, caller)
        .into_iter()
        .filter(|home| m3.published(home))
        .any(|home| read_with_in(links, &home, edition, set))
}

/// Returns whether an active read-with from `edition` to `set` is homed in
/// `home`: a row whose stored `from` is the edition's own unit span and its
/// stored `to` the set's, exactly, and whose type names the read-with —
/// the test the presence (5) applies per home ([`plan_deposits`]), and the
/// test the daemon's feed row applies over the commit's two worlds to say
/// whether a `read_with` entry's deposit landed in its set or was skipped.
/// One index probe: the home's rows driven by `from` over the edition's
/// unit span, the two other slots as constraints.
///
/// # Panics
///
/// Panics where `home` is not a document address, as
/// [`LinkState::match_links_in`] does; a read-with's set is a registered
/// trunk document, and the caller's homes are documents.
pub fn read_with_in(links: &LinkState, home: &Address, edition: &Address, set: &Address) -> bool {
    let (from, to) = (enc([edition]), enc([set]));
    let rw = Endset::from_spans([subtree_of(read_with_type().tumbler())]);
    let from_span = subtree_of(edition.tumbler());
    links
        .match_links_in(home, (FROM, [&from_span]), &[(TO, &to), (TYPE, &rw)], View::Active)
        .into_iter()
        .filter_map(|hit| links.readlink(&hit))
        .any(|link| link.from_slot() == from && link.to_slot() == to && names_read_with(link.type_slot()))
}

// ──────────────────── the member-position end's one function ────────────────────

/// Returns the positions `[1, placed]` a member-position end counts, as
/// the request's ispans hold them: each ispan in `ispans`' order, a draft-native
/// ispan by its draft addresses — the identity keys the commit mints fresh
/// identity for, one per draft identity, so two positions hold one key here
/// exactly where they hold one fresh address in the member.
///
/// THE ORDINALS COUNT THE SHOT'S OWN ISPANS, under either form of the shot.
/// For a shot naming no stretch list `ispans` is the member's whole
/// arrangement, so the positions are the member's own leading ones. For a
/// shot naming `stretches` `ispans` holds the change alone, and position `k`
/// is the `k`-th position of the change — which stands in the member at
/// its stretches' images (`ShotTerms::images`), not at ordinal `k`: an end
/// on words the change does not carry is spelled by its I-spans.
///
/// The image a signer composes a member-position end over before the
/// commit, and the one the plan canonicalizes it against.
pub fn request_image(shot: &Shot) -> Vec<Ispan> {
    shot.ispans.iter().map(|r| r.ispan.clone()).collect()
}

/// Returns the positions `[1, placed]` a member-position end counts, as
/// the minted member holds them: each ispan in `ispans`' order, a draft-native
/// ispan replaced by the fresh ispans the pairing placed for it, in placement
/// order.
///
/// The image the composite resolves a member-position end through, once
/// [`stage_publish`](skep_arrangement::stage_publish) has minted the member.
/// The ordinals count the shot's own ispans ([`request_image`]): a verifier
/// holding a member whose shot named no stretch list reads the same off
/// `image(member, [1..placed])`, and one holding a member whose shot named
/// `stretches` reads it off the member at the stretches' images, image
/// after image — the same I-spans either way, the fresh identity being
/// minted alike under both forms.
pub fn member_image(shot: &Shot, pairing: &Pairing) -> Vec<Ispan> {
    let mut out = Vec::with_capacity(shot.ispans.len());
    for (index, stated) in shot.ispans.iter().enumerate() {
        // A named draft's ispan — the rendering draft's or an `also` draft's —
        // is replaced by the fresh ispans the pairing placed for it.
        let native = document_of(stated.ispan.i_start())
            .map(|d| trunk_of(&d))
            .is_some_and(|d| shot.is_draft_native(&d));
        if native {
            out.extend(pieces_at(pairing, index).iter().map(|p| p.to.clone()));
        } else {
            out.push(stated.ispan.clone());
        }
    }
    out
}

/// Returns the pairing's pieces of the `ispans` entry at `index`, in I-order.
///
/// They are the consecutive entries [`Pairing`]'s contract keeps for one
/// index, the pairing lying in `ispans`' order, so its indices ascend: found
/// by two binary searches, `O(log m)` over `m` pieces, where a scan per ispan
/// would pay the whole pairing for each. Empty for an entry the shot placed
/// no piece of — an ispan of no named draft's identity. The one lookup the
/// member's image and the re-window make.
pub(super) fn pieces_at(pairing: &[MintedIspan], index: usize) -> &[MintedIspan] {
    let first = pairing.partition_point(|piece| piece.index < index);
    let past = pairing.partition_point(|piece| piece.index <= index);
    &pairing[first..past.max(first)]
}

/// A member-position end, built by [`member_end`]: the stored endset and
/// the canonical spelling of its positions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberEnd {
    /// The row's spelling: the lowest member positions holding each value,
    /// consecutive positions merged, in the stored spans' order.
    pub canonical: Vec<MemberSpan>,
    /// The endset as stored: the I-spans the member holds at the positions,
    /// I-adjacent pieces merged in sequence.
    pub stored: Endset,
}

/// Builds a member-position end over `image`: the stored endset and the
/// canonical request row, by ONE function (the design's W3 (a)).
///
/// Each span of `spans` resolves to the I-spans the image's ispans hold at
/// its positions, in order, consecutive I-adjacent pieces merged — the
/// stored endset — and the canonical row is [`canonical_member_spans`] of
/// that endset: for each stored span, in order, the LOWEST member positions
/// holding each of its values, consecutive positions merged. A request is
/// canonical where its spelling equals that row, which the codec holds it
/// to; the daemon stores the endset and signs the row; a verifier holding
/// the member maps the stored endset back through the member's image to the
/// same row.
///
/// `None` where a span has a zero width, lies outside `[1, placed]`, or a
/// width passes `u64`.
///
/// It is [`PositionImage::end`] over an image prepared for this one call:
/// the call pays the preparation, a step an ispan times the logarithm of the
/// ispans, whatever `spans` asks. A caller reading more than one end over one
/// image prepares it once ([`PositionImage::of`]) and asks each end of it.
pub fn member_end(image: &[Ispan], spans: &[MemberSpan]) -> Option<MemberEnd> {
    PositionImage::of(image.to_vec()).end(spans)
}

/// Returns the canonical member-position spelling of `stored` over `image`:
/// for each stored span, in order, the lowest member positions holding each
/// of its values, consecutive positions merged.
///
/// The verifier's half of [`member_end`]: a reader holding the member and a
/// deposited link composes the signed row from the stored endset and
/// `image(member, [1..placed])`. `None` where a stored span is no content
/// span the image holds whole.
///
/// It is [`PositionImage::canonical_spans`] over an image prepared for this
/// one call, as [`member_end`] is [`PositionImage::end`].
pub fn canonical_member_spans(image: &[Ispan], stored: &Endset) -> Option<Vec<MemberSpan>> {
    PositionImage::of(image.to_vec()).canonical_spans(stored)
}

/// An image prepared for the member-position ends read over it: the
/// positions `[1, placed]` its ispans hold ([`request_image`] before the
/// mint, [`member_image`] after it), with the lowest position holding each
/// value marked ONCE, so that every end over the image is answered by
/// search and never by a walk of the ispans.
///
/// One image serves every end of a request: the codec prepares the
/// request's once a frame, the plan once a call, the commit the member's
/// once, and each hands it to every end. The preparation is made at the
/// first end that asks and kept, so an image no member-position end is read
/// over is never prepared.
///
/// **What it answers.** [`PositionImage::end`] is [`member_end`]'s answer
/// and [`PositionImage::canonical_spans`] is [`canonical_member_spans`]'s,
/// span for span. Beside them, four answers that build less:
/// [`PositionImage::stored`], the stored endset alone;
/// [`PositionImage::stored_up_to`], that endset's first spans up to a
/// count, for a caller that holds an end to a budget and refuses one past
/// it; [`PositionImage::is_canonical`], whether a request's spelling IS its
/// canonical row, with no row built; and [`PositionImage::canonical_row`],
/// the row's first spans up to a count, for a refusal that names the
/// spelling owed. Each answers `None` exactly where [`member_end`] does: a
/// span of zero ordinal or width, a span past `[1, placed]`, a span whose
/// reach passes `u64`, and — whatever the spans, an empty list included —
/// an image holding an ispan whose ordinal or width passes `u64` or whose
/// positions do.
///
/// **What it costs**, in STEPS: one for each ispan read, each comparison a
/// sort makes, each probe a search makes, each row, point, mark, unit or
/// span a pass looks at, and two for each piece cut — the unit the check's
/// first spelling is counted in by this module's tests, a row looked at or
/// built, or a cut made. With `n` the image's ispans and
/// `L = ⌈log₂(n + 2)⌉`:
///
/// * the preparation, once an image: at most `8 · (n + 1) · L` steps — a
///   pass over the ispans, a sort of the stretches of ispans lying on one
///   chain, one sort of the rows' `2n` end points, and four passes over
///   those points and the rows;
/// * [`PositionImage::is_canonical`], of `s` spans: at most
///   `(s + 1) · (L + 3)` steps, whatever the spans resolve to — every span
///   held to the positions by arithmetic, a step each, then a search a
///   span, stopped at the first span that is not its own canonical
///   spelling; it builds no piece and no row;
/// * [`PositionImage::canonical_row`], asked for at most `m` spans: at most
///   `4 · (s + m + 1) · (L + 3)` steps, whatever the row's whole length;
/// * [`PositionImage::stored`], resolving to `p` pieces: at most
///   `(s + 1) · (L + 3) + 2 · (p + s)` steps;
/// * [`PositionImage::stored_up_to`], asked for at most `m` spans: at most
///   `(s + 1) · (L + 3) + 2 · (m + 1 + s)` steps, whatever the end resolves
///   to — the read stops at the row that would cut a piece past `m`;
/// * [`PositionImage::end`]: the two before it, the row asked whole, so
///   `m` its length; and [`PositionImage::canonical_spans`] of `p` stored
///   spans whose row has `m` spans: at most
///   `2 · (p + 1) · (L + 3) + (m + p)` steps.
///
/// So the codec, which asks [`PositionImage::is_canonical`] of every end
/// and [`PositionImage::canonical_row`] of the one it refuses, pays the
/// ispans once a frame and the spans of its ends, and nothing for the pieces
/// an end resolves to or the length of its canonical row — it parses ahead
/// of every budget, so nothing else bounds it. The commit resolves each end
/// only as far as one span past a slot's budget
/// ([`PositionImage::stored_up_to`], through [`resolve_end`]), which is as
/// far as it must read to refuse an end too large for a slot: an end the
/// price charged at one slot's spans costs it no more than that to build,
/// though a span can resolve to as many pieces as the image has ispans. The
/// plan asks `PositionImage::published_up_to` of the two ends of a `links`
/// entry that names an original, once an end and only once the original
/// stands: it judges the original by the spans the entry publishes, which
/// are a slot's budget at the most — an end of more is refused as the
/// commit would refuse it — so it builds that many spans and no more.
/// The check's first spelling
/// looked at every row for each span, at every row again for each piece,
/// and at every row holding a piece for each cut of it — a step a row
/// squared for one wide end; `plan/tests.rs` holds the two to one answer
/// over every shape and states both counts.
#[derive(Debug)]
pub struct PositionImage {
    /// The image, as its maker built it.
    ispans: Vec<Ispan>,
    /// The image prepared, at the first end that asks: `None` where it
    /// holds no member-position end at all.
    rows: OnceLock<Option<Rows>>,
}

/// What `PositionImage::published_up_to` answers of a member-position
/// end: its spans on chains its caller did not mark, as far as it was
/// asked, and what the walk saw beside them.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct PublishedPieces {
    /// The spans on unmarked chains, in the end's order, up to the count
    /// asked.
    pub(super) spans: Vec<Span>,
    /// Whether some piece of the end lies on a marked chain.
    pub(super) new_words: bool,
    /// Whether the unmarked spans run on past the count asked.
    pub(super) more: bool,
}

impl PositionImage {
    /// Takes `ispans` as an image a member-position end is read over. Nothing
    /// is prepared until an end asks.
    pub fn of(ispans: Vec<Ispan>) -> PositionImage {
        PositionImage { ispans, rows: OnceLock::new() }
    }

    /// Returns the image's ispans, as given.
    pub fn ispans(&self) -> &[Ispan] {
        &self.ispans
    }

    /// Builds a member-position end over this image: [`member_end`]'s
    /// answer, the image prepared once for every end asked of it.
    pub fn end(&self, spans: &[MemberSpan]) -> Option<MemberEnd> {
        self.end_counted(spans, &mut |_| {})
    }

    /// Returns the endset a member-position end stores: the I-spans the
    /// image holds at `spans`' positions, in order, consecutive I-adjacent
    /// pieces merged — [`MemberEnd::stored`], with no canonical row built.
    /// `None` where [`member_end`] answers `None`.
    pub fn stored(&self, spans: &[MemberSpan]) -> Option<Endset> {
        self.stored_counted(spans, &mut |_| {})
    }

    /// Returns the endset [`stored`](PositionImage::stored) answers up to
    /// its first `most` spans, and whether it runs on past them: the endset
    /// whole where it holds no more than `most` spans. `None` where
    /// [`member_end`] answers `None`.
    ///
    /// The pieces are cut in order and a piece once followed by another is
    /// never widened, so the first `most` of them are the whole answer's
    /// first `most`, and the read stops at the row that would cut the next:
    /// an end resolving to as many pieces as the image has ispans costs its
    /// first `most` and no more. What a caller holding an end to a budget
    /// asks, with the budget and one: an answer of more spans than the
    /// budget is past it, whatever the end would have come to.
    pub fn stored_up_to(&self, spans: &[MemberSpan], most: usize) -> Option<(Endset, bool)> {
        self.stored_up_to_counted(spans, most, &mut |_| {})
    }

    /// Returns, for each content chain the image's ispans lie on, whether
    /// `test` answers for the chain's first address: the chains in the
    /// order `PositionImage::published_up_to` reads them by. Empty for an
    /// image no member-position end is read over.
    ///
    /// A chain is one document's content addresses, so what `test` answers
    /// of one of them it answers of all: a caller that sorts an end's
    /// pieces by the document they lie in asks it once a chain, and never
    /// once a piece.
    pub(super) fn chains_where(&self, test: impl Fn(&Tumbler) -> bool) -> Vec<bool> {
        let Some(rows) = self.rows(&mut |_| {}) else { return Vec::new() };
        rows.chains
            .iter()
            .map(|chain| Tumbler::new(chain.iter().cloned().chain([Nat::from(1u32)])).is_ok_and(|first| test(&first)))
            .collect()
    }

    /// Returns the spans [`stored`](PositionImage::stored) answers that lie
    /// on no chain `native` marks, in their order, up to the first `most`
    /// of them — with whether they run on past those, and whether some
    /// piece of the end lies on a chain `native` marks. `None` where
    /// [`member_end`] answers `None`.
    ///
    /// One walk of the rows under `spans` answers the three. A piece on a
    /// marked chain is noted and built by no one; a piece on any other is
    /// one span of the answer, joined to the one before it exactly where
    /// the whole resolution joins the two — the piece before it in the
    /// end's order running on into it — so the spans are the whole
    /// answer's, the marked chains' left out. The walk stops at the piece
    /// that would be span `most + 1`: what a caller holding the end's
    /// unmarked spans to a budget asks, with the budget.
    ///
    /// **Cost**: a search a span and two steps a row under it, as
    /// [`stored`](PositionImage::stored) costs, and no more than `most`
    /// spans built whatever the end resolves to.
    pub(super) fn published_up_to(&self, spans: &[MemberSpan], most: usize, native: &[bool]) -> Option<PublishedPieces> {
        let steps = &mut |_: u64| {};
        let rows = self.rows(steps)?;
        if !rows.holds(spans, steps) {
            return None;
        }
        let (pieces, new_words, more) = rows.unmarked(spans, most, native, steps);
        Some(PublishedPieces { spans: pieces.iter().map(|piece| piece.span(&rows.chains)).collect(), new_words, more })
    }

    /// Returns whether `spans` is its own canonical spelling — whether
    /// [`MemberEnd::canonical`] would equal it — with neither the row nor
    /// the stored endset built. `None` where [`member_end`] answers `None`.
    ///
    /// The row is the lowest position holding each value the spans name,
    /// in the spans' order, consecutive positions merged. So a spelling is
    /// canonical exactly where every position it names is the lowest
    /// holding its value, and no span begins at the position the span
    /// before it ends on, which the row would merge: two tests a span, the
    /// first a search of the positions the preparation marked lowest.
    pub fn is_canonical(&self, spans: &[MemberSpan]) -> Option<bool> {
        self.is_canonical_counted(spans, &mut |_| {})
    }

    /// Returns the canonical row of `spans` up to its first `most` spans,
    /// and whether the row runs on past them: [`MemberEnd::canonical`]
    /// whole where it holds no more than `most` spans. `None` where
    /// [`member_end`] answers `None`.
    ///
    /// The row is read off the positions and never off the pieces: a
    /// stretch of positions whose values' lowest positions lie one distance
    /// back — however many ispans it crosses — spells one span, and the read
    /// stops where a span past `most` would begin. So a row far longer than
    /// any request could send costs its first `most` spans and no more.
    pub fn canonical_row(&self, spans: &[MemberSpan], most: usize) -> Option<(Vec<MemberSpan>, bool)> {
        self.canonical_row_counted(spans, most, &mut |_| {})
    }

    /// Returns the canonical member-position spelling of `stored` over this
    /// image: [`canonical_member_spans`]'s answer, the image prepared once
    /// for every endset asked of it.
    pub fn canonical_spans(&self, stored: &Endset) -> Option<Vec<MemberSpan>> {
        self.canonical_spans_counted(stored, &mut |_| {})
    }

    /// Returns the image prepared, preparing it at the first call: `None`
    /// where it holds no member-position end. `steps` is charged the
    /// preparation by the call that makes it, and nothing by a later one.
    fn rows(&self, steps: &mut impl FnMut(u64)) -> Option<&Rows> {
        self.rows.get_or_init(|| Rows::of(&self.ispans, steps)).as_ref()
    }

    /// [`PositionImage::end`], charging `steps` (the card's unit).
    fn end_counted(&self, spans: &[MemberSpan], steps: &mut impl FnMut(u64)) -> Option<MemberEnd> {
        let rows = self.rows(steps)?;
        if !rows.holds(spans, steps) {
            return None;
        }
        let (pieces, _) = rows.pieces(spans, usize::MAX, steps);
        let stored = Endset::from_spans(pieces.iter().map(|piece| piece.span(&rows.chains)));
        let (canonical, _) = rows.row(spans, usize::MAX, steps);
        Some(MemberEnd { canonical, stored })
    }

    /// [`PositionImage::stored`], charging `steps` (the card's unit).
    fn stored_counted(&self, spans: &[MemberSpan], steps: &mut impl FnMut(u64)) -> Option<Endset> {
        self.stored_up_to_counted(spans, usize::MAX, steps).map(|(stored, _)| stored)
    }

    /// [`PositionImage::stored_up_to`], charging `steps` (the card's unit).
    fn stored_up_to_counted(&self, spans: &[MemberSpan], most: usize, steps: &mut impl FnMut(u64)) -> Option<(Endset, bool)> {
        let rows = self.rows(steps)?;
        if !rows.holds(spans, steps) {
            return None;
        }
        let (pieces, more) = rows.pieces(spans, most, steps);
        Some((Endset::from_spans(pieces.iter().map(|piece| piece.span(&rows.chains))), more))
    }

    /// [`PositionImage::is_canonical`], charging `steps` (the card's unit).
    fn is_canonical_counted(&self, spans: &[MemberSpan], steps: &mut impl FnMut(u64)) -> Option<bool> {
        let rows = self.rows(steps)?;
        rows.holds(spans, steps).then(|| rows.is_canonical(spans, steps))
    }

    /// [`PositionImage::canonical_row`], charging `steps` (the card's
    /// unit).
    fn canonical_row_counted(
        &self,
        spans: &[MemberSpan],
        most: usize,
        steps: &mut impl FnMut(u64),
    ) -> Option<(Vec<MemberSpan>, bool)> {
        let rows = self.rows(steps)?;
        rows.holds(spans, steps).then(|| rows.row(spans, most, steps))
    }

    /// [`PositionImage::canonical_spans`], charging `steps` (the card's
    /// unit).
    fn canonical_spans_counted(&self, stored: &Endset, steps: &mut impl FnMut(u64)) -> Option<Vec<MemberSpan>> {
        let rows = self.rows(steps)?;
        let mut pieces = Vec::with_capacity(stored.len());
        for span in stored.spans() {
            let (chain, first, width) = Piece::read(span)?;
            // A chain the image holds no ispan of is an address in no row.
            let at = rows.chains.partition_point(|held| {
                steps(1);
                *held < chain
            });
            if rows.chains.get(at) != Some(&chain) {
                return None;
            }
            pieces.push(Piece { chain: at, first: u128::from(first), width });
        }
        rows.spans_of(&pieces, steps)
    }
}

/// An image as the position arithmetic reads it, prepared once
/// ([`PositionImage`]'s card states what each part costs to build).
#[derive(Debug)]
struct Rows {
    /// The content chains the ispans lie on, each once, ascending; a row, a
    /// mark and a piece name theirs by its index here.
    chains: Vec<Vec<Nat>>,
    /// The ispans in position order, an ispan that continues the one before it
    /// — the next address of its chain, at the next position — folded into
    /// it, so no row continues the row before it.
    rows: Vec<Row>,
    /// The positions the ispans place: the image is `[1, placed]`.
    placed: u64,
    /// The lowest position holding each address some ispan holds: per chain,
    /// in address order, each mark a stretch of addresses whose lowest
    /// positions are consecutive, no mark running on from the one before it
    /// at the next position.
    marks: Vec<Mark>,
    /// The positions that are the lowest holding their own value, as
    /// stretches `[start, end)` in position order, no two touching.
    lowest: Vec<(u64, u64)>,
    /// The positions `[1, placed]` in order, each stretch read one way: a
    /// stretch whose values' lowest positions lie one distance back, or one
    /// row whose values' lowest positions change along it.
    units: Vec<Unit>,
}

/// One ispan of an image, or several each continuing the one before it: its
/// content chain (every component but the ordinal), its first ordinal, its
/// width, and the member position its first address holds.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    chain: usize,
    first: u64,
    width: u64,
    position: u64,
}

impl Row {
    /// Returns the address past the row's last, which an ispan reaching the
    /// top of `u64` carries past it.
    fn reach(&self) -> u128 {
        u128::from(self.first) + u128::from(self.width)
    }

    /// Returns the position past the row's last: within `u64`, the image's
    /// positions being so.
    fn end(&self) -> u64 {
        self.position + self.width
    }
}

/// The addresses `[first, reach)` of one chain, and the lowest position
/// holding the first: each address of the stretch stands lowest that many
/// positions on.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Mark {
    chain: usize,
    first: u128,
    reach: u128,
    position: u64,
}

/// The positions `[start, end)` of an image, and how the lowest positions
/// holding their values are read.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Unit {
    start: u64,
    end: u64,
    lowest: Lowest,
}

/// How a [`Unit`]'s lowest positions are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lowest {
    /// The value at each position `p` stands lowest at `p − back`: one or
    /// more whole rows, `0` where the positions are the lowest themselves.
    Back(u64),
    /// One row whose values' lowest positions change along it: they are
    /// read off the marks `marks[first..past]`, the row's own.
    Marks { row: usize, first: usize, past: usize },
}

/// One piece of a resolved end: `width` addresses from `first` on a chain.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Piece {
    chain: usize,
    first: u128,
    width: u64,
}

impl Piece {
    /// Returns the address past the piece's last.
    fn reach(&self) -> u128 {
        self.first + u128::from(self.width)
    }

    /// Returns the piece as the I-span it names, its chain read off
    /// `chains`.
    fn span(&self, chains: &[Vec<Nat>]) -> Span {
        let tumbler = |ordinal: u128| {
            Tumbler::new(chains[self.chain].iter().cloned().chain([Nat::from(ordinal)]))
                .expect("a content address has a chain and an ordinal")
        };
        Span::from_endpoints(tumbler(self.first), &tumbler(self.reach()))
            .expect("width ≥ 1 and one length: the span is well-formed")
    }

    /// Reads a stored I-span as its chain, its first ordinal and its width:
    /// its start's chain and ordinal, its width's last component. `None`
    /// for a span that is no I-span.
    fn read(span: &Span) -> Option<(Vec<Nat>, u64, u64)> {
        let start = span.start();
        let width = span.width();
        if start.len() != width.len() || start.len() < 2 {
            return None;
        }
        if width.iter().take(width.len() - 1).any(|c| *c != Nat::from(0u32)) {
            return None;
        }
        let first = u64::try_from(start.iter().next_back()?).ok()?;
        let count = u64::try_from(width.get(width.len())?).ok()?;
        (count > 0).then(|| (chain_of(start).cloned().collect(), first, count))
    }
}

/// A canonical row as it is spelled, span by span, up to a count.
struct Spelled {
    spans: Vec<MemberSpan>,
    most: usize,
    more: bool,
}

impl Spelled {
    /// Spells `width` positions from `ordinal`, into the last span where
    /// they run on from it. Answers `false` — and spells nothing — where
    /// they would begin a span past the count: the row runs on.
    fn spell(&mut self, ordinal: u64, width: u64) -> bool {
        if let Some(last) = self.spans.last_mut().filter(|last| last.ordinal + last.width == ordinal) {
            last.width += width;
        } else if self.spans.len() == self.most {
            self.more = true;
            return false;
        } else {
            self.spans.push(MemberSpan { ordinal, width });
        }
        true
    }
}

/// Returns a content address's chain: every component but the ordinal.
fn chain_of(t: &Tumbler) -> impl Iterator<Item = &Nat> + Clone {
    t.iter().take(t.len() - 1)
}

/// Returns an offset inside a row or a mark as the positions count it: it
/// is under the row's width, so within `u64`.
fn offset(of: u128) -> u64 {
    of as u64
}

/// Returns the first interval at or past `k` that no row has taken, each
/// link the walk follows halved behind it: a taken interval points past
/// itself, an untaken one at itself, and the last point is never taken.
fn untaken_from(next: &mut [usize], mut k: usize, steps: &mut impl FnMut(u64)) -> usize {
    while next[k] != k {
        steps(1);
        next[k] = next[next[k]];
        k = next[k];
    }
    k
}

impl Rows {
    /// Prepares `image`: its rows, its positions tiling from 1, and the
    /// lowest position holding each address. `None` where an ispan's ordinal
    /// or width passes `u64`, or the positions do.
    ///
    /// The lowest positions are found without comparing two rows: the
    /// rows' first addresses and reaches, sorted by chain, cut each chain
    /// into intervals no row begins or ends inside; the rows then take
    /// their intervals in position order, each taking those of its
    /// addresses that no row before it took — the taken ones skipped by a
    /// link past them, so an interval is visited once however many rows
    /// hold it — and a row stands lowest exactly on the intervals it took.
    fn of(image: &[Ispan], steps: &mut impl FnMut(u64)) -> Option<Rows> {
        // The rows, each naming its chain by the stretch of ispans it lies
        // in, and the positions.
        let mut rows: Vec<Row> = Vec::new();
        let mut stretches: Vec<&Tumbler> = Vec::new();
        let mut position: u64 = 1;
        for ispan in image {
            steps(1);
            let at = ispan.i_start().tumbler();
            let first = u64::try_from(at.iter().next_back()?).ok()?;
            let width = u64::try_from(ispan.width()).ok()?;
            let same = stretches.last().is_some_and(|last| chain_of(last).eq(chain_of(at)));
            if !same {
                stretches.push(at);
            }
            match rows.last_mut() {
                Some(last) if same && last.reach() == u128::from(first) => last.width += width,
                _ => rows.push(Row { chain: stretches.len() - 1, first, width, position }),
            }
            position = position.checked_add(width)?;
        }
        // The chains, each once: the stretches' sorted, equal ones folded.
        let mut order: Vec<usize> = (0..stretches.len()).collect();
        order.sort_by(|&a, &b| {
            steps(1);
            chain_of(stretches[a]).cmp(chain_of(stretches[b]))
        });
        let mut chains: Vec<Vec<Nat>> = Vec::new();
        let mut chain_at = vec![0usize; stretches.len()];
        for (k, &stretch) in order.iter().enumerate() {
            steps(1);
            if k == 0 || !chain_of(stretches[order[k - 1]]).eq(chain_of(stretches[stretch])) {
                chains.push(chain_of(stretches[stretch]).cloned().collect());
            }
            chain_at[stretch] = chains.len() - 1;
        }
        // The points: every row's first address and its reach, by chain,
        // each once, and each row's own two among them.
        let mut ends: Vec<(usize, u128, usize)> = Vec::with_capacity(2 * rows.len());
        for (index, row) in rows.iter_mut().enumerate() {
            steps(1);
            row.chain = chain_at[row.chain];
            ends.push((row.chain, u128::from(row.first), 2 * index));
            ends.push((row.chain, row.reach(), 2 * index + 1));
        }
        ends.sort_unstable_by(|a, b| {
            steps(1);
            a.cmp(b)
        });
        let mut points: Vec<(usize, u128)> = Vec::new();
        let mut between = vec![(0usize, 0usize); rows.len()];
        for &(chain, address, end) in &ends {
            steps(1);
            if points.last() != Some(&(chain, address)) {
                points.push((chain, address));
            }
            let point = points.len() - 1;
            match end % 2 {
                0 => between[end / 2].0 = point,
                _ => between[end / 2].1 = point,
            }
        }
        // The lowest row holding each interval, the interval `k` lying
        // between the points `k` and `k + 1`; and with it the positions
        // that are the lowest holding their value, which come in position
        // order, rows and then addresses ascending.
        const NO_ROW: usize = usize::MAX;
        let mut taker = vec![NO_ROW; points.len()];
        let mut next: Vec<usize> = (0..points.len()).collect();
        let mut lowest: Vec<(u64, u64)> = Vec::new();
        for (index, row) in rows.iter().enumerate() {
            steps(1);
            let (from, to) = between[index];
            let mut k = untaken_from(&mut next, from, steps);
            while k < to {
                steps(1);
                taker[k] = index;
                next[k] = k + 1;
                let start = row.position + offset(points[k].1 - u128::from(row.first));
                let end = start + offset(points[k + 1].1 - points[k].1);
                match lowest.last_mut() {
                    Some(last) if last.1 == start => last.1 = end,
                    _ => lowest.push((start, end)),
                }
                k = untaken_from(&mut next, k + 1, steps);
            }
        }
        // The marks: the taken intervals in address order, one folded into
        // the one before it where its lowest positions run on from it.
        let mut marks: Vec<Mark> = Vec::new();
        let mut mark_at = vec![0usize; points.len()];
        for (k, &(chain, first)) in points.iter().enumerate() {
            steps(1);
            if taker[k] == NO_ROW {
                continue;
            }
            let row = &rows[taker[k]];
            // A taken interval lies inside a row, so its far point follows.
            let reach = points[k + 1].1;
            let position = row.position + offset(first - u128::from(row.first));
            match marks.last_mut() {
                Some(last)
                    if last.chain == chain
                        && last.reach == first
                        && last.position + offset(last.reach - last.first) == position =>
                {
                    last.reach = reach;
                }
                _ => marks.push(Mark { chain, first, reach, position }),
            }
            mark_at[k] = marks.len() - 1;
        }
        // The units: a row lying whole inside one mark stands one distance
        // back from its positions, and joins the rows before it that stand
        // the same distance back; any other row is read off its marks.
        let mut units: Vec<Unit> = Vec::new();
        for (index, row) in rows.iter().enumerate() {
            steps(1);
            let (from, to) = between[index];
            let (first, past) = (mark_at[from], mark_at[to - 1] + 1);
            let mark = &marks[first];
            let lowest = if mark.reach >= row.reach() {
                Lowest::Back(row.position - (mark.position + offset(u128::from(row.first) - mark.first)))
            } else {
                Lowest::Marks { row: index, first, past }
            };
            match (units.last_mut(), lowest) {
                (Some(Unit { end, lowest: Lowest::Back(before), .. }), Lowest::Back(back)) if *before == back => {
                    *end = row.end();
                }
                _ => units.push(Unit { start: row.position, end: row.end(), lowest }),
            }
        }
        Some(Rows { chains, rows, placed: position - 1, marks, lowest, units })
    }

    /// Returns whether every span of `spans` is a span of the positions:
    /// no zero ordinal, no zero width, and a reach within `u64` and the
    /// image.
    fn holds(&self, spans: &[MemberSpan], steps: &mut impl FnMut(u64)) -> bool {
        spans.iter().all(|span| {
            steps(1);
            span.ordinal != 0
                && span.width != 0
                && span.ordinal.checked_add(span.width).is_some_and(|reach| reach - 1 <= self.placed)
        })
    }

    /// Returns the pieces `spans` resolve to, up to the first `most` of
    /// them, and whether they run on past those: the addresses the rows
    /// hold at each span's positions, in order, a piece that continues the
    /// one before it folded into it. `spans` are spans of the positions
    /// ([`Rows::holds`]).
    ///
    /// The rows under a span are found by one search and walked; no row
    /// continues the row before it, so inside one span every row walked
    /// cuts a piece of its own, and only a span's first piece can fold into
    /// the piece before it. So a piece another has followed is final, the
    /// first `most` pieces are the whole answer's first `most`, and the
    /// walk stops at the row that would cut one more.
    fn pieces(&self, spans: &[MemberSpan], most: usize, steps: &mut impl FnMut(u64)) -> (Vec<Piece>, bool) {
        let mut pieces: Vec<Piece> = Vec::new();
        for span in spans {
            let reach = span.ordinal + span.width;
            let from = self.rows.partition_point(|row| {
                steps(1);
                row.end() <= span.ordinal
            });
            for row in self.rows[from..].iter().take_while(|row| row.position < reach) {
                steps(2);
                let (lo, hi) = (span.ordinal.max(row.position), reach.min(row.end()));
                let first = u128::from(row.first) + u128::from(lo - row.position);
                let piece = Piece { chain: row.chain, first, width: hi - lo };
                if let Some(last) = pieces.last_mut().filter(|last| last.chain == piece.chain && last.reach() == piece.first) {
                    last.width += piece.width;
                } else if pieces.len() == most {
                    built(pieces.len());
                    return (pieces, true);
                } else {
                    pieces.push(piece);
                }
            }
        }
        built(pieces.len());
        (pieces, false)
    }

    /// Returns the pieces `spans` resolve to on chains `native` does not
    /// mark, up to the first `most` of them; whether some piece lies on a
    /// chain it marks; and whether the unmarked pieces run on past `most`.
    /// `spans` are spans of the positions ([`Rows::holds`]).
    ///
    /// [`Rows::pieces`]' walk, with a piece on a marked chain noted and not
    /// kept. A piece is folded into the kept piece before it only where
    /// that piece is the one before it in the end's order — a marked piece
    /// between two unmarked ones keeps them two, as the whole resolution
    /// does — so the kept pieces are the whole answer's unmarked ones. The
    /// walk stops at the row that would cut kept piece `most + 1`.
    fn unmarked(&self, spans: &[MemberSpan], most: usize, native: &[bool], steps: &mut impl FnMut(u64)) -> (Vec<Piece>, bool, bool) {
        let mut kept: Vec<Piece> = Vec::new();
        let (mut new_words, mut before_was_kept) = (false, false);
        for span in spans {
            let reach = span.ordinal + span.width;
            let from = self.rows.partition_point(|row| {
                steps(1);
                row.end() <= span.ordinal
            });
            for row in self.rows[from..].iter().take_while(|row| row.position < reach) {
                steps(2);
                if native.get(row.chain).copied().unwrap_or(false) {
                    (new_words, before_was_kept) = (true, false);
                    continue;
                }
                let (lo, hi) = (span.ordinal.max(row.position), reach.min(row.end()));
                let first = u128::from(row.first) + u128::from(lo - row.position);
                let piece = Piece { chain: row.chain, first, width: hi - lo };
                if let Some(last) = kept.last_mut().filter(|last| before_was_kept && last.chain == piece.chain && last.reach() == piece.first) {
                    last.width += piece.width;
                } else if kept.len() == most {
                    built(kept.len());
                    return (kept, new_words, true);
                } else {
                    kept.push(piece);
                }
                before_was_kept = true;
            }
        }
        built(kept.len());
        (kept, new_words, false)
    }

    /// Returns whether `spans` is its own canonical row
    /// ([`PositionImage::is_canonical`] states the two tests). `spans` are
    /// spans of the positions ([`Rows::holds`]).
    fn is_canonical(&self, spans: &[MemberSpan], steps: &mut impl FnMut(u64)) -> bool {
        // Where the span before this one ends: a span beginning there is
        // one the row merges into it.
        let mut before: Option<u64> = None;
        for span in spans {
            steps(1);
            if before == Some(span.ordinal) {
                return false;
            }
            let reach = span.ordinal + span.width;
            let at = self.lowest.partition_point(|&(_, end)| {
                steps(1);
                end <= span.ordinal
            });
            if !self.lowest.get(at).is_some_and(|&(start, end)| start <= span.ordinal && reach <= end) {
                return false;
            }
            before = Some(reach);
        }
        true
    }

    /// Returns the canonical row of `spans` up to its first `most` spans,
    /// and whether it runs on past them. `spans` are spans of the positions
    /// ([`Rows::holds`]).
    ///
    /// Each span is read unit by unit: a unit standing one distance back
    /// spells its positions that distance back, as one stretch; a row read
    /// off its marks spells one stretch a mark. Two units of one span spell
    /// one span of the row only where they stand the same distance back,
    /// which no two neighbours inside one row do and no two units of whole
    /// rows do — so at most three stretches in a row join, and the read
    /// looks at no more than three units or marks for each span it spells.
    fn row(&self, spans: &[MemberSpan], most: usize, steps: &mut impl FnMut(u64)) -> (Vec<MemberSpan>, bool) {
        let mut row = Spelled { spans: Vec::new(), most, more: false };
        'spans: for span in spans {
            let reach = span.ordinal + span.width;
            let from = self.units.partition_point(|unit| {
                steps(1);
                unit.end <= span.ordinal
            });
            for unit in self.units[from..].iter().take_while(|unit| unit.start < reach) {
                steps(1);
                let (lo, hi) = (span.ordinal.max(unit.start), reach.min(unit.end));
                match unit.lowest {
                    Lowest::Back(back) => {
                        if !row.spell(lo - back, hi - lo) {
                            break 'spans;
                        }
                    }
                    Lowest::Marks { row: index, first, past } => {
                        let held = &self.rows[index];
                        let mut at = u128::from(held.first) + u128::from(lo - held.position);
                        let end = at + u128::from(hi - lo);
                        let marks = &self.marks[first..past];
                        let skip = marks.partition_point(|mark| {
                            steps(1);
                            mark.reach <= at
                        });
                        for mark in marks[skip..].iter().take_while(|mark| mark.first < end) {
                            steps(1);
                            let stop = end.min(mark.reach);
                            if !row.spell(mark.position + offset(at - mark.first), offset(stop - at)) {
                                break 'spans;
                            }
                            at = stop;
                        }
                    }
                }
            }
        }
        (row.spans, row.more)
    }

    /// Returns the canonical spelling of `pieces`: each piece's addresses at
    /// the lowest position holding each, consecutive positions merged.
    /// `None` where a piece's address lies in no row.
    ///
    /// Each piece is read off the marks of its chain: the mark holding its
    /// first address by one search, then mark by mark to its reach, a gap
    /// between two marks being an address no row holds.
    fn spans_of(&self, pieces: &[Piece], steps: &mut impl FnMut(u64)) -> Option<Vec<MemberSpan>> {
        let mut row = Spelled { spans: Vec::new(), most: usize::MAX, more: false };
        for piece in pieces {
            let reach = piece.reach();
            let mut at = piece.first;
            let from = self.marks.partition_point(|mark| {
                steps(1);
                (mark.chain, mark.reach) <= (piece.chain, at)
            });
            for mark in &self.marks[from..] {
                if at >= reach {
                    break;
                }
                steps(1);
                if mark.chain != piece.chain || mark.first > at {
                    return None;
                }
                let stop = reach.min(mark.reach);
                row.spell(mark.position + offset(at - mark.first), offset(stop - at));
                at = stop;
            }
            if at < reach {
                return None;
            }
        }
        Some(row.spans)
    }
}

/// Resolves a planned end to the endset the commit stores, once the member
/// is minted: a stored end as it is, a named end's tags to the minted
/// addresses, a member-position end through the member's image
/// ([`member_end`]'s stored endset) AS FAR AS ONE SPAN PAST A SLOT's BUDGET
/// ([`PositionImage::stored_up_to`] of [`MAX_SLOT_SPANS`] and one).
///
/// An end that resolves to no more spans than a slot holds comes back
/// whole, the endset the commit stores. One that resolves to more comes
/// back as its first `MAX_SLOT_SPANS + 1` spans — past the budget still, so
/// the commit refuses it as it refuses any slot too large, and no span past
/// those is built: a span of positions can resolve to as many pieces as the
/// image has ispans, sixteen times a slot's budget at the ispans one shot may
/// place, and the commit reads only far enough to know the end is too
/// large. The other two forms the plan has held to the budget already.
///
/// `image` is the member's image ([`member_image`]) as the commit prepared
/// it, once for every end it resolves: an end costs a search a span and its
/// pieces up to that count, never the image's ispans again.
///
/// `None` where the member-position end does not resolve, which the plan's
/// own check over the request's image rules out for every end it holds.
pub fn resolve_end(end: &PlannedEnd, member: &Address, edition: Option<&Address>, image: &PositionImage) -> Option<Endset> {
    Some(match end {
        PlannedEnd::Stored(endset) => endset.clone(),
        PlannedEnd::Named(named) => Endset::from_spans(named.iter().map(|n| match n {
            NamedAddress::Member => subtree_of(member.tumbler()),
            NamedAddress::Edition => subtree_of(edition.unwrap_or(member).tumbler()),
            NamedAddress::Address(a) => subtree_of(a.tumbler()),
        })),
        PlannedEnd::Member(spans) => image.stored_up_to(spans, MAX_SLOT_SPANS + 1)?.0,
    })
}

#[cfg(test)]
thread_local! {
    /// How many pieces each resolution of a member-position end on this
    /// thread built, in order: the tests' count of what the plan and the
    /// commit build of an end before its size is judged.
    static BUILT: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Notes the pieces one resolution built, for the tests' count.
#[inline]
fn built(pieces: usize) {
    #[cfg(test)]
    BUILT.with(|log| log.borrow_mut().push(pieces));
    #[cfg(not(test))]
    let _ = pieces;
}

#[cfg(test)]
mod tests;
