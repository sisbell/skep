//! The reads M10 composes rather than forwards, and what they need.
//!
//! They are the four publication reads whose answer no single store
//! computes (PUB-8.47), and this is the one card for what they need that no
//! store computes for them:
//!
//! * [`Op::DocMetadata`] assembles M3's publication bit, owner and version
//!   chain with M5's frozen birth extent — [`require_registered_document`] is
//!   its refusal and [`birth_version`] its chain read — and, for a version
//!   member the shot minted, M5's shot terms for the address named, the
//!   base the shot recorded among them (`M5State::shot_terms`; signed-ops
//!   D25; skep #1111), for a document a `version` or a `stage` minted, the
//!   source it was made from and the count of it the copy took
//!   (`M5State::fork_source`, `M5State::fork_source_copied`), for a
//!   draft the board records a base for, that base with the extent its copy
//!   took (`M5State::draft_base`; the staging act, B3-S10), and for every
//!   address its own content count, never floated (`M5State::content_count`;
//!   PUB-2.66), and the position the arrangement its readers read last
//!   changed at, the one member that floats (`M5State::arranged_at` of the
//!   arrangement `reading_surface` names; PUB-2.53);
//! * [`Op::EditionClaims`] takes the world's edition-claim class and keeps
//!   the rows whose home the caller reads — [`require_registered_document`]
//!   is the refusal that bounds it;
//! * [`Op::UniversalGrants`] takes the walk of the grant fold's live universal
//!   index from a place on, narrows each address of it by M3's ω, and ends the
//!   page — [`universal_page`]; [`owner_who_shared`] is the narrowing;
//! * [`Op::IssuedGrants`] takes the walk of one account's grants, narrows each
//!   by who owns what it names, and ends the page — [`issued_page`];
//!   [`is_an_account`] is its refusal.
//!
//! The price read (`Op::PublishCost`) is none of them: M7 computes its whole
//! answer (`skep_links::price_publication_reads`), so its arm forwards the
//! request's members with this request's read predicate, the visibility
//! class the price is taken at, and nothing of it sits here.
//!
//! The dispatch arms stay in `dispatch_read`, beside the one snapshot and the
//! one read predicate every read answers from, and each says there what it
//! assembles. What sits here are pure functions of M3's and M5's state and of
//! values: no front door, no session, no predicate.
//!
//! Each asks its owners' reads rather than respelling them — M3's registry
//! and ω walk, M5's chain card and birth extents — with one exception, and it
//! is the one rule M10 performs on another component's behalf anywhere (the
//! crate doc names it beside M10's publication reads): the fold-filter
//! re-derives the grant fold's issuer test (`grant_exists`'s compare) as a
//! projection over the index. It sits here because the world hands its
//! universal index raw ([`PublicationWorld::universal_places`]), so the
//! narrowing a client's answer needs falls to the front door.
//!
//! This module has no test of its own. `birth_version` is tested directly in
//! `operation/tests.rs`, which builds a version chain through the surface, and
//! its functions are exercised through the reads, at the surface, in
//! `tests/it/publication.rs`; those of the account's grants in the engine's
//! `tests/it/issued.rs`, over the fold itself.
//!
//! [`Op::DocMetadata`]: crate::Op::DocMetadata
//! [`Op::EditionClaims`]: crate::Op::EditionClaims
//! [`Op::UniversalGrants`]: crate::Op::UniversalGrants
//! [`Op::IssuedGrants`]: crate::Op::IssuedGrants
//! [`PublicationWorld::universal_places`]: crate::PublicationWorld::universal_places

use std::collections::BTreeSet;

use skep_address::Address;
use skep_arrangement::M5State;
use skep_namespace::{prefix_contains, HasM3, M3State};

use crate::reject::{rejection, RejectCode, Rejection};
use crate::request::OpKind;
use crate::response::{cursor_weight, issued_row_weight, universal_row_weight, BirthVersion, IssuedGrant, IssuedState, Response, UniversalGrant};
use crate::world::{IssuedGrantRecord, IssuedLink, PublicationWorld, UniversalPlace};

/// Refuses `doc` unless it is a registered document (`DocNotRegistered`).
///
/// It is the registration refusal M10 originates, for the two publication
/// reads that take a document ([`Op::DocMetadata`], each document of its
/// list, refused in its place; [`Op::EditionClaims`]; the third,
/// [`Op::UniversalGrants`], names none) and for the
/// content-frontier read ([`Op::ContentFrontier`]). Every other read's
/// `*NotRegistered` is its store's, raised where the store meets the address;
/// these three reach no single store that could raise one, so the check is
/// M10's own and is named as such.
///
/// It is not bookkeeping — each of the two publication reads would answer
/// something worse without it. It is what bounds the edition-claim seam: the
/// world narrows its `to` range by no level, so an account-tier target would
/// ask after every document under it and a node-tier one after the store,
/// and requiring document tier is what confines the lookup to one document's
/// claims. And it is what keeps the doc-metadata read from fabricating a row
/// for an address no mint produced — ω answers by longest prefix for any
/// address under a registered account, and the rest of that row would be a
/// plausible `false` and `None`, indistinguishable from a real private
/// unarranged document.
///
/// # Errors
///
/// Returns `DocNotRegistered`, under `kind` and with no site, where `doc` is
/// not a registered document.
///
/// [`Op::DocMetadata`]: crate::Op::DocMetadata
/// [`Op::EditionClaims`]: crate::Op::EditionClaims
/// [`Op::UniversalGrants`]: crate::Op::UniversalGrants
/// [`Op::ContentFrontier`]: crate::Op::ContentFrontier
pub(crate) fn require_registered_document(
    m3: &M3State,
    kind: OpKind,
    doc: &Address,
) -> Result<(), Rejection> {
    if m3.is_registered_document(doc) {
        Ok(())
    } else {
        Err(rejection(kind, RejectCode::DocNotRegistered))
    }
}

/// Returns the birth version of the document `doc` projects to (PUB-2.15).
///
/// It is `D.1`, the address its version chain opens at, with the birth
/// content of what occupies it (PUB-8.12; PUB-3.19 as RES-276 reads it). A
/// version member answers its trunk's. `None` while the chain has no member,
/// which is why the two halves travel as one [`BirthVersion`]: no extent is
/// read for a document with no member, so the field is absent rather than
/// zero.
///
/// The extent is the content `D.1` was born with — the leading ispans of its
/// arrangement at its mint — and not its arranged content count: while `D.1`
/// is the head a declared deposit appends to its arrangement (PUB-2.66), and
/// the count follows every one. R2-kickoff D2 freezes what is served, so no
/// reader subtracts a remainder: a one-member edition that took a deposit
/// still answers the extent its claim was written over (PUB-3.10), and so
/// stays in the selection domain (RES-276) and passes the fill's edition side
/// (RES-284, RES-286's claimed half).
///
/// Both reads are M5's own, asked rather than respelled: its chain card's
/// [`birth_version`](skep_arrangement::birth_version) for the member that
/// opens the chain — which projects a version member to its trunk before
/// asking M3 where that chain opens, and answers `None` for a chain with no
/// member and for every tier but a document's
/// (`a_version_member_answers_its_trunks_birth_version`) — and
/// [`birth_extent`](M5State::birth_extent) for the extent that member's mint
/// noted, `None` where none is noted, a state the op path never reaches, so
/// no extent is fabricated.
pub(crate) fn birth_version(m3: &M3State, m5: &M5State, doc: &Address) -> Option<BirthVersion> {
    let addr = skep_arrangement::birth_version(m3, doc)?;
    let extent = m5.birth_extent(&addr).cloned()?;
    Some(BirthVersion { addr, extent })
}

/// One page of a list of grants, before it is an answer.
pub(crate) struct Page<Row> {
    /// The rows, in the list's order.
    pub(crate) rows: Vec<Row>,
    /// The last address looked at, a row's or none's, or the cursor asked
    /// where none was.
    pub(crate) next: Option<Address>,
    /// Whether the walk has nothing past the last address looked at.
    pub(crate) exhausted: bool,
}

/// How many addresses one page of [`Op::UniversalGrants`] looks at, rows or
/// none (PUB-3074).
///
/// It is also the most rows a page can hold. As many as [`MAX_ISSUED_LINKS`],
/// for the same reasons: what people share is one page, and a page past any
/// number of shares that are no rows stays some milliseconds' work.
///
/// [`Op::UniversalGrants`]: crate::Op::UniversalGrants
pub const MAX_UNIVERSAL_PLACES: usize = 4096;

/// Takes one page of what is shared with every account, past `cur`
/// ([`Op::UniversalGrants`] says how a page ends).
///
/// The first address is let in whatever it weighs, so each page gets on
/// (PUB-3075). It never is past the budget in fact: a row gives its address
/// and its owner's, which is no longer, and beside them stands the same
/// address to go on from, each of them as long as a request can carry at the
/// most.
///
/// An address that is no row is weighed as a row's is. It may be the one that
/// the next page is told to go on from, and it can be as long: with the
/// addresses of a page bounded by their weight as by their number, a page past
/// shares over the longest ones that are no rows stays as cheap as one of rows.
///
/// [`Op::UniversalGrants`]: crate::Op::UniversalGrants
pub(crate) fn universal_page<W: HasM3 + PublicationWorld>(world: &W, cur: Option<Address>, n: usize) -> Page<UniversalGrant> {
    let n = n.max(1);
    let mut rows: Vec<UniversalGrant> = Vec::new();
    let (mut last, mut exhausted) = (None, true);
    let mut weight = Response::EMPTY_WEIGHT;
    for (looked, place) in world.universal_places(cur.as_ref()).enumerate() {
        // One address past the page was read, which is how the page knows that
        // it is not the last.
        if rows.len() == n || looked == MAX_UNIVERSAL_PLACES {
            exhausted = false;
            break;
        }
        let issuer = owner_who_shared(world, place);
        let text = cursor_weight(Some(place.at));
        let with_it = weight + universal_row_weight(text, issuer);
        if with_it + text > Response::MAX_ANSWER_BYTES && looked > 0 {
            exhausted = false;
            break;
        }
        weight = with_it;
        rows.extend(issuer.map(|issuer| UniversalGrant { prefix: place.at.clone(), issuers: BTreeSet::from([issuer.clone()]) }));
        last = Some(place.at);
    }
    Page { rows, next: last.cloned().or(cur), exhausted }
}

/// Returns the owner of the address at `place` where that account is among
/// those who shared what lies there with every account, and `None` where it is
/// not, so that the place is no row (PUB-8.47).
///
/// It is the fold-filter of the any-principal discovery read, and realizes the
/// compare [`Op::UniversalGrants`] states (RES-231, RES-264, RES-273, RES-298).
/// The wider arm is the account at the place that shared over a prefix above
/// it: what it opens is what it owns, so it is answered at its own address and
/// the prefix is never served. That it ω-owns its own address is the
/// obligation [`PublicationWorld::universal_places`] states, which this takes
/// as given. The exact arm is ω of the address, where it shared exactly that. A
/// place of both arms has one owner, and is one row (PUB-3073).
///
/// **Nobody can make it dear.** ω is the nearest seat above the address, and
/// each who shared is a seat, so of those who shared the nearest above it alone
/// can be ω ([`PublicationWorld::nearest_who_shared_with_all`]). Whether it is
/// one is asked of that account: that it holds its seat ([`is_an_account`]),
/// and that no seat is nearer ([`M3State::is_owned_from`]), a lookup each. So
/// neither who else has shared over the address nor how many accounts the board
/// has is gone through.
///
/// [`Op::UniversalGrants`]: crate::Op::UniversalGrants
fn owner_who_shared<'w, W: HasM3 + PublicationWorld>(world: &'w W, place: UniversalPlace<'w>) -> Option<&'w Address> {
    if place.from_above {
        return Some(place.at);
    }
    let m3 = world.m3();
    world.nearest_who_shared_with_all(place.at).filter(|nearest| is_an_account(m3, nearest) && m3.is_owned_from(nearest, place.at))
}

/// How many links of the grants class one page of [`Op::IssuedGrants`] looks
/// at, grants or none (PUB-3051).
///
/// It is also the most rows a page can hold. As many as a page of links'
/// values holds rows (`skep_discovery::MAX_PAGE_ROWS`): a list of any size a
/// person makes is one page, and a page past any number of records that are no
/// grants stays some milliseconds' work.
///
/// [`Op::IssuedGrants`]: crate::Op::IssuedGrants
pub const MAX_ISSUED_LINKS: usize = 4096;

/// Returns whether `account` is an account that holds its seat.
///
/// It is the test the key-set read refuses by: an account-tier address, and
/// the principal seated at it. A node's seat is no account, and a document's
/// address answers its account's seat, which is not the address asked.
pub(crate) fn is_an_account(m3: &M3State, account: &Address) -> bool {
    m3.account_seat(account).is_some_and(|(seat, _)| seat == account)
}

/// Takes one page off `links`, the grants-class links of `issuer`'s doc 1 past
/// `cur` ([`Op::IssuedGrants`] says how a page ends).
///
/// The page's first row is let in whatever it weighs, so no grant stops the
/// pages behind it (PUB-3053). It never is past the budget in fact: a row
/// gives each of its addresses once, and a request that wrote them carried
/// each once too, in fewer bytes than an answer may weigh.
///
/// [`Op::IssuedGrants`]: crate::Op::IssuedGrants
pub(crate) fn issued_page(
    m3: &M3State,
    issuer: &Address,
    links: impl Iterator<Item = IssuedLink>,
    cur: Option<Address>,
    n: usize,
) -> Page<IssuedGrant> {
    let n = n.max(1);
    let mut page = Page { rows: Vec::new(), next: cur, exhausted: true };
    let mut weight = Response::EMPTY_WEIGHT;
    for (looked, IssuedLink { at, grant }) in links.enumerate() {
        // One link past the page was read, which is how the page knows that it
        // is not the last.
        if page.rows.len() == n || looked == MAX_ISSUED_LINKS {
            page.exhausted = false;
            break;
        }
        if let Some(record) = grant {
            let row = issued_row(m3, issuer, at.clone(), record);
            let with_row = weight + issued_row_weight(&row);
            if with_row + cursor_weight(Some(&at)) > Response::MAX_ANSWER_BYTES && !page.rows.is_empty() {
                page.exhausted = false;
                break;
            }
            weight = with_row;
            page.rows.push(row);
        }
        page.next = Some(at);
    }
    page
}

/// Returns the row of one grant of `issuer`'s: the record, narrowed by who
/// owns what it names.
///
/// The compare is [`owner_who_shared`]'s, for one issuer that is known
/// ahead, so each half of it is one lookup ([`M3State::is_owned_from`]) and no
/// walk of the registry: a page's price is its own links' (PUB-3054).
fn issued_row(m3: &M3State, issuer: &Address, at: Address, record: IssuedGrantRecord) -> IssuedGrant {
    let IssuedGrantRecord { content_prefix: prefix, grantee, replaces, state } = record;
    // Wider than the issuer's account: it opens that account's own documents.
    let opens = (prefix_contains(&prefix, issuer) && prefix != *issuer).then(|| issuer.clone());
    let owns_some = opens.is_some() || m3.is_owned_from(issuer, &prefix);
    let state = match state {
        IssuedState::Stands if !owns_some => IssuedState::CountsForNothing,
        state => state,
    };
    IssuedGrant { at, prefix, opens, grantee, replaces, state }
}
