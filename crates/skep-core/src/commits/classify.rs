//! Classification: the one place the feed asks the world what an entry is.
//!
//! It answers which of an entry's documents are drafts and whose (the head
//! exception set's answer, PUB-7.5), and, for a position whose testimony was
//! lost, which documents the journal shows the commit touched (PUB-6.45's
//! bare-entry rule) and which of the op's own terms it can name — a
//! `delegate`'s pair, a `make_link`'s link, a `publish`'s count and extent,
//! the op itself where the journal's facts name one op alone
//! ([`derived_journal`]; SO-I5 (e)). All three answers are immutable facts
//! about a committed position — publication is fixed at mint (PUB-1.9), the
//! owner with it, and the journal does not change — so they are computed
//! once (at commit, or at the open or by the walk that reconstructs the
//! position) and never re-derived at serve; what the serve path asks per
//! entry is the read predicate alone (`FeedClass::readable`, PUB-7.20).

use std::collections::BTreeSet;
use std::str::FromStr;

use skep_address::{document_of, ordinal, parent, validate, Address, Nat, Tumbler};
use skep_arrangement::{trunk_of, HasM5};
use skep_engine::World;
use skep_links::{is_replaces_class, HasLinks, ShippedType, View};
use skep_namespace::{
    first_document_address, mailbox_address, system_account, system_node, HasM3, PrincipalId,
    BOOTSTRAP_PRINCIPAL,
};

use super::landing::Landing;
use super::sidecar::{JournalTerms, OpTerms};

/// One document an entry names, as the feed classified it.
///
/// It is the address the record named (a document, or a version member —
/// the address written to, verbatim), and the owner account the head
/// exception set fixed for its document at mint (`World::owner_account` of
/// the member's trunk, PUB-2.15) — `Some` iff the document is a draft. A
/// published document carries `None`: it is readable to every class and
/// enters no owner's stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Doc {
    pub addr: Address,
    /// The draft's owner account, or `None` for a published document.
    ///
    /// A published document has an owner this feed never needs. ω is total
    /// on a registered document, so the name says which of the two facts
    /// this field is: asked bare, "the owner" of a published document is an
    /// account, and this answers nothing about it.
    pub draft_owner: Option<Address>,
}

impl Doc {
    /// Returns whether this document is a draft.
    ///
    /// It is the feed's bitmap test and its `drafts=` narrowing's, never its
    /// mask (the mask is `readable`'s).
    pub(crate) fn is_draft(&self) -> bool {
        self.draft_owner.is_some()
    }
}

/// Classifies `addrs` against `world`'s exception set.
///
/// Each address is projected to its document (`trunk_of`, PUB-2.15 — a
/// version member reads as its document) and looked up once (PUB-7.5: one
/// hash, no walk). Order is the caller's — the record's own, which
/// rendering preserves.
pub(super) fn classify(world: &World, addrs: Vec<Address>) -> Vec<Doc> {
    addrs
        .into_iter()
        .map(|addr| {
            let draft_owner = world.owner_account(&trunk_of(&addr)).cloned();
            Doc { addr, draft_owner }
        })
        .collect()
}

/// Parses the dotted-decimal grammar itself: any nonempty component sequence.
///
/// The sequence may be T4-valid or not, which [`parse_dotted`] refines by
/// M1's validation.
///
/// Uncapped, and so not a wire door: the depth and magnitude budgets a
/// client's tumbler meets are [`crate::codec::wire_tumbler`]'s, which is
/// what a frame and a query string both pass through. This grammar reads a
/// *file*.
fn parse_prefix(s: &str) -> Option<Tumbler> {
    let comps = s
        .split('.')
        .map(|c| {
            if c.is_empty() || !c.bytes().all(|b| b.is_ascii_digit()) {
                None
            } else {
                Nat::from_str(c).ok()
            }
        })
        .collect::<Option<Vec<Nat>>>()?;
    Tumbler::new(comps).ok()
}

/// Parses a dotted-decimal address as `commits.log` records it.
///
/// The record holds the wire's own rendering, `Tumbler`'s `Display`, read
/// back here to an `Address` — [`parse_prefix`] plus M1's T4 validation, so
/// the refinement is one call and not a second copy of the grammar. `None`
/// for anything that is not one — a line this daemon never wrote; the record
/// keeps the string, the feed's classification drops it.
///
/// Uncapped, deliberately: the wire's depth and digit budgets bound what a
/// *client* may send, and a name that reached this file is already past them.
pub(super) fn parse_dotted(s: &str) -> Option<Address> {
    validate(parse_prefix(s)?).ok()
}

/// Returns the journal's classification of one commit (PUB-6.45).
///
/// They are the documents the commit from `before` to `after` touched, as
/// the two worlds show them — read through the engine's public surface alone
/// (the kernel's journal reader stays closed, and the records themselves are
/// reachable by no read the daemon holds). Four witnesses, together exact
/// for the mask:
///
/// 0. the version member the commit minted ([`minted_documents`]) with M5's
///    placing record for it — a `publish`'s member, named FIRST, as the
///    recorded row names it (the link-sets design §5.7's pinned order, the
///    one the mirror reads the member by): a published document, so it
///    moves no mask, and it is named so a bare `publish` row whose records
///    put the draft in its class still leads with the member;
/// 1. the drafts the commit minted — every draft of `after` absent from
///    `before` (`create_new_document`/`fork`/`version` resolving private,
///    `stage`, whose draft is always private, and the mailbox, the one
///    well-known slot whose document is created private: an account's first
///    `create_new_document` or `fork` creates it in its own commit (M3's
///    mailbox rule), and a `create_well_known_document` at the mailbox's
///    slot on an account the store holds no document for — at the bio's,
///    the link page's or the policy document's that op creates a published
///    document, which moves no mask) — and beside a mailbox minted with its
///    account's first document, that document, named first as the recorded
///    row `[home, mailbox]` names it: published, it moves no mask, and it is
///    named so a reader who cannot read the mailbox is served the entry
///    reduced to the home, as the recorded twin is, and not masked whole;
/// 2. the links the commit deposited — every link of `after` absent from
///    `before`, each one's home, and for a retraction (the shipped `[R]`
///    class) its targets' homes too, which is `nullify`'s own `docs` rule
///    (PUB-6.46); `edit_link`'s two homes fall out as two deposits, and a
///    publication's correspondence records as the draft they are homed in;
/// 3. the drafts whose arrangement the commit moved — an insert, delete,
///    copy, rearrange or seat into a draft that already existed.
///
/// A landing's commit ([`Landing::read`]) is named as its recorded row names
/// it: the tree, every version the commit made, then the rest, which is what
/// the witnesses find and each document the commit made (CHANGE-SETS-1179).
///
/// What it cannot name of any other commit is a *published* document an
/// arrangement write or a mint touched, save the home witness 1 reads off
/// its mailbox — and it need not: a single-document commit into a published document classifies empty here,
/// and an empty class is served to every class, which is exactly the answer
/// a recorded `[P]` earns (P is readable by all); the two-document ops
/// (`nullify`, `edit_link`) name link homes, which witness 2 enumerates in
/// full. Nor can it name a publication's rendering draft the commit wrote
/// nothing in, which the recorded row names all the same (B3-S10): the
/// member beside it is published, so the entry is masked from no class with
/// it or without it. So the mask a bare entry gets from this set equals the
/// mask its lost record would have given it, for every op the wire carries.
/// The record whose mask this reproduces is
/// [`crate::commits::write_meta`]'s, and the agreement is exactly two
/// inclusions, stated there: every draft that table names appears here, an
/// unwritten rendering draft the one exception, and this answer names
/// nothing it does not.
/// Neither is checked in the process — the two read different inputs, and
/// `write_meta` states what checking them per write would cost — so a new
/// `Op` the compiler routes through that table reaches this one only if
/// someone brings it, and an op no witness above catches derives an empty
/// class, which is never masked.
///
/// **Cost.** One full-link enumeration per world (`match_links` with no
/// constraint — the whole audit slice), one `readlink` per new link, one
/// pass over M3's registered documents at `after` with a registration probe
/// at `before` per document, one
/// probe of `before`'s exception set per draft `after` holds, and, where the
/// arrangement slice moved at all, a second such pass asking M5 whether
/// each draft `before` held is arranged alike in the two worlds
/// (`M5State::arranged_alike`): a pointer test a list for a draft the
/// commit did not touch, the two worlds then holding one list for it, and a
/// comparison run by run only for a draft whose list the commit replaced.
/// Paid once per bare boundary at the open that reconstructs it, never at
/// serve.
pub(super) fn derived_docs(before: &World, after: &World) -> Vec<Address> {
    derived_docs_over(before, after, &new_links(before, after), &minted_documents(before, after))
}

/// Returns the journal's whole answer for one bare commit.
///
/// That is its documents ([`derived_docs`]) and its terms
/// ([`derived_terms_over`]), the links deposited and the documents minted each
/// enumerated *once* for both — what the reconstruction walk asks per
/// boundary.
pub(super) fn derived_journal(before: &World, after: &World) -> (Vec<Address>, JournalTerms) {
    let links = new_links(before, after);
    let minted = minted_documents(before, after);
    (
        derived_docs_over(before, after, &links, &minted),
        derived_terms_over(before, after, &links, &minted),
    )
}

/// Returns the links `after` holds and `before` does not.
///
/// They are the ones the commit deposited, in address order: the whole
/// audit slice of each world, as witness 2 of [`derived_docs`] reads it.
fn new_links(before: &World, after: &World) -> Vec<Address> {
    let before_links = before.links().match_links(&[], View::Audit);
    after
        .links()
        .match_links(&[], View::Audit)
        .iter()
        .filter(|link| !before_links.contains(link))
        .cloned()
        .collect()
}

/// Returns [`derived_docs`]'s answer over `links` and `minted` already
/// enumerated: the shot's member first where the commit minted one with its
/// placing record, or the home where an account's first mint created one
/// beside its mailbox, then the rest in address order; a landing's in the
/// landing's own order.
fn derived_docs_over(
    before: &World,
    after: &World,
    links: &[Address],
    minted: &Minted,
) -> Vec<Address> {
    // 0. The member a shot minted, led with — `shot_terms` tells a shot's
    //    member from a `version`'s, whose row names it as `Minted` does and
    //    whose mask it moves as little.
    let shot_member = minted.members.first().filter(|m| after.m5().shot_terms(m).is_some()).cloned();
    let mut docs: BTreeSet<Address> = BTreeSet::new();
    // 1. Drafts minted by this commit — and the home an account's first mint
    //    created beside its mailbox (M3's mailbox rule): the account's doc 1,
    //    registered by this commit with the mailbox it names, led with as the
    //    recorded row leads with it.
    let mut home = None;
    for draft in after.drafts() {
        if before.owner_account(draft.document).is_none() {
            home = home.or_else(|| home_minted_beside(before, after, draft.document));
            docs.insert(draft.document.clone());
        }
    }
    // 2. Links deposited by this commit: each one's home, and a retraction's
    //    targets' homes.
    let retraction = after.links().reserved_type(ShippedType::Retraction);
    for link in links {
        if let Some(home) = document_of(link) {
            docs.insert(home);
        }
        if let Some(value) = after.links().readlink(link) {
            if value.type_slot() == retraction {
                for target in value.to_slot().addrs() {
                    if let Some(home) =
                        validate(target.clone()).ok().and_then(|t| document_of(&t))
                    {
                        docs.insert(home);
                    }
                }
            }
        }
    }
    // 3. Drafts whose arrangement this commit moved. Skipped whole when the
    //    arrangement slice is unchanged (a `create_new_document` or `fork`
    //    mint, a delegate, an `emit`). M5 answers each draft by the lists'
    //    identity where the two worlds share one, and by their run
    //    sequences otherwise, whatever each world numbers an origin.
    if before.m5() != after.m5() {
        for draft in after.drafts() {
            let doc = draft.document;
            if before.owner_account(doc).is_none() {
                continue; // minted by this commit — named by witness 1
            }
            if !before.m5().arranged_alike(after.m5(), doc) {
                docs.insert(doc.clone());
            }
        }
    }
    if let Some(landing) = Landing::read(after, links, &minted.members) {
        docs.extend(minted.trunks.iter().cloned());
        return landing.docs(docs);
    }
    let mut out: Vec<Address> = Vec::with_capacity(docs.len() + 2);
    for first in shot_member.into_iter().chain(home) {
        docs.remove(&first);
        out.push(first);
    }
    out.extend(docs);
    out
}

/// Returns the home a commit minted beside `minted`, where `minted` is its
/// account's mailbox.
///
/// That is the account's doc 1 where `after` registers it and `before` does
/// not: an account's first mint creates its mailbox in the same commit
/// (M3's mailbox rule), and the recorded row names the two
/// `[home, mailbox]`. The home is published wherever the daemon's door
/// admitted its mint, so no draft witness names it; this is what does.
/// `None` for every other draft a commit mints, and for a mailbox created
/// on its own, beside no home.
fn home_minted_beside(before: &World, after: &World, minted: &Address) -> Option<Address> {
    let account = parent(minted)?;
    if mailbox_address(&account).as_ref() != Some(minted) {
        return None;
    }
    let home = first_document_address(&account)?;
    (after.m3().is_registered_document(&home) && !before.m3().is_registered_document(&home))
        .then_some(home)
}

/// Returns the journal's terms for one bare commit (SO-I5 (e)).
///
/// The feed is the mirror's whole input, so a bare `delegate` row serving
/// its pair as `null` would leave a feed-only mirror's Π short of an account
/// and ω composing the wrong `account`. The terms are the op's own members
/// as the recorded row would have carried them, read off the two worlds
/// through the engine's public surface alone, and the op itself where the
/// facts name one op and no other.
///
/// A landing's commit ([`Landing::read`]) names no op and no term
/// (CHANGE-SETS-1394). It makes versions as a publication does, and told as
/// the publication of one of them, its signature would be held to that
/// version alone and an honest landing read as unsigned.
///
/// Every other commit is one op of the ones below, so the four witnesses are
/// exclusive and are read in this order:
///
/// 1. A principal seated ([`seated_principal`]) — `delegate` alone seats
///    one (`register_node` registers a node and seats nobody) — so the row
///    is a `delegate`'s, with its pair: `new_prefix` the seat, `new_id` the
///    principal, both as `effective_owner` answers them at `after`.
/// 2. A version member minted ([`minted_documents`]) — with M5's placing record
///    for it ([`skep_arrangement::M5State::shot_terms`], signed-ops D25) the
///    row is a `publish`'s, with `placed`, `base_extent` and `base` exactly
///    as `doc_metadata` serves them for that member (its `base` as
///    `shot_base`); without one it is a `version`'s, which carries no term.
/// 3. A draft minted with its base recorded ([`staged_draft`]) — a document
///    `after` registers and `before` does not whose draft base
///    ([`skep_arrangement::M5State::draft_base`]) `after` holds and `before`
///    does not — so the row is a `stage`'s (the staging act, B3-S10), which
///    carries no term: the base is M5 state, served by `doc_metadata` and
///    never by the row. A `stage` of a draft the board held no base for
///    records none, and its commit shows the world nothing a cross-owner
///    `version`'s does not; its row stays unnamed, as a `fork`'s does.
/// 4. Links deposited — exactly one: a retraction-typed link is `nullify`'s
///    (no op but `nullify` deposits the shipped `[R]` class), carrying no
///    term; any other one link is the `link` the commit minted, the op
///    unnamed — `make_link`, `emit` and `assert_sup` each deposit one and
///    the world does not tell them apart, so a bare row serves `link` where
///    an `emit`'s or an `assert_sup`'s recorded row carried none (the
///    recorded member is `make_link`'s alone; the journal names the link
///    either way, and lost testimony is never made up for by omission).
///    Exactly two, the second at the next link address and typed
///    `replaces`: a replacing `make_link`'s pair (PUB-5.15 — the class's one
///    writer), the row a `make_link`'s with `link` the record's own. Any
///    other count — an `edit_link`'s successor and claim, nothing at all —
///    answers no term.
///
/// What this cannot name, and says so by `None`: the op of an arrangement
/// write, into a draft or a published document, of a `register_node`, of a
/// `create_new_document`, a `fork`, a cross-owner `version`, a `stage`
/// recording no base or a `create_well_known_document` (one new document,
/// five ops — two new documents, an account's first and its mailbox, where
/// a create or a fork minted that first; the last op creates at a reserved
/// slot, which no witness here reads, so its row stays unnamed with the
/// rest), of a plain `make_link`
/// against an `emit` or `assert_sup`, of an `edit_link`, of a landing; a
/// `delegate` under a node that `register_node` admitted and that no enumeration from the
/// bootstrap and system nodes reaches (that enumeration follows account
/// frontiers, and M3 enumerates no nodes). Every member a witness rules out
/// is absent on the row, as on the recorded one; every member no witness
/// decides stays `null`.
///
/// **Cost.** Beside [`derived_docs`]'s, one walk of the board's principal
/// list at `after` with a frontier read at `before` per account or node, and
/// one pass over M3's registered documents at `after` with a registration
/// probe at `before` and a base read at both per document; the documents minted
/// arrive enumerated, the documents' pass being [`derived_docs`]'s. Paid
/// once per bare boundary — by the walk that reconstructs it, or at the
/// commit whose unwind left it bare — never at serve. Reached through
/// [`derived_journal`] alone, over the links and the documents it enumerated.
fn derived_terms_over(
    before: &World,
    after: &World,
    links: &[Address],
    minted: &Minted,
) -> JournalTerms {
    if let Some((prefix, id)) = seated_principal(before, after) {
        return JournalTerms {
            op: Some("delegate".into()),
            terms: Some(OpTerms::Delegate { new_prefix: prefix.to_string(), new_id: id.0 }),
        };
    }
    if Landing::read(after, links, &minted.members).is_some() {
        return JournalTerms::default();
    }
    if let Some(member) = minted.members.first() {
        return match after.m5().shot_terms(member) {
            Some(t) if before.m5().shot_terms(member).is_none() => JournalTerms {
                op: Some("publish".into()),
                terms: Some(OpTerms::Publish {
                    placed: t.placed.to_string(),
                    base_extent: t.base_extent.as_ref().map(ToString::to_string),
                    base: t.base.as_ref().map(ToString::to_string),
                }),
            },
            _ => JournalTerms { op: Some("version".into()), terms: None },
        };
    }
    if staged_draft(before, after).is_some() {
        return JournalTerms { op: Some("stage".into()), terms: None };
    }
    let typed = |link: &Address, test: &dyn Fn(&skep_links::Endset) -> bool| {
        after.links().readlink(link).is_some_and(|value| test(value.type_slot()))
    };
    match links {
        [link] => {
            let retraction = after.links().reserved_type(ShippedType::Retraction);
            if typed(link, &|ty| ty == retraction) {
                JournalTerms { op: Some("nullify".into()), terms: None }
            } else {
                JournalTerms { op: None, terms: Some(OpTerms::MakeLink { link: link.to_string() }) }
            }
        }
        [record, replaces]
            if is_next_address(record, replaces) && typed(replaces, &is_replaces_class) =>
        {
            JournalTerms {
                op: Some("make_link".into()),
                terms: Some(OpTerms::MakeLink { link: record.to_string() }),
            }
        }
        _ => JournalTerms::default(),
    }
}

/// Returns whether `b` is the address right after `a`.
///
/// That is the same prefix, the last ordinal one more — the adjacency a
/// replacing `make_link`'s pair is read by (PUB-5.15: the `replaces` link
/// sits at the record's next address).
fn is_next_address(a: &Address, b: &Address) -> bool {
    let (a, b) = (components(a), components(b));
    let Some((a_last, a_prefix)) = a.split_last() else { return false };
    let Some((b_last, b_prefix)) = b.split_last() else { return false };
    a_prefix == b_prefix && a_last.clone() + Nat::from(1u32) == *b_last
}

/// Returns an address's components, owned.
fn components(a: &Address) -> Vec<Nat> {
    a.tumbler().iter().cloned().collect()
}

/// Returns the address `next` names with its last ordinal replaced by `k`.
///
/// It is the `k`-th member of the frontier-encoded chain `next` is the next
/// slot of (M3 §1: a chain's realized set is `{c₁..cₘ}`, a gap
/// unrepresentable, so `next = …·(m+1)` names every member below it). `None`
/// where the result is no address, which no chain M3 minted produces.
pub(super) fn chain_member(next: &Address, k: &Nat) -> Option<Address> {
    let mut comps = components(next);
    *comps.last_mut()? = k.clone();
    validate(Tumbler::new(comps).ok()?).ok()
}

/// Returns the ordinal of the chain's next slot, `m + 1` for `m` members.
///
/// It is the frontier's last component, read by M1's own [`ordinal`].
pub(super) fn next_ordinal(next: &Address) -> Nat {
    ordinal(next.tumbler()).clone()
}

/// Returns every member of the chain whose next slot is `next`, ascending.
fn chain_members(next: &Address) -> impl Iterator<Item = Address> + '_ {
    let bound = next_ordinal(next);
    let mut k = Nat::from(1u32);
    std::iter::from_fn(move || {
        if k >= bound {
            return None;
        }
        let member = chain_member(next, &k);
        k += Nat::from(1u32);
        member
    })
}

/// Returns the principal the commit seated, if one.
///
/// It enumerates Π at `after` off M3's public surface — from the bootstrap
/// node (principal 0's own seat) and the system node, every account chain's
/// members by its frontier (`next_account_prefix`, the next delegable prefix
/// under a node or an account, whose ordinal counts the chain), recursively
/// through the sub-account chains — with each parent's frontier compared
/// against `before`'s: the one parent whose frontier moved seated the
/// chain's newest member, whose pair `effective_owner_pair` answers. `None`
/// where no frontier moved under a parent the walk reaches.
fn seated_principal(before: &World, after: &World) -> Option<(Address, PrincipalId)> {
    let (b, a) = (before.m3(), after.m3());
    let mut parents = walk_roots(after);
    let mut i = 0;
    while i < parents.len() {
        let parent = parents[i].clone();
        i += 1;
        let Some(next) = a.next_account_prefix(&parent) else { continue };
        let moved = b.next_account_prefix(&parent).as_ref() != Some(&next);
        let mut newest = None;
        for member in chain_members(&next) {
            if a.is_registered_account(&member) {
                parents.push(member.clone());
            }
            newest = Some(member);
        }
        if moved {
            let seated = newest?;
            let (prefix, id) = a.effective_owner_pair(&seated)?;
            if *prefix == seated {
                return Some((seated, id));
            }
        }
    }
    None
}

/// The documents a commit minted, told apart by whether each is a version.
struct Minted {
    /// The version members, each a document whose trunk is another.
    members: Vec<Address>,
    /// The documents that are no version of another.
    trunks: Vec<Address>,
}

/// Returns the documents the commit minted.
///
/// They are the documents `after` registers and `before` does not. A
/// *member* of a chain, its trunk another document ([`trunk_of`],
/// PUB-2.15), is a version: one for a `publish` or a `version`, several for
/// a landing, none for a trunk's mint (`create_new_document`, `fork`, a
/// cross-owner `version`). Both are read off M3's own enumeration of every
/// registered document, versions included and under every node
/// (`M3State::documents`). Registration is asked of both worlds per entry,
/// as that enumeration's card advises a reader of a checkpoint; an entry the
/// map omits is not answered, never another member in its place.
fn minted_documents(before: &World, after: &World) -> Minted {
    let (b, a) = (before.m3(), after.m3());
    let (trunks, members) = a
        .documents()
        .map(|(doc, _)| doc)
        .filter(|doc| !b.is_registered_document(doc) && a.is_registered_document(doc))
        .cloned()
        .partition(|doc| trunk_of(doc) == *doc);
    Minted { members, trunks }
}

/// Returns the draft the commit staged with its base recorded, if one.
///
/// It is the document `after` registers and `before` does not — a trunk,
/// not a member, the staging act minting a fresh document in the caller's
/// account — whose draft base `after`'s arrangement slice holds and
/// `before`'s does not ([`skep_arrangement::M5State::draft_base`]): the
/// record the staging operation journals beside its snapshot (the staging
/// act, B3-S10), which no other op writes for a document it mints. Read off
/// M3's own enumeration of every registered document, as [`minted_documents`]
/// reads it. A `stage` that recorded no base — an alternative of a draft the
/// board held no base for — answers `None`, as a `fork` does.
fn staged_draft(before: &World, after: &World) -> Option<Address> {
    let (b, a) = (before.m3(), after.m3());
    a.documents()
        .map(|(doc, _)| doc)
        .find(|doc| {
            !b.is_registered_document(doc)
                && a.is_registered_document(doc)
                && trunk_of(doc) == **doc
                && after.m5().draft_base(doc).is_some()
                && before.m5().draft_base(doc).is_none()
        })
        .cloned()
}

/// Returns where the principal walk starts.
///
/// It starts at the bootstrap node (principal 0's own seat, `1`), the
/// system node (`1.1`, PUB-6.65) and the system account (`1.1.0.1`) — the
/// seats genesis writes, which no `delegate` row of the feed names.
fn walk_roots(world: &World) -> Vec<Address> {
    let mut roots: Vec<Address> = Vec::new();
    roots.extend(world.m3().principal_prefix(BOOTSTRAP_PRINCIPAL).cloned());
    roots.push(system_node());
    roots.push(system_account());
    roots
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks that the record's rendering parses back to the address rendered.
    ///
    /// What is not one is refused rather than guessed.
    #[test]
    fn dotted_decimal_round_trips_and_garbage_is_refused() {
        let a = parse_dotted("1.0.2.0.65").expect("a document address");
        assert_eq!(a.to_string(), "1.0.2.0.65");
        assert!(parse_dotted("1.0").is_none(), "a trailing separator is not an address");
        assert!(parse_dotted("").is_none());
        assert!(parse_dotted("1..2").is_none());
        assert!(parse_dotted("1.x").is_none());
        // A prefix admits what an address refuses: containment is a tumbler
        // question.
        assert_eq!(parse_prefix("1.0").expect("a carrier prefix").to_string(), "1.0");
        assert!(parse_prefix("1.").is_none());
    }

    /// Checks that a version minted under a sub-node is named off the journal.
    ///
    /// It is SO-I5 (e)'s case: `register_node` admits `1.9001`, an account is
    /// delegated beneath it, and that account versions its own published
    /// home. The commit deposits no link and seats no principal, so its one
    /// witness is the member it minted — which M3's enumeration of registered
    /// documents reaches under any node, where a walk of account frontiers
    /// from the bootstrap and system nodes never would.
    #[test]
    fn a_version_minted_under_a_sub_node_is_named_off_the_journal() {
        use serde_json::json;
        use skep_febe::{Codec, OperationSurface, Response};
        use skep_kernel::{CheckpointPolicy, Durability, KernelConfig, SaltSource};

        use crate::codec::JsonCodec;

        let engine = skep_engine::Engine::open(KernelConfig {
            durability: Durability::InMemory,
            checkpoint: CheckpointPolicy::Manual,
            salt: SaltSource::Seeded(0),
        })
        .expect("in-memory genesis cannot fail");
        let febe = OperationSurface::new(Box::new(engine.stores()), std::num::NonZeroUsize::MIN);
        let exec = |sid, frame: serde_json::Value| -> String {
            let req = JsonCodec
                .parse(frame.to_string().as_bytes())
                .unwrap_or_else(|e| panic!("{frame}: {:?}", e.detail));
            match febe.execute(sid, req) {
                Response::AckAddr { addr, .. } => addr.tumbler().to_string(),
                other => panic!("{frame}: {}", String::from_utf8_lossy(&JsonCodec.marshal(&other))),
            }
        };
        let boot = febe.bootstrap_session();
        exec(boot, json!({"op": "register_node", "addr": "1.9001"}));
        exec(boot, json!({"op": "delegate", "new_prefix": "1.9001.0.1", "new_id": 900}));
        let sid = febe.open_session(PrincipalId(900));
        let doc = exec(sid, json!({"op": "create_new_document", "account": "1.9001.0.1"}));
        let before = engine.kernel().snapshot();
        let member = exec(sid, json!({"op": "version", "d_src": doc}));
        let after = engine.kernel().snapshot();
        assert!(member.starts_with(&format!("{doc}.")), "the premise: a member of {doc}, {member}");
        assert_eq!(
            derived_journal(before.world(), after.world()).1,
            JournalTerms { op: Some("version".into()), terms: None },
            "a bare row names the version a sub-node's account minted"
        );
    }
}
