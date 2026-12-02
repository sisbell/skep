//! §1/§2/§4 — the content-region discovery family (V-anchored, present-tense,
//! doc-gated, disjunctive over slots) — `findlinks_v`, `count_v`, `window_v`,
//! `count_v_by_home` and RETRIEVEENDSETS — each ASN-0127's two-phase query:
//! [`image_on`], the region resolver that lives in `image`, chained into
//! M7's matcher, home by home. Every result is ASN-0131's selection index
//! `sel = findlinks_V ∩ addressable`, read out five ways — nullified links
//! never surface
//! (Conflicts #8, a deliberate divergence from ASN-0127/0108's
//! `findlinks_V`/`Match`, which no addressability filter narrows). Its touch
//! is M7's overlap with the image's ispan extents, wider than ASN-0127's
//! `matches` on the one shape the crate header states. Beside the five, and
//! NOT a read-out of `sel`, the retracted-links read
//! [`find_links_v_history_on`] walks the same homes over the AUDIT slice —
//! `sel_audit = findlinks_V`, every link ever made whose endsets touch the
//! region, retracted included — its law its own (the link-sets design §7,
//! lane 7), each row carrying the link's commit position and its earliest
//! retraction's.
//!
//! The family's composition is homes-first (PUB-7.18, at every slot): the
//! image's distinct extents are lifted to one query, M7's `homes_touching`
//! names the candidate homes of that query at every v1 slot in address
//! order, the reader is asked of each once ahead of its links, and an
//! admitted home is stabbed once, at every slot together, over the spans
//! that named it at each and at the parts of the stab whose ranges named it
//! — M7's `stab_in_slots`, which answers the home's `(link, slot)` pairs in
//! address order and builds no set per slot, so a home holding no hit on the
//! query costs those parts and nothing else; or, for the count by home, M7's
//! `count_in_slots`, the same probes counted and never lifted. The per-home
//! answers concatenated in home order are the selection index in address
//! order, so nothing is merged, a window resumes in its cursor's home and a
//! count by home stops at the home that fills its budget. The pieces
//! the composition shares with the descriptor family and the delete preview
//! — the slot list, the extents' lift, the probes, the disjunction over
//! slots, the window over homes — are `sets`'.

use std::collections::HashSet;

use skep_address::{Address, Span};
use skep_kernel::{Seq, Snapshot};
use skep_links::{EndView, Endset, LinkState, LinkView, Touch, View};
use skep_namespace::M3State;

use crate::budget::MAX_ANSWER_SPANS;
use crate::home::home_admitted;
use crate::image::image_on;
use crate::sets::{distinct, extents, probes, value_pages, window_pages, V1_SLOTS};
use crate::types::{Cursor, HomeCounts, LinkRow, LinkRows, LinkValuePage, LinkValueRow, QueryError, Window};
use crate::DiscoveryWorld;

/// The candidate homes of `query` at every v1 slot, in address order, each
/// with the spans that named it per slot — M7's walk over the three
/// `(slot, query)` pairs, pair `i` being [`V1_SLOTS`]`[i]`.
fn touching<'l>(l: &'l LinkState, query: &'l Endset) -> impl Iterator<Item = Touch<'l>> + 'l {
    l.homes_touching(V1_SLOTS.map(|slot| (slot, query)))
}

/// One admitted home's share of the selection index, per slot and KEPT
/// SEPARATE — slot `i` of `a` touches iff the pair `(a, i)` is among them —
/// as M7's per-home stab answers it over the spans that named the home at
/// each slot, at the parts that named them, in address order and then slot
/// order. `View::Active` discharges addressability — nullified links never
/// match.
fn touched_by_slot(l: &LinkState, touch: &Touch<'_>) -> Vec<(Address, usize)> {
    l.stab_in_slots(touch, probes(0), View::Active)
}

/// One admitted home's share of the selection index: the disjunction over
/// its slots (ASN-0127's `findlinks` OR, M7 having no slot-collapsed
/// primitive), each link once, in address order.
fn touched(l: &LinkState, touch: &Touch<'_>) -> impl Iterator<Item = Address> {
    distinct(touched_by_slot(l, touch))
}

/// The region family's selection index under a reader, home by home: for
/// each candidate home of the image at any slot, in address order, admitted
/// by `readable` once ahead of its links, that home's touching links. The
/// disjunctive ASN-0127 `findlinks(image(W,d))` ∩ the active view, as the
/// concatenation of per-home answers — address order, ASN-0108's permanent
/// enumeration key, since a home's links are one key range of the store.
fn selection<'a>(
    l: &'a LinkState,
    query: &'a Endset,
    readable: &'a dyn Fn(&Address) -> bool,
) -> impl Iterator<Item = Address> + 'a {
    touching(l, query)
        .filter(move |touch| home_admitted(readable, touch.home()))
        .flat_map(move |touch| touched(l, &touch))
}

/// Links touching `region` (ASN-0127 findlinks over the image, disjunctive
/// across slots `{FROM, TO, TYPE}` — exact by the v1 arity-3 invariant — and
/// touched by M7's overlap with the image's ispan extents, which the crate
/// header states is wider than ASN-0127's `matches` on one shape), in
/// ASCENDING ADDRESS ORDER: ASN-0108's permanent enumeration key, so this
/// enumerates in the order [`window_v_on`] pages by.
/// result = `findlinks_V ∩ addressable` (`View::Active`) — nullified links
/// never surface; diverges from ASN-0127's `findlinks_V` over all of
/// `dom(L)` (Conflicts #8).
///
/// REFUSES what [`image_on`] refuses, in its order — `DocNotRegistered`,
/// `BadRegion`, `ImageTooLarge` — and nothing else: a request none of the
/// three refuses is answered, ∅ included. A registered `d` and a well-formed
/// region (one built through [`crate::content_vspan`] included) get past only
/// the first two; the budgets still judge what the region asks of `d`'s
/// surface, so a caller that has checked both must still handle
/// `ImageTooLarge`.
///
/// The result-set filter (PUB round 2, lane 3.3, §3; PUB-6.13, PUB-7.18):
/// every link whose HOME `readable` refuses is never read — the rule is
/// asked of each candidate home ONCE, ahead of its links, and a refused
/// home's links are left unstabbed — so the answer's cost follows the
/// readable homes' links and the count of candidate homes, never the links
/// of a home the reader may not read. M7's link readers stay principal-free
/// (Conflicts #1); the composition is M8's.
pub fn findlinks_v_on<W: DiscoveryWorld>(
    s: &Snapshot<W>,
    d: &Address,
    region: &[Span],
    readable: &dyn Fn(&Address) -> bool,
) -> Result<Vec<Address>, QueryError> {
    let image = image_on(s, d, region)?; // document gate + region gate + resolve, on THIS snap
    let query = extents(&image);
    Ok(selection(s.world().links(), &query, readable).collect())
}

/// Present-tense census of region-reaching links; the cardinality of
/// `findlinks_V ∩ addressable`. Non-monotone (ASN-0127 D-NONMONO); a `0`
/// asserts that, over the active view, no link the reader may see is
/// presently reachable — not history (D-ZERO) — the region family's zero,
/// distinct from [`crate::count_ftt_on`]'s store-wide CN-ZERO.
///
/// REFUSES what [`image_on`] refuses, in its order: `DocNotRegistered`,
/// `BadRegion`, `ImageTooLarge`. The zero above is therefore a census and
/// never a stand-in for a refusal: an unregistered `d` errs rather than
/// counting 0, which is precisely the distinction a caller collapsing this
/// `Result` to a number would lose.
///
/// The cardinality is the FILTERED one (PUB round 2, lane 3.3, §3;
/// PUB-6.19): of the links homed where the home rule admits, by
/// ENUMERATION — the same per-home answers [`findlinks_v_on`] concatenates
/// under the same `readable`, counted rather than collected, so the two
/// cannot disagree given a predicate that answers each home the same way in
/// both calls (the crate header states the predicate's contract).
pub fn count_v_on<W: DiscoveryWorld>(
    s: &Snapshot<W>,
    d: &Address,
    region: &[Span],
    readable: &dyn Fn(&Address) -> bool,
) -> Result<usize, QueryError> {
    let image = image_on(s, d, region)?;
    let query = extents(&image);
    Ok(selection(s.world().links(), &query, readable).count())
}

/// Windowed enumeration of the region family (ASN-0108, the
/// `Match = findlinks_V` reading); result = `findlinks_V ∩ addressable` —
/// nullified links never surface. `n = 0` is clamped to 1 (the API is total,
/// W9); a window holds at most `max(n, 1)` links, and [`Window`] states what
/// a window and a pass return.
///
/// EVERY `Address` IS A LEGAL CURSOR, and none is checked: resume is a
/// key-cut strictly past `cur`, never a lookup of it, so a cursor naming a
/// link that has since been nullified or has left the region still resumes
/// at the right place (W8), and no continuously-matching link is skipped or
/// duplicated (W4/W5). A caller relaying a cursor from a request owes it no
/// validation — validating would refuse exactly the case the key-cut exists
/// to serve.
///
/// REFUSES what [`image_on`] refuses, in its order: `DocNotRegistered`,
/// `BadRegion`, `ImageTooLarge`. A refusal is never reported as an empty
/// exhausted window.
///
/// LAZY (D5 of the home-index record): the cursor names the home to resume
/// in and the position within it, so the window passes the homes behind the
/// cursor unasked, cuts the cursor's home past it, and walks on home by home
/// until `n` links are in hand — paying for `n` and the homes it passes,
/// never for the population behind them. The result-set filter (PUB round 2,
/// lane 3.3, §3): the home rule is asked of each home it reaches, once,
/// BEFORE the window slice (PUB-6.14), so a refused home's links are skipped
/// unread rather than counted against `n`.
///
/// WHAT A PAGE COSTS. The whole region is resolved first, every page: the
/// window pages the links a region reaches, never the region, so a region
/// that resolves more ispans than [`crate::MAX_IMAGE_ISPANS`] is refused
/// `ImageTooLarge` whatever page is asked. Past that, each home the window
/// reads is asked its page past the cursor and no more (M7's
/// `keys_in_slots_past`): every hit of the home on the region is looked at,
/// a comparison apiece — the index files a home's hits by where they fall,
/// never by address — and the page's alone are held and lifted. So the heap
/// a page asks for is its own links', and does not grow with what its home
/// holds.
pub fn window_v_on<W: DiscoveryWorld>(
    s: &Snapshot<W>,
    d: &Address,
    region: &[Span],
    cur: Cursor,
    n: usize,
    readable: &dyn Fn(&Address) -> bool,
) -> Result<Window, QueryError> {
    let image = image_on(s, d, region)?; // document gate + region gate inside
    let query = extents(&image);
    let l = s.world().links();
    Ok(window_pages(
        touching(l, &query),
        |touch| touch.home(),
        |touch, cursor, n| LinkState::lifted(l.keys_in_slots_past(&touch, probes(0), View::Active, cursor, n)).collect(),
        readable,
        cur,
        n,
    ))
}

/// Windowed enumeration of the region family, answered as the links'
/// values: [`window_v_on`]'s page read out as rows, each the link at its
/// address with its whole value and the position that minted it.
///
/// THE WALK is [`window_v_on`]'s — the image resolved first, the candidate
/// homes of its extents in address order, the home rule asked of each home
/// it reaches once, ahead of that home's links, the homes behind the cursor
/// passed unasked, the cursor's home cut strictly past it — and each key it
/// finds is lifted, read and dated in turn, so a row is what a read of that
/// link by its address answers this reader at this snapshot, and a link
/// homed where the reader may not read is no row at all. The rows are a
/// prefix of the batch [`window_v_on`] answers the same request under the
/// same `readable`; nullified links never surface, as in every read-out of
/// the selection index.
///
/// THE PAGE'S BOUNDS are `sets::value_pages`': at most `n` rows held between
/// 1 and [`crate::MAX_PAGE_ROWS`], a bound on the walk; at most
/// [`MAX_ANSWER_SPANS`] spans over the rows, counted off each stored link
/// before its value is built; and `fits`, the caller's own budget for what
/// the page may weigh, asked of each row as it is built. A page a bound
/// ended is not exhausted and its `next` is its last row
/// ([`LinkValuePage`]). Where `fits` refuses the first row a page would
/// carry, the page comes back with no row and `exhausted` false, and the
/// caller answers its reader a refusal of its own in that page's place.
///
/// REFUSES what [`image_on`] refuses, in its order: `DocNotRegistered`,
/// `BadRegion`, `ImageTooLarge` — the region resolved whole every page, as
/// [`window_v_on`] resolves it — and nothing else.
pub fn window_v_values_on<W: DiscoveryWorld>(
    s: &Snapshot<W>,
    d: &Address,
    region: &[Span],
    cur: Cursor,
    n: usize,
    readable: &dyn Fn(&Address) -> bool,
    fits: &mut dyn FnMut(&LinkValueRow) -> bool,
) -> Result<LinkValuePage, QueryError> {
    let image = image_on(s, d, region)?; // document gate + region gate inside
    let query = extents(&image);
    let w = s.world();
    let l = w.links();
    Ok(value_pages(
        l,
        w.m3(),
        touching(l, &query),
        |touch| touch.home(),
        |touch, cursor, n| l.keys_in_slots_past(&touch, probes(0), View::Active, cursor, n),
        readable,
        cur,
        n,
        fits,
    ))
}

/// The count by home that lifts no link (the link-sets design §7, W10 (a)):
/// per candidate home of the image at any slot, in address order, the
/// number of that home's distinct links touching `region` at some v1 slot
/// — the fifth read-out of the one selection index, counted per home and
/// stopped at a budget. The reader's default view asks it for everyone
/// else's links on the words in view as a NUMBER — the corner's "+⟨n⟩" is
/// the rows' sum, exact where `exhausted`, and the card's per-set counts
/// are the rows — while the applied sets are read by home through the
/// descriptor family and named here in `except`.
///
/// THE WALK is [`findlinks_v_on`]'s: M7's `homes_touching` over the image's
/// extents at the three v1 slots, and per candidate home, in address order,
/// first `except` — a home it names is PASSED, unasked, unstabbed and
/// uncounted, one `contains` per candidate, as a window passes the homes
/// behind its cursor — then the home rule, asked once ahead of the home's
/// links (PUB-6.13, PUB-7.18), and for a home it admits M7's
/// `count_in_slots` over the spans and the parts that named it: the same
/// probes [`count_v_on`]'s per-home stab makes, its hits sorted and held
/// once per link and never lifted. A home holding no hit contributes no
/// row. The walk STOPS at the home whose count brings the sum to `n`,
/// counting that home whole — the sum may pass `n` by one home's share
/// and never by more — and answers `exhausted = false`; a walk that ends
/// under `n` answers every readable, unexcepted home's count and
/// `exhausted = true`. `n = 0` is clamped to 1 (the API is total, W9, as
/// [`window_v_on`]'s is), so a request always counts at least the first
/// home holding a hit.
///
/// THE LAWS, under one `readable` held fixed (the crate header states the
/// predicate's contract): with no budget and nothing excepted the rows'
/// counts sum to [`count_v_on`]'s answer, each row being the number of
/// [`findlinks_v_on`]'s links homed there, since the count per home is the
/// distinct keys of the stab that read enumerates; with `except` naming
/// homes, the sum is that count less the links homed in those homes; and
/// `exhausted = false` implies the sum is at least `max(n, 1)`.
/// `tests/it/window.rs` holds the three.
///
/// REFUSES what [`image_on`] refuses, in its order — `DocNotRegistered`,
/// `BadRegion`, `ImageTooLarge` — and nothing else; `except` is never
/// checked, a home it names that the image never touches costing nothing.
///
/// WHAT IT COSTS, counted against the enumeration it replaces: the
/// directory's steps, one `contains` over `except` and one predicate test
/// per candidate home, and per admitted, unexcepted home its stab and sort
/// — bounded above by the budget's hits plus one home's share and the
/// homes passed, never by the passage's population, so a flooded PUBLIC
/// passage costs a budgeted reader the homes ahead of its budget and not
/// the flood (`tests/it/region_cost.rs` measures it against `count_v`). An
/// excepted or an unreadable home costs a step and nothing of its links
/// (`tests/it/home_rule.rs` holds the heap to it).
pub fn count_v_by_home_on<W: DiscoveryWorld>(
    s: &Snapshot<W>,
    d: &Address,
    region: &[Span],
    n: usize,
    except: &[Address],
    readable: &dyn Fn(&Address) -> bool,
) -> Result<HomeCounts, QueryError> {
    let image = image_on(s, d, region)?; // document gate + region gate inside, on THIS snap
    let query = extents(&image);
    let l = s.world().links();
    let n = n.max(1);
    let mut homes: Vec<(Address, usize)> = Vec::new();
    let mut sum = 0;
    for touch in touching(l, &query) {
        // The applied sets' homes (the design §4): passed ahead of the home
        // rule, so the budget is never spent on a set the page already
        // reads and an excepted home is never stabbed.
        if except.contains(touch.home()) {
            continue;
        }
        if !home_admitted(readable, touch.home()) {
            continue;
        }
        let count = l.count_in_slots(&touch, probes(0), View::Active);
        if count == 0 {
            continue; // the directory named the home at block grain; no hit
        }
        sum += count;
        homes.push((touch.into_home(), count));
        if sum >= n {
            break; // the home that fills the budget is counted whole
        }
    }
    Ok(HomeCounts {
        homes,
        exhausted: sum < n,
    })
}

/// The position of `a`'s EARLIEST retraction: the least `minted_at` over
/// the `[R]` records that retracted it, across every home that did (the
/// owner's ruling B (2), 2026-10-28 — "not retracted before that point" is a
/// fact of the world, whatever home the retraction sits in); `None` where
/// none retracted it, and `None` where every retraction of it predates the
/// position map, which M3 answers nothing for.
///
/// A point lookup per record M7's retractions hint holds, off the root
/// alone (the survey's C3): no home is named, no link of one is read and no
/// predicate is asked, so the one-address home rule stands and PUB-6.47's
/// bound is met by construction — a retraction homed where the reader may
/// not read crosses as its position, and its address never leaves here.
///
/// The one computation of it: the retracted-links read's rows
/// ([`find_links_v_history_on`]) and the state a link read answers by
/// address ([`retracted_at_on`]) both read it here.
fn retracted_at(l: &LinkState, m3: &M3State, a: &Address) -> Option<Seq> {
    l.retractions_of(a).filter_map(|record| m3.minted_at(&record)).min()
}

/// Returns the position of the earliest retraction of the link at `a`.
///
/// `None` where the link is active. It is the link's state as the store
/// holds it, the tombstone, read by the link's address and never a search
/// for links of the retraction type aimed at it. It is `Some` exactly where M7's
/// `is_active` is false of a resident link whose retraction the position
/// map dates: a link typed by an ancestor of the retraction type and aimed
/// at `a` is no retraction and leaves it `None`, and a retraction that was
/// itself retracted leaves its target's answer standing, the tombstone being
/// monotone. The earliest across every home that retracted it, as a row of
/// [`find_links_v_history_on`] carries it; `None` too where every retraction
/// of the link was minted by a build before the position map.
///
/// **The home rule is the caller's, and it is asked first.** This read
/// takes no predicate: it reads a hint by the link's own address and names
/// no home. So a caller answering a reader asks its predicate of `a`'s home
/// before it asks this, and makes no call at all for a link that reader may
/// not read; served past that test the position would say that an address
/// holds a retracted link (PUB-6.6). The position crosses whatever home the
/// retraction sits in; the retraction record's address, its home and its
/// bytes never do (PUB-6.47).
pub fn retracted_at_on<W: DiscoveryWorld>(s: &Snapshot<W>, a: &Address) -> Option<Seq> {
    retracted_at(s.world().links(), s.world().m3(), a)
}

/// The retracted-links read's row for `a`: its own commit position, and its
/// earliest retraction's — two point lookups of M3's position map per row
/// and the hint's lookup between them.
fn history_row(l: &LinkState, m3: &M3State, a: Address) -> LinkRow {
    let at = m3.minted_at(&a);
    let retracted_at = retracted_at(l, m3, &a);
    LinkRow {
        a,
        at,
        retracted_at,
    }
}

/// THE RETRACTED-LINKS READ (the link-sets design §7, lane 7; the owner's
/// rulings B (1)–(5), 2026-10-28): every link ever made whose endsets touch
/// `region`, active or RETRACTED, windowed over homes as [`window_v_on`] is,
/// each row the link with the position of the commit that minted it and,
/// where it is retracted, the position of its earliest retraction. The "as
/// published" switch at a version reads it once over the version's whole
/// extent and keeps, by position alone, the links that stood on its words
/// while it stood — a link retracted after the version's tenure ended
/// shows, one retracted before it is off — so the switch's retracted half
/// is one live read and never a whole-world replay (`/op-at` stays the
/// forensic replay, never the switch).
///
/// THE VIEW is the AUDIT one, and the law is this read's OWN (the survey's
/// C1): `sel_audit = findlinks_V` over the audit slice — the walk is the
/// family's `touching` over the image's extents at the three v1 slots, the
/// reader asked of each candidate home once ahead of its links, and an
/// admitted home stabbed by M7's `stab_in_slots` under `View::Audit`, so a
/// nullified link is a row here where every other region read drops it.
/// Nothing of the five active read-outs moves: their `sel` and their pinned
/// answers stand, and the active rows of THIS answer — those with no
/// `retracted_at` — are exactly [`findlinks_v_on`]'s under the same
/// `readable` (`tests/it/region.rs` holds it), the retracted rows being the
/// links a `find_links_v` at an earlier position answered and the head's
/// does not (`skepd`'s history suite cross-checks it against `/op-at`).
///
/// THE ROWS carry positions only (B (3)): `at = minted_at(a)`, `None` for a
/// link a build before the position map minted; `retracted_at` the least
/// `minted_at` over `a`'s retraction records across every home (B (2)),
/// `None` where `a` is active and `None` where every retraction predates the
/// map. A retraction's POSITION is served whatever its home — the position
/// is class-invariant, as the change feed's straddle already shows it (B
/// (4)) — and its ADDRESS never: the hint is read off the root, no home is
/// named and none is asked, so the one-address home rule stands and the
/// answer names no record the reader may not read (PUB-6.47). The LINK's
/// home gates the row, as every result is filtered (PUB-6.13, PUB-7.18): a
/// link homed where the reader may not read is neither a row nor paid for,
/// retracted or not.
///
/// THE WINDOW is [`window_v_on`]'s: `cur` a link address, `n` clamped to 1
/// (W9), the homes behind the cursor passed unasked, the cursor's home cut
/// strictly past it, the walk stopping at the home that fills `n`, and
/// [`LinkRows`] stating what a window and a pass return. A retracted link is
/// a ROW of the pass, never skipped, so a cursor naming one resumes at the
/// next row; and since a version's whole extent is the switch's region, the
/// read is windowed from its first cut (the survey's C6).
///
/// REFUSES what [`image_on`] refuses, in its order — `DocNotRegistered`,
/// `BadRegion`, `ImageTooLarge` — and nothing else.
///
/// WHAT IT COSTS: the region family's — the directory's steps and a
/// predicate test per candidate home, and per admitted home one
/// `stab_in_slots` over the spans and the parts that named it — the AUDIT
/// hits in place of the active ones, a population that only grows, since a
/// retraction removes nothing from it, each looked at and the page's alone
/// held and lifted (M7's `keys_in_slots_past`), so a page's heap is its own
/// rows' whatever its home holds; plus, per row answered, the hint's
/// lookup and two `minted_at` lookups, each `O(log n)`. The window bounds it
/// by `n` rows and the homes it passes, never by the audit population: an
/// unreadable home costs a step and nothing of its links
/// (`tests/it/home_rule.rs` holds the heap to it), and the whole passage is
/// paid only by a pass that drains it (`tests/it/region_cost.rs` measures a
/// window against `findlinks_v` over a retracted population).
pub fn find_links_v_history_on<W: DiscoveryWorld>(
    s: &Snapshot<W>,
    d: &Address,
    region: &[Span],
    cur: Cursor,
    n: usize,
    readable: &dyn Fn(&Address) -> bool,
) -> Result<LinkRows, QueryError> {
    let image = image_on(s, d, region)?; // document gate + region gate inside, on THIS snap
    let query = extents(&image);
    let w = s.world();
    let (l, m3) = (w.links(), w.m3());
    let Window {
        batch,
        next,
        exhausted,
    } = window_pages(
        touching(l, &query),
        |touch| touch.home(),
        |touch, cursor, n| LinkState::lifted(l.keys_in_slots_past(&touch, probes(0), View::Audit, cursor, n)).collect(),
        readable,
        cur,
        n,
    );
    let links = batch.into_iter().map(|a| history_row(l, m3, a)).collect();
    Ok(LinkRows {
        links,
        next,
        exhausted,
    })
}

/// RETRIEVEENDSETS (ASN-0131): the `(slot, endset)` pairs touching `region`,
/// WITHHOLDING link identity (RE-UNIT) — value-identical endsets from
/// distinct links collapse to one pair. Endsets are surfaced WHOLE — the full
/// stored value from `readlink`, never clipped (RE-CLIP/RE-WHOLE, preserving
/// RE-UDIST) — and content-identity (I-address; V-rendering is a lossy layer
/// above). Slot attribution is read off M7's per-slot, per-home stab —
/// `(i, eᵢ)` surfaces iff `(a, i)` is among `stab_in_slots`' pairs for
/// `a`'s home over the query — so M7's overlap verdict (ProperOverlap |
/// Containment | Equal, never Adjacent) is the ONLY touch test and
/// cross-subspace disjointness (RE-NCD) is discharged by M7. Output order is
/// pinned — ascending slot, then the endsets' span sequences compared
/// lexicographically, each span by its `(start, width)` in tumbler order
/// (`Span` has no order of its own) — and so deterministic at a snapshot.
///
/// Refuses past [`MAX_ANSWER_SPANS`] with `EndsetsTooLarge`, accumulated over
/// the spans of the pairs actually KEPT — what the answer carries is what the
/// budget prices, so the identity-withholding collapse counts once, as it
/// ships once — and checked AS THE ANSWER IS PRODUCED, so an over-budget
/// request stops accumulating and never reaches the sort. A refusal, never a
/// truncation: a short answer would silently withhold endsets that touch the
/// region, which is the one thing RE-UNIT does not license.
///
/// REFUSES, IN THIS ORDER: [`image_on`]'s three — `DocNotRegistered`,
/// `BadRegion`, `ImageTooLarge` — and then this read's own
/// `EndsetsTooLarge`, which comes last because it is priced on what the
/// store hands back and so cannot be known until the image is in hand.
///
/// The result-set filter (PUB round 2, lane 3.3, §3; PUB-6.15): filtered at
/// link HOME, UNFILTERED at origin — a link whose home the reader may not
/// read contributes no pair, but a surviving link's endset is surfaced WHOLE,
/// its spans never masked by their origin. So the home rule is asked of each
/// candidate HOME, once, before any of its links' slots are read.
pub fn retrieve_endsets_on<W: DiscoveryWorld>(
    s: &Snapshot<W>,
    d: &Address,
    region: &[Span],
    readable: &dyn Fn(&Address) -> bool,
) -> Result<Vec<(usize, Endset)>, QueryError> {
    let w = s.world();
    let image = image_on(s, d, region)?; // document gate + region gate inside, on THIS snap
    let query = extents(&image);
    let l = w.links();
    // Dedup by structural Eq, keyed on views of the store's own ends — a
    // view is equal and hashed by the spans it stands for — and a pair is
    // built once, when it ships.
    let mut kept: HashSet<(usize, EndView<'_>)> = HashSet::new();
    let mut spans_kept: usize = 0;
    for touch in touching(l, &query) {
        // The home rule (PUB-6.13), at the candidate home: a home whose links
        // the reader may not read contributes no pair, and is never read. An
        // admitted home's surviving endsets are unfiltered at origin
        // (PUB-6.15).
        if !home_admitted(readable, touch.home()) {
            continue;
        }
        // KEPT SEPARATE — slot i of a touches iff (a, i) is a pair; a link's
        // pairs are adjacent, so it is read once.
        let by_slot = touched_by_slot(l, &touch);
        let mut read: Option<(&Address, LinkView<'_>)> = None;
        for (a, i) in &by_slot {
            let link = match read {
                Some((at, link)) if at == a => link,
                _ => {
                    let link = l.readlink(a).expect("stab keys are resident links");
                    read = Some((a, link));
                    link
                }
            };
            let e = link
                .slot(*i)
                .expect("a link in slot i's stab pairs has slot i: M7's per-slot overlap is false for an absent slot");
            if kept.insert((*i, e)) {
                // WHOLE endset, no clip
                spans_kept += e.len();
                if spans_kept > MAX_ANSWER_SPANS {
                    return Err(QueryError::EndsetsTooLarge);
                }
            }
        }
    }
    let mut pairs: Vec<(usize, EndView<'_>)> = kept.into_iter().collect();
    // Unstable is exact here: the pairs are distinct, and the comparator is
    // equal only on equal pairs — slot, then each span by its start and then
    // its width, a span view's own order and the whole of a span's
    // equality — so no two elements tie. A stored span is compared where it
    // stands, and no tumbler is built for the sort.
    pairs.sort_unstable_by(|(i, e), (j, f)| i.cmp(j).then_with(|| e.spans().cmp(f.spans())));
    Ok(pairs.into_iter().map(|(i, e)| (i, e.to_endset())).collect())
}
