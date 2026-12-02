//! # skep-discovery — M8: Link Query & Discovery
//!
//! The **read-only query/presentation layer over the link subsystem**: given
//! a content region it answers *which links touch here*; given a four-set
//! descriptor it answers *which links match*; and it counts — by home too,
//! to a budget, lifting no link — paginates, projects, retrieves endsets,
//! answers a region's links retracted since with their positions and one
//! link's earliest retraction by its address, previews
//! delete-orphaning, and traces supersession lineage — all by
//! composing M7's homes-first spanfilade reads, home-range and typed reads
//! (`homes_touching`/`stab_in_slots`/`count_in_slots`/
//! `match_links_in`, `homes_under`/`homed_in`/`homes`, `stab_typed_in`, and
//! the three that answer a page's keys past a cursor,
//! `keys_in_slots_past`/`match_keys_in_past`/`homed_keys_in_past`), M5's
//! arrangement, and M3's registry over ONE M2 snapshot per operation. One
//! thing well: **turn upstream
//! link/arrangement/registry state into the answers readers ask, owning no
//! authoritative state and no index** — every answer is recomputed from
//! upstream on each call, so present-tense correctness (ASN-0108 W7) is free
//! and "recovery" is trivial (M8 persists nothing).
//!
//! Two query families, deliberately distinct (ASN-0121 is explicit that
//! neither restricts the other; Conflicts #2): the **region family**
//! (V-anchored, present-tense, doc-gated, disjunctive over slots — ASN-0127/
//! 0131) and the **descriptor family** (address-keyed, conjunctive,
//! link-store-local, monotone absent retraction — ASN-0121/0132). Both are
//! **addressable-filtered**: every present-state primitive is queried with
//! `View::Active`, so a result is the selection index ASN-0131 writes
//! `sel = findlinks ∩ addressable` and a nullified link never surfaces
//! (Conflicts #8 — a deliberate divergence from ASN-0127/0108's
//! foundations, which no addressability filter narrows). `delete_orphans`
//! and [`addressably_discoverable_from_on`] narrow the same way, the latter
//! diverging from ASN-0117/0098 by conjoining `is_active` onto LP12
//! discoverability.
//!
//! Three reads depart from that, and a caller building a live-links view
//! needs the first two:
//!
//! * [`project_on`] is NOT ADDRESSABLE-FILTERED — coverage reaches it
//!   through M7's `followlink`, which takes no `View` and reports what is
//!   recorded, so a retracted link still projects the V-positions it covers.
//!   In that it is ASN-0098's `project`, which knows nothing of retraction;
//!   it is narrower in what it reads, the content subspace alone, so an empty
//!   projection is not LP12's "unreachable" either. The question it looks
//!   like it answers — does a live link reach `d`? — is
//!   [`addressably_discoverable_from_on`]'s, which reads both subspaces.
//! * the lineage pair ([`in_claims_on`]/[`out_claims_on`]) takes a `View`,
//!   so the caller chooses: `Active` yields the operative graph, `Audit` the
//!   full history including nullified claims, each disclosing its own
//!   activity in [`SupClaim::active`]. Under EVERY view a claim's `old`/`new`
//!   are the addresses it NAMES, read out as recorded — the view filters
//!   claims, never their endpoints, so a live claim can name a nullified
//!   link.
//! * the retracted-links read ([`find_links_v_history_on`]) reads the AUDIT
//!   view by design (the link-sets design §7, lane 7): every link ever made
//!   whose endsets touch the region, retracted included, each row with the
//!   link's commit position and its earliest retraction's. Its law is its
//!   own — `sel_audit = findlinks_V` over the audit slice, walked home by
//!   home as the region family walks `sel` — and no read of `sel` moves for
//!   it: the active rows of its answer are [`findlinks_v_on`]'s. It is the
//!   one read beside `read_link` that answers a retracted link at all, and
//!   the one that finds it from the words it stood on.
//!
//! ONE SHAPE IS TOUCHED MORE WIDELY THAN THE CORPUS TOUCHES IT — a gap, not
//! a decision. The region family, the delete preview and
//! [`addressably_discoverable_from_on`] decide that a link reaches arranged
//! content by M7's stab overlap with each ispan's I-extent (restated, for
//! discoverability, over each span's bounds). ASN-0127's image and ASN-0098's
//! `ran(M(d))` are SETS of arranged addresses, and a slot meets one only by
//! CONTAINING one of those addresses (F-IMG, F-MATCH; ASN-0098's `project`,
//! on which LP12 is defined, answers the V-positions whose arranged address
//! the coverage contains). An ispan's I-extent also covers every address that
//! EXTENDS one the ispan arranges, so a slot whose coverage meets the extents
//! only strictly BENEATH arranged addresses — a name no mint produces, which
//! M7's `Addrs` form deposits verbatim — is found, counted, paged, shipped as
//! an endset, called reachable and reported orphaned here, while the corpus
//! finds it nowhere and [`project_on`], which asks M5's membership, places it
//! at no position. On every other slot — one containing an arranged address,
//! or one meeting no extent — the two relations agree. M8 touches through
//! M7's published overlap, and M7's matcher has no membership form;
//! `tests/it/pointwise.rs` pins the shape, so a change to either relation is
//! a change that test is told about.
//!
//! Windowing (ASN-0108) is a stateless key-cut over M7's native
//! `OrdSet<Address>`, home by home — address order IS the permanent
//! enumeration key (Conflicts #3), and a link's address leads with its home,
//! so the cursor names the home to resume in, survives orphaning, and M8
//! pages with no index of its own.
//!
//! Every arrangement read here but two is of `d`'s READING SURFACE — M5's
//! `reading_surface`, the one place HEAD-FLOAT is decided (PUB-2.49,
//! PUB-2.50, PUB-2.53), which states what each kind of address answers
//! from. The region family floats through [`image_on`], and the pointwise
//! pair each through its own read of the ispans, so all of them read one
//! arrangement for `d`. The two that do not float read `d`'s own
//! arrangement. [`image_page_on`] does so where its caller asks, by design:
//! at a bare published `d` that has a member it then answers the arrangement
//! `d` held before its first version, which a draft begun before version 1
//! was copied from (PUB-2.66); unasked it floats as `image_on` does, and a
//! continuation of it reads the arrangement its first page was answered
//! from, never the one `d`'s readers float to by then.
//! [`delete_orphans_on`] previews DELETE, which edits `d`'s own arrangement
//! and refuses every published target, so on every `d` DELETE admits, `d` IS
//! its reading surface. On a published `d` DELETE refuses and the preview
//! still answers — a gap, stated on the preview, and not a decision — and on
//! a BARE published `d` that has a member, `d` and its reading surface part
//! as well: the preview reads `d`'s own arrangement, every floating reader of
//! `d` its trunk head. A version member is its own reading surface, and so is
//! a published document with no member yet.
//!
//! ## The home rule
//!
//! A second narrowing, by READER where the first is by view: THE HOME RULE
//! (PUB round 2, lane 3.3; PUB-6.13) — a link enters an answer only if the
//! reader may read its HOME, whether it would be returned, be counted,
//! contribute its endsets or be found present when an argument names it.
//! What a returned item CARRIES is not narrowed: a claim's `old`/`new` and an
//! endset's spans come back whole, unfiltered at origin (PUB-6.13,
//! PUB-6.14), so an answer can name a link homed where its reader may not
//! read. M8 takes the reader as the caller's DOCUMENT predicate, `readable`,
//! and never sees a principal, a grant or the read predicate's clauses. It
//! composes that predicate with the home projection in ONE crate-internal
//! element, `home_readable`, because asked of a link instead of its home the
//! predicate answers true and the rule admits every link.
//!
//! It is orthogonal to `View::Active`, and to the descriptor's own `home`
//! slot, which is a COVERAGE constraint (CN-STAB) and not an authorization
//! — and to the count by home's `except` list, which passes the homes the
//! page already reads and never admits one. It is applied in the two shapes
//! PUB names, by the fourteen reads that take the predicate as their last
//! argument:
//!
//! * the RESULT-SET FILTER (PUB-6.13), on the twelve RESULT-SET reads —
//!   `findlinks`, `count` and `window` in both families, the region
//!   family's [`count_v_by_home_on`], [`find_links_v_history_on`],
//!   [`retrieve_endsets_on`], [`delete_orphans_on`] and the lineage pair —
//!   which admit no link the rule refuses, and count and page the
//!   survivors: all twelve ask it of each candidate home once, ahead of that
//!   home's links (PUB-7.18). The retracted-links read filters at the LINK's
//!   home alone: a retraction's position crosses to a reader who may not
//!   read the retraction's home, read off a hint by the link's address and
//!   never by naming the home, and the retraction's address never does
//!   (PUB-6.47);
//! * the ABSENCE RULE (PUB-6.6), on the POINTWISE pair's `a` ARGUMENT, since
//!   neither answer names a link: an `a` the rule refuses is ABSENT, which
//!   both [`project_on`] and [`addressably_discoverable_from_on`] answer
//!   `Err(NotALink)` — exactly what an address naming no link gets — after
//!   the document gate, and ahead of the resident-link read, so that under
//!   one unreadable document a refused link and an address naming nothing
//!   answer alike.
//!
//! One read takes no predicate, and the rule is its caller's:
//! [`retracted_at_on`] answers a link's earliest retraction off a hint by
//! the link's own address, naming no home, so its caller asks the rule of
//! that link's home first and makes no call for a link it refuses — the
//! absence rule, applied where the link itself is read. A link read by
//! address does so (`read_link`, whose entry for a link its reader may not
//! read is an absent address's in every member).
//!
//! Neither is the PER-ISPAN MASK (PUB-6.41, M6's `retrieve_v_masked`), which
//! withholds in place; nothing here applies it. [`image_on`] and
//! [`image_page_on`] alone take no predicate: their answers name ispans and
//! no link. The division of labour: a
//! NAMED document's own readability is the caller's consult, before
//! dispatch; the homes of the links an answer is built from — each link whose
//! contribution it carries, an address, a count or an endset alike
//! (PUB-6.14) — and of the pointwise pair's `a`, are M8's; and the lineage
//! pair's KEY is neither: `y`/`x` is a filter VALUE, never consulted
//! (PUB-6.12), so a key homed where the reader may not read is answered with
//! every claim naming it that the rule admits.
//!
//! THE PREDICATE'S CONTRACT. M8 asks `readable` only about DOCUMENT
//! addresses: each CANDIDATE HOME a result-set read's enumeration names —
//! a home the link store's directory says could hold a link meeting the
//! query at some slot, a home the descriptor's `home` slot covers that
//! holds links, a home of the whole store under the unit descriptor — asked
//! ONCE per distinct home for the read's life (PUB-7.15's memo, PUB-7.18),
//! AHEAD of that home's links and of every slot test, so an unreadable
//! home's links are never read at all and a read's timing counts the homes
//! the reader may not read and nothing finer; and the home of the pointwise
//! pair's `a`, asked before anything has established that `a` is a link. A
//! window asks no further than it walks: of the homes from its cursor's own
//! home to the one that fills its `n`, and of none behind the cursor. It
//! never asks to judge a named `d`. A candidate home may hold no link the
//! query meets — the directory answers at block grain — and is asked all
//! the same. In return, `readable` must answer each document the
//! same way for as long as a law here compares its answers: every identity
//! stated "under the same `readable`" — `count = |findlinks|`, a window
//! that drains `findlinks` — holds exactly that far. M8 cannot check it,
//! since a `Fn` may read state that moves, so it is written here, where the
//! laws that rest on it are. A predicate closed over one committed state
//! meets it; which state is the caller's to choose — M10 closes it over the
//! read's own snapshot, or over the head's for a historical read (PUB-6.48).
//!
//! THE FAMILIES' LAWS UNDER A READER. ASN-0121/0127/0132 state their laws of
//! the unfiltered answer, which is what the total predicate reads; a
//! filtered answer keeps each law only relative to its reader. A descriptor
//! `0` (CN-ZERO) says that no addressable link homed where the reader may
//! read satisfies `q`, and a region `0` (D-ZERO) that no such link reaches
//! the region — neither says that no link does. FL-MON and CN-MONO hold
//! across two states only under ONE predicate held fixed across them. A
//! predicate rebuilt per state, as M10's is, narrows whenever its reader's
//! readable set does, and a principal's set shrinks when a later grant
//! revokes the one that opened a home — so a found link can leave a filtered
//! answer with nothing nullified.
//!
//! A HARNESS caller — one answering for no reader class, as the engine's
//! cross-store lifecycle test and this crate's suite do — passes the TOTAL
//! predicate, admitting every home, and writes it where it reads. Naming no
//! reader class is not reading as the guest: a request that carries no
//! principal reads at the GUEST class (PUB-1.31 with no principal —
//! published documents alone) and passes that class's predicate, as M10 does
//! for every unbound session. The total predicate is never a request's.
//!
//! ## Budgets
//!
//! Each a REFUSAL rather than a truncation where a read's answer names a
//! link and is not a page — a short answer silently drops links, and no
//! caller can tell one from a true answer. [`MAX_FOUND_LINKS`] is the most
//! links the whole find answers ([`findlinks_ftt_on`]): judged before the
//! answer is built, off the keys the read counts, and refused past it
//! ([`TooManyLinks`]), its reader paging the same answer instead. A page of
//! links' values ([`window_ftt_values_on`], [`window_v_values_on`]) is the
//! one answer naming links that a bound cuts short, and it says so on
//! itself: at most [`MAX_PAGE_ROWS`] rows, a bound on the walk; at most
//! [`MAX_ANSWER_SPANS`] spans over them; and its caller's own budget for
//! what the page weighs — each ending the page before the row that would
//! pass it, with `exhausted` false and the cursor on the last row carried.
//! [`MAX_IMAGE_ISPANS`] is one constant held at the
//! reads of a document's ispans, each over the ispan count its own work
//! multiplies; the constant states the counts and what each does past it.
//! The region family is refused. Three reads it cuts short, each answering
//! under a page of its own that says, on itself, that it is a page and
//! where the rest begins ([`GoOn`]), and none of them names a link:
//! [`image_page_on`], [`project_on`] and
//! [`addressably_discoverable_from_on`]. Its SQUARE holds the one join an
//! ispan count alone does not price — the touch test of a link's whole
//! coverage behind [`addressably_discoverable_from_on`], whose page is the
//! ispans that keep the product inside it. [`MAX_ANSWER_SPANS`] bounds what
//! an answer built of spans carries: a RETRIEVEENDSETS pair set, and the
//! V-spans [`project_on`] makes M5 build a page, whose count is that page's
//! join product — the quantities here the store supplies rather than the
//! request.
//!
//! [`delete_orphans_on`] refuses under a word of its own,
//! [`OrphanError::ImageTooLarge`]: its other verdicts are drawn from M5's
//! `DeleteError`, and DELETE, which holds no ispan live, has no word for a
//! budget. Its number is not M8's: the preview holds `d`'s ispans in one
//! request and has no page, so it is held to M5's `MAX_PLACED_ISPANS`, the
//! store's number for the ispans one request commands.
//!
//! What no number here reaches: `|links|`, `#ispans(d)` and any one link's
//! endset size are the WORLD's, so they stay with request rate and
//! concurrency — M10's, as the request lifecycle's owner. These bound what a
//! request multiplies those quantities by, never the quantities.
//!
//! ## Cost
//!
//! What each read walks: M7's link store, counted in M7's primitives — M7's
//! `homes_touching` names the candidate homes of a query at a slot off its
//! coverage index's directory of homes, one step per directory entry a
//! query's blocks and nodes hold and one lift per candidate home, lazily
//! and in address order, and off the typed slices for a type query, one
//! seek per home a related class holds; `stab_in` stabs one home at one
//! slot, `O(log n)` per probe plus that home's hits, over the spans that
//! named it, and `stab_in_slots` stabs one home at several slots together —
//! no lookup of the home, each named `(slot, span)` probed at the parts of
//! the stab whose directory ranges named the home, one sort of the hits and
//! one lift per link, and no set built per slot, so a home holding no hit
//! costs the parts that named it alone; `match_links_in` is one home's
//! `stab_in` on the driving constraint and a
//! test of every survivor against the rest; `fewest_homes` picks the driver
//! by stepping the constraints' candidate homes in lockstep until one runs
//! out; `homes_under` and `homes` seek the store's key order once per home
//! they find, and `homed_in` reads one home's links as one key range;
//! `stab_typed_in` is one home's `stab_in` cut to one typed slice, a
//! membership test per hit before any is lifted — and M5's arrangement,
//! where a read walks one document's ispans or joins against them. Every
//! result-set read here enumerates candidate homes before it reads a link,
//! asks the reader's predicate once per distinct home, and reads the
//! admitted homes' links alone, so a read pays for its candidate homes and
//! the readable homes' links, never for the links of a home the reader may
//! not read; the count of unreadable candidate homes is its residual.
//! A caller that admission-controls these reads — the daemon's class-scan
//! bound does, deciding by a four-set's shape and by the document a region
//! read names — prices every one of them from this list, those that walk no
//! link store included, so a change to what any line says of either store is
//! a change to this interface. That bound's card links this section by its
//! heading (`skep_discovery#cost`), an anchor no build checks, so the heading
//! is part of the interface as well. `tests/it/tidy.rs` holds the heading, and holds
//! this list to naming every read the crate publishes. Of what a line says a
//! read walks, a test holds only what the heap shows and what the preview
//! counts of itself: that the touch test builds nothing per pair, that
//! `image_on`'s ispan budget and the preview's refusal of a `d` whose own
//! ispans are past its budget each refuse before the work they exist to
//! refuse, that a page of either pointwise read reads no ispan past the one
//! that ends it, that the preview hands M7's index the removed stretch's
//! ispans and no kept one, and that a region read, a descriptor, a window
//! and the lineage pair pay nothing for the links of an unreadable home, the
//! window nothing past the homes it passes. The rest, no test can check.
//!
//! * [`image_on`] — no link-store read; per region span, one M5
//!   `iter_resolve` pulled lazily — a descent of the reading surface's
//!   ispan-list to the span, a node a level of its tree, and then the ispans the
//!   span yields — whose ispans are counted as they arrive and held to
//!   `MAX_IMAGE_ISPANS`, the one past that refused before the next is built.
//! * [`image_page_on`] — [`image_on`]'s reads, over the
//!   arrangement it reads — `d`'s reading surface, `d`'s own, or the one a
//!   continuation names: per region span, one lazy `iter_resolve` of its
//!   ispan-list, the pull stopped at the ispan past
//!   `MAX_IMAGE_ISPANS`, which ends the page, and for a short page one lookup
//!   of M5's `arranged_at`. A continuation adds one M3 registration lookup
//!   and at most two publication reads, and one `arranged_at` lookup where
//!   the arrangement takes in-place edits. A page deep in a fragmented
//!   document is reached by a descent, so a whole image read in pages reads
//!   each ispan once and a path of the ispan-list's tree a page.
//! * the region family ([`findlinks_v_on`], [`count_v_on`], [`window_v_on`],
//!   [`window_v_values_on`], [`retrieve_endsets_on`]) — one `homes_touching`
//!   over the image's
//!   extents at the three v1 slots, then, per candidate home, one test of
//!   the reader's predicate and, for each home it admits, one
//!   `stab_in_slots` over the spans and the parts that named it at each of
//!   the three slots; none when the image is empty. The window walks the
//!   homes from its cursor's own home to the one that fills its `n`, no
//!   further, and reads each by `keys_in_slots_past` in place of the stab:
//!   the same probes, every hit looked at, the page's keys alone held and
//!   lifted. [`window_v_values_on`] is that window with, a row, one
//!   `readlink` and one `minted_at` and the row's value built, its `n` held
//!   to [`MAX_PAGE_ROWS`] before the walk. [`retrieve_endsets_on`] adds one
//!   `readlink` per link of an admitted home.
//! * the count by home ([`count_v_by_home_on`]) — the same `homes_touching`
//!   over the image's extents at the three v1 slots, then, per candidate
//!   home, one `contains` over the request's `except` list and, for a home
//!   it does not name, one test of the reader's predicate and, for each
//!   home it admits, one `count_in_slots` over the spans and the parts that
//!   named it at each of the three slots — the stab's probes and its sort,
//!   no lift and no set of addresses — the walk stopping at the home whose
//!   count brings the sum to its `n`, no further. So it is bounded above by
//!   `n` hits plus one home's share and the homes passed — the directory's
//!   steps and a test apiece for the candidate homes ahead of that home,
//!   whatever the passage holds past it — where [`count_v_on`] pays for
//!   every readable hit of the passage; none when the image is empty.
//! * the retracted-links read ([`find_links_v_history_on`]) — the region
//!   family's walk over the AUDIT slice: one `homes_touching` over the
//!   image's extents at the three v1 slots, then, per candidate home, one
//!   test of the reader's predicate and, for each home it admits, one
//!   `stab_in_slots` under the audit view over the spans and the parts
//!   that named it — the home's audit hits, a population that only grows,
//!   since a retraction removes nothing from it, read as
//!   `keys_in_slots_past` reads them, the page's keys alone held — the
//!   window walking the
//!   homes from its cursor's own home to the one that fills its `n`, no
//!   further; and per row answered, one lookup of M7's retractions hint by
//!   the link's address and two `minted_at` lookups of M3's position map,
//!   the link's and the least over its retraction records, no home named
//!   and none asked for them. So a window is bounded by `n` rows and the
//!   homes it passes, never by the audit population, and an unreadable
//!   home costs a step and nothing of its links; none when the image is
//!   empty.
//! * the link's retraction by its address ([`retracted_at_on`]) — one
//!   lookup of M7's retractions hint by the link's address and one
//!   `minted_at` lookup of M3's position map per retraction record it
//!   holds, the least kept: the lookup a row of the retracted-links read
//!   makes, by itself. No home is named, no link is read and no index is
//!   walked, so it costs the link's own retractions — one for nearly every
//!   retracted link, one a home that retracted it — and nothing for an
//!   active one.
//! * the descriptor family ([`findlinks_ftt_on`], [`count_ftt_on`],
//!   [`window_ftt_on`], [`window_ftt_values_on`]) — with the home slot constrained: one `homes_under`,
//!   a seek per home holding links under the slot's spans, then one test of
//!   the reader's predicate per such home and, for each home it admits, one
//!   `homed_in` — that home's own key range — where no link slot is
//!   constrained beside the home, and where one is, `fewest_homes` over the
//!   constraints once and then one `match_links_in` per admitted home — the
//!   stab within the home on the constraint with the fewest candidate homes,
//!   over the whole of its spans, each survivor tested against the rest —
//!   so a home slot naming a document or a member reads that home's links
//!   alone, its hits on the slot where one is constrained, and one naming an
//!   account or the node reads every home's under it, one range or one stab
//!   apiece, never the links of a home it does not name. With the home slot
//!   `any` and a link slot constrained: `fewest_homes` over the constraints,
//!   then one `homes_touching` on the one with the fewest candidate homes,
//!   and per candidate one predicate test and, admitted, one
//!   `match_links_in`. With nothing constrained: `homes`, a seek per home
//!   the store holds, one test apiece and the admitted homes' chains — the
//!   class scans, grouped by home. The window walks the homes from its
//!   cursor's own home to the one that fills its `n`, each read by its page
//!   of keys past the cursor (`homed_keys_in_past`, `match_keys_in_past`);
//!   [`window_ftt_values_on`] is that window with, a row, one `readlink`
//!   and one `minted_at` and the row's value built, its `n` held to
//!   [`MAX_PAGE_ROWS`] before the walk. The whole find reads every admitted
//!   home's links by the same keys, no further than the key past
//!   [`MAX_FOUND_LINKS`], counts them, and lifts them once the count
//!   stands inside the bound — a find refused lifts none. None when the
//!   descriptor is unsatisfiable.
//! * [`delete_orphans_on`], and [`delete_orphans_counted_on`], the same
//!   read with its work counted beside the report — the resolution of `d`'s
//!   content, the deleted range's ispans and the retained ones, each built,
//!   and `d`'s link ispans built beside them; one sort of the retained ispans
//!   and one pass that merges them into a union; one `homes_touching` over
//!   the DELETED ispans at the three v1 slots, and no probe for a retained
//!   one; then, per home the deleted side names, one test of the reader's
//!   predicate and, admitted, one `stab_in_slots` over the spans and the
//!   parts that named it at each slot, and for each link it finds one
//!   `readlink` and one binary search of the union a span of its v1 slots,
//!   stopping at the first the union meets; none at all for a request past
//!   the placing budget. Ahead of every one, each request past the width
//!   check reads M5's `n_C` for its bounds check — a sum over `d`'s content
//!   ispans, reading each — and a request past the budget has paid, beside
//!   it, two reads of M5's `#ispans` when `d` alone is past it and the
//!   resolution of `d`'s content otherwise.
//! * the lineage pair ([`in_claims_on`], [`out_claims_on`]) — one
//!   `homes_touching` at the key's own span on the claim's slot, then, per
//!   candidate home, one test of the reader's predicate and, for each home it
//!   admits, one `stab_typed_in` over the spans that named it, cut to the
//!   supersession class: a step per link of the home naming or covering the
//!   key at that slot, no walk of the class and none of the store, so a home
//!   the reader may not read costs its test and a key no admitted claim names
//!   costs the same, resident or not; where an admitted home's stab first
//!   finds a claim, one `readlink` of the key and, where no link resides
//!   there, one M3 registration lookup of it as a version member, then, per
//!   claim whose `old` and `new` are defined, one `is_active` and one
//!   comparison of the probed endpoint with the key.
//! * the pointwise pair — no store walk, a page at a time: one `followlink`
//!   ([`project_on`]), or one `readlink` and one `is_active`
//!   ([`addressably_discoverable_from_on`]); a continuation's check, as
//!   [`image_page_on`]'s; and then the page's ispans and ONE JOIN of the
//!   link's coverage against them — for the projection, M5's
//!   `project_stretch` over the region's content blocks, each reached by a
//!   descent of the ispan-list a span and asked by its two bounds a
//!   coverage span, an ispan built only for a block a span overlaps; for the
//!   touch test, one lazy `iter_resolve` a region span, the pull stopped at
//!   the ispan past the page, a reach derived an ispan, and at most two
//!   tumbler comparisons a test, stopping at the first touch. A page is at
//!   most [`MAX_IMAGE_ISPANS`] ispans, and as many as hold the touch test's
//!   product at that constant's square and the projection's at
//!   [`MAX_ANSWER_SPANS`], for the reasons those constants state; a short
//!   page adds one lookup of M5's `arranged_at`. A whole read is its
//!   region's ispans over the page's count in calls, the touch test's
//!   ending at its first touch.
//!
//! A window pays for the links it returns and the homes it passes: the
//! cursor names the home to resume in and the position within it, the homes
//! behind it are passed unasked and unread, and the walk stops at the home
//! that fills `n`. Within one home the window reads its page past the
//! cursor and no more: where the home's links come off the coverage index —
//! a region's, or a descriptor constraining a link slot — every hit of the
//! home is looked at, a comparison apiece, since the index files a home's
//! hits by where they fall and never by address, and the page's keys alone
//! are held, so a page's heap is its own links' whatever its home holds;
//! where they are the home's key range, the page's links alone are read.
//!
//! ## Boundary — deliberately NOT owned here
//!
//! * the spanfilade / coverage index and its directory of homes, the
//!   per-slot per-home matcher, the AND-of-ORs combiner, the driver's
//!   choice, the home ranges and the typed stab — M7's
//!   `homes_touching`/`stab_in`/`stab_in_slots`/`match_links_in`/
//!   `fewest_homes`/`homes_under`/`homed_in`/`homes`/`stab_typed_in`
//!   (Conflicts #1);
//!   `coverage(a, i)` is NOT re-exposed — it is exactly M7's
//!   `followlink(a, i)`;
//! * content bytes (M4); provenance R and every R-keyed query —
//!   SHOWDELETIONS / FINDDOCSCONTAINING are M6's; the global-ghost / LP17
//!   determination (M6 escalation);
//! * contextual claim discovery (EL11a) and the link-subspace positional
//!   projection — composed above M8; M7's BH3 is typed target→sources
//!   lookup, not V-position projection;
//! * M5's edit path — `delete_orphans` is a pure what-if; M8 mints and
//!   writes nothing;
//! * M9 is fenced off (ASN-0129): it reads its PL surface straight from M7,
//!   never through M8.
//!
//! ## Composition
//!
//! M8 owns no `WorldState` slice, no journal record, no fold, and no
//! lock-key space tag; it contributes nothing to the assembled `World` and
//! names neither `World` nor `Record` — a pure consumer of
//! [`DiscoveryWorld`], generic over `W` (Engine Composition Contract).
//! M10 is the one production caller of its reads: it pins ONE snapshot per
//! request, hands it to every read, and reports its position as `as_of`.
//! Three more crates depend on this one — skepd's codec and the conformance
//! harness's translator name its request and answer values directly, and
//! skep-engine's cross-store lifecycle test calls [`findlinks_v_on`], as a
//! dev-dependency — so a change to its surface reaches four crates.
//!
//! Every read is a free function over a borrowed `&Snapshot<W>` — the dialect
//! M1, M4 and M5 use for pure reads over borrowed state, and the one that
//! keeps the snapshot the caller's to name. M8 takes no snapshot of its own,
//! so no answer carries a coordinate that could disagree with the caller's,
//! and two reads handed one snapshot answer about one state — which every
//! identity stated "under the same `readable`" needs as well. A caller
//! reading current state hands each read `&kernel.snapshot()`; doing that
//! twice reads two states.

#![forbid(unsafe_code)]

// The modules in dependency order, each with a line saying what it holds.
// Each names, in code, only modules above it, and an item by its home
// module, never through the re-exports below; `tests/it/tidy.rs` checks
// that, and that every file under `src/` is declared here with its line. The
// rules that hold across them are in the workspace's ARCHITECTURE.md, §The
// link reads.

// The two budgets and their argument: the ispan budget with its square, and
// the answer's span budget.
mod budget;
// The home projection and the home rule: the one place a link's home is
// computed and the caller's predicate asked about it — the reader that
// answers once per home, and the cursor's home a window resumes in.
mod home;
// The plain values the reads take and return — the window pair, the paged
// reads' go-on and their pages, the count by home, the lineage claim, the
// orphan report and the preview's counted work — and the two typed
// rejections.
mod types;
// M7's link sets as the reads build and walk them: the v1 slot list, the
// extents' lift, the union of many ispans' extents one link is tested
// against, a home's probes and the disjunction over its slots, the window
// over homes with the key-cut within one, and the rule every read walks a
// set by.
mod sets;
// A region's shape — its constructor and its gate — and `image_on`, its V→I
// resolution: the region resolver every region-family read chains into M7's
// matcher; and `image_page_on`, the same resolution answered in pages, with
// the gates, the walk and the one continuation check every paged read
// shares.
mod image;
// The region family: `findlinks_v`, `count_v`, `window_v`, the count by
// home and RETRIEVEENDSETS, read out of one selection index home by home —
// and the retracted-links read beside them, the same walk over the audit
// slice, its rows carrying positions.
mod region;
// The descriptor family: the four-set request, its candidates and `sat`, and
// its three read-outs.
mod descriptor;
// The pointwise pair: projection and addressable discoverability, and the
// touch test's restatement of M7's private per-link overlap.
mod pointwise;
// The delete-orphan preview, and its restatement of M5's private DELETE
// admission.
mod survival;
// Supersession lineage: the claims naming a link.
mod lineage;

pub use budget::{MAX_ANSWER_SPANS, MAX_FOUND_LINKS, MAX_IMAGE_ISPANS, MAX_PAGE_ROWS};
pub use descriptor::{count_ftt_on, findlinks_ftt_on, window_ftt_on, window_ftt_values_on, FourSet, SlotSpec};
pub use image::{content_vspan, image_on, image_page_on};
pub use lineage::{in_claims_on, out_claims_on};
pub use pointwise::{addressably_discoverable_from_on, project_on};
pub use region::{
    count_v_by_home_on, count_v_on, find_links_v_history_on, findlinks_v_on, retracted_at_on,
    retrieve_endsets_on, window_v_on, window_v_values_on,
};
pub use survival::{delete_orphans_counted_on, delete_orphans_on};
pub use types::{
    Cursor, DiscoverablePage, GoOn, HomeCounts, ImagePage, LinkRow, LinkRows, LinkValuePage,
    LinkValueRow, OrphanError, OrphanReport, PreviewWork, ProjectPage, QueryError, SupClaim,
    TooManyLinks, Window,
};
// The 1-based standard slot numerals every query here indexes by, and the two
// M7 types M8's own surface is written in: a descriptor slot's `Endset` (with
// `enc`, M7's canonical address-set encoding, which builds one) and the
// lineage pair's `View`. Re-exported from the store that owns them so M8 and
// M7 name one set of values, and so a caller holding this crate alone can
// construct M8's requests and read its answers.
pub use skep_links::{enc, Endset, View, FROM, TO, TYPE};
// M5's two, on the same rule: the ispans `image_on` answers with, and the
// V-position the region constructor and the delete preview are asked at.
pub use skep_arrangement::{Ispan, VPos};

use skep_arrangement::HasM5;
use skep_kernel::WorldState;
use skep_links::HasLinks;
use skep_namespace::HasM3;

/// The world bound M8 reads under: three upstream slices, none of its own
/// (Engine Composition Contract — M8 contributes no slice, no record variant,
/// no accessor trait, no fold). Named for the reason M6 names
/// `RetrievalWorld` and M7 `LinkWorld`: one word for the seam, so a consumer
/// generic over the same world writes one bound rather than four.
/// Blanket-implemented, so an engine that implements the accessors gets it
/// for free.
///
/// Every read here carries the whole bound, the descriptor family and the
/// lineage pair included, though those reach only the link store: M8 declares
/// ONE dependency surface, so widening a read later is an edit inside this
/// crate rather than a break for a caller who wrote the narrower form.
pub trait DiscoveryWorld: WorldState + HasLinks + HasM5 + HasM3 {}
impl<W: WorldState + HasLinks + HasM5 + HasM3> DiscoveryWorld for W {}

/// The auto traits M8 promises without saying. Every answer type here crosses
/// into M10's `Response` and from there onto a worker thread, and no signature
/// in this crate states it — [`FourSet`]/[`SlotSpec`] keep the promise through
/// M7's `im`-backed `Endset`, and this crate's manifest names `im` too, so a
/// swap to the `Rc`-backed `im-rc` would revoke it with nothing here failing
/// to build. This is where that fails to compile instead.
///
/// [`Cursor`] is an alias for `Option<Address>` — M1's promise, not M8's.
const _: fn() = || {
    fn owed<T: Send + Sync + 'static>() {}
    owed::<FourSet>();
    owed::<SlotSpec>();
    owed::<Window>();
    owed::<GoOn>();
    owed::<ImagePage>();
    owed::<HomeCounts>();
    owed::<LinkRow>();
    owed::<LinkRows>();
    owed::<LinkValueRow>();
    owed::<LinkValuePage>();
    owed::<TooManyLinks>();
    owed::<SupClaim>();
    owed::<OrphanReport>();
    // Both rejections too: a caller that boxes one meets
    // `Box<dyn Error + Send + Sync>`, which is the crossing form.
    owed::<QueryError>();
    owed::<OrphanError>();
};
