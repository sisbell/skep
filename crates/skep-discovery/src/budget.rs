//! §Public interface — the budgets: [`MAX_IMAGE_ISPANS`], held at the
//! reads of a document's ispans — the region family's image, the paged
//! image, the pointwise pair — each over the ispan count its own work
//! multiplies, with its square [`MAX_JOIN_STEPS`] for the one join no ispan
//! count prices; [`MAX_ANSWER_SPANS`], which bounds what an answer built
//! of spans carries; and the two that bound an answer naming links,
//! [`MAX_FOUND_LINKS`], the most links one whole find answers, and
//! [`MAX_PAGE_ROWS`], the most rows one page of links' values holds. Each read applies its own; the numbers and their
//! argument live here because the region family and the pointwise pair all
//! apply them. Where a read's answer names links the budget is a REFUSAL
//! rather than a truncation: the region family's. Three reads hold the ispan
//! budget as a page's size and no refusal — the paged image and the
//! pointwise pair, which answer what fits and say where the rest begins.
//! The delete-orphan preview holds neither: it has no page, and its number
//! is the store's (M5's `MAX_PLACED_ISPANS`), which `survival` states.

/// The most arrangement ispans one request may make M8 materialize or join
/// against, and so the ceiling on the multiplier the REQUEST applies to the
/// stores' work behind it.
///
/// ONE constant, held at the reads of a document's ispans, each against the
/// ispan count that read's OWN work multiplies — so the number is one and
/// the quantities are several:
///
/// * [`crate::image_on`] counts the ispans the REGION resolves, which is a
///   request-shaped multiple of `#ispans(d)`, so whether a `d` is refused
///   depends on the region asked and not on `d` alone — counted an ispan at a
///   time as M5's lazy resolution is pulled, the granularity M6's coverage
///   budget counts at, and that read's card states what the count leaves M8
///   holding; [`crate::image_page_on`] counts the same in the one walk the
///   two share, of whichever arrangement it reads, and where the count
///   passes the budget it ends its page there and names where the rest
///   begins, so this constant is the most ispans one of its pages carries and
///   no document is refused it for its ispans;
/// * [`crate::project_on`] counts the content ispans its region resolves,
///   because M5's projection joins the coverage against the content ispans
///   alone, and ends its page at the budget as the paged image does; where
///   the slot is wide the page is fewer, the ispans that hold its product
///   with the slot's spans at [`MAX_ANSWER_SPANS`], not at this constant's
///   square;
/// * [`crate::addressably_discoverable_from_on`] counts the ispans its
///   region resolves in BOTH subspaces, content and then link, because LP12
///   ranges over both and every one of those extents is tested, and ends its
///   page at the budget likewise; where the link's whole coverage is wide the
///   page is fewer, the ispans that hold the product at this constant's
///   square.
///
/// So the region family refuses a region and the other three page it: every
/// read of the family — the windows among them, whose pages are of the
/// links a region reaches and never of the region itself — resolves its
/// whole region first, and a region resolving more ispans than this is
/// refused whatever page of its links is asked. The
/// pointwise pair's pages differ for one link — the projection's is sized
/// by one slot's spans against the answer budget, the touch test's by the
/// link's whole coverage against the square — and neither relates to
/// `image_on`'s verdict, which the caller's region moves. Each read prices
/// the factor it multiplies; what the budget bounds is the multiple of the
/// world's fragmentation ONE CALL may make M8 pay for, never the
/// fragmentation itself: a whole read of a document past it is its ispans
/// over the page's count in calls.
///
/// The delete-orphan preview is not among them. It holds `d`'s ispans in
/// one request and has no page, so it is held to M5's `MAX_PLACED_ISPANS`
/// ([`crate::delete_orphans_on`]).
///
/// The budget: the ispans become one side of a join in every case — lifted into
/// a query `Endset` for M7's `stab`, which probes M7's coverage index once
/// per query span and takes a step per link it finds; lifted into an I-extent
/// apiece for the pointwise touch test; walked by M5's projection, which
/// states the cost as the blocks read × `|coverage|` and leaves admission
/// control to its caller. `2^12` is this workspace's existing answer for how
/// large one side of a join may be (M6's COMPARE operand and its coverage
/// budget both).
/// It is also M7's `MAX_SLOT_SPANS`, the ceiling a STORED slot is held to,
/// and M10's per-array wire cap, so a FLAT region of 4096 spans each
/// resolving to one ispan — the largest region the transport admits — passes
/// the ispan count unchanged, however fragmented the surface it reads and
/// wherever along it the spans reach: M5 reaches a span by a descent of the
/// ispan-list, a node a level of its tree, and reads from there the ispans the
/// span yields, so the ispans a region RETURNS are the whole of what its
/// resolution reads, and a span past a document's end reads none.
///
/// What it refuses, at the region family, is the shape no wire cap prices:
/// the region×image product, where each admitted span resolves to the whole
/// of a fragmented document.
///
/// Its SQUARE, `2^24`, holds the one join whose other side no ispan count
/// reaches, and M6's COMPARE budget was its argument: `2^12` a side bounds
/// one call at `2^24` steps, order a second of one worker. It is the TOUCH
/// TEST behind [`crate::addressably_discoverable_from_on`]: every
/// span of a link's coverage against every ispan of a page, where a link's
/// WHOLE coverage is up to `MAX_SLOT_SPANS` a slot, so a page at the ispan
/// budget would be three times the square, and the page is the ispans that
/// keep the product inside it. Its product is WORK and only work — a boolean
/// `any` that stops at its first overlap, over each span's bounds, derived
/// ONCE as M6's COMPARE stores each block's reach, so a step is at most two
/// tumbler comparisons and builds nothing: the step the square prices.
///
/// `#ispans(d)` and `|links|` are the WORLD's, and no number here reaches them:
/// they stay with request rate and concurrency, which are M10's as the
/// request lifecycle's owner.
pub const MAX_IMAGE_ISPANS: usize = 1 << 12;

/// [`MAX_IMAGE_ISPANS`] squared: the most steps one page's join of a side the
/// request supplies against a document's ispans may take. [`MAX_IMAGE_ISPANS`]
/// states the join it holds and the budget behind it; crate-private because
/// it is that square and nothing of its own.
pub(crate) const MAX_JOIN_STEPS: usize = MAX_IMAGE_ISPANS * MAX_IMAGE_ISPANS;

/// The most spans one ANSWER may carry, at the two reads whose answer is a
/// span set: the ceiling on what [`crate::retrieve_endsets_on`]'s pair set
/// makes M8 hold live and what its presentation sorts, and on the V-spans
/// one page of [`crate::project_on`] makes M5 build. The two are different
/// spans — the I-address spans of the endsets RETRIEVEENDSETS ships whole,
/// and the V-spans a projection's page makes M5 build — and one number
/// bounds both, which is why the name is the ANSWER's and not either
/// kind's. RETRIEVEENDSETS is refused past it; the projection sizes its
/// page by it, `⌊MAX_ANSWER_SPANS ÷ |coverage|⌋` ispans, and is refused only
/// for a slot of more spans than the number itself.
///
/// The budget: a pair's cost is its spans, and the answer's is their sum —
/// the sort is `O(B log B)` span comparisons over `B` accumulated spans (a
/// comparison walks two span sequences to their first difference, so a long
/// endset pays its length once rather than once per comparison), each span
/// two `Tumbler`s. `2^16` is M5's `MAX_PLACED_ISPANS` and M6's
/// `MAX_COMPARE_PAIRS` — the substrate's existing number for how large one
/// ANSWER may be.
///
/// Not `MAX_IMAGE_ISPANS`: that budget bounds one side of a join a caller
/// supplies, and this bounds an answer the STORE supplies. One deposit may
/// legitimately carry `MAX_SLOT_SPANS` = `2^12` spans in a single slot, so a
/// `2^12` answer budget would refuse a region touched by two such links —
/// while `2^16` admits some twenty thousand ordinary small-endset links
/// through one region.
///
/// Nor `MAX_JOIN_STEPS`, at [`crate::project_on`]: M5's projection builds a
/// page's footprint whole before it normalizes — one V-span per overlapping
/// (ispan, coverage span) pair, as the HEAP note on its card states — so
/// that join's product is the page's pre-normalization size and not merely
/// its step count: a square's worth of pairs is a square's worth of spans
/// held live. An answer budget bounds an answer; the pointwise join whose
/// product is only work keeps the square.
///
/// WHAT IT DOES NOT BOUND: `|links|` and any one link's endset size are the
/// WORLD's, so the candidate walk this budget rides on is world-sized whatever
/// the number — the same division M6 draws — and the answer's marshalled form
/// is M10's, which owns no ceiling of its own beyond the one this bounds.
pub const MAX_ANSWER_SPANS: usize = 1 << 16;

/// The most links one answer of [`crate::findlinks_ftt_on`] names: a
/// descriptor matching more is refused, and its reader pages it with
/// [`crate::window_ftt_on`].
///
/// The whole find hands back every satisfying link in one answer, and what
/// satisfies a descriptor is the WORLD's — a home's links, an account's, the
/// store's under the unit descriptor — so without a bound one frame commands
/// an answer as large as the store. The bound is judged BEFORE the answer is
/// built: the read finds each admitted home's satisfying links as the keys
/// the store holds them by, counts them as it goes, and stops at the key
/// past this number, having made no address — so a refused find costs the
/// keys it counted, eight bytes apiece and the walk that found them, and
/// nothing of the answer it would have been.
///
/// `2^16` is the substrate's existing number for how large one ANSWER may
/// be ([`MAX_ANSWER_SPANS`] states it). At it the answer is sixty-five
/// thousand addresses: a megabyte and a half spelled at eight components,
/// and some sixteen megabytes of heap to build, where a find of a hundred
/// thousand links asked a hundred and twenty-nine before the bound stood.
/// A page of the same links is [`MAX_PAGE_ROWS`] of them, so a reader
/// refused here reads the same answer in pages of a sixteenth its size.
///
/// A REFUSAL and never a truncation, for the reason every budget here that
/// names links is one: a short answer silently drops links.
pub const MAX_FOUND_LINKS: usize = 1 << 16;

/// The most rows one page of links' values holds
/// ([`crate::window_ftt_values_on`], [`crate::window_v_values_on`]),
/// whatever `n` its request names.
///
/// A row is a link's whole value — every span of every slot — where a plain
/// window's entry is its address, so a values page is held to a count the
/// plain window is not. The bound is on the WALK and not only on the cut:
/// the read asks its homes for no more keys than this, so a page asked a
/// million rows lifts and reads this many links and no more.
///
/// `2^12` is this workspace's existing answer for how large one side of a
/// join may be ([`MAX_IMAGE_ISPANS`]), and the wire's per-list cap: a page
/// of rows is as many links as one `read_link` list names. Beside it a page
/// is held to [`MAX_ANSWER_SPANS`] spans over its rows — an outer bound on
/// the work one page commands, judged off each stored link before its value
/// is built, which ends the page before the row that would pass it — and to
/// whatever its caller's own budget says of what the page weighs
/// (`sets::value_pages`). One link holds at most three slots of M7's
/// `MAX_SLOT_SPANS` spans, so every page's first row is inside the span
/// bound, and a pass always advances past it.
pub const MAX_PAGE_ROWS: usize = 1 << 12;
