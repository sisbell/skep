//! §Public interface — the two budgets, both REFUSALS rather than
//! truncations: [`MAX_IMAGE_ISPANS`], held at the four reads of a document's
//! ispans — the region family's image, the pointwise pair, the delete-orphan
//! preview — each over the ispan count its own work multiplies, with its
//! square [`MAX_JOIN_STEPS`] for the one join no ispan count prices; and
//! [`MAX_ANSWER_SPANS`], which bounds what an answer built of spans carries.
//! Each read applies its own; the numbers and their argument live here
//! because the region family, the pointwise pair and the preview all apply
//! them. One read holds the ispan budget as a page's size and no refusal: the
//! paged image, which answers what fits and says where the rest begins.

/// The most arrangement ispans one request may make M8 materialize or join
/// against, and so the ceiling on the multiplier the REQUEST applies to the
/// stores' work behind it.
///
/// ONE constant, held at the four sites that read a document's ispans, each
/// against the ispan count that site's OWN work multiplies — so the number is
/// one and the quantities are four:
///
/// * [`crate::image_on`] counts the ispans the REGION resolves, which is a
///   request-shaped multiple of `#ispans(d)`, so whether a `d` is refused
///   depends on the region asked and not on `d` alone — counted an ispan at a
///   time as M5's lazy resolution is pulled, the granularity M6's coverage
///   budget counts at, and that read's card states what the count leaves M8
///   holding; [`crate::image_page_on`] counts the same in the one body the
///   two share, of whichever arrangement it reads, and where the count
///   passes the budget it ends its page there and names where the rest
///   begins, so this constant is the most ispans one of its pages carries and
///   no document is refused it for its ispans;
/// * [`crate::project_on`] counts `#content_ispans(d)`, because M5's `project`
///   joins the coverage against the content ispans alone; its product is held
///   at [`MAX_ANSWER_SPANS`], not at this constant's square;
/// * [`crate::addressably_discoverable_from_on`] counts
///   `#content_ispans(d) + #link_ispans(d)`, because LP12 ranges over both
///   subspaces and every one of those extents is tested;
/// * [`crate::delete_orphans_on`] counts the ispans its two stabs join — `d`'s
///   own arrangement as the range splits it, at most two ispans more than `d`
///   holds — so its verdict depends on `d` and, at the budget or one ispan
///   under it, on where the range's ends fall.
///
/// So the four refuse DIFFERENT documents. The pointwise pair's ispan counts
/// nest — [`crate::addressably_discoverable_from_on`] counts `d`'s link ispans
/// beside the content ispans [`crate::project_on`] counts, so its ispan clause
/// refuses every surface the projection's ispan clause refuses, and more — but
/// each also holds a product of its own: the projection's, one slot's spans
/// by the content ispans, at [`MAX_ANSWER_SPANS`]; the touch test's, the link's
/// whole coverage by the ispans of both subspaces, at this constant's square.
/// So for one link either read can refuse what the other answers. Neither
/// relates to `image_on`'s verdict, which the caller's region moves. Each
/// site prices the factor it multiplies; what the budget bounds is the
/// multiple of the world's fragmentation one request may make M8 pay for,
/// never the fragmentation itself.
///
/// The budget: the ispans become one side of a join in every case — lifted into
/// a query `Endset` for M7's `stab`, which probes M7's coverage index once
/// per query span and takes a step per link it finds; lifted into an I-extent
/// apiece for the pointwise touch test; handed to M5's `project`, which
/// states the cost as `#ispans(d) × |coverage|` and leaves admission control to
/// its caller. `2^12` is this workspace's existing answer for how large one
/// side of a join may be (M6's COMPARE operand and its coverage budget both).
/// It is also M7's `MAX_SLOT_SPANS`, the ceiling a STORED slot is held to,
/// and M10's per-array wire cap, so a FLAT region of 4096 spans each
/// resolving to one ispan — the largest region the transport admits — passes
/// the ispan count unchanged, however fragmented the surface it reads and
/// wherever along it the spans reach: M5 reaches a span by a descent of the
/// ispan-list, a node a level of its tree, and reads from there the ispans the
/// span yields, so the ispans a region RETURNS are the whole of what its
/// resolution reads, and a span past a document's end reads none.
///
/// What it refuses is the shape no wire cap prices: the region×image product,
/// where each admitted span resolves to the whole of a fragmented document.
///
/// Its SQUARE, `2^24`, holds the one join whose other side no ispan count
/// reaches, and M6's COMPARE budget is its argument: an operand budget
/// squares, and `2^12` a side bounds one query at `2^24` steps, order a
/// second of one worker. It is the TOUCH TEST behind
/// [`crate::addressably_discoverable_from_on`]: every
/// span of a link's coverage against every ispan, where a link's WHOLE
/// coverage is up to `MAX_SLOT_SPANS` a slot, so the ispan count alone admits
/// three times the square. Its product is WORK and only work — a boolean
/// `any` that stops at its first overlap, over each span's bounds, derived
/// ONCE as M6's COMPARE stores each block's reach, so a step is at most two
/// tumbler comparisons and builds nothing: the step the square prices.
///
/// `#ispans(d)` and `|links|` are the WORLD's, and no number here reaches them:
/// they stay with request rate and concurrency, which are M10's as the
/// request lifecycle's owner.
pub const MAX_IMAGE_ISPANS: usize = 1 << 12;

/// [`MAX_IMAGE_ISPANS`] squared: the most steps one join of a side the request
/// supplies against a document's ispans may take. [`MAX_IMAGE_ISPANS`] states the
/// join it holds and the budget behind it; crate-private because it is
/// that square and nothing of its own.
pub(crate) const MAX_JOIN_STEPS: usize = MAX_IMAGE_ISPANS * MAX_IMAGE_ISPANS;

/// The most spans one ANSWER may carry, at the two reads whose answer is a
/// span set: the ceiling on what [`crate::retrieve_endsets_on`]'s pair set
/// makes M8 hold live and what its presentation sorts, and on the V-spans
/// [`crate::project_on`] makes M5 build. The two are different spans — the
/// I-address spans of the endsets RETRIEVEENDSETS ships whole, and the
/// V-spans `project` makes M5 build — and one number bounds both, which is
/// why the name is the ANSWER's and not either kind's.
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
/// Nor `MAX_JOIN_STEPS`, at [`crate::project_on`]: M5's `project` builds its
/// footprint whole before it normalizes — one V-span per overlapping (ispan,
/// coverage span) pair, as the HEAP note on its card states — so that join's
/// product is its answer's pre-normalization size and not merely its step
/// count: a square's worth of pairs is a square's worth of spans held live.
/// An answer budget bounds an answer; the pointwise join whose product is
/// only work keeps the square.
///
/// WHAT IT DOES NOT BOUND: `|links|` and any one link's endset size are the
/// WORLD's, so the candidate walk this budget rides on is world-sized whatever
/// the number — the same division M6 draws — and the answer's marshalled form
/// is M10's, which owns no ceiling of its own beyond the one this bounds.
pub const MAX_ANSWER_SPANS: usize = 1 << 16;
