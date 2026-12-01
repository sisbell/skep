//! The per-slot budget caller-shaped slots are held to, and the
//! publication's budget on the reads it makes under the lock.
//!
//! The first is the spans a slot keeps ([`MAX_SLOT_SPANS`]), which every
//! caller-shaped slot is held to: MAKELINK, `emit` and `editlink` each
//! refuse an over-budget slot `SlotTooLarge`, and the rejections' `Display`
//! text names the number. It is the one budget of a slot. A `Resolve`
//! slot's work is its result's: each spec's resolution descends its
//! source's ispan-list to the span — a node a level of the list's tree,
//! whatever the source holds — and then reads the ispans it yields, each a
//! span kept and counted, so no second budget prices a walk to the span.
//! The second,
//! [`MAX_PUBLICATION_READS`], bounds the reads a publication's composite
//! makes under the serialization lock and the ispan-list steps its
//! re-window is priced at, priced ahead of the lock by
//! `price_publication_reads` (the publication's module) and refused there by
//! the daemon; this crate compares against it and refuses nothing itself.

/// The most spans one slot may carry.
///
/// It is the budget every caller-shaped slot is held to, whichever form
/// built it: MAKELINK's [`SlotArg::Resolve`](crate::SlotArg::Resolve) and
/// [`SlotArg::Addrs`](crate::SlotArg::Addrs) slots
/// ([`MakeLinkError::SlotTooLarge`](crate::MakeLinkError::SlotTooLarge)); an
/// `editlink` successor's slots, which M10 builds from V-specs — its type
/// slot from address names instead, where the request names them — and
/// which so amplify as MAKELINK's slots do
/// ([`EditLinkError::SlotTooLarge`](crate::EditLinkError::SlotTooLarge)); and
/// both of [`emit`](crate::LinkWriter::emit)'s caller-sized slots, `to` and
/// `ty` ([`EmitError::SlotTooLarge`](crate::EmitError::SlotTooLarge)).
///
/// Both slot forms amplify, and differently. A `Resolve` slot's span count is
/// not the request's size at all: `resolve` yields one ispan per contiguous
/// I-segment, so one ~80-byte spec expands to as many spans as the source
/// document happens to be fragmented, a slot's specs sum those, and the
/// result is stored verbatim (ML1 coverage-exactness forbids coalescing it
/// away). An address-named slot's span count is linear in the request, but
/// its bytes are not: an eight-component dotted address is ~19 wire bytes,
/// and the span it becomes is `subtree_of` over it — two `BigUint` tumblers
/// as deep as the address, order half a kilobyte built at eight components —
/// so a slot bounded only by the request body would name hundreds of
/// thousands of spans.
///
/// The budget is a count — the spans a slot keeps — so it bounds what a
/// slot costs only through what one span costs, and that is set by the depth
/// of the span's start rather than by this crate. A slot is built whole, each
/// span two tumblers: order half a kilobyte at the eight components of a
/// top-level document's element, ~16–20 KB at the 256 components skepd's
/// codec admits — a depth M5's daughter chains let a `Resolve` slot reach
/// without naming it. So a slot at budget is built at ~2 MB at the shallow
/// end and ~70 MB at the deep one (~2 MB journaled), and a three-slot
/// MAKELINK builds up to ~200 MB from a ~6 MB frame; M10's `Codec::parse` doc
/// carries the arithmetic. What the store keeps of it, live and for good (it
/// holds every link in memory), is less. A `FROM` or a `TO` whose spans are
/// sibling runs — every span MAKELINK and `emit` deposit — is kept as places,
/// 32 bytes a span beside one copy of each distinct axis the spans lie on,
/// an axis being a span's start less its last component: a slot at budget
/// keeps ~0.13 MB of places, and of axes between one and 4,096, which come
/// to ~0.8 MB at the shallow end and ~25 MB at the deep one where every span
/// lies on an axis of its own. A type slot is kept whole, once for every
/// link of its value. An end holding a span that is no sibling run — which
/// only a caller-built `editlink` successor can deposit — is kept whole, at
/// the figures it was built at. The spanfilade files every kept span once
/// more — a pointer to its axis, to its link and to its home (the home's
/// tumbler held once per index, whatever the link count) and its
/// coordinates — at order 0.2–0.4 KB a span at any depth, the axis being the
/// one the places share; and its directory of homes takes at most two
/// entries per span, one for the block its start falls in and one for the
/// node it files at, each written once per home and so in practice a few per
/// home per slot, at order 0.1 KB apiece — so the index adds ~1.5 MB a slot
/// at budget, live and never journaled. `MAX_TXN_BYTES` does not
/// bound the live figure: it is charged against the encoded transaction after
/// the closure returns, and a span's encoded form is a fraction of its built
/// one, so the deep three-slot MAKELINK journals inside it. MAKELINK's three
/// slots are built and held under M2's applier lock, and every deposit's slots
/// are filed there; `emit` builds its value before the transact, and an
/// `editlink` successor is built entirely by its caller.
///
/// It bounds a slot's result and, the resolution being pulled an ispan at a
/// time and stopped here, the live peak of building it — and, with them,
/// the work a `Resolve` slot commands: a spec's resolution reaches its span
/// by a descent of its source's ispan-list and reads from there the ispans it
/// yields, so a spec aimed past its source's arranged end keeps no span and
/// reads no ispan, and a slot's walks are the spans it keeps and a descent a
/// spec. And skepd's codec, M10's production `Codec`, additionally reuses
/// this number as its wire list cap (`MAX_WIRE_LIST = MAX_SLOT_SPANS`), which
/// makes it the bound on a query endset's span count too — a use this
/// argument does not cover: a stab ([`crate::LinkState::stab`]) probes the
/// spanfilade once per query span, so this constant bounds its probes, and
/// what it pays past them is its hits, which the store's contents set and no
/// caller chooses.
pub const MAX_SLOT_SPANS: usize = 4096;

/// The most in-lock reads one publication may command (the link-sets design
/// §5.7, EVERY IN-LOCK READ IS BOUNDED BY A REFUSAL AHEAD OF THE LOCK).
///
/// It bounds the price `price_publication_reads` computes — the caller's
/// link-holding home count, the homes under its seat that the class the
/// price is taken at admits, × (`links` + `originals` + `read_with` +
/// `supersede` entries); plus, per document the commit re-windows, a bound
/// on what the commit reads at its places; plus one per re-inserted ispan;
/// plus one per ispan placed by reference — which is the work the composite's
/// in-lock reads and the re-window's one pass do, counted in the two units
/// they are paid in. The first product and the last two terms are probes:
/// `stab_typed_in` of the supersession class per own home per `links`
/// entry, twice — the claim's test and the successor's original's — and per
/// `originals` entry, `read_with_in`'s probe per published own home per
/// `read_with` entry, the claim read per own home per `supersede` entry,
/// the twin fence's one stab per re-inserted ispan, and the shot's existence
/// walk, one lookup of M4 for each ispan of the by-reference ispans' union,
/// which holds no more ispans than went into it. The re-window's term is
/// priced in ispan-list steps. The draft's list is held as a tree, so the
/// check by identity descends to each kept place that stands apart from
/// the one before it, steps along the list to one that touches it, and
/// the fold of the one record of those places reads the list at the
/// places' cuts alone, once, at its push: a board's world answers the
/// transaction's seal itself and folds no record again. M5's
/// `substitution_steps` bounds the check and that one fold together off the
/// places as the request states them and the
/// height of the draft's tree, which is all of the draft that enters it:
/// with `E` the places, `P` their pieces, `A` the places that stand apart
/// and `L` the tree's levels, the commit that lands takes at most
/// `3 × E + 5 × P + ⌈P ÷ 7⌉ + A × (2 × L + 15)` steps and the fold's kept
/// stretches, `(A − 1) × (4 × L + 46) + 5 × L + 63`, and the commit
/// that refuses, a place having
/// moved, `E × (2 × L + 18) + 3 × P + ⌈(P + E) ÷ 7⌉` for its check alone;
/// the term is the greater. So the places are charged at the places, few
/// or many, no step for an ispan no place reaches, and that charge is an
/// upper bound on the commit's steps whatever the draft holds and wherever
/// the places fall: within four times what the commit takes in a draft of
/// more than one leaf, the constants being each part's worst case. The
/// probes' charge is an upper bound read before the work too — every own
/// home is charged whether or not it holds a claim, every piece at the
/// pairing's bound, every by-reference ispan whether or not it touches
/// another — so it is conservative in the one direction that is safe; an
/// ispan no list places adds no piece to the re-window's term. One part of
/// the shot's work no term prices: under each lookup of a by-reference ispan
/// the existence walk reads the stored pieces of the words it windows, a
/// piece a position over atoms or over text typed a byte at a time, a
/// count only that walk makes. The daemon prices it on a snapshot taken
/// before its
/// lock, so the counts may have moved by the time the composite reads: a
/// request refused here would have cost at least this much, and one admitted
/// may cost a little more.
///
/// `173 × MAX_SLOT_SPANS`, 708,608: a number kept by choice, and derived
/// from no measured hold. It is the budget of `16 × MAX_SLOT_SPANS` the
/// reads were first held to, raised by what the re-window's term rose by
/// when it became a bound, so that the publication it was sized for is
/// admitted still. That publication is a first one of a person's own
/// words, placed ispan for ispan. Its term was a walk: a step the ispan, a step
/// its piece, and its fence stab, three an ispan, 21,845 ispans to the budget.
/// The bound charges a placed ispan of it `2 × L + 21` steps and two
/// sevenths — every place of it found by a descent, which the commit that
/// refuses takes — 31 2/7 at five levels, the tallest a draft of that size
/// stands and what one typed in order does, its leaves half full; with the
/// fence stab 32 2/7, 10.76 times three, and sixteen times that is 172.2:
/// 173, the least that admits those 21,845 ispans. The two units differ: an
/// ispan-list step is a node of a re-windowed draft's tree opened or an ispan of
/// it read or placed, where a place cuts the list, while a probe
/// descends the home's spanfilade and tests its hits, order one
/// to a few microseconds, or looks up M4's index of stored values. What
/// holds the lock longest is neither: the
/// writes the commit stages — a correspondence record a minted piece, the
/// re-insert's records, every record folded as it is pushed — are priced
/// by no read. This budget bounds the reads; the staged bytes, held to the
/// transaction budget by the same price (`ReadPrice::BYTE_BUDGET`), bound
/// the writes. What it
/// admits, of the entries' probes, no more than their own hold inside it
/// does ([`MAX_PUBLICATION_ENTRY_READS`]: the wire's 4096 entries over
/// sixteen link-holding homes, where this budget alone would admit them
/// over 173); one typed word — one placed ispan — in a draft of any
/// length, at its place: 60 steps in a draft of one leaf, 108 in one of
/// three levels and 115 in one of four, seven a level of the tree — the
/// levels drafts of 4,096 and of 65,536 ispans stand at with their leaves
/// full, where one built by edits may stand taller —
/// and its one fence stab; 6,903 typed words, a place each, among the
/// windows of a draft of 65,536 ispans at four levels, 93 steps a word, its
/// fence stab and a lookup a window; a change of 1,613 pieces into a draft of
/// 4,167 ispans, 150,261 steps and its 1,613 fence stabs; a first
/// publication placed ispan for ispan of a draft of up to 21,948 ispans at five
/// levels, 32 2/7 an ispan with its fence stab, and of up to 23,397 at four,
/// two steps fewer an ispan; which is inside what one
/// request's `ispans` list carries (the store's 65,536, `MAX_PLACED_ISPANS`),
/// so a publication re-windowing a draft at more places than that is
/// refused here though its frame parses; every ispan one frame carries placed
/// by reference, 65,536 lookups; and the terms share the one budget, so a
/// request near it on one has little room on the others. A refusal is permanent for the
/// request as sent — the same board prices it the same — and the act that
/// exists is a narrower one: fewer entries, or fewer places.
pub const MAX_PUBLICATION_READS: usize = 173 * MAX_SLOT_SPANS;

/// The most reads one publication's entries may command over the caller's
/// homes (the link-sets design §5.7, EVERY IN-LOCK READ IS BOUNDED BY A
/// REFUSAL AHEAD OF THE LOCK).
///
/// It holds the first term of the price `price_publication_reads` computes,
/// by itself: the caller's link-holding home count × the `links`,
/// `originals`, `read_with` and `supersede` entries together, the probes
/// the plan makes per own home per entry — `stab_typed_in` of the supersession class twice a
/// `links` entry and once an `originals` entry, `read_with_in`'s probe a
/// `read_with` entry, the claim read a `supersede` entry. A publication is
/// refused past it whatever room the reads' budget leaves
/// ([`MAX_PUBLICATION_READS`], which the same product is a term of): the
/// two are judged together, by one comparison.
///
/// `16 × MAX_SLOT_SPANS`, 65,536: the wire's 4,096 entries over sixteen
/// link-holding homes, 1,024 over sixty-four, 16,384 — four lists at their
/// cap — over four. It is held apart from the reads' budget because a probe
/// and an ispan-list step are not one unit: the reads' budget is sized in
/// the steps of a re-window, 173 × `MAX_SLOT_SPANS`, and that many probes
/// hold the serialization lock far longer than that many steps — the wire's
/// 4,096 `links` entries, each naming an original, over 173 homes hold it
/// for nearly two seconds on a release build, and over sixteen for about
/// one, most of that the records the entries stage. So the entries are
/// held to the product they were first admitted at, sixteen homes at the
/// wire's list cap, inside the budget the steps are held to. A refusal is
/// permanent for the request as sent, and the act that exists is the
/// entries sent in fewer a request.
pub const MAX_PUBLICATION_ENTRY_READS: usize = 16 * MAX_SLOT_SPANS;
