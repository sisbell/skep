//! THE PRICE (the link-sets design §5.6; wire.md §The publish shot and
//! head-float, the in-lock reads' budget): the request priced against every
//! cap BEFORE the act.
//!
//! Seven terms, each a [`Term`] with how far it passes its cap. Two are the
//! request's own shape, judged here with no read, since a frame past
//! either does not parse and so cannot be priced: THE LISTS — every list a
//! publication carries, each against the most the codec's parse takes in it
//! ([`LISTS`]): 65,536 for `ispans`, for the `places` beside them and for
//! each draft's own places in `also_places`; 4,096, the wire-list cap, for
//! `links`, `retract`, `read_with`, the `originals` rider, `supersede`,
//! `stretches` and `also` — and THE BODY — the signed body against the
//! frame routes' request-body cap, 8 MiB. Five are
//! judged against THE BOARD's numbers, and the board is asked for them
//! (`publish_cost`, wire.md §Arrangement, answered as [`PublishCost`]):
//! THE VALUES — the distinct draft-native positions, counted here off the
//! request, against the board's `position_budget`; THE UNITS — the atoms
//! and whole runs of single bytes those positions would be staged as,
//! which only the stored values tell and so the board counts, against its
//! `unit_budget`, the two the store refuses a shot `too_many_values` past;
//! and THE IN-LOCK READS, THE ENTRIES' READS among them and THE STAGED
//! BYTES, what the board prices the request at by the function its own
//! `publication_over_budget` refusal reads, against the `read_budget`, the
//! `entry_budget` and the `byte_budget` it answers beside them. This
//! library sums no figure of its own and keeps no copy of any of the five
//! budgets: it carries them as the board answered them ([`Budgets`]), a
//! price costs one read of the board, and where the board cannot be asked
//! there is no price and no budget.
//!
//! The verdict is DATA — which term, by how much — and the caller refuses
//! the act on it with the caps' lines, which are the copy's; past a cap the
//! act that exists is a narrower request. Where a list or the body passes
//! its cap the board is not asked — such a frame does not parse — and the
//! price judges neither the values nor the units and carries no reads and
//! no bytes beside the terms passed.
//!
//! The board's price is read off a state no lock holds, so the board may
//! move between it and the send: a refusal the board answers after its own
//! price admitted the request is a race, and the send's budget arm says so.

use serde_json::Value;
use skep_address::Address;

use super::enumerate::{MAX_WIRE_LIST, MAX_WIRE_ISPANS};
use super::Ispan;
use crate::address::parse_address;
use crate::board::PublishCost;

/// The frame routes' request-body cap, 8 MiB, the parity the daemon holds a
/// signed body to.
pub const REQUEST_BODY_BYTES: usize = 8 * 1024 * 1024;

/// One term of the price.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Term {
    /// The `ispans` list against the cap on what one frame places.
    Ispans,
    /// The `places` list, which rides `ispans`' cap.
    Places,
    /// The `links` list against the wire-list cap.
    Links,
    /// The `retract` list against the wire-list cap.
    Retract,
    /// The `read_with` list against the wire-list cap.
    ReadWith,
    /// The `originals` rider against the wire-list cap.
    Originals,
    /// The `supersede` list against the wire-list cap.
    Supersede,
    /// The `stretches` list against the wire-list cap.
    Stretches,
    /// The `also` list against the wire-list cap.
    Also,
    /// The places of the `also_places` entry that carries the most.
    ///
    /// They ride `ispans`' cap as `places` do, each entry's list held to it
    /// by itself.
    AlsoPlaces,
    /// The signed body against the request-body cap.
    Body,
    /// The distinct draft-native positions against the board's positions
    /// budget.
    Values,
    /// The units the board counts the re-insert as against its units
    /// budget. The board stops counting at the first unit past the budget,
    /// so the amount past is one: a floor, never how many units the draft
    /// holds.
    Units,
    /// The in-lock reads against the board's reads budget.
    Reads,
    /// The entries' reads over the homes — the caller's link-holding homes
    /// × the `links`, `originals`, `read_with` and `supersede` entries, a
    /// term of the reads — against the budget the board holds that product
    /// to by itself.
    Entries,
    /// The staged bytes against the board's transaction budget.
    Bytes,
}

/// The lists a publication carries, each with its cap.
///
/// The cap is the most the board's parse takes in the list (wire.md §The
/// publish shot and head-float, THE CAPS). [`Shape::lists`] and
/// [`Price::lists`] count them in this order, and are as long as this list is.
/// So a list added here compiles nowhere a shape is counted until it is
/// counted there too, and [`Shape::over`] holds it to its cap from then on.
///
/// The number of the `also_places` entries is none of them: they are no more
/// than the drafts `also` names, whose own cap holds them.
pub const LISTS: [(Term, usize); 10] = [
    (Term::Ispans, MAX_WIRE_ISPANS),
    (Term::Places, MAX_WIRE_ISPANS),
    (Term::Links, MAX_WIRE_LIST),
    (Term::Retract, MAX_WIRE_LIST),
    (Term::ReadWith, MAX_WIRE_LIST),
    (Term::Originals, MAX_WIRE_LIST),
    (Term::Supersede, MAX_WIRE_LIST),
    (Term::Stretches, MAX_WIRE_LIST),
    (Term::Also, MAX_WIRE_LIST),
    (Term::AlsoPlaces, MAX_WIRE_ISPANS),
];

/// The request's own shape: what the price reads off the request alone.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Shape {
    /// Each list's length, in [`LISTS`]' order: `ispans`, `places`, `links`,
    /// `retract`, `read_with`, `originals`, `supersede`, `stretches`, `also`,
    /// and the most places any one entry of `also_places` carries.
    pub lists: [usize; LISTS.len()],
    /// The signed body's bytes.
    pub body: usize,
    /// The distinct draft-native positions: counted here, and judged
    /// against the board's `position_budget` once the board has answered.
    pub values: u64,
}

impl Shape {
    /// Returns the shape of a publication given as its own frame: `frame`
    /// holds the members a `publish` carries and a `publish_cost` prices, as
    /// the wire spells them (wire.md §Arrangement).
    ///
    /// Each list's length is the frame's own array's — the places, of
    /// `places` and of an `also_places` entry, counted where one is carried —
    /// a member absent, or no array, an empty list; and `values` the distinct
    /// positions its ispans name in the frame's `draft` and the drafts its
    /// `also` names, an ispan that reads as none naming none. No member's
    /// form is judged: a frame the board cannot parse is the board's to
    /// refuse, where it is asked.
    ///
    /// **`body` is the frame's own size, not the publish body's.** It is
    /// the bytes of `frame` as written — the body of the request that asks
    /// its price, which is what the request-body cap is held against here:
    /// a frame past it cannot be sent to be priced. It is not the signed
    /// body a `publish` of the frame carries, which a composed request's
    /// `body` counts ([`Shape`] of a request built from a panel): that is
    /// composed of the shot's values and its deposit rows, and no body is
    /// composed of a frame the caller holds whole. So a frame's `body` and
    /// the `body` of the same publication priced from its draft are two
    /// figures of two things and differ, in either direction; every other
    /// figure of the two prices is the board's, and agrees.
    pub fn of_frame(frame: &Value) -> Shape {
        let list = |member: &str| frame[member].as_array().map_or(&[][..], Vec::as_slice);
        let address = |v: &Value| v.as_str().and_then(parse_address);
        let drafts: Vec<Address> = std::iter::once(&frame["draft"]).chain(list("also")).filter_map(address).collect();
        let ispans: Vec<Ispan> = list("ispans")
            .iter()
            .filter_map(|ispan| {
                let i_start = ispan["i_start"].as_str()?.rsplit('.').next()?.parse().ok()?;
                Some(Ispan::new(address(&ispan["origin"])?, i_start, ispan["width"].as_str()?.parse().ok()?))
            })
            .collect();
        let carried = |places: &[Value]| places.iter().filter(|place| !place.is_null()).count();
        Shape {
            lists: [
                list("ispans").len(),
                carried(list("places")),
                list("links").len(),
                list("retract").len(),
                list("read_with").len(),
                list("originals").len(),
                list("supersede").len(),
                list("stretches").len(),
                list("also").len(),
                list("also_places").iter().filter_map(|entry| entry["places"].as_array()).map(|places| carried(places)).max().unwrap_or(0),
            ],
            body: frame.to_string().len(),
            values: distinct_draft_positions(&ispans, &drafts),
        }
    }

    /// Returns every term the shape passes with no read of the board — a
    /// list or the body past the cap a frame must be inside to parse — with
    /// how far past.
    ///
    /// The values are no term of it: the budget they are held to is the
    /// board's to state ([`Price::of`]).
    pub fn over(&self) -> Vec<(Term, u64)> {
        let mut over = Vec::new();
        for ((term, cap), n) in LISTS.into_iter().zip(self.lists) {
            if n > cap {
                over.push((term, (n - cap) as u64));
            }
        }
        if self.body > REQUEST_BODY_BYTES {
            over.push((Term::Body, (self.body - REQUEST_BODY_BYTES) as u64));
        }
        over
    }
}

/// The five budgets the board holds a publication to, as one `publish_cost`
/// answer states them: the numbers a price is judged against, kept as
/// answered and restated nowhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budgets {
    /// `read_budget`: what the in-lock reads are held to.
    pub reads: u64,
    /// `entry_budget`: what the entries' reads over the homes are held to
    /// by themselves, inside the reads'.
    pub entries: u64,
    /// `byte_budget`: what the staged bytes are held to.
    pub bytes: u64,
    /// `unit_budget`: what the store holds a shot's units to.
    pub units: u64,
    /// `position_budget`: what the store holds the distinct positions a
    /// shot's draft-native ispans name to.
    pub positions: u64,
}

impl Budgets {
    /// Returns the budgets `cost` answers.
    pub fn of(cost: &PublishCost) -> Budgets {
        Budgets { reads: cost.read_budget, entries: cost.entry_budget, bytes: cost.byte_budget, units: cost.unit_budget, positions: cost.position_budget }
    }
}

/// The price.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Price {
    /// Each list's length, in [`LISTS`]' order, as [`Shape::lists`] counts
    /// them.
    pub lists: [usize; LISTS.len()],
    /// The signed body's bytes.
    pub body: usize,
    /// The distinct draft-native positions.
    pub values: u64,
    /// The units the board counted the re-insert as; zero where the board
    /// was not asked.
    pub units: u64,
    /// The in-lock reads, as the board priced them; zero where the board
    /// was not asked.
    pub reads: usize,
    /// The entries' reads over the homes, as the board priced them, a term
    /// of `reads`; zero where the board was not asked.
    pub entry_reads: u64,
    /// The staged bytes, as the board priced them; zero where the board was
    /// not asked.
    pub bytes: u64,
    /// The budgets the board answered beside its figures; none where the
    /// board was not asked.
    pub budgets: Option<Budgets>,
    /// Every term past its cap, with how far past.
    pub over: Vec<(Term, u64)>,
}

impl Price {
    /// Whether the request is within every cap.
    pub fn admits(&self) -> bool {
        self.over.is_empty()
    }

    /// Returns the price of a request of `shape` the board prices at `cost`.
    ///
    /// The lists and the body are judged against the caps a frame must be
    /// inside to parse ([`Shape::over`]), and every other term against the
    /// budget the board answered for it, whatever number that is: the shape's
    /// distinct positions against `position_budget`, the board's units against
    /// `unit_budget`, its reads ([`PublishCost::reads`]) against
    /// `read_budget`, the entries' reads among them
    /// ([`PublishCost::entry_reads`]) against `entry_budget`, its staged bytes
    /// against `byte_budget`. The budgets are kept beside the figures as
    /// answered ([`Price::budgets`]). `None` is a request the board was not
    /// asked about, a list or its body already past a cap: its values and its
    /// units are judged against nothing, there being no budget to hold them
    /// to, and it carries none.
    pub fn of(shape: &Shape, cost: Option<&PublishCost>) -> Price {
        let mut over = shape.over();
        let (mut units, mut reads, mut entry_reads, mut bytes) = (0u64, 0u64, 0u64, 0u64);
        if let Some(cost) = cost {
            (units, reads, entry_reads, bytes) = (cost.units, cost.reads(), cost.entry_reads(), cost.staged_bytes);
            for (term, figure, budget) in [
                (Term::Values, shape.values, cost.position_budget),
                (Term::Units, units, cost.unit_budget),
                (Term::Reads, reads, cost.read_budget),
                (Term::Entries, entry_reads, cost.entry_budget),
                (Term::Bytes, bytes, cost.byte_budget),
            ] {
                if figure > budget {
                    over.push((term, figure - budget));
                }
            }
        }
        Price { lists: shape.lists, body: shape.body, values: shape.values, units, reads: usize::try_from(reads).unwrap_or(usize::MAX), entry_reads, bytes, budgets: cost.map(Budgets::of), over }
    }
}

/// Returns the distinct positions the draft-native ispans name — the store's
/// count of the positions a shot re-inserts, a position two ispans name
/// counted once — over every named draft: the positions of two drafts are
/// distinct addresses, so each draft's are counted on its own chain and
/// summed. The board states the budget they are held to; how many units
/// they are staged as it counts itself, off the stored values.
pub fn distinct_draft_positions(ispans: &[Ispan], drafts: &[Address]) -> u64 {
    let mut total = 0u64;
    for draft in drafts {
        let mut ranges: Vec<(u64, u64)> = ispans.iter().filter(|r| r.origin == *draft).map(|r| (r.i_start, r.reach())).collect();
        ranges.sort_unstable();
        let mut cursor = 0u64;
        for (lo, hi) in ranges {
            let lo = lo.max(cursor);
            if hi > lo {
                total += hi - lo;
                cursor = hi;
            }
        }
    }
    total
}
