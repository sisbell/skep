//! PUBLISH, the shot (PUB-2.33): a published document's next member.
//!
//! The member is born published in one commit from the ispans the client
//! supplied. Here too are its admission ([`shot_admission`]), its checks
//! through the source gate, offered to a door as a query — and `SettledIspan`,
//! the one value its source gate, existence check and placement each walk;
//! THE COUNT OF ITS UNITS ([`Shot::reinserted_units`], answering
//! [`ReinsertedUnits`]): what the shot's re-insert comes to over a world's
//! stored content — the atoms and the maximal byte-runs of the unminted
//! portions of its draft-native ispans, each two staged records — counted
//! before anything is staged and returned with the parts counted
//! ([`UnitParts`]), so the staging places them and reads no piece again;
//! the one count the shot, the entry frame's composer, the media door and
//! the publication's price each ask, under the one bound [`ReinsertWorld`];
//! [`PublishWorld`], the bound the shot's staging needs, exported so a
//! composite in another crate names it and nothing beneath it; and
//! [`MintedIspan`], the pairing of a piece of a draft-native ispan with the fresh
//! ispan it was placed as — minted for it, or minted for an earlier ispan of the
//! shot and placed by reference — which [`stage_publish`] returns beside the
//! member.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::Arc;

use num_traits::Zero;
use skep_address::{Address, Nat};
use skep_content::{ContentStore, ContentStretch, ContentWrite, HasContent, Piece, Val};
use skep_kernel::{Seq, Staging, TxnError, WorldState};
use skep_namespace::{first_version_address, HasM3, M3Rec, M3State};

use super::{
    allocate_for_placement, allocate_stretch_for_placement, head_lock_key, past_list_cap,
    Vstream, MAX_PLACED_ISPANS, MAX_REINSERTED_UNITS, MAX_REINSERTED_VALUES,
};
use crate::chain::{birth_version, published_target, trunk_head, trunk_of};
use crate::error::PublishError;
use crate::ownership::{gate_write, Caller};
use crate::ispan::Ispan;
use crate::ispan_list::{extend_or_push_ispan, IspanView};
use crate::ispan_union::IspanUnion;
use crate::shot::{ispan_origin_document, Shot};
use crate::state::{M5Rec, ShotTerms};
use crate::HasM5;

/// One part of a draft-native ispan's re-insert: ONE UNIT, two staged records.
///
/// It is copied out of the content slice by the count
/// ([`Shot::reinserted_units`]), before the shot's first stage: a maximal
/// run of single-byte values — consecutive `Piece::Bytes`, and every
/// one-byte `Piece::Value` among them (the length test: the wire canonicalizes
/// a one-byte atom to its per-byte form, so the member's bytes and positions
/// are unchanged) — or any other value, an atom of two bytes or more or an
/// empty value, its `Val` cloned (a refcount bump). The count completes into
/// an ordered list of these before anything is staged, because the pieces
/// borrow the content slice and every stage takes `&mut Staging` and must
/// read the working slice after each push; bounded by the ispans' widths in
/// bytes, under [`MAX_REINSERTED_VALUES`], plus one `Val` handle per other
/// value, under [`MAX_REINSERTED_UNITS`].
enum Part {
    Ispan(Vec<u8>),
    Atom(Val),
}

/// The world [`Shot::reinserted_units`] reads: M4's slice, as one name.
///
/// The count reads the stored pieces of the named drafts' ispans and nothing
/// else — no registry, no arrangement, and it stages no record — so any
/// world lending its content slice answers it. Blanket-implemented, and
/// exported for [`PublishWorld`]'s reason: a caller in another crate that
/// asks the count of a snapshot it holds — the link store's price of a
/// publication, read ahead of the transaction — names this one bound and
/// takes no edge to the content crate for it.
pub trait ReinsertWorld: HasContent {}
impl<W: HasContent> ReinsertWorld for W {}

/// How many units a re-insert holds, and the bytes they hold.
///
/// `units` counts the parts as the staging splits them — an atom, or a
/// maximal run of single-byte values inside one unminted portion — each two
/// staged records; `bytes` is the units' own bytes summed, a byte-run's its
/// width and an atom's its length, which is what the staged records carry
/// past their fixed part. So a caller pricing the re-insert prices
/// `units × (a unit's fixed bytes) + bytes`, and reads no content itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UnitTally {
    /// The units: atoms and maximal byte-runs.
    pub units: u64,
    /// The bytes those units hold: each byte-run's width, each atom's length.
    pub bytes: u64,
}

/// The units of a shot's re-insert with the parts the staging places.
///
/// It is what [`Shot::reinserted_units`] returns where the re-insert is
/// within both budgets and every value stands: each unminted portion of the
/// shot's draft-native ispans, in placement order, as the parts the count
/// split it into — each byte-run's bytes, copied once, each atom's `Val`
/// handle. [`stage_publish`] stages from them, so the commit reads each
/// portion's stored pieces once, at the count; a caller that asked the
/// count of a snapshot reads the tally ([`UnitParts::tally`]) and, where it
/// judges the values themselves, the atoms ([`UnitParts::atoms`]). `Debug`
/// renders the counts, never a byte.
pub struct UnitParts {
    /// Each unminted portion, in placement order: the piece of the
    /// draft-native ispan it is, and its parts in I-order.
    portions: VecDeque<(Ispan, Vec<Part>)>,
    tally: UnitTally,
}

impl UnitParts {
    /// Returns the units counted and the bytes they hold.
    pub fn tally(&self) -> UnitTally {
        self.tally
    }

    /// Returns every atom the re-insert mints, in placement order.
    ///
    /// They are the values that are not single bytes — two bytes or more, or
    /// empty — each distinct draft identity once, as the commit mints it: an
    /// ispan named twice lends its atoms once. The single bytes are not lent:
    /// a caller judging values by their form — the media door, whose cells
    /// are atoms — has nothing to read in one.
    pub fn atoms(&self) -> impl Iterator<Item = &Val> + '_ {
        self.portions.iter().flat_map(|(_, parts)| parts).filter_map(|part| match part {
            Part::Atom(value) => Some(value),
            Part::Ispan(_) => None,
        })
    }

    /// Takes the parts of the next unminted portion, which is `piece`.
    ///
    /// # Panics
    ///
    /// Panics where the placement meets an unminted portion the count did
    /// not meet at that place: the two walk one request's draft-native ispans
    /// in one order and split each by one rule
    /// (`MintedIdentity::portions_of`, whose unminted pieces turn on the
    /// positions noted and never on where they landed), so they meet the
    /// same portions.
    fn take(&mut self, piece: &Ispan) -> Vec<Part> {
        let (counted, parts) = self
            .portions
            .pop_front()
            .expect("the count met every unminted portion the placement meets, in its order");
        assert_eq!(&counted, piece, "the count and the placement split an ispan by one rule");
        parts
    }
}

/// `UnitParts { portions: 2, units: 3, bytes: 40 }`: the counts.
///
/// It never shows a byte.
impl fmt::Debug for UnitParts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnitParts")
            .field("portions", &self.portions.len())
            .field("units", &self.tally.units)
            .field("bytes", &self.tally.bytes)
            .finish()
    }
}

/// What a shot's re-insert comes to over one world's stored content:
/// [`Shot::reinserted_units`]'s answer.
///
/// One of four, the first that holds in the count's own order — the
/// positions' arithmetic, then the walk of the unminted portions in
/// placement order, which stops at the first unit past the budget or the
/// first position holding no value, whichever it meets first.
#[derive(Debug)]
pub enum ReinsertedUnits {
    /// The distinct positions pass [`MAX_REINSERTED_VALUES`].
    ///
    /// Request arithmetic ([`Shot::reinserted_values`]): no stored piece was
    /// read, and no unit counted. The store refuses such a shot
    /// `TooManyValues`.
    PastPositions,
    /// The units pass [`MAX_REINSERTED_UNITS`].
    ///
    /// The count stopped at the piece that opened the unit past the budget,
    /// so the tally's `units` is the budget plus one — a lower bound on the
    /// units the ispans hold, never their number — and its `bytes` what the
    /// units inside the budget hold as far as they were read, nothing of the
    /// piece that passed it. The store refuses such a shot `TooManyUnits`.
    PastUnits(UnitTally),
    /// A position a draft-native ispan names holds no value.
    ///
    /// The walk stopped there, and the tally is what it counted ahead of
    /// that position: nothing of a missing value is a unit, the store
    /// staging nothing for a shot it refuses `DanglingSource`.
    Missing(UnitTally),
    /// Every unminted portion read whole, within both budgets: the units,
    /// with the parts the staging places.
    Counted(UnitParts),
}

impl ReinsertedUnits {
    /// Returns the units counted and the bytes they hold, as far as the
    /// count went.
    ///
    /// The whole re-insert's where it was counted whole; nothing where the
    /// positions' arithmetic refused it ahead of every read; the budget
    /// plus one where the units passed it; what stands ahead of a missing
    /// value where one stopped the walk.
    pub fn tally(&self) -> UnitTally {
        match self {
            ReinsertedUnits::PastPositions => UnitTally::default(),
            ReinsertedUnits::PastUnits(tally) | ReinsertedUnits::Missing(tally) => *tally,
            ReinsertedUnits::Counted(parts) => parts.tally(),
        }
    }
}

/// The world the shot's staging needs: what [`stage_publish`] reads and the
/// records it stages, as one name.
///
/// It stands for `publish`'s own bound — M3 read (the registration, the
/// mints), M4 read (the existence walk, the re-insert's bytes) and M5 read
/// (the base's tail, the member's placement), with the records the staging
/// pushes liftable into the world's own: an M3 mint, a content write or
/// stretch, an M5 placement. Blanket-implemented, so every world meeting it
/// has it — the engine's, and any test world of the three slices. Exported so
/// a composite that stages the shot inside a transaction of its own in
/// another crate (the link store's publication, which mints the shot's
/// correspondence records beside the member — the link-sets design §5.7)
/// names this one bound and takes no edge to the content crate for it.
pub trait PublishWorld:
    WorldState<Record: From<M5Rec> + From<M3Rec> + From<ContentWrite> + From<ContentStretch>>
    + HasM5
    + HasM3
    + HasContent
{
}
impl<W> PublishWorld for W where
    W: WorldState<Record: From<M5Rec> + From<M3Rec> + From<ContentWrite> + From<ContentStretch>>
        + HasM5
        + HasM3
        + HasContent
{
}

/// One piece of a draft-native ispan the shot placed, beside the fresh ispan it
/// was placed as, the draft whose identity it was, and the `ispans` entry it
/// came from.
///
/// `from` is a piece of a draft-native ispan — a whole ispan, or the part of one
/// — at the draft's own addresses, and `to` the ispan of fresh identity it
/// stands as in the member, under the content chain of the document the shot
/// names: the two of one width, so a position of either maps onto the other
/// by its offset (the link-sets design §5.5's "`from` and `to` of one
/// width"). `home` is the named draft the piece's identity was — the document
/// `from`'s own start settles (`ispan_origin_document`, the classifier), one of
/// [`Shot::named_drafts`] — the home of the correspondence record a composite
/// mints for the piece (A-328: each record homed in the draft whose identity
/// the piece was), settled once here beside the ispan, since a caller outside
/// this crate cannot ask the classifier. `minted` says how the piece was
/// placed: `true` where this entry re-inserted it, minting `to` for it — the
/// piece the shot met for the first time, which the correspondence record
/// homed in `home` names as its two spans — and `false` where an earlier ispan
/// of the shot had minted the identity and this entry placed the piece by
/// reference to it, `to` then the same piece of that earlier fresh ispan (the
/// design's "a later occurrence of a minted identity with the first's fresh
/// ispan"), which no record names again. `index` is the `ispans` entry the piece
/// is a part of, so a re-window of the rendering draft at that entry's kept
/// place finds every piece it places there, the referenced ones with the
/// minted.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MintedIspan {
    /// The draft-native piece, at the draft's own addresses.
    pub from: Ispan,
    /// The fresh ispan it stands as in the member, at the edition's addresses.
    pub to: Ispan,
    /// The named draft whose identity the piece was — `from`'s origin
    /// document — the home of the piece's correspondence record.
    pub home: Address,
    /// The position in the shot's `ispans` of the entry the piece is a part of.
    pub index: usize,
    /// Whether this entry minted `to` for the piece, or placed the piece by
    /// reference to an identity an earlier entry minted.
    pub minted: bool,
}

/// The pairing [`stage_publish`] returns: every piece of every draft-native
/// ispan the shot placed, in placement order — `ispans`' order, each ispan's pieces
/// in I-order, tiling the ispan from its start — each beside the fresh ispan it
/// was placed as, with its `ispans` entry and whether the entry minted it.
///
/// A list and not an index into the member's ispans, because the placement
/// coalesces: the member holds I-adjacent fresh ispans as one ispan, and a
/// by-reference ispan beside a fresh one merges with it where they are
/// adjacent, so the member's `k`-th ispan is not the `k`-th ispan of the request
/// once any two coalesce, and a caller pairing by index would pair a draft
/// ispan with an ispan that holds other identity too (the S-gate's ruling). The
/// entries of one `ispans` index are consecutive, in I-order, and their `from`
/// pieces tile that ispan from its start: the first's `from` opens at the ispan's
/// start and each next one at the previous one's reach, so a piece's offset
/// into its ispan is the widths of the entry's pieces before it, summed. Empty
/// for a shot that names no draft or re-inserts nothing.
pub type Pairing = Vec<MintedIspan>;

/// How one draft-native ispan is placed, piece by piece, once the identities
/// the shot already minted are taken out of it.
///
/// EACH DRAFT IDENTITY ONCE PER SHOT (the link-sets design §5.7): a position
/// an earlier ispan of the shot minted is placed by reference to the fresh ispan
/// it became; the rest is minted. An ispan that overlaps an earlier one in part
/// splits into the two kinds, in I-order.
enum Portion {
    /// A piece an earlier ispan minted: the draft-native piece, and the fresh
    /// ispan to place by reference for it.
    Referenced { from: Ispan, to: Ispan },
    /// A piece no earlier ispan minted: the draft-native ispan to re-insert.
    Unminted(Ispan),
}

/// The draft identities this shot has minted so far, with where each landed.
///
/// Keyed by the content chain the draft identity lies on — every component
/// of its address but the ordinal — and then by the piece's first ordinal:
/// its width and the fresh ispan's start. The pieces of one chain never
/// overlap, since each was minted for exactly the positions no earlier piece
/// held, so the pieces an ispan overlaps are contiguous in ordinal order and
/// one range walk finds them: `O(log n)` per ispan plus its overlaps, `n` the
/// pieces minted so far, bounded by the request's ispans.
#[derive(Default)]
struct MintedIdentity {
    chains: BTreeMap<Vec<Nat>, BTreeMap<Nat, (Nat, Address)>>,
}

/// Returns a content address as its chain (every component but the last)
/// and its ordinal — the key [`MintedIdentity`] files a piece under.
fn chain_and_ordinal(a: &Address) -> (Vec<Nat>, Nat) {
    let mut chain: Vec<Nat> = a.tumbler().iter().cloned().collect();
    let ord = chain.pop().expect("a tumbler is nonempty");
    (chain, ord)
}

impl MintedIdentity {
    /// Returns how `ispan`, a draft-native ispan, is placed: by reference where
    /// an earlier ispan of the shot minted the identity, minted elsewhere —
    /// the portions in I-order, which is the order they take in the member.
    fn portions_of(&self, ispan: &Ispan) -> Vec<Portion> {
        let (chain, start) = chain_and_ordinal(ispan.i_start());
        let reach = &start + ispan.width();
        // The pieces minted on this chain that overlap `[start, reach)`,
        // ascending: those starting below the reach, walked back while they
        // still reach past the start — contiguous, the pieces being disjoint.
        let mut covered: Vec<(Nat, Nat, Address)> = Vec::new(); // (lo, hi, fresh at lo)
        if let Some(pieces) = self.chains.get(&chain) {
            for (first, (width, fresh)) in pieces.range(..reach.clone()).rev() {
                let piece_reach = first + width;
                if piece_reach <= start {
                    break;
                }
                let lo = if *first > start { first.clone() } else { start.clone() };
                let hi = if piece_reach < reach { piece_reach } else { reach.clone() };
                let fresh_at_lo =
                    Ispan::new(fresh.clone(), width.clone()).expect("a minted piece's fresh ispan").addr_at(&(&lo - first));
                covered.push((lo, hi, fresh_at_lo));
            }
        }
        covered.reverse();
        let mut portions = Vec::new();
        let mut cursor = start.clone();
        let piece = |lo: &Nat, hi: &Nat| -> Ispan {
            Ispan::new(ispan.addr_at(&(lo - &start)), hi - lo)
                .expect("a nonempty piece of an ispan starts at a full element position")
        };
        for (lo, hi, fresh_at_lo) in covered {
            if cursor < lo {
                portions.push(Portion::Unminted(piece(&cursor, &lo)));
            }
            portions.push(Portion::Referenced {
                from: piece(&lo, &hi),
                to: Ispan::new(fresh_at_lo, &hi - &lo).expect("a piece of a fresh ispan is an ispan"),
            });
            cursor = hi;
        }
        if cursor < reach {
            portions.push(Portion::Unminted(piece(&cursor, &reach)));
        }
        portions
    }

    /// Notes that `piece`, a draft-native ispan of `home`'s identity no earlier
    /// ispan had minted, was re-inserted as `fresh` — the ispans its re-insert
    /// allocated, in order, of the piece's width together — for the `ispans`
    /// entry at `index`, and appends the pairing of each.
    fn note(&mut self, piece: &Ispan, fresh: &[Ispan], home: &Address, index: usize, pairing: &mut Pairing) {
        let (chain, first) = chain_and_ordinal(piece.i_start());
        let pieces = self.chains.entry(chain).or_default();
        let mut offset = Nat::zero();
        for to in fresh {
            let from = Ispan::new(piece.addr_at(&offset), to.width().clone())
                .expect("a piece of a draft-native ispan is an ispan");
            pieces.insert(&first + &offset, (to.width().clone(), to.i_start().clone()));
            offset = &offset + to.width();
            pairing.push(MintedIspan { from, to: to.clone(), home: home.clone(), index, minted: true });
        }
        debug_assert_eq!(&offset, piece.width(), "the fresh ispans are the piece's width together");
    }

    /// Notes that `piece` will be minted, where nothing is placed: the
    /// count's note ([`Shot::reinserted_units`]).
    ///
    /// The piece stands in for the fresh ispan it will become, which the
    /// count never reads: what [`portions_of`](MintedIdentity::portions_of)
    /// answers as unminted turns on the positions noted alone — the gaps
    /// between them — and never on where they landed, so the count and the
    /// placement, noting the same positions in the same order, split every
    /// later ispan into the same unminted pieces.
    fn note_counted(&mut self, piece: &Ispan) {
        let (chain, first) = chain_and_ordinal(piece.i_start());
        self.chains.entry(chain).or_default().insert(first, (piece.width().clone(), piece.i_start().clone()));
    }
}

/// Why the count's walk of one portion stopped short of its parts.
enum Stopped {
    /// The piece just read opened the unit past the budget.
    PastUnits,
    /// A position of the portion holds no value.
    Missing,
}

/// Reads one unminted portion's stored pieces into its parts, counting each
/// unit into `tally` as it opens.
///
/// It is the one walk of a draft-native ispan's stored pieces — M4's run
/// read, one predecessor lookup and then piece by piece — and the one
/// place a unit is told: every `Bytes` piece and every one-byte `Value`
/// extends the pending byte-run, opening it where none is pending; every
/// other `Value` (an atom of two bytes or more, or an empty one) closes it
/// and is a unit of its own, its `Val` taken by clone. The byte-run still
/// pending at the portion's end closes there, so a run never joins the next
/// portion's. `steps` is charged one for every stored piece read.
///
/// # Errors
///
/// [`Stopped::PastUnits`] at the piece that opens a unit past
/// [`MAX_REINSERTED_UNITS`], nothing read past it; [`Stopped::Missing`]
/// where the walk ends short of the portion's width. `tally` holds what was
/// counted to there either way.
fn portion_parts(
    content: &ContentStore,
    piece: &Ispan,
    tally: &mut UnitTally,
    steps: &mut impl FnMut(u64),
) -> Result<Vec<Part>, Stopped> {
    let mut pieces = content.pieces(piece.i_start().tumbler(), piece.width());
    let mut parts: Vec<Part> = Vec::new();
    let mut pending: Vec<u8> = Vec::new();
    for value in pieces.by_ref() {
        steps(1);
        // The length test: a one-byte value is a per-byte value, and joins
        // the run.
        let bytes = match value {
            Piece::Bytes(bytes) => Some(bytes),
            Piece::Value(v) if v.len() == 1 => Some(v.as_bytes()),
            Piece::Value(_) => None,
        };
        // A unit opens at an atom, and at a byte no ispan is pending for.
        if bytes.is_none() || pending.is_empty() {
            tally.units += 1;
            if tally.units > MAX_REINSERTED_UNITS as u64 {
                return Err(Stopped::PastUnits);
            }
        }
        match (bytes, value) {
            (Some(bytes), _) => {
                tally.bytes = tally.bytes.saturating_add(bytes.len() as u64);
                pending.extend_from_slice(bytes);
            }
            (None, Piece::Value(v)) => {
                if !pending.is_empty() {
                    parts.push(Part::Ispan(std::mem::take(&mut pending)));
                }
                tally.bytes = tally.bytes.saturating_add(v.len() as u64);
                parts.push(Part::Atom(v.clone()));
            }
            (None, Piece::Bytes(_)) => unreachable!("a `Bytes` piece is a run of single bytes"),
        }
    }
    if !pieces.covered() {
        return Err(Stopped::Missing);
    }
    if !pending.is_empty() {
        parts.push(Part::Ispan(pending));
    }
    Ok(parts)
}

impl Shot {
    /// Returns what this shot's re-insert comes to over `world`'s stored
    /// content: THE UNITS it would stage, counted before anything is.
    ///
    /// A unit is an atom or a maximal run of single-byte values, two staged
    /// records each ([`MAX_REINSERTED_UNITS`]). This is their count's one
    /// spelling, as [`reinserted_values`](Shot::reinserted_values) is the
    /// positions': the shot asks it before it stages a record and stages
    /// from what it returns, and a caller ahead of the shot — the entry
    /// frame's composer, the media door, the publication's price — asks it
    /// of the snapshot it holds, so no refusal of theirs and the store's
    /// can part.
    ///
    /// **The order, and what stops it.** First the positions, by request
    /// arithmetic: where the distinct positions the draft-native ispans name
    /// pass [`MAX_REINSERTED_VALUES`] the answer is
    /// [`ReinsertedUnits::PastPositions`] and no stored piece is read. Then
    /// THE UNMINTED PORTIONS, found by arithmetic as the placement will meet
    /// them — the draft-native ispans in the order given
    /// ([`reinserted_ispans`](Shot::reinserted_ispans)), each cut around the
    /// positions an earlier ispan of the shot mints, EACH DRAFT IDENTITY ONCE
    /// PER SHOT — and each portion's stored pieces walked once, in that
    /// order, by M4's run read: consecutive single-byte pieces, `Bytes` or
    /// one-byte values, are one unit, since the staging extends one buffer
    /// across them, and every other value is one; a byte-run ends with its
    /// portion and never joins the next portion's, the staging placing each
    /// portion apart. The walk stops at the first piece that opens a unit
    /// past [`MAX_REINSERTED_UNITS`] ([`ReinsertedUnits::PastUnits`], the
    /// tally the budget plus one: a lower bound) or at the first position
    /// holding no value ([`ReinsertedUnits::Missing`], the tally what stands
    /// ahead of it — a missing value is no unit, and the store answers
    /// `DanglingSource` for it), whichever it meets first. Otherwise every
    /// portion was read whole and the answer is
    /// [`ReinsertedUnits::Counted`], the units with their parts.
    ///
    /// Counted over the unminted portions and nowhere else: over the union
    /// of the ispans' I-extents the units would come short — `n − 1`
    /// one-position ispans and then one ispan over all of them are one byte-run
    /// to the union and `2n − 1` units staged, each portion being placed
    /// apart.
    ///
    /// **Cost, and who owns it.** The arithmetic's, `O(n log n)` in the
    /// draft-native ispans, then one step for every stored piece of every
    /// unminted portion — the pieces, never the units: a portion written a
    /// byte an insert is one unit after a walk of all its pieces. So the
    /// budget on the units stops the count and not the walk, which
    /// [`MAX_REINSERTED_VALUES`] bounds: at most that many pieces, each at
    /// least one position wide. `steps` is charged one for every stored
    /// piece read, and nothing for the arithmetic; a caller that counts
    /// nothing hands it a count that compiles away. The byte-runs' bytes
    /// are copied once, at most that many bytes.
    ///
    /// It reads `world`'s content slice and nothing else. The values it
    /// reads are the named drafts': a caller that may not read a named draft
    /// has no business asking, and the shot's own admission — ω of every
    /// named draft — stands ahead of the shot's ask.
    pub fn reinserted_units<W: ReinsertWorld>(&self, world: &W, steps: &mut impl FnMut(u64)) -> ReinsertedUnits {
        let content = world.content();
        // The positions first, by arithmetic: past them nothing is read.
        if self.reinserted_values() > Nat::from(MAX_REINSERTED_VALUES) {
            return ReinsertedUnits::PastPositions;
        }
        let mut minted = MintedIdentity::default();
        let mut portions: VecDeque<(Ispan, Vec<Part>)> = VecDeque::new();
        let mut tally = UnitTally::default();
        for ispan in self.reinserted_ispans() {
            for portion in minted.portions_of(ispan) {
                let Portion::Unminted(piece) = portion else { continue };
                match portion_parts(content, &piece, &mut tally, steps) {
                    Ok(parts) => {
                        minted.note_counted(&piece);
                        portions.push_back((piece, parts));
                    }
                    Err(Stopped::PastUnits) => return ReinsertedUnits::PastUnits(tally),
                    Err(Stopped::Missing) => return ReinsertedUnits::Missing(tally),
                }
            }
        }
        ReinsertedUnits::Counted(UnitParts { portions, tally })
    }
}

impl<W> Vstream<'_, W>
where
    W: PublishWorld, // reads M3 (registration, mints) + M4 (writes, and the shot's byte reads) + M5; stages M3Rec + ContentWrite/ContentStretch + M5Rec
{
    /// Appends the next member of `doc`'s chain, born published, in one commit.
    ///
    /// PUBLISH, the shot (PUB-2.33), takes the member's arrangement from the
    /// client-supplied ispans of `shot` (PUB-8.1) and from nothing any draft
    /// holds at commit. Returns the member's address and the commit `Seq`.
    /// The birth version (PUB-2.34) is minted by this same composite — in the
    /// birth shape, `shot.base` absent, or off the memberless document named
    /// as its own base (the destination, below).
    ///
    /// **Destination** (PUB-2.37, PUB-2.39, PUB-2.55): the next member of the
    /// chain anchored at the base, decided at commit — the trunk's next member
    /// (`mint_version(trunk_of(doc))`, `D.4`) when the base is still the trunk
    /// head ([`trunk_head`], the head every floating reader answers from, read
    /// before the member is minted), the base's own daughter
    /// (`mint_version(base)`, `D.3.1`) when it is not. Two shots racing off
    /// one head both commit, the first on the trunk and the second as the
    /// head's daughter (PUB-2.44); nothing is positionally applied to an
    /// advanced head and nothing is refused for want of a base (PUB-2.38). A
    /// memberless document is its own base, and the base absent is the birth
    /// shape (PUB-2.34); while the chain is empty either form mints the birth
    /// version, the chain's first member `D.1`. Once a member exists the two
    /// part: the document itself named as the base — a draft begun before
    /// any version — is a base like any member's, and the shot lands as the
    /// FIRST member's daughter (`mint_version(D.1)`, `D.1.1`), the anchor
    /// [`birth_version`]; the base absent names nothing to land under, and
    /// the shot is refused `BaseSuperseded` — the one shape that code names.
    /// The two are one destination and not one arrangement: with no base
    /// there is no extent and so no carried tail, and a deposit that landed
    /// in the memberless document after the render stays in the pre-chain
    /// arrangement the member supersedes. A client wanting the deposit cell
    /// honored at birth names the document itself as its base, with the
    /// extent its render took; so does a draft begun before any version,
    /// whose extent and carried tail are read against the document's own
    /// pre-chain arrangement, the one its copy was taken from, never the
    /// head's.
    ///
    /// **The member's arrangement** (PUB-2.40, PUB-2.41, PUB-2.42): each
    /// supplied ispan by its origin document — the trunk (PUB-2.15) of the
    /// document that minted its addresses, which the ispan's own start settles
    /// (`document_of` then `trunk_of`) and the client's stated `origin` must
    /// project to. The document's own I-space (its own content chain or any
    /// member's) is placed by reference; a NAMED draft's — the rendering
    /// `draft`'s or an `also` draft's, the family rule
    /// [`Shot::is_draft_native`] states — is re-inserted as fresh identity
    /// under the document's own I-space, each maximal run of single-byte
    /// values as one stretch and each atom as its own value through INSERT's
    /// own allocation steps (`allocate_stretch_for_placement`,
    /// `allocate_for_placement`), the bytes read at the draft's addresses by
    /// M4's run read — a byte read, never an arrangement read — so the
    /// committed member references no address of any named draft; any other
    /// document's stays a window, answering its origin. The three families are
    /// disjoint under [`Shot`]'s precondition on the named drafts; a named
    /// draft inside `doc`'s chain moves the document's own ispans into the
    /// drafts' family, as `Shot` states. The ispans are placed in the order given, then the base's
    /// post-render deposits after them: a published member changes only by
    /// exempt deposits appended at fresh positions (PUB-2.43 — the
    /// append-only edition these operations keep, as [`Vstream`] states), so
    /// its positions past `base.extent` — the extent the staged copy took,
    /// which the client states and M5 refutes only when it exceeds the base's
    /// count ([`Base`](crate::Base) states the obligation) — are exactly the
    /// deposits the render post-dates, asked of the base's arrangement, which
    /// knows its own extent, and carried unchanged (PUB-2.45, PUB-2.67). What
    /// the shot un-arranges is what the stager un-arranged and nothing else.
    /// One [`M5Rec::ShotPlace`] journals the whole arrangement at ordinal 1 —
    /// the fold appends every placed ispan's I-extent to R (J1★), the
    /// by-reference ispans as COPY's are and the fresh ones as INSERT's — and
    /// the shot's terms ([`ShotTerms`]; signed-ops D25): where the client's
    /// ispans end — Σ width of its ispans, the boundary the ispan-list erases
    /// whenever the last of them and the carried tail are I-adjacent — and the
    /// request's own base with its extent, both absent in the birth shape,
    /// the base recorded as named and never read off the member's address
    /// (skep #1111) — and the draft whose base
    /// the shot moves ([`Shot::moves_base_of`]: the rendering `draft`'s
    /// document, where the shot is that draft's own publication), at which
    /// the fold moves that draft's recorded base to the member minted and
    /// its extent to the member's whole count (the staging act, B3-S10;
    /// BASE★ on [`M5State`](crate::M5State)), so the draft's next shot lands
    /// after the member it just made. A shot setting `keep_base` names no
    /// draft there and moves no base: the rendering draft stands behind the
    /// member, as an `also` draft does (skep #944). Nothing here reads the
    /// record against the request's own `base`, which stays the client's
    /// statement. The record
    /// is pushed for every member the shot mints, an empty placement
    /// included, since the terms exist whatever the placement holds; an
    /// empty one leaves the member reading as the lazy empty arrangement —
    /// and a birth version so minted with its birth extent noted at zero. The member's link subspace
    /// starts empty either way: the shot places content alone, and a link
    /// seated in the base stays the base's — a link is arranged only in its
    /// home document (CL-OWN, PUB-2.12), and the member is a home no link has
    /// yet. A later link write may name the member as its `home`, and then
    /// seats its link in the member's own link subspace, as in any document's
    /// (CL-OWN).
    ///
    /// **Where the fresh identity lands** (PUB-2.40), stated because a reader
    /// the ack does not tell reads it back. The values
    /// [`Shot::reinserted_ispans`](crate::Shot::reinserted_ispans) names —
    /// [`Shot::reinserted_values`](crate::Shot::reinserted_values) of them,
    /// EACH DRAFT IDENTITY ONCE PER SHOT (the link-sets design §5.7), across
    /// every named draft: in `ispans`' order the shot mints a draft-native
    /// position the first time it meets it and places every later occurrence
    /// of it, whole or in part, by reference to the fresh identity it minted,
    /// an ispan overlapping an earlier one in part splitting into a referenced
    /// piece and a minted piece — are minted in that order, one after
    /// another, under the content chain of the document `doc` projects to
    /// (the member's own trunk), and the commit mints nothing else under that
    /// content chain: the member itself is minted on a version chain, and the
    /// correspondence records a composite stages beside the shot are link
    /// mints in the named drafts. Each content mint takes the content chain's next
    /// ordinal (`M3State::mint_content`, `M3State::mint_content_range`), the
    /// fact INSERT's one ispan rests on too, so in the world the commit leaves
    /// they are that content chain's last `reinserted_values()` addresses,
    /// just below its frontier (`M3State::next_content_address`) — where
    /// skep-media's cell index reads them, off the commit's own world, to
    /// enter any reference cell among them. A later content mint under that
    /// content chain moves its frontier past them. So one draft identity has
    /// one fresh identity in the member, and words the draft holds as one
    /// text stay one text in the edition; the signed body is unchanged, a
    /// value stretch being spelled by its values however its positions were
    /// placed. Which draft piece became which fresh ispan — minted for it, or
    /// placed by reference to the first's — is [`stage_publish`]'s to return
    /// ([`Pairing`]).
    /// `the_values_a_shot_says_it_reinserts_are_the_values_its_commit_writes`
    /// pins the order, the content chain, the once-per-identity rule and the
    /// "nothing else", and
    /// `a_shot_judges_every_address_it_names_as_the_document_it_projects_to`
    /// the content chain of a shot a member names.
    ///
    /// `readable(world, origin_doc)` answers whether the shooter may read
    /// `origin_doc`; `true` admits it. M5 hands it the transaction's working
    /// world — the world in which `publish` has just found `origin_doc`
    /// registered — and asks only about an origin document (PUB-2.15): once
    /// per distinct origin document, in ispan order, skipping the document's
    /// own and every ispan the base already arranges. Because it is never asked
    /// of a world that has not registered what it is asked about, a predicate
    /// that is fail-open on an unregistered address (PUB-7.5), and that reads
    /// the world it is handed, cannot decide the gate.
    ///
    /// **Precondition** on `readable`, two clauses the composite cannot check.
    /// First, it answers off the world it is handed, as a function of that
    /// world and the origin document it is asked about — the same pair always
    /// answered alike. The guarantee above holds only for a predicate that
    /// reads that world: one that answers from a world captured before this
    /// transaction — an M2 snapshot, or a consult that ignores its argument —
    /// may be asked about an origin its world never registered, where a
    /// fail-open predicate admits it. And [`shot_admission`]'s one answer
    /// holds only for a predicate that answers each pair alike. Second, it
    /// runs inside this op's transaction, under M2's applier lock, so it
    /// inherits `transact`'s precondition: it must not call `transact` on this
    /// kernel (see Panics, below), and every other writer waits while it
    /// answers.
    ///
    /// **Locks.** The chain's head key (`head_lock_key(doc)`, the trunk's
    /// `version_lock_key`), `content_lock_key(trunk_of(doc))` (the
    /// fresh-identity mints), and the base's own version key when the base is
    /// a member — the daughter chain's frontier, taken since which chain the
    /// member joins is decided inside — or the first member's (`D.1`'s) when
    /// the base is the bare document, taken whether or not the chain holds a
    /// member yet: the caller cannot know, and while the chain is empty the
    /// shot mints `D.1` itself under the head key every shot takes. Every
    /// origin is read off the transaction's working world; no origin is
    /// locked (a window is a reference).
    ///
    /// A member address given as `doc` is gated as named — its registration
    /// and ω — and then projected to its document (PUB-2.15): the shot is
    /// the document's, whichever member names it, and its publication, chain
    /// and base are judged on that document.
    ///
    /// **The body is [`stage_publish`]**, the closure this method opens its
    /// transaction for: a caller composing the shot with other stagings under
    /// one transaction calls it over a staging of its own, under the union of
    /// the keys, and fills the signature slot itself.
    ///
    /// `shot` is borrowed, as [`shot_admission`] borrows it: the composite
    /// reads the request — its admission, the re-insert's count, the
    /// existence walk — and clones each by-reference ispan into the member's
    /// placement, so taking it whole would cost a caller that keeps its
    /// request (to report it, or to ask its address form after the commit) a
    /// clone of every ispan, for nothing the composite moves.
    ///
    /// **Cost, and who owns it.** The re-insert pushes a mint and a content
    /// record per maximal run of single-byte values and per atom of each
    /// unminted portion of each draft-native ispan — two records a UNIT,
    /// INSERT's own steps, so an unscattered draft of `n` typed bytes is two
    /// records and a draft of `n` atoms `2n` — and the units are capped at
    /// [`MAX_REINSERTED_UNITS`], counted
    /// ([`Shot::reinserted_units`](crate::Shot::reinserted_units)) before a
    /// record is staged. That count walks the stored pieces of every
    /// unminted portion, once, and the placement stages from the parts it
    /// read, so the commit reads a draft-native position's piece once: at
    /// most [`MAX_REINSERTED_VALUES`] pieces, the distinct positions being
    /// capped at it off the request before any address is probed. Beside
    /// them sit the member's mint and one placement, whose
    /// ispan count (the client's ispans, coalesced, plus the base's deposit runs)
    /// is capped at [`MAX_PLACED_ISPANS`], measured as each ispan is accumulated.
    /// All three are ceilings a shot cannot be split to meet, since the member
    /// it produces is born whole. Two terms are set by stored state rather than
    /// by the request's size. The carried-ispan test merges the base's ispans into
    /// their union once per admission — `O(n log n)` in
    /// [`content_ispan_count`](crate::M5State::content_ispan_count) of the base,
    /// and pointers alone, one per ispan to sort them and room for two per ispan
    /// once built — and answers each supplied ispan by one binary search of it,
    /// whatever the ispan's width. The existence check
    /// probes every distinct address the by-reference ispans name, once — their
    /// I-extents merged first — stopping at the first one M4 does not hold;
    /// the draft-native ispans' addresses are probed by the units' count, each
    /// once, which stops at the first one too. Over the draft-native ispans the
    /// walk is bounded by the positions' cap;
    /// over the by-reference ispans it is the union they name — for a shot that
    /// commits, every distinct position — which is the stored content the
    /// request points at and not its repetition of it: an ispan list naming one
    /// I-extent many times walks it once, and a short ispan list still walks as
    /// far as the stored content it names. The wire caps the ispan count and not
    /// that union. Those two — the base's ispan count, which the arrangement
    /// answers without reading an ispan, and the size of the union the
    /// by-reference ispans name — are the numbers a route that carries this op
    /// owes.
    ///
    /// # Errors
    ///
    /// Each refusal comes as `TxnError::Rejected`, in this order (which error
    /// wins), PUB-6.36's slots: `DocNotRegistered` → `NotOwner` (slot 1, ω on
    /// the address named — a question [`Caller::System`] passes) →
    /// registration (slot 3): `SourceNotRegistered` for the base, then EACH
    /// NAMED DRAFT in the request's order — the document `draft` projects to
    /// (PUB-2.15), then each draft `also` names — and, right after each one's
    /// registration, THE UNOWNED-DRAFT EDGE (the link-sets design §5.7;
    /// A-341, `not_owner` PER HOME): the caller must own the document it
    /// projects to, else `NotOwner` carrying that document, ahead of the next
    /// named draft and of every readability question, so ω speaks and
    /// readability never does — a readable draft of a sub-account's or a
    /// grantor's is refused here too, the shot's records being homed in the
    /// named drafts — then each ispan's origin document in ispan order,
    /// each ispan's shape (`BadIspan`) settled as its origin document is derived →
    /// `PrivateSourceVersionless` (slot 5: a private document has no chain,
    /// PUB-2.9's `true` face) → the base's shape: `BaseSuperseded` where the
    /// shot names no base and a member stands (the absent base alone); where
    /// it names one, `BaseNotInChain` → `BaseExtentTooLarge`, the bare
    /// document as the base checked for its extent against its own
    /// arrangement and never refused superseded → the source gate (slot 6,
    /// PUB-6.23; PUB-8.1's second constraint): `readable` consulted per
    /// distinct origin document, in ispan order, skipping the document's own
    /// I-space and every ispan the base already arranges (PUB-6.24's carried
    /// cell), the first unreadable origin document answering `Withheld` with
    /// it — before any existence answer, so an ispan onto an unreadable origin
    /// is refused whether or not its addresses exist; every verdict to here is
    /// [`shot_admission`]'s, which this composite opens with on its working
    /// world → `TooManyValues`
    /// ([`Shot::reinserted_values`](crate::Shot::reinserted_values) against
    /// [`MAX_REINSERTED_VALUES`] — request arithmetic, so it answers before
    /// any address is probed) → the count of the units
    /// ([`Shot::reinserted_units`](crate::Shot::reinserted_units)), which
    /// walks the stored pieces of the draft-native ispans' unminted portions
    /// in placement order and is those ispans' existence walk too:
    /// `TooManyUnits` at the piece that opens a unit past
    /// [`MAX_REINSERTED_UNITS`], or `DanglingSource` at a position holding
    /// no value, whichever the walk meets first — both ahead of the first
    /// record staged → existence over the by-reference ispans,
    /// `DanglingSource` where an address one of them names holds no value,
    /// each ispan of the union of their I-extents read once by M4's run read
    /// → then the placement, ispan by ispan
    /// in the order given: a draft-native ispan's maximal byte-runs and atoms
    /// `Mint` → `Content` apiece, and after each ispan `TooManyIspans` once the
    /// accumulator passes the budget; then `TooManyIspans` as the base's tail is
    /// carried; then the member's own `Mint`; and last `ListTooLong`, the
    /// list cap: the member would be born holding more ispans than
    /// [`MAX_LIST_ISPANS`](crate::MAX_LIST_ISPANS) — its base's list
    /// with every stretch spliced in — read off the transaction's working
    /// state once the shot's record is staged; the refusal ends the
    /// transaction, which discards every mint, write and record of the
    /// shot, so nothing is written. The mints and writes are
    /// defensive (M3's frontier gate, M4's write-once guard), so on a correct
    /// store no honest request sees them contend with `TooManyIspans`. The
    /// kernel's own failures — `OverBudget`, `Unencodable`, `Durability`,
    /// `Poisoned` — come back as `transact_attested` returns them.
    ///
    /// # Panics
    ///
    /// Panics where `readable` calls `transact` on this kernel: M2 answers
    /// that nested write with its reentrancy panic, the caller's bug.
    pub fn publish(
        &self,
        caller: Caller,
        doc: &Address,
        shot: &Shot,
        readable: &dyn Fn(&W, &Address) -> bool,
    ) -> Result<(Address, Seq), TxnError<PublishError>> {
        let trunk = trunk_of(doc);
        let mut keys = vec![head_lock_key(doc), M3State::content_lock_key(&trunk)];
        if let Some(base) = &shot.base {
            // A member's own version key; the first member's for the bare
            // document, whose daughter the shot mints once a member stands —
            // taken unconditionally, since which it is is decided inside.
            let frontier = if base.member == trunk { first_version_address(&trunk) } else { Some(base.member.clone()) };
            if let Some(frontier) = frontier {
                keys.push(M3State::version_lock_key(&frontier));
            }
        }
        // The attested arm (signed ops): `transact` itself where this handle
        // carries no attestation, else the same commit with its marker's
        // signature slot filled. The body is `stage_publish`, which this
        // method opens the transaction for; the pairing it returns beside the
        // member is a composite's input, not this op's answer.
        self.kernel.transact_attested(&keys, self.attest, |stg| {
            stage_publish(stg, caller, doc, shot, readable).map(|(member, _pairing)| member)
        })
    }
}

/// Stages `publish`'s body into the caller's transaction.
///
/// It is [`Vstream::publish`]'s closure as a function over a caller-opened
/// [`Staging`]: the shot's admission, the re-insert's count — its positions
/// and then its units, read off the draft-native ispans' stored pieces, which
/// is their existence walk — the by-reference ispans' existence walk, the
/// placement — the draft-native ispans re-inserted as fresh identity from the
/// parts the count read, each draft identity once, the base's tail carried —
/// the member's mint and
/// its one [`M5Rec::ShotPlace`], every check in the order `publish` states,
/// every refusal and every record pushed `publish`'s own. Returns the
/// member's address and THE PAIRING ([`Pairing`]): every piece of every
/// draft-native ispan the shot placed, in placement order, beside the fresh
/// ispan it stands as in the member, with the named draft its identity was
/// ([`MintedIspan::home`]), its `ispans` entry and whether that entry minted it —
/// the minted pieces, each the correspondence a composite records in the
/// draft whose identity the piece was, one record per minted piece (the
/// link-sets design §5.5, §5.7; A-328), and the pieces placed by reference to an identity an earlier
/// entry minted, paired with the same piece of that fresh ispan and recorded
/// by no second record; both what a re-window of the draft at an ispan's kept
/// place places there, piece by piece at each piece's offset. A list,
/// because the member's ispans coalesce and an index into them pairs nothing
/// once two have; empty where the shot names no draft or re-inserts nothing.
/// The commit's `Seq` is the transaction's to report. Offered so a caller can
/// compose the shot with other stagings under ONE transaction, which the
/// public ops cannot, each opening a transaction of its own and the kernel
/// refusing a nested one: the link-sets design's one commit, the member
/// minted with its correspondence records and the draft re-windowed at its
/// kept places — "a `reinstate` of the fresh ispan at the ispan's place and a
/// `delete` of the draft-native ispan, staged in the same commit and applied
/// in turn so positions stay true", staged for every kept place of a draft
/// as one record ([`stage_substitute`](crate::stage_substitute)) — a
/// transaction that "either
/// stands whole or not at all" (the link-sets design, §5.7). Its bound is
/// [`PublishWorld`], so such a caller names one trait.
///
/// It reads the transaction's working world, `stg.working()` — the admission
/// and the base's tail off its registry and arrangement slices, the count,
/// the existence walk and so the re-insert's bytes off its content slice,
/// each mint off the frontier the records staged so far left — so what an
/// earlier staging of
/// the same transaction pushed is seen here, and what this pushes is seen by
/// the next. It opens no transaction and takes no lock: the kernel's lock
/// keys are the caller's, `publish`'s own being the chain's head key
/// ([`head_lock_key`]`(doc)`), `content_lock_key` of the document `doc`
/// projects to, and the base's own `version_lock_key` where the base is a
/// member and not that document, or the first member's where the base is
/// that document itself — a caller composing several stagings under one
/// transaction supplies the union of their keys. It carries no
/// attestation either: the signature slot is the transaction's, filled by
/// the caller's `transact_attested` as `publish` fills it under the handle's
/// arm.
///
/// # Errors
///
/// `publish`'s refusals, in the order it states — `DocNotRegistered` through
/// `ListTooLong` — as the bare `PublishError` the caller's transaction
/// answers as `TxnError::Rejected`; an `Err` commits nothing of that
/// transaction, the records this staged and every other staging's alike.
/// `ListTooLong` is answered with the shot's record staged, its count being
/// the working state's, so the caller's transaction ends on it and may not
/// go on to commit.
///
/// # Panics
///
/// As `publish`: where `readable` calls `transact` on the caller's kernel.
pub fn stage_publish<W: PublishWorld>(
    stg: &mut Staging<W>,
    caller: Caller,
    doc: &Address,
    shot: &Shot,
    readable: &dyn Fn(&W, &Address) -> bool,
) -> Result<(Address, Pairing), PublishError> {
    stage_publish_stepped(stg, caller, doc, shot, readable, &mut |_| {}, &mut |_| {})
}

/// Stages [`stage_publish`], its walk of the draft's stored pieces counted,
/// and its lookups of the by-reference ispans beside it.
///
/// `steps` is charged one for every stored piece of a draft-native ispan the
/// staging reads — the count's walk ([`Shot::reinserted_units`], handed
/// this same count), which is the only one: the placement stages from the
/// parts the count returned. `probes` is charged one for every ispan of the
/// by-reference ispans' union the existence walk looks up — one `pieces`
/// lookup each, never more than the by-reference ispans — and nothing for the
/// stored pieces that lookup then walks: a count of its own, so `steps`
/// stays the draft's pieces alone. It is the staging's one body; the public
/// form hands it two counts that compile away.
///
/// # Errors
///
/// [`stage_publish`]'s.
///
/// # Panics
///
/// As [`stage_publish`].
pub(crate) fn stage_publish_stepped<W: PublishWorld>(
    stg: &mut Staging<W>,
    caller: Caller,
    doc: &Address,
    shot: &Shot,
    readable: &dyn Fn(&W, &Address) -> bool,
    steps: &mut impl FnMut(u64),
    probes: &mut impl FnMut(u64),
) -> Result<(Address, Pairing), PublishError> {
    let trunk = trunk_of(doc);
    // Slots 1 through 6 — the shot's admission, asked of this transaction's
    // working world: its verdicts are `shot_admission`'s, and what the rest
    // of the composite needs of it is the anchor the member is minted under
    // and the ispans settled beside their origin documents.
    let Admission { anchor, supplied } = admit(stg.working(), caller, doc, shot, readable)?;
    // Which ispans are a named draft's — the rendering draft's or an `also`
    // draft's — re-inserted as fresh identity rather than placed by
    // reference (PUB-2.40): the family rule `Shot` states, its one
    // spelling `Shot::is_draft_native`, by which `Shot::reinserted_ispans`
    // names the ispans this placement re-inserts too, so
    // `the_values_a_shot_says_it_reinserts_are_the_values_its_commit_writes`
    // holds them to one answer, value for value and in the order they
    // land, over every named draft.
    let draft_native = |origin_doc: &Address| shot.is_draft_native(origin_doc);
    // The re-insert, counted before a record is staged: every address of
    // every draft-native ispan is re-inserted below, two staged records per
    // maximal byte-run or atom, and nothing M2 measures stops the staging
    // before it is whole. `Shot::reinserted_units`, the count's one
    // spelling, which a caller pricing the shot ahead of this op asks too:
    // the positions first, request arithmetic that probes no address and
    // discloses nothing; then the units, over the stored pieces of each
    // unminted portion, in the order the placement below meets them — the
    // draft-native ispans' existence walk (S3★) at once, every position they
    // name being a position of exactly one portion, so a position holding
    // no value answers here, whichever of the two the walk meets first.
    // The pieces it reads are the named drafts', which slot 3's ω has just
    // found the caller's own.
    let mut counted = match shot.reinserted_units(stg.working(), steps) {
        ReinsertedUnits::Counted(parts) => parts,
        ReinsertedUnits::PastPositions => return Err(PublishError::TooManyValues),
        ReinsertedUnits::PastUnits(_) => return Err(PublishError::TooManyUnits),
        ReinsertedUnits::Missing(_) => return Err(PublishError::DanglingSource),
    };
    // Existence (S3★) of the by-reference ispans — the document's own I-space
    // and every window: every address an ispan names holds a value. Each
    // address is asked, not only the start: a by-reference ispan is the
    // client's I-extent rather than one an arrangement resolved. Each
    // is asked once, over the union of those ispans' I-extents
    // (`IspanUnion`), which holds every address any of them names, each in
    // one of its ispans: a value found there is found for every ispan
    // naming it, and a request naming one stored extent many times
    // walks it once. And each is asked through `pieces`, M4's run
    // read — one predecessor lookup per ispan of the union, then a walk
    // piece by piece, `covered` saying whether every address answered.
    // COPY places by reference and reads no value back, so presence is
    // the whole of its question, as it is of this walk's. The
    // draft-native ispans are no part of it: the count above read every
    // position they name, and M4's fold only ever adds (S0), so no write
    // staged below can take a value it found away. WHAT PRICES IT: a
    // route that refuses ahead of this work charges the lookups — one an
    // ispan of the union, so at most one a by-reference ispan, the term the
    // publication's reads price carries as `by_reference` — and not the
    // walk piece by piece under each, which grows with how the windowed
    // words are stored and stays a residue no term prices.
    let content = stg.working().content();
    let by_reference = supplied.iter().filter(|settled| !draft_native(&settled.origin_doc)).map(|settled| settled.ispan);
    for ispan in IspanUnion::of(by_reference).ispans() {
        probes(1);
        if !content.pieces(ispan.i_start().tumbler(), ispan.width()).covered() {
            return Err(PublishError::DanglingSource);
        }
    }
    // The shot's first term (signed-ops D25), `placed`: the positions
    // the client placed — Σ width of its ispans, whatever family each
    // is — read off the request before the placement below erases
    // the boundary between the last of them and the carried tail,
    // which `placed` never counts.
    let placed = supplied.iter().map(|settled| settled.ispan.width()).sum::<Nat>();
    // The shot's placement: the client's ispans in order — the
    // draft-native ones re-inserted as fresh identity under the
    // document's own I-space, each draft identity once — stretch after
    // stretch. THE ACCUMULATOR RESTARTS AT EACH STRETCH BOUNDARY: a
    // stretch's ispans are accumulated apart (`share`) and joined to the
    // placement whole, so two I-adjacent ispans of two stretches stay two ispans
    // in the record, and the positions each stretch placed partition it. The
    // fold's splice alone merges across a boundary, at the seams it makes.
    // The whole form is one stretch, and restarts nowhere.
    let mut boundaries = shot
        .stretches
        .iter()
        .scan(0usize, |reach, stretch| {
            *reach += stretch.count;
            Some(*reach)
        })
        .peekable();
    let mut placement: Vec<Ispan> = Vec::new();
    let mut share: Vec<Ispan> = Vec::new();
    let mut minted = MintedIdentity::default();
    let mut pairing: Pairing = Vec::new();
    for (index, SettledIspan { ispan, origin_doc }) in supplied.into_iter().enumerate() {
        // Every stretch that ends before this ispan closes the share in hand.
        while boundaries.next_if(|reach| *reach <= index).is_some() {
            placement.append(&mut share);
        }
        if draft_native(&origin_doc) {
            // EACH DRAFT IDENTITY ONCE PER SHOT: the ispan split by the
            // identities this shot already minted, each referenced piece
            // placed as the fresh ispan it became — and paired with it, under
            // this entry's index, as a piece the entry did not mint — and
            // each unminted piece re-inserted from the parts the count read
            // for it, then noted with the fresh ispans it became — one pairing
            // entry per fresh ispan, which is one per piece on the frontier
            // allocator M3 has. Each pairing entry carries the named draft
            // the ispan's identity is — its settled origin document — the home
            // its record takes.
            for portion in minted.portions_of(ispan) {
                match portion {
                    Portion::Referenced { from, to } => {
                        extend_or_push_ispan(&mut share, to.clone());
                        pairing.push(MintedIspan { from, to, home: origin_doc.clone(), index, minted: false });
                    }
                    Portion::Unminted(piece) => {
                        let fresh = reinsert(stg, &trunk, counted.take(&piece))?;
                        minted.note(&piece, &fresh, &origin_doc, index, &mut pairing);
                        for ispan in fresh {
                            extend_or_push_ispan(&mut share, ispan);
                        }
                    }
                }
            }
        } else {
            extend_or_push_ispan(&mut share, ispan.clone());
        }
        if placement.len() + share.len() > MAX_PLACED_ISPANS {
            return Err(PublishError::TooManyIspans);
        }
    }
    placement.append(&mut share);
    // The base's positions past the extent its staged copy took — the
    // deposits the render post-dates (PUB-2.43, PUB-2.45) — are no part of
    // the placement: no stretch names them, so the fold, which builds the
    // member from the base's own list, leaves them where the base holds
    // them. The depth of the member's chain of bases is read here, off the
    // base's own terms as this transaction's working world holds them: zero
    // for a shot naming no stretch list, and elsewhere one more than the
    // base's — zero for a base no shot minted.
    let chain_depth = if shot.stretches.is_empty() {
        0
    } else {
        let base = shot.base.as_ref().and_then(|base| stg.working().m5().shot_terms(&base.member));
        base.map_or(0, |terms| terms.chain_depth).saturating_add(1)
    };
    // The member: born published (PUB-2.5, PUB-2.10), under the
    // anchor its admission decided.
    let (member, m3rec) = stg.working().m3().mint_version(&anchor, true)?;
    stg.push(m3rec.into());
    // Its placing record, pushed whatever the placement holds: the
    // ispans the shot placed and its terms — the base and its extent
    // both the request's own and both absent in the birth shape
    // (signed-ops D25; skep #1111) — the base the request named, never
    // the anchor the member is minted under, which for a memberless base
    // standing beside a first member is that member and not the base —
    // the stretch list in the member's terms, empty for the whole form,
    // and the depth read above — and the draft whose base the shot moves,
    // the rendering draft's
    // document unless the shot keeps its base (`Shot::moves_base_of`), so
    // the fold moves that draft's recorded base to this member (B3-S10;
    // BASE★ on `M5State`).
    stg.push(
        M5Rec::ShotPlace {
            doc: member.clone(),
            ispans: placement,
            terms: ShotTerms {
                placed,
                base_extent: shot.base.as_ref().map(|base| base.extent.clone()),
                base: shot.base.as_ref().map(|base| base.member.clone()),
                stretches: shot.stretch_terms(),
                chain_depth,
            },
            draft: shot.moves_base_of(),
        }
        .into(),
    );
    // The list cap, on the list the member is born holding: its base's
    // with every stretch spliced in, which no count of the shot's own ispans
    // tells. The refusal names the document published into.
    if let Some(ispans) = past_list_cap(stg.working().m5(), &member) {
        return Err(PublishError::ListTooLong { doc: doc.clone(), ispans });
    }
    Ok((member, pairing))
}

/// Re-inserts one unminted piece of a draft-native ispan as fresh identity
/// under `trunk`'s content chain, from the parts the count read for it, and
/// returns the fresh ispans it became.
///
/// The piece's stored pieces are not read here: `parts` is what
/// [`Shot::reinserted_units`] copied out of the content slice ahead of every
/// stage ([`Part`]) — every `Bytes` piece and every one-byte `Value`
/// extending the pending byte-run, every other `Value` (an atom of two bytes
/// or more, or an empty one) closing it and taking its `Val` by clone — and
/// each part is staged in the list's order: a maximal byte-run as one
/// stretch under the trunk's chain, each other value as its own mint and
/// write. So a draft typed in bursts and published unscattered is one
/// stretch in the member, and one whose edits scattered its arrangement
/// into K ispans costs K. The fresh ispans come back as the two allocation
/// steps accumulated them — one ispan, the addresses being I-adjacent under
/// one frontier — of the piece's width together.
///
/// # Errors
///
/// `Mint` where a content mint is refused, `Content` where a write is — the
/// two steps' own, in their order.
fn reinsert<W: PublishWorld>(
    stg: &mut Staging<W>,
    trunk: &Address,
    parts: Vec<Part>,
) -> Result<Vec<Ispan>, PublishError> {
    let mut fresh: Vec<Ispan> = Vec::new();
    for part in parts {
        match part {
            Part::Ispan(bytes) => allocate_stretch_for_placement::<_, PublishError>(
                stg,
                trunk,
                Arc::from(bytes),
                &mut fresh,
            )?,
            Part::Atom(value) => {
                allocate_for_placement::<_, PublishError>(stg, trunk, value, &mut fresh)?;
            }
        }
    }
    Ok(fresh)
}

/// Returns the shot's admission: `publish`'s checks through its source gate.
///
/// They are the checks [`Vstream::publish`] makes through its source gate,
/// before it probes an address, stages a record or mints: registration and ω
/// of the address named, the registration and shape of every argument, the
/// document's publication, the base's shape, and the source gate — PUB-6.36's
/// slots 1 through 6, in the order `publish` states — asked of `world` and
/// nothing else. `Ok` is a shot `publish` carries past its source gate in
/// `world`; whatever it answers after that — `TooManyValues` onward — is the
/// composite's alone, the re-insert's count offered apart
/// ([`Shot::reinserted_units`]).
///
/// **One answer, not two**: `publish` opens with this check on its working
/// world, so a door asking it of the world the transaction will open on,
/// with the predicate `publish` will be handed, is told what `publish` will
/// answer through its gate, with nothing simulated or staged to learn it.
/// `readable` is asked as `publish` asks it — once per distinct origin
/// document, in ispan order, of `world` — and is held to the first clause of
/// `publish`'s precondition on it: a function of the world it is handed and
/// the origin it is asked about. The one answer rests on that premise, which
/// nothing here can check: a predicate that answers one pair two ways — off a
/// budget, a clock or a count of its calls — can tell this query one thing
/// and `publish` another.
///
/// **Cost**: `publish`'s own through its gate — the carried-ispan test (the
/// base's ispans merged into their union once, each supplied ispan one search of
/// it), one consult per distinct origin document — and nothing of the
/// existence walk or the placement. It reads no content store, so a world of
/// M3 and M5 alone answers it.
///
/// # Errors
///
/// `Err` is the refusal `publish` answers there, and only a verdict of those
/// slots: `DocNotRegistered`, `NotOwner`, `SourceNotRegistered`, `BadIspan`,
/// `PrivateSourceVersionless`, `BaseNotInChain`, `BaseSuperseded`,
/// `BaseExtentTooLarge`, `Withheld` — the first in the order `publish`
/// states.
pub fn shot_admission<W: HasM3 + HasM5>(
    world: &W,
    caller: Caller,
    doc: &Address,
    shot: &Shot,
    readable: &dyn Fn(&W, &Address) -> bool,
) -> Result<(), PublishError> {
    admit(world, caller, doc, shot, readable).map(|_| ())
}

/// Runs `publish`'s checks through its source gate, asked of `world` alone.
///
/// They are PUB-6.36's slots 1 to 6, in the order `publish` states:
/// [`shot_admission`]'s verdict, with what the rest of the composite needs of
/// it.
///
/// # Errors
///
/// Returns [`shot_admission`]'s refusal, the first in the order `publish`
/// states.
fn admit<'s, W: HasM3 + HasM5>(
    world: &W,
    caller: Caller,
    doc: &Address,
    shot: &'s Shot,
    readable: &dyn Fn(&W, &Address) -> bool,
) -> Result<Admission<'s>, PublishError> {
    admit_stepped(world, caller, doc, shot, readable, &mut |_| {})
}

/// Runs [`admit`], its walks of ispans counted.
///
/// `steps` is charged one for every ispan of the request the admission
/// settles and one for every ispan of the base it reads to judge an ispan
/// carried — the two walks whose length a request or a base decides. The
/// admission's one body; [`admit`] hands it a count that compiles away.
///
/// # Errors
///
/// [`admit`]'s.
fn admit_stepped<'s, W: HasM3 + HasM5>(
    world: &W,
    caller: Caller,
    doc: &Address,
    shot: &'s Shot,
    readable: &dyn Fn(&W, &Address) -> bool,
    steps: &mut impl FnMut(u64),
) -> Result<Admission<'s>, PublishError> {
    let trunk = trunk_of(doc);
    // Slot 1: registration and ω, on the address named.
    gate_write(
        world.m3(),
        caller,
        doc,
        PublishError::DocNotRegistered,
        PublishError::NotOwner,
    )?;
    let (m3, m5) = (world.m3(), world.m5());
    // Slot 3: registration — the base, each named draft in the request's
    // order, every origin document — and the unowned-draft edge per named
    // draft, then each ispan settled beside its origin document.
    let supplied = settle_ispans(m3, caller, shot, steps)?;
    // Slot 5: the model's refusal — a private document has no chain to
    // append to (PUB-2.9).
    if !published_target(m3, doc) {
        return Err(PublishError::PrivateSourceVersionless);
    }
    // The base's shape, and the anchor the member is minted under — judged
    // against the head every floating reader answers from, read before the
    // member is minted. The base is the request's, as staged: nothing here
    // reads it against the record the board keeps for a draft.
    let head = trunk_head(m3, doc);
    let anchor = match &shot.base {
        // The birth shape names nothing to land under once a member stands:
        // the one shape `BaseSuperseded` refuses.
        None => {
            if head.is_some() {
                return Err(PublishError::BaseSuperseded);
            }
            trunk.clone()
        }
        Some(base) => {
            if base.member != trunk && trunk_of(&base.member) != trunk {
                return Err(PublishError::BaseNotInChain);
            }
            // The extent against the base's own arrangement — for the bare
            // document, its pre-chain arrangement, which `content_count`
            // answers for the address named and never floats to the head.
            if base.extent > m5.content_count(&base.member) {
                return Err(PublishError::BaseExtentTooLarge);
            }
            // The head/pinned distinction is the commit's own (PUB-2.39's
            // head/older): a base that is still the head ⇒ the trunk's next
            // member; else the base's daughter. The bare document as the
            // base is the birth version while the chain is empty, and the
            // FIRST member's daughter once a member stands — a draft begun
            // before any version lands beside version 1.
            if base.member == trunk {
                birth_version(m3, doc).unwrap_or_else(|| trunk.clone())
            } else if head.as_ref() == Some(&base.member) {
                trunk.clone()
            } else {
                base.member.clone()
            }
        }
    };
    // Slot 6: the source gate.
    source_gate(world, Some(&trunk), shot, &supplied, readable, steps)?;
    Ok(Admission { anchor, supplied })
}

/// Returns the MINT form's admission (the link-sets design §5.7's (iv),
/// sweep 6 W16): `publish`'s checks through its source gate for a request
/// that names the parent ACCOUNT in place of `doc`, the edition minted
/// under it in the commit.
///
/// It is [`shot_admission`] with (1)'s `doc` rows re-keyed onto the account
/// — "`doc_not_registered` → `not_owner` asked of `account` for a minting
/// request" — and no document to read: `DocNotRegistered` where `account`
/// is no registered account, `NotOwner` carrying it where the caller does
/// not own it; `BaseNotInChain` where the shot names a base, the minted
/// edition having no chain for one to lie in (the birth shape alone mints
/// an edition); then slot 3 and the unowned-draft edge as `publish` asks
/// them (`settle_ispans`) — each named draft's registration and ω in the
/// request's order, every ispan's shape and origin — and slot 6, the source
/// gate over every origin: the
/// edition minted in the commit has no I-space of its own an ispan could be,
/// so no ispan is exempt. Slot 5 has nothing to ask: the edition is born
/// published. Asked of `world` and nothing else, with [`shot_admission`]'s
/// one-answer premise: inside the commit the composite mints the edition
/// first and asks `publish`'s own admission of the working world, where the
/// edition is a registered, published, memberless document of the account's
/// owner, and that admission answers every row this one answered, in the
/// same order, with the mint's rows ahead.
///
/// # Errors
///
/// `DocNotRegistered`, `NotOwner` (the account), `BaseNotInChain`, then
/// `settle_ispans`'s and the source gate's: `SourceNotRegistered`,
/// `NotOwner` (a named draft), `BadIspan`, `Withheld` — the first in that
/// order.
pub fn mint_admission<W: HasM3 + HasM5>(
    world: &W,
    caller: Caller,
    account: &Address,
    shot: &Shot,
    readable: &dyn Fn(&W, &Address) -> bool,
) -> Result<(), PublishError> {
    let m3 = world.m3();
    if !m3.is_registered_account(account) {
        return Err(PublishError::DocNotRegistered);
    }
    if !caller.is_owner(m3, account) {
        return Err(PublishError::NotOwner(account.clone()));
    }
    if shot.base.is_some() {
        return Err(PublishError::BaseNotInChain);
    }
    let supplied = settle_ispans(m3, caller, shot, &mut |_| {})?;
    source_gate(world, None, shot, &supplied, readable, &mut |_| {})
}

/// Runs slot 3 and the unowned-draft edge, and settles each ispan beside its
/// origin document.
///
/// Registration — the base, then EACH NAMED DRAFT in the request's order
/// ([`Shot::named_drafts`]: the document `draft` projects to, then each
/// draft `also` names), every origin document (PUB-6.37: an unregistered
/// argument answers registration and nothing later) — with THE UNOWNED-DRAFT
/// EDGE (the link-sets design §5.7; A-341, `not_owner` PER HOME) right after
/// each named draft's registration: the caller owns it — ω exact, the
/// predicate slot 1 asks of `doc` — before the next named draft is judged
/// and ahead of every readability question, so ω speaks and readability
/// never does; a draft-native ispan present or not, the shot's records being
/// homed in the named drafts (`System` passes, as it passes slot 1). Then
/// each ispan settled ([`SettledIspan`]): its origin document derived from the
/// ispan's own start, required to be the document the client's stated `origin`
/// projects to, then registered — the first defective ispan in order deciding.
///
/// Ahead of them all, THE STRETCH LIST by request arithmetic
/// ([`Shot::stretch_fault`]): a shot whose `stretches` is no list of
/// stretches of its base is refused before any registration is asked, as
/// the wire's door refuses its frame before any read. The ispans settled are
/// the request's own — the whole arrangement, or with a stretch list the
/// ispans of the change: nothing the base arranges is settled again, its ispans
/// having been settled when the base was born. `steps` is charged one for
/// every ispan settled.
///
/// # Errors
///
/// `BadStretches`; `SourceNotRegistered` for the base, then per named draft
/// in the request's order `SourceNotRegistered` and `NotOwner` carrying that
/// draft; then per ispan in order `BadIspan` and `SourceNotRegistered`.
fn settle_ispans<'s>(
    m3: &M3State,
    caller: Caller,
    shot: &'s Shot,
    steps: &mut impl FnMut(u64),
) -> Result<Vec<SettledIspan<'s>>, PublishError> {
    if shot.stretch_fault().is_some() {
        return Err(PublishError::BadStretches);
    }
    if let Some(base) = &shot.base {
        if !m3.is_registered_document(&base.member) {
            return Err(PublishError::SourceNotRegistered);
        }
    }
    for draft_doc in shot.named_drafts() {
        if !m3.is_registered_document(&draft_doc) {
            return Err(PublishError::SourceNotRegistered);
        }
        if !caller.is_owner(m3, &draft_doc) {
            return Err(PublishError::NotOwner(draft_doc));
        }
    }
    shot.ispans
        .iter()
        .map(|stated| -> Result<SettledIspan<'s>, PublishError> {
            steps(1);
            let origin_doc = ispan_origin_document(&stated.ispan).ok_or(PublishError::BadIspan)?;
            if origin_doc != trunk_of(&stated.origin) {
                return Err(PublishError::BadIspan);
            }
            if !m3.is_registered_document(&origin_doc) {
                return Err(PublishError::SourceNotRegistered);
            }
            Ok(SettledIspan {
                ispan: &stated.ispan,
                origin_doc,
            })
        })
        .collect()
}

/// Runs slot 6, the source gate, over the settled ispans.
///
/// Per distinct origin document, in ispan order — the document's own I-space
/// (`trunk`, where the shot has one) needs no consult — `readable` is asked
/// FIRST, once an origin: an origin it admits is admitted for every ispan,
/// and one it withholds is kept withheld, so it is never asked twice. Only
/// an ispan of a withheld origin meets the carried test (PUB-6.24): an ispan the
/// base already arranges takes no gate, and the first ispan of a withheld
/// origin the base does not arrange speaks, before any existence answer.
/// The verdicts are those of asking the carried test first — an ispan is
/// refused exactly where its origin is neither the document's own nor
/// readable and the base does not arrange it, the first such in ispan order
/// — at another cost: the base's ispans are merged into their union only
/// where some origin is withheld, at the first ispan of one, and each such
/// ispan is then one search of it. A shot whose every origin the reader may
/// read builds no union and reads no ispan of its base. `steps` is charged
/// one for every ispan of the base read into the union.
///
/// # Errors
///
/// `Withheld` carrying the first unreadable origin document.
fn source_gate<W: HasM3 + HasM5>(
    world: &W,
    trunk: Option<&Address>,
    shot: &Shot,
    supplied: &[SettledIspan<'_>],
    readable: &dyn Fn(&W, &Address) -> bool,
    steps: &mut impl FnMut(u64),
) -> Result<(), PublishError> {
    let m5 = world.m5();
    let mut base_union: Option<IspanUnion<IspanView<'_>>> = None;
    let mut admitted: BTreeSet<&Address> = BTreeSet::new();
    let mut withheld: BTreeSet<&Address> = BTreeSet::new();
    for SettledIspan { ispan, origin_doc } in supplied {
        if Some(origin_doc) == trunk || admitted.contains(origin_doc) {
            continue;
        }
        if !withheld.contains(origin_doc) {
            if readable(world, origin_doc) {
                admitted.insert(origin_doc);
                continue;
            }
            withheld.insert(origin_doc);
        }
        let carried = shot.base.as_ref().is_some_and(|base| {
            base_union
                .get_or_insert_with(|| {
                    IspanUnion::of(m5.content_ispans(&base.member).inspect(|_| steps(1)))
                })
                .covers(ispan)
        });
        if !carried {
            return Err(PublishError::Withheld(origin_doc.clone()));
        }
    }
    Ok(())
}

/// What the shot's admission ([`admit`]) hands the rest of the composite.
///
/// It is the anchor its member is minted under — decided with the base's
/// shape — and the ispans settled beside their origin documents.
struct Admission<'s> {
    anchor: Address,
    supplied: Vec<SettledIspan<'s>>,
}

/// A supplied ispan beside the origin document its own start settles.
///
/// The document is [`ispan_origin_document`]'s, checked against the client's
/// stated `origin` and found registered: the one value the shot's source
/// gate, existence check and placement each walk, so every question about an
/// ispan is asked of that ispan's own origin document and no second list has to
/// stay in step with the ispans for the gate to judge the ispan it is looking at.
/// [`ShotIspan`](crate::ShotIspan) is the client's statement; this is the
/// statement checked, beside the ispan it checked.
struct SettledIspan<'s> {
    ispan: &'s Ispan,
    origin_doc: Address,
}

#[cfg(test)]
mod tests;
