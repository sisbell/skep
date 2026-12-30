//! What a draft's words hold at a gap (CLIENT-2577, CLIENT-2587).
//!
//! A draft that a merge was landed in is edited as any other. These readings say
//! of its image which of a gap's choices stands there: [`edit_choice`] the one an
//! edit left, [`draft_holds`] whether a choice that somebody named does, and
//! [`moved_to`] and [`spots_edited`] where the words of a gap with spots were put
//! (CM-I33). They read addresses alone, never a word, and ask no board. An ispan
//! stands where the image holds any of its words. What is to be made of a gap,
//! with the words that the merger wrote there and the answers that stand on
//! record, is the `settle` module's.

use std::collections::BTreeMap;

use skep_address::Address;

use super::compose::{
    Choice, Gap, GapId, GapKind, Ispan, PlacedIspan, Placement, Resolution, ResolvedBy, SideIx, Spot,
};
use crate::publication::Ispan as Arranged;

/// Returns the placement `keep_both` confirms at `gap`: its placement as
/// composed, spelled as the merge record re-states it (`Record::options`).
///
/// A gap of one side placed by an anchor is that side's order, the same
/// words at the same place, which the record re-states as itself wherever
/// the gap lies — at an end of M, over an empty spine — where an anchor's
/// placement is re-stated by the anchor that stands, or not at all; a gap
/// that holds no ispans, a collision no side filled, places nothing,
/// `omitted`. Every other gap keeps the placement it was composed with.
pub fn kept(gap: &Gap) -> Placement {
    let (Placement::After | Placement::Before) = gap.placed else { return gap.placed.clone() };
    let mut sides: Vec<SideIx> = Vec::new();
    for (side, _) in &gap.ispans {
        if !sides.contains(side) {
            sides.push(*side);
        }
    }
    match sides.len() {
        0 => Placement::Omitted,
        1 => Placement::Order(sides),
        _ => gap.placed.clone(),
    }
}

/// Returns whether `image` holds `placed` at `gap` (CLIENT-2587): the words a landing's shot publishes, or the draft as
/// it stands, read for a choice the merger names or an edit made.
///
/// `m` is the merged list of the composition `gap` is one of. A gap with no
/// spots is read off the image alone (`ispans_hold`). At a `moves` gap with
/// spots (CM-I33) the order of one holder holds where every ispan of that
/// holder's stands, in that holder's order, and the words lie within its
/// spot (`spot_holds`) — or, where `placed` is the gap's own placement,
/// within the spot `m` lays them at (`MergedList::spot`), which a holder's
/// own spot misses where the other side's move parts its anchors and the
/// composition lays the words after the left one (R4 i) — and an omission
/// never, the library leaving the words where a holder placed them.
pub fn draft_holds(gap: &Gap, placed: &Placement, image: &[Arranged], m: &MergedList) -> bool {
    if gap.spots.is_empty() {
        return ispans_hold(gap, placed, image);
    }
    let Placement::Order(sides) = placed else { return false };
    let [side] = sides.as_slice() else { return false };
    let Some(spot) = gap.spots.iter().find(|s| s.side == *side) else { return false };
    let (mut words, mut prev): (Option<(u64, u64)>, Option<u64>) = (None, None);
    for (_, ispan) in gap.ispans.iter().filter(|(s, _)| s == side) {
        let Some((first, last)) = held_ordinals(image, ispan) else { return false };
        // The holder's ispans come in its own order (`Gap::ispans`).
        if prev.is_some_and(|p| p >= first) {
            return false;
        }
        prev = Some(first);
        words = Some(words.map_or((first, last), |(lo, hi)| (lo.min(first), hi.max(last))));
    }
    let laid = if placed == &gap.placed { m.spot(gap) } else { None };
    words.is_some_and(|words| spot_holds(image, spot, words) || laid.is_some_and(|laid| spot_holds(image, &laid, words)))
}

/// Returns whether `image` holds `placed` at `gap`, a gap with no spots.
///
/// It is `draft_holds`' reading off the ispans alone. An ispan stands where the
/// image holds any of its words, an edit inside them included, and is gone
/// where it holds none; standing ispans are ordered by their first ordinals
/// (`first_ordinal`). The library lays a word two sides
/// placed alike once, where the first side laid takes it, and lists it under
/// each side that keeps it (`Gap::ispans`): so each listed side's ispans are read
/// less the words a side listed before it lays (`Ispan::without`). An order of
/// sides holds where every such ispan of a listed side stands, their first
/// ordinals rising side by side in the listed order, each side's ispans in the
/// gap's order, and every ispan of a side left out is gone, save the words a
/// listed side lays; an omission where every ispan of the gap is gone; a
/// placement `after` or `before` the gap's own anchor, which lays the ispans
/// as the landing did, where every ispan stands, in the gap's order. At a
/// spine's `moves` gap nothing holds: its ispans are only the base material
/// each side moved, and no reading of them off the draft tells one side's
/// order of the spine from another's.
pub(super) fn ispans_hold(gap: &Gap, placed: &Placement, image: &[Arranged]) -> bool {
    if gap.kind == GapKind::Moves {
        return false;
    }
    let gone = |ispan: &Ispan| first_ordinal(image, ispan).is_none();
    // The ispans taken in turn, each standing, their first ordinals rising.
    let rising = |ispans: Vec<&Ispan>| -> bool {
        let firsts: Option<Vec<u64>> = ispans.into_iter().map(|ispan| first_ordinal(image, ispan)).collect();
        firsts.is_some_and(|firsts| firsts.windows(2).all(|w| w[0] < w[1]))
    };
    match placed {
        // Base text that comes back, and words of the merger's own, are no ispans of
        // the gap's: the `settle` module reads them.
        Placement::Whole(_) | Placement::Own => false,
        Placement::Omitted => gap.ispans.iter().all(|(_, ispan)| gone(ispan)),
        Placement::After | Placement::Before => rising(gap.ispans.iter().map(|(_, ispan)| ispan).collect()),
        Placement::Order(sides) => {
            // Each listed side's ispans less the words a side before it lays:
            // the library lays a word once (`Ispan::without`).
            let (mut laid, mut listed): (Vec<&Ispan>, Vec<Ispan>) = (Vec::new(), Vec::new());
            for s in sides {
                let own: Vec<&Ispan> = gap.ispans.iter().filter(|(side, _)| side == s).map(|(_, ispan)| ispan).collect();
                listed.extend(own.iter().flat_map(|ispan| ispan.without(laid.iter().copied())));
                laid.extend(own);
            }
            let mut left_out = gap.ispans.iter().filter(|(side, _)| !sides.contains(side)).flat_map(|(_, ispan)| ispan.without(laid.iter().copied()));
            rising(listed.iter().collect()) && left_out.all(|ispan| gone(&ispan))
        }
    }
}

/// Returns the first ordinal at which `image` holds any of `ispan`'s words,
/// `None` where it holds none (`held_ordinals`).
///
/// It is the one reading of an ispan, a choice's at the landing and an edit's
/// at the re-open and the landing alike (`draft_holds`, `edit_choice`): the
/// ispan stands where this is some, an edit inside its words included, and
/// the standing ispans are ordered by it.
fn first_ordinal(image: &[Arranged], ispan: &Ispan) -> Option<u64> {
    held_ordinals(image, ispan).map(|(first, _)| first)
}

/// Returns the lowest and the highest ordinal at which `image` holds any
/// position of `ispan`, `None` where it holds none of them.
///
/// The image's ispans are laid from ordinal 1 in their order, so the first
/// of the image's ispans holding any of them gives the lowest, and the last
/// the highest.
fn held_ordinals(image: &[Arranged], ispan: &Ispan) -> Option<(u64, u64)> {
    let mut at = 1u64;
    let mut held: Option<(u64, u64)> = None;
    for r in image {
        if r.origin == ispan.origin {
            let (lo, hi) = (r.i_start.max(ispan.i_start), r.reach().min(ispan.reach()));
            if lo < hi {
                let (first, last) = (at.saturating_add(lo - r.i_start), at.saturating_add(hi - 1 - r.i_start));
                held = Some(held.map_or((first, last), |(lowest, _)| (lowest, last)));
            }
        }
        at = at.saturating_add(r.width);
    }
    held
}

/// Returns the ordinal at which `image` first holds the content position
/// of `origin` at the ordinal `i`, `None` where it holds it nowhere.
///
/// The image's ispans are laid from ordinal 1 in their order.
fn ordinal_in(image: &[Arranged], origin: &Address, i: u64) -> Option<u64> {
    let mut at = 1u64;
    for r in image {
        if r.origin == *origin && i >= r.i_start && i < r.reach() {
            return Some(at + (i - r.i_start));
        }
        at = at.saturating_add(r.width);
    }
    None
}

/// Returns the ordinal at which `image` holds the position `anchor` names.
///
/// `None` where it holds it nowhere, or `anchor` names no content position.
fn anchored(image: &[Arranged], anchor: &Address) -> Option<u64> {
    let doc = skep_address::document_of(anchor)?;
    let field = anchor.element_field()?;
    if field.len() != 2 || field[0] != skep_address::content_subspace() {
        return None;
    }
    ordinal_in(image, &doc, u64::try_from(&field[1]).ok()?)
}

/// Returns whether `spot` holds the words `image` lays from ordinal `first`
/// to `last` (CM-I33): after its `after` anchor and before its `before`.
///
/// Each anchor is read where the image holds the content position it
/// names (`anchored`); one the image no longer holds bounds nothing, as an
/// end of the document does. It is the one reading of a spot — a holder's
/// own, or the one the composition lays its words at (`MergedList::spot`)
/// — for the words' holder (`moved_to`) and a holder's placement
/// (`draft_holds`) alike.
fn spot_holds(image: &[Arranged], spot: &Spot, (first, last): (u64, u64)) -> bool {
    let at = |anchor: &Address| anchored(image, anchor);
    spot.after.as_ref().and_then(at).is_none_or(|p| p < first) && spot.before.as_ref().and_then(at).is_none_or(|p| p > last)
}

/// The merged list M as a composition lays it.
///
/// It is held in the publication family's spelling, and a `moves` gap with
/// spots' placement is read against it beside the draft (CM-I33). A
/// holder's spot is read off its own sequence, so where the other side
/// moved a position out from between the spot's anchors the spine parts
/// them, and the composition lays the holder's words after the left anchor
/// (R4 i) — outside its own spot, and possibly inside another holder's.
/// The draft holding the words where M lays them holds the composition's
/// placement, whichever spot it reads as (`MergedList::spot`).
pub struct MergedList(Vec<Arranged>);

impl MergedList {
    /// Returns the merged list a composition's `ispans` lay.
    pub fn of(ispans: &[PlacedIspan]) -> MergedList {
        MergedList(ispans.iter().map(|p| Arranged::new(p.ispan.origin.clone(), p.ispan.i_start, p.ispan.width)).collect())
    }

    /// Returns the list.
    pub fn list(&self) -> &[Arranged] {
        &self.0
    }

    /// Returns the spot M lays the words of `gap`'s placed holder at.
    ///
    /// It is the anchors M holds nearest before the words and nearest after
    /// them, of every `after` and `before` the gap's spots name, as a `Spot`
    /// of that holder (CM-I33). The spots' anchors are the base positions
    /// every holder keeps, so it is read as a holder's own spot is
    /// (`spot_holds`): where M holds no named anchor on one side of the
    /// words, that side is open, as an end of the document is. `None` at a
    /// gap with no spots, at one placed by no one holder, and where M holds
    /// none of that holder's words.
    fn spot(&self, gap: &Gap) -> Option<Spot> {
        if gap.spots.is_empty() {
            return None;
        }
        let Placement::Order(placed) = &gap.placed else { return None };
        let [holder] = placed.as_slice() else { return None };
        let mut words: Option<(u64, u64)> = None;
        for (_, ispan) in gap.ispans.iter().filter(|(side, _)| side == holder) {
            let (first, last) = held_ordinals(&self.0, ispan)?;
            words = Some(words.map_or((first, last), |(lo, hi)| (lo.min(first), hi.max(last))));
        }
        let (first, last) = words?;
        let mut after: Option<(u64, &Address)> = None;
        let mut before: Option<(u64, &Address)> = None;
        for anchor in gap.spots.iter().flat_map(|s| s.after.iter().chain(&s.before)) {
            let Some(at) = anchored(&self.0, anchor) else { continue };
            if at < first && after.is_none_or(|(nearest, _)| at > nearest) {
                after = Some((at, anchor));
            }
            if at > last && before.is_none_or(|(nearest, _)| at < nearest) {
                before = Some((at, anchor));
            }
        }
        Some(Spot { side: *holder, after: after.map(|(_, a)| a.clone()), before: before.map(|(_, a)| a.clone()) })
    }
}

/// Returns the words of `draft`'s image that `selection` holds, in the
/// draft's order: each of its ispans cut to the positions some ispan of the
/// selection holds by identity (CLIENT-2587).
///
/// It is what a shot of `selection` publishes from the draft, its ispans
/// placed where the draft arranges them and laid in the draft's order,
/// whatever order the selection names them in
/// (`skep_client::publication::place_selection`).
pub fn selected_image(draft: &[Arranged], selection: &[Arranged]) -> Vec<Arranged> {
    let mut out = Vec::new();
    for r in draft {
        let mut held: Vec<(u64, u64)> = selection.iter().filter(|s| s.origin == r.origin).map(|s| (r.i_start.max(s.i_start), r.reach().min(s.reach()))).filter(|(lo, hi)| lo < hi).collect();
        held.sort_unstable();
        let mut cut: Vec<(u64, u64)> = Vec::new();
        for (lo, hi) in held {
            match cut.last_mut() {
                Some(last) if last.1 >= lo => last.1 = last.1.max(hi),
                _ => cut.push((lo, hi)),
            }
        }
        out.extend(cut.into_iter().map(|(lo, hi)| Arranged::new(r.origin.clone(), lo, hi - lo)));
    }
    out
}

/// Returns the holder's placement the draft's image now holds at each
/// unsettled `moves` gap with spots among `gaps`, where it is another
/// side's than the default's (`moved_to`), as the resolution of the merger
/// `by` names (CM-I33).
///
/// `m` is the merged list of the composition `gaps` are.
pub fn holders_moved(gaps: &[Gap], image: &[Arranged], m: &MergedList, by: &ResolvedBy) -> Vec<Resolution> {
    gaps.iter()
        .filter(|g| !g.settled)
        .filter_map(|gap| moved_to(gap, image, m).map(|side| Resolution { gap: gap.id, choice: Choice::Order(vec![side]), by: by.clone() }))
        .collect()
}

/// Returns the other holder at whose spot a `moves` gap with spots' words
/// stand in `image` (CM-I33), `None` where they stand at the default's, at
/// no holder's or at more than one other's, and at every other gap.
///
/// The gap's words are one identity whoever holds them, so they are found
/// by the default holder's ispans, and they stand at a holder's spot where
/// they lie whole after its `after` anchor and before its `before` in the
/// image (`spot_holds`); words not whole there, gone or cut, stand at no
/// spot. A spot is read by the anchors the draft still holds: one it no
/// longer holds bounds nothing, as an end of the document does. The words
/// stand at the default where the default holder's own spot holds them, or
/// the spot `m`, the composition's merged list, lays them at
/// (`MergedList::spot`): a default its spot's anchors parted in the spine
/// is laid after the left one (R4 i), which another holder's spot can
/// hold. The words are a holder's placement only where its spot is the one
/// other holder's that holds them and the default's does not: a deleted
/// neighbour leaves the default's spot open, and the words stand at the
/// default.
fn moved_to(gap: &Gap, image: &[Arranged], m: &MergedList) -> Option<SideIx> {
    if gap.spots.is_empty() {
        return None;
    }
    let Placement::Order(placed) = &gap.placed else { return None };
    let [default] = placed.as_slice() else { return None };
    let mut words: Option<(u64, u64)> = None;
    for (_, ispan) in gap.ispans.iter().filter(|(side, _)| side == default) {
        let first = ordinal_in(image, &ispan.origin, ispan.i_start)?;
        let last = ordinal_in(image, &ispan.origin, ispan.reach().saturating_sub(1))?;
        words = Some(words.map_or((first, last), |(lo, hi)| (lo.min(first), hi.max(last))));
    }
    let words = words?;
    let holds = |spot: &Spot| spot_holds(image, spot, words);
    if gap.spots.iter().any(|s| s.side == *default && holds(s)) || m.spot(gap).is_some_and(|laid| holds(&laid)) {
        return None;
    }
    match gap.spots.iter().filter(|s| s.side != *default && holds(s)).map(|s| s.side).collect::<Vec<SideIx>>().as_slice() {
        [side] => Some(*side),
        _ => None,
    }
}

/// Returns the first `moves` gap with spots among `gaps` whose words the
/// whole draft's image holds elsewhere than the composition placed them, a
/// gap no choice in `chosen` names (CLIENT-2587).
///
/// `m` is the merged list of the composition `gaps` are. The words are read
/// over the whole draft as a re-open reads them: at an unsettled gap they
/// stand elsewhere where they lie at one other holder's spot alone and
/// neither at the default's spot nor where `m` lays them (`moved_to`), and
/// at a gap the merger settled where the holder's placement it took no
/// longer holds them (`draft_holds`). Only a composition places the words
/// at another holder's spot, so a landing over either would record a
/// placement the draft no longer holds, and composing again reads the gap
/// as the draft holds it. A gap a choice names is read by that choice
/// (`draft_holds`); words gone, or at no holder's spot, leave an unsettled
/// gap at its default.
pub fn spots_edited(gaps: &[Gap], chosen: &BTreeMap<usize, Placement>, whole: &[Arranged], m: &MergedList) -> Option<GapId> {
    gaps.iter()
        .enumerate()
        .filter(|(ix, g)| !g.spots.is_empty() && !chosen.contains_key(ix))
        .find(|(_, g)| if g.settled { g.resolved_by != Some(ResolvedBy::Rule) && !draft_holds(g, &g.placed, whole, m) } else { moved_to(g, whole, m).is_some() })
        .map(|(_, g)| g.id)
}

/// Returns the choice `image` holds at `gap` in place of its default,
/// `None` where the default still holds or the image holds none of the
/// gap's choices (CLIENT-2577).
///
/// The candidates are read off the ispans as a landing's choice is
/// (`first_ordinal`): the omission where every ispan of the gap is gone, else
/// the order of the sides with an ispan standing, each side placed by the
/// lowest first ordinal among the words it alone lists — a word two sides
/// placed alike is listed under each that keeps it (`Gap::ispans`) — or among
/// its ispans where it lists none alone; then each side alone, which is the
/// reading where the sides list the same words in two orders. The first
/// candidate the image holds is the gap's choice (`ispans_hold`) — every ispan
/// of a listed side standing, the listed sides' ispans rising side after side,
/// and every ispan of a side left out gone, save the words a listed side lays —
/// so an edit that interleaves two sides' ispans, reorders one side's own, or
/// leaves some of a side's ispans and not others holds none. At a gap of one
/// side placed `after` or `before`, its ispans standing in order hold the
/// default, so the one choice read there is the omission. A `moves` gap is
/// read by none: one with spots by where its words stand (`moved_to`),
/// which the re-open composes again, and a spine's by nothing the draft
/// holds (`ispans_hold`). The shell composes the head and one side, so a gap
/// holds two sides at most and at most three candidates are read.
pub fn edit_choice(gap: &Gap, image: &[Arranged]) -> Option<Placement> {
    if gap.kind == GapKind::Moves || ispans_hold(gap, &gap.placed, image) {
        return None;
    }
    let mut sides: Vec<SideIx> = Vec::new();
    for (side, _) in &gap.ispans {
        if !sides.contains(side) {
            sides.push(*side);
        }
    }
    // A side's lowest first ordinal, among the words it alone lists where it
    // lists any.
    let lowest = |s: SideIx| -> Option<u64> {
        let others: Vec<&Ispan> = gap.ispans.iter().filter(|(side, _)| *side != s).map(|(_, ispan)| ispan).collect();
        let own: Vec<&Ispan> = gap.ispans.iter().filter(|(side, _)| *side == s).map(|(_, ispan)| ispan).collect();
        let alone: Vec<Ispan> = own.iter().flat_map(|ispan| ispan.without(others.iter().copied())).collect();
        let read: Vec<&Ispan> = if alone.is_empty() { own } else { alone.iter().collect() };
        read.into_iter().filter_map(|ispan| first_ordinal(image, ispan)).min()
    };
    let mut standing: Vec<(SideIx, u64)> = sides.iter().filter_map(|&s| Some((s, lowest(s)?))).collect();
    standing.sort_by_key(|&(_, first)| first);
    let read = if standing.is_empty() { Placement::Omitted } else { Placement::Order(standing.into_iter().map(|(side, _)| side).collect()) };
    std::iter::once(read).chain(sides.into_iter().map(|s| Placement::Order(vec![s]))).find(|candidate| ispans_hold(gap, candidate, image))
}
