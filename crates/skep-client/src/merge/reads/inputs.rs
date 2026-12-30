//! A merge's inputs and its composition's result (the merge record's §7).
//!
//! [`Inputs`] is what the caller names — the trunk, its head, the sides,
//! the switches, the record's kind and, to be checked, a base; each
//! [`Side`] has its [`Role`] in the record; [`Merged`] is what
//! [`compose`](super::compose) answers before anything is written, each ispan
//! of M with its [`Family`]. How the base and the one position P are derived
//! is the `reads` module's doc.

use skep_address::Address;

use crate::merge::compose::{Composed, Ispan, Options, PlacedIspan, Placement, Resolution, ResolvedBy, SideIx};
use crate::merge::record::{Record, RecordKey};

use super::addresses::ispans_of;
use super::reader::Imaged;
use super::readings::{family_of, Held};
use super::refusal::Refusal;

// ── the inputs ────────────────────────────────────────────────────────────

/// What a merge is composed from (the merge record's §7, `Inputs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inputs {
    /// The trunk document `D`.
    pub doc: Address,
    /// The head member `D.h` — side A in every shape the record draws.
    ///
    /// No read answers a bare document's head member (unverified-here 7), so
    /// the caller names it, from its own knowledge or from [`head_of`].
    ///
    /// [`head_of`]: super::head_of
    pub head: Address,
    /// The base, where the caller names it.
    ///
    /// Derived where `None`, from where each side's line of recorded bases ends
    /// (the `reads` module's doc) — a member, or the document itself where a
    /// side was begun before its first version — so no merge needs one named
    /// (§1.2). A named one is checked against the derived base and refused
    /// where it disagrees: beside a draft side [`Refusal::DraftBaseDisagrees`],
    /// beside member sides alone [`Refusal::NamedBaseDisagrees`]; beside a fork
    /// side it is refused unread ([`Refusal::ForkBaseNamed`]).
    ///
    /// [`Refusal::DraftBaseDisagrees`]: super::Refusal::DraftBaseDisagrees
    /// [`Refusal::NamedBaseDisagrees`]: super::Refusal::NamedBaseDisagrees
    /// [`Refusal::ForkBaseNamed`]: super::Refusal::ForkBaseNamed
    pub base: Option<Address>,
    /// The other sides, in commit order.
    ///
    /// At most 255: every list a merge composes is numbered by one byte,
    /// the head's first, and [`compose`] refuses more before any read.
    ///
    /// [`compose`]: super::compose
    pub sides: Vec<Side>,
    /// The composition's switches and the merger's resolutions.
    pub options: Options,
    /// The merge record kind's type address.
    ///
    /// It is the link's type slot and the record's class. Decision 9's row is
    /// interim and unpinned, so the embedder names it.
    pub kind: Address,
}

/// One side of a merge besides the head (the merge record's §7, `Side`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Side {
    /// A member of the document's chain.
    ///
    /// It is a daughter, or a daughter's daughter, its line of recorded
    /// bases walked from itself (the `reads` module's doc).
    Member(Address),
    /// A draft of the trunk owner's account (§1.2 shape (2)).
    ///
    /// It is read as of `position` where one is given — which is then the
    /// position P the composition stands at, every side that can change read
    /// as of it — else at the head, fenced, P the position its fences and
    /// the others' stand at (the `reads` module's doc), its base and its
    /// image alike. Its anchor is the base the board records for it — the
    /// `base` member of its `doc_metadata`, the member or the bare document
    /// it was staged from, moved to the member each publication it rendered
    /// minted (wire.md §Namespace, `stage`) — read off the same answer as its
    /// state, so a record's side, which carries the position its draft was
    /// read at, composes against the base that stood then; the merge's base
    /// is derived up the recorded bases from it (the `reads` module's doc),
    /// so a draft staged before the document's first version merges over the
    /// document's own arrangement from before that version, whether it is
    /// still unpublished or its publication landed as version 1's daughter. A draft
    /// the board records no base for, or whose recorded base lies in another
    /// document, is refused [`Refusal::BaseUnknown`]; a base the caller names
    /// beside it must be the one the records derive
    /// ([`Refusal::DraftBaseDisagrees`]).
    ///
    /// [`Refusal::BaseUnknown`]: super::Refusal::BaseUnknown
    /// [`Refusal::DraftBaseDisagrees`]: super::Refusal::DraftBaseDisagrees
    Draft {
        /// The draft's address.
        at: Address,
        /// The commit position the draft is read at; `None` for the head.
        ///
        /// Read at the head, the draft is fenced. The record's side carries
        /// the position read either way: this one, or P, the position the
        /// composition's fences stand at.
        position: Option<u64>,
    },
    /// A cross-owner fork of the document (§1.2 shape (4), case (j)).
    ///
    /// It is another account's document, whose words the merge keeps as
    /// windows onto it. One of the trunk owner's own account is refused
    /// [`Refusal::ForkOfOwner`] before any `image`: the owner's draft is the
    /// [`Side::Draft`] side, whose words the shot re-mints as the document's
    /// own. The account is compared exactly, so a sub-account's or an
    /// agent's document stays a fork. One in the document's own tree — the
    /// document, a member of its chain or an address within either — is
    /// refused [`Refusal::BaseUnknown`] before any read.
    ///
    /// Its anchor is where the board records it standing (the owner's ruling of
    /// 2026-11-19; skep #1106): the base the board records for it where it
    /// records one — the `base` member of its `doc_metadata`, the member or the
    /// bare document another account's `stage` copied into it, or the base it
    /// inherited as an alternative, moved to the head by each landing into it —
    /// else its source, the `source` member, the version member or the bare
    /// document a `version` minted it sharing. Both are read off the fork's one
    /// `doc_metadata` — at the head its opening fence, else as of the
    /// composition's position — a recorded base never passed over for the
    /// source. The merge's base is derived up the recorded
    /// bases from the anchor (the `reads` module's doc), never the caller's to
    /// name ([`Refusal::ForkBaseNamed`]): a fork taken before the document's
    /// first version merges over the document's own arrangement from before
    /// that version. One the board records neither for, or whose recorded base,
    /// else source, lies in another document — a staged fork published as an
    /// edition of its own among them, its base moved to that edition's member —
    /// is refused [`Refusal::BaseUnknown`]. Read as named: a published fork
    /// with members of its own would float to its head, so the caller names the
    /// member of it it means. Its state — the position its text last changed
    /// at, `arranged_at` on the same `doc_metadata` — is recorded beside it
    /// ([`SideAt::Fork`](super::record::SideAt::Fork)), so a verifier tells a
    /// fork edited since the merge from a record that is wrong
    /// ([`Verdict::SideMoved`](super::record::Verdict::SideMoved)).
    ///
    /// [`Refusal::ForkOfOwner`]: super::Refusal::ForkOfOwner
    /// [`Refusal::BaseUnknown`]: super::Refusal::BaseUnknown
    /// [`Refusal::ForkBaseNamed`]: super::Refusal::ForkBaseNamed
    Fork(Address),
}

impl Side {
    /// Returns the side's address — the member, the draft, the fork.
    pub fn address(&self) -> &Address {
        match self {
            Side::Member(a) | Side::Fork(a) => a,
            Side::Draft { at, .. } => at,
        }
    }

    /// Returns the position a draft side is read at.
    pub(super) fn position(&self) -> Option<u64> {
        match self {
            Side::Draft { position, .. } => *position,
            Side::Member(_) | Side::Fork(_) => None,
        }
    }

    /// Returns the noun a refusal names the side by: `version`, `draft` or
    /// `fork`.
    pub(super) fn noun(&self) -> &'static str {
        match self {
            Side::Member(_) => "version",
            Side::Draft { .. } => "draft",
            Side::Fork(_) => "fork",
        }
    }
}

/// A side's role, as the record spells it (the merge record's §4, `role`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// The head member, side A.
    Head,
    /// A daughter of the document's chain.
    Alternative,
    /// A draft of the trunk owner's account.
    Draft,
    /// A cross-owner fork, of an account other than the trunk owner's.
    Fork,
}

impl Role {
    /// Returns the role's spelling in the record.
    ///
    /// It is `head`, `alternative`, `draft` or `fork`.
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Head => "head",
            Role::Alternative => "alternative",
            Role::Draft => "draft",
            Role::Fork => "fork",
        }
    }

    /// Returns the role a spelling names, `None` for any other text.
    pub fn parse(text: &str) -> Option<Role> {
        match text {
            "head" => Some(Role::Head),
            "alternative" => Some(Role::Alternative),
            "draft" => Some(Role::Draft),
            "fork" => Some(Role::Fork),
            _ => None,
        }
    }
}

/// An ispan's family in the shot (the merge record's §1.5).
///
/// The three families the wire states: the document's own I-space placed
/// by reference, a window onto another document, or a staging draft's text
/// re-inserted as fresh identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    /// The document's own I-space, by reference — its bytes signed by value.
    Own,
    /// Another document's I-space, kept as a window — signed by address.
    Window,
    /// A draft side's fresh text, re-inserted by the shot.
    ///
    /// It lands under the document's own I-space, its bytes signed by value.
    DraftNative,
}

/// What [`compose`] returns before anything is written.
///
/// It is the core's result wrapped with what the landing needs (the merge
/// record's §1.5, "What the library returns before the write"; §7,
/// `Merged`).
///
/// [`compose`]: super::compose
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Merged {
    /// The inputs as composed.
    pub inputs: Inputs,
    /// The core's result.
    ///
    /// It is M, the gap report, the counts, the value log, the resolutions
    /// not applied.
    pub composed: Composed,
    /// Each ispan of M's family, parallel to `composed.ispans`.
    pub families: Vec<Family>,
    /// The key the record is current under, `record`'s own.
    ///
    /// It is `(doc, base, {sides}, {states})` ([`Record::key`]). A fork's
    /// and a draft's state are terms of it, so a merge composed over a side
    /// whose text has changed since is another key.
    pub key: RecordKey,
    /// The cap on the ispans one write of the landing places.
    ///
    /// It is [`SHOT_ISPAN_CAP`]. A landing into a draft writes the merged list
    /// whole and holds `composed.counts.m` to it; a shot sends what the
    /// merge changes in the head and holds that to it. The count is carried
    /// whatever it is, so a face can show it; the refusal is the landing's.
    ///
    /// [`SHOT_ISPAN_CAP`]: super::SHOT_ISPAN_CAP
    pub cap: usize,
    /// The record the landing will write, unlanded.
    ///
    /// Its `landed`, its `claims` and its `replaces` are none, its draft
    /// side at `as_of`, the position the draft stood at as it was read, and
    /// its fork and draft sides with their states as of it. The landing
    /// fills all three: `replaces` from its own read of the merger's newest
    /// record for the key (the `land` module's doc; P20), never from
    /// `prior`, which can be another account's record.
    pub record: Record,
    /// The one position the composition stands at, P.
    ///
    /// It is the position the draft side named, else the highest `as_of` the
    /// opening fences answered: every side that can change held, at P, the
    /// state the composition read it in (the `reads` module's doc). It is
    /// never the highest `as_of` any read answered: the closing fences and
    /// the prior records' lookup read at the head and raise no position
    /// here. The draft landing is typed against it.
    pub as_of: u64,
    /// The standing record for the key, where one is current.
    ///
    /// It is §3's "What a second agent sees", under the reader's currency
    /// (the trunk owner's records first) at the composition — a record of
    /// the key, its sides' states included, so a record composed over a
    /// fork or a draft side read in another state is none. The landing never
    /// lands by it: it reads the merger's own newest record for the key
    /// when it lands (the `land` module's doc).
    pub prior: Option<Record>,
    /// The head's content extent as read — the shot's `base_extent`.
    pub head_extent: u64,
    /// The head's and each side's image, in side order.
    ///
    /// The landing reads the shot's values through them.
    pub(in crate::merge) maps: Vec<Imaged>,
    /// The base's image.
    pub(in crate::merge) base_image: Imaged,
    /// What the composition asked of the sides' values, which another choice of the
    /// merger's is composed from ([`Merged::chosen`]).
    pub(in crate::merge) held: Held,
    /// The position the head was minted at, off its fence's `doc_metadata`
    /// at a composition at the head; `None` at one named at a position,
    /// which fences nothing, and where the board serves none.
    ///
    /// Every record of a merge on the head was linked past it, so it floors
    /// the lookups of the records of the key and of the merge
    /// (`RecordKey::floor`); the landing reads it again where it is `None`.
    pub(in crate::merge) head_minted: Option<u64>,
}

impl Merged {
    /// Returns the base's text.
    ///
    /// # Errors
    ///
    /// An ispan of the image that is no content I-address: the board's fault, faced.
    pub(in crate::merge) fn base_ispans(&self) -> Result<Vec<Ispan>, Refusal> {
        Ok(ispans_of(&self.base_image.ispans)?)
    }

    /// Returns the head's text and each side's, in side order.
    ///
    /// # Errors
    ///
    /// As [`Merged::base_ispans`]'s.
    pub(in crate::merge) fn side_ispans(&self) -> Result<Vec<Vec<Ispan>>, Refusal> {
        self.maps.iter().map(|map| Ok(ispans_of(&map.ispans)?)).collect()
    }

    /// Settles the gap `ix` as `placed`, chosen by `by`, in the report and in the
    /// record that the landing writes.
    pub fn settle(&mut self, ix: usize, placed: &Placement, by: &ResolvedBy) {
        for gaps in [&mut self.record.gaps, &mut self.composed.gaps] {
            if let Some(gap) = gaps.get_mut(ix) {
                gap.placed = placed.clone();
                gap.settled = true;
                gap.resolved_by = Some(by.clone());
            }
        }
    }

    /// Returns the merge with `resolutions` behind the merger's choices that it carries,
    /// composed from what this one read: what [`compose`](super::compose) would answer
    /// with them.
    ///
    /// # Errors
    ///
    /// An ispan of an image that is no content I-address: the board's fault, faced.
    pub fn answered(&self, resolutions: Vec<Resolution>) -> Result<Merged, Refusal> {
        let composed = self.chosen(resolutions.clone())?;
        let mut merged = self.clone();
        merged.families = composed.ispans.iter().map(|p| family_of(&p.ispan.origin, &self.inputs.doc, &self.inputs.sides)).collect();
        merged.record.ispans = composed.counts;
        merged.record.gaps.clone_from(&composed.gaps);
        merged.record.values = composed.values.clone();
        merged.inputs.options.resolutions.extend(resolutions);
        merged.composed = composed;
        Ok(merged)
    }

    /// Returns whether the head stood by the position `at`.
    pub fn head_minted_by(&self, at: u64) -> bool {
        self.head_minted.is_none_or(|minted| minted <= at)
    }

    /// Takes `text` for the merged text, in place of the composed one.
    pub(in crate::merge) fn lay(&mut self, text: Vec<Ispan>) {
        self.families = text.iter().map(|r| family_of(&r.origin, &self.inputs.doc, &self.inputs.sides)).collect();
        self.composed.counts.m = text.len();
        self.record.ispans.m = text.len();
        self.composed.ispans = text.into_iter().map(|ispan| PlacedIspan { ispan, side: None }).collect();
    }

    /// Composes the same sides again with the merger's `resolutions` behind those that
    /// the inputs carry, asking the board nothing.
    ///
    /// # Errors
    ///
    /// An ispan of an image that is no content I-address: the board's fault, faced.
    pub(in crate::merge) fn chosen(&self, resolutions: Vec<Resolution>) -> Result<Composed, Refusal> {
        let sides: Vec<(SideIx, Vec<Ispan>)> = (0..=u8::MAX).map(SideIx).zip(self.side_ispans()?).collect();
        let resolutions = self.inputs.options.resolutions.iter().cloned().chain(resolutions).collect();
        let options = Options { resolutions, ..self.inputs.options.clone() };
        Ok(self.held.composed(&self.base_ispans()?, &self.inputs.doc, &sides, &options))
    }

    /// Returns the composition of `texts` over `base`, the head's text first, with
    /// what `spelled` says stands at each position, for a test that has no board.
    #[cfg(test)]
    pub(in crate::merge) fn of_texts(doc: &Address, base: &[Ispan], texts: &[Vec<Ispan>], dedup: bool, spelled: &dyn Fn(&Ispan) -> Vec<crate::merge::Item>) -> Merged {
        use crate::merge::compose::LineRead;
        use crate::merge::record::{self, SideAt};
        let sides: Vec<(SideIx, Vec<Ispan>)> = (0..=u8::MAX).map(SideIx).zip(texts.iter().cloned()).collect();
        let kept = std::cell::RefCell::new(Held::default());
        let values = |side: SideIx, ispan: &Ispan| {
            kept.borrow_mut().keep_values(side, ispan, spelled(ispan));
            Some(spelled(ispan))
        };
        let lines = |side: SideIx, ispan: &Ispan, _: &crate::merge::compose::LinePair| {
            let read = LineRead::of(&spelled(ispan), ispan.width);
            kept.borrow_mut().keep_lines(side, ispan, read.clone());
            Some(read)
        };
        let options = Options { dedup, ..Options::default() };
        let composed = crate::merge::compose::compose_asking(base, doc, &sides, None, &options, &values, &lines);
        let imaged = |doc: Address, text: &[Ispan]| {
            let mut at = 1;
            let ispans = text.iter().map(|r| {
                let ordinal = at;
                at += r.width;
                crate::board::answers::ImageIspan { ordinal, prefix: super::content_prefix(&r.origin), first: r.i_start, width: r.width }
            });
            let ispans: Vec<_> = ispans.collect();
            Imaged { doc, own: false, at: None, extent: at - 1, ispans, as_of: None }
        };
        let member = |k: usize| crate::address::parse_address(&format!("{doc}.{k}")).expect("a member");
        let names: Vec<SideAt> = (0..texts.len()).map(|k| SideAt::Member { at: member(k + 2), role: if k == 0 { Role::Head } else { Role::Alternative } }).collect();
        let record = Record { doc: doc.clone(), base: member(1), sides: names, landed: None, claims: Vec::new(), ispans: composed.counts, retries: 0, gaps: composed.gaps.clone(), values: composed.values.clone(), answers: Vec::new(), replaces: None, by: record::by(), link: None };
        let inputs = Inputs { doc: doc.clone(), head: member(2), base: None, sides: (1..texts.len()).map(|k| Side::Member(member(k + 2))).collect(), options, kind: doc.clone() };
        let families = vec![Family::Own; composed.ispans.len()];
        let maps = texts.iter().enumerate().map(|(k, text)| imaged(member(k + 2), text)).collect();
        Merged { inputs, composed, families, key: record.key(), cap: super::SHOT_ISPAN_CAP, record, as_of: 1, prior: None, head_extent: 0, maps, base_image: imaged(member(1), base), held: kept.into_inner(), head_minted: None }
    }
}
