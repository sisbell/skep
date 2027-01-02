//! The publication composition's unit suite over a SCRIPTED BOARD: a
//! `Dialer` whose answers come from a `World` the test writes — the
//! documents' arrangements and bytes, every link with its slots and age, the
//! claims as supersession links, the feed's rows, the drafts' recorded bases
//! — which APPLIES a publication as the daemon does (a frame with no
//! `attest` refused at a claimed board serving `H.1`, the twin fence, the
//! kept places, an `old` refused `superseded` where a public successor an
//! active claim of the person's names covers the entry's published spans —
//! the claim naming `old` itself only where no member-position end lies on
//! the shot's new words, and over the spans less the words the member the
//! request's `base` names arranges over its positions `1 ..= base_extent`,
//! as the daemon's `base_ispans` reads them — one fresh identity per draft
//! identity, the
//! records, the copies resolved from the member's positions, the claims,
//! the retractions, the read-withs, the re-window, the base's move, the
//! memo) and keeps every frame it served, so a test pins what each step
//! reads, in what order and how many frames, and what the composition makes
//! of each answer, with no daemon. The suites that need the daemon itself
//! are `tests/it/publication.rs`.
//!
//! THE FIXTURE (`World::base`): the claimant `1.0.1` on a claimed board; `E`
//! a published edition holding "the quick brown fox" at `E.1`; `D` the
//! staging draft arranging `E`'s words by reference, ten new words of its
//! own and a window onto `O`, the person's own unpublished origin; `N` the
//! notes; `S` a public set `E` is read with, `S2` one it is not; links in the
//! three homes of the person's on the selection's words, one of another
//! account's and one of a sub-account's on the same words, a whole-work
//! link, the edition's own published marks, three held removals in `D` (one
//! re-made, one spent, one plain), an accepted original with its claim and
//! copy, a revised original, and a counterpart record of an earlier shot
//! with a private link on its `from` words.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use skep_address::{Address, Span};
use skep_identity::{entry_body_publication, entry_frame, unit_span, DepositHome, DepositKind, DepositRow, DepositSlot, DocTerm, PublicKey, SlotElement};
use skep_signature::HybridSigner;

use crate::address::parse_address;
use crate::board::answers::LinkSpan;
use crate::board::frames::{T_CONCERNS, T_CORRESPONDENCE, T_EDITION, T_EXECUTABLE, T_FIXES, T_FOUND_WHILE, T_HELD_REMOVAL, T_MARKS, T_PATH, T_PIECE, T_READ_WITH, T_SNAPSHOT, T_STAGES_FOR, T_SYMLINK, T_TITLE, T_TREE_DESIGNATION, T_WORKS_ON};
use crate::board::{Board, Token, HEAD_MEMBER_1, T_RETRACTION, T_SUPERSEDES};
use crate::dial::{DialError, Dialer, Headers, Request as DialRequest, RequestHead, Response, StreamedResponse};
use crate::leak_gate::tests::{harmless_runs, throwaway_key, KEYS};
use crate::leak_gate::{look, Matter, OwnSecrets, Passage, Place, Stopped, Unanswered, Unjudged, Unlooked};
use crate::origin::Origin;
use crate::sign::Signer;
use crate::unsealed::{Of, Unknown};

use super::base::Base as DraftBase;
use super::enumerate::{disjoint_places, joined, merged, place_selection, RecordWalk, T_ALLOW_LINE};
use super::panel::Destination;
use super::request::{Confirmed, Inert, OwnedRow, Piece};
use super::send::{AckVia, OwnFault, Refusal, Sent};
use super::*;

const TOKEN: &str = "9f3a6c21d4b8e07a5c1b2d4e6f708192";
const ACCOUNT: &str = "1.0.1";
const DOC1: &str = "1.0.1.0.1";
/// `E` the published edition, `S`/`S2` the public sets, `D` the staging
/// draft, `N` the notes, `O` the person's unpublished origin, `Z` a private
/// far document, `SUB` a sub-account's draft, `OTHER` another account's.
const E: &str = "1.0.1.0.64";
const S: &str = "1.0.1.0.65";
const S2: &str = "1.0.1.0.66";
const D: &str = "1.0.1.0.67";
const N: &str = "1.0.1.0.68";
const O: &str = "1.0.1.0.69";
const Z: &str = "1.0.1.0.70";
const SUB: &str = "1.0.1.2.0.1";
const OTHER: &str = "1.0.2.0.1";
const T_STRONG: &str = "1.1.0.1.0.1.0.3.23.2";
const T_EMPHASIS: &str = "1.1.0.1.0.1.0.3.23.1";
const T_HEADING: &str = "1.1.0.1.0.1.0.3.20";
const T_MARK: &str = "1.1.0.1.0.1.0.3.23.4";
const T_CITATION: &str = "1.1.0.1.0.1.0.3.13";
const E_TEXT: &str = "the quick brown fox";
const D_TEXT: &str = " new words";
const O_TEXT: &str = "quote";

fn a(text: &str) -> Address {
    parse_address(text).expect("an address")
}

fn ispan(doc: &str, s: u64, w: u64) -> Ispan {
    Ispan::new(a(doc), s, w)
}

fn reply(status: u16, body: Value) -> Response {
    Response { status, headers: Headers::default(), body: body.to_string().into_bytes() }
}

fn chain_hex(position: u64) -> String {
    format!("{position:064x}")
}

/// The unit span at `addr` as `(start, width)`.
fn unit(addr: &str) -> (String, String) {
    (addr.to_string(), format!("{}1", "0.".repeat(addr.split('.').count() - 1)))
}

/// A content I-span of `doc` from ordinal `s`, `w` wide, as `(start, width)`.
fn iextent(doc: &str, s: u64, w: u64) -> (String, String) {
    let start = format!("{doc}.0.1.{s}");
    (start.clone(), format!("{}{w}", "0.".repeat(start.split('.').count() - 1)))
}

/// A stored span's addresses where it is a content span; none for a unit
/// span at a document or an account.
fn addresses(span: &(String, String)) -> Vec<String> {
    let (start, width) = span;
    let comps: Vec<&str> = start.split('.').collect();
    if !start.contains(".0.1.") || comps.len() < 8 {
        return Vec::new();
    }
    let w: u64 = width.rsplit('.').next().unwrap().parse().unwrap();
    let (prefix, first) = start.rsplit_once('.').unwrap();
    let first: u64 = first.parse().unwrap();
    (first..first + w).map(|k| format!("{prefix}.{k}")).collect()
}

#[derive(Debug, Clone)]
struct LinkRow {
    addr: String,
    home: String,
    from: Vec<(String, String)>,
    to: Vec<(String, String)>,
    ty: Vec<(String, String)>,
    at: u64,
    retracted: bool,
}

#[derive(Debug, Clone)]
struct DocState {
    ispans: Vec<Ispan>,
    published: bool,
    owner: String,
    placed: Option<u64>,
    base_extent: Option<u64>,
    /// The base the shot that minted a member named — `doc_metadata`'s
    /// `shot_base`; `None` in the birth shape and for no member.
    shot_base: Option<String>,
    /// The stretches of that base the shot's ispans replaced, each
    /// `(start, width, placed)` — `doc_metadata`'s `stretches`, served
    /// `null` where the shot named its whole arrangement.
    stretches: Vec<(u64, u64, u64)>,
    /// How many shots that named their stretches stand between a member
    /// and the nearest base none minted — `doc_metadata`'s `chain_depth`.
    chain_depth: u64,
    /// The surface a `stage` copied into it — `doc_metadata`'s `source`.
    source: Option<String>,
    /// The draft base the board records — `doc_metadata`'s `base`, and
    /// beside it `base_copied`, each answered as it stands.
    base: Option<String>,
    base_copied: Option<u64>,
    at: u64,
}

#[derive(Debug, Clone)]
struct FeedRow {
    at: u64,
    op: &'static str,
    docs: Vec<String>,
    key: Option<&'static str>,
}

/// The board as the test writes it.
#[derive(Default)]
struct World {
    position: u64,
    docs: BTreeMap<String, DocState>,
    /// What a document's entry answers for its `stretches` in place of the
    /// list it holds: any JSON, or `None` for an entry with no such member.
    odd_stretches: BTreeMap<String, Option<Value>>,
    values: BTreeMap<(String, u64), u8>,
    /// The positions holding a composite value, an atom, in place of a byte.
    atoms: BTreeMap<(String, u64), String>,
    links: Vec<LinkRow>,
    rows: Vec<FeedRow>,
    next_fresh: BTreeMap<String, u64>,
    next_doc: u64,
    trunk_head: BTreeMap<String, String>,
    /// The per-session idempotency memo: an id's acknowledgment.
    memo: BTreeMap<String, Value>,
    /// The next publish is answered this document, applied not.
    refuse_next: Option<Value>,
    /// The most rows that a page of the feed fits, where it fits few: rows as
    /// long as a landing's of many files.
    rows_fit: Option<usize>,
    /// What an op's answers hold in place of what the world says: the op, the
    /// place in the answer and what stands there, an answer that does not
    /// read.
    damaged: Vec<(&'static str, &'static str, Value)>,
    /// The next N acknowledgments are lost at the transport, the write
    /// applied.
    drop_acks: usize,
    /// The next N `find_links_v` answer `503 scan_busy`.
    busy: usize,
    /// The next N `doc_metadata` answer `503 history_busy`.
    history_busy: usize,
    /// The most ispans one `image` answer carries: a region of more answers a
    /// page of this many under `image_page`, and where the rest begins.
    image_cap: usize,
    /// `/health` names a claimant.
    claimed: bool,
    /// `H.1` answers its record.
    head: bool,
    /// `H.1` answers a record that stands and cannot be read.
    damaged_head: bool,
    /// A claim lands before the next publish is judged: from then on
    /// `/health` names a claimant and `H.1` answers its record.
    claim_at_publish: bool,
    key: Option<PublicKey>,
    /// What `publish_cost` answers: the price's twelve figures as the test
    /// scripts them, or [`World::admitted`]'s where it scripts none.
    cost: Option<Value>,
    /// Every `publish_cost` answers `503 history_busy`, past every reissue:
    /// a board that cannot be asked.
    cost_unanswered: bool,
    /// What a delivery holds in place of the words of an origin.
    masked: BTreeMap<String, Mask>,
}

/// What stands in a delivery for words that it does not hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mask {
    /// They are withheld from the reader.
    Withheld,
    /// An item of a kind no client knows.
    Unknown,
}

impl World {
    /// A price inside every budget, for the cells that script none: the
    /// budgets a board of this build answers, the re-insert's two M5's own.
    fn admitted() -> Value {
        json!({
            "homes": 3, "entries": 2, "rewindow": 40, "fence": 1, "by_reference": 2, "staged_bytes": 9_000, "units": 1,
            "read_budget": 708_608, "entry_budget": 65_536, "byte_budget": 67_108_864,
            "unit_budget": skep_arrangement::MAX_REINSERTED_UNITS, "position_budget": skep_arrangement::MAX_REINSERTED_VALUES,
        })
    }

    fn doc(&mut self, text: &str, published: bool, owner: &str, ispans: Vec<Ispan>) {
        self.position += 1;
        self.docs.insert(text.to_string(), DocState { ispans, published, owner: owner.to_string(), placed: None, base_extent: None, shot_base: None, stretches: Vec::new(), chain_depth: 0, source: None, base: None, base_copied: None, at: self.position });
    }

    fn text(&mut self, origin: &str, from: u64, text: &str) {
        for (k, b) in text.bytes().enumerate() {
            self.values.insert((origin.to_string(), from + k as u64), b);
        }
        let next = self.next_fresh.entry(origin.to_string()).or_insert(1);
        *next = (*next).max(from + text.len() as u64);
    }

    /// An atom at `origin`'s ordinal `n`: one composite value.
    fn atom(&mut self, origin: &str, n: u64, atom: &str) {
        self.atoms.insert((origin.to_string(), n), atom.to_string());
        let next = self.next_fresh.entry(origin.to_string()).or_insert(1);
        *next = (*next).max(n + 1);
    }

    /// A link homed in `home`, at the next position: its address.
    fn link(&mut self, home: &str, from: Vec<(String, String)>, to: Vec<(String, String)>, ty: Vec<(String, String)>) -> String {
        let n = self.links.iter().filter(|l| l.home == home).count() + 1;
        let addr = format!("{home}.0.2.{n}");
        self.position += 1;
        self.links.push(LinkRow { addr: addr.clone(), home: home.to_string(), from, to, ty, at: self.position, retracted: false });
        self.rows.push(FeedRow { at: self.position, op: "make_link", docs: vec![home.to_string()], key: Some("bare") });
        addr
    }

    fn typed(&mut self, home: &str, from: Vec<(String, String)>, to: Vec<(String, String)>, ty: &str) -> String {
        self.link(home, from, to, vec![unit(ty)])
    }

    /// The claim `old` → `new`, homed in `home`.
    fn claim(&mut self, home: &str, old: &str, new: &str) -> String {
        self.typed(home, vec![unit(old)], vec![unit(new)], T_SUPERSEDES)
    }

    /// A retraction of `target` homed in `home`; the target retracted.
    fn retract(&mut self, home: &str, target: &str) -> String {
        let r = self.typed(home, vec![unit(home)], vec![unit(target)], T_RETRACTION);
        if let Some(l) = self.links.iter_mut().find(|l| l.addr == target) {
            l.retracted = true;
        }
        r
    }

    /// Records `draft` as staged from `from`, as the board's `stage` does
    /// (wire.md §Namespace): `from`'s reading surface — a trunk's head where
    /// it has members — the draft's source; a published surface its base,
    /// at its whole count; a draft's own recorded base inherited, and none
    /// where it holds none. The draft's arrangement is the cell's.
    fn stage(&mut self, draft: &str, from: &str) {
        let surface = self.trunk_head.get(from).cloned().unwrap_or_else(|| from.to_string());
        let source = self.docs[&surface].clone();
        let (base, copied) = if source.published { (Some(surface.clone()), Some(source.ispans.iter().map(|r| r.width).sum())) } else { (source.base, source.base_copied) };
        let d = self.docs.get_mut(draft).expect("the draft");
        d.source = Some(surface);
        d.base = base;
        d.base_copied = copied;
    }

    /// The fixture (the module doc). Returns the addresses the cells name.
    fn base() -> (World, Named) {
        let mut w = World { position: 10, next_doc: 82, image_cap: 1 << 12, claimed: true, head: true, ..World::default() };
        w.doc(DOC1, true, ACCOUNT, Vec::new());
        w.text(E, 1, E_TEXT);
        w.doc(E, true, ACCOUNT, vec![ispan(E, 1, 19)]);
        w.doc(&format!("{E}.1"), true, ACCOUNT, vec![ispan(E, 1, 19)]);
        w.docs.get_mut(&format!("{E}.1")).unwrap().placed = Some(19);
        // The fixture's base stands one shot short of the bound on its chain
        // of bases, so a publication off it names its WHOLE arrangement: the
        // cells pin each list of the request over the whole selection. The
        // cells of the change form set the depth back to 0 (`by_its_change`).
        w.docs.get_mut(&format!("{E}.1")).unwrap().chain_depth = WHOLE_FORM_EVERY - 1;
        w.trunk_head.insert(E.to_string(), format!("{E}.1"));
        w.rows.push(FeedRow { at: w.position, op: "publish", docs: vec![format!("{E}.1")], key: None });
        w.text(S, 1, "set one");
        w.doc(S, true, ACCOUNT, vec![ispan(S, 1, 7)]);
        w.text(S2, 1, "set two");
        w.doc(S2, true, ACCOUNT, vec![ispan(S2, 1, 7)]);
        w.text(D, 1, D_TEXT);
        w.text(O, 1, O_TEXT);
        w.doc(O, false, ACCOUNT, vec![ispan(O, 1, 5)]);
        w.doc(D, false, ACCOUNT, vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5)]);
        w.text(N, 1, "notes here");
        w.doc(N, false, ACCOUNT, vec![ispan(N, 1, 10)]);
        w.text(Z, 1, "zed");
        w.doc(Z, false, ACCOUNT, vec![ispan(Z, 1, 3)]);
        w.text(SUB, 1, "sub");
        w.doc(SUB, false, "1.0.1.2", vec![ispan(SUB, 1, 3)]);
        w.text(OTHER, 1, "other");
        w.doc(OTHER, false, "1.0.2", vec![ispan(OTHER, 1, 5)]);
        // The ceremony's records in doc 1: whole-work ends, record classes.
        w.typed(DOC1, vec![unit(ACCOUNT)], vec![], crate::board::T_CLAIM);
        // The draft's own set.
        let mark_d = w.typed(D, vec![], vec![iextent(D, 2, 3)], T_STRONG);
        let heading_d = w.link(D, vec![], vec![iextent(D, 1, 12)], vec![unit(T_HEADING), unit("1.1.0.1.0.1.0.1.3")]);
        let cite_d = w.typed(D, vec![iextent(D, 6, 5)], vec![iextent(Z, 1, 3)], T_CITATION);
        let cut_d = w.typed(D, vec![iextent(D, 9, 4)], vec![], T_CITATION);
        let left_d = w.typed(D, vec![iextent(D, 11, 2)], vec![iextent(E, 1, 3)], T_CITATION);
        // The notes.
        let l1_n = w.typed(N, vec![iextent(E, 5, 5)], vec![iextent(N, 1, 5)], T_CITATION);
        let whole = w.typed(N, vec![unit(E)], vec![iextent(N, 6, 4)], T_CITATION);
        // The public sets, and the read-with E stands with S.
        let k_s = w.typed(S, vec![iextent(E, 1, 3)], vec![], T_CITATION);
        let k2_s2 = w.typed(S2, vec![iextent(E, 1, 3)], vec![], T_MARK);
        let rw = w.typed(S, vec![unit(E)], vec![unit(S)], T_READ_WITH);
        // Others' links on the same words.
        let other = w.typed(OTHER, vec![iextent(E, 1, 3)], vec![], T_CITATION);
        let sub = w.typed(SUB, vec![iextent(E, 1, 3)], vec![], T_CITATION);
        // The edition's own published marks, and the held removals.
        let e1 = format!("{E}.1");
        let mpub = w.typed(&e1, vec![], vec![iextent(E, 5, 5)], T_STRONG);
        let mpub2 = w.typed(&e1, vec![], vec![iextent(E, 10, 5)], T_STRONG);
        let mpub3 = w.typed(&e1, vec![], vec![iextent(E, 15, 5)], T_HEADING);
        let held = w.typed(D, vec![], vec![unit(&mpub)], T_HELD_REMOVAL);
        let held2 = w.typed(D, vec![], vec![unit(&mpub2)], T_HELD_REMOVAL);
        let held3 = w.typed(D, vec![], vec![unit(&mpub3)], T_HELD_REMOVAL);
        w.retract(&e1, &mpub2);
        let mark_d2 = w.typed(D, vec![], vec![iextent(E, 5, 5)], T_STRONG);
        // An accepted original: the copy at E.1 and the claim at home.
        let l_acc = w.typed(N, vec![iextent(E, 10, 5)], vec![iextent(N, 1, 5)], T_CITATION);
        let copy = w.typed(&e1, vec![iextent(E, 10, 5)], vec![iextent(N, 1, 5)], T_CITATION);
        let claim_acc = w.claim(N, &l_acc, &copy);
        // A revised original: its accept's claim and the retype's.
        let l_orig = w.typed(N, vec![iextent(E, 16, 3)], vec![iextent(N, 6, 4)], T_CITATION);
        let copy_orig = w.typed(&e1, vec![iextent(E, 16, 3)], vec![iextent(N, 6, 4)], T_CITATION);
        w.claim(N, &l_orig, &copy_orig);
        let l_rev = w.typed(N, vec![iextent(E, 16, 3)], vec![iextent(N, 6, 4)], T_HEADING);
        w.claim(N, &l_orig, &l_rev);
        // An earlier shot's record in D and a private link on its from words.
        let record = w.typed(D, vec![iextent(D, 20, 4)], vec![iextent(E, 16, 4)], T_CORRESPONDENCE);
        let l_rt = w.typed(N, vec![iextent(D, 20, 4)], vec![iextent(N, 1, 2)], T_CITATION);
        let named = Named { mark_d, heading_d, cite_d, cut_d, left_d, l1_n, whole, k_s, k2_s2, rw, other, sub, mpub, mpub2, mpub3, held, held2, held3, mark_d2, l_acc, copy, claim_acc, l_orig, l_rev, record, l_rt };
        (w, named)
    }

    fn readable(&self, home: &str) -> bool {
        let Some(doc) = trunk_of(home).and_then(|t| self.docs.get(&t).cloned()) else { return false };
        doc.published || doc.owner == ACCOUNT || doc.owner.starts_with("1.0.1.")
    }

    fn arrangement(&self, doc: &str) -> Option<Vec<Ispan>> {
        self.docs.get(doc).map(|d| d.ispans.clone())
    }

    fn expand(ispans: &[Ispan]) -> Vec<(Address, u64)> {
        ispans.iter().flat_map(|r| (r.i_start..r.reach()).map(move |n| (r.origin.clone(), n))).collect()
    }

    fn coalesce(positions: Vec<(Address, u64)>) -> Vec<Ispan> {
        let mut out: Vec<Ispan> = Vec::new();
        for (origin, n) in positions {
            match out.last_mut() {
                Some(last) if last.origin == origin && last.reach() == n => last.width += 1,
                _ => out.push(Ispan::new(origin, n, 1)),
            }
        }
        out
    }

    fn fresh(&mut self, origin: &str) -> u64 {
        let next = self.next_fresh.entry(origin.to_string()).or_insert(1);
        let n = *next;
        *next += 1;
        n
    }

    /// The entry a `read_link` list answers for the link `l`, in its place:
    /// its value, its age and its state — `retracted_at` the position of
    /// the earliest retraction record naming it exactly, a record that was
    /// itself retracted among them, and `null` while it stands. The state is
    /// the link's own flag, which a publish sets beside the record it
    /// deposits: a link typed by an ancestor of the retraction type and
    /// aimed at `l` sets none.
    fn link_read(&self, l: &LinkRow) -> Value {
        let slot = |spans: &[(String, String)]| spans.iter().map(|(s, w)| json!({"start": s, "width": w})).collect::<Vec<_>>();
        let records = self.links.iter().filter(|r| r.ty == vec![unit(T_RETRACTION)] && r.to == vec![unit(&l.addr)]).map(|r| r.at);
        let retracted_at = l.retracted.then(|| records.min().unwrap_or(self.position));
        json!({"at": l.at, "link": {"slots": [slot(&l.from), slot(&l.to), slot(&l.ty)]}, "retracted_at": retracted_at, "time": null, "time_from": null})
    }

    /// The addresses at V-positions `region` of `doc`'s arrangement.
    fn addresses_at(&self, doc: &str, region: &[(u64, u64)]) -> BTreeSet<String> {
        let positions = Self::expand(&self.arrangement(doc).unwrap_or_default());
        let mut out = BTreeSet::new();
        for &(from, width) in region {
            for k in from..from + width {
                if let Some((origin, n)) = positions.get(k as usize - 1) {
                    out.insert(format!("{origin}.0.1.{n}"));
                }
            }
        }
        out
    }

    /// Returns how many ispans `region` resolves in `doc`, as the board counts
    /// them: for each span, the ispans of the arrangement it reaches.
    fn region_ispans(&self, doc: &str, region: &[(u64, u64)]) -> usize {
        let image = Self::coalesce(Self::expand(&self.arrangement(doc).unwrap_or_default()));
        let mut at = 1u64;
        let mut reaches: Vec<(u64, u64)> = Vec::with_capacity(image.len());
        for r in &image {
            reaches.push((at, at + r.width));
            at += r.width;
        }
        region.iter().map(|&(from, width)| reaches.iter().filter(|(lo, hi)| *lo < from + width && from < *hi).count()).sum()
    }

    fn touches_addresses(l: &LinkRow, addrs: &BTreeSet<String>, doc: &str) -> bool {
        l.from.iter().chain(&l.to).any(|s| {
            let covered = addresses(s);
            if covered.is_empty() {
                // A unit span at a document: a whole-work end on `doc` or its account.
                return s.0 == doc || doc.starts_with(&format!("{}.", s.0));
            }
            covered.iter().any(|a| addrs.contains(a))
        })
    }

    fn claims_answer(&self, rows: Vec<&LinkRow>) -> Value {
        let claims: Vec<Value> = rows.iter().map(|c| json!({"active": !c.retracted, "claim": c.addr, "home": c.home, "new": c.to[0].0, "old": c.from[0].0})).collect();
        json!({"resp": "claims", "as_of": self.position, "claims": claims})
    }

    /// The active supersession claims homed in a document the person owns
    /// exactly, each kept where `keep` holds.
    fn own_claims<'w>(&'w self, keep: impl Fn(&LinkRow) -> bool + 'w) -> impl Iterator<Item = &'w LinkRow> + 'w {
        let owned = |home: &str| trunk_of(home).and_then(|t| self.docs.get(&t)).is_some_and(|d| d.owner == ACCOUNT);
        self.links.iter().filter(move |l| !l.retracted && l.ty.first().is_some_and(|t| t.0 == T_SUPERSEDES) && owned(&l.home) && keep(l))
    }

    /// The content spans of a `links` entry's two ends on published
    /// identity, as the plan's `published_spans` reads them: the I-span form
    /// as given and the member-position form resolved through the request's
    /// ispans, every span of a named draft's own words left out.
    fn published_spans(entry: &Value, ispans: &[Ispan], named: &[String]) -> Vec<StoredIspan> {
        let mut out = Vec::new();
        for end in [&entry["from"], &entry["to"]] {
            let spans: Vec<StoredIspan> = if let Some(list) = end["spans"].as_array() {
                list.iter()
                    .map(|x| {
                        let (chain, first) = x["start"].as_str().unwrap().rsplit_once('.').unwrap();
                        StoredIspan { chain: chain.to_string(), first: first.parse().unwrap(), width: x["width"].as_str().unwrap().parse().unwrap() }
                    })
                    .collect()
            } else {
                Self::member_end(end, ispans).unwrap_or_default()
            };
            out.extend(spans.into_iter().filter(|s| !s.document().is_some_and(|d| named.contains(&d))));
        }
        out
    }

    /// Returns the I-spans a member-position end resolves to through `ispans`.
    ///
    /// It resolves the end as the plan's `member_end` does; an end of
    /// another form answers `None`.
    fn member_end(end: &Value, ispans: &[Ispan]) -> Option<Vec<StoredIspan>> {
        let spans: Vec<(u64, u64)> = end["member"].as_array()?.iter().map(|x| (x["ordinal"].as_str().unwrap().parse().unwrap(), x["width"].as_str().unwrap().parse().unwrap())).collect();
        Some(MemberImage::of(ispans).resolve_spans(&spans).expect("inside the placed positions"))
    }

    /// Returns whether a `links` entry's member-position end holds new words.
    ///
    /// Some span the end resolves to through the request's ispans lies on a
    /// named draft's own words, as the plan's `holds_new_words` reads it. An
    /// I-span end on those words names the draft's own identity, a far end
    /// on words the shot leaves out, and holds none.
    fn holds_new_words(entry: &Value, ispans: &[Ispan], named: &[String]) -> bool {
        [&entry["from"], &entry["to"]].into_iter().filter_map(|end| Self::member_end(end, ispans)).flatten().any(|s| s.document().is_some_and(|d| named.contains(&d)))
    }

    /// Returns the words the request's `base` holds, as the daemon's
    /// `base_ispans` reads them: the member's arrangement over its positions
    /// `1 ..= base_extent`; none where the base is no version member.
    fn base_held(&self, frame: &Value) -> Vec<StoredIspan> {
        let Some(base) = frame["base"].as_str() else { return Vec::new() };
        if trunk_of(base).as_deref() == Some(base) {
            return Vec::new();
        }
        let extent: usize = frame["base_extent"].as_str().and_then(|e| e.parse().ok()).unwrap_or(0);
        let positions: Vec<(Address, u64)> = Self::expand(&self.arrangement(base).unwrap_or_default()).into_iter().take(extent).collect();
        Self::coalesce(positions).iter().map(|r| StoredIspan { chain: r.chain(), first: r.i_start, width: r.width }).collect()
    }

    /// Whether an active claim of the person's names `old` and a successor
    /// homed in a published document of theirs whose ends hold each of
    /// `to_cover` within one of their spans — the plan's
    /// `superseded_by_own_claim`, no liveness of the successor asked; never
    /// where `spans`, the entry's published spans, is empty.
    fn superseded_by_own_claim(&self, old: &str, spans: &[StoredIspan], to_cover: &[StoredIspan]) -> bool {
        if spans.is_empty() {
            return false;
        }
        self.own_claims(|c| c.from.first().is_some_and(|s| s.0 == old)).any(|claim| {
            let new = &claim.to[0].0;
            let public = home_of_link(new).and_then(|h| self.docs.get(h)).is_some_and(|d| d.published && d.owner == ACCOUNT);
            let Some(successor) = self.links.iter().find(|l| l.addr == *new) else { return false };
            let ends: Vec<StoredIspan> = successor.from.iter().chain(&successor.to).filter_map(|(start, width)| StoredIspan::of(&LinkSpan { start: start.clone(), width: width.clone() })).collect();
            public && to_cover.iter().all(|s| ends.iter().any(|e| e.chain == s.chain && e.first <= s.first && s.reach() <= e.reach()))
        })
    }

    /// The originals `y` revises: the `old` of each active claim of the
    /// person's naming `y` as its `new` — the plan's `originals_of`.
    fn originals_of(&self, y: &str) -> Vec<String> {
        self.own_claims(|c| c.to.first().is_some_and(|s| s.0 == y)).map(|c| c.from[0].0.clone()).collect()
    }

    fn op(&mut self, frame: &Value) -> Result<Response, DialError> {
        let op = frame["op"].as_str().unwrap_or("?").to_string();
        let position = self.position;
        let rejected = |code: &str, extra: Value| {
            let mut v = json!({"resp": "rejected", "code": code, "disposition": "reorder", "op": op});
            if let Some(obj) = extra.as_object() {
                for (k, val) in obj {
                    v[k] = val.clone();
                }
            }
            reply(200, v)
        };
        match op.as_str() {
            "principal_prefix" => Ok(reply(200, json!({"resp": "addr", "as_of": position, "addr": ACCOUNT}))),
            "key_set" => {
                let key = self.key.clone().expect("the key");
                Ok(reply(200, json!({"resp": "key_set", "as_of": position, "retired": [], "enrolled": [{"alg": key.alg(), "key": key.to_hex(), "fingerprint": skep_identity::Fingerprint::of(&key).to_hex(), "anchor": false}]})))
            }
            "doc_metadata" => {
                if self.history_busy > 0 {
                    self.history_busy -= 1;
                    return Ok(reply(503, json!({"error": "history_busy", "detail": "the reconstruction pool is full; retry shortly", "op": "doc_metadata"})));
                }
                // One entry a document of the list, a refused one its
                // refusal in its place (the rejection less `resp` and `op`).
                let in_place = |code: &str, extra: Value| {
                    let mut v = json!({"code": code, "disposition": "reorder"});
                    if let Some(obj) = extra.as_object() {
                        for (k, val) in obj {
                            v[k] = val.clone();
                        }
                    }
                    v
                };
                let entry = |doc: &str| -> Value {
                    let Some(d) = self.docs.get(doc).cloned() else { return in_place("doc_not_registered", json!({})) };
                    if !self.readable(doc) {
                        return in_place("withheld", json!({"site": {"addr": doc}}));
                    }
                    // The newest member of the trunk's chain: the registered
                    // `⟨trunk⟩.k` of the greatest `k`, whichever member is named.
                    let head = trunk_of(doc).and_then(|trunk| {
                        let members = self.docs.keys().filter_map(|other| other.strip_prefix(&format!("{trunk}.")).filter(|k| !k.contains('.')).and_then(|k| k.parse::<u64>().ok()));
                        members.max().map(|k| format!("{trunk}.{k}"))
                    });
                    let mut told = json!({"head": head, "doc": trunk_of(doc), "published": d.published, "owner": d.owner, "placed": d.placed.map(|p| p.to_string()), "base_extent": d.base_extent.map(|e| e.to_string()), "shot_base": d.shot_base, "stretches": (!d.stretches.is_empty()).then(|| d.stretches.iter().map(|(start, width, placed)| json!({"start": start.to_string(), "width": width.to_string(), "placed": placed.to_string()})).collect::<Vec<_>>()), "chain_depth": d.placed.map(|_| d.chain_depth), "source": d.source, "base": d.base, "base_copied": d.base_copied.map(|c| c.to_string()), "own_count": d.ispans.iter().map(|r| r.width).sum::<u64>().to_string(), "at": d.at});
                    match self.odd_stretches.get(doc) {
                        Some(Some(list)) => told["stretches"] = list.clone(),
                        Some(None) => drop(told.as_object_mut().expect("an entry").remove("stretches")),
                        None => {}
                    }
                    told
                };
                let docs: Vec<Value> = frame["docs"].as_array().into_iter().flatten().filter_map(Value::as_str).map(entry).collect();
                Ok(reply(200, json!({"resp": "doc_metadata", "as_of": position, "docs": docs})))
            }
            "retrieve_doc_v_span_set" => {
                let doc = frame["doc"].as_str().unwrap();
                if !self.readable(doc) {
                    return Ok(rejected("withheld", json!({"site": {"addr": doc}})));
                }
                let Some(ispans) = self.arrangement(doc) else { return Ok(rejected("doc_not_registered", json!({}))) };
                let extent: u64 = ispans.iter().map(|r| r.width).sum();
                let set = if extent == 0 { json!([]) } else { json!([{"start": "1.1", "width": format!("0.{extent}")}]) };
                Ok(reply(200, json!({"resp": "span_set", "as_of": position, "set": set})))
            }
            "image" => {
                let doc = frame["d"].as_str().unwrap();
                let Some(ispans) = self.arrangement(doc) else { return Ok(rejected("doc_not_registered", json!({}))) };
                let (from, width) = span_of(&frame["region"][0]);
                let positions = Self::expand(&ispans);
                let clipped = Self::coalesce(positions.into_iter().skip(from as usize - 1).take(width as usize).collect());
                let served = |ispans: &[Ispan]| -> Vec<Value> { ispans.iter().map(|r| json!({"i_start": r.i_start_text(), "width": r.width.to_string()})).collect() };
                // Past the budget: the ispans that fit, each whole, and the
                // go-on at the reach of the last.
                if clipped.len() > self.image_cap {
                    let page = &clipped[..self.image_cap];
                    let reach = from + page.iter().map(|r| r.width).sum::<u64>();
                    let next = json!({"at": reach.to_string(), "surface": doc, "arranged_at": null});
                    return Ok(reply(200, json!({"resp": "image_page", "as_of": position, "ispans": served(page), "next": next})));
                }
                Ok(reply(200, json!({"resp": "ispans", "as_of": position, "ispans": served(&clipped)})))
            }
            "retrieve_v" => {
                let spec = &frame["specs"][0];
                let doc = spec["doc"].as_str().unwrap();
                if doc == HEAD_MEMBER_1 {
                    let items = if self.damaged_head {
                        json!([{"atom": "not a head record"}])
                    } else if self.head {
                        json!([{"atom": json!({"type": "skep-head", "position": 1, "chain": chain_hex(1)}).to_string()}])
                    } else {
                        json!([])
                    };
                    return Ok(reply(200, json!({"resp": "delivery", "as_of": position, "items": items})));
                }
                // Each spec's positions, one spec's after another's.
                let mut positions: Vec<(Address, u64)> = Vec::new();
                let mut asked = 0u64;
                for spec in frame["specs"].as_array().unwrap() {
                    let (from, width) = span_of(&spec["span"]);
                    let Some(ispans) = self.arrangement(spec["doc"].as_str().unwrap()) else { return Ok(rejected("doc_not_registered", json!({}))) };
                    positions.extend(Self::expand(&ispans).into_iter().skip(from as usize - 1).take(width as usize));
                    asked += width;
                }
                assert_eq!(positions.len() as u64, asked, "the spans asked lie within the arrangement");
                // A run of bytes is one `content` item, an atom an item of
                // its own, and a word withheld one too (wire.md §Value
                // encodings).
                let (mut items, mut text) = (Vec::new(), String::new());
                for (o, n) in &positions {
                    if let Some(mask) = self.masked.get(&o.to_string()) {
                        if !text.is_empty() {
                            items.push(json!({"content": std::mem::take(&mut text)}));
                        }
                        items.push(match mask {
                            Mask::Withheld => json!({"withheld": {"origin": o.to_string(), "width": "1"}}),
                            Mask::Unknown => json!({"riddle": "?"}),
                        });
                        continue;
                    }
                    match self.atoms.get(&(o.to_string(), *n)) {
                        Some(atom) => {
                            if !text.is_empty() {
                                items.push(json!({"content": std::mem::take(&mut text)}));
                            }
                            items.push(json!({"atom": atom}));
                        }
                        None => text.push(*self.values.get(&(o.to_string(), *n)).unwrap_or_else(|| panic!("no value at {o}.0.1.{n}")) as char),
                    }
                }
                if !text.is_empty() {
                    items.push(json!({"content": text}));
                }
                Ok(reply(200, json!({"resp": "delivery", "as_of": position, "items": items})))
            }
            "line_numbers" => {
                let Some(ispans) = self.arrangement(frame["doc"].as_str().unwrap()) else { return Ok(rejected("doc_not_registered", json!({}))) };
                let positions = Self::expand(&ispans);
                let breaks = |upto: u64| positions.iter().take(upto as usize).filter(|(o, n)| self.values.get(&(o.to_string(), *n)) == Some(&b'\n')).count();
                assert_eq!(frame["lines"], json!([]), "no line is asked by its number here");
                let lines: Vec<Value> = frame["positions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|place| {
                        let ordinal: u64 = place["ordinal"].as_str().unwrap().parse().unwrap();
                        json!({"line": (breaks(ordinal - 1) + 1).to_string(), "masked": false})
                    })
                    .collect();
                let count = json!({"n": (breaks(positions.len() as u64) + 1).to_string(), "masked": false});
                Ok(reply(200, json!({"resp": "line_numbers", "as_of": position, "positions": lines, "lines": [], "count": count})))
            }
            "find_links_v" => {
                if self.busy > 0 {
                    self.busy -= 1;
                    return Ok(reply(503, json!({"error": "scan_busy", "detail": "all region-read permits of this document are in use; retry shortly", "op": "find_links_v"})));
                }
                let doc = frame["d"].as_str().unwrap().to_string();
                let region: Vec<(u64, u64)> = frame["region"].as_array().unwrap().iter().map(span_of).collect();
                // The board's two refusals of a region: its array past the
                // wire's list cap, at the parse, and its spans resolving
                // more ispans than the ispan budget, an ispan a span clips one
                // ispan and an ispan two spans reach two.
                if region.len() > MAX_WIRE_LIST {
                    let detail = format!("field 'region': array has {} elements, past the {MAX_WIRE_LIST}-element wire cap", region.len());
                    return Ok(rejected("malformed", json!({"disposition": "permanent", "op": "unparseable", "detail": detail})));
                }
                if self.region_ispans(&doc, &region) > self.image_cap {
                    return Ok(rejected("image_too_large", json!({"disposition": "permanent"})));
                }
                let addrs = self.addresses_at(&doc, &region);
                let hits: Vec<String> = self.links.iter().filter(|l| !l.retracted && self.readable(&l.home) && Self::touches_addresses(l, &addrs, &doc)).map(|l| l.addr.clone()).collect();
                Ok(reply(200, json!({"resp": "addrs", "as_of": position, "addrs": hits})))
            }
            "find_links_ftt" => {
                let q = &frame["q"];
                let spans = |slot: &Value| -> Option<Vec<(String, String)>> { slot.as_array().map(|s| s.iter().map(|x| (x["start"].as_str().unwrap().to_string(), x["width"].as_str().unwrap().to_string())).collect()) };
                let (home, from, to, ty) = (spans(&q["home"]), spans(&q["from"]), spans(&q["to"]), spans(&q["ty"]));
                assert!(home.is_some() || from.is_some() || to.is_some(), "a class scan: {q}");
                // A span wider than one address: every document of an account.
                let numbers = |text: &str| -> Vec<u64> { text.split('.').map(|n| n.parse().unwrap()).collect() };
                let ranges = |q: &(String, String), at: &str| -> Option<bool> {
                    let (start, width) = (numbers(&q.0), numbers(&q.1));
                    let last = width.len() - 1;
                    (width.len() < start.len()).then(|| {
                        let mut reach = start[..=last].to_vec();
                        reach[last] += width[last];
                        (start..reach).contains(&numbers(at))
                    })
                };
                let overlaps = |stored: &[(String, String)], asked: &[(String, String)]| -> bool {
                    stored.iter().any(|s| {
                        asked.iter().any(|q| {
                            if let Some(within) = ranges(q, &s.0) {
                                return within;
                            }
                            let (sa, qa) = (addresses(s), addresses(q));
                            if sa.is_empty() || qa.is_empty() {
                                // A unit span: the address under the other's.
                                return s.0 == q.0 || s.0.starts_with(&format!("{}.", q.0)) || q.0.starts_with(&format!("{}.", s.0));
                            }
                            sa.iter().any(|x| qa.contains(x))
                        })
                    })
                };
                let hits: Vec<String> = self
                    .links
                    .iter()
                    .filter(|l| !l.retracted && self.readable(&l.home))
                    .filter(|l| home.as_ref().is_none_or(|h| h.iter().any(|q| ranges(q, &l.home).unwrap_or_else(|| l.home == q.0 || l.home.starts_with(&format!("{}.", q.0))))))
                    .filter(|l| from.as_ref().is_none_or(|f| overlaps(&l.from, f)))
                    .filter(|l| to.as_ref().is_none_or(|t| overlaps(&l.to, t)))
                    .filter(|l| ty.as_ref().is_none_or(|t| overlaps(&l.ty, t)))
                    .map(|l| l.addr.clone())
                    .collect();
                Ok(reply(200, json!({"resp": "addrs", "as_of": position, "addrs": hits})))
            }
            "read_link" => {
                // One entry an address of the list, `link` null in its place
                // where none stands or its home is not the reader's to read.
                let entry = |addr: &str| match self.links.iter().find(|l| l.addr == addr && self.readable(&l.home)) {
                    Some(l) => self.link_read(l),
                    None => json!({"at": null, "link": null, "retracted_at": null, "time": null, "time_from": null}),
                };
                let links: Vec<Value> = frame["links"].as_array().into_iter().flatten().filter_map(Value::as_str).map(entry).collect();
                Ok(reply(200, json!({"resp": "link_value", "as_of": position, "links": links})))
            }
            "in_claims" | "out_claims" => {
                let (slot, key) = if op == "in_claims" { (0usize, "y") } else { (1, "x") };
                let target = frame[key].as_str().unwrap();
                let rows: Vec<&LinkRow> = self.links.iter().filter(|l| self.readable(&l.home) && l.ty.first().is_some_and(|t| t.0 == T_SUPERSEDES) && (if slot == 0 { &l.from } else { &l.to }).first().is_some_and(|s| s.0 == target)).collect();
                Ok(reply(200, self.claims_answer(rows)))
            }
            "edition_claims" => {
                let target = frame["target"].as_str().unwrap();
                let rows: Vec<Value> = self
                    .links
                    .iter()
                    .filter(|l| self.readable(&l.home) && l.ty.first().is_some_and(|t| t.0.starts_with(T_EDITION)) && l.to.first().is_some_and(|s| s.0 == target))
                    .map(|l| json!({"active": !l.retracted, "claim": l.addr, "home": l.home, "to": l.to.iter().map(|(s, w)| json!({"start": s, "width": w})).collect::<Vec<_>>()}))
                    .collect();
                Ok(reply(200, json!({"resp": "edition_claims", "as_of": position, "claims": rows})))
            }
            "publish" => self.publish(frame),
            // Each value by its own permanent address, one an address.
            "retrieve_i" => {
                let value = |span: &Value| {
                    let (origin, n) = span["start"].as_str().and_then(|at| at.rsplit_once(".0.1.")).expect("a content address");
                    let key = (origin.to_string(), n.parse::<u64>().expect("an ordinal"));
                    match (self.atoms.get(&key), self.values.get(&key)) {
                        (Some(atom), _) => json!({"start": span["start"], "width": "1", "value": {"atom": atom}}),
                        (None, Some(byte)) => json!({"start": span["start"], "width": "1", "value": {"hex": format!("{byte:02x}")}}),
                        (None, None) => json!({"start": span["start"], "width": "1", "value": null}),
                    }
                };
                let spans = frame["spans"].as_array().expect("spans");
                if let Some(doc) = spans.iter().filter_map(|span| span["start"].as_str()?.rsplit_once(".0.1.")).map(|(origin, _)| origin).find(|origin| self.docs.contains_key(*origin) && !self.readable(origin)) {
                    return Ok(rejected("withheld", json!({"site": {"addr": doc}})));
                }
                Ok(reply(200, json!({"resp": "i_delivery", "as_of": position, "items": spans.iter().map(value).collect::<Vec<Value>>()})))
            }
            // The price read: the scripted figures under the tag, read at
            // the head — nothing of the frame is priced here, the cells pin
            // what the composition makes of the board's answer.
            "publish_cost" => {
                if self.cost_unanswered {
                    return Ok(reply(503, json!({"error": "history_busy", "detail": "the scripted board answers no price"})));
                }
                let mut v = self.cost.clone().unwrap_or_else(World::admitted);
                v["resp"] = json!("publish_cost");
                v["as_of"] = json!(position);
                Ok(reply(200, v))
            }
            other => panic!("the composition sent an op the scripted board does not answer: {other}"),
        }
    }

    /// The write: a frame with no `attest` refused where a claimed board
    /// serves `H.1`, else the memo answered where one stands, else the
    /// publication applied and its acknowledgment kept; the next `drop_acks`
    /// acknowledgments lost at the transport.
    fn publish(&mut self, frame: &Value) -> Result<Response, DialError> {
        if std::mem::take(&mut self.claim_at_publish) {
            self.claimed = true;
            self.head = true;
        }
        // The board's check, before its transaction: applied not, memoized
        // not (wire.md §Credential refusals, a reorder).
        if self.claimed && self.head && frame.get("attest").is_none() {
            return Ok(reply(200, json!({"resp": "rejected", "code": "credential_refused", "detail": "attestation_required", "disposition": "reorder", "op": "publish"})));
        }
        if let Some(r) = self.refuse_next.take() {
            return Ok(reply(200, r));
        }
        let id = frame["id"].as_str().map(str::to_string);
        let ack = match id.as_ref().and_then(|id| self.memo.get(id)).cloned() {
            Some(ack) => ack,
            None => {
                let ack = self.apply(frame);
                if let (Some(id), true) = (&id, ack["resp"] != "rejected") {
                    self.memo.insert(id.clone(), ack.clone());
                }
                ack
            }
        };
        if self.drop_acks > 0 {
            self.drop_acks -= 1;
            return Err(DialError::Io("the acknowledgment was lost".into()));
        }
        Ok(reply(200, ack))
    }

    /// Applies a publication as the daemon does, in its order.
    fn apply(&mut self, frame: &Value) -> Value {
        let refused = |code: &str, site: Value| json!({"resp": "rejected", "code": code, "disposition": "permanent", "op": "publish", "site": site});
        let mint = frame["mint"].as_bool().unwrap_or(false);
        let draft = frame["draft"].as_str().map(str::to_string);
        // The family: the rendering draft, then the drafts `also` names.
        let also: Vec<String> = frame["also"].as_array().map(|l| l.iter().map(|x| x.as_str().unwrap().to_string()).collect()).unwrap_or_default();
        let named: Vec<String> = draft.iter().cloned().chain(also.iter().cloned()).collect();
        let ispans: Vec<Ispan> = frame["ispans"].as_array().unwrap().iter().map(|r| Ispan::new(a(r["origin"].as_str().unwrap()), r["i_start"].as_str().unwrap().rsplit('.').next().unwrap().parse().unwrap(), r["width"].as_str().unwrap().parse().unwrap())).collect();
        let places: Vec<Option<u64>> = frame["places"].as_array().map(|p| p.iter().map(|x| x["ordinal"].as_str().and_then(|o| o.parse().ok())).collect()).unwrap_or_else(|| vec![None; ispans.len()]);
        // Each `also` draft's own kept places (the wire's `also_places`): one
        // entry per draft `also` names, its list parallel to the ispans, a
        // shorter list padded with `None` — the codec's shape, a stranger's
        // fault there this board's own bug.
        let also_places: Vec<(String, Vec<Option<u64>>)> = frame["also_places"]
            .as_array()
            .map(|entries| {
                entries
                    .iter()
                    .map(|entry| {
                        let d = entry["draft"].as_str().unwrap().to_string();
                        assert!(also.contains(&d), "the composition sent an also_places entry for a draft `also` does not name: {d}");
                        let mut list: Vec<Option<u64>> = entry["places"].as_array().unwrap().iter().map(|x| x["ordinal"].as_str().and_then(|o| o.parse().ok())).collect();
                        assert!(list.len() <= ispans.len(), "the composition sent an also_places list longer than ispans");
                        list.resize(ispans.len(), None);
                        (d, list)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let (trunk, edition) = if mint {
            let account = frame["account"].as_str().unwrap();
            let e = format!("{account}.0.{}", self.next_doc);
            self.next_doc += 1;
            self.position += 1;
            self.docs.insert(e.clone(), DocState { ispans: Vec::new(), published: true, owner: account.to_string(), placed: None, base_extent: None, shot_base: None, stretches: Vec::new(), chain_depth: 0, source: None, base: None, base_copied: None, at: self.position });
            (e.clone(), Some(e))
        } else {
            (frame["doc"].as_str().unwrap().to_string(), None)
        };
        let records_in = |w: &World, d: &str| -> Vec<(LinkRow, String)> {
            w.links.iter().filter(|l| l.home == d && l.ty.first().is_some_and(|t| t.0 == T_CORRESPONDENCE)).map(|l| (l.clone(), w.rows.iter().find(|r| r.at == l.at && r.op == "publish").map(|r| r.docs[0].clone()).unwrap_or_default())).collect()
        };
        // ω per named draft, in the request's order; then the twin fence per
        // named draft: each draft's own records for the ispans of its identity.
        for d in &named {
            if self.docs.get(d).is_some_and(|doc| doc.owner != ACCOUNT) {
                return refused("not_owner", json!({"addr": d}));
            }
        }
        for d in &named {
            for ispan in ispans.iter().filter(|r| r.origin.to_string() == *d) {
                for (rec, member) in records_in(self, d) {
                    let from = addresses(&rec.from[0]);
                    if (ispan.i_start..ispan.reach()).any(|n| from.contains(&format!("{d}.0.1.{n}"))) {
                        return refused("already_published", json!({"addr": member}));
                    }
                }
            }
        }
        // The member's address: the trunk's next member off the head, a
        // daughter off any other member, and off the bare document — a
        // draft begun before any version — the FIRST member's daughter once
        // a member stands; the birth shape, no base, is refused then.
        let base = frame["base"].as_str().map(str::to_string);
        let member = match self.trunk_head.get(&trunk).cloned() {
            Some(head) if base.as_deref() == Some(head.as_str()) => format!("{trunk}.{}", head.rsplit('.').next().unwrap().parse::<u64>().unwrap() + 1),
            Some(_) => {
                let Some(b) = base.clone() else { return refused("base_superseded", json!({})) };
                let b = if b == trunk { format!("{trunk}.1") } else { b };
                let k = 1 + self.docs.keys().filter(|m| m.strip_prefix(&format!("{b}.")).is_some_and(|rest| !rest.contains('.'))).count();
                format!("{b}.{k}")
            }
            None => format!("{trunk}.1"),
        };
        // The kept places, per list — the rendering draft's `places`, then
        // each `also` draft's entry in `also`'s order: the draft arranges
        // the ispan's words at the place, by identity — in the rendering
        // draft's list an ispan of ANY named draft's identity, in an `also`
        // draft's its own alone — or, at a stray ispan, the from-words of a
        // correspondence record the caller may read, wherever homed, naming
        // the ispan whole as its to; a refusal names the entry and the draft.
        // Each list is checked over what its entries before left, a place
        // that passed reading as re-windowed, as the board's check of its
        // working state reads it: a later place over it is refused.
        if draft.is_none() {
            if let Some(k) = places.iter().position(Option::is_some) {
                return refused("stray_place_unrecorded", json!({"index": k}));
            }
        }
        let mut lists: Vec<(String, Vec<Option<u64>>)> = draft.iter().map(|d| (d.clone(), places.clone())).collect();
        lists.extend(also_places.iter().cloned());
        let mut stray_froms: Vec<(String, usize, Vec<(Address, u64)>)> = Vec::new();
        for (d, list) in &lists {
            let mut positions: Vec<(Address, u64)> = self.arrangement(d).map(|r| Self::expand(&r)).unwrap_or_default();
            for (k, (ispan, place)) in ispans.iter().zip(list).enumerate() {
                let Some(place) = place else { continue };
                let at_place: Vec<(Address, u64)> = positions.iter().skip(*place as usize - 1).take(ispan.width as usize).cloned().collect();
                let origin = ispan.origin.to_string();
                let own = if draft.as_deref() == Some(d.as_str()) { named.contains(&origin) } else { origin == *d };
                if own {
                    let want: Vec<(Address, u64)> = (ispan.i_start..ispan.reach()).map(|n| (ispan.origin.clone(), n)).collect();
                    if at_place != want {
                        return refused("kept_place_moved", json!({"index": k, "addr": d}));
                    }
                } else if named.contains(&origin) {
                    panic!("the composition sent a place in {d}'s list beside an ispan of another named draft's identity, {origin}, which the codec refuses malformed");
                } else {
                    let covering = self
                        .links
                        .iter()
                        .filter(|l| !l.retracted && self.readable(&l.home) && l.ty.first().is_some_and(|t| t.0 == T_CORRESPONDENCE))
                        .find(|rec| {
                            let to = addresses(&rec.to[0]);
                            (ispan.i_start..ispan.reach()).all(|n| to.contains(&format!("{}.0.1.{n}", ispan.origin)))
                        })
                        .cloned();
                    let Some(rec) = covering else { return refused("stray_place_unrecorded", json!({"index": k, "addr": d})) };
                    let to = addresses(&rec.to[0]);
                    let offset = to.iter().position(|x| *x == ispan.i_start_text()).unwrap();
                    let from: Vec<(Address, u64)> = addresses(&rec.from[0]).iter().skip(offset).take(ispan.width as usize).map(|x| { let (p, n) = x.rsplit_once('.').unwrap(); (a(&trunk_of(p).unwrap()), n.parse().unwrap()) }).collect();
                    if at_place != from {
                        return refused("kept_place_moved", json!({"index": k, "addr": d}));
                    }
                    stray_froms.push((d.clone(), k, from));
                }
                // The place passed: its words read as re-windowed, a marker
                // no ispan's address equals, content ordinals opening at 1.
                for held in positions.iter_mut().skip(*place as usize - 1).take(ispan.width as usize) {
                    *held = (a(E), 0);
                }
            }
        }
        // The claim's precondition at the document form (skep #692): the
        // edition holds no member yet, else refused naming the edition.
        let claims = frame["claim"].as_bool().unwrap_or(false);
        if claims && !mint && self.trunk_head.contains_key(&trunk) {
            return json!({"resp": "rejected", "code": "claim_refused", "detail": "member_stands", "disposition": "permanent", "op": "publish", "site": {"addr": trunk}});
        }
        // The plan's entries: the home and the original, as the plan refuses them.
        let entries = frame["links"].as_array().cloned().unwrap_or_default();
        let held = self.base_held(frame);
        for (k, entry) in entries.iter().enumerate() {
            let home = entry["home"].as_str().unwrap();
            if home != "member" && home != "edition" && !self.docs.get(home).is_some_and(|d| d.published && d.owner == ACCOUNT) {
                return refused("link_home_refused", json!({"index": k}));
            }
            if let Some(old) = entry["old"].as_str() {
                match self.links.iter().find(|l| l.addr == old) {
                    None => return json!({"resp": "rejected", "code": "old_refused", "detail": "absent", "disposition": "permanent", "op": "publish", "site": {"index": k}}),
                    Some(l) if l.retracted => return json!({"resp": "rejected", "code": "old_refused", "detail": "retracted", "disposition": "permanent", "op": "publish", "site": {"index": k}}),
                    _ => {}
                }
                // Superseded, as the plan's `check_old` judges it: the
                // entry's published spans the base does not hold covered by
                // a public successor an active claim of the person's names
                // from `old`, where no member-position end lies on the
                // shot's new words, or the spans whole from an original
                // `old` itself revises, whatever new words the entry holds.
                let spans = Self::published_spans(entry, &ispans, &named);
                let unheld: Vec<StoredIspan> = spans.iter().flat_map(|s| s.less(&held)).collect();
                let new_words = Self::holds_new_words(entry, &ispans, &named);
                if (!new_words && self.superseded_by_own_claim(old, &spans, &unheld)) || self.originals_of(old).iter().any(|o| self.superseded_by_own_claim(o, &spans, &spans)) {
                    return json!({"resp": "rejected", "code": "old_refused", "detail": "superseded", "disposition": "permanent", "op": "publish", "site": {"index": k}});
                }
            }
        }
        // THE VALIDATION's (6), the daughters (the merge bridge lane): the
        // list stands only beside a shot landing on the trunk — refused whole
        // `head_moved` naming the head where the base is not it — then each
        // entry a registered member of `doc`'s chain, not the base, named
        // once; one an ACTIVE claim of the caller's own already names, homed
        // in any document of theirs and whatever its `new`, is skipped below.
        let supersede: Vec<String> = frame["supersede"].as_array().map(|l| l.iter().map(|x| x.as_str().unwrap().to_string()).collect()).unwrap_or_default();
        let supersede_refused = |detail: &str, site: Value| json!({"resp": "rejected", "code": "supersede_refused", "detail": detail, "disposition": "permanent", "op": "publish", "site": site});
        if !supersede.is_empty() {
            if let Some(head) = self.trunk_head.get(&trunk) {
                if base.as_deref() != Some(head.as_str()) {
                    return supersede_refused("head_moved", json!({"index": 0, "addr": head}));
                }
            }
            let mut seen: BTreeSet<&str> = BTreeSet::new();
            for (k, daughter) in supersede.iter().enumerate() {
                let in_chain = !mint && daughter.strip_prefix(&format!("{trunk}.")).is_some_and(|rest| !rest.is_empty()) && self.docs.contains_key(daughter);
                if !in_chain {
                    return supersede_refused("not_member", json!({"index": k}));
                }
                if base.as_deref() == Some(daughter.as_str()) {
                    return supersede_refused("base", json!({"index": k}));
                }
                if !seen.insert(daughter) {
                    return supersede_refused("duplicate", json!({"index": k}));
                }
            }
        }
        // The mint: one fresh identity per draft identity, in ispans' order.
        self.position += 1;
        let at = self.position;
        // Keyed by the draft and the position: the drafts' chains are
        // distinct, so one draft's ordinal is no other's.
        let mut fresh_of: BTreeMap<(String, u64), u64> = BTreeMap::new();
        let mut positions: Vec<(Address, u64)> = Vec::new();
        // Where each ispan's positions end among `positions`.
        let mut ispan_ends: Vec<usize> = Vec::new();
        let mut fresh_ispans: Vec<Ispan> = Vec::new();
        // Each record: the draft it is homed in, its draft start, its fresh
        // start, its width.
        let mut records: Vec<(String, u64, u64, u64)> = Vec::new();
        for ispan in &ispans {
            let origin = ispan.origin.to_string();
            if named.contains(&origin) {
                let mut minted_start: Option<(u64, u64)> = None;
                let mut piece_start = 0u64;
                for n in ispan.i_start..ispan.reach() {
                    let f = match fresh_of.get(&(origin.clone(), n)) {
                        Some(f) => {
                            if let Some((ds, fs)) = minted_start.take() {
                                records.push((origin.clone(), ds, fs, n - ds));
                            }
                            *f
                        }
                        None => {
                            let f = self.fresh(&trunk);
                            match self.atoms.get(&(origin.clone(), n)).cloned() {
                                Some(atom) => drop(self.atoms.insert((trunk.clone(), f), atom)),
                                None => {
                                    let value = self.values[&(origin.clone(), n)];
                                    self.values.insert((trunk.clone(), f), value);
                                }
                            }
                            fresh_of.insert((origin.clone(), n), f);
                            if minted_start.is_none() {
                                minted_start = Some((n, f));
                            }
                            f
                        }
                    };
                    positions.push((a(&trunk), f));
                    piece_start = n;
                }
                if let Some((ds, fs)) = minted_start.take() {
                    records.push((origin.clone(), ds, fs, piece_start + 1 - ds));
                }
                fresh_ispans.push(Ispan::new(a(&trunk), fresh_of[&(origin.clone(), ispan.i_start)], ispan.width));
            } else {
                positions.extend((ispan.i_start..ispan.reach()).map(|n| (ispan.origin.clone(), n)));
                fresh_ispans.push(ispan.clone());
            }
            ispan_ends.push(positions.len());
        }
        // THE STRETCHES (wire.md §Arrangement, `publish`): the member is the
        // base with each stretch of it replaced by the next `count` ispans —
        // the base's positions past its extent standing where it holds them;
        // with none the ispans are the member's whole arrangement.
        let placed = positions.len() as u64;
        let base_extent: Option<u64> = frame["base_extent"].as_str().and_then(|e| e.parse().ok());
        let natural = |v: &Value| v.as_str().and_then(|text| text.parse::<u64>().ok()).expect("a natural");
        let named_stretches: Vec<(u64, u64, usize)> = frame["stretches"].as_array().map(|list| list.iter().map(|s| (natural(&s["start"]), natural(&s["width"]), natural(&s["count"]) as usize)).collect()).unwrap_or_default();
        let mut stretches: Vec<(u64, u64, u64)> = Vec::new();
        let (positions, chain_depth) = if named_stretches.is_empty() {
            (positions, 0)
        } else {
            let base = base.as_deref().expect("the composition sent stretches beside no base, which the codec refuses malformed");
            let extent = base_extent.expect("a base rides with its extent");
            assert_eq!(named_stretches.iter().map(|s| s.2).sum::<usize>(), ispans.len(), "the composition sent stretches whose counts do not take its ispans, which the codec refuses malformed");
            let held = Self::expand(&self.arrangement(base).expect("the base"));
            let mut out: Vec<(Address, u64)> = Vec::new();
            let (mut cursor, mut taken) = (1u64, 0usize);
            for (start, width, count) in &named_stretches {
                assert!(*start >= cursor && start + width <= extent + 1, "the composition sent stretches not ascending, apart and inside the base's extent, which the codec refuses malformed");
                out.extend_from_slice(&held[cursor as usize - 1..*start as usize - 1]);
                let from = if taken == 0 { 0 } else { ispan_ends[taken - 1] };
                let to = if taken + count == 0 { 0 } else { ispan_ends[taken + count - 1] };
                out.extend_from_slice(&positions[from..to]);
                stretches.push((*start, *width, (to - from) as u64));
                taken += count;
                cursor = start + width;
            }
            out.extend_from_slice(&held[cursor as usize - 1..]);
            (out, self.docs.get(base).map_or(0, |d| d.chain_depth) + 1)
        };
        let member_ispans = Self::coalesce(positions);
        let whole: u64 = member_ispans.iter().map(|r| r.width).sum();
        self.docs.insert(member.clone(), DocState { ispans: member_ispans.clone(), published: true, owner: ACCOUNT.to_string(), placed: Some(placed), base_extent, shot_base: base.clone(), stretches, chain_depth, source: None, base: None, base_copied: None, at });
        // The rendering draft's base moves to the member, at its whole
        // count, its source kept (wire.md §Namespace, THE BASE MOVES): a
        // draft with none, its first publication's member — and none moves
        // at a shot setting `keep_base` (§Arrangement, `publish`).
        let moves = frame["keep_base"].as_bool() != Some(true);
        if let Some(d) = draft.as_ref().filter(|_| moves).and_then(|d| self.docs.get_mut(d)) {
            d.base = Some(member.clone());
            d.base_copied = Some(whole);
        }
        if !member.strip_prefix(&format!("{trunk}.")).unwrap().contains('.') {
            self.trunk_head.insert(trunk.clone(), member.clone());
            if let Some(t) = self.docs.get_mut(&trunk) {
                t.ispans = member_ispans;
            }
        }
        let mut homes: Vec<String> = vec![member.clone()];
        if let Some(e) = &edition {
            homes.push(e.clone());
        }
        let push_link = |w: &mut World, home: &str, from: Vec<(String, String)>, to: Vec<(String, String)>, ty: Vec<(String, String)>| -> String {
            let n = w.links.iter().filter(|l| l.home == home).count() + 1;
            let addr = format!("{home}.0.2.{n}");
            w.links.push(LinkRow { addr: addr.clone(), home: home.to_string(), from, to, ty, at, retracted: false });
            addr
        };
        // The records, each homed in the draft whose identity the piece was;
        // the row names the rendering draft always, whether or not the
        // commit wrote it, then each `also` draft where a record landed in
        // it or its list re-windows it, in the request's order.
        for (home, ds, fs, w) in &records {
            push_link(self, home, vec![iextent(home, *ds, *w)], vec![iextent(&trunk, *fs, *w)], vec![unit(T_CORRESPONDENCE)]);
        }
        if let Some(d) = &draft {
            homes.push(d.clone());
        }
        for other in &also {
            if records.iter().any(|(home, ..)| home == other) || also_places.iter().any(|(d, list)| d == other && list.iter().any(Option::is_some)) {
                homes.push(other.clone());
            }
        }
        // The edition claim: homed in the edition minted, or in the trunk
        // `doc` names — then a home the deposits touched.
        if claims {
            let e = edition.clone().unwrap_or_else(|| trunk.clone());
            push_link(self, &e, vec![unit(&e)], vec![unit(draft.as_deref().unwrap())], vec![unit(T_EDITION)]);
            if edition.is_none() && !homes.contains(&e) {
                homes.push(e);
            }
        }
        // The copies and their claims.
        let resolve = |end: &Value| -> Vec<(String, String)> {
            if let Some(list) = end["addrs"].as_array() {
                return list.iter().map(|x| match x.as_str().unwrap() { "member" => unit(&member), "edition" => unit(edition.as_deref().unwrap_or(&member)), addr => unit(addr) }).collect();
            }
            if let Some(list) = end["spans"].as_array() {
                // As the daemon stores the I-span form: the width a decimal
                // natural on the wire, a displacement at the start's depth in
                // the slot.
                return list
                    .iter()
                    .map(|x| {
                        let start = x["start"].as_str().unwrap().to_string();
                        let width: u64 = x["width"].as_str().unwrap().parse().expect("the daemon refuses a width that is not a decimal natural as malformed");
                        let depth = start.split('.').count();
                        (start, format!("{}{width}", "0.".repeat(depth - 1)))
                    })
                    .collect();
            }
            let spans: Vec<(u64, u64)> = end["member"].as_array().unwrap().iter().map(|x| (x["ordinal"].as_str().unwrap().parse().unwrap(), x["width"].as_str().unwrap().parse().unwrap())).collect();
            MemberImage::of(&fresh_ispans).resolve_spans(&spans).expect("inside the placed positions").iter().map(|s| (format!("{}.{}", s.chain, s.first), format!("{}{}", "0.".repeat(s.chain.split('.').count()), s.width))).collect()
        };
        for entry in &entries {
            let home = match entry["home"].as_str().unwrap() {
                "member" => member.clone(),
                "edition" => edition.clone().unwrap(),
                h => h.to_string(),
            };
            let copy = push_link(self, &home, resolve(&entry["from"]), resolve(&entry["to"]), resolve(&entry["ty"]));
            if !homes.contains(&home) {
                homes.push(home.clone());
            }
            if let Some(old) = entry["old"].as_str() {
                let old_home = home_of_link(old).unwrap().to_string();
                push_link(self, &old_home, vec![unit(old)], vec![unit(&copy)], vec![unit(T_SUPERSEDES)]);
                if !homes.contains(&old_home) {
                    homes.push(old_home);
                }
            }
        }
        // The retractions, a retracted target skipped.
        for target in frame["retract"].as_array().cloned().unwrap_or_default() {
            let target = target.as_str().unwrap().to_string();
            if self.links.iter().any(|l| l.addr == target && l.retracted) {
                continue;
            }
            let home = home_of_link(&target).unwrap().to_string();
            push_link(self, &home, vec![unit(&home)], vec![unit(&target)], vec![unit(T_RETRACTION)]);
            if let Some(l) = self.links.iter_mut().find(|l| l.addr == target) {
                l.retracted = true;
            }
            if !homes.contains(&home) {
                homes.push(home);
            }
        }
        // The private rider (the link-sets design §5.7 (vi′)): each original
        // the request names ended at its own home — over a rest, a fresh mark
        // of the original's type first, the rest's spans in the end the
        // original holds them in — an original already retracted skipped;
        // the home joins the row.
        for entry in frame["originals"].as_array().cloned().unwrap_or_default() {
            let old = entry["old"].as_str().unwrap().to_string();
            let Some(original) = self.links.iter().find(|l| l.addr == old).cloned() else { continue };
            if original.retracted {
                continue;
            }
            let home = home_of_link(&old).unwrap().to_string();
            let rest: Vec<(String, String)> = entry["rest"]
                .as_array()
                .map(|list| {
                    list.iter()
                        .map(|x| {
                            let start = x["start"].as_str().unwrap().to_string();
                            let width: u64 = x["width"].as_str().unwrap().parse().unwrap();
                            let depth = start.split('.').count();
                            (start, format!("{}{width}", "0.".repeat(depth - 1)))
                        })
                        .collect()
                })
                .unwrap_or_default();
            if !rest.is_empty() {
                let within = |end: &[(String, String)], span: &(String, String)| {
                    let positions = addresses(span);
                    end.iter().any(|e| positions.iter().all(|p| addresses(e).contains(p)))
                };
                let (from, to): (Vec<_>, Vec<_>) = rest.iter().cloned().partition(|span| within(&original.from, span));
                assert!(to.iter().all(|span| within(&original.to, span)), "a rest span outside the original: the plan refuses it");
                push_link(self, &home, from, to, original.ty.clone());
            }
            push_link(self, &home, vec![unit(&home)], vec![unit(&old)], vec![unit(T_RETRACTION)]);
            if let Some(l) = self.links.iter_mut().find(|l| l.addr == old) {
                l.retracted = true;
            }
            if !homes.contains(&home) {
                homes.push(home);
            }
        }
        // The read-withs, a standing one skipped.
        let from_edition = edition.clone().unwrap_or(trunk.clone());
        for set in frame["read_with"].as_array().cloned().unwrap_or_default() {
            let set = set.as_str().unwrap().to_string();
            let stands = self.links.iter().any(|l| !l.retracted && l.ty.first().is_some_and(|t| t.0 == T_READ_WITH) && l.from.first().is_some_and(|s| s.0 == from_edition) && l.to.first().is_some_and(|s| s.0 == set) && self.docs.get(&l.home).is_some_and(|d| d.published && d.owner == ACCOUNT));
            if stands {
                continue;
            }
            push_link(self, &set, vec![unit(&from_edition)], vec![unit(&set)], vec![unit(T_READ_WITH)]);
            if !homes.contains(&set) {
                homes.push(set);
            }
        }
        // The supersession claims, one per daughter in the trunk — `old` the
        // daughter, `new` the member this commit minted — a daughter an
        // active claim of the caller's own already names skipped, the entry
        // committing nothing.
        for daughter in &supersede {
            let claimed = self.links.iter().any(|l| !l.retracted && l.ty.first().is_some_and(|t| t.0 == T_SUPERSEDES) && l.from.first().is_some_and(|s| s.0 == *daughter) && trunk_of(&l.home).is_some_and(|t| self.docs.get(&t).is_some_and(|d| d.owner == ACCOUNT)));
            if claimed {
                continue;
            }
            push_link(self, &trunk, vec![unit(daughter)], vec![unit(&member)], vec![unit(T_SUPERSEDES)]);
            if !homes.contains(&trunk) {
                homes.push(trunk.clone());
            }
        }
        // The re-window at the kept places, last: the rendering draft at
        // `places`, then each `also` draft at its own entry, in `also`'s
        // order — an ispan of a named draft's identity replaced by the fresh
        // identity it became, a stray by the published identity its record
        // names, each at the place its list carries.
        for (d, list) in &lists {
            let mut positions: Vec<(Address, u64)> = self.arrangement(d).map(|r| Self::expand(&r)).unwrap_or_default();
            for (k, (ispan, place)) in ispans.iter().zip(list).enumerate() {
                let Some(place) = place else { continue };
                let origin = ispan.origin.to_string();
                let replacement: Vec<(Address, u64)> = if named.contains(&origin) {
                    (ispan.i_start..ispan.reach()).map(|n| (a(&trunk), fresh_of[&(origin.clone(), n)])).collect()
                } else {
                    let _ = stray_froms.iter().find(|(home, i, _)| home == d && *i == k);
                    (ispan.i_start..ispan.reach()).map(|n| (ispan.origin.clone(), n)).collect()
                };
                positions.splice(*place as usize - 1..*place as usize - 1 + ispan.width as usize, replacement);
            }
            if let Some(ds) = self.docs.get_mut(d) {
                ds.ispans = Self::coalesce(positions);
            }
        }
        self.rows.push(FeedRow { at, op: "publish", docs: homes, key: None });
        json!({"resp": "ack_addr", "addr": member, "at": at})
    }

    fn changes(&self, path: &str) -> Response {
        let query = path.split_once('?').map_or("", |x| x.1);
        let (mut since, mut under, mut limit) = (0u64, None::<String>, 256usize);
        for pair in query.split('&') {
            match pair.split_once('=') {
                Some(("since", v)) => since = v.parse().unwrap(),
                Some(("under", v)) => under = Some(v.to_string()),
                Some(("limit", v)) => limit = v.parse().unwrap(),
                Some(("drafts", _)) => {}
                _ => panic!("an unknown `/changes` member: {pair}"),
            }
        }
        if let Some(fits) = self.rows_fit.filter(|fits| *fits < limit) {
            return reply(400, json!({"error": "malformed_changes", "budget": 2_097_152, "fits": fits, "detail": "past the page budget"}));
        }
        let visible: Vec<&FeedRow> = self.rows.iter().filter(|r| r.at > since).filter(|r| under.as_ref().is_none_or(|u| r.docs.iter().any(|d| d == u || d.starts_with(&format!("{u}."))))).collect();
        let page: Vec<Value> = visible.iter().take(limit).map(|r| json!({"at": r.at, "op": r.op, "docs": r.docs, "key": r.key, "time": null})).collect();
        let last = page.last().and_then(|r| r["at"].as_u64()).unwrap_or(since);
        reply(200, json!({"changes": page, "last": last, "more": visible.len() > page.len()}))
    }
}

/// A V-span `{"start": "1.N", "width": "0.W"}` as `(from, width)`.
fn span_of(v: &Value) -> (u64, u64) {
    let from = v["start"].as_str().unwrap().strip_prefix("1.").unwrap().parse().unwrap();
    let width = v["width"].as_str().unwrap().strip_prefix("0.").unwrap().parse().unwrap();
    (from, width)
}

/// The fixture's addresses, by name.
#[allow(dead_code)]
struct Named {
    mark_d: String,
    heading_d: String,
    cite_d: String,
    cut_d: String,
    left_d: String,
    l1_n: String,
    whole: String,
    k_s: String,
    k2_s2: String,
    rw: String,
    other: String,
    sub: String,
    mpub: String,
    mpub2: String,
    mpub3: String,
    held: String,
    held2: String,
    held3: String,
    mark_d2: String,
    l_acc: String,
    copy: String,
    claim_acc: String,
    l_orig: String,
    l_rev: String,
    record: String,
    l_rt: String,
}

/// The dialer over a world, every frame it served kept.
struct Scripted {
    world: Arc<Mutex<World>>,
    served: Mutex<Vec<(String, Value)>>,
}

impl Scripted {
    fn ops(&self) -> Vec<String> {
        self.served.lock().unwrap().iter().map(|(line, _)| line.clone()).collect()
    }

    fn frames(&self, op: &str) -> Vec<Value> {
        self.served.lock().unwrap().iter().filter(|(line, _)| line == op).map(|(_, f)| f.clone()).collect()
    }

    fn clear(&self) {
        self.served.lock().unwrap().clear();
    }

    fn world(&self) -> std::sync::MutexGuard<'_, World> {
        self.world.lock().unwrap()
    }
}

/// Returns `answer` to `op` with what `damaged` puts in the places it names of
/// that op's answers, where the answer has them.
fn damage(damaged: &[(&'static str, &'static str, Value)], op: &str, answer: Response) -> Response {
    let mut body: Value = match damaged.iter().any(|(of, ..)| *of == op) {
        true => serde_json::from_slice(&answer.body).expect("a scripted answer is JSON"),
        false => return answer,
    };
    for (_, at, with) in damaged.iter().filter(|(of, ..)| *of == op) {
        if let Some(place) = body.pointer_mut(at) {
            *place = with.clone();
        }
    }
    Response { body: body.to_string().into_bytes(), ..answer }
}

impl Dialer for Scripted {
    fn exchange(&self, _origin: &Origin, req: &DialRequest) -> Result<Response, DialError> {
        let frame: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let line = match req.path.as_str() {
            "/op" => frame["op"].as_str().unwrap_or("?").to_string(),
            p => format!("{} {p}", req.method.as_str()),
        };
        self.served.lock().unwrap().push((line, frame.clone()));
        let mut w = self.world.lock().unwrap();
        match req.path.as_str() {
            "/health" => {
                let claimant = if w.claimed { json!(ACCOUNT) } else { Value::Null };
                Ok(reply(200, json!({"ok": true, "log_position": w.position, "chain_head": chain_hex(w.position), "auth": {"claimant": claimant, "local_trust": true, "origins": [], "signed_origins": []}})))
            }
            "/op" => w.op(&frame).map(|answer| damage(&w.damaged, frame["op"].as_str().unwrap_or("?"), answer)),
            p if p.starts_with("/changes?") => Ok(w.changes(p)),
            p => panic!("the composition dialed a path the scripted board does not answer: {p}"),
        }
    }

    fn stream(&self, _: &Origin, _: &RequestHead, _: &mut dyn std::io::Read, _: &mut dyn FnMut(&Headers)) -> Result<StreamedResponse, DialError> {
        unreachable!("no read of the scripted board streams")
    }
}

fn signer() -> HybridSigner {
    crate::sign::signer_from_seed(&[42; 32])
}

/// A board over `world`, the person's key enrolled.
fn open(mut world: World) -> (Arc<Scripted>, Board, HybridSigner) {
    let signer = signer();
    world.key = Some(Signer::public_key(&signer).clone());
    let dialer = Arc::new(Scripted { world: Arc::new(Mutex::new(world)), served: Mutex::new(Vec::new()) });
    let board = Board::new(Origin::parse("http://127.0.0.1:8642").unwrap(), dialer.clone());
    (dialer, board, signer)
}

fn token() -> Token {
    Token::parse(TOKEN).unwrap()
}

/// The fixture's inputs: the whole draft as the selection, `N` the notes,
/// `D` and `N` the readable drafts, `E`, `S` and `S2` the published documents.
fn inputs() -> Inputs {
    Inputs {
        doc: Some(a(E)),
        mint: None,
        claim: false,
        base: Some((a(&format!("{E}.1")), 19)),
        draft: a(D),
        also: vec![],
        selection: vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5)],
        notes: vec![a(N)],
        readable_drafts: vec![a(D), a(N)],
        published: vec![a(E), a(S), a(S2)],
        supersede: vec![],
        merge_landing: false,
    }
}

/// The secrets of a publisher with no key store.
static NO_KEYS: OwnSecrets = OwnSecrets::none();

fn publisher<'a>(board: &'a Board, token: &'a Token, signer: &'a HybridSigner) -> Publisher<'a> {
    Publisher::new(board, token, ACCOUNT, signer, &NO_KEYS)
}

/// A board over `world`, the person's key enrolled, and the publisher over
/// it under the fixed token.
///
/// The board, the token and the key are leaked, so that the publisher can
/// borrow them for the rest of the test; the test's process frees them as
/// it ends.
fn publisher_over(world: World) -> (Arc<Scripted>, &'static Board, &'static Token, &'static HybridSigner, Publisher<'static>) {
    let (dialer, board, signer) = open(world);
    let board: &'static Board = Box::leak(Box::new(board));
    let tok: &'static Token = Box::leak(Box::new(token()));
    let signer: &'static HybridSigner = Box::leak(Box::new(signer));
    (dialer, board, tok, signer, publisher(board, tok, signer))
}

/// The key of the `part`-th part of the window over the selection's `ispan`.
fn part(ispan: usize, part: usize) -> PartKey {
    PartKey { ispan, part }
}

/// The answers `built` owes, each by its part and whether a record names it.
///
/// # Panics
///
/// Panics where `built` is no `Inert::Unanswered`.
fn owed_of(built: Built) -> Vec<(PartKey, bool)> {
    let Built::Inert(Inert::Unanswered(owed)) = built else { panic!("no owed answer: {built:?}") };
    owed.iter().map(|o| (o.part, o.named)).collect()
}

fn links_of(e: &Enumeration, indices: &[usize]) -> Vec<String> {
    indices.iter().map(|i| e.candidates[*i].link.to_string()).collect()
}

/// Returns the candidate at `link`.
///
/// # Panics
///
/// Where `link` is no candidate of `e`.
fn candidate_at<'e>(e: &'e Enumeration, link: &str) -> &'e Candidate {
    e.candidates.iter().find(|c| c.link.to_string() == link).unwrap_or_else(|| panic!("{link} is no candidate"))
}

/// Returns the keys read for `c`'s one successor: (i), (iii) and candidacy.
///
/// # Panics
///
/// Where `c` has no successor, or more than one.
fn keys_of(c: &Candidate) -> (bool, bool, bool) {
    let [s] = c.successors.as_slice() else { panic!("{}: {} successors, not one", c.link, c.successors.len()) };
    (s.published_home, s.covers, s.candidate)
}

/// The switches: the draft's own set and the notes ON, the notes into
/// `dest` where one is named; the window onto `O`, one part no record names,
/// kept private.
fn switched(dest: Option<&str>) -> Confirmed {
    let mut switches = Switches::default();
    switches.on.insert(a(D));
    switches.on.insert(a(N));
    if let Some(s) = dest {
        switches.destinations.insert(a(N), Destination::Set(a(s)));
    }
    let mut answers = BTreeMap::new();
    answers.insert(part(2, 0), OriginAnswer::KeepPrivate);
    Confirmed { switches, answers, left_out: BTreeSet::new() }
}

/// The enumeration under `p` over `inputs`, and the panel drawn over it.
fn enumeration_and_panel(p: &Publisher<'_>, inputs: &Inputs) -> (Enumeration, Panel) {
    let e = enumerate(p, inputs).unwrap();
    let panel = panel(p, inputs, &e).unwrap();
    (e, panel)
}

/// A publication under a wrong signature is never sent.
///
/// The person's key signs with either half spoiled as a faulty machine would
/// have it. The send stops at the signing, and the board is asked for no
/// `publish` (SIGNED-OPS-1845); the same request under the sound key goes out.
#[test]
fn a_publication_under_a_wrong_signature_is_never_sent() {
    for at in [0, 3372] {
        let (world, _) = World::base();
        let (dialer, board, tok, sound, p) = publisher_over(world);
        let (_, _, mut request) = built(&dialer, board, tok, sound, &switched(None));
        dialer.clear();
        let wrong = signer().spoiled_at(at);
        let said = crate::board::fake::stopped_wrong(|| send(&publisher(board, tok, &wrong), &inputs(), &mut request));
        assert!(said.contains("nothing was sent under it"), "{said}");
        assert!(!dialer.ops().iter().any(|op| op == "publish"), "{:?}", dialer.ops());
        assert!(matches!(send(&p, &inputs(), &mut request).unwrap(), Sent::Acknowledged(_)), "the premise: the request goes out under the sound key");
    }
}

/// The whole composition to a built request over the base fixture.
fn built(dialer: &Scripted, board: &Board, tok: &Token, signer: &HybridSigner, confirmed: &Confirmed) -> (Enumeration, Panel, Request) {
    let p = publisher(board, tok, signer);
    let inputs = inputs();
    let e = enumerate(&p, &inputs).expect("enumerated");
    let panel = panel(&p, &inputs, &e).expect("the panel");
    let reread = reread(&p, &inputs, &e, &panel).expect("re-read");
    assert_eq!(reread.restatement, None, "nothing moved");
    let Built::Request(request) = build(&p, &inputs, &reread.enumeration, &reread.panel, confirmed).expect("built") else { panic!("inert") };
    let _ = dialer;
    (reread.enumeration, reread.panel, *request)
}

// ── THE ENUMERATION ──────────────────────────────────────────────────────

/// §5.1's reads IN ORDER with their frame counts — the extent and the one
/// image, the atoms of the draft's own ispan (no merge record among them), the
/// draft's twin read over its own ispan (no record names those words), the
/// one `find_links_v` over the selection as one region, one
/// `read_link` per owned link, the records read with its hits, the
/// read-through's two batched reads, the two claims reads per candidate —
/// and the candidates: the owned homes' links touching the selection kept,
/// another account's and a sub-account's dropped off the address, the
/// whole-work link dropped by the stored-endset test, the edition's own
/// links no row, the records no candidate; the accepted original dropped on
/// keys (i) and (iii), the revision dropped on the original's accept, the
/// private link on an earlier shot's words reached THROUGH its record.
#[test]
fn the_enumeration_reads_in_order_and_keeps_the_owned_homes_links_on_the_words() {
    let (world, named) = World::base();
    let (dialer, _, _, _, p) = publisher_over(world);
    let e = enumerate(&p, &inputs()).expect("enumerated");
    let steps: Vec<&str> = e.frames.iter().map(|(s, _)| *s).collect();
    assert_eq!(steps, ["image", "merge_records", "windows", "tree_record", "project_file", "of_a_change", "twins", "find_links_v", "links", "records", "read_through", "claims", "base"], "no named part and no stray words: the counterparts step sends nothing");
    assert_eq!(e.frames[0], ("image", 2), "the extent and one image");
    assert_eq!(e.frames[1], ("merge_records", 1), "the atoms of the draft's own ispan, one read; the edition's words and the window's none");
    assert_eq!(e.frames[2], ("windows", 2), "the window's origin's state and one four-set over the records homed in O, which finds none");
    assert_eq!(e.frames[3], ("tree_record", 2), "one search for a title link leading from the draft, the edition or the window's origin, which finds none, and one read of the first word of each");
    assert_eq!(e.frames[4], ("project_file", 1), "one search for a path link leading to the edition, which finds none");
    assert_eq!(e.frames[5], ("of_a_change", 1), "one search for a link that marks a document of the account's as a change's, which finds none");
    assert_eq!(e.frames[6], ("twins", 1), "one four-set over D's records from its own ispan, D's alone: no record names those words");
    assert!(e.twins.is_empty(), "{:?}", e.twins);
    assert_eq!(e.frames[7], ("find_links_v", 1), "ONE region read");
    assert_eq!(e.frames[9], ("records", 1), "the records read; the record's own read_link was cached when the region read answered it");
    assert_eq!(e.frames[10].1, 4, "two batched reads, the link's read_link and its home's metadata");
    assert_eq!(e.frames[12], ("base", 2), "version ⟨k⟩, `E.1`: its position and one image of the positions the copy took");
    let base = e.base.as_ref().expect("`E.1` is a version member");
    assert_eq!((base.member.to_string(), base.extent, base.at, base.image.len()), (format!("{E}.1"), 19, Some(dialer.world().docs[&format!("{E}.1")].at), 1), "the member, its extent, its position, its one ispan");
    assert_eq!(e.merge_atoms, vec![Vec::<u64>::new(); 3], "no merge record");
    assert_eq!(e.windows.len(), 1, "{:?}", e.windows);
    assert_eq!((e.windows[0].ispan, e.windows[0].parts.len(), e.windows[0].parts[0].named()), (2, 1, false), "the window onto O, one part no record names");
    assert_eq!(e.selection, vec![ispan(E, 1, 19), ispan(D, 1, 10)], "the window awaiting its answer counts toward nothing");
    assert_eq!(e.composed(&inputs(), &BTreeMap::from([(part(2, 0), OriginAnswer::KeepPrivate)]), &BTreeSet::new()).selection, inputs().selection, "kept private, the selection as published is the held one");
    assert_eq!(e.region, vec![(1, 34)], "the selection's V-spans merged: the whole draft");
    assert_eq!(e.placed, vec![Placement::Whole { ordinal: 1 }, Placement::Whole { ordinal: 20 }, Placement::Whole { ordinal: 30 }]);
    let find = dialer.frames("find_links_v");
    assert_eq!(find[0]["region"], json!([{"start": "1.1", "width": "0.34"}]));
    let offered: BTreeSet<String> = links_of(&e, &e.offered()).into_iter().collect();
    let want: BTreeSet<String> = [&named.mark_d, &named.heading_d, &named.cite_d, &named.cut_d, &named.left_d, &named.l1_n, &named.k_s, &named.k2_s2, &named.mark_d2, &named.l_rt].iter().map(|s| s.to_string()).collect();
    assert_eq!(offered, want);
    let all: Vec<String> = e.candidates.iter().map(|c| c.link.to_string()).collect();
    for dropped in [&named.other, &named.sub, &named.whole, &named.mpub, &named.copy, &named.record, &named.rw] {
        assert!(!all.contains(dropped), "{dropped} is no candidate");
    }
    let acc = e.candidates.iter().find(|c| c.link.to_string() == named.l_acc).expect("the accepted original is a candidate");
    assert_eq!(acc.successors.len(), 1);
    assert_eq!((acc.successors[0].new.to_string(), keys_of(acc)), (named.copy.clone(), (true, true, false)), "the copy at `E.1` is no candidate");
    assert!(!acc.offered(), "dropped on both keys");
    let rev = e.candidates.iter().find(|c| c.link.to_string() == named.l_rev).expect("the revision is a candidate");
    assert!(rev.revised && !rev.offered(), "the revision of a published original is not offered");
    let rt = e.candidates.iter().find(|c| c.link.to_string() == named.l_rt).unwrap();
    assert_eq!(rt.via, Via::ReadThrough(vec![a(&named.record)]), "mapped back to its record");
    assert_eq!(e.records.len(), 1);
    assert_eq!((e.records[0].from.first, e.records[0].to.first, e.records[0].to.width), (20, 16, 4));
    let homes: Vec<String> = e.homes.iter().map(|(h, _)| h.to_string()).collect();
    assert_eq!(homes, [D, N, S, S2], "grouped by home in the order the homes answered");
    // No frame this module sends is a class scan.
    for f in dialer.frames("find_links_ftt") {
        let q = &f["q"];
        assert!(q["home"].is_array() || q["from"].is_array() || q["to"].is_array(), "a class scan: {q}");
    }
    assert_eq!(dialer.frames("in_claims").len(), e.candidates.len() + 1, "one in_claims per candidate, and the revision's original's");
    assert_eq!(dialer.frames("out_claims").len(), e.candidates.len());
}

/// The links on the words are read a list: with `n` more links of the notes
/// on the draft's own words, the enumeration reads the region's hits by
/// lists a wire list's worth, where a hit at a time read one frame a hit,
/// and every one of them is a candidate, as a hit at a time found it. Each
/// figure is said before any is judged.
#[test]
fn the_links_on_the_words_are_read_a_list() {
    links_on_the_words_read_by_lists(&[1, 100, 1_613]);
}

/// [`the_links_on_the_words_are_read_a_list`] at one link past a wire
/// list's worth: two lists, where the scripted board's own work over so
/// many candidates takes the minute.
#[test]
#[ignore = "timing test - gate-full only"]
fn the_links_on_the_words_past_a_wire_list_are_read_two_lists() {
    links_on_the_words_read_by_lists(&[1, 4_097]);
}

/// Enumerates over `n` more links on the words, for each `n` of `sizes`,
/// and holds the `read_link` frames it took to a list a wire list's worth
/// past what a board of one more link takes.
fn links_on_the_words_read_by_lists(sizes: &[u64]) {
    let mut counted = Vec::new();
    for &n in sizes {
        let (mut world, _) = World::base();
        let fixtures = world.links.len() as u64;
        let more: Vec<String> = (0..n).map(|_| world.typed(N, vec![iextent(D, 1, 2)], vec![], T_STRONG)).collect();
        let (dialer, board, signer) = open(world);
        let tok = token();
        let p = publisher(&board, &tok, &signer);
        let e = enumerate(&p, &inputs()).expect("enumerated");
        let lists = dialer.frames("read_link").len() as u64;
        println!("C-MEASURE the enumeration, {n} more links on the words ({fixtures} in the fixture): {lists} read_link of {} requests", dialer.ops().len());
        let candidates: BTreeSet<String> = e.candidates.iter().map(|c| c.link.to_string()).collect();
        assert!(more.iter().all(|link| candidates.contains(link)), "{n} more links: every one a candidate");
        counted.push((n, lists));
    }
    let (_, base) = counted[0];
    for (n, lists) in counted {
        assert!(lists <= base + n.div_ceil(4_096), "{n} more links: {lists} lists, past the {base} a board of one more link takes and a list a wire list's worth");
    }
}

/// A mark's link is a record: no publication of the marked draft offers it.
///
/// A mark of `D` holds `D`'s whole content by identity, and its one link,
/// typed `marks` (`3.25`) and homed in the mark, has that content as its
/// `from`: the region read answers it, as it answers every link on the
/// selection's words, and it is no candidate, its home is no row of the
/// panel and the candidates stand as they stood. A mark made before an
/// earlier shot, its `from` the words that shot re-minted, is reached
/// through the shot's record, and is no candidate either. A link of another
/// type in each of the two homes, on the same words, is a candidate, its
/// home a row: the type alone leaves the marks out (the mutant that drops
/// `T_MARKS` from the record classes offers both marks).
#[test]
fn a_marks_link_on_the_published_words_is_no_candidate_and_its_home_no_row() {
    const M: &str = "1.0.1.0.71";
    const M2: &str = "1.0.1.0.72";
    let marked = |ty: &str| {
        let (mut world, _) = World::base();
        world.doc(M, false, ACCOUNT, vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5)]);
        let whole = world.typed(M, vec![iextent(E, 1, 19), iextent(D, 1, 10), iextent(O, 1, 5)], vec![unit(D)], ty);
        world.doc(M2, false, ACCOUNT, vec![ispan(D, 20, 4)]);
        let earlier = world.typed(M2, vec![iextent(D, 20, 4)], vec![unit(D)], ty);
        (world, whole, earlier)
    };
    let (plain, _) = World::base();
    let (_, board, signer) = open(plain);
    let tok = token();
    let unmarked: Vec<String> = enumerate(&publisher(&board, &tok, &signer), &inputs()).expect("enumerated").candidates.iter().map(|c| c.link.to_string()).collect();

    let (world, whole, earlier) = marked(T_MARKS);
    let (dialer, board, signer) = open(world);
    let p = publisher(&board, &tok, &signer);
    let e = enumerate(&p, &inputs()).expect("enumerated");
    let read: Vec<String> = dialer.frames("read_link").iter().flat_map(|frame| frame["links"].as_array().cloned().unwrap_or_default()).filter_map(|link| link.as_str().map(str::to_string)).collect();
    assert!(read.contains(&whole) && read.contains(&earlier), "premise: the region read and the read-through each answered a mark's link, and each was read: {read:?}");
    let all: Vec<String> = e.candidates.iter().map(|c| c.link.to_string()).collect();
    assert_eq!(all, unmarked, "the candidates of the draft with no mark, and no other");
    let homes: Vec<String> = e.homes.iter().map(|(home, _)| home.to_string()).collect();
    assert_eq!(homes, [D, N, S, S2], "neither mark's home");
    let drawn = panel(&p, &inputs(), &e).expect("the panel");
    assert_eq!(drawn.rows.iter().map(|row| row.home.to_string()).collect::<Vec<_>>(), [D, N, S, S2], "no row for a mark");

    // The same two links typed a citation: each a candidate, its home a row.
    let (world, whole, earlier) = marked(T_CITATION);
    let (_, board, signer) = open(world);
    let p = publisher(&board, &tok, &signer);
    let e = enumerate(&p, &inputs()).expect("enumerated");
    assert_eq!(candidate_at(&e, &whole).via, Via::Region);
    assert!(matches!(candidate_at(&e, &earlier).via, Via::ReadThrough(_)), "reached through the earlier shot's record");
    let homes: BTreeSet<String> = e.homes.iter().map(|(home, _)| home.to_string()).collect();
    assert!(homes.contains(M) && homes.contains(M2), "{homes:?}");
}

/// An issue's records are no candidates; the family's authored links are.
///
/// Six links homed in a private document of the person's, `I`, one of each
/// kind under the code-link family `3.63`, each `from` `I`'s own words and
/// `to` the same new words of `D`'s: the region read answers all six and
/// each is read. `fixes`, `concerns` and `found-while`, an issue's records,
/// are no candidates, while `tests`, `explains` and `guides` are offered,
/// and `I`'s row folds those three types and no other (commons-map decision
/// 11 (g)). The six ends are one shape, so the type alone decides: the
/// mutant that drops one record entry from the record classes offers that
/// record and folds its type into the row, and the one that withholds the
/// family by its prefix offers none of the six and leaves `I` no row.
#[test]
fn an_issues_records_are_no_candidates_and_its_authored_links_are_offered() {
    const I: &str = "1.0.1.0.74";
    const T_TESTS: &str = "1.1.0.1.0.1.0.3.63.3";
    const T_EXPLAINS: &str = "1.1.0.1.0.1.0.3.63.4";
    const T_GUIDES: &str = "1.1.0.1.0.1.0.3.63.5";
    let records = [T_FIXES, T_CONCERNS, T_FOUND_WHILE];
    let (mut world, _) = World::base();
    world.text(I, 1, "an issue");
    world.doc(I, false, ACCOUNT, vec![ispan(I, 1, 8)]);
    let typed: Vec<(&str, String)> =
        [T_FIXES, T_CONCERNS, T_TESTS, T_EXPLAINS, T_GUIDES, T_FOUND_WHILE].into_iter().map(|ty| (ty, world.typed(I, vec![iextent(I, 1, 8)], vec![iextent(D, 2, 3)], ty))).collect();
    let (dialer, _, _, _, p) = publisher_over(world);
    let e = enumerate(&p, &inputs()).expect("enumerated");
    let read: Vec<String> = dialer.frames("read_link").iter().flat_map(|frame| frame["links"].as_array().cloned().unwrap_or_default()).filter_map(|link| link.as_str().map(str::to_string)).collect();
    assert!(typed.iter().all(|(_, link)| read.contains(link)), "premise: the region read answered all six, and each was read: {read:?}");
    let all: BTreeSet<String> = e.candidates.iter().map(|c| c.link.to_string()).collect();
    let offered: BTreeSet<String> = links_of(&e, &e.offered()).into_iter().collect();
    for (ty, link) in &typed {
        if records.contains(ty) {
            assert!(!all.contains(link), "{ty}: an issue's record is no candidate");
        } else {
            assert!(offered.contains(link), "{ty}: an authored link is offered");
        }
    }
    let drawn = panel(&p, &inputs(), &e).expect("the panel");
    let row = drawn.rows.iter().find(|row| row.home.to_string() == I).expect("I's row");
    let folds: Vec<(&str, usize)> = row.types.iter().map(|fold| (fold.ty.as_str(), fold.n)).collect();
    assert_eq!(folds, [(T_TESTS, 1), (T_EXPLAINS, 1), (T_GUIDES, 1)], "the row folds the authored types alone");
}

/// An owner's line past the check for secrets is no candidate, whatever it joins.
///
/// One typed so and a citation stand in a private document of the person's, `I`,
/// each `from` `I`'s own words and `to` the same new words of `D`'s: the citation
/// alone is offered. A line that went public with a draft would be homed in the page
/// it became, and let nothing pass there (PUB-2989).
#[test]
fn an_owners_line_is_never_offered_to_a_publisher() {
    const I: &str = "1.0.1.0.74";
    let (mut world, _) = World::base();
    world.text(I, 1, "a record");
    world.doc(I, false, ACCOUNT, vec![ispan(I, 1, 8)]);
    let [line, citation] = [T_ALLOW_LINE, T_CITATION].map(|ty| world.typed(I, vec![iextent(I, 1, 8)], vec![iextent(D, 2, 3)], ty));
    let (_, _, _, _, p) = publisher_over(world);
    let e = enumerate(&p, &inputs()).expect("enumerated");
    let all: Vec<String> = e.candidates.iter().map(|c| c.link.to_string()).collect();
    assert!(all.contains(&citation) && !all.contains(&line), "{all:?}");
}

/// A tree's links are no candidates, and an authored link beside them is.
///
/// Eight links homed in a private document of the person's, `W`, each `from`
/// `W`'s own words and `to` the same new words of `D`'s: the seven types a
/// tree writes, and a citation. The region read answers all eight and each is
/// read; the citation alone is offered (the mutant that takes the seven out
/// of the record classes offers them). A copy of one would be a snapshot, a
/// name or a designation homed in a document that is no tree.
#[test]
fn a_trees_links_are_no_candidates_and_an_authored_link_beside_them_is_offered() {
    const W: &str = "1.0.1.0.75";
    let trees = [T_TREE_DESIGNATION, T_TITLE, T_PATH, T_EXECUTABLE, T_SYMLINK, T_PIECE, T_SNAPSHOT];
    let (mut world, _) = World::base();
    world.text(W, 1, "a record");
    world.doc(W, false, ACCOUNT, vec![ispan(W, 1, 8)]);
    let typed: Vec<(&str, String)> = trees.into_iter().chain([T_CITATION]).map(|ty| (ty, world.typed(W, vec![iextent(W, 1, 8)], vec![iextent(D, 2, 3)], ty))).collect();
    let (dialer, _, _, _, p) = publisher_over(world);
    let e = enumerate(&p, &inputs()).expect("enumerated");
    let read: Vec<String> = dialer.frames("read_link").iter().flat_map(|frame| frame["links"].as_array().cloned().unwrap_or_default()).filter_map(|link| link.as_str().map(str::to_string)).collect();
    assert!(typed.iter().all(|(_, link)| read.contains(link)), "premise: the region read answered all eight, and each was read: {read:?}");
    let offered: Vec<&str> = typed.iter().filter(|(_, link)| e.candidates.iter().any(|c| c.link.to_string() == *link)).map(|(ty, _)| *ty).collect();
    assert_eq!(offered, [T_CITATION], "the authored link, and none of a tree's");
}

/// The home of a file tree in the cells below: an empty document, private.
const TREE: &str = "1.0.1.0.76";

/// The record of [`TREE`], where a cell gives it one.
const OTHER_RECORD: &str = "1.0.1.0.77";

/// Returns `world` with a private tree at [`TREE`], designated in itself.
fn with_a_tree(mut world: World) -> World {
    world.doc(TREE, false, ACCOUNT, Vec::new());
    world.typed(TREE, vec![unit(DOC1)], vec![unit(TREE)], T_TREE_DESIGNATION);
    world
}

/// Lays the title link of [`TREE`] on the first words of `record`.
fn title_from(world: &mut World, record: &str) -> String {
    world.typed(TREE, vec![iextent(record, 1, 3)], vec![unit(TREE)], T_TITLE)
}

/// A file tree's record is published by no hand (TREE-RECORD-1372).
///
/// The draft that a tree's title link leads from is refused `TreeRecord`
/// naming it and its tree: at the panel's opening, with nothing read past the
/// search that tells; at a read again, where the title link landed since; at
/// a build whose `also` names it, though the enumeration it is built over was
/// asked without it; and where the record is the published document the draft
/// would add a version to. A draft of the same account that no title link
/// leads from passes, beside a tree that stands, and so does one whose title
/// link is homed in a document no designation names a tree (the mutant whose
/// search for the title answers none refuses nothing).
#[test]
fn a_trees_record_is_published_by_no_hand() {
    let (world, _) = World::base();
    let (dialer, _, _, _, p) = publisher_over(with_a_tree(world));
    let inputs = inputs();
    let (e, first) = enumeration_and_panel(&p, &inputs);
    let refused = |draft: &str| Fault::TreeRecord { draft: a(draft), tree: Some(a(TREE)) };

    title_from(&mut dialer.world(), D);
    dialer.clear();
    assert_eq!(enumerate(&p, &inputs).unwrap_err(), refused(D), "at the opening");
    assert!(dialer.frames("find_links_v").is_empty() && dialer.frames("publish").is_empty(), "nothing read past the search: {:?}", dialer.ops());
    assert_eq!(reread(&p, &inputs, &e, &first).unwrap_err(), refused(D), "read again after the title link landed");
    assert_eq!(build(&p, &inputs, &e, &first, &switched(None)).unwrap_err(), refused(D), "at the build");
    assert_eq!(windows(&p, &inputs).unwrap_err(), refused(D), "at the windows read alone");
    assert!(refused(D).to_string().contains(D) && refused(D).to_string().contains(TREE));

    // Among `also`: the enumeration was asked without it.
    let (mut world, _) = World::base();
    world.text(A, 1, A_TEXT);
    world.doc(A, false, ACCOUNT, vec![ispan(A, 1, 5)]);
    let mut world = with_a_tree(world);
    title_from(&mut world, A);
    let (_, _, _, _, p) = publisher_over(world);
    let (e, first) = enumeration_and_panel(&p, &inputs);
    let beside = Inputs { also: vec![a(A)], ..inputs.clone() };
    assert_eq!(build(&p, &beside, &e, &first, &switched(None)).unwrap_err(), refused(A));

    // The published document the draft would add a version to.
    let (world, _) = World::base();
    let mut world = with_a_tree(world);
    title_from(&mut world, E);
    let (_, _, _, _, p) = publisher_over(world);
    assert_eq!(enumerate(&p, &inputs).unwrap_err(), refused(E));

    // A title homed in a document that no designation names a tree.
    let (mut world, _) = World::base();
    world.doc(TREE, false, ACCOUNT, Vec::new());
    title_from(&mut world, D);
    let (_, _, _, _, p) = publisher_over(world);
    enumerate(&p, &inputs).expect("no tree's record");
}

/// Returns the base world with a tree at [`TREE`], designated in `DOC1` where
/// `listed`, that `published` says is public, and with its path link to `E`; and
/// that link.
fn with_a_project(published: bool, listed: bool) -> (World, String) {
    let (mut world, _) = World::base();
    world.doc(TREE, published, ACCOUNT, Vec::new());
    if listed {
        world.typed(DOC1, vec![unit(DOC1)], vec![unit(TREE)], T_TREE_DESIGNATION);
    }
    let path = world.typed(TREE, vec![iextent(D, 1, 3)], vec![unit(E)], T_PATH);
    (world, path)
}

/// No file of a published project is published by itself (CHANGE-SETS-1218).
///
/// A version of `E`, which a published tree of the same account holds, is refused
/// `FileOfAProject` naming both: at the panel's opening, with nothing read past the
/// search that tells; at a read again; at a build over an enumeration that did not
/// have it; and at the windows read alone. The tree holds the file by its state, or, with
/// no state yet, by being on its account's list. One that has no state and is on no list
/// was given up: its pages are their owner's to publish, whatever pieces its import had
/// made by then. What the tree follows is read off the statement ahead of its label, and
/// says what comes first.
#[test]
fn no_file_of_a_project_is_published_by_itself() {
    let refused = |follows: Option<&str>| Fault::FileOfAProject { document: a(E), project: a(TREE), follows: follows.map(str::to_string) };
    let inputs = inputs();
    let said = |world: World| {
        let (dialer, _, _, _, p) = publisher_over(world);
        let answer = enumerate(&p, &inputs).map(drop);
        (answer, dialer.frames("find_links_v").len() + dialer.frames("publish").len())
    };
    for ty in [T_PIECE, T_SNAPSHOT] {
        for listed in [true, false] {
            let (mut world, path) = with_a_project(true, listed);
            world.typed(TREE, Vec::new(), vec![unit(&path)], ty);
            let is_given_up = ty == T_PIECE && !listed;
            assert_eq!(said(world).0, if is_given_up { Ok(()) } else { Err(refused(None)) }, "{ty}, on the list: {listed}");
        }
    }
    assert_eq!(said(with_a_project(true, true).0), (Err(refused(None)), 0), "its import goes on with that page");

    // At each later read, where the state landed since.
    let (world, path) = with_a_project(true, false);
    let (dialer, _, _, _, p) = publisher_over(world);
    let (e, first) = enumeration_and_panel(&p, &inputs);
    dialer.world().typed(TREE, Vec::new(), vec![unit(&path)], T_SNAPSHOT);
    assert_eq!(reread(&p, &inputs, &e, &first).unwrap_err(), refused(None), "read again");
    assert_eq!(build(&p, &inputs, &e, &first, &switched(None)).unwrap_err(), refused(None), "at the build");
    assert_eq!(windows(&p, &inputs).unwrap_err(), refused(None), "at the windows read alone");

    // The branch, off the record's statement, one atom ahead of the label.
    for (statement, follows) in [(r#"{"type":"snapshot","ref":"refs/heads/main"}"#, Some("refs/heads/main")), (r#"{"type":"snapshot"}"#, None), ("no JSON", None)] {
        let (mut world, path) = with_a_project(true, true);
        world.typed(TREE, vec![iextent(OTHER_RECORD, 1, 1)], vec![unit(&path)], T_SNAPSHOT);
        world.doc(OTHER_RECORD, true, ACCOUNT, vec![ispan(OTHER_RECORD, 1, 4)]);
        world.atom(OTHER_RECORD, 1, statement);
        world.typed(TREE, vec![iextent(OTHER_RECORD, 2, 3)], vec![unit(TREE)], T_TITLE);
        assert_eq!(said(world), (Err(refused(follows)), 0), "{statement}");
    }
    let (branch, none) = (refused(Some("refs/heads/main")).to_string(), refused(None).to_string());
    for said in [&branch, &none] {
        assert!(said.contains(E) && said.contains(TREE) && said.contains("nothing was published"), "{said}");
    }
    assert!(branch.contains("refs/heads/main") && branch.contains("a commit") && branch.contains(&format!("`skep sync {TREE}`")) && branch.contains("end the following"), "{branch}");
    assert!(none.contains("a change of the project") && none.contains("`skep change new`") && none.contains("`skep seal`") && none.contains("the account that owns the project lands it (`skep land`)") && !none.contains("yet") && !none.contains("skep sync"), "{none}");
}

/// The base world in which `home`, a draft of the account's, is marked by one of the two
/// links of a change: of `ty`, homed in `home` and leading from `from` to [`TREE`].
fn marked(home: &str, from: &str, ty: &str) -> World {
    let (mut world, _) = World::base();
    world.typed(home, vec![unit(from)], vec![unit(TREE)], ty);
    world
}

/// The document of a change, which says that `draft` holds the file `E` as the change
/// has it, with what `more` puts into its head.
fn a_change(world: &mut World, document: &str, staging: &str, draft: &str, more: &str) {
    let title = format!("{staging}.0.1.1");
    world.atom(document, 1, &format!(r#"{{"type":"works-on","schema":1,{more}"state":"{TREE}.0.2.9","title":{{"address":"{title}","width":3}}}}"#));
    world.atom(document, 2, &format!(r#"{{"type":"file","file":"{E}","draft":"{draft}","position":7}}"#));
    world.doc(document, false, ACCOUNT, vec![ispan(document, 1, 2)]);
    if !world.docs.contains_key(staging) {
        world.text(staging, 1, "words");
        world.doc(staging, false, ACCOUNT, vec![ispan(staging, 1, 5)]);
    }
    world.typed(staging, vec![unit(document)], vec![unit(TREE)], T_WORKS_ON);
}

/// What an opening answers of `world`, by what the document is and whether a passage
/// quotes it; and how much was read past the look, or published.
fn opened(world: World) -> (Result<(), (String, Of, Option<Vec<(u64, u64)>>)>, usize) {
    let (dialer, _, _, _, p) = publisher_over(world);
    let answer = match enumerate(&p, &inputs()) {
        Ok(_) => Ok(()),
        Err(Fault::OfAChange(kept)) => Err((kept.document.to_string(), kept.of, kept.quoted.map(|quoted| quoted.places))),
        Err(fault) => panic!("{fault}"),
    };
    (answer, dialer.frames("find_links_v").len() + dialer.frames("publish").len())
}

/// Nothing of a change that is not handed in is published by hand (CHANGE-SETS-1363,
/// CHANGE-SETS-1006, CHANGE-SETS-1011).
///
/// `D`, the draft that would go out, quotes a passage of `O`, a draft of the same
/// account's. Whichever of the two belongs to a change, as its staging draft, its own
/// document or its draft of a file, the opening is refused, naming that one and, at a
/// quotation, where the passage stands; and nothing is read past the look.
#[test]
fn nothing_of_a_change_is_published_by_hand() {
    let staging = || Of::Staging { projects: vec![TREE.to_string()] };
    let quoted = || Some(vec![(30, 5)]);
    let refused = |document: &str, of: Of, places| (Err((document.to_string(), of, places)), 0);
    assert_eq!(opened(marked(D, D, T_STAGES_FOR)), refused(D, staging(), None), "the draft of the new words");
    assert_eq!(opened(marked(O, O, T_STAGES_FOR)), refused(O, staging(), quoted()), "a passage from it");
    // The draft's own link was taken back, and a change keeps to it still.
    assert_eq!(opened(marked(O, N, T_WORKS_ON)), refused(O, staging(), quoted()));
    let change = || Of::Change { project: TREE.to_string() };
    for (document, places) in [(D, None), (O, quoted())] {
        let (mut world, _) = World::base();
        world.text(A, 1, A_TEXT);
        world.doc(A, false, ACCOUNT, vec![ispan(A, 1, 5)]);
        world.typed(A, vec![unit(document)], vec![unit(TREE)], T_WORKS_ON);
        assert_eq!(opened(world), refused(document, change(), places), "the change's own document");

        let (mut world, _) = World::base();
        world.docs.get_mut(document).unwrap().base = Some(format!("{E}.1"));
        a_change(&mut world, J, A, document, "");
        let file = Of::File { file: E.to_string(), change: J.to_string(), project: TREE.to_string(), copied_from: None, left_by_a_move: false, taken_out: false };
        assert_eq!(opened(world), refused(document, file, if document == D { None } else { quoted() }), "the change's draft of a file");
    }
}

/// Each later read asks again (CHANGE-SETS-1363): a draft that was marked since the
/// opening is refused at a read again, at the build over the enumeration that was read
/// before, and at the windows read alone; and so is one that only the request names.
#[test]
fn a_draft_that_became_a_changes_since_the_opening_is_refused_at_each_later_read() {
    for marked in [D, O] {
        let (world, _) = World::base();
        let (dialer, _, _, _, p) = publisher_over(world);
        let (e, first) = enumeration_and_panel(&p, &inputs());
        dialer.world().typed(marked, vec![unit(marked)], vec![unit(TREE)], T_STAGES_FOR);
        let confirmed = Confirmed { answers: BTreeMap::from([(part(2, 0), OriginAnswer::KeepPrivate)]), ..switched(None) };
        let faults = [reread(&p, &inputs(), &e, &first).unwrap_err(), build(&p, &inputs(), &e, &first, &confirmed).unwrap_err(), windows(&p, &inputs()).unwrap_err()];
        for (at, fault) in ["read again", "at the build", "at the windows read alone"].iter().zip(faults) {
            assert!(matches!(&fault, Fault::OfAChange(kept) if kept.document == a(marked) && kept.quoted.is_none() == (marked == D)), "{marked}, {at}: {fault}");
        }
        assert!(dialer.frames("publish").is_empty());
    }
    let (mut world, _) = World::base();
    world.text(A, 1, A_TEXT);
    world.doc(A, false, ACCOUNT, vec![ispan(A, 1, 5)]);
    world.typed(A, vec![unit(A)], vec![unit(TREE)], T_STAGES_FOR);
    let (_, _, _, _, p) = publisher_over(world);
    let (e, first) = enumeration_and_panel(&p, &inputs());
    let beside = Inputs { also: vec![a(A)], ..inputs() };
    assert!(matches!(build(&p, &beside, &e, &first, &switched(None)).unwrap_err(), Fault::OfAChange(kept) if kept.document == a(A)));
}

/// A link that is switched on and leads to a document of a change goes out no more than a
/// passage of it does, whether it names the document or words of it: a reader of the link
/// would see which draft that is. Switched off, the page goes out.
#[test]
fn no_link_to_a_document_of_a_change_goes_out() {
    for to in [iextent(Z, 1, 3), unit(Z)] {
        let (mut world, _) = World::base();
        let link = world.typed(N, vec![iextent(D, 1, 2)], vec![to.clone()], T_CITATION);
        let (dialer, _, _, _, p) = publisher_over(world);
        let (e, first) = enumeration_and_panel(&p, &inputs());
        let answers = BTreeMap::from([(part(2, 0), OriginAnswer::Drop)]);
        let on = Confirmed { answers: answers.clone(), ..switched(None) };
        let on = Confirmed { switches: Switches { on: BTreeSet::from([a(N)]), ..on.switches.clone() }, ..on };
        let off = Confirmed { answers, ..Confirmed::default() };
        build(&p, &inputs(), &e, &first, &on).unwrap_or_else(|fault| panic!("no change's: {fault}"));
        dialer.world().typed(Z, vec![unit(Z)], vec![unit(TREE)], T_STAGES_FOR);
        let fault = build(&p, &inputs(), &e, &first, &on).unwrap_err();
        let Fault::OfAChange(kept) = &fault else { panic!("{fault}") };
        assert_eq!((kept.document.to_string(), kept.link.is_some(), kept.quoted.is_none()), (Z.to_string(), true, true), "{link}");
        assert!(fault.to_string().contains("Leave the link out"), "{fault}");
        build(&p, &inputs(), &e, &first, &off).unwrap_or_else(|fault| panic!("switched off, {to:?}: {fault}"));
    }
}

/// What belongs to no change goes out as before (CHANGE-SETS-1363): beside a change of
/// the same account that has another draft for the same file, or of which not everything
/// is known; where another account's link marks the draft; where the draft that a passage
/// comes from holds a link that leads from another one; and where a record names the
/// passage as published, so that no answer of its lets out more than those words.
#[test]
fn what_is_no_changes_goes_out_as_before() {
    let passes = |what: &str, world: World| assert!(opened(world).0.is_ok(), "{what}");
    let (mut world, _) = World::base();
    world.docs.get_mut(D).unwrap().base = Some(format!("{E}.1"));
    a_change(&mut world, J, A, X, "");
    passes("staged by hand from a file that a change edits too", world);
    let (mut world, _) = World::base();
    world.docs.get_mut(D).unwrap().base = Some(format!("{E}.1"));
    a_change(&mut world, J, A, X, r#""more":1,"#);
    passes("a page of no project beside a change that is not known", world);
    for ty in [T_STAGES_FOR, T_WORKS_ON] {
        for marked in [D, O] {
            let (mut world, _) = World::base();
            world.typed(OTHER, vec![unit(marked)], vec![unit(TREE)], ty);
            world.typed(SUB, vec![unit(marked)], vec![unit(TREE)], ty);
            passes("marked by another account", world);
        }
    }
    passes("the link leads from another draft", marked(O, N, T_STAGES_FOR));
    let (mut world, _) = World::base();
    world.typed(O, vec![unit(O)], vec![unit(TREE)], T_STAGES_FOR);
    world.typed(O, vec![iextent(O, 1, 5)], vec![iextent(E, 1, 5)], T_CORRESPONDENCE);
    passes("the words are published already", world);
}

/// A draft of a file of a project, of which a change holds something that this build does
/// not know, is not published, and the change is named (CODE-ORGANIZATION-1128): whether
/// it is that change's is said not to be known.
#[test]
fn a_draft_of_a_file_beside_a_change_that_is_not_known_is_kept_in_and_the_change_is_named() {
    let (mut world, _) = World::base();
    world.docs.get_mut(D).unwrap().base = Some(format!("{E}.1"));
    a_change(&mut world, J, A, X, r#""more":1,"#);
    world.doc(TREE, true, ACCOUNT, Vec::new());
    world.typed(TREE, vec![iextent(N, 1, 1)], vec![unit(E)], T_PATH);
    let (_, _, _, _, p) = publisher_over(world);
    let fault = enumerate(&p, &inputs()).unwrap_err();
    let Fault::OfAChange(kept) = &fault else { panic!("{fault}") };
    assert_eq!((kept.document.to_string(), &kept.of), (D.to_string(), &Of::NotKnown { change: J.to_string(), project: TREE.to_string() }));
    assert_eq!(kept.unknown, [Unknown { change: J.to_string(), met: "it has a member `more`, at position 1".to_string() }]);
    let said = fault.to_string();
    assert!(said.contains(J) && said.contains("is not known") && said.contains("a build that knows it can go on"), "{said}");
}

/// What is no file of a published project of one's own stops nothing
/// (CHANGE-SETS-1218): a page that a private look holds; one that a project given
/// up before its state left; one that another account's tree names; and a link in
/// the project that leads to the page and is no path link.
#[test]
fn a_page_that_no_project_of_ones_own_holds_is_published_as_before() {
    let theirs = "1.0.2.0.9";
    let passes = |what: &str, world: World| {
        let (_, _, _, _, p) = publisher_over(world);
        enumerate(&p, &inputs()).unwrap_or_else(|fault| panic!("{what}: {fault}"));
    };
    let (mut world, path) = with_a_project(false, false);
    world.typed(TREE, vec![iextent(OTHER_RECORD, 1, 1)], vec![unit(&path)], T_SNAPSHOT);
    passes("a private look", world);
    passes("a project given up with no state", with_a_project(true, false).0);

    let (mut world, _) = World::base();
    world.doc(theirs, true, "1.0.2", Vec::new());
    let path = world.typed(theirs, vec![iextent(D, 1, 3)], vec![unit(E)], T_PATH);
    world.typed(theirs, vec![iextent(D, 1, 1)], vec![unit(&path)], T_SNAPSHOT);
    passes("another account's tree", world);

    let (mut world, _) = World::base();
    world.doc(TREE, true, ACCOUNT, Vec::new());
    world.typed(DOC1, vec![unit(DOC1)], vec![unit(TREE)], T_TREE_DESIGNATION);
    world.typed(TREE, vec![iextent(D, 1, 3)], vec![unit(E)], T_TITLE);
    passes("a link of another kind", world);
}

/// A LOOK'S RECORD IS KNOWN BY ITS OWN FIRST WORD, before any link ties it to a
/// tree and after the tree was given up (TREE-RECORD-1373): the list of what
/// its import took, or the statement of the act. Words of the person's own at
/// that place, and JSON that is neither, stop nothing.
#[test]
fn a_looks_record_is_published_by_no_hand_from_its_first_word_on() {
    let (world, _) = World::base();
    let first = world.next_fresh.get(D).copied().unwrap_or(1);
    let said = |atom: &str| {
        let (mut world, _) = World::base();
        world.values.remove(&(D.to_string(), 1));
        world.atom(D, 1, atom);
        let (dialer, _, _, _, p) = publisher_over(world);
        let answer = enumerate(&p, &inputs()).map(drop);
        (answer, dialer.frames("publish").len())
    };
    assert!(first > 1, "the draft has words of its own");
    let refused = Err(Fault::TreeRecord { draft: a(D), tree: None });
    for atom in [r#"{"type":"source_took","part":1,"of":1,"files":[]}"#, r#"{"type":"snapshot","act":"first_import","source":"git"}"#] {
        assert_eq!(said(atom), (refused.clone(), 0), "{atom}");
    }
    for atom in [r#"{"type":"snapshot"}"#, r#"{"type":"skep-note","act":"first_import"}"#, "no JSON"] {
        assert_eq!(said(atom), (Ok(()), 0), "{atom}");
    }
    assert!(Fault::TreeRecord { draft: a(D), tree: None }.to_string().contains(D));
}

/// A passage of a file tree's record is not offered publish-first.
///
/// `D` shows a passage of `O`, the person's own unpublished draft, which no
/// record names: the panel offers to publish `O` first, to leave the passage
/// out and to keep it private. Once a tree's title link leads from `O` the
/// first is gone, and an answer of it given all the same composes nothing.
#[test]
fn a_passage_of_a_trees_record_is_not_offered_publish_first() {
    use OriginAnswer::{Drop, KeepPrivate, PublishFirst};
    let (world, _) = World::base();
    let (dialer, _, _, _, p) = publisher_over(with_a_tree(world));
    let inputs = inputs();
    let admitted = |e: &Enumeration| e.windows.iter().find(|w| w.origin == a(O)).expect("the window onto O").parts[0].admitted();
    assert_eq!(admitted(&enumerate(&p, &inputs).unwrap()), [PublishFirst, Drop, KeepPrivate], "the premise");
    title_from(&mut dialer.world(), O);
    let (e, panel) = enumeration_and_panel(&p, &inputs);
    assert_eq!(admitted(&e), [Drop, KeepPrivate]);
    let mut first = switched(None);
    first.answers.insert(part(2, 0), PublishFirst);
    assert_eq!(owed_of(build(&p, &inputs, &e, &panel, &first).unwrap()), [(part(2, 0), false)], "the part is asked again, and nothing is built");
}

/// Checks THE FILTER's public arm one key at a time.
///
/// A successor homed in a PRIVATE document of the person's fails (i) and,
/// retracted since, is no candidate, though its value is still read and
/// covers, so the original is offered; one whose ends do not cover the
/// published words the base does not hold — a passage of `F` this version
/// first quotes — fails (iii) and the original is offered, while one whose
/// ends lie elsewhere over words the base `E.1` holds covers, nothing being
/// left to cover (E4 2.1); a claim of ANOTHER's naming a public copy drops
/// nothing.
#[test]
fn the_filter_drops_only_on_both_keys_of_the_persons_own_claim() {
    let (mut world, named) = World::base();
    // (i) fails: the copy homed in the private N, retracted since.
    let private_copy = world.typed(N, vec![iextent(E, 10, 5)], vec![iextent(N, 1, 5)], T_CITATION);
    world.retract(N, &private_copy);
    let claim = world.links.iter().position(|l| l.addr == named.claim_acc).unwrap();
    world.links[claim].to = vec![unit(&private_copy)];
    let (_, _, tok, _, p) = publisher_over(world);
    let e = enumerate(&p, &inputs()).unwrap();
    let acc = candidate_at(&e, &named.l_acc);
    assert_eq!((keys_of(acc), acc.offered()), ((false, true, false), true));

    // (iii) over words the base holds: the copy covers other words, and
    // `E.1` holds every word the original touches here, so none is left to
    // cover.
    let (mut world, named) = World::base();
    let copy = world.links.iter().position(|l| l.addr == named.copy).unwrap();
    world.links[copy].from = vec![iextent(E, 1, 2)];
    let (_, board, signer) = open(world);
    let p = publisher(&board, tok, &signer);
    let e = enumerate(&p, &inputs()).unwrap();
    let acc = candidate_at(&e, &named.l_acc);
    assert_eq!((keys_of(acc), acc.offered()), ((true, true, false), false), "its words base-held: offered no more");

    // (iii) fails: `F`'s words, first quoted at this version, which `E.1`
    // does not hold, its copy at `E.1` cut to two of them.
    let (mut world, _) = World::base();
    world.text(F_ORIGIN, 1, "another document one");
    world.doc(F_ORIGIN, true, ACCOUNT, vec![ispan(F_ORIGIN, 1, 20)]);
    world.docs.get_mut(D).unwrap().ispans.push(ispan(F_ORIGIN, 1, 5));
    let original = world.typed(N, vec![iextent(F_ORIGIN, 1, 5)], vec![iextent(N, 1, 5)], T_CITATION);
    let cut = world.typed(&format!("{E}.1"), vec![iextent(F_ORIGIN, 1, 2)], vec![iextent(N, 1, 5)], T_CITATION);
    world.claim(N, &original, &cut);
    let (_, board, signer) = open(world);
    let p = publisher(&board, tok, &signer);
    let quoted = Inputs { selection: vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5), ispan(F_ORIGIN, 1, 5)], ..inputs() };
    let e = enumerate(&p, &quoted).unwrap();
    let c = candidate_at(&e, &original);
    assert_eq!((keys_of(c), c.offered()), ((true, false, false), true), "`F`'s 3..5 are no base's words and no copy's");

    // Another's claim: homed in a sub-account's document, not the person's.
    let (mut world, named) = World::base();
    let claim = world.links.iter().position(|l| l.addr == named.claim_acc).unwrap();
    let row = world.links[claim].clone();
    world.links.remove(claim);
    world.link(SUB, row.from, row.to, row.ty);
    let (_, board, signer) = open(world);
    let p = publisher(&board, tok, &signer);
    let e = enumerate(&p, &inputs()).unwrap();
    let acc = e.candidates.iter().find(|c| c.link.to_string() == named.l_acc).unwrap();
    assert!(acc.successors.is_empty() && acc.offered(), "another's claim is never read as the person's");
}

/// Checks that a successor's ends hold a position once however many name it.
///
/// An original on `F`'s words this version first quotes, its copy at `E.1`
/// holding some of them in both its ends: key (iii) counts each position
/// once, so ends that share words cover only what they hold between them,
/// and the words the base holds are no part of what they must hold.
#[test]
fn a_successor_whose_ends_share_words_covers_only_the_words_they_hold() {
    let tok = token();
    let f = |first: u64, width: u64| iextent(F_ORIGIN, first, width);
    let note = iextent(N, 1, 5);
    // `F`'s first words the base holds, the original's width on `F` from its
    // first word, the copy's two ends and whether they cover.
    let cells = [
        ("one stretch in both ends", 0, 5, f(1, 3), f(1, 3), false),
        ("ends overlapping, short of the last words", 0, 5, f(1, 3), f(2, 3), false),
        ("ends overlapping, reaching the last word", 0, 5, f(1, 3), f(3, 3), true),
        ("one stretch of the unheld words in both ends", 2, 6, f(3, 2), f(3, 2), false),
        ("one end holding every unheld word", 2, 6, f(3, 4), note.clone(), true),
    ];
    for (what, held, width, from, to, covers) in cells {
        let (mut world, _) = World::base();
        with_f(&mut world);
        let e1 = format!("{E}.1");
        world.docs.get_mut(&e1).unwrap().ispans.extend((held > 0).then(|| ispan(F_ORIGIN, 1, held)));
        world.docs.get_mut(D).unwrap().ispans.push(ispan(F_ORIGIN, 1, width));
        let original = world.typed(N, vec![f(1, width)], vec![note.clone()], T_CITATION);
        let copy = world.typed(&e1, vec![from], vec![to], T_CITATION);
        world.claim(N, &original, &copy);
        let (_, board, signer) = open(world);
        let p = publisher(&board, &tok, &signer);
        let quoting = Inputs { base: Some((a(&e1), 19 + held)), selection: vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5), ispan(F_ORIGIN, 1, width)], ..inputs() };
        let e = enumerate(&p, &quoting).unwrap();
        let c = candidate_at(&e, &original);
        assert_eq!((keys_of(c), c.offered()), ((true, covers, false), !covers), "{what}");
    }
}

/// Checks that a retype is offered in its original's place until retracted.
///
/// THE FILTER's other arm (proposal 23) at a retype made in the draft
/// before the shot (B3-S12): the successor, the same ends typed `mark`
/// beside its original in the notes, is a candidate, so the original is not
/// offered and the successor stands in the notes' row in its place; the
/// successor retracted, it is no candidate, and the original is offered
/// again.
#[test]
fn a_retyped_link_is_offered_in_its_originals_place_until_the_retype_is_retracted() {
    let (mut world, named) = World::base();
    let retyped = world.typed(N, vec![iextent(E, 5, 5)], vec![iextent(N, 1, 5)], T_MARK);
    world.claim(N, &named.l1_n, &retyped);
    let (dialer, _, _, _, p) = publisher_over(world);
    let e = enumerate(&p, &inputs()).unwrap();
    assert_eq!(keys_of(candidate_at(&e, &named.l1_n)), (false, true, true), "private, covering, a candidate");
    let offered = links_of(&e, &e.offered());
    assert!(offered.contains(&retyped) && !offered.contains(&named.l1_n), "the retype offered, not its original: {offered:?}");
    let pn = panel(&p, &inputs(), &e).unwrap();
    assert_eq!((pn.rows[1].home.to_string(), links_of(&e, &pn.rows[1].links)), (N.to_string(), vec![retyped.clone(), named.l_rt.clone()]), "the notes' row: the retype in its original's place");
    dialer.world().retract(N, &retyped);
    let e = enumerate(&p, &inputs()).unwrap();
    assert!(!e.candidates.iter().any(|c| c.link.to_string() == retyped), "a retracted successor is no candidate");
    let l1_n = candidate_at(&e, &named.l1_n);
    assert_eq!((keys_of(l1_n), l1_n.offered()), ((false, true, false), true), "offered again");
}

/// Checks that a link moved into another set leaves its row for the new one.
///
/// The note moved into the person's private `Z` (§2) leaves the notes' row,
/// and its successor stands in `Z`'s.
#[test]
fn a_link_moved_into_another_set_leaves_its_old_row_for_its_new_one() {
    let (mut world, named) = World::base();
    let moved = world.typed(Z, vec![iextent(E, 5, 5)], vec![iextent(N, 1, 5)], T_CITATION);
    world.claim(N, &named.l1_n, &moved);
    let (_, _, _, _, p) = publisher_over(world);
    let e = enumerate(&p, &inputs()).unwrap();
    assert_eq!(keys_of(candidate_at(&e, &named.l1_n)), (false, true, true));
    let pn = panel(&p, &inputs(), &e).unwrap();
    let row = |home: &str| pn.rows.iter().find(|r| r.home.to_string() == home).unwrap_or_else(|| panic!("no row for {home}"));
    assert_eq!(links_of(&e, &row(N).links), vec![named.l_rt.clone()], "the original gone from its home's row");
    assert_eq!((row(Z).kind.clone(), links_of(&e, &row(Z).links)), (RowKind::Private, vec![moved]), "the successor in its new home's");
}

/// Checks that an end moved before the shot drops the original.
///
/// Widened over the original's words, or moved off part of them (B3-S12),
/// the successor is offered and the original is not: coverage is no key of
/// this arm. On kept words the base holds, none is left to cover and the
/// successor covers wherever its ends lie (E4 2.1); on the draft's new
/// words, which no successor covers, it covers nothing even widened, and
/// the original is dropped all the same.
#[test]
fn an_end_moved_before_the_shot_drops_the_original_whether_or_not_its_successor_covers() {
    let tok = token();
    let (_, named) = World::base();
    let cells = [
        ("widened over kept words", &named.l1_n, N, iextent(E, 4, 7), iextent(N, 1, 5), true),
        ("moved off part of kept words", &named.l1_n, N, iextent(E, 7, 5), iextent(N, 1, 5), true),
        ("widened over new words", &named.cite_d, D, iextent(D, 4, 7), iextent(Z, 1, 3), false),
    ];
    for (what, original, home, from, to, covers) in cells {
        let (mut world, _) = World::base();
        let moved = world.typed(home, vec![from], vec![to], T_CITATION);
        world.claim(home, original, &moved);
        let (_, board, signer) = open(world);
        let p = publisher(&board, &tok, &signer);
        let e = enumerate(&p, &inputs()).unwrap();
        assert_eq!(keys_of(candidate_at(&e, original)), (false, covers, true), "{what}");
        let offered = links_of(&e, &e.offered());
        assert!(offered.contains(&moved) && !offered.contains(original), "{what}: the successor offered, not its original: {offered:?}");
    }
}

/// Checks that a selection reaching only the original's words offers it.
///
/// The selection holds the original's words, `E`'s 5..9, and not its
/// successor's, moved onto `E`'s 15..17: the successor touches nothing
/// selected and is no candidate, and the original is offered — its words
/// held by the base, a public successor would cover them, but its own is
/// private.
#[test]
fn a_selection_reaching_only_the_originals_words_offers_the_original() {
    let (mut world, named) = World::base();
    let moved = world.typed(N, vec![iextent(E, 15, 3)], vec![iextent(N, 1, 5)], T_CITATION);
    world.claim(N, &named.l1_n, &moved);
    let (_, _, _, _, p) = publisher_over(world);
    let e = enumerate(&p, &Inputs { selection: vec![ispan(E, 5, 5)], ..inputs() }).unwrap();
    assert!(!e.candidates.iter().any(|c| c.link.to_string() == moved), "the successor touches nothing selected");
    let l1_n = candidate_at(&e, &named.l1_n);
    assert_eq!((keys_of(l1_n), l1_n.offered()), ((false, true, false), true), "the original offered");
}

/// Checks that an original drops where its successor was dropped in turn.
///
/// A successor a covering copy has superseded — the retype accepted at
/// `E.1` — is still a candidate, dropped itself by the public arm, and so
/// drops its own original by the other: neither is offered.
#[test]
fn an_original_drops_where_its_successor_is_a_candidate_dropped_in_turn() {
    let (mut world, named) = World::base();
    let retyped = world.typed(N, vec![iextent(E, 5, 5)], vec![iextent(N, 1, 5)], T_MARK);
    world.claim(N, &named.l1_n, &retyped);
    let copy = world.typed(&format!("{E}.1"), vec![iextent(E, 5, 5)], vec![iextent(N, 1, 5)], T_MARK);
    world.claim(N, &retyped, &copy);
    let (_, _, _, _, p) = publisher_over(world);
    let e = enumerate(&p, &inputs()).unwrap();
    let successor = candidate_at(&e, &retyped);
    assert_eq!((keys_of(successor), successor.offered()), ((true, true, false), false), "the retype dropped by its covering copy");
    let original = candidate_at(&e, &named.l1_n);
    assert_eq!((keys_of(original), original.offered()), ((false, true, true), false), "the original dropped by its successor's candidacy");
}

/// Checks that a cut copy in a public set leaves its original offered.
///
/// An original on an earlier shot's words and on new words beside them, its
/// copy in the public set `S` cut at the earlier selection — over `E`'s
/// words the record names — is offered again at the shot that publishes the
/// rest (W4): the copy touches the selection and is a candidate, but a
/// public successor drops its original only where it covers. Its entry
/// holds the new words in the member-position form, and the board takes it
/// beside the cut copy: the member homes the copy re-made over the whole
/// ispan, and the original holds a second claim.
#[test]
fn a_cut_copy_in_a_public_set_is_a_candidate_and_leaves_its_original_offered() {
    let (mut world, _) = World::base();
    // D's words 24..27, new beside the record's 20..23, which `E`'s 16..19
    // published.
    world.text(D, 24, "more");
    world.docs.get_mut(D).unwrap().ispans.push(ispan(D, 24, 4));
    let original = world.typed(N, vec![iextent(D, 20, 8)], vec![iextent(N, 1, 2)], T_CITATION);
    let cut = world.typed(S, vec![iextent(E, 16, 4)], vec![iextent(N, 1, 2)], T_CITATION);
    world.claim(N, &original, &cut);
    let (dialer, _, _, _, p) = publisher_over(world);
    let rest = Inputs { selection: vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5), ispan(D, 24, 4)], ..inputs() };
    let e = enumerate(&p, &rest).unwrap();
    let in_s: Vec<String> = e.homes.iter().filter(|(h, _)| h.to_string() == S).flat_map(|(_, indices)| links_of(&e, indices)).collect();
    assert!(in_s.contains(&cut), "the cut copy a candidate in S: {in_s:?}");
    let c = candidate_at(&e, &original);
    assert_eq!((keys_of(c), c.offered()), ((true, false, true), true), "public and cut: offered, though its copy is a candidate");
    let pn = panel(&p, &rest, &e).unwrap();
    let Built::Request(mut request) = build(&p, &rest, &e, &pn, &switched(None)).unwrap() else { panic!("inert") };
    let entry = request.entries.iter().find(|en| e.candidates[en.candidate].link.to_string() == original).expect("the original's entry");
    assert_eq!(entry.from, End::Member(vec![(16, 4), (35, 4)]), "the record's words and the new words beside them, at the member's positions");
    let Sent::Acknowledged(ack) = send(&p, &rest, &mut request).unwrap() else { panic!("refused") };
    let w = dialer.world();
    let (member, whole_ispan) = (ack.member.to_string(), vec![iextent(E, 16, 4), iextent(E, 30, 4)]);
    assert!(w.links.iter().any(|l| l.home == member && l.from == whole_ispan && l.to == vec![iextent(N, 1, 2)]), "the copy re-made over the whole ispan, the new words on their fresh identity");
    let claims = w.links.iter().filter(|l| !l.retracted && l.ty[0].0 == T_SUPERSEDES && l.from[0].0 == original).count();
    assert_eq!(claims, 2, "the cut copy's claim and the re-made copy's");
}

/// Checks the walk through the records piece by piece.
///
/// The draft's 3..10, over records naming its 5..7 and its 9, is read in
/// five pieces, each record's words mapped onto its `to` at their offset
/// and the rest as stored. A span on a chain no named draft owns is walked
/// for a candidate the read-through reached and read as stored for one the
/// region read reached.
#[test]
fn the_walk_maps_each_piece_a_record_covers_and_reads_the_rest_as_stored() {
    let span = |doc: &str, first: u64, width: u64| StoredIspan { chain: format!("{doc}.0.1"), first, width };
    let record = |home: &str, n: u64, from: StoredIspan, to: StoredIspan| Record { link: a(&format!("{home}.0.2.{n}")), home: a(home), from, to, at: None };
    let records = [record(D, 90, span(D, 5, 3), span(E, 30, 3)), record(D, 91, span(D, 9, 1), span(E, 40, 1)), record(O, 90, span(O, 1, 4), span(E, 5, 4))];
    let inputs = inputs();
    let walk = RecordWalk::new(&inputs, &records);
    let read = |s: StoredIspan, via: Via| walk.pieces(&s, &via).into_iter().map(|p| (p.span, p.mapped)).collect::<Vec<_>>();
    assert_eq!(read(span(D, 3, 8), Via::Region), vec![(span(D, 3, 2), false), (span(E, 30, 3), true), (span(D, 8, 1), false), (span(E, 40, 1), true), (span(D, 10, 1), false)]);
    assert_eq!(read(span(D, 6, 1), Via::Region), vec![(span(E, 31, 1), true)], "a piece inside a record, at its offset");
    assert_eq!(read(span(O, 2, 4), Via::Region), vec![(span(O, 2, 4), false)], "another chain, reached by the region read: as stored");
    assert_eq!(read(span(O, 2, 4), Via::ReadThrough(vec![])), vec![(span(E, 6, 3), true), (span(O, 5, 1), false)], "reached by the read-through: walked");
}

/// Checks that an accepted link the read-through reaches stays dropped.
///
/// `l_rt`, on the draft's words an earlier shot published as `E`'s 16..19,
/// accepted with its copy at `E.1` over those words: the read-through
/// reaches it, key (iii) reads its ends through the record as `E`'s words,
/// the copy covers them, and it is offered at no later publication (§5.1).
#[test]
fn an_accepted_link_the_read_through_reaches_is_dropped_by_its_copy_over_the_published_words() {
    let (mut world, named) = World::base();
    let copy = world.typed(&format!("{E}.1"), vec![iextent(E, 16, 4)], vec![iextent(N, 1, 2)], T_CITATION);
    world.claim(N, &named.l_rt, &copy);
    let (_, _, _, _, p) = publisher_over(world);
    let e = enumerate(&p, &inputs()).unwrap();
    let l_rt = candidate_at(&e, &named.l_rt);
    assert_eq!(l_rt.via, Via::ReadThrough(vec![a(&named.record)]), "reached through its record");
    assert_eq!((keys_of(l_rt), l_rt.offered()), ((true, true, false), false), "its copy covers its ends read through the record");
    let pn = panel(&p, &inputs(), &e).unwrap();
    assert_eq!((pn.rows[1].home.to_string(), links_of(&e, &pn.rows[1].links)), (N.to_string(), vec![named.l1_n.clone()]), "the notes' row without it");
}

/// Checks that an end on words the base already holds is offered no more.
///
/// A note from `E`'s 5..9 to the draft's 21..22, accepted while 21..22 were
/// left out, so its copy at `E.1` holds them verbatim; the draft's 20..23
/// published as `E`'s 16..19 by `E.1` itself, the base. The region read
/// reaches the note, and its `to` reads through the record as `E`'s 17..18:
/// words its copy never covered, but which the base holds — the save fired
/// at the version that brought them in — so nothing is left to cover and
/// the note is offered no more (E4 2.1). An entry pushing it again over
/// `E`'s words is refused `superseded` by the board, which judges the
/// request against the same base, and nothing is committed.
#[test]
fn an_end_on_words_the_base_already_holds_is_offered_no_more_and_its_re_offer_is_refused() {
    let (mut world, _) = World::base();
    let note = world.typed(N, vec![iextent(E, 5, 5)], vec![iextent(D, 21, 2)], T_CITATION);
    let copy = world.typed(&format!("{E}.1"), vec![iextent(E, 5, 5)], vec![iextent(D, 21, 2)], T_CITATION);
    world.claim(N, &note, &copy);
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let first = enumerate(&p, &inputs()).unwrap();
    let c = candidate_at(&first, &note);
    assert_eq!(c.via, Via::Region);
    assert_eq!((keys_of(c), c.offered()), ((true, true, false), false), "its copy covers E's 5..9, and the base holds the 17..18 its `to` reads as");
    let (e, _, mut request) = built(&dialer, board, tok, signer, &switched(None));
    assert!(request.entries.iter().all(|en| en.old != Some(a(&note))), "no entry for it: {:?}", request.entries);
    let candidate = e.candidates.iter().position(|c| c.link.to_string() == note).expect("a candidate");
    let on_e = |first: u64, width: u64| End::Spans(vec![StoredIspan { chain: format!("{E}.0.1"), first, width }]);
    request.entries.push(Entry { home: EntryHome::Member, from: on_e(5, 5), to: on_e(17, 2), ty: End::Addrs(vec![T_CITATION.into()]), old: Some(a(&note)), candidate });
    let (index, position) = (request.entries.len() as u64 - 1, dialer.world().position);
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::Lineage { index, original: a(&note), cause: LineageCause::Superseded, race: None }), "the board's base holds the words too");
    assert_eq!(dialer.world().position, position, "nothing committed");
}

/// Checks that a far-end original is offered when its words are published.
///
/// A note from `E`'s 5..9 to the draft's 3..4, accepted while 3..4 were
/// left out, so its copy at `E.1` holds the draft's addresses verbatim
/// (§5.2's ⟨d⟩). The shot that publishes the draft's words reads 3..4 as
/// new words, which that copy never covers, so the note is offered, its
/// `to` spelled at the member's positions, and the board takes it. At the
/// next shot those words are the member's, the new copy covers them, and
/// the note is offered no more.
#[test]
fn a_far_end_original_is_offered_at_the_publication_that_publishes_its_words() {
    let (mut world, _) = World::base();
    let note = world.typed(N, vec![iextent(E, 5, 5)], vec![iextent(D, 3, 2)], T_CITATION);
    let copy = world.typed(&format!("{E}.1"), vec![iextent(E, 5, 5)], vec![iextent(D, 3, 2)], T_CITATION);
    world.claim(N, &note, &copy);
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let first = enumerate(&p, &inputs()).unwrap();
    let c = candidate_at(&first, &note);
    assert_eq!((keys_of(c), c.offered()), ((true, false, false), true), "its copy holds the draft's 3..4, which this shot publishes as new");
    let (e, _, mut request) = built(&dialer, board, tok, signer, &switched(None));
    let entry = request.entries.iter().find(|en| e.candidates[en.candidate].link.to_string() == note).expect("the note's entry");
    let on_e = End::Spans(vec![StoredIspan { chain: format!("{E}.0.1"), first: 5, width: 5 }]);
    assert_eq!((entry.from.clone(), entry.to.clone()), (on_e, End::Member(vec![(22, 2)])), "the far end on the new words, after the kept words' nineteen");
    let Sent::Acknowledged(ack) = send(&p, &inputs(), &mut request).unwrap() else { panic!("refused") };
    let e2 = format!("{E}.2");
    assert_eq!(ack.member.to_string(), e2);
    {
        let mut w = dialer.world();
        assert!(w.links.iter().any(|l| l.home == e2 && l.from == vec![iextent(E, 5, 5)] && l.to == vec![iextent(E, 22, 2)]), "the copy in the member, its far end on the fresh identity");
        let claims = w.links.iter().filter(|l| !l.retracted && l.ty[0].0 == T_SUPERSEDES && l.from[0].0 == note).count();
        assert_eq!(claims, 2, "the first copy's claim and the new copy's");
        // A word typed into the re-windowed draft, for the next shot.
        w.text(D, 30, "!");
        w.docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 29), ispan(D, 30, 1), ispan(O, 1, 5)];
    }
    let again = Inputs { base: Some((a(&e2), 34)), selection: vec![ispan(E, 1, 29), ispan(D, 30, 1), ispan(O, 1, 5)], ..inputs() };
    let e = enumerate(&p, &again).unwrap();
    let c = candidate_at(&e, &note);
    let keys: Vec<(bool, bool, bool)> = c.successors.iter().map(|s| (s.published_home, s.covers, s.candidate)).collect();
    assert_eq!((keys, c.offered()), (vec![(true, true, false), (true, true, false)], false), "the base `E.2` holds E's 22..23, the words the draft's 3..4 became: none is left to cover, and the new copy covers them besides");
}

/// Checks that the formatting line takes a retype in its original's place.
///
/// A bold of the draft's own set retyped to emphasis before the shot stands
/// on the line in its original's place, and the one request carries one
/// entry for those words, the retype's: the line has no switch, so an
/// original left on it would be published beside its retype unasked.
#[test]
fn the_formatting_line_takes_a_retyped_mark_in_place_of_its_original() {
    let (mut world, named) = World::base();
    let retyped = world.typed(D, vec![], vec![iextent(D, 2, 3)], T_EMPHASIS);
    world.claim(D, &named.mark_d, &retyped);
    let (dialer, board, signer) = open(world);
    let tok = token();
    let (e, pn, request) = built(&dialer, &board, &tok, &signer, &switched(None));
    assert_eq!(links_of(&e, &pn.formatting.marks), [named.heading_d.clone(), named.mark_d2.clone(), retyped.clone()], "the retype on the line, its original not");
    let on_the_words: Vec<String> = request.entries.iter().filter(|en| en.to == End::Member(vec![(21, 3)])).map(|en| e.candidates[en.candidate].link.to_string()).collect();
    assert_eq!(on_the_words, [retyped], "one entry for the retyped words: the retype's");
}

/// A `scan_busy` on the region read is reissued under a short backoff and
/// answered; past the bound the step halts `Busy`, nothing written. A
/// `history_busy` on a read is reissued at the same door under the same
/// bound — the panel's metadata read here — and halts `Busy` past it.
#[test]
fn a_busy_region_read_is_reissued_and_halts_past_the_bound() {
    let (world, _) = World::base();
    let (dialer, _, _, _, p) = publisher_over(world);
    dialer.world().busy = 2;
    let e = enumerate(&p, &inputs()).expect("reissued");
    assert_eq!(e.frames[7], ("find_links_v", 3), "two refusals and the answer");
    dialer.world().busy = SCAN_BUSY_REISSUES as usize + 1;
    assert_eq!(enumerate(&p, &inputs()).unwrap_err(), Fault::Busy);
    // `history_busy` at the same door: the panel's first metadata read
    // refused twice, then answered; past the bound, `Busy`.
    dialer.world().busy = 0;
    let e = enumerate(&p, &inputs()).expect("enumerated");
    dialer.world().history_busy = 2;
    dialer.clear();
    let pn = panel(&p, &inputs(), &e).expect("the panel, its busy read reissued");
    assert!(!pn.rows.is_empty());
    let metadata_frames = dialer.frames("doc_metadata");
    assert!(metadata_frames.len() >= 3 && metadata_frames[0]["docs"] == metadata_frames[1]["docs"] && metadata_frames[1]["docs"] == metadata_frames[2]["docs"], "the one read reissued twice: {metadata_frames:?}");
    dialer.world().history_busy = SCAN_BUSY_REISSUES as usize + 1;
    assert_eq!(panel(&p, &inputs(), &e).unwrap_err(), Fault::Busy, "past the bound, as scan_busy");
}

/// A held ispan the draft no longer arranges whole is the first
/// enumeration's fault, naming the ispan; the re-read reads it as a
/// difference instead.
#[test]
fn a_selection_ispan_not_arranged_whole_is_refused_at_the_first_enumeration() {
    let (mut world, _) = World::base();
    world.docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 19), ispan(D, 1, 4), ispan(O, 1, 5), ispan(D, 5, 6)];
    let (_, _, _, _, p) = publisher_over(world);
    assert_eq!(enumerate(&p, &inputs()).unwrap_err(), Fault::SelectionNotArranged { index: 1 });
}

// ── THE PANEL AND THE COUNT ──────────────────────────────────────────────

/// §5.2's rows in the design's order — the draft's own set, the notes, then
/// the public sets in address order with their read-with state — each with
/// its label, its links folded by type with their far documents, and the
/// line's counts: ⟨p⟩ a far end into a private document, ⟨d⟩ an end wholly
/// on left-out words, ⟨c⟩ an end past the cut, ⟨u⟩ the revision not offered;
/// the formatting line by its test — a one-sided mark, a heading with its
/// parameter span, never the two-ended citation — with the one mark past
/// the cut; the held removals: the spent one dropped, the re-made one paired
/// with the draft's mark of the same type, the plain one listed.
#[test]
fn the_panel_orders_the_rows_and_counts_each_line() {
    let (world, named) = World::base();
    let (_, _, _, _, p) = publisher_over(world);
    let inputs = inputs();
    let (e, panel) = enumeration_and_panel(&p, &inputs);
    let kinds: Vec<(String, RowKind)> = panel.rows.iter().map(|r| (r.home.to_string(), r.kind.clone())).collect();
    assert_eq!(kinds, [(D.to_string(), RowKind::Own), (N.to_string(), RowKind::Notes), (S.to_string(), RowKind::Public { read_with: true }), (S2.to_string(), RowKind::Public { read_with: false })]);
    let own = &panel.rows[0];
    assert_eq!(links_of(&e, &own.links), [named.cite_d.clone(), named.cut_d.clone(), named.left_d.clone()], "the marks leave the row for the line");
    assert_eq!(own.line, LineCounts { p: 1, d: 1, c: 1, t: 0, u: 0 });
    assert_eq!(own.label, b"the quick brown fox new wordsquote".to_vec(), "the draft's first line: its arranged text, no newline in it");
    assert_eq!(own.types, vec![TypeFold { ty: T_CITATION.into(), n: 3, far: vec![Z.into()] }]);
    let notes = &panel.rows[1];
    assert_eq!(links_of(&e, &notes.links), [named.l1_n.clone(), named.l_rt.clone()]);
    assert_eq!((notes.line, notes.read_through), (LineCounts { p: 2, d: 0, c: 0, t: 0, u: 1 }, 1), "the revision counted, the far ends private, one link read through on its record's words");
    assert_eq!(notes.label, b"notes here".to_vec());
    assert_eq!(panel.rows[2].label, b"set one".to_vec());
    assert_eq!(links_of(&e, &panel.formatting.marks), [named.mark_d.clone(), named.heading_d.clone(), named.mark_d2.clone()]);
    assert_eq!(panel.formatting.cut, 1, "the heading runs past the selection");
    let removals: Vec<(String, bool, bool, Option<String>)> = panel.formatting.removals.iter().map(|r| (r.mark.to_string(), r.on_selection, r.spent, r.remake.map(|i| e.candidates[i].link.to_string()))).collect();
    assert_eq!(removals, [(named.mpub.clone(), true, false, Some(named.mark_d2.clone())), (named.mpub2.clone(), true, true, None), (named.mpub3.clone(), true, false, None)]);
    assert_eq!(panel.formatting.job_list().len(), 2);
    assert_eq!(panel.read_with, BTreeMap::from([(a(S), true), (a(S2), false)]));
    let steps: Vec<&str> = panel.frames.iter().map(|(s, _)| *s).collect();
    assert_eq!(steps, ["removals", "homes", "far", "labels", "read_with", "edition_links"], "the formatting line's test sends no frame; the windows are the enumeration's");
    assert_eq!(panel.frames.last(), Some(&("edition_links", 1)), "one region read over the draft's new words, and no address homed in E's chain to read");
    assert_eq!(panel.edition_links, 0, "no link of E's on the draft's new words");
}

/// Checks that an end over words before a record reads both.
///
/// A note in `N` from the draft's 18..23, whose 20..23 the record names as
/// `E`'s 16..19 and whose 18..19 stay the draft's own, left out: its end
/// runs past the selection's cut, ⟨c⟩, and lies wholly on no left-out words,
/// so no ⟨d⟩; and its entry spells `E`'s 16..19 once, the words before the
/// record read and cut.
#[test]
fn an_end_over_words_before_a_record_runs_past_the_cut_and_spells_the_records_words_once() {
    let (mut world, named) = World::base();
    let ahead = world.typed(N, vec![iextent(D, 18, 6)], vec![iextent(N, 3, 2)], T_CITATION);
    let (dialer, board, signer) = open(world);
    let tok = token();
    let (e, pn, request) = built(&dialer, &board, &tok, &signer, &switched(None));
    let notes = &pn.rows[1];
    assert_eq!(links_of(&e, &notes.links), [named.l1_n.clone(), named.l_rt.clone(), ahead.clone()]);
    assert_eq!(notes.line, LineCounts { p: 3, d: 0, c: 1, t: 0, u: 1 }, "past the cut, never wholly on left-out words");
    let entry = request.entries.iter().find(|en| e.candidates[en.candidate].link.to_string() == ahead).expect("its entry");
    assert_eq!(entry.from, End::Spans(vec![StoredIspan { chain: format!("{E}.0.1"), first: 16, width: 4 }]), "the record's words once, the words before it cut");
}

/// Checks that a position the selection holds twice counts once.
///
/// The draft arranges its own words in two ispans that share positions, the
/// selection holding both. The formatting line's cut and the row's ⟨c⟩ read
/// an end as cut exactly where the two ispans leave a position of it unheld,
/// and the request cuts the end there.
#[test]
fn a_selection_holding_a_position_twice_reads_an_end_past_it_as_cut() {
    let tok = token();
    let confirmed = Confirmed { answers: BTreeMap::from([(part(3, 0), OriginAnswer::KeepPrivate)]), ..switched(None) };
    // The two ispans, the line's cut and the own row's ⟨c⟩ over them, then
    // the heading's `to` and the cited end's `from` as the request spells
    // them.
    let cells = [
        ("the same ispan twice", ispan(D, 1, 10), ispan(D, 1, 10), 1, 1, vec![(20, 10)], vec![(28, 2)]),
        ("overlapping ispans short of the heading's end", ispan(D, 1, 6), ispan(D, 3, 8), 1, 1, vec![(20, 6), (30, 4)], vec![(32, 2)]),
        ("overlapping ispans reaching the heading's end", ispan(D, 1, 8), ispan(D, 3, 10), 0, 0, vec![(20, 8), (34, 4)], vec![(34, 4)]),
    ];
    for (what, first, second, cut, c, heading, cited) in cells {
        let (mut world, named) = World::base();
        world.text(D, 11, "xy");
        world.docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 19), first.clone(), second.clone(), ispan(O, 1, 5)];
        let (_, board, signer) = open(world);
        let p = publisher(&board, &tok, &signer);
        let held = Inputs { selection: vec![ispan(E, 1, 19), first, second, ispan(O, 1, 5)], ..inputs() };
        let e = enumerate(&p, &held).unwrap();
        let pn = panel(&p, &held, &e).unwrap();
        assert_eq!((pn.formatting.cut, pn.rows[0].line.c), (cut, c), "{what}: the line's cut and the own row's ⟨c⟩");
        let Built::Request(request) = build(&p, &held, &e, &pn, &confirmed).unwrap() else { panic!("{what}: inert") };
        let entry = |link: &str| request.entries.iter().find(|en| e.candidates[en.candidate].link.to_string() == link).unwrap_or_else(|| panic!("{what}: no entry for {link}"));
        assert_eq!(entry(&named.heading_d).to, End::Member(heading), "{what}: the heading as the request cuts it");
        assert_eq!(entry(&named.cut_d).from, End::Member(cited), "{what}: the cited end as the request cuts it");
    }
}

/// Checks that the formatting line reads its marks through the records.
///
/// Two marks of the draft's own set on its 20..23, which an earlier shot
/// published as `E`'s 16..19, both reached by the read-through: a bold over
/// 20..25 ispans past the selection's cut once 20..23 read as `E`'s words,
/// and a heading over 20..23 re-makes the published heading over `E`'s
/// 15..19, whose held removal the line lists.
#[test]
fn the_formatting_line_reads_its_marks_through_the_records() {
    let (mut world, named) = World::base();
    let bold = world.typed(D, vec![], vec![iextent(D, 20, 6)], T_STRONG);
    let heading = world.typed(D, vec![], vec![iextent(D, 20, 4)], T_HEADING);
    let (_, _, _, _, p) = publisher_over(world);
    let e = enumerate(&p, &inputs()).unwrap();
    let pn = panel(&p, &inputs(), &e).unwrap();
    assert_eq!(links_of(&e, &pn.formatting.marks), [named.mark_d.clone(), named.heading_d.clone(), named.mark_d2.clone(), bold, heading.clone()], "both on the line");
    assert_eq!(pn.formatting.cut, 2, "the heading over the draft's own words and the bold run past the cut");
    let remade: Vec<(String, Option<String>)> = pn.formatting.removals.iter().map(|r| (r.mark.to_string(), r.remake.map(|i| e.candidates[i].link.to_string()))).collect();
    assert_eq!(remade, [(named.mpub.clone(), Some(named.mark_d2.clone())), (named.mpub2.clone(), None), (named.mpub3.clone(), Some(heading))], "the published heading re-made on E's words");
}

/// THE COUNT (PUB-3.8): ⟨l⟩ the switched-on sets' entries plus the read-with
/// entries, ⟨n⟩ the line's marks that re-make nothing, ⟨r⟩ the take-offs no
/// re-make covers, ⟨e⟩ the re-makes — in neither ⟨n⟩ nor ⟨r⟩ — the claim
/// clause where the caller asks the claim, at either form (skep #692); a
/// destination `E` is already read with needs no read-with, one it is not
/// does.
#[test]
fn the_count_follows_the_switches_and_the_destinations() {
    let (world, _) = World::base();
    let (_, _, _, _, p) = publisher_over(world);
    let inputs = inputs();
    let (_, panel) = enumeration_and_panel(&p, &inputs);
    let off = count(&panel, &Switches::default(), &inputs);
    assert_eq!(off, Count { l: 0, n: 2, r: 1, e: 1, claim: false, read_with: Vec::new(), supersede: Vec::new() });
    let on = count(&panel, &switched(None).switches, &inputs);
    assert_eq!((on.l, on.n, on.r, on.e, on.read_with.len()), (5, 2, 1, 1, 0));
    let into_s2 = count(&panel, &switched(Some(S2)).switches, &inputs);
    assert_eq!((into_s2.l, into_s2.read_with), (6, vec![a(S2)]), "the read-with E needs is counted");
    let into_s = count(&panel, &switched(Some(S)).switches, &inputs);
    assert_eq!((into_s.l, into_s.read_with), (5, Vec::new()), "E is read with S already");
    let minting = Inputs { mint: Some(a(ACCOUNT)), claim: true, ..inputs.clone() };
    assert!(count(&panel, &Switches::default(), &minting).claim);
    let claim_alone = Inputs { claim: true, ..inputs };
    assert!(count(&panel, &Switches::default(), &claim_alone).claim, "the claim rides at the document form too; whether the edition holds a member is the board's to refuse");
}

/// THE CLAIM AT THE DOCUMENT FORM (skep #692): asked at the document form,
/// `claim: true` rides the frame beside `doc` with no `mint`; the claim row
/// leads the trunk's own group in the signed body — homed by ADDRESS,
/// `from` the edition's unit span, `to` the draft, behind the member's
/// group and ahead of every other row of the trunk's — the price adds the
/// claim's bytes; and the builder asks nothing of the edition's members:
/// the board refuses `claim_refused` where one stands, which the send maps
/// to its arm naming the edition, and a board whose `E` holds no member
/// lands the claim homed in `E`, `to` `D`.
#[test]
fn the_document_form_sends_the_claim_homed_in_the_trunk_and_maps_its_refusal() {
    let (world, _) = World::base();
    let (dialer, _, tok, _, p) = publisher_over(world);
    let asked = Inputs { claim: true, ..inputs() };
    let (e, panel) = enumeration_and_panel(&p, &asked);
    let Built::Request(mut request) = build(&p, &asked, &e, &panel, &switched(None)).unwrap() else { panic!() };
    let frame = request.frame(None).expect("the words looked through");
    assert_eq!((frame["doc"].as_str(), frame["claim"].as_bool(), frame.get("mint"), frame.get("account")), (Some(E), Some(true), None, None));
    assert!(request.count.claim);
    let rows = request.rows();
    let borrowed: Vec<_> = rows.iter().map(OwnedRow::borrow).collect();
    let trunk = a(E);
    let first_in_e = borrowed.iter().position(|r| r.home == DepositHome::Address(&trunk)).expect("the trunk's group");
    assert!(borrowed[..first_in_e].iter().all(|r| r.home == DepositHome::Member), "the member's group ahead of the trunk's: {first_in_e}");
    let (edition_ty, edition, draft) = (unit_span(&a(T_EDITION)), unit_span(&trunk), unit_span(&a(D)));
    let claim_row = &borrowed[first_in_e];
    assert_eq!(claim_row.kind, DepositKind::EditionClaim, "the claim first in the trunk's group");
    assert_eq!(claim_row.ty, DepositSlot::Stored(vec![SlotElement::Span(&edition_ty)]));
    assert_eq!(claim_row.from, DepositSlot::Stored(vec![SlotElement::Span(&edition)]), "from the edition's unit span, never the tag");
    assert_eq!(claim_row.to, DepositSlot::Stored(vec![SlotElement::Span(&draft)]));
    assert!(borrowed[first_in_e + 1..].iter().all(|r| r.kind != DepositKind::EditionClaim), "one claim row");
    let mut plain = request.clone();
    plain.claim = false;
    assert_eq!((request.price_frame()["claim"].as_bool(), plain.price_frame().get("claim")), (Some(true), None), "the claim rides the frame the board prices, at the document form");
    assert!(request.body().as_bytes().len() > plain.body().as_bytes().len(), "the row is in the signed body");
    // The board: `E` holds `E.1`, so the claim is refused naming `E`.
    dialer.clear();
    assert_eq!(send(&p, &asked, &mut request).unwrap(), Sent::Refused(Refusal::ClaimRefused { edition: Some(a(E)) }));
    assert_eq!(dialer.frames("publish").len(), 1, "sent once, refused, no re-ask");
    // An edition holding no member yet takes it: the birth shape into `E`
    // with the claim, the claim homed in `E`, `to` `D`.
    let (mut world, _) = World::base();
    world.trunk_head.remove(E);
    world.docs.remove(&format!("{E}.1"));
    let (dialer2, board2, signer2) = open(world);
    let p2 = publisher(&board2, tok, &signer2);
    let birth = Inputs { claim: true, base: None, ..inputs() };
    let e2 = enumerate(&p2, &birth).unwrap();
    let panel2 = super::panel::panel(&p2, &birth, &e2).unwrap();
    let Built::Request(mut request2) = build(&p2, &birth, &e2, &panel2, &switched(None)).unwrap() else { panic!() };
    let Sent::Acknowledged(ack) = send(&p2, &birth, &mut request2).unwrap() else { panic!() };
    assert_eq!((ack.member.to_string(), ack.claim), (format!("{E}.1"), true), "the acknowledgment echoes the request's claim");
    assert!(dialer2.world().links.iter().any(|l| l.home == E && l.ty[0].0 == T_EDITION && l.to[0].0 == D), "the claim homed in the edition named, to the draft");
}

// ── THE DAUGHTERS (the merge bridge lane) ────────────────────────────────

/// Two daughters of `E`'s chain, `E.1.1` and `E.1.2`, each a published
/// member in the fixture.
fn with_daughters(world: &mut World) -> (String, String) {
    let (e11, e12) = (format!("{E}.1.1"), format!("{E}.1.2"));
    world.doc(&e11, true, ACCOUNT, vec![ispan(E, 1, 7)]);
    world.doc(&e12, true, ACCOUNT, vec![ispan(E, 1, 3)]);
    (e11, e12)
}

/// A supersession claim's group as the daemon's verifier spells it from its
/// plan (`skep-core`'s `deposit_rows`): the trunk by address, the kind, the
/// supersedes class's unit span, `from` the daughter's unit span, `to` the
/// tag `member`.
fn claim_group<'a>(trunk: &'a Address, sup_ty: &'a Span, daughter: &'a Span) -> DepositRow<'a> {
    DepositRow { home: DepositHome::Address(trunk), kind: DepositKind::Supersede, ty: DepositSlot::Stored(vec![SlotElement::Span(sup_ty)]), from: DepositSlot::Stored(vec![SlotElement::Span(daughter)]), to: DepositSlot::Stored(vec![SlotElement::Member]) }
}

/// THE DAUGHTERS RIDE THE FRAME AND SIGN AS THE BOARD COMPOSES THEM: one
/// daughter and two — the frame's `supersede` the list as named, the
/// request's list and the count's clause the same, and the body
/// BYTE-CHECKED against the one builder over the request's other rows and
/// one group per daughter spelled as the daemon's verifier spells it, last
/// in the trunk's group in declared order; the send acknowledged with the
/// daughters that rode, the commit holding one claim per daughter in the
/// trunk, `old` the daughter and `new` the member. A request naming none is
/// today's frame and body: no `supersede` member, no group.
#[test]
fn the_daughters_ride_the_frame_and_sign_as_the_board_composes_them() {
    for n in [1usize, 2] {
        let (mut world, _) = World::base();
        let (e11, e12) = with_daughters(&mut world);
        let daughters: Vec<Address> = [a(&e11), a(&e12)][..n].to_vec();
        let (dialer, _, _, _, p) = publisher_over(world);
        let asked = Inputs { supersede: daughters.clone(), ..inputs() };
        let (e, panel) = enumeration_and_panel(&p, &asked);
        let Built::Request(mut request) = build(&p, &asked, &e, &panel, &switched(None)).unwrap() else { panic!("{n}") };
        let named: Vec<String> = daughters.iter().map(ToString::to_string).collect();
        assert_eq!(request.frame(None).expect("the words looked through")["supersede"], json!(named), "{n}: the frame's list as named");
        assert_eq!((&request.supersede, &request.count.supersede), (&daughters, &daughters), "{n}: the request's list and the count's clause");
        // The body: the member's rows, one group per daughter — the trunk's
        // group, which holds nothing else here — then every later home's.
        let trunk = a(E);
        let sup_ty = unit_span(&a(T_SUPERSEDES));
        let units: Vec<Span> = daughters.iter().map(unit_span).collect();
        let rows = request.rows();
        let borrowed: Vec<DepositRow<'_>> = rows.iter().map(OwnedRow::borrow).collect();
        let members: Vec<DepositRow<'_>> = borrowed.iter().filter(|r| r.home == DepositHome::Member).cloned().collect();
        let after: Vec<DepositRow<'_>> = borrowed.iter().filter(|r| matches!(&r.home, DepositHome::Address(h) if **h > trunk)).cloned().collect();
        assert_eq!(members.len() + after.len() + n, borrowed.len(), "{n}: the trunk's group is the claims' alone");
        let expected: Vec<DepositRow<'_>> = members.into_iter().chain(units.iter().map(|u| claim_group(&trunk, &sup_ty, u))).chain(after).collect();
        assert_eq!(request.body().as_bytes(), entry_body_publication(request.shot_body(), &expected).as_bytes(), "{n}: the body the board composes, byte for byte");
        // The send: acknowledged with the daughters that rode, one claim per
        // daughter deposited in the trunk.
        dialer.clear();
        let Sent::Acknowledged(ack) = send(&p, &asked, &mut request).unwrap() else { panic!("{n}") };
        assert_eq!((ack.member.to_string(), ack.supersede.clone()), (format!("{E}.2"), daughters.clone()));
        let w = dialer.world();
        let claims: Vec<(String, String)> = w.links.iter().filter(|l| l.home == E && l.ty[0].0 == T_SUPERSEDES).map(|l| (l.from[0].0.clone(), l.to[0].0.clone())).collect();
        assert_eq!(claims, named.iter().map(|d| (d.clone(), format!("{E}.2"))).collect::<Vec<_>>(), "{n}: one claim per daughter, old the daughter and new the member");
    }
    // No daughter: today's frame and body.
    let (world, _) = World::base();
    let (dialer, board, signer) = open(world);
    let tok = token();
    let (_, _, request) = built(&dialer, &board, &tok, &signer, &switched(None));
    assert!(request.frame(None).expect("the words looked through").get("supersede").is_none(), "no member where none is named");
    assert!(request.rows().iter().all(|r| r.borrow().kind != DepositKind::Supersede), "no group");
    assert!(request.count.supersede.is_empty() && request.supersede.is_empty());
}

/// THE SKIP, read before signing as the board's plan decides it (wire.md
/// §The publish shot and head-float, the deposits): a daughter an ACTIVE
/// claim of the person's own already names — homed in a draft of theirs,
/// its `new` a side version — is dropped from the request's list and its
/// signed groups together, so the frame and the body agree with the board's
/// composition; another account's claim and a retracted one drop nothing;
/// the count carries the daughters as asked and the acknowledgment those
/// that rode, the board depositing no claim for the one skipped; one
/// `in_claims` per daughter at the build. And THE ONE RE-SIGN: an own claim
/// landed between the build and the send is re-read at
/// `attestation_invalid:signature`, the daughter dropped and the request
/// re-signed once under a fresh id.
#[test]
fn an_own_claim_already_naming_a_daughter_drops_its_group_and_its_entry_together() {
    let (mut world, _) = World::base();
    let (e11, e12) = with_daughters(&mut world);
    let e13 = format!("{E}.1.3");
    world.doc(&e13, true, ACCOUNT, vec![ispan(E, 1, 5)]);
    world.claim(N, &e11, &format!("{E}.1.1.1"));
    world.claim(OTHER, &e12, &format!("{E}.2"));
    let retracted = world.claim(S, &e13, &format!("{E}.2"));
    world.retract(S, &retracted);
    let (dialer, _, tok, _, p) = publisher_over(world);
    let asked = Inputs { supersede: vec![a(&e11), a(&e12), a(&e13)], ..inputs() };
    let (e, panel) = enumeration_and_panel(&p, &asked);
    dialer.clear();
    let Built::Request(mut request) = build(&p, &asked, &e, &panel, &switched(None)).unwrap() else { panic!() };
    let reads: Vec<String> = dialer.frames("in_claims").iter().filter_map(|f| f["y"].as_str().map(str::to_string)).filter(|y| [&e11, &e12, &e13].contains(&y)).collect();
    assert_eq!(reads, vec![e11.clone(), e12.clone(), e13.clone()], "one in_claims per daughter, in order");
    assert_eq!(request.supersede, vec![a(&e12), a(&e13)], "the own-claimed daughter dropped; another's claim and a retracted one drop nothing");
    assert_eq!(request.frame(None).expect("the words looked through")["supersede"], json!([e12, e13]), "the frame's list agrees");
    assert_eq!(request.rows().iter().filter(|r| r.borrow().kind == DepositKind::Supersede).count(), 2, "and the groups");
    assert_eq!(request.count.supersede, asked.supersede, "the count's clause carries the daughters as asked");
    dialer.clear();
    let Sent::Acknowledged(ack) = send(&p, &asked, &mut request).unwrap() else { panic!() };
    assert_eq!(ack.supersede, vec![a(&e12), a(&e13)], "what rode");
    assert_eq!(dialer.frames("publish").len(), 1, "signed once: the body named no skipped daughter");
    let froms: Vec<String> = dialer.world().links.iter().filter(|l| l.home == E && l.ty[0].0 == T_SUPERSEDES).map(|l| l.from[0].0.clone()).collect();
    assert_eq!(froms, vec![e12.clone(), e13.clone()], "no claim for the skipped daughter");
    // THE RE-SIGN: an own claim lands after the build and before the send.
    let (mut world, _) = World::base();
    let (e11, e12) = with_daughters(&mut world);
    let (dialer, board, signer) = open(world);
    let p = publisher(&board, tok, &signer);
    let asked = Inputs { supersede: vec![a(&e11), a(&e12)], ..inputs() };
    let e = enumerate(&p, &asked).unwrap();
    let panel = super::panel::panel(&p, &asked, &e).unwrap();
    let Built::Request(mut request) = build(&p, &asked, &e, &panel, &switched(None)).unwrap() else { panic!() };
    let first_id = request.id.clone();
    dialer.world().claim(D, &e11, &format!("{E}.1.1.1"));
    dialer.world().refuse_next = Some(json!({"resp": "rejected", "code": "credential_refused", "detail": "attestation_invalid:signature", "disposition": "permanent", "op": "publish"}));
    dialer.clear();
    let Sent::Acknowledged(ack) = send(&p, &asked, &mut request).unwrap() else { panic!() };
    assert_eq!((request.supersede.clone(), ack.supersede.clone()), (vec![a(&e12)], vec![a(&e12)]), "the daughter claimed meanwhile dropped");
    assert_ne!(request.id, first_id, "a fresh id");
    let frames = dialer.frames("publish");
    assert_eq!(frames.len(), 2, "re-signed once");
    assert_eq!((frames[0]["supersede"].clone(), frames[1]["supersede"].clone()), (json!([e11, e12]), json!([e12])));
}

/// A LIST OF AN ANSWER THAT DOES NOT READ IS THE COMPOSITION'S FAULT, NEVER A
/// SHORTER ONE (SP-14). One claim that does not read at a daughter — the own
/// claim that names it, which read as none would claim it again for good, or
/// another beside it — ends the build at that read, and no list ends it the
/// same; a discovery one address of which is none ends the enumeration, and a
/// first publication's lost answer is not said to stand nowhere over the
/// claims of its edition unread; and a length that does not read ends the
/// enumeration, never a draft of nothing. Nothing is sent past any.
#[test]
fn a_list_of_an_answer_that_does_not_read_is_a_fault_and_nothing_is_sent_past_it() {
    let (mut world, _) = World::base();
    let (e11, e12) = with_daughters(&mut world);
    world.claim(N, &e11, &format!("{E}.1.1.1"));
    let (dialer, _, _, _, p) = publisher_over(world);
    let asked = Inputs { supersede: vec![a(&e11), a(&e12)], ..inputs() };
    let (e, panel) = enumeration_and_panel(&p, &asked);
    let own = json!({"active": true, "claim": format!("{N}.0.2.9"), "home": N, "new": format!("{E}.1.1.1"), "old": e11});
    let without = |member: &str| {
        let mut claim = own.clone();
        claim.as_object_mut().unwrap().remove(member);
        claim
    };
    let unread = |fault: Fault, op: &str| assert!(matches!(&fault, Fault::Shape { op: of, .. } if of == op), "{op}: {fault:?}");
    for claims in [json!([without("home")]), json!([own, without("claim")]), json!([7, own]), json!(null), json!("none")] {
        dialer.world().damaged = vec![("in_claims", "/claims", claims.clone())];
        dialer.clear();
        unread(build(&p, &asked, &e, &panel, &switched(None)).expect_err("claims that do not read"), "in_claims");
        assert_eq!(dialer.frames("in_claims").len(), 1, "{claims}: ended at the first daughter's read");
    }
    dialer.world().damaged = vec![("find_links_v", "/addrs", json!([format!("{N}.0.2.1"), "1.0.x"]))];
    unread(enumerate(&p, &asked).expect_err("a discovery that does not read"), "find_links_v");
    for set in [Value::Null, json!("1.1"), json!([{"start": "1.1", "width": "0.x"}])] {
        dialer.world().damaged = vec![("retrieve_doc_v_span_set", "/set", set.clone())];
        unread(Door::new(p.board, p.token).extent(D).expect_err("a length that does not read"), "retrieve_doc_v_span_set");
        unread(enumerate(&p, &asked).expect_err("never a draft of nothing"), "retrieve_doc_v_span_set");
    }
    dialer.world().damaged = Vec::new();
    assert!(matches!(build(&p, &asked, &e, &panel, &switched(None)), Ok(Built::Request(request)) if request.supersede == [a(&e12)]), "the same reads, whole: the claimed daughter dropped");
    let door = Door::new(p.board, p.token);
    assert_eq!(door.claims(&e11, &frames::in_claims(&e11)).expect("whole").len(), 1);
    assert!(dialer.frames("publish").is_empty(), "nothing sent");
}

/// `supersede_refused` REACHES THE CALLER TYPED, never as this library's
/// fault and nothing re-sent: `head_moved` with entry 0 and the trunk's head
/// `site.addr` names — the board's own judgement too, a shot off a base the
/// trunk moved past refused whole with no claim deposited and nothing
/// committed — `not_member`, `base` and `duplicate` with their entry, and a
/// detail this client does not know the board's refusal verbatim.
#[test]
fn each_supersede_refusal_is_typed_and_head_moved_carries_the_head() {
    let (mut world, _) = World::base();
    let (e11, _) = with_daughters(&mut world);
    let (dialer, _, _, _, p) = publisher_over(world);
    let asked = Inputs { supersede: vec![a(&e11)], ..inputs() };
    let (e, panel) = enumeration_and_panel(&p, &asked);
    let Built::Request(mut request) = build(&p, &asked, &e, &panel, &switched(None)).unwrap() else { panic!() };
    let refuse = |detail: &str, site: Value| {
        dialer.world().refuse_next = Some(json!({"resp": "rejected", "code": "supersede_refused", "detail": detail, "disposition": "permanent", "op": "publish", "site": site}));
        dialer.clear();
    };
    let e2 = a(&format!("{E}.2"));
    refuse("head_moved", json!({"index": 0, "addr": e2.to_string()}));
    assert_eq!(send(&p, &asked, &mut request).unwrap(), Sent::Refused(Refusal::SupersedeRefused { index: 0, cause: SupersedeCause::HeadMoved { head: Some(e2.clone()) } }));
    assert_eq!(dialer.frames("publish").len(), 1, "nothing re-sent");
    for (detail, cause) in [("not_member", SupersedeCause::NotMember), ("base", SupersedeCause::Base), ("duplicate", SupersedeCause::Duplicate)] {
        refuse(detail, json!({"index": 1}));
        assert_eq!(send(&p, &asked, &mut request).unwrap(), Sent::Refused(Refusal::SupersedeRefused { index: 1, cause }), "{detail}");
    }
    refuse("later_cause", json!({"index": 0}));
    assert!(matches!(send(&p, &asked, &mut request).unwrap(), Sent::Refused(Refusal::Other(Halt::Refused(r))) if r.code == "supersede_refused"), "an unknown detail verbatim");
    // The board's own judgement: a sibling's shot moves the head to `E.2`
    // after the build, and the shot off `E.1` is refused whole.
    {
        let mut w = dialer.world();
        w.doc(&e2.to_string(), true, ACCOUNT, vec![ispan(E, 1, 19)]);
        w.trunk_head.insert(E.to_string(), e2.to_string());
    }
    let position = dialer.world().position;
    dialer.clear();
    assert_eq!(send(&p, &asked, &mut request).unwrap(), Sent::Refused(Refusal::SupersedeRefused { index: 0, cause: SupersedeCause::HeadMoved { head: Some(e2.clone()) } }));
    let w = dialer.world();
    assert_eq!(w.position, position, "nothing committed");
    assert!(!w.links.iter().any(|l| l.ty[0].0 == T_SUPERSEDES && l.from[0].0 == e11), "no claim at the daughter");
}

// ── THE PRICE ────────────────────────────────────────────────────────────

/// THE TWO CAPS THE SHAPE IS JUDGED BY ARE THE DAEMON's: the wire-list cap
/// and the request-body cap equal `skep-links`' own — a figure that moves
/// there is a red cell here, not a drift. They are the two a frame must be
/// inside to parse, so the board cannot be asked about a frame past
/// either. The re-insert's two budgets, the reads' and the bytes' are no
/// constant of this library: each is read off the board's answer.
#[test]
fn the_shapes_two_caps_are_the_daemons() {
    assert_eq!(MAX_WIRE_LIST, skep_links::MAX_SLOT_SPANS, "the codec reuses the slot cap for its lists");
    assert_eq!(price::REQUEST_BODY_BYTES as u64, skep_links::REQUEST_BODY_BYTES);
}

/// THE PRICE IS THE BOARD's ANSWER, ASKED IN ONE FRAME. The build sends one
/// `publish_cost` — the publication's own members under that name, no `id`
/// and no `attest` — and the request's price is that answer: the reads the
/// five terms the board counted, summed as the board sums them, the bytes
/// its staged bytes, the units its count of the re-insert, each held to the
/// budget the board answered with it, whatever number that is — and the
/// request's own distinct draft positions, counted here, held to the
/// positions budget the board answered. The request's lists and body are
/// beside them, judged here.
#[test]
fn the_build_asks_the_board_its_price_once_and_takes_the_answers_figures() {
    let (mut world, _) = World::base();
    // Figures no sum of this library's could reach, and budgets that are
    // no constant of it.
    world.cost = Some(json!({"homes": 7, "entries": 3, "rewindow": 1_234, "fence": 5, "by_reference": 6, "staged_bytes": 4_242, "units": 77, "read_budget": 2_000, "entry_budget": 21, "byte_budget": 5_000, "unit_budget": 100, "position_budget": 10}));
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, _, request) = built(&dialer, board, tok, signer, &switched(None));
    let asked = dialer.frames("publish_cost");
    assert_eq!(asked.len(), 1, "one price read a build: {:?}", dialer.ops());
    let mut sent = request.frame(None).expect("the words looked through");
    sent["op"] = json!("publish_cost");
    sent.as_object_mut().unwrap().remove("id");
    assert_eq!(asked[0], sent, "the publication's own members, under the read's name, with no id");
    assert!(asked[0].get("attest").is_none() && asked[0].get("id").is_none());
    assert_eq!((request.price.reads, request.price.bytes), (7 * 3 + 1_234 + 5 + 6, 4_242), "the board's figures, the reads summed as the board sums them: its homes' entries, the re-window's steps, the fence's stabs and the ispans placed by reference");
    assert_eq!(request.price.units, 77, "the units are the board's count, taken as answered");
    assert_eq!(request.price.entry_reads, 7 * 3, "the entries' reads over the homes, multiplied as the board multiplies them");
    assert_eq!(request.price.budgets, Some(Budgets { reads: 2_000, entries: 21, bytes: 5_000, units: 100, positions: 10 }), "the five budgets, kept as the board answered them");
    assert!(request.price.admits(), "inside every budget as answered — its ten positions at a positions budget of ten, its twenty-one entry reads at an entries' budget of twenty-one: {:?}", request.price);
    assert_eq!(request.price.lists[0], request.ispans.len(), "the shape beside them");
    assert!(request.price.body > 0 && request.price.values == 10, "{:?}", request.price);
    // Past the budgets the board answers, by the answer's own numbers: the
    // same request, the same figures, five other budgets.
    dialer.world().cost = Some(json!({"homes": 7, "entries": 3, "rewindow": 1_234, "fence": 5, "by_reference": 6, "staged_bytes": 4_242, "units": 77, "read_budget": 1_000, "entry_budget": 16, "byte_budget": 4_000, "unit_budget": 70, "position_budget": 9}));
    let over = price(&p, &request).unwrap();
    assert_eq!(over.over, vec![(Term::Values, 1), (Term::Units, 7), (Term::Reads, 266), (Term::Entries, 5), (Term::Bytes, 242)], "{over:?}");
    assert_eq!(over.budgets.map(|budgets| budgets.entries), Some(16), "and the budget it was judged against beside it");
    assert_eq!(dialer.frames("publish_cost").len(), 2, "a price is one read");
    // The ispans placed by reference alone take a request past the reads'
    // budget: the figure is in the sum the budget is held against.
    dialer.world().cost = Some(json!({"homes": 7, "entries": 3, "rewindow": 1_234, "fence": 5, "by_reference": 6, "staged_bytes": 4_242, "units": 77, "read_budget": 1_260, "entry_budget": 21, "byte_budget": 5_000, "unit_budget": 100, "position_budget": 10}));
    assert_eq!(price(&p, &request).unwrap().over, vec![(Term::Reads, 6)], "inside the budget without the ispans placed by reference, six past it with them");
    assert_eq!(dialer.frames("publish_cost").len(), 3, "each price one read");
}

/// THE RE-INSERT's TWO BUDGETS ARE THE BOARD's, AND NO NUMBER OF THIS
/// LIBRARY's. A request whose ispans name 131,073 distinct draft positions —
/// one more than the positions budget once was — is no shape this library
/// refuses: it asks the board, in one frame, and admits the request where
/// the board's answer does, the positions inside the positions budget the
/// board states and the board's count of them, a few units, inside its
/// units budget. Whatever the positions, the shape's own verdict has no
/// term for them; and a board answering a smaller positions budget, or
/// more units than its units budget, refuses the same request by its own
/// numbers.
#[test]
fn the_reinsert_is_held_to_the_budgets_the_board_answers_and_to_no_number_of_this_librarys() {
    let positions = (1u64 << 17) + 1;
    let (world, _) = World::base();
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, _, request) = built(&dialer, board, tok, signer, &switched(None));
    let mut wide = request.clone();
    wide.ispans = vec![ispan(D, 1, positions)];
    wide.pieces = vec![Piece::Values(vec![vec![b'x']])];
    assert_eq!(wide.shape().values, positions, "premise: the request's distinct draft positions");
    assert!(wide.shape().over().is_empty(), "no term of the shape's own");
    assert!(price::Shape { values: u64::MAX, ..wide.shape() }.over().is_empty(), "whatever the positions");
    let asked = |cost: Value| {
        dialer.world().cost = Some(cost);
        dialer.clear();
        let priced = price(&p, &wide).unwrap();
        assert_eq!(dialer.frames("publish_cost").len(), 1, "the board is asked, in one frame: {:?}", dialer.ops());
        priced
    };
    let answering = |units: u64, unit_budget: u64, position_budget: u64| {
        json!({"homes": 1, "entries": 0, "rewindow": 97, "fence": 1, "by_reference": 0, "staged_bytes": 132_000, "units": units, "read_budget": 708_608, "entry_budget": 65_536, "byte_budget": 67_108_864, "unit_budget": unit_budget, "position_budget": position_budget})
    };
    // The budgets a board of this build answers: admitted.
    let admitted = asked(World::admitted());
    assert!(admitted.admits(), "{admitted:?}");
    assert_eq!((admitted.values, admitted.units), (positions, 1));
    // The same request at other budgets: each term moves with the answer.
    assert_eq!(asked(answering(3, 131_072, positions)).over, vec![], "at the positions budget answered");
    assert_eq!(asked(answering(3, 131_072, positions - 1)).over, vec![(Term::Values, 1)], "one past the positions budget answered");
    assert_eq!(asked(answering(131_073, 131_072, 1 << 20)).over, vec![(Term::Units, 1)], "one unit past the units budget answered");
    assert_eq!(asked(answering(5, 4, 100)).over, vec![(Term::Values, positions - 100), (Term::Units, 1)], "both, by the answer's own numbers");
}

/// A REQUEST WITH DAUGHTERS IS PRICED WITH THEM. The frame the board prices
/// names every daughter the publication's own frame names, so the board
/// counts each as an entry read over the homes and a claim staged; the
/// request's price is the board's answer for that frame.
#[test]
fn a_request_naming_daughters_is_priced_by_the_board_with_its_supersede_list() {
    let (mut world, _) = World::base();
    let e11 = format!("{E}.1.1");
    world.doc(&e11, true, ACCOUNT, vec![ispan(E, 1, 19)]);
    world.cost = Some(json!({"homes": 4, "entries": 1, "rewindow": 0, "fence": 1, "by_reference": 1, "staged_bytes": 3_000, "units": 1, "read_budget": 708_608, "entry_budget": 65_536, "byte_budget": 67_108_864, "unit_budget": 131_072, "position_budget": 1_048_576}));
    let (dialer, _, _, _, p) = publisher_over(world);
    let asked = Inputs { supersede: vec![a(&e11)], ..inputs() };
    let (e, panel) = enumeration_and_panel(&p, &asked);
    dialer.clear();
    let Built::Request(request) = build(&p, &asked, &e, &panel, &switched(None)).unwrap() else { panic!("inert") };
    assert_eq!(request.supersede, vec![a(&e11)]);
    let priced = dialer.frames("publish_cost");
    assert_eq!(priced.len(), 1, "{:?}", dialer.ops());
    assert_eq!(priced[0]["supersede"], json!([e11]), "the daughter rides the frame the board prices");
    assert_eq!((request.price.reads, request.price.bytes), (4 + 1 + 1, 3_000), "and the price is the board's for that frame: four homes' one entry, the fence's stab and the one ispan placed by reference");
}

/// THE SHAPE PAST ITS OWN CAP IS REFUSED HERE, WITH NO FRAME: the ispans, or
/// a draft's places beside them, past the 65,536 one frame may place, another
/// list past 4,096, or the body past 8 MiB — the board is not asked, a
/// frame past a list's cap or the body cap parsing nowhere — and the price
/// names those terms with no units, no reads and no bytes beside them, its
/// positions judged against nothing, the budget they are held to being the
/// board's to state. The two list caps are the board's own, each in its
/// unit: 4,097 ispans are inside theirs, and 4,097 links are past theirs.
#[test]
fn a_shape_past_its_own_cap_is_refused_before_any_frame() {
    assert_eq!((MAX_WIRE_ISPANS, MAX_WIRE_LIST), (skep_arrangement::MAX_PLACED_ISPANS, 4_096), "the ispans' cap is the store's number for what one request places");
    let within = price::Shape { lists: [MAX_WIRE_ISPANS, MAX_WIRE_ISPANS, 4_096, 4_096, 4_096, 4_096, 4_096, 4_096, 4_096, MAX_WIRE_ISPANS], body: price::REQUEST_BODY_BYTES, values: 1 << 30 };
    assert!(within.over().is_empty(), "at every cap is inside it");
    let lists = price::Shape { lists: [MAX_WIRE_ISPANS + 1, MAX_WIRE_ISPANS + 3, 4_100, 0, 0, 4_098, 0, 4_101, 0, MAX_WIRE_ISPANS + 6], ..within.clone() };
    assert_eq!(lists.over(), vec![(Term::Ispans, 1), (Term::Places, 3), (Term::Links, 4), (Term::Originals, 2), (Term::Stretches, 5), (Term::AlsoPlaces, 6)]);
    let past_the_list_cap = price::Shape { lists: [4_097, 4_097, 4_097, 0, 0, 0, 0, 0, 0, 4_097], ..within.clone() };
    assert_eq!(past_the_list_cap.over(), vec![(Term::Links, 1)], "the ispans and every draft's places ride their own cap");
    let wide = price::Shape { body: price::REQUEST_BODY_BYTES + 7, ..within.clone() };
    assert_eq!(wide.over(), vec![(Term::Body, 7)]);
    let unasked = Price::of(&wide, None);
    assert_eq!((unasked.units, unasked.reads, unasked.bytes, unasked.over.clone()), (0, 0, 0, wide.over()), "no figure of the board's beside the terms passed, and the positions held to no budget");
    // Through the door: a request whose ispans pass their cap sends no price
    // read.
    let (world, _) = World::base();
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, _, request) = built(&dialer, board, tok, signer, &switched(None));
    let mut many = request.clone();
    many.ispans = (0..MAX_WIRE_ISPANS as u64 + 1).map(|k| ispan(E, 1 + k, 1)).collect();
    many.pieces = many.ispans.iter().map(|_| Piece::Values(vec![vec![b'x']])).collect();
    dialer.clear();
    let priced = price(&p, &many).unwrap();
    assert!(priced.over.contains(&(Term::Ispans, 1)) && !priced.admits(), "{priced:?}");
    assert!(dialer.ops().is_empty(), "no frame: {:?}", dialer.ops());
}

/// Returns `request` with none of the members a publication may leave out:
/// its target, its base, its draft and its ispans alone.
fn bare(request: &Request) -> Request {
    Request {
        mint: None,
        claim: false,
        stretches: vec![],
        also: vec![],
        keep_base: false,
        places: vec![None; request.ispans.len()],
        also_places: vec![],
        entries: vec![],
        retract: vec![],
        originals: vec![],
        read_with: vec![],
        supersede: vec![],
        ..request.clone()
    }
}

/// Returns `request`, its ispans changed by a test, with the check's answer
/// for them: the version is those ispans, and each value among them a new one.
fn judged_anew(request: Request) -> Request {
    let token = Token::parse(TOKEN).expect("a token");
    let passages = request.ispans.iter().zip(&request.pieces).map(|(ispan, piece)| match piece {
        Piece::Values(values) => Passage::new_words(ispan.clone(), None, values),
        Piece::Window { .. } => Passage::apart(ispan.clone()),
    });
    let answer = look(Matter::of_version(&a(D), passages.collect(), &NO_KEYS, &token)).expect("no secret in them");
    Request { version: request.ispans.clone(), answer: Some(answer), ..request }
}

/// Returns `bare` with `n` entries in the list `term` names, each entry of
/// `built`'s own form.
fn holding(bare: &Request, built: &Request, term: Term, n: usize) -> Request {
    let mut r = bare.clone();
    let daughters = || (0..n as u64).map(|k| a(&format!("{E}.1.{}", k + 1))).collect::<Vec<_>>();
    let places = || (0..n as u64).map(|k| Some(k + 1)).collect::<Vec<_>>();
    match term {
        Term::Ispans => {
            r.ispans = (0..n as u64).map(|k| ispan(E, 1 + k, 1)).collect();
            r.pieces = r.ispans.iter().map(|_| Piece::Values(vec![vec![b'x']])).collect();
        }
        Term::Places => r.places = places(),
        Term::Links => r.entries = vec![built.entries[0].clone(); n],
        Term::Retract => r.retract = daughters(),
        Term::ReadWith => r.read_with = daughters(),
        Term::Originals => r.originals = daughters().into_iter().map(|old| OriginalEntry { old, rest: vec![], marks: vec![] }).collect(),
        Term::Supersede => r.supersede = daughters(),
        Term::Stretches => r.stretches = (0..n as u64).map(|k| Stretch { start: 1 + 2 * k, width: 1, count: 0 }).collect(),
        Term::Also => r.also = daughters(),
        // Two drafts' lists, the longer one second: each is held by itself.
        Term::AlsoPlaces => r.also_places = vec![AlsoPlaces { draft: a(N), places: vec![Some(1)] }, AlsoPlaces { draft: a(Z), places: places() }],
        Term::Body | Term::Values | Term::Units | Term::Reads | Term::Entries | Term::Bytes => panic!("{term:?} is no list"),
    }
    r
}

/// EVERY LIST A PUBLICATION CARRIES IS HELD TO ITS OWN CAP, read off a
/// request and off a frame of the same members alike: at the most the
/// board's parse takes no list is a term, and one entry past it that list
/// is, alone, by one, with nothing asked of the board. The lists keep their
/// order, the first six where a page that reads one by its place finds it.
#[test]
fn every_list_past_its_cap_is_a_term_off_a_request_and_off_a_frame() {
    let (world, _) = World::base();
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, _, request) = built(&dialer, board, tok, signer, &switched(None));
    let bare = bare(&request);
    assert_eq!(price::LISTS.map(|(term, _)| term)[..6], [Term::Ispans, Term::Places, Term::Links, Term::Retract, Term::ReadWith, Term::Originals]);
    for (place, (term, cap)) in price::LISTS.into_iter().enumerate() {
        let at_it = holding(&bare, &request, term, cap);
        let mut lists = bare.shape().lists;
        lists[place] = cap;
        for (off, shape) in [("a request", at_it.shape()), ("a frame", price::Shape::of_frame(&at_it.price_frame()))] {
            assert_eq!((shape.lists, shape.over()), (lists, vec![]), "{term:?} at its cap off {off}");
        }
        let past = holding(&bare, &request, term, cap + 1);
        for (off, shape) in [("a request", past.shape()), ("a frame", price::Shape::of_frame(&past.price_frame()))] {
            assert_eq!(shape.over(), vec![(term, 1)], "{term:?} one past it off {off}");
        }
        dialer.clear();
        let priced = price(&p, &past).unwrap();
        assert_eq!((priced.over.clone(), priced.lists[place], priced.admits()), (vec![(term, 1)], cap + 1, false), "{term:?}");
        assert!(dialer.ops().is_empty(), "{term:?}: no frame: {:?}", dialer.ops());
    }
}

/// NO PRICE WHERE THE BOARD CANNOT BE ASKED: the build fails with the
/// read's fault and hands back no request, and a price asked of a built
/// request fails the same — never a figure guessed in the answer's place.
#[test]
fn a_board_that_cannot_be_asked_leaves_no_price_and_no_request() {
    let (world, _) = World::base();
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (e, panel, request) = built(&dialer, board, tok, signer, &switched(None));
    dialer.world().cost_unanswered = true;
    assert_eq!(build(&p, &inputs(), &e, &panel, &switched(None)).unwrap_err(), Fault::Busy, "the build halts at the price's read");
    assert_eq!(price(&p, &request).unwrap_err(), Fault::Busy);
    // An answer that is no price is faced, never read as one.
    {
        let mut w = dialer.world();
        w.cost_unanswered = false;
        w.cost = Some(json!({"homes": 1, "entries": 1}));
    }
    assert!(matches!(price(&p, &request), Err(Fault::Shape { ref op, .. }) if op == "publish_cost"), "an answer lacking a figure is no price");
    // The request the panel holds to re-switch is built with no price asked.
    dialer.clear();
    let Built::Request(unpriced) = build_unpriced(&p, &inputs(), &e, &panel, &switched(None)).unwrap() else { panic!("inert") };
    assert!(dialer.frames("publish_cost").is_empty() && unpriced.price == Price::default(), "{:?}", dialer.ops());
}

// ── THE RE-READ ──────────────────────────────────────────────────────────

/// THE FOUR DIFFERENCES, and the selection's: a link retracted meanwhile has
/// LEFT, one a claim of the person's superseded is SUPERSEDED, a held
/// removal undone is UNDONE, a link that arrived CAME, and a held ispan the
/// draft moved is re-placed — each re-stated as data; nothing changed is no
/// re-statement.
#[test]
fn the_reread_states_each_difference_over_what_is_left() {
    let (world, named) = World::base();
    let (dialer, _, _, _, p) = publisher_over(world);
    let inputs = inputs();
    let (e, first) = enumeration_and_panel(&p, &inputs);
    assert_eq!(reread(&p, &inputs, &e, &first).unwrap().restatement, None);
    {
        let mut w = dialer.world();
        w.retract(N, &named.l1_n);
        let copy = w.typed(&format!("{E}.1"), vec![iextent(E, 1, 3)], vec![], T_CITATION);
        w.claim(S, &named.k_s, &copy);
        let held = w.links.iter().position(|l| l.addr == named.held3).unwrap();
        w.links.remove(held);
        w.typed(N, vec![iextent(E, 2, 2)], vec![], T_CITATION);
        w.docs.get_mut(D).unwrap().ispans = vec![ispan(D, 1, 10), ispan(E, 1, 19), ispan(O, 1, 5)];
    }
    let again = reread(&p, &inputs, &e, &first).unwrap();
    let r = again.restatement.expect("a difference");
    assert_eq!(r.left, vec![a(&named.l1_n)]);
    assert_eq!(r.superseded, vec![a(&named.k_s)]);
    assert_eq!(r.removals_undone, vec![a(&named.mpub3)]);
    assert_eq!(r.came.len(), 1);
    assert_eq!(r.removals_came, Vec::<Address>::new());
    assert_eq!(r.selection, vec![(0, Placement::Whole { ordinal: 11 }), (1, Placement::Whole { ordinal: 1 })], "the two ispans traded places");
    // Confirmed again, the request carries the ispans in the order the
    // re-statement showed, each at its new place, and nothing that left.
    let Built::Request(request) = build(&p, &inputs, &again.enumeration, &again.panel, &switched(None)).unwrap() else { panic!("inert") };
    assert_eq!(request.ispans, vec![ispan(D, 1, 10), ispan(E, 1, 19), ispan(O, 1, 5)], "the draft's order, the two ispans traded");
    assert_eq!(request.places, vec![Some(1), None, None]);
    assert!(!request.entries.iter().any(|en| en.old.as_ref().map(ToString::to_string).as_deref() == Some(named.l1_n.as_str())));
    assert_eq!(request.retract, vec![a(&named.mpub)]);
}

/// Checks that a word deleted since the panel counts nowhere at the re-read.
///
/// The draft's 3..4 are deleted after the panel. The re-read states the ispan
/// split and reads every test over what the draft still arranges of the
/// selection (PUB-3.108): the note whose `to` lay on those words is covered
/// by its copy over its kept end and is superseded, the link whose content
/// end lay there alone has left, and the formatting line's cut and the
/// notes' ⟨d⟩ count the words as left out. Confirmed again, the request
/// carries neither link and the board takes it, where the note's entry, its
/// `to` the deleted words as stored, is refused `superseded`.
#[test]
fn a_word_deleted_since_the_panel_counts_nowhere_at_the_reread() {
    let (mut world, _) = World::base();
    let note = world.typed(N, vec![iextent(E, 5, 5)], vec![iextent(D, 3, 2)], T_CITATION);
    let copy = world.typed(&format!("{E}.1"), vec![iextent(E, 5, 5)], vec![iextent(D, 3, 2)], T_CITATION);
    world.claim(N, &note, &copy);
    let far = world.typed(N, vec![iextent(E, 1, 3)], vec![iextent(D, 3, 2)], T_CITATION);
    let whole_d = world.typed(N, vec![unit(D)], vec![iextent(D, 3, 2)], T_CITATION);
    let (dialer, _, _, _, p) = publisher_over(world);
    let inputs = inputs();
    // Composed under the answers the confirm carries, as the caller does
    // before its re-read: the window kept private.
    let e = switched(None).compose(&inputs, &enumerate(&p, &inputs).unwrap());
    let first = panel(&p, &inputs, &e).unwrap();
    assert!([&note, &far, &whole_d].iter().all(|l| candidate_at(&e, l).offered()), "the premise: all three offered over the draft's 3..4");
    assert_eq!(first.formatting.cut, 1, "the premise: the heading alone runs past the cut");
    dialer.world().docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 19), ispan(D, 1, 2), ispan(D, 5, 6), ispan(O, 1, 5)];
    let again = reread(&p, &inputs, &e, &first).unwrap();
    let r = again.restatement.clone().expect("a difference");
    assert_eq!(r.selection, vec![(1, Placement::Split(vec![(20, 1, 2), (22, 5, 6)])), (2, Placement::Whole { ordinal: 28 })]);
    assert_eq!(again.enumeration.selection, vec![ispan(E, 1, 19), ispan(D, 1, 2), ispan(D, 5, 6), ispan(O, 1, 5)], "the selection as published: what the draft still arranges");
    let c = candidate_at(&again.enumeration, &note);
    assert_eq!((keys_of(c), c.offered()), ((true, true, false), false), "its copy covers the end it keeps");
    assert_eq!((r.superseded, r.left, r.came), (vec![a(&note)], vec![a(&whole_d)], vec![]));
    assert_eq!(again.panel.formatting.cut, 2, "the bold over 2..4 ispans past the cut now");
    let notes = again.panel.rows.iter().find(|row| row.home == a(N)).expect("the notes' row");
    assert_eq!(notes.line.d, 1, "the far link's end lies wholly on words left out");
    // Confirmed again over what is left: nothing moves, and the board takes it.
    let settled = reread(&p, &inputs, &again.enumeration, &again.panel).unwrap();
    assert_eq!(settled.restatement, None);
    let Built::Request(mut request) = build(&p, &inputs, &settled.enumeration, &settled.panel, &switched(None)).unwrap() else { panic!("inert") };
    let entry_of = |link: &str| request.entries.iter().find(|en| settled.enumeration.candidates[en.candidate].link.to_string() == link);
    assert!(entry_of(&note).is_none() && entry_of(&whole_d).is_none(), "{:?}", request.entries);
    assert_eq!(entry_of(&far).expect("the far link's entry").to, End::Spans(vec![StoredIspan { chain: format!("{D}.0.1"), first: 3, width: 2 }]), "wholly left out: the draft's own span");
    let sent = send(&p, &inputs, &mut request).unwrap();
    assert!(matches!(sent, Sent::Acknowledged(_)), "{sent:?}");
    let claims = dialer.world().links.iter().filter(|l| !l.retracted && l.ty[0].0 == T_SUPERSEDES && l.from[0].0 == note).count();
    assert_eq!(claims, 1, "the note's one copy, none made over the deleted words");
}

/// Checks that a record of words deleted since the panel reaches no link.
///
/// `E`'s 16..19, the words an earlier shot's record in `D` names as its
/// `to`, are deleted from the draft after the panel. The re-read holds no
/// record, so the private link on the record's `from` is reached no more
/// and has left (PUB-3.108); confirmed again, the member homes no copy over
/// words it does not hold.
#[test]
fn a_record_of_deleted_words_reaches_no_link_at_the_reread() {
    let (world, named) = World::base();
    let (dialer, _, _, _, p) = publisher_over(world);
    let inputs = inputs();
    let (e, first) = enumeration_and_panel(&p, &inputs);
    assert!(candidate_at(&e, &named.l_rt).offered(), "the premise: reached through the record");
    dialer.world().docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 15), ispan(D, 1, 10), ispan(O, 1, 5)];
    let again = reread(&p, &inputs, &e, &first).unwrap();
    let r = again.restatement.clone().expect("a difference");
    assert_eq!(r.selection, vec![(0, Placement::Split(vec![(1, 1, 15)])), (1, Placement::Whole { ordinal: 16 }), (2, Placement::Whole { ordinal: 26 })]);
    assert!(again.enumeration.records.is_empty(), "no record's `to` lies on what the draft still arranges: {:?}", again.enumeration.records);
    assert_eq!((r.left, r.superseded, r.came), (vec![a(&named.l_rt)], vec![], vec![]));
    let notes = again.panel.rows.iter().find(|row| row.home == a(N)).expect("the notes' row");
    assert_eq!((links_of(&again.enumeration, &notes.links), notes.read_through), (vec![named.l1_n.clone()], 0));
    let settled = reread(&p, &inputs, &again.enumeration, &again.panel).unwrap();
    assert_eq!(settled.restatement, None);
    let Built::Request(mut request) = build(&p, &inputs, &settled.enumeration, &settled.panel, &switched(None)).unwrap() else { panic!("inert") };
    assert_eq!(request.ispans, vec![ispan(E, 1, 15), ispan(D, 1, 10), ispan(O, 1, 5)]);
    let Sent::Acknowledged(ack) = send(&p, &inputs, &mut request).unwrap() else { panic!("refused") };
    let member = ack.member.to_string();
    assert!(!dialer.world().links.iter().any(|l| l.home == member && l.from == vec![iextent(E, 16, 4)]), "no copy over E's 16..19, which the member does not hold");
}

/// Checks that a window deleted since the panel is owed no answer.
///
/// The window onto `O` is deleted from the draft after the panel and never
/// answered. The re-read states it absent, and the request confirmed again
/// carries the rest and is sent: an ispan the draft no longer arranges is
/// asked nothing, and an answer given for it holds nothing back
/// (PUB-3.108).
#[test]
fn a_window_deleted_since_the_panel_owes_no_answer() {
    let (world, _) = World::base();
    let (dialer, _, _, _, p) = publisher_over(world);
    let inputs = inputs();
    let (e, first) = enumeration_and_panel(&p, &inputs);
    dialer.world().docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 19), ispan(D, 1, 10)];
    let again = reread(&p, &inputs, &e, &first).unwrap();
    assert_eq!(again.restatement.expect("a difference").selection, vec![(2, Placement::Absent)]);
    let mut confirmed = switched(None);
    confirmed.answers.insert(part(2, 0), OriginAnswer::PublishFirst);
    let Built::Request(_) = build(&p, &inputs, &again.enumeration, &again.panel, &confirmed).unwrap() else { panic!("inert at an answer for a deleted ispan") };
    confirmed.answers.clear();
    let Built::Request(mut request) = build(&p, &inputs, &again.enumeration, &again.panel, &confirmed).unwrap() else { panic!("inert") };
    assert_eq!((request.ispans.clone(), request.places.clone()), (vec![ispan(E, 1, 19), ispan(D, 1, 10)], vec![None, Some(20)]));
    let sent = send(&p, &inputs, &mut request).unwrap();
    assert!(matches!(sent, Sent::Acknowledged(_)), "{sent:?}");
}

// ── THE REQUEST ──────────────────────────────────────────────────────────

/// THE ONE REQUEST's members as built from the confirmed rows: every ispan with
/// its kept place beside the draft-native one and none beside a window or a
/// kept ispan; the `links` entries — the line's marks and the switched-on
/// rows' links, `home` the tag `member`, an end on the new words in the
/// member-position form spelled CANONICALLY from the ispans, an end on kept
/// words in the I-span form, a far end verbatim, an end wholly on left-out
/// words as the draft's own I-span, an end on an earlier shot's words mapped
/// through its record onto the published identity, a type's parameter span
/// in the I-span form, `old` the original; `retract` the job list's marks
/// without the spent one; the read-with the destination needs; a fresh
/// `id`; the body through the one builder, verified by the signer.
#[test]
fn the_request_spells_every_member_and_the_canonical_member_end() {
    let (world, named) = World::base();
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (e, _, request) = built(&dialer, board, tok, signer, &switched(Some(S2)));
    assert_eq!(request.ispans, vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5)]);
    assert_eq!(request.places, vec![None, Some(20), None]);
    assert_eq!(request.retract, vec![a(&named.mpub), a(&named.mpub3)]);
    assert_eq!(request.read_with, vec![a(S2)]);
    assert!(request.id.starts_with("publication."));
    let entry = |link: &str| request.entries.iter().find(|en| e.candidates[en.candidate].link.to_string() == link).unwrap_or_else(|| panic!("no entry for {link}"));
    assert_eq!(entry(&named.mark_d).to, End::Member(vec![(21, 3)]), "the new words' positions after the kept words' nineteen");
    assert_eq!(entry(&named.heading_d).to, End::Member(vec![(20, 10)]), "cut at the selection");
    assert_eq!(entry(&named.heading_d).ty, End::Addrs(vec![T_HEADING.into(), "1.1.0.1.0.1.0.1.3".into()]));
    assert_eq!(entry(&named.mark_d2).to, End::Spans(vec![StoredIspan { chain: format!("{E}.0.1"), first: 5, width: 5 }]), "kept words by reference");
    assert_eq!(entry(&named.cite_d).from, End::Member(vec![(25, 5)]));
    assert_eq!(entry(&named.cite_d).to, End::Spans(vec![StoredIspan { chain: format!("{Z}.0.1"), first: 1, width: 3 }]), "the far end verbatim");
    assert_eq!(entry(&named.cut_d).from, End::Member(vec![(28, 2)]), "the end past the cut, cut");
    assert_eq!(entry(&named.left_d).from, End::Spans(vec![StoredIspan { chain: format!("{D}.0.1"), first: 11, width: 2 }]), "wholly left out: the draft's own span");
    assert_eq!(entry(&named.l_rt).from, End::Spans(vec![StoredIspan { chain: format!("{E}.0.1"), first: 16, width: 4 }]), "through the record onto the published identity");
    assert_eq!(entry(&named.l1_n).home, EntryHome::Set(a(S2)));
    assert_eq!(entry(&named.mark_d).home, EntryHome::Member);
    assert_eq!(entry(&named.l1_n).old, Some(a(&named.l1_n)));
    assert_eq!(request.entries.len(), 8);
    assert!(request.unspellable.is_empty(), "{:?}", request.unspellable);
    let frame = request.frame(None).expect("the words looked through");
    assert_eq!(frame["doc"], E);
    assert_eq!(frame["places"], json!([null, {"subspace": "1", "ordinal": "20"}, null]));
    assert_eq!(frame["links"].as_array().map(Vec::len), Some(8));
    assert_eq!(frame["retract"], json!([named.mpub, named.mpub3]));
    assert_eq!(frame["read_with"], json!([S2]));
    assert_eq!(frame["id"], request.id);
    assert!(frame.get("mint").is_none() && frame.get("claim").is_none() && frame.get("account").is_none());
    // The body: the kept words and the new words by value, the window by
    // address, then the deposit rows — the member's first.
    assert!(matches!(&request.pieces[0], Piece::Values(v) if v.len() == 19));
    assert!(matches!(&request.pieces[1], Piece::Values(v) if v.iter().map(|b| b[0] as char).collect::<String>() == D_TEXT));
    assert!(matches!(&request.pieces[2], Piece::Window { width: 5, .. }));
    let body = request.body();
    assert!(body.as_bytes().len() > request.shot_body().as_bytes().len(), "the deposit rows follow the shot's");
    assert!(request.price.admits(), "{:?}", request.price);
    // THE CANONICAL FORM at an ispan named twice: the lowest positions.
    let mut twice = inputs();
    twice.selection = vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(D, 1, 10), ispan(O, 1, 5)];
    dialer.world().docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(D, 1, 10), ispan(O, 1, 5)];
    let e2 = enumerate(&p, &twice).unwrap();
    let panel2 = panel(&p, &twice, &e2).unwrap();
    let mut twice_confirmed = switched(None);
    twice_confirmed.answers.insert(part(3, 0), OriginAnswer::KeepPrivate);
    let Built::Request(r2) = build(&p, &twice, &e2, &panel2, &twice_confirmed).unwrap() else { panic!("inert") };
    let mark = r2.entries.iter().find(|en| e2.candidates[en.candidate].link.to_string() == named.mark_d).unwrap();
    assert_eq!(mark.to, End::Member(vec![(21, 3)]), "the lowest positions holding each value, never the second occurrence's");
    assert_eq!(r2.places, vec![None, Some(20), Some(30), None]);
}

/// THE ANSWERS at each part of a window onto the person's own unpublished
/// origin (B3-S11 P2 (i)): at a part no record names, unanswered the
/// request is INERT naming the part, an answer the part does not admit is
/// none, publish-first is not this request, DROP leaves the part out and
/// KEEP PRIVATE sends it as a window with no place; and where a record —
/// read by the enumeration's windows step — names some of the ispan's words
/// as published, the ispan is two parts: the named one admits the
/// counterpart and DROP alone, keep-private there leaving the request inert
/// naming the part as named, and the counterpart, taken, re-composes it by
/// reference WITH its kept place, the part no record names answered on its
/// own.
/// One span on `doc`'s chain, of `width` from `first`.
fn span(doc: &str, first: u64, width: u64) -> StoredIspan {
    StoredIspan { chain: format!("{doc}.0.1"), first, width }
}

/// A record of `doc`'s words `[from_first, from_first + width)` as published
/// in `to` at `to_first`.
fn record_in(doc: &str, from_first: u64, width: u64, to: &str, to_first: u64) -> Record {
    Record { link: a(&format!("{doc}.0.2.1")), home: a(doc), from: span(doc, from_first, width), to: span(to, to_first, width), at: Some(7) }
}

/// THE SHARED CORE (skep #932; `parts`): a part's admitted answers and its
/// composition are the core's alone, the same read by the family's
/// `build_with` and by the merge library's shot: a part a record names takes
/// its counterpart or a leave-out, never keep-private or publish-first; a
/// part no record names keep-private, leave-out or publish-first, and
/// another account's words never publish-first, which are not the person's
/// to publish; a counterpart is the published words by reference, a kept
/// part its own words, a leave-out nothing, no answer an owed one — never
/// composed for the caller, and a counterpart this client cannot spell owed
/// too rather than silently nothing.
#[test]
fn the_core_says_what_a_part_admits_and_composes_it_from_each_answer() {
    let named = Part { span: span(O, 1, 5), ordinal: 30, record: Some(record_in(O, 1, 5, E, 12)), foreign: false, tree_record: false };
    let unnamed = Part { span: span(O, 6, 2), ordinal: 35, record: None, foreign: false, tree_record: false };
    let foreign = Part { span: span(OTHER, 1, 3), ordinal: 37, record: None, foreign: true, tree_record: false };
    use OriginAnswer::{Counterpart, Drop, KeepPrivate, PublishFirst};
    let admits = |p: &Part| [Counterpart, PublishFirst, Drop, KeepPrivate].map(|x| p.admits(x));
    assert_eq!(admits(&named), [true, false, true, false]);
    assert_eq!(admits(&unnamed), [false, true, true, true]);
    assert_eq!(admits(&foreign), [false, false, true, true], "publish-first is the owner's");
    assert_eq!(named.admitted(), vec![Counterpart, Drop]);
    assert_eq!(foreign.admitted(), vec![Drop, KeepPrivate]);
    let recorded = Part { tree_record: true, ..unnamed.clone() };
    assert_eq!(recorded.admitted(), vec![Drop, KeepPrivate], "a file tree's record is published first by no one");
    assert_eq!(named.counterpart(), Some(span(E, 12, 5)));

    let w = Window { ispan: 2, origin: a(O), owner: ACCOUNT.to_string(), i_start: 1, width: 7, parts: vec![named, unnamed] };
    assert_eq!(compose_part(&w, 0, Some(Counterpart)), PartComposition::ByReference(ispan(E, 12, 5)));
    assert_eq!(compose_part(&w, 1, Some(KeepPrivate)), PartComposition::KeptPrivate(ispan(O, 6, 2)));
    assert_eq!(compose_part(&w, 0, Some(Drop)), PartComposition::LeftOut);
    assert_eq!(compose_part(&w, 1, Some(PublishFirst)), PartComposition::PublishFirst);
    assert_eq!(compose_part(&w, 0, None), PartComposition::Owed, "no answer composes nothing the caller did not give");
    let mut unspellable = w.clone();
    unspellable.parts[0].record = Some(Record { to: StoredIspan { chain: "not an address".into(), first: 12, width: 5 }, ..record_in(O, 1, 5, E, 12) });
    assert_eq!(compose_part(&unspellable, 0, Some(Counterpart)), PartComposition::Owed, "a counterpart this client cannot spell is owed, never dropped");
    let owed = OwedAnswer::of(&w, 0);
    assert_eq!((owed.part, owed.named, owed.origin.clone(), owed.owner.clone()), (part(2, 0), true, a(O), ACCOUNT.to_string()));
    assert_eq!((owed.record.clone(), owed.counterpart.clone(), owed.admits.clone()), (Some(a(&format!("{O}.0.2.1"))), Some(span(E, 12, 5)), vec![Counterpart, Drop]));
}

/// THE RE-READ's diff is the core's too (PUB-3.108): a part named since an
/// answer is reported, a part's answer carries where the naming is alike
/// and a leave-out carries where it is not — the rule both routes read.
#[test]
fn the_cores_diff_reports_a_part_named_since_and_carries_only_what_stands() {
    let window = |record: Option<Record>| Window { ispan: 1, origin: a(O), owner: ACCOUNT.to_string(), i_start: 1, width: 5, parts: vec![Part { span: span(O, 1, 5), ordinal: 9, record, foreign: false, tree_record: false }] };
    let (unnamed, now_named) = (window(None), window(Some(record_in(O, 1, 5, E, 12))));
    let key = part(1, 0);
    assert_eq!(renamed(&[unnamed.clone()], &[now_named.clone()]), vec![(key, Some(a(&format!("{O}.0.2.1"))))]);
    assert_eq!(renamed(&[unnamed.clone()], &[unnamed.clone()]), vec![], "named alike: no difference");
    let keep = BTreeMap::from([(key, OriginAnswer::KeepPrivate)]);
    assert_eq!(answers_onto(&[unnamed.clone()], &keep, &[now_named.clone()]), BTreeMap::new(), "keep-private does not carry onto words named since");
    assert_eq!(answers_onto(&[unnamed.clone()], &keep, &[unnamed.clone()]), keep, "named alike: it stands");
    let left = BTreeMap::from([(key, OriginAnswer::Drop)]);
    assert_eq!(answers_onto(&[unnamed], &left, &[now_named]), left, "a leave-out carries");
}

/// A MERGE LANDING asks at another account's unpublished origin — the panel
/// lists it, its part admits no publish-first, and no answer leaves it
/// owed, naming the owner — where a plain publication keeps the same ispan an
/// unasked window by address (the merge record's §1.5, the fork's window;
/// `Inputs::merge_landing`).
#[test]
fn a_merge_landing_asks_at_another_accounts_origin_and_a_plain_publication_does_not() {
    let (mut world, _) = World::base();
    world.docs.get_mut(D).unwrap().ispans.push(ispan(OTHER, 1, 5));
    let (_, _, _, _, p) = publisher_over(world);
    let selection = vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5), ispan(OTHER, 1, 5)];
    let plain = Inputs { selection: selection.clone(), ..inputs() };
    let e = enumerate(&p, &plain).unwrap();
    assert!(e.windows.iter().all(|w| w.origin != a(OTHER)), "a plain publication keeps another's window unasked: {:?}", e.windows);
    let mut merge = Inputs { merge_landing: true, ..plain };
    merge.selection = selection;
    let e = enumerate(&p, &merge).unwrap();
    let w = e.windows.iter().find(|w| w.origin == a(OTHER)).expect("the merge asks at another account's origin");
    assert_eq!((w.ispan, w.owner.as_str()), (3, "1.0.2"));
    assert_eq!(w.parts[0].admitted(), vec![OriginAnswer::Drop, OriginAnswer::KeepPrivate]);
    assert!(w.parts[0].foreign);
    let panel = panel(&p, &merge, &e).unwrap();
    let mut confirmed = switched(None);
    confirmed.answers.insert(part(2, 0), OriginAnswer::KeepPrivate);
    let Built::Inert(Inert::Unanswered(owed)) = build(&p, &merge, &e, &panel, &confirmed).unwrap() else { panic!("the other account's part is owed") };
    assert_eq!(owed.len(), 1, "{owed:?}");
    assert_eq!((owed[0].part, owed[0].origin.clone(), owed[0].owner.as_str(), owed[0].foreign), (part(3, 0), a(OTHER), "1.0.2", true));
    assert_eq!(owed[0].admits, vec![OriginAnswer::Drop, OriginAnswer::KeepPrivate]);
    confirmed.answers.insert(part(3, 0), OriginAnswer::KeepPrivate);
    let Built::Request(request) = build(&p, &merge, &e, &panel, &confirmed).unwrap() else { panic!("a request") };
    assert_eq!(request.ispans.last(), Some(&ispan(OTHER, 1, 5)), "keep-private composes the window");
}

#[test]
fn the_answers_at_each_part_and_the_counterpart() {
    let (world, _) = World::base();
    let (_, _, tok, _, p) = publisher_over(world);
    let inputs = inputs();
    let (e, panel) = enumeration_and_panel(&p, &inputs);
    // THE WINDOWS are the enumeration's: the one ispan onto `O`, the person's
    // own unpublished origin, its owner and where in `O` it was written, one
    // part no record names (`O` homes no record of its words).
    assert_eq!(e.windows.len(), 1, "{:?}", e.windows);
    let w = &e.windows[0];
    assert_eq!((w.ispan, w.origin.to_string(), w.owner.as_str(), w.i_start, w.width), (2, O.to_string(), ACCOUNT, 1, 5));
    assert_eq!(w.parts, vec![Part { span: StoredIspan { chain: format!("{O}.0.1"), first: 1, width: 5 }, ordinal: 30, record: None, foreign: false, tree_record: false }]);
    let unnamed = &w.parts[0];
    assert!([OriginAnswer::PublishFirst, OriginAnswer::Drop, OriginAnswer::KeepPrivate].iter().all(|a| unnamed.admits(*a)) && !unnamed.admits(OriginAnswer::Counterpart), "a part no record names: the three answers");
    let owed = |ispan: usize, k: usize, named: bool| vec![(part(ispan, k), named)];
    let mut confirmed = switched(None);
    confirmed.answers.clear();
    assert_eq!(owed_of(build(&p, &inputs, &e, &panel, &confirmed).unwrap()), owed(2, 0, false));
    confirmed.answers.insert(part(2, 0), OriginAnswer::Counterpart);
    assert_eq!(owed_of(build(&p, &inputs, &e, &panel, &confirmed).unwrap()), owed(2, 0, false), "an answer the part does not admit is none");
    confirmed.answers.insert(part(2, 0), OriginAnswer::PublishFirst);
    assert_eq!(build(&p, &inputs, &e, &panel, &confirmed).unwrap(), Built::Inert(Inert::PublishFirst(vec![part(2, 0)])));
    confirmed.answers.insert(part(2, 0), OriginAnswer::Drop);
    let Built::Request(dropped) = build(&p, &inputs, &e, &panel, &confirmed).unwrap() else { panic!() };
    assert_eq!(dropped.ispans, vec![ispan(E, 1, 19), ispan(D, 1, 10)]);
    confirmed.answers.insert(part(2, 0), OriginAnswer::KeepPrivate);
    let Built::Request(kept) = build(&p, &inputs, &e, &panel, &confirmed).unwrap() else { panic!() };
    assert_eq!((kept.ispans.len(), kept.places[2]), (3, None));
    assert!(matches!(kept.pieces[2], Piece::Window { .. }));
    // The counterpart: O's `quot` published before as E's words 16..19 (a
    // record in O). It is read at the ENUMERATION — the windows step, one
    // four-set over the record class homed in O — and cuts the ispan into the
    // part the record names and the part none does; the build reads nothing
    // of O.
    let (mut world, _) = World::base();
    let record = world.typed(O, vec![iextent(O, 1, 4)], vec![iextent(E, 16, 4)], T_CORRESPONDENCE);
    let (dialer, board, signer) = open(world);
    let p = publisher(&board, tok, &signer);
    let mut with_o = inputs.clone();
    with_o.readable_drafts.push(a(O));
    let e = enumerate(&p, &with_o).unwrap();
    assert_eq!(e.frames.iter().find(|(step, _)| *step == "windows"), Some(&("windows", 3)), "the origin's state, the four-set homed in O and the record's read: {:?}", e.frames);
    let reads_o = |frames: &[Value]| frames.iter().filter(|f| f["q"]["home"][0]["start"].as_str() == Some(O)).count();
    assert_eq!(reads_o(&dialer.frames("find_links_ftt")), 1, "one four-set homed in O at the enumeration");
    let parts = &e.windows[0].parts;
    assert_eq!(parts.len(), 2, "{parts:?}");
    assert_eq!((parts[0].span.first, parts[0].span.width, parts[0].ordinal, parts[0].record.as_ref().map(|r| r.link.to_string())), (1, 4, 30, Some(record.clone())), "the words the record names");
    assert_eq!(parts[0].counterpart(), Some(StoredIspan { chain: format!("{E}.0.1"), first: 16, width: 4 }));
    assert_eq!((parts[1].span.first, parts[1].span.width, parts[1].ordinal, parts[1].named()), (5, 1, 34, false), "the rest, which no record names");
    assert!(parts[0].admits(OriginAnswer::Counterpart) && parts[0].admits(OriginAnswer::Drop) && !parts[0].admits(OriginAnswer::KeepPrivate) && !parts[0].admits(OriginAnswer::PublishFirst), "a part a record names: the counterpart or leave out");
    let panel = super::panel::panel(&p, &with_o, &e).unwrap();
    dialer.clear();
    confirmed.answers = BTreeMap::from([(part(2, 0), OriginAnswer::KeepPrivate), (part(2, 1), OriginAnswer::KeepPrivate)]);
    assert_eq!(owed_of(build(&p, &with_o, &e, &panel, &confirmed).unwrap()), owed(2, 0, true), "a placeholder over published words is no answer");
    assert_eq!(reads_o(&dialer.frames("find_links_ftt")), 0, "the build reads no record of its own: {:?}", dialer.ops());
    assert!(dialer.frames("doc_metadata").iter().all(|f| f["docs"][0].as_str() != Some(O)), "nor O's state: {:?}", dialer.ops());
    confirmed.answers.insert(part(2, 0), OriginAnswer::Counterpart);
    let Built::Request(taken) = build(&p, &with_o, &e, &panel, &confirmed).unwrap() else { panic!() };
    assert_eq!(taken.ispans[2], ispan(E, 16, 4), "the named part re-composed by reference to the record's to");
    assert_eq!(taken.ispans[3], ispan(O, 5, 1), "the part no record names kept private, a window still");
    assert_eq!(&taken.places[2..], &[Some(30), None], "the named part with its kept place, the rendering draft's own position of it; the window with none");
    assert_eq!(&taken.stray_records[2..], &[1, 0], "the named part counts the one record the commit reads for it");
    confirmed.answers.insert(part(2, 1), OriginAnswer::Drop);
    let Built::Request(trimmed) = build(&p, &with_o, &e, &panel, &confirmed).unwrap() else { panic!() };
    assert_eq!(&trimmed.ispans[2..], &[ispan(E, 16, 4)], "each part answered on its own: the rest left out");
}

/// Checks that an ispan two records name holds two named parts, each answered
/// on its own.
///
/// `O`'s words 1..2 published as `E`'s 5..6 and its 3..4 as `E`'s 10..11,
/// a record in `O` for each: the window is three parts, the two the records
/// name and the one none does, and the counterpart at both re-composes each
/// by reference to its own record's `to`, each with its own kept place.
#[test]
fn an_ispan_two_records_name_has_two_named_parts() {
    let (mut world, _) = World::base();
    let first = world.typed(O, vec![iextent(O, 1, 2)], vec![iextent(E, 5, 2)], T_CORRESPONDENCE);
    let second = world.typed(O, vec![iextent(O, 3, 2)], vec![iextent(E, 10, 2)], T_CORRESPONDENCE);
    let (_, _, _, _, p) = publisher_over(world);
    let inputs = Inputs { readable_drafts: vec![a(D), a(N), a(O)], ..inputs() };
    let e = enumerate(&p, &inputs).unwrap();
    let naming: Vec<(u64, u64, Option<String>)> = e.windows[0].parts.iter().map(|p| (p.span.first, p.span.width, p.record.as_ref().map(|r| r.link.to_string()))).collect();
    assert_eq!(naming, vec![(1, 2, Some(first)), (3, 2, Some(second)), (5, 1, None)], "each record's words a part of their own");
    let panel = panel(&p, &inputs, &e).unwrap();
    let mut confirmed = switched(None);
    confirmed.answers = BTreeMap::from([(part(2, 0), OriginAnswer::Counterpart), (part(2, 1), OriginAnswer::Counterpart), (part(2, 2), OriginAnswer::KeepPrivate)]);
    let Built::Request(request) = build(&p, &inputs, &e, &panel, &confirmed).unwrap() else { panic!("inert") };
    assert_eq!(&request.ispans[2..], &[ispan(E, 5, 2), ispan(E, 10, 2), ispan(O, 5, 1)]);
    assert_eq!(&request.places[2..], &[Some(30), Some(32), None], "each named part at its own kept place");
    assert_eq!(&request.stray_records[2..], &[1, 1, 0]);
}

/// THE COUNTERPART's KEPT PLACE (the link-sets design §5.5: "its KEPT
/// PLACE sent beside it as a stray's is"): a window part a record names,
/// taken by its counterpart, re-composed by reference to the record's `to`,
/// carries the rendering draft's own V-position of it — in THIS document,
/// where the record's `to` is `E`'s identity, and in ANOTHER, where an
/// earlier shot published the origin's words into `F` — the part no record
/// names kept private, a window with none; the pre-check passes the part
/// through with its place and counts its one record, the price charges the
/// kept place beside the ispan; the request is not inert for it; and the
/// scripted board, reading the record wherever homed, re-windows `D` there
/// onto the published identity, `E`'s or `F`'s.
#[test]
fn the_counterpart_arm_sends_the_covered_pieces_place_in_this_document_or_another_and_the_precheck_counts_its_record() {
    const F: &str = "1.0.1.0.72";
    // The record's `to`: E's 5..8 (the fixture's earlier record in D names
    // E's 16..19 already), or F's 16..19.
    for (what, to_doc, to_first, published_into_f) in [("into this document", E, 5u64, false), ("into another document", F, 16u64, true)] {
        let (mut world, _) = World::base();
        if published_into_f {
            world.text(F, 1, "another document one");
            world.doc(F, true, ACCOUNT, vec![ispan(F, 1, 20)]);
        }
        // O's `quot` published before as `to_doc`'s words: the record in O.
        let record = world.typed(O, vec![iextent(O, 1, 4)], vec![iextent(to_doc, to_first, 4)], T_CORRESPONDENCE);
        let (dialer, _, _, _, p) = publisher_over(world);
        let mut inputs = inputs();
        inputs.readable_drafts.push(a(O));
        let e = enumerate(&p, &inputs).unwrap();
        let panel = super::panel::panel(&p, &inputs, &e).unwrap();
        let named = &e.windows[0].parts[0];
        let counterpart = named.counterpart().expect("the counterpart read at the enumeration");
        assert_eq!((named.record.as_ref().map(|r| r.link.to_string()), counterpart.document().as_deref(), counterpart.first), (Some(record.clone()), Some(to_doc), to_first), "{what}");
        let mut confirmed = switched(None);
        confirmed.answers = BTreeMap::from([(part(2, 0), OriginAnswer::Counterpart), (part(2, 1), OriginAnswer::KeepPrivate)]);
        let Built::Request(mut taken) = build(&p, &inputs, &e, &panel, &confirmed).unwrap() else { panic!("{what}: inert") };
        assert_eq!(taken.ispans, vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(to_doc, to_first, 4), ispan(O, 5, 1)], "{what}: the named part by reference to the record's to, the rest a window");
        assert_eq!(taken.places, vec![None, Some(20), Some(30), None], "{what}: the named part's place is D's own position of it; the window has none");
        assert_eq!(taken.stray_records, vec![0, 0, 1, 0], "{what}: the one record the commit reads for the part");
        assert!(matches!(taken.pieces[2], Piece::Values(_)) == !published_into_f, "{what}: E's own identity reads through the draft, F's is a window by address");
        // The frame the board prices carries the part's kept place, as the
        // publication's own frame does: the board counts its records.
        let priced = taken.price_frame();
        assert_eq!((priced["places"].clone(), priced["ispans"].clone()), (taken.frame(None).expect("the words looked through")["places"].clone(), taken.frame(None).expect("the words looked through")["ispans"].clone()), "{what}: the kept place beside the part rides the price's frame");
        assert!(!priced["places"][2].is_null(), "{what}: {priced}");
        assert!(taken.price.admits(), "{what}: {:?}", taken.price);
        // Sent: the board finds the record in O by its `to`, checks D
        // arranges O's words at 30, and re-windows D there.
        dialer.clear();
        let Sent::Acknowledged(ack) = send(&p, &inputs, &mut taken).unwrap() else { panic!("{what}: refused") };
        assert_eq!((ack.member.to_string(), ack.via), (format!("{E}.2"), AckVia::Answer), "{what}");
        let w = dialer.world();
        assert_eq!(w.docs[D].ispans, vec![ispan(E, 1, 29), ispan(to_doc, to_first, 4), ispan(O, 5, 1)], "{what}: D re-windowed onto the published identity where O's words stood, its own fresh words I-adjacent to E's");
        assert_eq!(w.docs[&format!("{E}.2")].ispans, vec![ispan(E, 1, 29), ispan(to_doc, to_first, 4), ispan(O, 5, 1)], "{what}: the member holds the published words by reference");
        let row = w.rows.iter().find(|r| r.at == ack.at).expect("the publish row");
        assert_eq!(row.docs[..2], [format!("{E}.2"), D.to_string()], "{what}: the member, then the re-windowed draft");
    }
}

/// `F`, a published document holding `O`'s words 1..4 as its 16..19, the
/// record in `O`, for the identity suites below.
const F_ORIGIN: &str = "1.0.1.0.72";

/// The base fixture with `O`'s words 1..4 published before as `F`'s 16..19:
/// `mark_o` a bold in `D` on `O`'s 2..3, published at `E.1` while the window
/// stood behind a placeholder — its first copy there on `O`'s own identity,
/// the claim in `D` — and `note_o` a note in `N` on `O`'s 1..2, never
/// published. Returns `mark_o`, `note_o` and the record.
fn counterpart_world() -> (World, Named, String, String, String) {
    let (mut world, named) = World::base();
    world.text(F_ORIGIN, 1, "another document one");
    world.doc(F_ORIGIN, true, ACCOUNT, vec![ispan(F_ORIGIN, 1, 20)]);
    let record = world.typed(O, vec![iextent(O, 1, 4)], vec![iextent(F_ORIGIN, 16, 4)], T_CORRESPONDENCE);
    let mark_o = world.typed(D, vec![], vec![iextent(O, 2, 2)], T_STRONG);
    let c1 = world.typed(&format!("{E}.1"), vec![], vec![iextent(O, 2, 2)], T_STRONG);
    world.claim(D, &mark_o, &c1);
    let note_o = world.typed(N, vec![iextent(O, 1, 2)], vec![iextent(N, 1, 2)], T_CITATION);
    (world, named, mark_o, note_o, record)
}

/// Checks that the counterpart offers again a mark whose first copy lies on
/// the placeholder.
///
/// `mark_o`'s first copy at `E.1` holds `O`'s own identity, which version 1
/// arranged behind a placeholder. With the counterpart taken at the part
/// the record names and the rest kept private, the mark is read on the
/// published words `F`'s 17..18, its copy covers none of them, and it goes
/// out on the formatting line spelled there; `note_o` is offered on `F`'s
/// 16..17 and spelled there; and the board takes the request (B3-S11 P2
/// (i): the identity the request publishes).
#[test]
fn the_counterpart_offers_again_a_mark_whose_first_copy_lies_on_the_placeholder() {
    let (world, _, mark_o, note_o, _) = counterpart_world();
    let (_, _, _, _, p) = publisher_over(world);
    let inputs = Inputs { readable_drafts: vec![a(D), a(N), a(O)], ..inputs() };
    let e = enumerate(&p, &inputs).unwrap();
    assert!(!candidate_at(&e, &mark_o).offered() && !candidate_at(&e, &note_o).offered(), "awaiting the answer, the window's words count toward nothing");
    let panel = panel(&p, &inputs, &e).unwrap();
    let mut confirmed = switched(None);
    confirmed.answers = BTreeMap::from([(part(2, 0), OriginAnswer::Counterpart), (part(2, 1), OriginAnswer::KeepPrivate)]);
    let composed = confirmed.compose(&inputs, &e);
    let c = candidate_at(&composed, &mark_o);
    assert_eq!((keys_of(c), c.offered()), ((true, false, false), true), "its copy holds O's words, not F's 17..18");
    let Built::Request(mut request) = build(&p, &inputs, &e, &panel, &confirmed).unwrap() else { panic!("inert") };
    let entry = |link: &str| request.entries.iter().find(|en| en.old == Some(a(link))).unwrap_or_else(|| panic!("{link}'s entry: {:?}", request.entries));
    let f = |first: u64, width: u64| End::Spans(vec![StoredIspan { chain: format!("{F_ORIGIN}.0.1"), first, width }]);
    assert_eq!((entry(&mark_o).home.clone(), entry(&mark_o).to.clone()), (EntryHome::Member, f(17, 2)), "on the formatting line, on the published words");
    assert_eq!(entry(&note_o).from, f(16, 2), "the note on the published words, never O's own");
    let sent = send(&p, &inputs, &mut request).unwrap();
    assert!(matches!(sent, Sent::Acknowledged(_)), "{sent:?}");
}

/// Checks that leaving a part out takes its links and marks with it.
///
/// A bold wholly on `O`'s 1..5 is not on the line, a bold over the draft's
/// 9..10 and `O`'s 1 is cut to the member positions over the draft's words,
/// and a link with a whole-work end on `D` and its content on `O` is no
/// candidate; the board takes the request.
#[test]
fn leave_out_takes_the_parts_links_and_marks_with_it() {
    let (mut world, _) = World::base();
    let bold_o = world.typed(D, vec![], vec![iextent(O, 1, 5)], T_STRONG);
    let crossing = world.link(D, vec![], vec![iextent(D, 9, 2), iextent(O, 1, 1)], vec![unit(T_STRONG)]);
    let whole_o = world.typed(N, vec![unit(D)], vec![iextent(O, 1, 3)], T_CITATION);
    let (_, _, _, _, p) = publisher_over(world);
    let inputs = inputs();
    let (e, panel) = enumeration_and_panel(&p, &inputs);
    let mut confirmed = switched(None);
    confirmed.answers = BTreeMap::from([(part(2, 0), OriginAnswer::Drop)]);
    let composed = confirmed.compose(&inputs, &e);
    let marks = links_of(&composed, &panel.composed(&inputs, &composed).formatting.marks);
    assert!(!marks.contains(&bold_o) && marks.contains(&crossing), "{marks:?}");
    assert!(!candidate_at(&composed, &whole_o).offered(), "its content end lies on words left out");
    let Built::Request(mut request) = build(&p, &inputs, &e, &panel, &confirmed).unwrap() else { panic!("inert") };
    let entry = request.entries.iter().find(|en| en.old == Some(a(&crossing))).expect("the crossing bold's entry");
    assert_eq!(entry.to, End::Member(vec![(28, 2)]), "cut to the draft's 9..10 at the member's 28..29");
    assert!(request.entries.iter().all(|en| en.old != Some(a(&bold_o)) && en.old != Some(a(&whole_o))), "{:?}", request.entries);
    let sent = send(&p, &inputs, &mut request).unwrap();
    assert!(matches!(sent, Sent::Acknowledged(_)), "{sent:?}");
}

/// Checks that no mark is composed onto a placeholder (B3-S11 P3 (1), (2)).
///
/// The window kept private, no record naming its words: the bold wholly on
/// `O` has no entry and stays in the draft's own set; the bold over the
/// draft's 9..10 and `O`'s 1 is cut at the placeholder's edge and counted
/// in the line's cut; a highlight on `O`'s 1..3, the line's inline-mark
/// exception, stays in the draft's own row as a link; the board takes the
/// request.
#[test]
fn no_mark_is_composed_onto_a_placeholder() {
    let (mut world, _) = World::base();
    let bold_o = world.typed(D, vec![], vec![iextent(O, 1, 5)], T_STRONG);
    let crossing = world.link(D, vec![], vec![iextent(D, 9, 2), iextent(O, 1, 1)], vec![unit(T_STRONG)]);
    let highlight = world.typed(D, vec![], vec![iextent(O, 1, 3)], T_MARK);
    let (_, _, _, _, p) = publisher_over(world);
    let inputs = inputs();
    let (e, panel) = enumeration_and_panel(&p, &inputs);
    let confirmed = switched(None);
    let composed = confirmed.compose(&inputs, &e);
    let kept = panel.composed(&inputs, &composed);
    let marks = links_of(&composed, &kept.formatting.marks);
    assert!(!marks.contains(&bold_o) && marks.contains(&crossing) && !marks.contains(&highlight), "{marks:?}");
    assert_eq!(kept.formatting.cut, 2, "the heading past the selection, the crossing bold at the placeholder's edge");
    assert_eq!(kept.parts, vec![PartCounts { part: part(2, 0), marks: 0, links: 0, kept_marks: 2 }], "the two bolds' words held back behind the placeholder");
    assert!(!candidate_at(&composed, &bold_o).offered(), "wholly on the placeholder: not offered, kept in the draft");
    assert!(links_of(&composed, &kept.rows[0].links).contains(&highlight), "the highlight a link of the draft's own row");
    let Built::Request(mut request) = build(&p, &inputs, &e, &panel, &confirmed).unwrap() else { panic!("inert") };
    let entry = request.entries.iter().find(|en| en.old == Some(a(&crossing))).expect("the crossing bold's entry");
    assert_eq!(entry.to, End::Member(vec![(28, 2)]), "cut at the placeholder's edge");
    assert!(request.entries.iter().all(|en| en.old != Some(a(&bold_o))), "{:?}", request.entries);
    let sent = send(&p, &inputs, &mut request).unwrap();
    assert!(matches!(sent, Sent::Acknowledged(_)), "{sent:?}");
}

/// Checks that each answer re-keys the panel with no board read.
///
/// Over the counterpart fixture, the enumeration and the panel read once:
/// the counterpart puts the bold on the line and the note in the notes'
/// row, leaving the part out holds back both, and an unanswered window
/// counts toward nothing — three panels, no frame sent between them.
#[test]
fn each_answer_re_keys_the_panel_with_no_board_read() {
    let (world, _, mark_o, note_o, _) = counterpart_world();
    let (dialer, _, _, _, p) = publisher_over(world);
    let inputs = Inputs { readable_drafts: vec![a(D), a(N), a(O)], ..inputs() };
    let (e, panel) = enumeration_and_panel(&p, &inputs);
    dialer.clear();
    let view = |answers: BTreeMap<PartKey, OriginAnswer>| -> (Vec<String>, Vec<String>, Count) {
        let composed = e.composed(&inputs, &answers, &BTreeSet::new());
        let pn = panel.composed(&inputs, &composed);
        let notes = pn.rows.iter().find(|r| r.home == a(N)).map(|r| links_of(&composed, &r.links)).unwrap_or_default();
        (links_of(&composed, &pn.formatting.marks), notes, count(&pn, &switched(None).switches, &inputs))
    };
    let taken = view(BTreeMap::from([(part(2, 0), OriginAnswer::Counterpart), (part(2, 1), OriginAnswer::KeepPrivate)]));
    let left = view(BTreeMap::from([(part(2, 0), OriginAnswer::Drop), (part(2, 1), OriginAnswer::Drop)]));
    let awaiting = view(BTreeMap::new());
    assert!(taken.0.contains(&mark_o) && taken.1.contains(&note_o), "{taken:?}");
    let brought = panel.composed(&inputs, &e.composed(&inputs, &BTreeMap::from([(part(2, 0), OriginAnswer::Counterpart), (part(2, 1), OriginAnswer::KeepPrivate)]), &BTreeSet::new())).parts;
    assert_eq!(brought, vec![PartCounts { part: part(2, 0), marks: 1, links: 1, kept_marks: 0 }, PartCounts { part: part(2, 1), marks: 0, links: 0, kept_marks: 0 }], "the counterpart brings the bold and the note; the placeholder holds no mark back");
    assert!(!left.0.contains(&mark_o) && !left.1.contains(&note_o), "{left:?}");
    assert_eq!(left, awaiting, "a window awaiting its answer counts toward nothing, as one left out");
    assert_eq!((taken.2.n, taken.2.l), (left.2.n + 1, left.2.l + 1), "the count follows the answer");
    assert!(dialer.ops().is_empty(), "no frame: {:?}", dialer.ops());
}

/// Checks that keep-private offers no original its first copy covers.
///
/// A note on `O`'s 1..2, accepted at `E.1` while the window stood behind a
/// placeholder — its copy on `O`'s own identity — is no candidate with the
/// window kept private again: its copy covers every word this publication
/// publishes of it (sweep 5 S1). The request carries no entry for it and
/// the board takes it.
#[test]
fn keep_private_offers_no_original_its_first_copy_covers_and_lands() {
    let (mut world, _) = World::base();
    let note = world.typed(N, vec![iextent(O, 1, 2)], vec![iextent(N, 1, 2)], T_CITATION);
    let copy = world.typed(&format!("{E}.1"), vec![iextent(O, 1, 2)], vec![iextent(N, 1, 2)], T_CITATION);
    world.claim(N, &note, &copy);
    let (_, _, _, _, p) = publisher_over(world);
    let inputs = inputs();
    let (e, panel) = enumeration_and_panel(&p, &inputs);
    let confirmed = switched(None);
    let composed = confirmed.compose(&inputs, &e);
    let c = candidate_at(&composed, &note);
    assert_eq!((keys_of(c), c.offered()), ((true, true, false), false), "its copy covers the placeholder's words");
    let Built::Request(mut request) = build(&p, &inputs, &e, &panel, &confirmed).unwrap() else { panic!("inert") };
    assert!(request.entries.iter().all(|en| en.old != Some(a(&note))), "{:?}", request.entries);
    let sent = send(&p, &inputs, &mut request).unwrap();
    assert!(matches!(sent, Sent::Acknowledged(_)), "{sent:?}");
}

/// Checks that a part named since the panel is re-stated and asks its
/// answer again (PUB-3.108).
///
/// The window kept private at the panel, `O` publishes its words 1..4 as
/// `E`'s 16..19 before the confirm. The re-read cuts the ispan into the part
/// the record names and the rest, re-states the named part, and carries
/// keep-private onto the rest alone, so the request is inert naming the
/// named part until it is answered; a leave-out stands on both.
#[test]
fn a_part_named_since_the_panel_is_restated_and_asks_its_answer_again() {
    let (world, _) = World::base();
    let (dialer, _, _, _, p) = publisher_over(world);
    let inputs = Inputs { readable_drafts: vec![a(D), a(N), a(O)], ..inputs() };
    let e = enumerate(&p, &inputs).unwrap();
    let kept_private = BTreeMap::from([(part(2, 0), OriginAnswer::KeepPrivate)]);
    let first = e.composed(&inputs, &kept_private, &BTreeSet::new());
    let first_panel = panel(&p, &inputs, &first).unwrap();
    assert_eq!(reread(&p, &inputs, &first, &first_panel).unwrap().restatement, None, "nothing moved");
    let record = dialer.world().typed(O, vec![iextent(O, 1, 4)], vec![iextent(E, 16, 4)], T_CORRESPONDENCE);
    let again = reread(&p, &inputs, &first, &first_panel).unwrap();
    let r = again.restatement.clone().expect("a difference");
    assert_eq!(r.parts, vec![(part(2, 0), Some(a(&record)))], "the part the record names now");
    assert_eq!(again.enumeration.answers, BTreeMap::from([(part(2, 1), OriginAnswer::KeepPrivate)]), "keep-private carried onto the part no record names alone");
    let mut confirmed = switched(None);
    confirmed.answers = again.enumeration.answers.clone();
    assert_eq!(owed_of(build(&p, &inputs, &again.enumeration, &again.panel, &confirmed).unwrap()), vec![(part(2, 0), true)]);
    let left_out = e.composed(&inputs, &BTreeMap::from([(part(2, 0), OriginAnswer::Drop)]), &BTreeSet::new());
    let left_panel = first_panel.composed(&inputs, &left_out);
    let again = reread(&p, &inputs, &left_out, &left_panel).unwrap();
    assert_eq!(again.enumeration.answers, BTreeMap::from([(part(2, 0), OriginAnswer::Drop), (part(2, 1), OriginAnswer::Drop)]), "leave-out stands on both");
}

/// Checks that a window's records are read whatever drafts the caller
/// lists (B3-S11 P2 (i); the link-sets design §5.5).
///
/// `readable_drafts` leaves `O` out. At the open, a record naming `O`'s
/// words 1..4 as `E`'s 16..19 still cuts the window into the part it names
/// and the rest, and keep-private at both leaves the request inert naming
/// the named part: no placeholder over published words. At the re-read, a
/// record landed since the panel names the part, and the re-statement says
/// so.
#[test]
fn a_windows_records_are_read_whether_or_not_the_caller_lists_its_origin() {
    let tok = token();
    let inputs = inputs();
    assert!(!inputs.readable_drafts.contains(&a(O)), "the premise: the caller lists no O");
    let keep_private = BTreeMap::from([(part(2, 0), OriginAnswer::KeepPrivate), (part(2, 1), OriginAnswer::KeepPrivate)]);
    let owed_named = vec![(part(2, 0), true)];
    // The open: the record stands before the panel.
    let (mut world, _) = World::base();
    let record = world.typed(O, vec![iextent(O, 1, 4)], vec![iextent(E, 16, 4)], T_CORRESPONDENCE);
    let (_, board, signer) = open(world);
    let p = publisher(&board, &tok, &signer);
    let e = enumerate(&p, &inputs).unwrap();
    assert_eq!(e.frames.iter().find(|(step, _)| *step == "windows"), Some(&("windows", 3)), "O's state, the four-set homed in O and the record's read: {:?}", e.frames);
    let naming: Vec<(u64, u64, Option<String>)> = e.windows[0].parts.iter().map(|p| (p.span.first, p.span.width, p.record.as_ref().map(|r| r.link.to_string()))).collect();
    assert_eq!(naming, vec![(1, 4, Some(record)), (5, 1, None)], "the words the record names a part of their own");
    let pn = panel(&p, &inputs, &e).unwrap();
    let confirmed = Confirmed { answers: keep_private, ..switched(None) };
    assert_eq!(owed_of(build(&p, &inputs, &e, &pn, &confirmed).unwrap()), owed_named, "a placeholder over published words is no answer");
    // The re-read: the record lands after the panel.
    let (world, _) = World::base();
    let (dialer, board, signer) = open(world);
    let p = publisher(&board, &tok, &signer);
    let first = enumerate(&p, &inputs).unwrap().composed(&inputs, &BTreeMap::from([(part(2, 0), OriginAnswer::KeepPrivate)]), &BTreeSet::new());
    let first_panel = panel(&p, &inputs, &first).unwrap();
    let record = dialer.world().typed(O, vec![iextent(O, 1, 4)], vec![iextent(E, 16, 4)], T_CORRESPONDENCE);
    let again = reread(&p, &inputs, &first, &first_panel).unwrap();
    assert_eq!(again.restatement.clone().expect("a difference").parts, vec![(part(2, 0), Some(a(&record)))], "the part the record names since the panel");
    let confirmed = Confirmed { answers: again.enumeration.answers.clone(), ..switched(None) };
    assert_eq!(owed_of(build(&p, &inputs, &again.enumeration, &again.panel, &confirmed).unwrap()), owed_named, "the named part asks its answer again");
}

/// THE TWIN PRE-CHECK: a draft-native ispan whose words an earlier shot
/// published — the draft's record names them — is re-composed by reference
/// to the record's `to` at its offset, in pieces where the record covers it
/// in part, each piece with its kept place, so the request never meets the
/// fence for them.
#[test]
fn the_twin_precheck_recomposes_the_recorded_words_by_reference() {
    let (mut world, _) = World::base();
    world.typed(D, vec![iextent(D, 4, 3)], vec![iextent(E, 20, 3)], T_CORRESPONDENCE);
    let (_, _, _, _, p) = publisher_over(world);
    let inputs = inputs();
    let re = twin_precheck(&p, &inputs, &[ispan(D, 1, 10)], &[Some(20)], &[Some(20)], &[]).unwrap();
    assert_eq!(re.ispans, vec![ispan(D, 1, 3), ispan(E, 20, 3), ispan(D, 7, 4)]);
    assert_eq!(re.places, vec![Some(20), Some(23), Some(26)]);
    assert_eq!(re.also_places, vec![], "no `also` draft, no list");
    assert_eq!(re.stray_records, vec![0, 1, 0]);
    assert_eq!(re.frames, vec![("twin_precheck", 2)], "the records read and the one record's read_link");
}

/// A request that changes nothing against its base — every ispan the base
/// member's by reference, no entry, no place — is INERT.
#[test]
fn an_unchanged_request_is_inert() {
    let (mut world, _) = World::base();
    world.docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 19)];
    for l in world.links.iter_mut().filter(|l| l.home == D) {
        l.retracted = true;
    }
    let (_, _, _, _, p) = publisher_over(world);
    let mut inputs = inputs();
    inputs.selection = vec![ispan(E, 1, 19)];
    let (e, panel) = enumeration_and_panel(&p, &inputs);
    assert_eq!(build(&p, &inputs, &e, &panel, &Confirmed::default()).unwrap(), Built::Inert(Inert::Unchanged));
}

/// Checks that an end reached through another draft's record is spelled on
/// the words that record published.
///
/// `O`'s words published before as `F`'s 16..19, the record in `O`, and a
/// note on them accepted while the draft windowed `O`, so its copy at `E.1`
/// holds `O`'s identity; the draft windows `O` no longer, and quotes `F`'s
/// 16..19 at this version, which the base `E.1` never held. The
/// read-through reaches the note through `O`'s record, of a draft the
/// request does not name, and its end is read and spelled through that
/// record as `F`'s 16..19, words neither its copy nor the base holds, so it
/// is offered and the board takes it. Where the record names words the base
/// already holds — `E`'s 5..8 — the same note is offered no more (E4 2.1).
#[test]
fn an_end_reached_through_another_drafts_record_is_spelled_on_the_words_it_published() {
    let (mut world, _) = World::base();
    with_f(&mut world);
    world.docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(F_ORIGIN, 16, 4)];
    let record = world.typed(O, vec![iextent(O, 1, 4)], vec![iextent(F_ORIGIN, 16, 4)], T_CORRESPONDENCE);
    let note = world.typed(N, vec![iextent(O, 1, 4)], vec![iextent(N, 6, 2)], T_CITATION);
    let copy = world.typed(&format!("{E}.1"), vec![iextent(O, 1, 4)], vec![iextent(N, 6, 2)], T_CITATION);
    world.claim(N, &note, &copy);
    let (_, _, tok, _, p) = publisher_over(world);
    let quoting = Inputs { selection: vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(F_ORIGIN, 16, 4)], ..inputs() };
    let e = enumerate(&p, &quoting).unwrap();
    let c = candidate_at(&e, &note);
    assert_eq!(c.via, Via::ReadThrough(vec![a(&record)]));
    assert_eq!((keys_of(c), c.offered()), ((true, false, false), true), "its copy holds O's words, the base none of F's 16..19");
    let pn = panel(&p, &quoting, &e).unwrap();
    let Built::Request(mut request) = build(&p, &quoting, &e, &pn, &switched(None)).unwrap() else { panic!("inert") };
    let entry = request.entries.iter().find(|en| e.candidates[en.candidate].link.to_string() == note).expect("the note's entry");
    assert_eq!(entry.from, End::Spans(vec![StoredIspan { chain: format!("{F_ORIGIN}.0.1"), first: 16, width: 4 }]), "spelled through O's record");
    let sent = send(&p, &quoting, &mut request).unwrap();
    assert!(matches!(sent, Sent::Acknowledged(_)), "no successor covers it on F's words: {sent:?}");
    // The record naming words the base holds: nothing left to cover.
    let (mut world, _) = World::base();
    world.docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 19), ispan(D, 1, 10)];
    world.typed(O, vec![iextent(O, 1, 4)], vec![iextent(E, 5, 4)], T_CORRESPONDENCE);
    let note = world.typed(N, vec![iextent(O, 1, 4)], vec![iextent(N, 6, 2)], T_CITATION);
    let copy = world.typed(&format!("{E}.1"), vec![iextent(O, 1, 4)], vec![iextent(N, 6, 2)], T_CITATION);
    world.claim(N, &note, &copy);
    let (_, board, signer) = open(world);
    let p = publisher(&board, tok, &signer);
    let e = enumerate(&p, &Inputs { selection: vec![ispan(E, 1, 19), ispan(D, 1, 10)], ..inputs() }).unwrap();
    let c = candidate_at(&e, &note);
    assert_eq!((keys_of(c), c.offered()), ((true, true, false), false), "E's 5..8 are the base's words");
}

/// `SUB`'s owner's published document, `SUB`'s words published into it;
/// `OTHER`'s owner's likewise.
const SUB_EDITION: &str = "1.0.1.2.0.2";
const OTHER_EDITION: &str = "1.0.2.0.2";

/// Checks that a record homed in another account's draft is read in that
/// account's name.
///
/// `SUB`, a draft of the sub-account `1.0.1.2` the person reads, had its
/// words published by its owner as `SUB_EDITION`'s, the record homed in
/// `SUB`; a note of the person's stands on `SUB`'s words, and the draft
/// quotes the edition's. The read-through reaches the note through `SUB`'s
/// record, held to `SUB`'s own account, and spells its end through that
/// record on the edition's words, which the base never held, so it is
/// offered and the board takes it (the mutant that keeps the person's own
/// records alone drops `SUB`'s and never reaches the note).
#[test]
fn a_record_homed_in_another_accounts_draft_is_read_in_its_owners_name() {
    let (mut world, _) = World::base();
    world.text(SUB_EDITION, 1, "sub");
    world.doc(SUB_EDITION, true, "1.0.1.2", vec![ispan(SUB_EDITION, 1, 3)]);
    world.docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(SUB_EDITION, 1, 3)];
    let record = world.typed(SUB, vec![iextent(SUB, 1, 3)], vec![iextent(SUB_EDITION, 1, 3)], T_CORRESPONDENCE);
    let note = world.typed(N, vec![iextent(SUB, 1, 3)], vec![iextent(N, 6, 2)], T_CITATION);
    let (_, _, _, _, p) = publisher_over(world);
    let quoting = Inputs { selection: vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(SUB_EDITION, 1, 3)], ..inputs() };
    let e = enumerate(&p, &quoting).unwrap();
    let c = candidate_at(&e, &note);
    assert_eq!(c.via, Via::ReadThrough(vec![a(&record)]), "reached through SUB's record");
    assert!(c.offered(), "the base holds none of the edition's words");
    let pn = panel(&p, &quoting, &e).unwrap();
    let Built::Request(mut request) = build(&p, &quoting, &e, &pn, &switched(None)).unwrap() else { panic!("inert") };
    let entry = request.entries.iter().find(|en| e.candidates[en.candidate].link.to_string() == note).expect("the note's entry");
    assert_eq!(entry.from, End::Spans(vec![StoredIspan { chain: format!("{SUB_EDITION}.0.1"), first: 1, width: 3 }]), "spelled through SUB's record");
    let sent = send(&p, &quoting, &mut request).unwrap();
    assert!(matches!(sent, Sent::Acknowledged(_)), "{sent:?}");
}

/// Checks that a record of a draft the person may not read reaches nothing.
///
/// `OTHER`, a draft of the account `1.0.2` the person may not read, had its
/// words published by its owner as `OTHER_EDITION`'s, the record homed in
/// `OTHER`; the draft quotes the edition's words, and a note of the
/// person's stands on `OTHER`'s. The board answers the person no link homed
/// in `OTHER`: no record is read, the enumeration is refused nothing, and
/// the note is no candidate.
#[test]
fn a_record_of_a_draft_the_person_may_not_read_reaches_nothing() {
    let (mut world, _) = World::base();
    world.text(OTHER_EDITION, 1, "other");
    world.doc(OTHER_EDITION, true, "1.0.2", vec![ispan(OTHER_EDITION, 1, 5)]);
    world.docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(OTHER_EDITION, 1, 5)];
    let record = world.typed(OTHER, vec![iextent(OTHER, 1, 5)], vec![iextent(OTHER_EDITION, 1, 5)], T_CORRESPONDENCE);
    let note = world.typed(N, vec![iextent(OTHER, 1, 5)], vec![iextent(N, 6, 2)], T_CITATION);
    let (dialer, _, _, _, p) = publisher_over(world);
    let e = enumerate(&p, &Inputs { selection: vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(OTHER_EDITION, 1, 5)], ..inputs() }).expect("enumerated");
    assert!(dialer.frames("read_link").iter().all(|f| f["links"][0] != record), "the record is never read");
    assert!(e.candidates.iter().all(|c| c.link.to_string() != note), "the note is no candidate");
}

// ── THE SEND AND THE LANDED TEST ─────────────────────────────────────────

/// THE ACKNOWLEDGMENT: the frame under the token with its `id` and an
/// `attest` over the body as built; the member minted, the copies in it and
/// in the set, the claims at home, the retractions, the read-with, the
/// draft re-windowed; a second send of the same request answers the memo.
#[test]
fn the_send_is_acknowledged_and_the_commit_holds_every_deposit() {
    let (world, named) = World::base();
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, _, mut request) = built(&dialer, board, tok, signer, &switched(Some(S2)));
    dialer.clear();
    let sent = send(&p, &inputs(), &mut request).expect("sent");
    let Sent::Acknowledged(ack) = &sent else { panic!("{sent:?}") };
    assert_eq!((ack.member.to_string(), ack.via, ack.edition.clone(), ack.claim), (format!("{E}.2"), AckVia::Answer, None, false));
    let frames = dialer.frames("publish");
    assert_eq!(frames.len(), 1);
    assert!(frames[0]["attest"].is_object() && frames[0]["id"] == request.id);
    let w = dialer.world();
    let member = format!("{E}.2");
    assert_eq!(w.docs[&member].ispans, vec![ispan(E, 1, 29), ispan(O, 1, 5)], "the new words minted under E, I-adjacent to the kept words and so one ispan with them");
    assert_eq!(w.docs[D].ispans, vec![ispan(E, 1, 29), ispan(O, 1, 5)], "the draft re-windowed at its kept place");
    let copies: Vec<&LinkRow> = w.links.iter().filter(|l| l.home == member).collect();
    assert_eq!(copies.len(), 6, "the line's three and the own row's three");
    assert_eq!(copies[0].to, vec![iextent(E, 21, 3)], "the mark's end resolved from the member's positions");
    let in_s2: Vec<&LinkRow> = w.links.iter().filter(|l| l.home == S2 && l.at == ack.at).collect();
    assert_eq!(in_s2.len(), 3, "the notes' two copies and the read-with");
    assert!(in_s2.iter().any(|l| l.ty[0].0 == T_READ_WITH && l.from[0].0 == E && l.to[0].0 == S2));
    assert!(w.links.iter().any(|l| l.home == N && l.ty[0].0 == T_SUPERSEDES && l.from[0].0 == named.l1_n), "the claim at the original's home");
    assert!(w.links.iter().filter(|l| l.addr == named.mpub || l.addr == named.mpub3).all(|l| l.retracted));
    let records: Vec<&LinkRow> = w.links.iter().filter(|l| l.home == D && l.ty[0].0 == T_CORRESPONDENCE && l.at == ack.at).collect();
    assert_eq!(records.len(), 1);
    assert_eq!((records[0].from.clone(), records[0].to.clone()), (vec![iextent(D, 1, 10)], vec![iextent(E, 20, 10)]));
    drop(w);
    // The same request again: the memo answers, nothing applied twice.
    let position = dialer.world().position;
    let again = send(&p, &inputs(), &mut request).unwrap();
    assert!(matches!(again, Sent::Acknowledged(ref a2) if a2.member == ack.member && a2.at == ack.at));
    assert_eq!(dialer.world().position, position, "the memo, not a second commit");
}

/// Checks that the scripted board refuses an entry its own copy covers.
///
/// `l_rt` accepted with its copy at `E.1` over `E`'s 16..19: an entry
/// carrying it again over those words is refused `old_refused`,
/// `superseded`, naming the entry, as the plan's `check_old` refuses it,
/// and nothing is committed — answered as THE LINEAGE arm naming the entry
/// and its original, no race behind it (B3-S11 P4).
#[test]
fn the_board_refuses_an_entry_re_offering_an_original_its_copy_covers() {
    let (mut world, named) = World::base();
    let copy = world.typed(&format!("{E}.1"), vec![iextent(E, 16, 4)], vec![iextent(N, 1, 2)], T_CITATION);
    world.claim(N, &named.l_rt, &copy);
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (e, _, mut request) = built(&dialer, board, tok, signer, &switched(None));
    let candidate = e.candidates.iter().position(|c| c.link.to_string() == named.l_rt).expect("a candidate");
    let span = |doc: &str, first: u64, width: u64| End::Spans(vec![StoredIspan { chain: format!("{doc}.0.1"), first, width }]);
    request.entries.push(Entry { home: EntryHome::Member, from: span(E, 16, 4), to: span(N, 1, 2), ty: End::Addrs(vec![T_CITATION.into()]), old: Some(a(&named.l_rt)), candidate });
    let index = request.entries.len() as u64 - 1;
    let position = dialer.world().position;
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::Lineage { index, original: a(&named.l_rt), cause: LineageCause::Superseded, race: None }));
    assert_eq!(dialer.world().position, position, "nothing committed");
}

/// Checks that a lineage refusal names the change that raced the request.
///
/// A claim of the person's naming the entry's original, made on another
/// device after the request's reads, explains the board's `superseded`: the
/// arm carries the race's key — the newest row under the claim's home since
/// those reads, whose write it was. A retraction of the original after the
/// reads explains `retracted` alike.
#[test]
fn a_lineage_refusal_names_the_change_that_raced_the_request() {
    let (world, named) = World::base();
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, _, mut request) = built(&dialer, board, tok, signer, &switched(None));
    let index = request.entries.iter().position(|en| en.old == Some(a(&named.l1_n))).expect("the note's entry");
    let refusal = |detail: &str| json!({"resp": "rejected", "code": "old_refused", "detail": detail, "disposition": "permanent", "op": "publish", "site": {"index": index}});
    let (claim_at, retraction_at) = {
        let mut w = dialer.world();
        let copy = w.typed(S2, vec![iextent(E, 5, 5)], vec![iextent(N, 1, 5)], T_CITATION);
        w.claim(N, &named.l1_n, &copy);
        let claim_at = w.position;
        w.retract(N, &named.l1_n);
        (claim_at, w.position)
    };
    dialer.world().refuse_next = Some(refusal("superseded"));
    let sent = send(&p, &inputs(), &mut request).unwrap();
    let Sent::Refused(Refusal::Lineage { index: at, original, cause, race }) = sent else { panic!("{sent:?}") };
    assert_eq!((at, original, cause), (index as u64, a(&named.l1_n), LineageCause::Superseded));
    let race = race.expect("the claim came after the request's reads");
    assert!(race.at >= claim_at && race.key.as_deref() == Some("bare"), "the newest row under the claim's home: {race:?}");
    dialer.world().refuse_next = Some(refusal("retracted"));
    let sent = send(&p, &inputs(), &mut request).unwrap();
    assert!(matches!(&sent, Sent::Refused(Refusal::Lineage { cause: LineageCause::Retracted, race: Some(r), .. }) if r.at == retraction_at), "{sent:?}");
}

/// Checks that an original a lineage refusal left out is offered nowhere.
///
/// The confirm that met the refusal leaves the entry's original out
/// ([`Confirmed::left_out`]): composed so, the note is no longer offered,
/// its row and the count drop it, and the request built next carries no
/// entry naming it and lands (B3-S11 P4).
#[test]
fn an_original_left_out_by_its_lineage_is_offered_nowhere_and_the_next_request_lands() {
    let (world, named) = World::base();
    let (_, _, _, _, p) = publisher_over(world);
    let inputs = inputs();
    let (e, panel) = enumeration_and_panel(&p, &inputs);
    let mut confirmed = switched(None);
    let before = count(&panel.composed(&inputs, &confirmed.compose(&inputs, &e)), &confirmed.switches, &inputs);
    confirmed.left_out.insert(a(&named.l1_n));
    let composed = confirmed.compose(&inputs, &e);
    let c = candidate_at(&composed, &named.l1_n);
    assert!(c.left_out && !c.offered(), "left out of the offer");
    let after = count(&panel.composed(&inputs, &composed), &confirmed.switches, &inputs);
    assert_eq!(after.l, before.l - 1, "the count drops it");
    let Built::Request(mut request) = build(&p, &inputs, &e, &panel, &confirmed).unwrap() else { panic!("inert") };
    assert!(request.entries.iter().all(|en| en.old != Some(a(&named.l1_n))), "{:?}", request.entries);
    let sent = send(&p, &inputs, &mut request).unwrap();
    assert!(matches!(sent, Sent::Acknowledged(_)), "{sent:?}");
}

/// Checks that the scripted board exempts new words as narrowly as the plan.
///
/// Two entries beside covering copies are still refused `old_refused`,
/// `superseded`, as the plan's `check_old` refuses them. A far-end note
/// whose copy holds the draft's 3..4 verbatim, its `to` spelled as that
/// I-span, holds no new words: the end names the draft's own identity. The
/// revision `l_rev`, its end at the member's positions over the new words
/// beside its own, is judged by its original's accepted copy whatever new
/// words it holds.
#[test]
fn the_board_exempts_only_a_member_position_end_on_new_words_and_only_the_claim_naming_old() {
    let tok = token();
    let span = |doc: &str, first: u64, width: u64| End::Spans(vec![StoredIspan { chain: format!("{doc}.0.1"), first, width }]);
    let refused = |index: usize, original: &str| Sent::Refused(Refusal::Lineage { index: index as u64, original: a(original), cause: LineageCause::Superseded, race: None });
    // The far-end note, spelled on the draft's own identity.
    let (mut world, _) = World::base();
    let note = world.typed(N, vec![iextent(E, 5, 5)], vec![iextent(D, 3, 2)], T_CITATION);
    let copy = world.typed(&format!("{E}.1"), vec![iextent(E, 5, 5)], vec![iextent(D, 3, 2)], T_CITATION);
    world.claim(N, &note, &copy);
    let (dialer, board, signer) = open(world);
    let p = publisher(&board, &tok, &signer);
    let (e, _, mut request) = built(&dialer, &board, &tok, &signer, &switched(None));
    let candidate = e.candidates.iter().position(|c| c.link.to_string() == note).expect("a candidate");
    request.entries.retain(|en| en.old != Some(a(&note)));
    request.entries.push(Entry { home: EntryHome::Member, from: span(E, 5, 5), to: span(D, 3, 2), ty: End::Addrs(vec![T_CITATION.into()]), old: Some(a(&note)), candidate });
    let (index, position) = (request.entries.len() - 1, dialer.world().position);
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), refused(index, &note), "an I-span end on the draft's words");
    assert_eq!(dialer.world().position, position, "nothing committed");
    // The revision, beside the draft's new words 1..2 at positions 20..21.
    let (world, named) = World::base();
    let (dialer, board, signer) = open(world);
    let p = publisher(&board, &tok, &signer);
    let (e, _, mut request) = built(&dialer, &board, &tok, &signer, &switched(None));
    let candidate = e.candidates.iter().position(|c| c.link.to_string() == named.l_rev).expect("a candidate");
    let beside_new_words = End::Member(vec![(16, 3), (20, 2)]);
    request.entries.push(Entry { home: EntryHome::Member, from: beside_new_words, to: span(N, 6, 4), ty: End::Addrs(vec![T_HEADING.into()]), old: Some(a(&named.l_rev)), candidate });
    let (index, position) = (request.entries.len() - 1, dialer.world().position);
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), refused(index, &named.l_rev), "a revision beside new words");
    assert_eq!(dialer.world().position, position, "nothing committed");
}

/// Checks that a second publication offers nothing the first accepted.
///
/// The draft publishes its whole selection, its own words re-minted as
/// `E`'s 20..29 and the draft re-windowed onto them; a word typed, it
/// publishes again off the member the first one made. Every link the first
/// one accepted on the draft's own words — the bold, the heading, the
/// citations and the note on an earlier shot's words — comes back by the
/// read-through, and its copy covers its ends read through the records, so
/// none is offered, the request carries no entry, and the board takes it.
#[test]
fn a_second_publication_offers_nothing_the_first_accepted_and_lands() {
    let (world, named) = World::base();
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, _, mut first) = built(&dialer, board, tok, signer, &switched(None));
    let Sent::Acknowledged(ack) = send(&p, &inputs(), &mut first).unwrap() else { panic!("refused") };
    let e2 = format!("{E}.2");
    assert_eq!(ack.member.to_string(), e2);
    {
        let mut w = dialer.world();
        assert_eq!(w.docs[D].ispans, vec![ispan(E, 1, 29), ispan(O, 1, 5)], "the premise: the draft re-windowed onto the member's words");
        w.text(D, 30, "!");
        w.docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 29), ispan(D, 30, 1), ispan(O, 1, 5)];
    }
    let again = Inputs { base: Some((a(&e2), 34)), selection: vec![ispan(E, 1, 29), ispan(D, 30, 1), ispan(O, 1, 5)], ..inputs() };
    let e = enumerate(&p, &again).unwrap();
    for link in [&named.mark_d, &named.heading_d, &named.cite_d, &named.cut_d, &named.l_rt] {
        let c = candidate_at(&e, link);
        assert!(matches!(c.via, Via::ReadThrough(_)), "{link}: reached by the read-through");
        assert_eq!((keys_of(c), c.offered()), ((true, true, false), false), "{link}: its copy covers its ends read through the records");
    }
    let private: Vec<String> = e.offered_by_home().into_iter().filter(|(h, _)| ![S, S2].contains(&h.to_string().as_str())).flat_map(|(_, links)| links.into_iter().map(|l| l.to_string())).collect();
    assert!(private.is_empty(), "nothing private the first publication accepted is offered: {private:?}");
    let pn = panel(&p, &again, &e).unwrap();
    assert!(pn.formatting.marks.is_empty(), "no mark on the line: {:?}", links_of(&e, &pn.formatting.marks));
    let Built::Request(mut request) = build(&p, &again, &e, &pn, &switched(None)).unwrap() else { panic!("inert") };
    assert!(request.entries.is_empty(), "{:?}", request.entries);
    let sent = send(&p, &again, &mut request).unwrap();
    assert!(matches!(&sent, Sent::Acknowledged(ack) if ack.member.to_string() == format!("{E}.3")), "{sent:?}");
}

/// Publishes the fixture's selection and lays the draft's own words back.
///
/// The whole selection is published under [`switched`] — `D`'s own words
/// re-minted as `E`'s 20..29, `D` re-windowed onto them — `meanwhile` ispans
/// while `D` shows the member's words, and `D`'s own ten words are then
/// laid back in their place, as a second device's undo made before it
/// learned the records does: the STRAY state (the link-sets design §5.1).
/// Returns the member, the record the shot homed in `D` and what
/// `meanwhile` answered.
fn published_then_undone<T>(dialer: &Scripted, board: &Board, tok: &Token, signer: &HybridSigner, meanwhile: impl FnOnce(&mut World, &str) -> T) -> (String, String, T) {
    let p = publisher(board, tok, signer);
    let (_, _, mut first) = built(dialer, board, tok, signer, &switched(None));
    let Sent::Acknowledged(ack) = send(&p, &inputs(), &mut first).unwrap() else { panic!("refused") };
    let member = ack.member.to_string();
    assert_eq!(member, format!("{E}.2"));
    let mut w = dialer.world();
    assert_eq!(w.docs[D].ispans, vec![ispan(E, 1, 29), ispan(O, 1, 5)], "the premise: the draft re-windowed onto the member's words");
    let made = meanwhile(&mut w, &member);
    w.docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5)];
    let record = w.links.iter().find(|l| l.home == D && l.ty[0].0 == T_CORRESPONDENCE && l.at == ack.at).expect("the record the shot homed in D").addr.clone();
    (member, record, made)
}

/// Checks that a draft showing published words as its own offers nothing.
///
/// After the undo (`published_then_undone`) `D` arranges its own 1..10
/// beside the record naming them as `E`'s 20..29, and a fresh bold is made
/// on `D`'s 6..7. The enumeration reads that record as a TWIN: the
/// selection as published holds `E`'s 20..29 where the draft shows its own
/// words, each link the first publication accepted on them reads through
/// the twin onto the words its copy covers and is not offered, and the
/// fresh bold alone stands on the line (the link-sets design §5.1: nothing
/// offered again, nothing refused). The request re-composes the ispan by
/// reference with its kept place, the bold's entry on `E`'s 25..26, and the
/// board takes it, `D` re-windowed onto `E`'s words.
#[test]
fn a_draft_showing_published_words_as_its_own_offers_nothing_their_publication_accepted_and_lands() {
    let (world, named) = World::base();
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (e2, record, ()) = published_then_undone(&dialer, board, tok, signer, |_, _| ());
    let fresh = dialer.world().typed(D, vec![], vec![iextent(D, 6, 2)], T_STRONG);
    let stray = Inputs { base: Some((a(&e2), 34)), ..inputs() };
    let e = enumerate(&p, &stray).unwrap();
    let twins: Vec<(String, u64, u64, String, u64)> = e.twins.iter().map(|r| (r.link.to_string(), r.from.first, r.from.width, r.to.chain.clone(), r.to.first)).collect();
    assert_eq!(twins, vec![(record, 1, 10, format!("{E}.0.1"), 20)], "the record naming D's 1..10 as E's 20..29");
    assert_eq!(e.frames.iter().find(|(step, _)| *step == "twins"), Some(&("twins", 2)), "one four-set over D's records from its own ispan, and the record's read: {:?}", e.frames);
    assert_eq!(e.selection, vec![ispan(E, 1, 19), ispan(E, 20, 10)], "E's words where D shows its own; the window awaiting its answer");
    for link in [&named.mark_d, &named.heading_d, &named.cite_d, &named.cut_d] {
        let c = candidate_at(&e, link);
        assert_eq!(c.via, Via::Region, "{link}: on the words the draft shows");
        assert_eq!((keys_of(c), c.offered()), ((true, true, false), false), "{link}: its copy covers its ends read through the twin");
    }
    let pn = panel(&p, &stray, &e).unwrap();
    assert_eq!(links_of(&e, &pn.formatting.marks), vec![fresh.clone()], "the fresh bold alone on the line");
    let Built::Request(mut request) = build(&p, &stray, &e, &pn, &switched(None)).unwrap() else { panic!("inert") };
    // The request names its CHANGE against the member the first publication
    // minted: the one ispan that carries a kept place rides it, replacing the
    // base's own ten positions there; the words before it and the window
    // after stand in the base where the member holds them, and are not sent.
    assert_eq!(request.ispans, vec![ispan(E, 20, 10)], "D's words by reference to the published words their record names, and no ispan the base holds in place");
    assert_eq!(request.stretches, vec![Stretch { start: 20, width: 10, count: 1 }], "the base's positions 20..29 replaced by the one ispan");
    assert_eq!((request.places.clone(), request.stray_records.clone()), (vec![Some(20)], vec![1]), "with their kept place, the record the commit reads for it — each list cut to the ispans sent");
    let entries: Vec<(String, End)> = request.entries.iter().map(|en| (e.candidates[en.candidate].link.to_string(), en.to.clone())).collect();
    assert_eq!(entries, vec![(fresh, End::Spans(vec![StoredIspan { chain: format!("{E}.0.1"), first: 25, width: 2 }]))], "the fresh bold alone, on E's words");
    let sent = send(&p, &stray, &mut request).unwrap();
    assert!(matches!(&sent, Sent::Acknowledged(ack) if ack.member.to_string() == format!("{E}.3")), "{sent:?}");
    assert_eq!(dialer.world().docs[D].ispans, vec![ispan(E, 1, 29), ispan(O, 1, 5)], "D re-windowed onto E's words at the kept place");
}

/// Checks that links on the stray words are read and a re-make is kept.
///
/// While `D` shows `E`'s 20..29 after the first publication, the person
/// takes the bold's copy off, re-makes the bold over `E`'s 21..22 and notes
/// `E`'s 22..23; then the undo (`published_then_undone`) lays `D`'s own
/// words back. The counterparts read takes the links on the stray words,
/// so the re-make and the note are offered, the removal is listed with its
/// re-make, and its original, the draft's bold, holds no rest: every word
/// its copy covered reads back through the twin. The request retracts the
/// copy, ends the original by the rider, carries the re-make and the note,
/// and the board takes it.
#[test]
fn the_links_on_the_stray_words_are_read_and_a_held_removal_there_keeps_its_re_make() {
    let (world, named) = World::base();
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (e2, _, (copy, remake, note)) = published_then_undone(&dialer, board, tok, signer, |w, member| {
        let copy = w.own_claims(|c| c.from[0].0 == named.mark_d).map(|c| c.to[0].0.clone()).next().expect("the bold's copy");
        assert_eq!(home_of_link(&copy), Some(member), "the premise: the copy in the member");
        w.typed(D, vec![], vec![unit(&copy)], T_HELD_REMOVAL);
        let remake = w.typed(D, vec![], vec![iextent(E, 21, 2)], T_STRONG);
        let note = w.typed(N, vec![iextent(E, 22, 2)], vec![iextent(N, 1, 2)], T_CITATION);
        (copy, remake, note)
    });
    let stray = Inputs { base: Some((a(&e2), 34)), ..inputs() };
    let e = enumerate(&p, &stray).unwrap();
    for link in [&remake, &note] {
        let c = candidate_at(&e, link);
        assert_eq!((c.via.clone(), c.offered()), (Via::Region, true), "{link}: read on the stray words");
    }
    let pn = panel(&p, &stray, &e).unwrap();
    let listed = pn.formatting.job_list();
    assert_eq!(listed.iter().map(|r| r.mark.to_string()).collect::<Vec<_>>(), vec![copy.clone()], "the copy's removal listed, the fixture's spent");
    assert_eq!(listed[0].remake.map(|i| e.candidates[i].link.to_string()), Some(remake.clone()), "re-made over E's 21..22");
    let original = listed[0].original.as_ref().expect("the copy's original");
    assert_eq!((original.link.to_string(), original.rest.clone()), (named.mark_d.clone(), vec![]), "every word of the bold its copy covered, read back through the twin");
    let c = count(&pn, &switched(None).switches, &stray);
    assert_eq!((c.l, c.n, c.r, c.e), (1, 0, 0, 1), "the note; one re-make, no take-off alone");
    let Built::Request(mut request) = build(&p, &stray, &e, &pn, &switched(None)).unwrap() else { panic!("inert") };
    assert_eq!(request.retract, vec![a(&copy)]);
    assert_eq!(request.originals.iter().map(|o| (o.old.to_string(), o.rest.clone())).collect::<Vec<_>>(), vec![(named.mark_d.clone(), vec![])]);
    let carried: BTreeSet<String> = request.entries.iter().map(|en| e.candidates[en.candidate].link.to_string()).collect();
    assert_eq!(carried, BTreeSet::from([remake, note]));
    let sent = send(&p, &stray, &mut request).unwrap();
    assert!(matches!(&sent, Sent::Acknowledged(ack) if ack.member.to_string() == format!("{E}.3")), "{sent:?}");
}

/// Checks that a claimed board serving no head record sends nothing.
///
/// Where `H.1` serves no record and `/health` names a claimant, the send is
/// refused `Refusal::HeadUnreadable`, no frame sent; a board no one claimed
/// takes the frame without an `attest`.
#[test]
fn a_claimed_board_serving_no_head_record_sends_nothing() {
    let (dialer, board, tok, signer, p) = publisher_over({
        let (mut w, _) = World::base();
        w.head = false;
        w
    });
    let (_, _, mut request) = built(&dialer, board, tok, signer, &switched(None));
    dialer.clear();
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::HeadUnreadable));
    assert!(dialer.frames("publish").is_empty(), "no frame: {:?}", dialer.ops());
    dialer.world().claimed = false;
    let sent = send(&p, &inputs(), &mut request).unwrap();
    assert!(matches!(sent, Sent::Acknowledged(_)), "{sent:?}");
    assert!(dialer.frames("publish")[0].get("attest").is_none(), "an unclaimed board takes the frame unsigned");
}

/// Checks that the board's own `attestation_invalid:board_unavailable` is
/// the head arm, signed or not.
///
/// The frame signed over a record the board's own build does not read, or
/// sent unsigned to a board a claim reached after the send's read, its first
/// head refused, meets the board's state, never this library's frame: the
/// refusal is answered `Refusal::HeadUnreadable`, never `OwnFault::Attest`,
/// and the frame is never re-sent.
#[test]
fn the_boards_own_board_unavailable_is_head_unreadable_signed_or_not() {
    let tok = token();
    let unavailable = json!({"resp": "rejected", "code": "credential_refused", "detail": "attestation_invalid:board_unavailable", "disposition": "reorder", "op": "publish"});
    for claimed in [true, false] {
        let (dialer, board, signer) = open({
            let (mut w, _) = World::base();
            w.claimed = claimed;
            w.head = claimed;
            w
        });
        let (_, _, mut request) = built(&dialer, &board, &tok, &signer, &switched(None));
        let p = publisher(&board, &tok, &signer);
        dialer.clear();
        dialer.world().refuse_next = Some(unavailable.clone());
        assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::HeadUnreadable), "claimed {claimed}");
        let frames = dialer.frames("publish");
        assert_eq!(frames.len(), 1, "claimed {claimed}: one frame, never re-sent: {:?}", dialer.ops());
        match (claimed, frames[0].get("attest")) {
            (true, Some(attest)) => assert!(attest["sig"].is_string(), "signed over `H.1`'s pair: {attest}"),
            (false, None) => {}
            (_, attest) => panic!("claimed {claimed}: the frame's attest {attest:?}"),
        }
    }
}

/// Checks that a claim landing past the send's head read is met by one
/// signed send under a fresh `id`.
///
/// The send reads a board no one has claimed and sends the frame unsigned; a
/// claim lands, its head written, before the frame's turn, and the board
/// refuses the frame `attestation_required` before its transaction. The
/// head is read again and the same request sent once more, signed over the
/// pair now read, under a fresh `id`, and acknowledged: one publication
/// committed. That send's answer is a signed frame's — `attestation_required`
/// again the library's own fault and `signed_session_required` its own arm,
/// never a third send — and where the head read again serves none, the
/// board's refusal of the unsigned frame answers `Refusal::HeadUnreadable`,
/// nothing sent after it.
#[test]
fn a_claim_past_the_head_read_is_re_sent_once_signed_under_a_fresh_id() {
    let tok = token();
    let unclaimed = |claim_at_publish: bool| {
        open({
            let (mut w, _) = World::base();
            w.claimed = false;
            w.head = false;
            w.claim_at_publish = claim_at_publish;
            w
        })
    };
    let rejected = |code: &str, detail: Option<&str>| {
        let mut rej = json!({"resp": "rejected", "code": code, "disposition": "reorder", "op": "publish"});
        if let Some(d) = detail {
            rej["detail"] = json!(d);
        }
        rej
    };
    let (dialer, board, signer) = unclaimed(true);
    let (_, _, mut request) = built(&dialer, &board, &tok, &signer, &switched(None));
    let p = publisher(&board, &tok, &signer);
    let first_id = request.id.clone();
    let committed = dialer.world().rows.iter().filter(|r| r.op == "publish").count();
    dialer.clear();
    let sent = send(&p, &inputs(), &mut request).unwrap();
    let Sent::Acknowledged(ack) = &sent else { panic!("{sent:?}") };
    assert_eq!((ack.member.to_string(), ack.via), (format!("{E}.2"), AckVia::Answer));
    let frames = dialer.frames("publish");
    assert_eq!(frames.len(), 2, "one signed send after the unsigned one: {:?}", dialer.ops());
    assert!(frames[0].get("attest").is_none(), "the first went unsigned: {}", frames[0]);
    assert_ne!(request.id, first_id, "a fresh id");
    assert_eq!((frames[0]["id"].as_str(), frames[1]["id"].as_str()), (Some(first_id.as_str()), Some(request.id.as_str())));
    let mut resent = frames[1].clone();
    let attest = resent.as_object_mut().unwrap().remove("attest").expect("the second send signed");
    resent["id"] = frames[0]["id"].clone();
    assert_eq!(resent, frames[0], "the same request, signed");
    let term = board.board_term().unwrap().expect("the pair read after the claim");
    let alg = Signer::public_key(&signer).alg();
    assert_eq!(attest["alg"].as_str(), Some(alg));
    let expected = entry_frame(alg, term, &a(ACCOUNT), DocTerm::One(request.term()), &request.body());
    let sig = crate::hex::decode(attest["sig"].as_str().unwrap()).unwrap();
    assert_eq!(skep_signature::verify(Signer::tag(&signer), Signer::public_key(&signer), &expected, &sig), Ok(()), "signed over the pair read after the claim");
    let heads = dialer.frames("retrieve_v").iter().filter(|f| f["specs"][0]["doc"] == HEAD_MEMBER_1).count();
    assert_eq!(heads, 2, "`H.1` read before the frame and again after the claim");
    let w = dialer.world();
    assert_eq!(w.rows.iter().filter(|r| r.op == "publish").count(), committed + 1, "one publication committed");
    assert!(w.docs.contains_key(&format!("{E}.2")) && !w.docs.contains_key(&format!("{E}.3")), "nothing applied twice");
    drop(w);
    // The signed send's answer is a signed frame's, and never sent again.
    let answers = [
        (rejected("credential_refused", Some("attestation_required")), Sent::Refused(Refusal::OwnFault(OwnFault::Attest { detail: Some("attestation_required".into()) }))),
        (rejected("signed_session_required", None), Sent::Refused(Refusal::NeedsSignedSession)),
    ];
    for (refusal, answer) in answers {
        let (dialer, board, signer) = unclaimed(true);
        let (_, _, mut request) = built(&dialer, &board, &tok, &signer, &switched(None));
        let p = publisher(&board, &tok, &signer);
        let rows = dialer.world().rows.len();
        dialer.world().refuse_next = Some(refusal.clone());
        dialer.clear();
        assert_eq!(send(&p, &inputs(), &mut request).unwrap(), answer, "{refusal}");
        let frames = dialer.frames("publish");
        assert_eq!(frames.len(), 2, "{refusal}: never a third send: {:?}", dialer.ops());
        assert!(frames[0].get("attest").is_none() && frames[1]["attest"]["sig"].is_string(), "{refusal}: unsigned, then signed");
        assert_eq!(dialer.world().rows.len(), rows, "{refusal}: nothing committed");
    }
    // The board refuses the unsigned frame so, and the head read again
    // serves no record to sign over: the head arm, one frame.
    let (dialer, board, signer) = unclaimed(false);
    let (_, _, mut request) = built(&dialer, &board, &tok, &signer, &switched(None));
    let p = publisher(&board, &tok, &signer);
    dialer.world().refuse_next = Some(rejected("credential_refused", Some("attestation_required")));
    dialer.clear();
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::HeadUnreadable));
    assert_eq!(dialer.frames("publish").len(), 1, "nothing sent after the second read: {:?}", dialer.ops());
}

/// Checks that a head record that stands and cannot be read sends nothing.
///
/// The read halts naming why (SP-14), on a claimed board and on one no one
/// claimed alike, and no frame leaves: a damaged record is never read as no
/// record (the mutant that reads it as none sends the frame unsigned where no
/// one claimed the board).
#[test]
fn a_damaged_head_record_sends_nothing_claimed_or_not() {
    let tok = token();
    for claimed in [true, false] {
        let (dialer, board, signer) = open({
            let (mut w, _) = World::base();
            w.claimed = claimed;
            w.damaged_head = true;
            w
        });
        let (_, _, mut request) = built(&dialer, &board, &tok, &signer, &switched(None));
        let p = publisher(&board, &tok, &signer);
        dialer.clear();
        match send(&p, &inputs(), &mut request) {
            Err(Fault::Halt(Halt::Halt(face))) => assert!(face.state.contains("`H.1`") && face.cause.contains("no JSON"), "claimed {claimed}: {face}"),
            other => panic!("claimed {claimed}: {other:?}"),
        }
        assert!(dialer.frames("publish").is_empty(), "claimed {claimed}: no frame: {:?}", dialer.ops());
    }
}

/// EVERY CODE OF THE WIRE'S TABLE OF THE SHOT'S REFUSALS HAS ITS ARM HERE. The
/// table is read off the wire document, each code answered to a send and held
/// to the arm this test gives it, so a code the wire gains has no place here
/// until it is given one, and one taken out of a list kept by hand comes out
/// as the board's refusal verbatim, which is told. Every code of the two lists
/// stands in the table. Two are the board's verbatim: `head_moved`, which
/// answers a publication that asks for the head, as this request never does,
/// and `record_in_links`, a verdict on a link that the person picked.
#[test]
fn every_code_of_the_wires_table_has_its_arm_in_the_publication() {
    let codes = super::send::wire_shot_codes();
    for code in super::send::SHOT_CODES.iter().chain(&super::send::DEPOSIT_CODES) {
        assert!(codes.iter().any(|known| known == code), "`{code}` is a code of the table: {codes:?}");
    }
    let (world, _) = World::base();
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, _, mut request) = built(&dialer, board, tok, signer, &switched(None));
    for code in &codes {
        let (addr, detail) = match code.as_str() {
            "withheld" => (O.to_string(), None),
            "already_published" => (format!("{E}.1"), None),
            "supersede_refused" => (E.to_string(), Some("base")),
            "claim_refused" => (E.to_string(), Some("member_stands")),
            "old_refused" => (D.to_string(), Some("absent")),
            _ => (D.to_string(), None),
        };
        dialer.world().refuse_next = Some(json!({"resp": "rejected", "code": code, "detail": detail, "disposition": "permanent", "op": "publish", "site": {"index": 0, "addr": addr}}));
        let sent = send(&p, &inputs(), &mut request).unwrap_or_else(|fault| panic!("`{code}`: {fault:?}"));
        let Sent::Refused(refusal) = sent else { panic!("`{code}`: {sent:?}") };
        let as_named = match code.as_str() {
            "publication_over_budget" => matches!(refusal, Refusal::BudgetRace { .. }),
            "doc_not_registered" => refusal == Refusal::NoSuchDocument,
            "not_owner" => matches!(refusal, Refusal::UnownedDraft { .. }),
            "base_superseded" => matches!(refusal, Refusal::BaseSuperseded { .. }),
            "withheld" => matches!(refusal, Refusal::WindowWithheld { .. }),
            "already_published" => matches!(refusal, Refusal::Twin { .. }),
            "kept_place_moved" => matches!(refusal, Refusal::KeptPlaceMoved { .. }),
            "stray_place_unrecorded" => matches!(refusal, Refusal::OwnFault(OwnFault::StrayPlace { .. })),
            "claim_refused" => matches!(refusal, Refusal::ClaimRefused { .. }),
            "supersede_refused" => matches!(refusal, Refusal::SupersedeRefused { .. }),
            "head_moved" | "record_in_links" => matches!(&refusal, Refusal::Other(Halt::Refused(r)) if r.code == *code),
            "too_many_ispans" => refusal == Refusal::ListTooLong { doc: a(D), detail: None },
            "source_not_registered" | "bad_ispan" | "private_source_versionless" | "base_not_in_chain" | "base_extent_too_large" | "too_many_values" | "dangling_source" => {
                refusal == Refusal::OwnFault(OwnFault::Shot { code: code.clone() })
            }
            "link_home_refused" | "old_refused" | "duplicate_original" | "read_with_in_links" | "retract_refused" | "original_refused" | "read_with_refused" => {
                matches!(&refusal, Refusal::OwnFault(OwnFault::Deposit { code: of, .. }) if of == code)
            }
            new => panic!("the wire's table names `{new}`, which has no arm here: give the publication one, and its place in this test"),
        };
        assert!(as_named, "`{code}` comes out as {refusal:?}");
    }
}

/// THE REFUSAL FAMILY's arms, each from the board's own refusal with its
/// site: `kept_place_moved` with the entry, the draft `site.addr` names
/// and the race's key off the feed under it — the rendering draft where an
/// older board names none; `stray_place_unrecorded` the library's own,
/// naming the draft alike; `publication_over_budget` a
/// race where this price admitted; `not_owner` naming the draft;
/// `claim_refused` naming the edition; the six
/// deposit tokens with their entry and detail; `unparseable` on a request
/// carrying members the older-board arm; `base_superseded` its own arm
/// naming the trunk's first member, out of the shot's table, whose other
/// codes are the library's own; an `attestation_*` token but the
/// signature's and `board_unavailable` the library's own too,
/// `attestation_required` at the signed frame among them and never sent
/// again; `withheld`
/// the window's origin; `signed_session_required`; and the board's other
/// refusals verbatim.
#[test]
fn every_refusal_arm_carries_its_face_data() {
    let (world, _) = World::base();
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, _, mut request) = built(&dialer, board, tok, signer, &switched(None));
    let refuse = |code: &str, extra: Value| {
        let mut rej = json!({"resp": "rejected", "code": code, "disposition": "permanent", "op": "publish"});
        for (k, v) in extra.as_object().unwrap() {
            rej[k] = v.clone();
        }
        dialer.world().refuse_next = Some(rej);
    };
    dialer.world().rows.push(FeedRow { at: 999, op: "insert", docs: vec![D.to_string()], key: Some("ab".repeat(32).leak()) });
    refuse("kept_place_moved", json!({"site": {"index": 1, "addr": D}}));
    let sent = send(&p, &inputs(), &mut request).unwrap();
    let Sent::Refused(Refusal::KeptPlaceMoved { index, draft, race }) = sent else { panic!("{sent:?}") };
    assert_eq!((index, draft), (1, a(D)), "the entry and the draft the board names");
    assert_eq!(race, Some(RaceKey { at: 999, key: Some("ab".repeat(32)), signed: false }), "whose write moved the words");
    // Rows so long that a page holds one: read on, a page at a time.
    dialer.world().rows.push(FeedRow { at: 1001, op: "insert", docs: vec![D.to_string()], key: Some("ef".repeat(32).leak()) });
    dialer.world().rows_fit = Some(1);
    refuse("kept_place_moved", json!({"site": {"index": 1, "addr": D}}));
    let sent = send(&p, &inputs(), &mut request).unwrap();
    let Sent::Refused(Refusal::KeptPlaceMoved { race, .. }) = sent else { panic!("{sent:?}") };
    assert_eq!(race.map(|race| race.at), Some(1001), "the newest row, on the last page");
    dialer.world().rows_fit = None;
    dialer.world().rows.pop();
    refuse("kept_place_moved", json!({"site": {"index": 1}}));
    assert!(matches!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::KeptPlaceMoved { draft, .. }) if draft == a(D)), "an older board naming no draft: the rendering draft");
    refuse("stray_place_unrecorded", json!({"site": {"index": 0, "addr": D}}));
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::OwnFault(OwnFault::StrayPlace { index: 0, draft: a(D) })));
    refuse("publication_over_budget", json!({"detail": "70000 in-lock reads priced over the budget of 65536"}));
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::BudgetRace { detail: Some("70000 in-lock reads priced over the budget of 65536".into()) }));
    // A full list is told by the document the board names, with its count; the
    // same code with no site is the placement's budget, this library's own
    // fault; and a site this client reads no address in rides verbatim.
    for doc in [E, D] {
        refuse("too_many_ispans", json!({"site": {"addr": doc}, "detail": "262145 of 262144"}));
        assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::ListTooLong { doc: a(doc), detail: Some("262145 of 262144".into()) }));
    }
    refuse("too_many_ispans", json!({}));
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::OwnFault(OwnFault::Shot { code: "too_many_ispans".into() })));
    refuse("too_many_ispans", json!({"site": {"addr": "1.0.x"}}));
    assert!(matches!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::Other(Halt::Refused(r))) if r.code == "too_many_ispans" && r.body["site"]["addr"] == "1.0.x"));
    refuse("not_owner", json!({"site": {"addr": D}}));
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::UnownedDraft { draft: a(D) }));
    refuse("not_owner", json!({"site": {"addr": E}}));
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::NotOwner { addr: Some(a(E)) }));
    refuse("claim_refused", json!({"site": {"addr": E}, "detail": "member_stands"}));
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::ClaimRefused { edition: Some(a(E)) }));
    for code in ["link_home_refused", "duplicate_original", "read_with_in_links", "retract_refused", "read_with_refused"] {
        refuse(code, json!({"site": {"index": 2}, "detail": "superseded"}));
        assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::OwnFault(OwnFault::Deposit { code: code.into(), index: Some(2), detail: Some("superseded".into()) })));
    }
    // `old_refused` by the entry's lineage is the arm the caller leaves the
    // entry out by; at any other cause, this library's own fault.
    let original = request.entries[2].old.clone().expect("an entry names its original");
    for (detail, cause) in [("superseded", LineageCause::Superseded), ("retracted", LineageCause::Retracted)] {
        refuse("old_refused", json!({"site": {"index": 2}, "detail": detail}));
        assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::Lineage { index: 2, original: original.clone(), cause, race: None }), "{detail}");
    }
    for detail in ["absent", "public", "not_owner", "whole_work"] {
        refuse("old_refused", json!({"site": {"index": 2}, "detail": detail}));
        assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::OwnFault(OwnFault::Deposit { code: "old_refused".into(), index: Some(2), detail: Some(detail.into()) })), "{detail}");
    }
    dialer.world().refuse_next = Some(json!({"resp": "rejected", "code": "malformed", "detail": "unknown field `links`", "disposition": "permanent", "op": "unparseable"}));
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::OlderBoard { detail: Some("unknown field `links`".into()) }));
    refuse("base_superseded", json!({}));
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::BaseSuperseded { first: a(&format!("{E}.1")) }), "its own arm, never the library's fault");
    refuse("base_not_in_chain", json!({}));
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::OwnFault(OwnFault::Shot { code: "base_not_in_chain".into() })));
    refuse("credential_refused", json!({"detail": "attestation_invalid:malformed"}));
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::OwnFault(OwnFault::Attest { detail: Some("attestation_invalid:malformed".into()) })), "the library's own");
    let sent_before = dialer.frames("publish").len();
    refuse("credential_refused", json!({"detail": "attestation_required"}));
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::OwnFault(OwnFault::Attest { detail: Some("attestation_required".into()) })), "signed: the library's own");
    assert_eq!(dialer.frames("publish").len(), sent_before + 1, "a signed frame is never sent again for it");
    refuse("withheld", json!({"site": {"addr": O}}));
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::WindowWithheld { origin: Some(a(O)) }));
    refuse("signed_session_required", json!({}));
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::NeedsSignedSession));
    refuse("write_busy", json!({}));
    assert!(matches!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::Other(_))));
    let position = dialer.world().position;
    assert_eq!(dialer.world().position, position, "nothing committed by a refusal");
}

/// AN OLDER BOARD IS KNOWN BY EACH OPTIONAL MEMBER ALONE. A board that does
/// not know a member refuses the frame before it reads what it is, so its
/// refusal names no `publish`; a request bare but for one such member, each
/// in turn, is told that the board is older. One that carries none of them
/// is a frame every board parses, and its refusal is this library's own
/// fault.
#[test]
fn an_older_boards_refusal_is_known_by_each_optional_member_alone() {
    let (world, _) = World::base();
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, _, request) = built(&dialer, board, tok, signer, &switched(None));
    let bare = bare(&request);
    let refused = |mut request: Request| {
        dialer.world().refuse_next = Some(json!({"resp": "rejected", "code": "malformed", "detail": "unknown field", "disposition": "permanent", "op": "unparseable"}));
        let Sent::Refused(refusal) = send(&p, &inputs(), &mut request).unwrap() else { panic!("the board refuses it") };
        refusal
    };
    assert_eq!(refused(bare.clone()), Refusal::OwnFault(OwnFault::Shot { code: "malformed".into() }), "no optional member");
    let older = Refusal::OlderBoard { detail: Some("unknown field".into()) };
    assert_eq!(refused(judged_anew(Request { doc: None, mint: Some(a(ACCOUNT)), ..bare.clone() })), older, "mint");
    assert_eq!(refused(Request { claim: true, ..bare.clone() }), older, "claim");
    assert_eq!(refused(Request { keep_base: true, ..bare.clone() }), older, "keep_base");
    for (term, _) in price::LISTS.into_iter().filter(|(term, _)| *term != Term::Ispans) {
        assert_eq!(refused(holding(&bare, &request, term, 1)), older, "{term:?}");
    }
}

/// THE ONE RE-SIGN: `attestation_invalid:signature` where a `retract` mark
/// was retracted meanwhile — the body named a deposit the plan skipped —
/// drops the entry after re-reading presence and re-signs ONCE under a
/// FRESH `id`; a second refusal, or one with nothing to drop, is the
/// library's own fault.
#[test]
fn a_skipped_deposit_is_dropped_and_re_signed_once_under_a_fresh_id() {
    let (world, named) = World::base();
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, _, mut request) = built(&dialer, board, tok, signer, &switched(None));
    let first_id = request.id.clone();
    dialer.world().retract(&format!("{E}.1"), &named.mpub3);
    dialer.world().refuse_next = Some(json!({"resp": "rejected", "code": "credential_refused", "detail": "attestation_invalid:signature", "disposition": "permanent", "op": "publish"}));
    dialer.clear();
    let sent = send(&p, &inputs(), &mut request).unwrap();
    assert!(matches!(sent, Sent::Acknowledged(_)), "{sent:?}");
    assert_eq!(request.retract, vec![a(&named.mpub)], "the retracted mark's entry dropped");
    assert_ne!(request.id, first_id, "a fresh id");
    let frames = dialer.frames("publish");
    assert_eq!(frames.len(), 2);
    assert_eq!((frames[0]["id"].as_str(), frames[1]["id"].as_str()), (Some(first_id.as_str()), Some(request.id.as_str())));
    assert_eq!(frames[1]["retract"], json!([named.mpub]));
    // Nothing to drop: the library's own fault, once, no second send.
    let (world, _) = World::base();
    let (dialer, board, signer) = open(world);
    let (_, _, mut request) = built(&dialer, &board, tok, &signer, &switched(None));
    let p = publisher(&board, tok, &signer);
    dialer.world().refuse_next = Some(json!({"resp": "rejected", "code": "credential_refused", "detail": "attestation_invalid:signature", "disposition": "permanent", "op": "publish"}));
    dialer.clear();
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::OwnFault(OwnFault::Attest { detail: Some("attestation_invalid:signature".into()) })));
    assert_eq!(dialer.frames("publish").len(), 1);
}

/// THE LOST ACKNOWLEDGMENT: the answer lost twice at the transport, the
/// same `id` re-asked once, then the board READ FIRST — the draft's records
/// name the member, the member holds the ispans, every copy in its home at
/// the commit's position by the position-fenced read, every mark retracted
/// — the acknowledgment, no third send; and the probe's reads counted.
#[test]
fn a_lost_acknowledgment_is_read_back_from_the_records_and_never_re_sent() {
    let (world, _) = World::base();
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, _, mut request) = built(&dialer, board, tok, signer, &switched(Some(S2)));
    dialer.world().drop_acks = 2;
    dialer.clear();
    let sent = send(&p, &inputs(), &mut request).unwrap();
    let Sent::Acknowledged(ack) = sent else { panic!("{sent:?}") };
    assert_eq!((ack.member.to_string(), ack.via), (format!("{E}.2"), AckVia::Records));
    let publishes = dialer.frames("publish");
    assert_eq!(publishes.len(), 2, "one re-ask under the same id, no third");
    assert_eq!(publishes[0]["id"], publishes[1]["id"]);
    let ops = dialer.ops();
    assert!(ops.iter().any(|o| o.starts_with("GET /changes?")), "the member off the feed at the record's position");
    let probes = dialer.frames("read_link").iter().filter(|f| f["links"][0].as_str().is_some_and(|a| a.starts_with(&format!("{E}.2.0.2.")) || a.starts_with(&format!("{S2}.0.2.")))).count();
    assert!(probes <= 40, "{probes} read_links over two homes: a gallop and two searches each, under 5·⌈log₂⌉ apiece plus the ispan");
    // A lost answer at a request the board refused — a place the draft does
    // not honour — commits nothing: the records name no member, NOT LANDED,
    // the caller re-sends.
    let (world, _) = World::base();
    let (dialer, board, signer) = open(world);
    let (_, _, mut request) = built(&dialer, &board, tok, &signer, &switched(None));
    let p = publisher(&board, tok, &signer);
    request.places[1] = Some(21);
    dialer.world().drop_acks = 2;
    dialer.clear();
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::NotLanded);
    assert_eq!(dialer.frames("publish").len(), 2, "the one re-ask, then the read");
}

/// A BOARD THAT HAS HALTED has refused nothing: the publication is looked for, and where
/// it does not show it is told by the halt, never as one that did not land.
#[test]
fn a_halted_boards_answer_is_never_a_publication_that_did_not_land() {
    let (world, _) = World::base();
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, _, mut request) = built(&dialer, board, tok, signer, &switched(None));
    dialer.world().refuse_next = Some(json!({"resp": "rejected", "code": "poisoned", "disposition": "halt", "op": "publish"}));
    dialer.clear();
    let sent = send(&p, &inputs(), &mut request).unwrap();
    assert!(matches!(&sent, Sent::Refused(Refusal::Other(crate::halt::Halt::Refused(refused))) if refused.is_halted()), "{sent:?}");
    assert_eq!(dialer.frames("publish").len(), 1, "it is not sent again");
    assert!(dialer.ops().last().is_some_and(|op| !op.contains("publish")), "it is looked for: {:?}", dialer.ops());
}

/// THE LANDED TEST's three answers at a member that holds the ispans: pass;
/// a copy missing — another's commit with fewer sets on; a mark still
/// standing — another's commit without this request's take-offs; and the
/// twin refusal read as the acknowledgment where the test passes.
#[test]
fn the_landed_test_passes_or_names_what_the_member_lacks() {
    let (world, named) = World::base();
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, _, mut request) = built(&dialer, board, tok, signer, &switched(None));
    let Sent::Acknowledged(ack) = send(&p, &inputs(), &mut request).unwrap() else { panic!() };
    let member = ack.member.clone();
    assert_eq!(landed(&p, &inputs(), &request, Base::Member(member.clone())).unwrap(), Verdict::Passed(Ack { member: member.clone(), at: ack.at, edition: None, via: AckVia::Twin, claim: false, supersede: vec![] }));
    assert!(matches!(landed(&p, &inputs(), &request, Base::Walk).unwrap(), Verdict::Passed(Ack { via: AckVia::Walk, .. })), "the walk from the base finds the trunk's next member");
    // The twin: a re-send meets the fence and reads the refusal as the ack.
    dialer.world().refuse_next = Some(json!({"resp": "rejected", "code": "already_published", "disposition": "permanent", "op": "publish", "site": {"addr": member.to_string()}}));
    let twin = send(&p, &inputs(), &mut request).unwrap();
    assert!(matches!(twin, Sent::Acknowledged(Ack { via: AckVia::Twin, .. })), "{twin:?}");
    // A copy missing: another's commit.
    {
        let mut w = dialer.world();
        let k = w.links.iter().position(|l| l.home == member.to_string() && l.to == vec![iextent(E, 21, 3)]).unwrap();
        w.links.remove(k);
    }
    let v = landed(&p, &inputs(), &request, Base::Member(member.clone())).unwrap();
    assert_eq!(v, Verdict::Anothers { member: member.clone(), missing: Missing::Copy(0) });
    dialer.world().refuse_next = Some(json!({"resp": "rejected", "code": "already_published", "disposition": "permanent", "op": "publish", "site": {"addr": member.to_string()}}));
    assert_eq!(send(&p, &inputs(), &mut request).unwrap(), Sent::Refused(Refusal::Twin { member: member.clone(), missing: Some(Missing::Copy(0)) }));
    // A mark standing: the copies restored, the retraction undone.
    let (world, _) = World::base();
    let (dialer, board, signer) = open(world);
    let (_, _, mut request) = built(&dialer, &board, tok, &signer, &switched(None));
    let p = publisher(&board, tok, &signer);
    let Sent::Acknowledged(ack) = send(&p, &inputs(), &mut request).unwrap() else { panic!() };
    {
        let mut w = dialer.world();
        w.links.retain(|l| !(l.ty[0].0 == T_RETRACTION && l.to[0].0 == named.mpub3));
        w.links.iter_mut().find(|l| l.addr == named.mpub3).unwrap().retracted = false;
    }
    assert_eq!(landed(&p, &inputs(), &request, Base::Member(ack.member.clone())).unwrap(), Verdict::Anothers { member: ack.member.clone(), missing: Missing::Retraction(1) });
    // No member holds the ispans: not found.
    let mut other = request.clone();
    other.ispans[1] = ispan(D, 2, 8);
    assert_eq!(landed(&p, &inputs(), &other, Base::Member(ack.member.clone())).unwrap(), Verdict::NotFound);
}

/// Deposits a link that looks like a retraction of `target`, and is none.
///
/// It is typed by an ancestor of the retraction type — the registry
/// document's own address — aimed at `target` and homed in the published
/// `S`: the four-set search over the retraction type answers it, by
/// overlap, and it retracts nothing.
fn look_alike(world: &mut World, target: &str) -> String {
    world.typed(S, vec![], vec![unit(target)], "1.1.0.1.0.1")
}

/// Returns what the search over the retraction type aimed at `target` finds.
///
/// It is the four-set search a reader deciding by a search would send.
fn retraction_search(world: &mut World, target: &str) -> Vec<String> {
    let answer = world.op(&frames::find_links_ftt(T_RETRACTION, target)).expect("answered");
    let v: Value = serde_json::from_slice(&answer.body).expect("JSON");
    v["addrs"].as_array().expect("addrs").iter().filter_map(Value::as_str).map(str::to_string).collect()
}

fn signature_refused() -> Value {
    json!({"resp": "rejected", "code": "credential_refused", "detail": "attestation_invalid:signature", "disposition": "permanent", "op": "publish"})
}

/// Checks a look-alike of a retraction retracts nothing, at every reader.
///
/// A link typed by an ancestor of the retraction type stands aimed at a
/// held removal's mark,
/// and another at the mark's original — each answered by the search over
/// the retraction type. The mark is active by the board's own state, so:
/// the panel shows its removal not spent and its original still to end;
/// the request carries its `retract` entry and the original's rider; a
/// frame refused `attestation_invalid:signature` drops no entry for it —
/// the one re-sign is not made, and the entry still rides — and sent, its
/// answer lost, the publication lands with the mark's retraction, the
/// landed test passing on it.
#[test]
fn a_look_alike_of_a_retraction_spends_no_mark_and_drops_no_entry() {
    let (mut world, named) = World::base();
    let orig = world.typed(D, vec![], vec![iextent(E, 5, 5)], T_STRONG);
    world.claim(D, &orig, &named.mpub);
    look_alike(&mut world, &named.mpub);
    look_alike(&mut world, &orig);
    assert_eq!((retraction_search(&mut world, &named.mpub).len(), retraction_search(&mut world, &orig).len()), (1, 1), "the premise: the search answers each look-alike");
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, panel, mut request) = built(&dialer, board, tok, signer, &switched(None));
    let removal = panel.formatting.removals.iter().find(|r| r.mark.to_string() == named.mpub).expect("the mark's removal");
    assert!(!removal.spent, "an active mark is not spent, whatever is aimed at it");
    assert_eq!(removal.original.as_ref().map(|o| o.link.to_string()), Some(orig.clone()), "its original is not already retracted");
    assert!(request.retract.contains(&a(&named.mpub)) && request.originals.iter().any(|o| o.old.to_string() == orig), "the entry and the rider ride: {request:?}");
    // A signature refusal, whatever raised it: the mark's entry is not one
    // the board's plan skips, so nothing is dropped and nothing re-signed.
    dialer.world().refuse_next = Some(signature_refused());
    dialer.clear();
    let sent = send(&p, &inputs(), &mut request).unwrap();
    assert_eq!(sent, Sent::Refused(Refusal::OwnFault(OwnFault::Attest { detail: Some("attestation_invalid:signature".into()) })), "no entry dropped by a look-alike");
    assert!(request.retract.contains(&a(&named.mpub)), "the mark's entry still rides: {:?}", request.retract);
    assert_eq!((dialer.frames("publish").len(), retraction_reads(&dialer, &[named.mpub.clone()])), (1, (0, 1)), "one frame, the marks' states read in one list and no search");
    // Sent, its answer lost: landed with the retraction, and read back so.
    dialer.world().drop_acks = 2;
    let sent = send(&p, &inputs(), &mut request).unwrap();
    let Sent::Acknowledged(ack) = sent else { panic!("{sent:?}") };
    let w = dialer.world();
    assert!(w.links.iter().find(|l| l.addr == named.mpub).unwrap().retracted && w.links.iter().find(|l| l.addr == orig).unwrap().retracted, "the publication landed with its retraction, and its original's");
    drop(w);
    assert!(matches!(landed(&p, &inputs(), &request, Base::Member(ack.member.clone())).unwrap(), Verdict::Passed(_)), "the landed test passes on the landed retraction");
}

/// Checks a mark whose only retraction was itself retracted is retracted.
///
/// The tombstone outlives the record: the search over the retraction type
/// finds no retraction of the mark, the record being off the active view,
/// and the board's state of the mark says retracted. So the panel shows its
/// removal spent and builds no entry for it; and a request built before the
/// retraction, refused `attestation_invalid:signature`, names its entry
/// among the skipped, drops it and lands re-signed once.
#[test]
fn a_mark_whose_retraction_was_itself_retracted_is_spent_and_its_entry_is_skipped() {
    let e1 = format!("{E}.1");
    let undone = |world: &mut World, mark: &str| {
        let record = world.retract(&e1, mark);
        world.retract(&e1, &record);
    };
    // The panel, over a board where it has happened already.
    let (mut world, named) = World::base();
    undone(&mut world, &named.mpub3);
    assert!(retraction_search(&mut world, &named.mpub3).is_empty(), "the premise: the search finds no retraction of the mark");
    let (dialer, board, signer) = open(world);
    let tok = token();
    let (_, panel, request) = built(&dialer, &board, &tok, &signer, &switched(None));
    let removal = panel.formatting.removals.iter().find(|r| r.mark.to_string() == named.mpub3).expect("the mark's removal");
    assert!(removal.spent, "retracted by the board's state, whatever became of its retraction");
    assert_eq!(request.retract, vec![a(&named.mpub)], "no entry for a spent mark");
    // The re-sign, where it happens between the build and the send.
    let (world, named) = World::base();
    let (dialer, board, signer) = open(world);
    let p = publisher(&board, &tok, &signer);
    let (_, _, mut request) = built(&dialer, &board, &tok, &signer, &switched(None));
    assert_eq!(request.retract, vec![a(&named.mpub), a(&named.mpub3)], "the premise: both marks ride");
    undone(&mut dialer.world(), &named.mpub3);
    dialer.world().refuse_next = Some(signature_refused());
    dialer.clear();
    let sent = send(&p, &inputs(), &mut request).unwrap();
    assert!(matches!(sent, Sent::Acknowledged(_)), "{sent:?}");
    assert_eq!(request.retract, vec![a(&named.mpub)], "the retracted mark's entry skipped");
    assert_eq!(dialer.frames("publish").len(), 2, "re-signed once");
}

/// Checks the race behind a lineage refusal is an exact retraction record's.
///
/// A lineage refusal `retracted` is explained by the retraction of the entry's original made
/// after the request's reads, found by the search over the retraction type
/// and kept only where its stored type is exactly that type and its stored
/// `to` exactly the original. A look-alike made after the reads — typed by
/// an ancestor of the type and aimed at the original — is answered by the
/// same search and is no race: with it alone no race is named, and beside
/// the true retraction the race is the retraction's own position.
#[test]
fn a_look_alike_is_no_race_behind_a_lineage_refusal() {
    let (world, named) = World::base();
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, _, mut request) = built(&dialer, board, tok, signer, &switched(None));
    let index = request.entries.iter().position(|en| en.old == Some(a(&named.l1_n))).expect("the note's entry");
    let refusal = || json!({"resp": "rejected", "code": "old_refused", "detail": "retracted", "disposition": "permanent", "op": "publish", "site": {"index": index}});
    // The look-alike alone, after the request's reads.
    look_alike(&mut dialer.world(), &named.l1_n);
    assert_eq!(retraction_search(&mut dialer.world(), &named.l1_n).len(), 1, "the premise: the search answers the look-alike");
    dialer.world().refuse_next = Some(refusal());
    let sent = send(&p, &inputs(), &mut request).unwrap();
    assert_eq!(sent, Sent::Refused(Refusal::Lineage { index: index as u64, original: a(&named.l1_n), cause: LineageCause::Retracted, race: None }), "a look-alike is no retraction of the original");
    // Beside the true retraction, made later still: the race is its own.
    let retraction_at = {
        let mut w = dialer.world();
        w.retract(N, &named.l1_n);
        w.position
    };
    dialer.world().refuse_next = Some(refusal());
    let sent = send(&p, &inputs(), &mut request).unwrap();
    assert!(matches!(&sent, Sent::Refused(Refusal::Lineage { cause: LineageCause::Retracted, race: Some(r), .. }) if r.at == retraction_at), "{sent:?}");
}

/// Checks the send asks a mark's state of the board each time it decides.
///
/// One send, one door: the first frame is refused
/// `attestation_invalid:signature` and the re-sign reads both marks' states
/// — one retracted meanwhile, dropped; the other active, kept — and the
/// re-signed frame's answer is lost, so the landed test reads the kept
/// mark's state again. The publication retracted it between the two reads:
/// the second read answers retracted, and the send is acknowledged. A state
/// answered from the value the door kept at the first read would say the
/// mark still stands, and take the publication for another's.
#[test]
fn the_landed_test_reads_a_marks_state_again_after_the_re_sign_read_it() {
    let (world, named) = World::base();
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, _, mut request) = built(&dialer, board, tok, signer, &switched(None));
    dialer.world().retract(&format!("{E}.1"), &named.mpub3);
    dialer.world().refuse_next = Some(signature_refused());
    dialer.world().drop_acks = 2;
    dialer.clear();
    let sent = send(&p, &inputs(), &mut request).unwrap();
    let Sent::Acknowledged(ack) = sent else { panic!("the publication landed and is read back as this request's: {sent:?}") };
    assert_eq!((request.retract.clone(), ack.via), (vec![a(&named.mpub)], AckVia::Records));
    let lists: Vec<Value> = dialer.frames("read_link").into_iter().filter(|f| f["links"].as_array().is_some_and(|links| links.iter().any(|l| l == named.mpub.as_str()))).map(|f| f["links"].clone()).collect();
    assert_eq!(lists, [json!([named.mpub, named.mpub3]), json!([named.mpub])], "the mark's state read at the re-sign, and again at the landed test");
}

/// Counts the frames sent to learn whether `marks` are retracted.
///
/// The four-set searches over the retraction type, and the `read_link`
/// lists naming a mark.
fn retraction_reads(dialer: &Scripted, marks: &[String]) -> (usize, usize) {
    let finds = dialer.frames("find_links_ftt").iter().filter(|f| f["q"]["ty"][0]["start"] == T_RETRACTION).count();
    let names_a_mark = |f: &Value| f["links"].as_array().is_some_and(|links| links.iter().filter_map(Value::as_str).any(|a| marks.iter().any(|m| m == a)));
    let lists = dialer.frames("read_link").iter().filter(|f| names_a_mark(f)).count();
    (finds, lists)
}

/// Counts the requests the retraction test of many marks sends.
///
/// A publication taking 1, 16 and 256 marks off asks the board whether each
/// is retracted already at three places — the panel's held removals, the re-sign's skips after
/// `attestation_invalid:signature`, and the landed test after a lost answer
/// — and sends no search over the retraction type at any: the panel reads
/// it off the one `read_link` of each mark it already makes, and the send
/// asks every mark's state in one list at each place, however many marks
/// ride. Each figure is said (`D-MEASURE`).
#[test]
fn the_retraction_test_of_many_marks_is_counted() {
    let tok = token();
    let refused = || json!({"resp": "rejected", "code": "credential_refused", "detail": "attestation_invalid:signature", "disposition": "permanent", "op": "publish"});
    for n in [1usize, 16, 256] {
        let e1 = format!("{E}.1");
        let marked = |held: bool| {
            let (mut world, _) = World::base();
            let marks: Vec<String> = (0..n)
                .map(|_| {
                    let mark = world.typed(&e1, vec![], vec![iextent(E, 5, 5)], T_STRONG);
                    if held {
                        world.typed(D, vec![], vec![unit(&mark)], T_HELD_REMOVAL);
                    }
                    mark
                })
                .collect();
            (world, marks)
        };
        // The panel: every mark a held removal of the draft's.
        let (world, marks) = marked(true);
        let (dialer, board, signer) = open(world);
        let p = publisher(&board, &tok, &signer);
        let e = enumerate(&p, &inputs()).expect("enumerated");
        dialer.clear();
        let shown = panel(&p, &inputs(), &e).expect("the panel");
        let removals = shown.formatting.removals.iter().filter(|r| marks.contains(&r.mark.to_string())).count();
        assert_eq!(removals, n, "every mark a held removal");
        let at_the_panel = retraction_reads(&dialer, &marks);
        // The re-sign's skips: the request's `retract` the marks, refused
        // once by its signature.
        let (world, marks) = marked(false);
        let (dialer, board, signer) = open(world);
        let p = publisher(&board, &tok, &signer);
        let (_, _, mut request) = built(&dialer, &board, &tok, &signer, &switched(None));
        request.retract = marks.iter().map(|m| a(m)).collect();
        dialer.world().refuse_next = Some(refused());
        dialer.clear();
        let sent = send(&p, &inputs(), &mut request).expect("sent");
        assert!(matches!(sent, Sent::Refused(Refusal::OwnFault(OwnFault::Attest { .. }))), "no mark is retracted, so nothing is dropped: {sent:?}");
        let at_the_resign = retraction_reads(&dialer, &marks);
        // The landed test: the same request, its answer lost.
        let (world, marks) = marked(false);
        let (dialer, board, signer) = open(world);
        let p = publisher(&board, &tok, &signer);
        let (_, _, mut request) = built(&dialer, &board, &tok, &signer, &switched(None));
        request.retract = marks.iter().map(|m| a(m)).collect();
        dialer.world().drop_acks = 2;
        dialer.clear();
        let sent = send(&p, &inputs(), &mut request).expect("sent");
        assert!(matches!(sent, Sent::Acknowledged(_)), "landed, and read back: {sent:?}");
        let at_the_landed_test = retraction_reads(&dialer, &marks);
        for (place, (finds, lists)) in [("the panel's held removals", at_the_panel), ("the re-sign's skips", at_the_resign), ("the landed test", at_the_landed_test)] {
            eprintln!("D-MEASURE retraction test of {n} marks, {place}: searches over the retraction type {finds}, read_link lists naming a mark {lists}");
        }
        // No search at any of the three; the panel reads every mark's
        // value in one list, its state in the same entry, and the send asks
        // every mark's state in one list at each place it decides by it.
        assert_eq!((at_the_panel, at_the_resign, at_the_landed_test), ((0, 1), (0, 1), (0, 1)), "{n} marks");
    }
}

/// THE MINT FORM: `account` with `mint` and `claim`, no `doc`; the edition
/// minted with its member and its claim, the acknowledgment naming the
/// edition; and the lost answer read back through `edition_claims(D)`.
#[test]
fn the_mint_form_mints_the_edition_and_its_lost_answer_is_read_through_the_claim() {
    let (mut world, _) = World::base();
    world.docs.get_mut(D).unwrap().ispans = vec![ispan(D, 1, 10)];
    let (dialer, _, _, _, p) = publisher_over(world);
    let inputs = Inputs { doc: None, mint: Some(a(ACCOUNT)), claim: true, base: None, selection: vec![ispan(D, 1, 10)], published: vec![a(S), a(S2)], ..inputs() };
    let (e, panel) = enumeration_and_panel(&p, &inputs);
    let Built::Request(mut request) = build(&p, &inputs, &e, &panel, &Confirmed::default()).unwrap() else { panic!() };
    let frame = request.frame(None).expect("the words looked through");
    assert_eq!((frame["account"].as_str(), frame["mint"].as_bool(), frame["claim"].as_bool(), frame.get("doc")), (Some(ACCOUNT), Some(true), Some(true), None));
    assert!(request.count.claim);
    dialer.clear();
    let Sent::Acknowledged(ack) = send(&p, &inputs, &mut request).unwrap() else { panic!() };
    let edition = ack.edition.clone().expect("the edition minted");
    assert_eq!((ack.member.to_string(), ack.claim), (format!("{edition}.1"), true), "the member, and the claim echoed");
    assert!(dialer.world().links.iter().any(|l| l.home == edition.to_string() && l.ty[0].0 == T_EDITION && l.to[0].0 == D), "the claim homed in the edition, to the draft");
    // Lost at a records-less minting request — every ispan a window, no
    // entry — the claim read from D names the edition.
    let mut records_less = request.clone();
    records_less.ispans = vec![ispan(S, 1, 7)];
    records_less.pieces = vec![Piece::Window { start: a(&format!("{S}.0.1.1")), width: 7 }];
    records_less.places = vec![None];
    records_less.stray_records = vec![0];
    let mut records_less = judged_anew(*records_less);
    records_less.entries.clear();
    records_less.retract.clear();
    records_less.read_with.clear();
    records_less.id = fresh_id();
    dialer.world().drop_acks = 2;
    let sent = send(&p, &inputs, &mut records_less).unwrap();
    assert!(matches!(sent, Sent::Acknowledged(Ack { via: AckVia::EditionClaim, .. })), "{sent:?}");
    // No claim standing, nothing committed: the publication may already stand.
    dialer.world().links.retain(|l| l.ty[0].0 != T_EDITION);
    records_less.places = vec![Some(99)];
    records_less.id = fresh_id();
    dialer.world().drop_acks = 2;
    assert_eq!(send(&p, &inputs, &mut records_less).unwrap(), Sent::Refused(Refusal::MayAlreadyStand));
}

// ── THE FAMILY (the Nelson way) ──────────────────────────────────────────

/// `A`, an alternative of `D`'s: a private draft of the person's holding
/// five words of its own, which `D` arranges by identity beside its own.
const A: &str = "1.0.1.0.71";
const A_TEXT: &str = " also";

/// The base fixture with `A` beside `D`: `D` arranges `E`'s words, its own
/// ten, `A`'s five by identity and the window onto `O`.
fn family_world() -> (World, Named) {
    let (mut w, named) = World::base();
    w.text(A, 1, A_TEXT);
    w.doc(A, false, ACCOUNT, vec![ispan(A, 1, 5)]);
    w.docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(A, 1, 5), ispan(O, 1, 5)];
    (w, named)
}

/// The family's inputs: `D` the rendering draft, `A` named `also`, the whole
/// of `D` the selection.
fn family_inputs() -> Inputs {
    Inputs { also: vec![a(A)], selection: vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(A, 1, 5), ispan(O, 1, 5)], readable_drafts: vec![a(D), a(N), a(A)], ..inputs() }
}

/// The family's confirmation: every row OFF, the window onto `O` (the fourth
/// ispan) kept private.
fn family_confirmed() -> Confirmed {
    let mut confirmed = Confirmed::default();
    confirmed.answers.insert(part(3, 0), OriginAnswer::KeepPrivate);
    confirmed
}

/// THE FAMILY PUBLICATION: the panel excludes `A`'s ispan from the windows and
/// counts its passages as `inherited`; the request carries `also`, the
/// rendering draft's kept place for EVERY ispan of a named draft's identity —
/// its own ten and `A`'s five — and `A`'s own place for its ispan in
/// `also_places`, read off `A`'s image (skep #739), `A`'s ispan signed by
/// value, and the price counts both drafts' positions and, in its reads,
/// `A`'s ispan count where its list places it; the twin pre-check reads `A`'s
/// records too; the acknowledgment names `E.2`, the records are homed each
/// in its draft — `D`'s for its ten words, `A`'s for its five — the feed
/// row names the member, `D`, then `A`, and BOTH drafts are re-windowed in
/// the one commit: `D` at every named ispan, `A` at its own.
#[test]
fn a_family_publication_re_mints_the_also_drafts_words_counts_its_passages_and_homes_its_record_in_it() {
    let (world, _) = family_world();
    let (dialer, _, _, _, p) = publisher_over(world);
    let inputs = family_inputs();
    let (e, panel) = enumeration_and_panel(&p, &inputs);
    assert_eq!(e.windows.iter().map(|w| w.ispan).collect::<Vec<_>>(), vec![3], "O alone is a window: A's ispan is re-minted, not windowed");
    assert_eq!(panel.inherited, vec![Inherited { draft: a(A), passages: 1 }]);
    let scattered = Inputs { selection: vec![ispan(A, 1, 2), ispan(A, 3, 3), ispan(D, 1, 10), ispan(A, 1, 5)], ..inputs.clone() };
    assert_eq!(inherited(&scattered.also, &scattered.selection), vec![Inherited { draft: a(A), passages: 2 }], "consecutive ispans of one origin count once");
    assert!(inherited(&self::inputs().also, &self::inputs().selection).is_empty(), "no `also`, no count");
    dialer.clear();
    let Built::Request(mut request) = build(&p, &inputs, &e, &panel, &family_confirmed()).unwrap() else { panic!("inert") };
    assert!(
        dialer.frames("find_links_ftt").iter().any(|f| f["q"]["home"][0]["start"].as_str() == Some(A) && !f["q"]["from"].is_null()),
        "the twin pre-check reads A's records for the ispan of its identity: {:?}",
        dialer.ops()
    );
    assert_eq!(request.also, vec![a(A)]);
    assert_eq!(request.ispans, vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(A, 1, 5), ispan(O, 1, 5)]);
    assert_eq!(request.places, vec![None, Some(20), Some(30), None], "the rendering draft's kept place for every ispan of a named draft's identity — its own and A's — none for the trunk's words or the window");
    assert_eq!(request.also_places, vec![AlsoPlaces { draft: a(A), places: vec![None, None, Some(1), None] }], "A's own place for its ispan, off A's image; none at every other ispan");
    assert!(matches!(&request.pieces[2], Piece::Values(v) if v.len() == 5), "A's ispan signed by value: {:?}", request.pieces[2]);
    let frame = request.frame(None).expect("the words looked through");
    assert_eq!(frame["also"], json!([A]), "the frame carries `also`");
    assert_eq!(frame["also_places"], json!([{"draft": A, "places": [null, null, {"subspace": "1", "ordinal": "1"}, null]}]), "and A's entry, in also's order");
    assert_eq!(request.price.values, 15, "both drafts' distinct positions");
    assert_eq!(e.also[0].image, vec![image_ispan(A, 1, 5, 1)], "the premise: A's five words, its image's one ispan");
    let priced = dialer.frames("publish_cost");
    assert_eq!(priced.len(), 1, "the build asks the board its price once: {:?}", dialer.ops());
    assert_eq!((priced[0]["also"].clone(), priced[0]["also_places"].clone()), (frame["also"].clone(), frame["also_places"].clone()), "A and its own places ride the frame the board prices, so A's re-window is in the board's term");
    dialer.clear();
    let Sent::Acknowledged(ack) = send(&p, &inputs, &mut request).unwrap() else { panic!("refused") };
    assert_eq!((ack.member.to_string(), ack.via), (format!("{E}.2"), AckVia::Answer));
    let w = dialer.world();
    let records = |home: &str| w.links.iter().filter(|l| l.home == home && l.ty[0].0 == T_CORRESPONDENCE).map(|l| (l.from[0].clone(), l.to[0].clone())).collect::<Vec<_>>();
    assert_eq!(records(D).len(), 2, "D's earlier record, and the one this shot homed in D for its ten words");
    assert!(records(D).contains(&(iextent(D, 1, 10), iextent(E, 20, 10))), "{:?}", records(D));
    assert_eq!(records(A), vec![(iextent(A, 1, 5), iextent(E, 30, 5))], "A's record homed in A, `to` the member's fresh identity");
    let row = w.rows.iter().find(|r| r.at == ack.at).expect("the publish row");
    assert_eq!(row.docs[..3], [format!("{E}.2"), D.to_string(), A.to_string()], "the member, the rendering draft, then the also draft");
    assert_eq!(w.docs[D].ispans, vec![ispan(E, 1, 34), ispan(O, 1, 5)], "D re-windowed at every named draft's ispan — its own ten and A's five — onto the fresh identity, I-adjacent to E's");
    assert_eq!(w.docs[A].ispans, vec![ispan(E, 30, 5)], "A re-windowed at its own place in the same commit: its words the member's identity, no counterpart left");
}

/// Checks that a passage deleted since the panel is counted in no statement.
///
/// `A`'s ispan is deleted from `D` after the panel. The re-read states it
/// absent, and the statement's count reads what the draft still arranges of
/// the selection: no passage first written in `A` publishes (PUB-3.108).
#[test]
fn a_passage_deleted_since_the_panel_is_counted_in_no_statement() {
    let (world, _) = family_world();
    let (dialer, _, _, _, p) = publisher_over(world);
    let inputs = family_inputs();
    let (e, first) = enumeration_and_panel(&p, &inputs);
    assert_eq!(first.inherited, vec![Inherited { draft: a(A), passages: 1 }], "the premise");
    dialer.world().docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5)];
    let again = reread(&p, &inputs, &e, &first).unwrap();
    assert_eq!(again.restatement.expect("a difference").selection, vec![(2, Placement::Absent), (3, Placement::Whole { ordinal: 30 })]);
    assert_eq!(again.panel.inherited, vec![Inherited { draft: a(A), passages: 0 }]);
}

/// THE TWIN PRE-CHECK over the family: an ispan of `A`'s identity that a record
/// of `A` already names is re-composed by reference to the record's `to`, in
/// pieces where the record covers it in part, EVERY named draft's kept
/// place carried beside each piece at its offset — the rendering draft's in
/// `places`, `A`'s own in its `also_places` entry, the recorded piece's a
/// stray place each draft is re-windowed at through the record (skep #739)
/// — and the records are read per draft, `D`'s then `A`'s.
#[test]
fn the_twin_precheck_re_composes_an_also_drafts_recorded_words_by_reference() {
    let (mut world, _) = family_world();
    world.typed(A, vec![iextent(A, 2, 2)], vec![iextent(E, 40, 2)], T_CORRESPONDENCE);
    let (dialer, _, _, _, p) = publisher_over(world);
    let a_list = [AlsoPlaces { draft: a(A), places: vec![None, Some(1)] }];
    let re = twin_precheck(&p, &family_inputs(), &[ispan(D, 1, 10), ispan(A, 1, 5)], &[Some(20), Some(30)], &[Some(20), Some(30)], &a_list).unwrap();
    assert_eq!(re.ispans, vec![ispan(D, 1, 10), ispan(A, 1, 1), ispan(E, 40, 2), ispan(A, 4, 2)]);
    assert_eq!(re.places, vec![Some(20), Some(30), Some(31), Some(33)], "the rendering draft's place beside every piece of A's ispan, at the piece's offset");
    assert_eq!(re.also_places, vec![AlsoPlaces { draft: a(A), places: vec![None, Some(1), Some(2), Some(4)] }], "A's own place beside each piece of its ispan at the piece's offset, the recorded piece's a stray place");
    assert_eq!(re.draft_places, vec![Some(20), Some(30), Some(31), Some(33)]);
    assert_eq!(re.stray_records, vec![0, 0, 1, 0]);
    let homes: Vec<String> = dialer.frames("find_links_ftt").iter().filter_map(|f| f["q"]["home"][0]["start"].as_str().map(str::to_string)).collect();
    assert_eq!(homes, vec![D.to_string(), A.to_string()], "D's records read first, then A's");
    assert_eq!(re.frames, vec![("twin_precheck", 3)], "the two records reads and the one record's read_link");
}

/// A LOST ACKNOWLEDGMENT of a family publication is read back through the
/// records: the rendering draft's first where it re-inserted an ispan, each
/// `also` draft's for the ispans of its own identity after it — and `A`'s
/// alone where the rendering draft re-inserted nothing.
#[test]
fn a_lost_family_acknowledgment_is_read_back_through_the_rendering_drafts_records_then_the_also_drafts() {
    let (world, _) = family_world();
    let (dialer, _, tok, _, p) = publisher_over(world);
    let inputs = family_inputs();
    let (e, panel) = enumeration_and_panel(&p, &inputs);
    let Built::Request(mut request) = build(&p, &inputs, &e, &panel, &family_confirmed()).unwrap() else { panic!("inert") };
    dialer.world().drop_acks = 2;
    dialer.clear();
    let Sent::Acknowledged(ack) = send(&p, &inputs, &mut request).unwrap() else { panic!("not landed") };
    assert_eq!((ack.member.to_string(), ack.via), (format!("{E}.2"), AckVia::Records));
    let homes: Vec<String> = dialer.frames("find_links_ftt").iter().filter_map(|f| f["q"]["home"][0]["start"].as_str().map(str::to_string)).collect();
    assert_eq!(homes.first().map(String::as_str), Some(D), "the rendering draft's records first: {homes:?}");
    // `A`'s ispan alone: the rendering draft re-inserts nothing, so its records
    // are not read and `A`'s name the member.
    let (world, _) = family_world();
    let (dialer, board, signer) = open(world);
    let p = publisher(&board, tok, &signer);
    let only_a = Inputs { selection: vec![ispan(E, 1, 19), ispan(A, 1, 5)], ..family_inputs() };
    let e = enumerate(&p, &only_a).unwrap();
    let pn = self::panel(&p, &only_a, &e).unwrap();
    let Built::Request(mut request) = build(&p, &only_a, &e, &pn, &Confirmed::default()).unwrap() else { panic!("inert") };
    assert_eq!(request.ispans, vec![ispan(E, 1, 19), ispan(A, 1, 5)]);
    dialer.world().drop_acks = 2;
    dialer.clear();
    let Sent::Acknowledged(ack) = send(&p, &only_a, &mut request).unwrap() else { panic!("not landed") };
    assert_eq!(ack.via, AckVia::Records);
    let homes: Vec<String> = dialer.frames("find_links_ftt").iter().filter_map(|f| f["q"]["home"][0]["start"].as_str().map(str::to_string)).collect();
    assert_eq!(homes, vec![A.to_string()], "A's records alone: {homes:?}");
}

/// `not_owner` naming a draft `also` names is the unowned-draft arm, as it
/// is for the rendering draft — the board's own ω per home: `A` a
/// sub-account's draft the person reads but does not own, imaged for its
/// places and refused at the write. A draft `also` names the person cannot
/// read at all is the enumeration's own fault — it is imaged for its kept
/// places as the rendering draft is — ahead of any frame.
#[test]
fn an_unowned_also_draft_is_the_unowned_draft_arm() {
    let (mut world, _) = family_world();
    world.docs.get_mut(A).unwrap().owner = "1.0.1.2".to_string();
    let (dialer, _, tok, _, p) = publisher_over(world);
    let inputs = family_inputs();
    let (e, panel) = enumeration_and_panel(&p, &inputs);
    let Built::Request(mut request) = build(&p, &inputs, &e, &panel, &family_confirmed()).unwrap() else { panic!("inert") };
    let before = dialer.world().position;
    assert_eq!(send(&p, &inputs, &mut request).unwrap(), Sent::Refused(Refusal::UnownedDraft { draft: a(A) }));
    assert_eq!(dialer.world().position, before, "nothing committed");
    let (mut world, _) = family_world();
    world.docs.get_mut(A).unwrap().owner = "1.0.2".to_string();
    let (dialer, board, signer) = open(world);
    let p = publisher(&board, tok, &signer);
    assert_eq!(enumerate(&p, &inputs).unwrap_err(), Fault::Unreadable(a(A)), "an also draft withheld from the reader: the image read's fault");
    assert!(dialer.frames("publish").is_empty(), "no frame");
}

/// AN `also` DRAFT MOVED SINCE THE PANEL (skep #739): `A` re-arranges its
/// five words after the panel's reads, so at the re-read its image no
/// longer arranges its ispan whole — its `also_places` entry carries `None`
/// at that ispan (a place the client is not sure of is never guessed) and,
/// all `None`, is not sent; the re-read re-states nothing, the rendering
/// draft's placements being the diff's and `D` still arranging `A`'s ispan
/// whole; the request is sent and lands — `D` re-windowed at `A`'s ispan as
/// at its own, `A` LEFT AS IT STANDS, its words its own and a counterpart
/// through the record the shot homed in it, healed at its own next shot —
/// and the row names `A` for that record.
#[test]
fn an_also_draft_that_moved_its_ispan_since_the_panel_takes_no_place_and_is_left_as_it_stands() {
    let (world, _) = family_world();
    let (dialer, _, _, _, p) = publisher_over(world);
    let inputs = family_inputs();
    let e = enumerate(&p, &inputs).unwrap();
    assert_eq!(e.also.len(), 1);
    assert_eq!((e.also[0].draft.to_string(), e.also[0].extent, e.also[0].image.len()), (A.to_string(), 5, 1), "A imaged whole at the panel");
    let panel = panel(&p, &inputs, &e).unwrap();
    // A's words swapped about: its last two, then its first three.
    dialer.world().docs.get_mut(A).unwrap().ispans = vec![ispan(A, 4, 2), ispan(A, 1, 3)];
    let rr = reread(&p, &inputs, &e, &panel).unwrap();
    assert_eq!(rr.restatement, None, "the rendering draft's placements are the diff's; A's move is no difference");
    assert_eq!(rr.enumeration.also[0].image, vec![ImageIspan { prefix: format!("{A}.0.1"), first: 4, width: 2, ordinal: 1 }, ImageIspan { prefix: format!("{A}.0.1"), first: 1, width: 3, ordinal: 3 }], "A's image read again at the re-read");
    let Built::Request(mut request) = build(&p, &inputs, &rr.enumeration, &rr.panel, &family_confirmed()).unwrap() else { panic!("inert") };
    assert_eq!(request.places, vec![None, Some(20), Some(30), None], "D's places as before, A's ispan among them");
    assert_eq!(request.also_places, vec![AlsoPlaces { draft: a(A), places: vec![None; 4] }], "no place A is sure of: None at its ispan");
    assert!(request.frame(None).expect("the words looked through").get("also_places").is_none(), "an all-None entry is not sent");
    dialer.clear();
    let Sent::Acknowledged(ack) = send(&p, &inputs, &mut request).unwrap() else { panic!("refused") };
    let frames = dialer.frames("publish");
    assert!(frames[0].get("also_places").is_none() && frames[0]["places"].is_array(), "{}", frames[0]);
    let w = dialer.world();
    assert_eq!(w.docs[D].ispans, vec![ispan(E, 1, 34), ispan(O, 1, 5)], "D re-windowed at A's ispan as at its own");
    assert_eq!(w.docs[A].ispans, vec![ispan(A, 4, 2), ispan(A, 1, 3)], "A left as it stands");
    assert!(w.links.iter().any(|l| l.home == A && l.ty[0].0 == T_CORRESPONDENCE && l.at == ack.at), "A's record homed in A all the same");
    let row = w.rows.iter().find(|r| r.at == ack.at).expect("the publish row");
    assert_eq!(row.docs[..3], [format!("{E}.2"), D.to_string(), A.to_string()], "A named for the record homed in it");
}

/// Checks that a published `also` draft's words shown again offer nothing.
///
/// The family publication re-mints `A`'s five words as `E`'s 30..34 with a
/// bold of `D`'s on `A`'s 2..3; then `D` arranges `A`'s own words again in
/// their place — the shape `A` keeps where a shot left it as it stood. The
/// enumeration reads `A`'s record as a twin, as the twin pre-check reads
/// it: the bold reads through it onto `E`'s 31..32, which its copy covers,
/// and is not offered; no passage first written in `A` publishes, its words
/// being `E`'s already; and the request re-composes the ispan by reference
/// with `D`'s kept place, carries no entry, and the board takes it.
#[test]
fn an_also_drafts_published_words_shown_as_its_own_again_offer_nothing_their_publication_accepted() {
    let (mut world, _) = family_world();
    let bold = world.typed(D, vec![], vec![iextent(A, 2, 2)], T_STRONG);
    let (dialer, _, _, _, p) = publisher_over(world);
    let inputs = family_inputs();
    let e = enumerate(&p, &inputs).unwrap();
    let pn = panel(&p, &inputs, &e).unwrap();
    assert!(links_of(&e, &pn.formatting.marks).contains(&bold), "the premise: the bold on the line");
    let Built::Request(mut first) = build(&p, &inputs, &e, &pn, &family_confirmed()).unwrap() else { panic!("inert") };
    let Sent::Acknowledged(ack) = send(&p, &inputs, &mut first).unwrap() else { panic!("refused") };
    let e2 = ack.member.to_string();
    let shown = vec![ispan(E, 1, 29), ispan(A, 1, 5), ispan(O, 1, 5)];
    dialer.world().docs.get_mut(D).unwrap().ispans = shown.clone();
    let again = Inputs { base: Some((a(&e2), 39)), selection: shown, ..family_inputs() };
    let e = enumerate(&p, &again).unwrap();
    assert_eq!(e.twins.iter().map(|r| (r.home.to_string(), r.to.first, r.to.width)).collect::<Vec<_>>(), vec![(A.to_string(), 30, 5)], "A's record, naming A's words as E's 30..34");
    assert_eq!(e.selection, vec![ispan(E, 1, 29), ispan(E, 30, 5)], "E's words where D shows A's own; the window awaiting its answer");
    let c = candidate_at(&e, &bold);
    assert_eq!((keys_of(c), c.offered()), ((true, true, false), false), "its copy covers E's 31..32, the words A's 2..3 are");
    let pn = panel(&p, &again, &e).unwrap();
    assert_eq!(pn.inherited, vec![Inherited { draft: a(A), passages: 0 }], "no passage first written in A publishes");
    let confirmed = Confirmed { answers: BTreeMap::from([(part(2, 0), OriginAnswer::KeepPrivate)]), ..Confirmed::default() };
    let Built::Request(mut request) = build(&p, &again, &e, &pn, &confirmed).unwrap() else { panic!("inert") };
    // The change against the member the first publication minted: the ispan
    // that carries D's kept place alone, over the base's five positions
    // there.
    assert_eq!(request.ispans, vec![ispan(E, 30, 5)], "A's words by reference to the published words its record names, and no ispan the base holds in place");
    assert_eq!(request.stretches, vec![Stretch { start: 30, width: 5, count: 1 }]);
    assert_eq!(request.places, vec![Some(30)], "with D's kept place");
    assert!(request.entries.is_empty(), "{:?}", request.entries);
    let sent = send(&p, &again, &mut request).unwrap();
    assert!(matches!(&sent, Sent::Acknowledged(ack) if ack.member.to_string() == format!("{E}.3")), "{sent:?}");
    assert_eq!(dialer.world().docs[D].ispans, vec![ispan(E, 1, 34), ispan(O, 1, 5)], "D re-windowed onto E's words");
}

/// `kept_place_moved` NAMING AN `also` DRAFT: `site.addr` is the draft that
/// no longer honours the place, and the race's key is read off the feed
/// under THAT draft — the newest row under `A`, not `D`'s — so the face
/// names whose write moved `A`'s ispan; naming `D`, the newest row under `D`;
/// `stray_place_unrecorded` names the draft alike.
#[test]
fn a_kept_place_moved_in_an_also_draft_names_it_and_reads_the_race_under_it() {
    let (world, _) = family_world();
    let (dialer, _, _, _, p) = publisher_over(world);
    let inputs = family_inputs();
    let (e, panel) = enumeration_and_panel(&p, &inputs);
    let Built::Request(mut request) = build(&p, &inputs, &e, &panel, &family_confirmed()).unwrap() else { panic!("inert") };
    let refuse = |code: &str, site: Value| {
        dialer.world().refuse_next = Some(json!({"resp": "rejected", "code": code, "disposition": "permanent", "op": "publish", "site": site}));
    };
    dialer.world().rows.push(FeedRow { at: 998, op: "insert", docs: vec![D.to_string()], key: Some("cd".repeat(32).leak()) });
    dialer.world().rows.push(FeedRow { at: 999, op: "rearrange", docs: vec![A.to_string()], key: Some("ab".repeat(32).leak()) });
    refuse("kept_place_moved", json!({"index": 2, "addr": A}));
    let sent = send(&p, &inputs, &mut request).unwrap();
    assert_eq!(sent, Sent::Refused(Refusal::KeptPlaceMoved { index: 2, draft: a(A), race: Some(RaceKey { at: 999, key: Some("ab".repeat(32)), signed: false }) }), "A named, the race A's newest row");
    refuse("kept_place_moved", json!({"index": 1, "addr": D}));
    assert_eq!(send(&p, &inputs, &mut request).unwrap(), Sent::Refused(Refusal::KeptPlaceMoved { index: 1, draft: a(D), race: Some(RaceKey { at: 998, key: Some("cd".repeat(32)), signed: false }) }), "D named, the race D's newest row");
    refuse("stray_place_unrecorded", json!({"index": 2, "addr": A}));
    assert_eq!(send(&p, &inputs, &mut request).unwrap(), Sent::Refused(Refusal::OwnFault(OwnFault::StrayPlace { index: 2, draft: a(A) })));
    let before = dialer.world().position;
    assert_eq!(dialer.world().position, before, "nothing committed by a refusal");
}

// ── THE KEPT PLACES (no two overlapping) ─────────────────────────────────

/// One stretch of `doc`'s words in an image, `width` wide from `first`, at
/// V-ordinal `ordinal`.
fn image_ispan(doc: &str, first: u64, width: u64, ordinal: u64) -> ImageIspan {
    ImageIspan { prefix: format!("{doc}.0.1"), first, width, ordinal }
}

/// Checks that no held ispan takes a whole place another held ispan took.
///
/// Each row is an image, a selection and what it answers: an ispan nested in
/// another takes a place of its own whichever comes first in the selection;
/// an ispan whose every whole place lies inside another's answers the place
/// its occurrence names; a copy held twice takes the draft's occurrences in
/// V-order, in pieces past the last; and ispans no other overlaps stand where
/// they are arranged.
#[test]
fn no_held_ispan_takes_a_whole_place_another_held_ispan_took() {
    let whole = |ordinal: u64| Placement::Whole { ordinal };
    let at_20 = image_ispan(D, 1, 10, 20);
    let nested_at_30 = image_ispan(D, 5, 6, 30);
    let cells = [
        ("the enclosing ispan first", vec![at_20.clone(), nested_at_30.clone()], vec![ispan(D, 1, 10), ispan(D, 5, 6)], vec![whole(20), whole(30)]),
        ("the enclosing ispan second", vec![at_20.clone(), nested_at_30], vec![ispan(D, 5, 6), ispan(D, 1, 10)], vec![whole(30), whole(20)]),
        ("a nested ispan either side of the enclosing one", vec![image_ispan(D, 5, 6, 20), image_ispan(D, 1, 10, 26), image_ispan(D, 5, 6, 36)], vec![ispan(D, 5, 6), ispan(D, 1, 10), ispan(D, 5, 6)], vec![whole(20), whole(26), whole(36)]),
        ("nested at the enclosing ispan's start", vec![at_20.clone(), image_ispan(D, 1, 4, 30)], vec![ispan(D, 1, 10), ispan(D, 1, 4)], vec![whole(20), whole(30)]),
        ("a chain of three", vec![image_ispan(D, 1, 12, 10), image_ispan(D, 3, 6, 50), image_ispan(D, 4, 2, 100)], vec![ispan(D, 4, 2), ispan(D, 3, 6), ispan(D, 1, 12)], vec![whole(100), whole(50), whole(10)]),
        ("every whole place inside another's: the one its occurrence names", vec![at_20.clone()], vec![ispan(D, 1, 10), ispan(D, 5, 6)], vec![whole(20), whole(24)]),
        ("a copy held twice, arranged twice", vec![at_20.clone(), image_ispan(D, 1, 10, 30)], vec![ispan(D, 1, 10), ispan(D, 1, 10)], vec![whole(20), whole(30)]),
        ("a copy held twice, arranged once: the second in pieces", vec![at_20.clone()], vec![ispan(D, 1, 10), ispan(D, 1, 10)], vec![whole(20), Placement::Split(vec![(20, 1, 10)])]),
        ("runs no other overlaps", vec![image_ispan(E, 1, 19, 1), at_20.clone(), image_ispan(O, 1, 5, 30)], vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5)], vec![whole(1), whole(20), whole(30)]),
        ("an ispan in pieces takes no whole place", vec![image_ispan(D, 1, 6, 30), image_ispan(D, 7, 4, 50), image_ispan(D, 2, 2, 70)], vec![ispan(D, 1, 10), ispan(D, 2, 2)], vec![Placement::Split(vec![(30, 1, 6), (50, 7, 4), (70, 2, 2)]), whole(31)]),
        ("an ispan the image does not hold", vec![at_20], vec![ispan(D, 20, 2)], vec![Placement::Absent]),
    ];
    for (what, image, selection, want) in cells {
        assert_eq!(place_selection(&image, &selection), want, "{what}");
    }
}

/// Checks that a list keeps no two overlapping places, whichever comes
/// first: the wider ispan keeps its place, ispans of one width the first's.
#[test]
fn a_kept_places_list_holds_no_two_overlapping_places() {
    let cells = [
        ("a place enclosed, the enclosing ispan first", vec![ispan(D, 1, 10), ispan(D, 5, 6)], vec![Some(20), Some(24)], vec![Some(20), None]),
        ("a place enclosed, the enclosing ispan second", vec![ispan(D, 5, 6), ispan(D, 1, 10)], vec![Some(24), Some(20)], vec![None, Some(20)]),
        ("one place named twice", vec![ispan(D, 1, 10), ispan(D, 1, 10)], vec![Some(20), Some(20)], vec![Some(20), None]),
        ("a partial overlap: the wider keeps its place", vec![ispan(D, 1, 10), ispan(D, 5, 8)], vec![Some(20), Some(24)], vec![Some(20), None]),
        ("a partial overlap of one width: the first keeps its place", vec![ispan(D, 1, 6), ispan(D, 3, 6)], vec![Some(10), Some(12)], vec![Some(10), None]),
        ("one position in common at the narrower ispan's end", vec![ispan(D, 5, 6), ispan(D, 1, 5)], vec![Some(24), Some(20)], vec![Some(24), None]),
        ("one position in common at the narrower ispan's start", vec![ispan(D, 1, 6), ispan(D, 6, 5)], vec![Some(20), Some(25)], vec![Some(20), None]),
        ("places that touch stand", vec![ispan(D, 1, 10), ispan(D, 5, 6)], vec![Some(20), Some(30)], vec![Some(20), Some(30)]),
        ("a place beside an ispan that names none stands", vec![ispan(O, 1, 5), ispan(O, 2, 2)], vec![None, Some(31)], vec![None, Some(31)]),
        ("no place", vec![ispan(D, 1, 10), ispan(D, 5, 6)], vec![None, None], vec![None, None]),
    ];
    for (what, ispans, places, want) in cells {
        assert_eq!(disjoint_places(&ispans, &places), want, "{what}");
    }
}

/// Checks that a place inside another of its list is refused as the board
/// refuses it.
///
/// The composition places the nested ispan at its own place; a request sent
/// with that place moved inside the enclosing ispan's is refused
/// `kept_place_moved` at the later entry, the list checked over what the
/// entries before it left.
#[test]
fn a_place_inside_another_of_its_list_is_refused_kept_place_moved() {
    let (world, _) = World::base();
    let (dialer, _, _, _, p) = publisher_over(world);
    let held = vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(D, 5, 6)];
    let inputs = Inputs { selection: held.clone(), ..inputs() };
    dialer.world().docs.get_mut(D).unwrap().ispans = held;
    let e = enumerate(&p, &inputs).unwrap();
    let pn = panel(&p, &inputs, &e).unwrap();
    let Built::Request(mut request) = build(&p, &inputs, &e, &pn, &Confirmed::default()).unwrap() else { panic!("inert") };
    assert_eq!(request.places, vec![None, Some(20), Some(30)], "the nested ispan at its own place");
    request.places[2] = Some(24);
    let sent = send(&p, &inputs, &mut request).unwrap();
    assert!(matches!(sent, Sent::Refused(Refusal::KeptPlaceMoved { index: 2, .. })), "{sent:?}");
}

/// Checks that a copy held more often than the draft arranges it names no
/// second place.
///
/// The selection holds `D`'s ispan twice, the draft arranging it twice, and
/// the second copy is deleted after the panel. The re-read states it in
/// pieces at the first copy's place; the request names that place once and
/// the board re-windows `D` there alone.
#[test]
fn a_copy_held_more_often_than_the_draft_arranges_it_names_no_second_place() {
    let (world, _) = World::base();
    let (dialer, _, _, _, p) = publisher_over(world);
    let held = vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(D, 1, 10)];
    let inputs = Inputs { selection: held.clone(), ..inputs() };
    dialer.world().docs.get_mut(D).unwrap().ispans = held;
    let e = enumerate(&p, &inputs).unwrap();
    let pn = panel(&p, &inputs, &e).unwrap();
    assert_eq!(e.placed[2], Placement::Whole { ordinal: 30 }, "the premise: the second copy at its own place");
    dialer.world().docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 19), ispan(D, 1, 10)];
    let rr = reread(&p, &inputs, &e, &pn).unwrap();
    assert_eq!(rr.restatement.expect("the second copy is gone").selection, vec![(2, Placement::Split(vec![(20, 1, 10)]))]);
    let Built::Request(mut request) = build(&p, &inputs, &rr.enumeration, &rr.panel, &Confirmed::default()).unwrap() else { panic!("inert") };
    assert_eq!(request.places, vec![None, Some(20), None], "the place named once, the first copy keeping it");
    let sent = send(&p, &inputs, &mut request).unwrap();
    assert!(matches!(&sent, Sent::Acknowledged(_)), "{sent:?}");
    assert_eq!(dialer.world().docs[D].ispans, vec![ispan(E, 1, 29)], "D re-windowed at the first place alone");
}

// ── THE SECOND PLACES (PUB-3.108; the link-sets design §5.7, sweep 6 W10) ─

/// The base fixture's draft with `D`'s ten words arranged again after the
/// window: the ispan at 20 and 35.
fn doubled() -> Vec<Ispan> {
    vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5), ispan(D, 1, 10)]
}

/// Checks that a held ispan standing whole at a second place since the panel
/// is re-stated, and carried at both.
///
/// `D`'s ispan is held once; after the panel's reads the draft arranges it
/// again after the window. The confirm's re-read re-states it at both
/// places, the next re-read finds nothing moved, and the request carries
/// the ispan once per place in the draft's order, each with its own kept
/// place, so the version holds what the draft shows.
#[test]
fn a_held_ispan_arranged_at_a_second_place_is_restated_and_carried() {
    let (world, _) = World::base();
    let (dialer, _, _, _, p) = publisher_over(world);
    let inputs = inputs();
    let e = switched(None).compose(&inputs, &enumerate(&p, &inputs).unwrap());
    let first = panel(&p, &inputs, &e).unwrap();
    assert_eq!(e.placed[1], Placement::Whole { ordinal: 20 }, "the premise: one place at the panel's reads");
    dialer.world().docs.get_mut(D).unwrap().ispans = doubled();
    let again = reread(&p, &inputs, &e, &first).unwrap();
    assert_eq!(again.restatement.clone().expect("a difference").selection, vec![(1, Placement::Places(vec![20, 35]))]);
    assert_eq!(again.enumeration.selection, doubled(), "the selection as published: what the draft now arranges");
    assert_eq!(again.enumeration.region, vec![(1, 44)]);
    let settled = reread(&p, &inputs, &again.enumeration, &again.panel).unwrap();
    assert_eq!(settled.restatement, None, "nothing moved since the re-statement");
    let Built::Request(mut request) = build(&p, &inputs, &settled.enumeration, &settled.panel, &switched(None)).unwrap() else { panic!("inert") };
    assert_eq!(request.ispans, doubled(), "the ispans in the draft's order");
    assert_eq!(request.places, vec![None, Some(20), None, Some(35)], "each with its own kept place");
    let sent = send(&p, &inputs, &mut request).unwrap();
    let Sent::Acknowledged(ack) = sent else { panic!("{sent:?}") };
    let shown = vec![ispan(E, 1, 29), ispan(O, 1, 5), ispan(E, 20, 10)];
    assert_eq!(dialer.world().docs[&ack.member.to_string()].ispans, shown, "the version holds what the draft shows, the ispan on one fresh identity");
    assert_eq!(dialer.world().docs[D].ispans, shown, "the draft re-windowed at both places");
}

/// Checks that a second place moved or gone is re-stated again.
///
/// Once the re-statement shows the ispan at 20 and 35, a move of the second
/// copy is a difference, and so is its deletion, which leaves the ispan at
/// one place and the request carrying it there alone.
#[test]
fn a_second_place_moved_or_gone_is_restated_again() {
    let (world, _) = World::base();
    let (dialer, _, _, _, p) = publisher_over(world);
    let inputs = inputs();
    let e = switched(None).compose(&inputs, &enumerate(&p, &inputs).unwrap());
    let first = panel(&p, &inputs, &e).unwrap();
    dialer.world().docs.get_mut(D).unwrap().ispans = doubled();
    let again = reread(&p, &inputs, &e, &first).unwrap();
    assert!(again.restatement.is_some(), "the premise: the second place re-stated");
    dialer.world().docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5), ispan(Z, 1, 3), ispan(D, 1, 10)];
    let moved = reread(&p, &inputs, &again.enumeration, &again.panel).unwrap();
    assert_eq!(moved.restatement.expect("a difference").selection, vec![(1, Placement::Places(vec![20, 38]))], "a move of the second copy");
    dialer.world().docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5)];
    let back = reread(&p, &inputs, &moved.enumeration, &moved.panel).unwrap();
    assert_eq!(back.restatement.expect("a difference").selection, vec![(1, Placement::Whole { ordinal: 20 })], "the ispan back at one place");
    let Built::Request(request) = build(&p, &inputs, &back.enumeration, &back.panel, &switched(None)).unwrap() else { panic!("inert") };
    assert_eq!((request.ispans.clone(), request.places.clone()), (vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5)], vec![None, Some(20), None]));
}

/// Checks that a place standing when the panel opened stays out.
///
/// The selection holds `D`'s ispan once and the draft already arranges it
/// twice when the panel is read: the person selected one passage, the
/// re-read finds no difference, and the request carries the ispan at its
/// first place alone, leaving the other copy as it stands.
#[test]
fn a_place_standing_when_the_panel_opened_stays_out() {
    let (mut world, _) = World::base();
    world.docs.get_mut(D).unwrap().ispans = doubled();
    let (dialer, _, _, _, p) = publisher_over(world);
    let inputs = inputs();
    let e = switched(None).compose(&inputs, &enumerate(&p, &inputs).unwrap());
    assert_eq!(e.placed[1], Placement::Whole { ordinal: 20 }, "one place at the panel's reads, the first");
    let first = panel(&p, &inputs, &e).unwrap();
    let again = reread(&p, &inputs, &e, &first).unwrap();
    assert_eq!(again.restatement, None, "nothing moved since the panel");
    assert_eq!(again.enumeration.placed[1], Placement::Whole { ordinal: 20 });
    let Built::Request(mut request) = build(&p, &inputs, &again.enumeration, &again.panel, &switched(None)).unwrap() else { panic!("inert") };
    assert_eq!((request.ispans.clone(), request.places.clone()), (vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5)], vec![None, Some(20), None]), "the ispan the selection holds, once");
    assert!(matches!(send(&p, &inputs, &mut request).unwrap(), Sent::Acknowledged(_)));
    assert_eq!(dialer.world().docs[D].ispans, vec![ispan(E, 1, 29), ispan(O, 1, 5), ispan(D, 1, 10)], "the draft's other copy left as it stands");
}

/// Checks what a re-read finds of each held ispan's places.
///
/// Each row is a selection, the draft before the panel's reads, the draft
/// at the re-read and what the re-read places: an ispan standing at more whole
/// places than the panel's reads found takes every one no held ispan's place
/// overlaps, an ispan held twice its last copy alone, and a part of an ispan
/// copied elsewhere is none of its places.
#[test]
fn a_held_ispan_joins_every_whole_place_since_the_panel_none_overlapping_a_held_ispans() {
    let whole = |ordinal: u64| Placement::Whole { ordinal };
    let places = |ordinals: &[u64]| Placement::Places(ordinals.to_vec());
    let e_d = vec![ispan(E, 1, 19), ispan(D, 1, 10)];
    let cells = [
        ("a copy before the first place", e_d.clone(), e_d.clone(), vec![ispan(D, 1, 10), ispan(E, 1, 19), ispan(D, 1, 10)], vec![whole(11), places(&[1, 30])]),
        ("a third place", e_d.clone(), e_d.clone(), vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(D, 1, 10), ispan(D, 1, 10)], vec![whole(1), places(&[20, 30, 40])]),
        ("an ispan held twice, a third place: its last copy", vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(D, 1, 10)], vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(D, 1, 10)], vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(D, 1, 10), ispan(D, 1, 10)], vec![whole(1), whole(20), places(&[30, 40])]),
        ("a new place inside another held ispan's is not taken", vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(D, 5, 6)], vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(D, 5, 6)], vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(D, 5, 6), ispan(D, 1, 10)], vec![whole(1), places(&[20, 36]), whole(30)]),
        ("a part of the ispan copied elsewhere is no place", e_d.clone(), e_d.clone(), vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(D, 3, 5)], vec![whole(1), whole(20)]),
    ];
    for (what, selection, before, after, want) in cells {
        let (mut world, _) = World::base();
        world.docs.get_mut(D).unwrap().ispans = before;
        let (dialer, _, _, _, p) = publisher_over(world);
        let inputs = Inputs { selection, ..inputs() };
        let (e, first) = enumeration_and_panel(&p, &inputs);
        dialer.world().docs.get_mut(D).unwrap().ispans = after;
        assert_eq!(reread(&p, &inputs, &e, &first).unwrap().enumeration.placed, want, "{what}");
    }
}

/// Checks that a window at a second place takes its first place's answer at
/// both.
///
/// The window onto `O`, answered keep-private, is arranged again after the
/// panel. The re-read carries a part per place, the answer given at the
/// first standing at both, and the request sends the window at each place
/// with no kept place beside it.
#[test]
fn a_window_at_a_second_place_takes_the_first_places_answer_at_both() {
    let (world, _) = World::base();
    let (dialer, _, _, _, p) = publisher_over(world);
    let inputs = inputs();
    let e = switched(None).compose(&inputs, &enumerate(&p, &inputs).unwrap());
    let first = panel(&p, &inputs, &e).unwrap();
    dialer.world().docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5), ispan(O, 1, 5)];
    let again = reread(&p, &inputs, &e, &first).unwrap();
    assert_eq!(again.restatement.expect("a difference").selection, vec![(2, Placement::Places(vec![30, 35]))]);
    let window = again.enumeration.windows.iter().find(|w| w.ispan == 2).expect("the window");
    assert_eq!(window.parts.iter().map(|part| part.ordinal).collect::<Vec<_>>(), vec![30, 35], "a part per place");
    assert_eq!(again.enumeration.answers, BTreeMap::from([(part(2, 0), OriginAnswer::KeepPrivate), (part(2, 1), OriginAnswer::KeepPrivate)]), "the first place's answer at both");
    let confirmed = Confirmed { answers: again.enumeration.answers.clone(), ..switched(None) };
    let Built::Request(mut request) = build(&p, &inputs, &again.enumeration, &again.panel, &confirmed).unwrap() else { panic!("inert") };
    assert_eq!(request.ispans, vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5), ispan(O, 1, 5)]);
    assert_eq!(request.places, vec![None, Some(20), None, None], "a window kept private names no place");
    assert!(matches!(send(&p, &inputs, &mut request).unwrap(), Sent::Acknowledged(_)));
}

/// Checks that a held panel's re-open keeps what the re-statement showed and
/// takes no new place.
///
/// [`enumerate_again`] over a panel the re-statement left at two places
/// answers both; a third place since then waits for the confirm's re-read
/// to re-state it, as a plain [`enumerate`] of the same selection holds one.
#[test]
fn a_held_panels_re_open_keeps_the_places_shown_and_takes_no_new_one() {
    let (world, _) = World::base();
    let (dialer, _, _, _, p) = publisher_over(world);
    let inputs = inputs();
    let e = switched(None).compose(&inputs, &enumerate(&p, &inputs).unwrap());
    let first = panel(&p, &inputs, &e).unwrap();
    dialer.world().docs.get_mut(D).unwrap().ispans = doubled();
    let again = reread(&p, &inputs, &e, &first).unwrap();
    assert_eq!(enumerate_again(&p, &inputs, &again.enumeration).unwrap().placed[1], Placement::Places(vec![20, 35]), "the re-open carries what the re-statement showed");
    assert_eq!(enumerate(&p, &inputs).unwrap().placed[1], Placement::Whole { ordinal: 20 }, "a fresh open holds one");
    dialer.world().docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5), ispan(D, 1, 10), ispan(D, 1, 10)];
    assert_eq!(enumerate_again(&p, &inputs, &again.enumeration).unwrap().placed[1], Placement::Places(vec![20, 35]), "no new place joins without the re-statement");
    let rr = reread(&p, &inputs, &again.enumeration, &again.panel).unwrap();
    assert_eq!(rr.restatement.expect("a difference").selection, vec![(1, Placement::Places(vec![20, 35, 45]))], "the confirm re-states the third place");
}

/// Checks that an `also` draft's kept places ride an ispan carried at a second
/// place, by occurrence.
///
/// `A`'s ispan is held once and the rendering draft arranges it again after
/// the window, re-stated. The ispan named twice in `ispans`, `A`'s own list
/// finds each place by its occurrence, the k-th entry the k-th place; a
/// draft arranging the ispan once places only the first, left as it stands at
/// the other as at any ispan it does not arrange whole.
#[test]
fn an_also_drafts_kept_places_ride_a_second_place_by_occurrence() {
    for (a_ispans, a_places) in [(vec![ispan(A, 1, 5), ispan(A, 1, 5)], vec![None, None, Some(1), None, Some(6)]), (vec![ispan(A, 1, 5)], vec![None, None, Some(1), None, None])] {
        let (mut world, _) = family_world();
        world.docs.get_mut(A).unwrap().ispans = a_ispans;
        let (dialer, _, _, _, p) = publisher_over(world);
        let inputs = family_inputs();
        let e = family_confirmed().compose(&inputs, &enumerate(&p, &inputs).unwrap());
        let first = panel(&p, &inputs, &e).unwrap();
        dialer.world().docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(A, 1, 5), ispan(O, 1, 5), ispan(A, 1, 5)];
        let again = reread(&p, &inputs, &e, &first).unwrap();
        assert_eq!(again.restatement.clone().expect("a difference").selection, vec![(2, Placement::Places(vec![30, 40]))]);
        let Built::Request(request) = build(&p, &inputs, &again.enumeration, &again.panel, &family_confirmed()).unwrap() else { panic!("inert") };
        assert_eq!(request.ispans, vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(A, 1, 5), ispan(O, 1, 5), ispan(A, 1, 5)]);
        assert_eq!(request.places, vec![None, Some(20), Some(30), None, Some(40)]);
        assert_eq!(request.also_places, vec![AlsoPlaces { draft: a(A), places: a_places }]);
    }
}

/// Checks that an ispan carried at two places counts its merge records once and
/// is cut around them at each.
#[test]
fn an_ispan_carried_at_two_places_counts_its_merge_records_once() {
    let (dialer, _, _, _, p) = publisher_over(journal_world());
    let inputs = journal_inputs(vec![ispan(J, 1, 7)]);
    let (e, first) = enumeration_and_panel(&p, &inputs);
    dialer.world().docs.get_mut(J).unwrap().ispans = vec![ispan(J, 1, 7), ispan(J, 1, 7)];
    let again = reread(&p, &inputs, &e, &first).unwrap();
    assert_eq!(again.enumeration.placed[0], Placement::Places(vec![1, 8]), "the premise: two whole places");
    assert_eq!(again.enumeration.merge_atoms, vec![vec![3, 6]], "each atom once");
    assert_eq!(again.panel.merge_records, vec![MergeRecords { draft: a(J), n: 2 }]);
    let Built::Request(request) = build(&p, &inputs, &again.enumeration, &again.panel, &Confirmed::default()).unwrap() else { panic!("inert") };
    assert_eq!(request.places, vec![Some(1), Some(4), Some(7), Some(8), Some(11), Some(14)], "cut around the records at each place");
}

/// Checks that a window part taken by its counterpart names no place inside
/// another held window part's.
///
/// `O`'s 1..4 stand published as `E`'s 5..8. A draft arranging `O`'s five
/// words at 30 and its 2..3 again at 35 takes each part by its counterpart
/// at its own place; a draft arranging them at 30 alone names no place for
/// the nested part, the part enclosing it re-windowing its words.
#[test]
fn a_window_part_taken_by_its_counterpart_names_no_place_inside_another_held_window_parts() {
    let held = vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5), ispan(O, 2, 2)];
    let sent_ispans = vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(E, 5, 4), ispan(O, 5, 1), ispan(E, 6, 2)];
    let answers = BTreeMap::from([(part(2, 0), OriginAnswer::Counterpart), (part(2, 1), OriginAnswer::KeepPrivate), (part(3, 0), OriginAnswer::Counterpart)]);
    let cells = [
        ("arranged again at 35", held.clone(), vec![None, Some(20), Some(30), None, Some(35)], vec![ispan(E, 1, 29), ispan(E, 5, 4), ispan(O, 5, 1), ispan(E, 6, 2)]),
        ("arranged at 30 alone", held[..3].to_vec(), vec![None, Some(20), Some(30), None, None], vec![ispan(E, 1, 29), ispan(E, 5, 4), ispan(O, 5, 1)]),
    ];
    for (what, arranged, places, after) in cells {
        let (mut world, _) = World::base();
        world.docs.get_mut(D).unwrap().ispans = arranged;
        world.typed(O, vec![iextent(O, 1, 4)], vec![iextent(E, 5, 4)], T_CORRESPONDENCE);
        let (dialer, _, _, _, p) = publisher_over(world);
        let inputs = Inputs { selection: held.clone(), readable_drafts: vec![a(D), a(N), a(O)], ..inputs() };
        let e = enumerate(&p, &inputs).unwrap();
        let pn = panel(&p, &inputs, &e).unwrap();
        let confirmed = Confirmed { answers: answers.clone(), ..Confirmed::default() };
        let Built::Request(mut request) = build(&p, &inputs, &e, &pn, &confirmed).unwrap() else { panic!("{what}: inert") };
        assert_eq!(request.ispans, sent_ispans, "{what}: each named part by reference to the record's to");
        assert_eq!(request.places, places, "{what}");
        let sent = send(&p, &inputs, &mut request).unwrap();
        assert!(matches!(&sent, Sent::Acknowledged(_)), "{what}: {sent:?}");
        assert_eq!(dialer.world().docs[D].ispans, after, "{what}: D re-windowed");
    }
}

/// Checks that a by-reference piece of an ispan no list places counts no
/// record.
///
/// The twin pre-check cuts `A`'s ispan as it does a placed one, its recorded
/// piece by reference; with no list placing the ispan the piece names no
/// record for the commit to read.
#[test]
fn a_recorded_piece_of_an_ispan_no_list_places_counts_no_record() {
    let (mut world, _) = family_world();
    world.typed(A, vec![iextent(A, 2, 2)], vec![iextent(E, 40, 2)], T_CORRESPONDENCE);
    let (_dialer, _, _, _, p) = publisher_over(world);
    let unplaced = [AlsoPlaces { draft: a(A), places: vec![None] }];
    let re = twin_precheck(&p, &family_inputs(), &[ispan(A, 1, 5)], &[None], &[Some(30)], &unplaced).unwrap();
    assert_eq!(re.ispans, vec![ispan(A, 1, 1), ispan(E, 40, 2), ispan(A, 4, 2)]);
    assert_eq!(re.stray_records, vec![0, 0, 0], "no place, so no record the commit reads");
}

// ── THE MERGE RECORDS (kept private) ─────────────────────────────────────

/// `J`, a merge journal of the person's, though no list names it one: a
/// private draft holding words of its own around two merge records' atoms,
/// and an atom of another kind last — "ab", a record, "cd", a record, a
/// note — at ordinals 1 to 7, each record's link homed in `J` beside it, as
/// the merge library writes it.
const J: &str = "1.0.1.0.73";

/// The merge record kind the journal's links are typed: the account's doc
/// 1, as the shell names it.
const MERGE_KIND: &str = "1.0.1.0.1";

/// A merge record's atom, the JSON the merge library appends to a journal.
fn record_atom(retries: u64) -> String {
    json!({"type": MERGE_RECORD_TYPE, "v": 1, "rules": "merge-rules-1", "doc": E, "base": format!("{E}.1"), "sides": [], "landed": null, "claims": [], "ispans": [], "retries": retries, "gaps": [], "values": {}, "replaces": null, "by": "skep-client"}).to_string()
}

/// The base fixture with `J` beside `D`.
fn journal_world() -> World {
    let (mut w, _) = World::base();
    w.text(J, 1, "ab");
    w.atom(J, 3, &record_atom(0));
    w.text(J, 4, "cd");
    w.atom(J, 6, &record_atom(1));
    w.atom(J, 7, &json!({"type": "note", "text": "kept"}).to_string());
    w.doc(J, false, ACCOUNT, vec![ispan(J, 1, 7)]);
    for n in [3, 6] {
        w.typed(J, vec![iextent(J, n, 1)], vec![unit(&format!("{E}.1"))], MERGE_KIND);
    }
    w
}

/// `J` published as its own draft at the mint form, the whole of it held.
fn journal_inputs(selection: Vec<Ispan>) -> Inputs {
    Inputs { doc: None, mint: Some(a(ACCOUNT)), claim: true, base: None, draft: a(J), selection, notes: vec![], readable_drafts: vec![a(J)], published: vec![a(S), a(S2)], ..inputs() }
}

/// A MERGE RECORD IS NEVER PUBLISHED: `J` published at the mint form, the
/// whole of it held. The enumeration reads `J`'s atoms through their places,
/// one step after the image, and cuts the selection around the two records
/// — the note kept, a test of the atom and never a list of journals — the
/// region going by the cut; the panel counts the two under `J`; the request
/// carries no ispan and no kept place for either; the records' links, homed
/// in `J` from the atoms cut, are offered as no candidate; and after the
/// commit the member holds the words and the note alone, while `J` still
/// arranges both records by their own identity at their places, never
/// re-windowed there, and still homes both links.
#[test]
fn a_merge_record_is_never_published_and_its_journal_keeps_it_arranged() {
    let (dialer, _, _, _, p) = publisher_over(journal_world());
    let inputs = journal_inputs(vec![ispan(J, 1, 7)]);
    let record_links: Vec<String> = dialer.world().links.iter().filter(|l| l.home == J).map(|l| l.addr.clone()).collect();
    assert_eq!(record_links, [format!("{J}.0.2.1"), format!("{J}.0.2.2")], "the premise: the records' links");
    let e = enumerate(&p, &inputs).unwrap();
    assert!(e.candidates.iter().all(|c| !record_links.contains(&c.link.to_string())), "no record's link a candidate: {:?}", e.candidates);
    let steps: Vec<&str> = e.frames.iter().map(|(s, _)| *s).collect();
    assert_eq!(&steps[..2], ["image", "merge_records"], "the atoms read after the image: {steps:?}");
    assert_eq!(e.merge_atoms, vec![vec![3, 6]], "the two records, never the note");
    assert_eq!(e.selection, vec![ispan(J, 1, 2), ispan(J, 4, 2), ispan(J, 7, 1)], "the selection as published");
    assert_eq!(e.region, vec![(1, 2), (4, 2), (7, 1)]);
    assert_eq!(e.pieces(0, &inputs.selection[0]), vec![(ispan(J, 1, 2), 1), (ispan(J, 4, 2), 4), (ispan(J, 7, 1), 7)]);
    let panel = panel(&p, &inputs, &e).unwrap();
    assert_eq!(panel.merge_records, vec![MergeRecords { draft: a(J), n: 2 }]);
    let Built::Request(mut request) = build(&p, &inputs, &e, &panel, &Confirmed::default()).unwrap() else { panic!("inert") };
    assert_eq!(request.ispans, vec![ispan(J, 1, 2), ispan(J, 4, 2), ispan(J, 7, 1)], "no ispan of a record");
    assert_eq!(request.places, vec![Some(1), Some(4), Some(7)], "no kept place for one");
    let Sent::Acknowledged(ack) = send(&p, &inputs, &mut request).unwrap() else { panic!("sent") };
    let w = dialer.world();
    assert_eq!(w.docs[&ack.member.to_string()].ispans.iter().map(|r| r.width).sum::<u64>(), 5, "the member holds the words and the note alone");
    let minted: Vec<&String> = w.atoms.iter().filter(|((doc, _), _)| doc != J).map(|(_, atom)| atom).collect();
    assert!(!minted.is_empty() && minted.iter().all(|atom| !is_merge_record(atom.as_bytes())), "the note re-minted, no record: {minted:?}");
    let positions = World::expand(&w.docs[J].ispans);
    assert_eq!((positions[2].clone(), positions[5].clone()), ((a(J), 3), (a(J), 6)), "J arranges both records by their own identity at their places");
    assert!(positions.iter().enumerate().filter(|(k, _)| ![2, 5].contains(k)).all(|(_, (origin, _))| origin.to_string() != J), "the rest re-windowed onto the member's words: {positions:?}");
    let homed: Vec<&str> = w.links.iter().filter(|l| l.ty == [unit(MERGE_KIND)]).map(|l| l.home.as_str()).collect();
    assert_eq!(homed, [J, J], "the records' links homed in J alone, none re-homed in the member");
}

/// A SELECTION OF MERGE RECORDS ALONE IS REFUSED: every position held is a
/// record — `J`'s two, held as two ispans — so the enumeration answers
/// `OnlyMergeRecords` naming the rendering draft after the atoms' read,
/// nothing further read and nothing sent.
#[test]
fn a_selection_of_merge_records_alone_is_refused_before_any_link_is_read() {
    let mut world = journal_world();
    world.docs.get_mut(J).unwrap().ispans = vec![ispan(J, 3, 1), ispan(J, 6, 1)];
    let (dialer, _, _, _, p) = publisher_over(world);
    let inputs = journal_inputs(vec![ispan(J, 3, 1), ispan(J, 6, 1)]);
    assert_eq!(enumerate(&p, &inputs).unwrap_err(), Fault::OnlyMergeRecords { draft: a(J) });
    assert!(dialer.frames("find_links_v").is_empty() && dialer.frames("publish").is_empty(), "nothing read past the atoms, nothing sent: {:?}", dialer.ops());
    assert_eq!(Fault::OnlyMergeRecords { draft: a(J) }.to_string(), format!("{J} holds only merge records, and they stay private — there is nothing in it to publish"));
}

/// Checks that the re-read refuses what is left where it is merge records.
///
/// `J`'s words are deleted after the panel, its two records left. What the
/// draft still arranges of the selection is merge records alone, so the
/// re-read answers `OnlyMergeRecords`, as the first enumeration does, and
/// no request of an empty member is ever built over it (PUB-3.108; the
/// merge record's decision 7).
#[test]
fn a_reread_over_merge_records_alone_is_refused() {
    let (dialer, _, _, _, p) = publisher_over(journal_world());
    let inputs = journal_inputs(vec![ispan(J, 1, 7)]);
    let (e, first) = enumeration_and_panel(&p, &inputs);
    dialer.world().docs.get_mut(J).unwrap().ispans = vec![ispan(J, 3, 1), ispan(J, 6, 1)];
    dialer.clear();
    assert_eq!(reread(&p, &inputs, &e, &first).unwrap_err(), Fault::OnlyMergeRecords { draft: a(J) });
    assert!(dialer.frames("find_links_v").is_empty() && dialer.frames("publish").is_empty(), "nothing read past the atoms, nothing sent: {:?}", dialer.ops());
}

/// A selection the draft has wholly left is re-stated at the re-read and
/// refused at the build, an empty member never composed (PUB-3.108): the
/// base has words, so `ispans` empty is no inert request; the reread lists
/// each held ispan `Absent`, and `build` answers `SelectionNotArranged` at
/// the first with no read sent past the composition. An ispan the draft still
/// arranges keeps the request, a selection held empty is no absence.
#[test]
fn a_selection_the_draft_has_wholly_left_builds_no_empty_member() {
    let (world, _) = World::base();
    let (dialer, _, _, _, p) = publisher_over(world);
    let inputs = inputs();
    let (e, first) = enumeration_and_panel(&p, &inputs);
    // Every held ispan leaves the draft, which now holds other words alone.
    dialer.world().docs.get_mut(D).unwrap().ispans = vec![ispan(S, 1, 2)];
    let again = reread(&p, &inputs, &e, &first).unwrap();
    assert_eq!(again.restatement.clone().expect("a difference").selection, vec![(0, Placement::Absent), (1, Placement::Absent), (2, Placement::Absent)], "each held ispan re-stated absent");
    dialer.clear();
    assert_eq!(build(&p, &inputs, &again.enumeration, &again.panel, &Confirmed::default()).unwrap_err(), Fault::SelectionNotArranged { index: 0 });
    assert!(dialer.frames("publish").is_empty() && dialer.ops().is_empty(), "nothing read or sent: {:?}", dialer.ops());
    // One held ispan still arranged: the request stands, the rest left out.
    dialer.world().docs.get_mut(D).unwrap().ispans = vec![ispan(D, 1, 10), ispan(S, 1, 2)];
    let partly = reread(&p, &inputs, &e, &first).unwrap();
    let Built::Request(request) = build(&p, &inputs, &partly.enumeration, &partly.panel, &Confirmed::default()).unwrap() else { panic!("the held ispan still stands: a request") };
    assert_eq!(request.ispans, vec![ispan(D, 1, 10)]);
    // A selection held empty is no absence: `ispans` empty stands as any
    // empty shot does, the base's image differing.
    let empty = Inputs { selection: vec![], ..inputs.clone() };
    let e = enumerate(&p, &empty).unwrap();
    let held = panel(&p, &empty, &e).unwrap();
    assert!(matches!(build(&p, &empty, &e, &held, &Confirmed::default()).unwrap(), Built::Request(_)), "an empty selection is no selection left behind");
}

/// A merge record of a draft `also` names is left out of both lists: `D`
/// arranges its own ten words and `J`'s seven positions by identity, `J`
/// named `also`. The records are cut out of `J`'s held ispan and counted
/// under `J`, its words one passage, and neither the rendering draft's
/// places nor `J`'s own list carries one.
#[test]
fn a_merge_record_of_an_also_draft_is_left_out_of_both_lists() {
    let mut world = journal_world();
    world.docs.get_mut(D).unwrap().ispans = vec![ispan(D, 1, 10), ispan(J, 1, 7)];
    let (_, _, _, _, p) = publisher_over(world);
    let inputs = Inputs { also: vec![a(J)], selection: vec![ispan(D, 1, 10), ispan(J, 1, 7)], readable_drafts: vec![a(D), a(N), a(J)], ..inputs() };
    let e = enumerate(&p, &inputs).unwrap();
    assert_eq!(e.merge_atoms, vec![vec![], vec![3, 6]]);
    let panel = panel(&p, &inputs, &e).unwrap();
    assert_eq!(panel.merge_records, vec![MergeRecords { draft: a(J), n: 2 }]);
    assert_eq!(panel.inherited, vec![Inherited { draft: a(J), passages: 1 }], "J's words one passage, the records cut from it");
    let Built::Request(request) = build(&p, &inputs, &e, &panel, &Confirmed::default()).unwrap() else { panic!("inert") };
    assert_eq!(request.ispans, vec![ispan(D, 1, 10), ispan(J, 1, 2), ispan(J, 4, 2), ispan(J, 7, 1)]);
    assert_eq!(request.places, vec![Some(1), Some(11), Some(14), Some(17)], "the rendering draft's places: none at a record");
    assert_eq!(request.also_places, vec![AlsoPlaces { draft: a(J), places: vec![None, Some(1), Some(4), Some(7)] }], "J's own list: none at a record");
}

// ── THE DRAFT'S BASE ─────────────────────────────────────────────────────

/// `X` a memberless edition of the person's.
const X: &str = "1.0.1.0.92";

/// What `draft_base` answers.
type BaseRead = Result<DraftBase, Fault>;

/// The answer naming `base` as recorded, at the count `copied`.
fn recorded(base: &str, copied: u64) -> BaseRead {
    Ok(DraftBase::Recorded { base: a(base), copied })
}

/// The answer naming no base in the chain, and why.
fn unrecorded(why: Unrecorded) -> BaseRead {
    Ok(DraftBase::Unrecorded(why))
}

/// `draft_base` over `world`, `doc` and `draft`.
fn base_of(world: World, doc: &str, draft: &str) -> (Arc<Scripted>, BaseRead) {
    let (dialer, _, _, _, p) = publisher_over(world);
    let base = draft_base(&p, &a(doc), &a(draft));
    (dialer, base)
}

/// THE BASE IS THE BOARD'S RECORD (B3-S10): a draft staged from `E.1`
/// answers the base its `stage` recorded and the count the copy took, off
/// ONE read of the draft after the trunk's — no feed, no link and no extent
/// read; staged from the memberless edition, the bare document at the count
/// it held, nothing. A trunk the board holds no record of is that fault,
/// ahead of the draft's.
#[test]
fn a_staged_drafts_base_is_the_boards_record_read_once() {
    let (mut world, _) = World::base();
    let e1 = format!("{E}.1");
    world.stage(D, &e1);
    let (dialer, base) = base_of(world, E, D);
    assert_eq!(base, recorded(&e1, 19), "the recorded base and the count the copy took");
    assert_eq!(dialer.ops(), ["doc_metadata", "doc_metadata"], "two reads: no feed, no link, no extent");
    let asked: Vec<Value> = dialer.frames("doc_metadata").iter().map(|f| f["docs"][0].clone()).collect();
    assert_eq!(asked, [json!(E), json!(D)], "the trunk, then the draft");
    // The memberless edition: the bare document is its own base.
    let (mut world, _) = World::base();
    world.doc(X, true, ACCOUNT, Vec::new());
    let d2 = "1.0.1.0.93";
    world.doc(d2, false, ACCOUNT, vec![ispan(d2, 1, 3)]);
    world.stage(d2, X);
    assert_eq!(base_of(world, X, d2).1, recorded(X, 0), "doc itself while the chain is empty");
    // A trunk the board holds no record of is that fault, ahead of the rest.
    let (mut world, _) = World::base();
    world.stage(D, &e1);
    assert_eq!(base_of(world, "1.0.1.0.102", D).1, Err(Fault::NoSuchDocument(a("1.0.1.0.102"))));
}

/// NO RECORD, NO BASE — AND WHY: a draft the board records no base for is
/// unrecorded with the reason its one answer gives, never the trunk's head:
/// `D` as the fixture holds it, never staged, naming no source, is
/// `NoRecord`, and so is a draft whose source lies in `E`'s own chain with
/// no base beside it; an alternative staged from `D`, which inherits none
/// and names `D` its source, is `FreeStanding`. A base the board names
/// without its count is an answer the client cannot read, never no base
/// (SP-14).
#[test]
fn a_draft_the_board_records_no_base_for_is_unrecorded_with_its_reason() {
    let (world, _) = World::base();
    let (dialer, none) = base_of(world, E, D);
    assert_eq!(none, unrecorded(Unrecorded::NoRecord), "no record: no base, never the head");
    assert_eq!(dialer.ops(), ["doc_metadata", "doc_metadata"], "the draft read once, nothing after it");
    let (mut world, _) = World::base();
    world.docs.get_mut(D).unwrap().source = Some(format!("{E}.1"));
    assert_eq!(base_of(world, E, D).1, unrecorded(Unrecorded::NoRecord), "a source in E's own chain and no base: never staged");
    let (mut world, _) = World::base();
    let alternative = "1.0.1.0.93";
    world.doc(alternative, false, ACCOUNT, vec![ispan(D, 1, 10)]);
    world.stage(alternative, D);
    assert_eq!(base_of(world, E, alternative).1, unrecorded(Unrecorded::FreeStanding), "an alternative of an unrecorded draft stands free");
    let (mut world, _) = World::base();
    world.docs.get_mut(D).unwrap().base = Some(format!("{E}.1"));
    let unread = base_of(world, E, D).1;
    assert!(matches!(unread, Err(Fault::Shape { ref op, .. }) if op == "doc_metadata"), "a base without its count: {unread:?}");
}

/// A BASE IN ANOTHER CHAIN IS NONE OF THIS ONE: a draft staged from the
/// public set `S` answers `S` asked of `S`'s chain and `OtherChain` asked of
/// `E`'s, and so does one staged from a document whose address only begins
/// with `E`'s text — never a member of `E`'s chain.
#[test]
fn a_recorded_base_outside_the_docs_chain_is_another_chains() {
    let (mut world, _) = World::base();
    world.stage(D, S);
    assert_eq!(base_of(world, E, D).1, unrecorded(Unrecorded::OtherChain), "S is no version of E");
    let (mut world, _) = World::base();
    world.stage(D, S);
    assert_eq!(base_of(world, S, D).1, recorded(S, 7), "S's own chain: the bare document at its count");
    let (mut world, _) = World::base();
    let near = format!("{E}1");
    world.doc(&near, true, ACCOUNT, Vec::new());
    world.stage(D, &near);
    assert_eq!(base_of(world, E, D).1, unrecorded(Unrecorded::OtherChain), "{near} is no member of {E}'s chain");
}

/// THE BASE MOVES WITH EACH PUBLICATION (B3-S10): `D` staged from `E.1`
/// reads the base the fixture's request carries, publishes `E.2` off it,
/// and read again stands on `E.2` at the member's whole count — the board's
/// move read, never the source its stage copied, which stays `E.1`. A draft
/// with no base whose first publication mints its edition stands on that
/// edition's first member.
#[test]
fn a_drafts_base_moves_to_the_member_each_publication_makes() {
    let (mut world, _) = World::base();
    let e1 = format!("{E}.1");
    world.stage(D, &e1);
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (base, copied) = inputs().base.expect("the fixture's base");
    assert_eq!(draft_base(&p, &a(E), &a(D)), Ok(DraftBase::Recorded { base, copied }), "the stage's record is the request's base");
    let (_, _, mut request) = built(&dialer, board, tok, signer, &switched(Some(S2)));
    let Sent::Acknowledged(ack) = send(&p, &inputs(), &mut request).unwrap() else { panic!("acknowledged") };
    let e2 = format!("{E}.2");
    assert_eq!(ack.member.to_string(), e2);
    let whole: u64 = dialer.world().docs[&e2].ispans.iter().map(|r| r.width).sum();
    assert_eq!(draft_base(&p, &a(E), &a(D)), recorded(&e2, whole), "the member the publication made, at its whole count");
    assert_eq!(dialer.world().docs[D].source.as_deref(), Some(e1.as_str()), "the source the stage copied stays");
    // The mint form: a draft with no base stands on its edition's first member.
    let (mut world, _) = World::base();
    world.docs.get_mut(D).unwrap().ispans = vec![ispan(D, 1, 10)];
    let (_, board, signer) = open(world);
    let p = publisher(&board, tok, &signer);
    let minting = Inputs { doc: None, mint: Some(a(ACCOUNT)), base: None, selection: vec![ispan(D, 1, 10)], published: vec![a(S), a(S2)], ..inputs() };
    let (e, panel) = enumeration_and_panel(&p, &minting);
    let Built::Request(mut request) = build(&p, &minting, &e, &panel, &Confirmed::default()).unwrap() else { panic!("inert") };
    let Sent::Acknowledged(ack) = send(&p, &minting, &mut request).unwrap() else { panic!("acknowledged") };
    let edition = ack.edition.clone().expect("the edition minted");
    assert_eq!(draft_base(&p, &edition, &a(D)), Ok(DraftBase::Recorded { base: ack.member.clone(), copied: 10 }), "its first publication's member");
}

// ── THE BASE's STANDING AND THE FAMILY LEFT BEHIND ───────────────────────

/// Checks that a trunk base's standing is typed off the trunk's head
/// (D4 (a)+(b′); skep #864).
///
/// The read is one `doc_metadata` of the document, whose `head` the board
/// answers, and no `/changes` read: a draft staged from the head `E.1`
/// stands `AtHead`; once a later publication lands `E.2` it stands `Behind`
/// naming `E.2`, the same one read; a draft staged from the memberless `X`
/// stands `First`, its one read `X.1`, and once `X.1` stands
/// `SupersededFirst` naming it. A read refused otherwise is that fault,
/// never the member's absence (SP-14).
#[test]
fn each_standing_is_typed_off_the_trunks_head_or_the_first_member() {
    let (e1, e2) = (format!("{E}.1"), format!("{E}.2"));
    let (mut world, _) = World::base();
    world.stage(D, &e1);
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let asked = |dialer: &Arc<Scripted>| -> Vec<Value> { dialer.frames("doc_metadata").iter().map(|f| f["docs"].clone()).collect() };
    assert_eq!(standing(&p, &a(E), &a(&e1)), Ok(Standing::AtHead), "the trunk's head is E.1");
    assert_eq!((dialer.ops(), asked(&dialer)), (vec!["doc_metadata".to_string()], vec![json!([E])]), "ONE read, of the document, and no feed read");
    let (_, _, mut request) = built(&dialer, board, tok, signer, &switched(Some(S2)));
    let Sent::Acknowledged(ack) = send(&p, &inputs(), &mut request).unwrap() else { panic!("acknowledged") };
    assert_eq!(ack.member.to_string(), e2, "a later publication lands E.2");
    dialer.clear();
    assert_eq!(standing(&p, &a(E), &a(&e1)), Ok(Standing::Behind { head: a(&e2) }), "a trunk member follows E.1: E.2 the head");
    assert_eq!((dialer.ops(), asked(&dialer)), (vec!["doc_metadata".to_string()], vec![json!([E])]), "the same one read, however the trunk moved");
    // The bare document: the first while its chain is empty, superseded
    // once its first member stands.
    let (mut world, _) = World::base();
    world.doc(X, true, ACCOUNT, Vec::new());
    let (dialer, board, signer) = open(world);
    let p = publisher(&board, tok, &signer);
    let x1 = format!("{X}.1");
    assert_eq!(standing(&p, &a(X), &a(X)), Ok(Standing::First), "X's chain is empty");
    assert_eq!(asked(&dialer), [json!([x1])], "the bare document's read is its first member");
    dialer.world().doc(&x1, true, ACCOUNT, Vec::new());
    assert_eq!(standing(&p, &a(X), &a(X)), Ok(Standing::SupersededFirst { first: a(&x1) }), "version 1 published since");
    assert!(dialer.ops().iter().all(|op| op == "doc_metadata"), "no feed read: {:?}", dialer.ops());
    dialer.world().history_busy = SCAN_BUSY_REISSUES as usize + 1;
    assert_eq!(standing(&p, &a(X), &a(X)), Err(Fault::Busy), "a refused read is that fault, never an absent member");
}

/// Checks that the head a behind base names is the `head` one
/// `doc_metadata` answers, however far behind the base stands, and never
/// found by reading the versions past the base (skep #864).
///
/// `E.1` the base and a trunk of one member, of a hundred and of 4,097, the
/// base its first: one request each, of the document, the standing `AtHead`
/// at the trunk of one and `Behind` naming the newest member past it. A
/// reader that probes the members past the base sends more than one.
#[test]
fn the_head_a_behind_base_names_is_read_in_one_request_however_far_behind() {
    for members in [1u64, 100, 4_097] {
        let (mut world, _) = World::base();
        for k in 2..=members {
            world.doc(&format!("{E}.{k}"), true, ACCOUNT, Vec::new());
        }
        let (dialer, _, _, _, p) = publisher_over(world);
        let stands = standing(&p, &a(E), &a(&format!("{E}.1"))).expect("the standing");
        let want = if members == 1 { Standing::AtHead } else { Standing::Behind { head: a(&format!("{E}.{members}")) } };
        println!("G-MEASURE the head past the first of {members} trunk members: {} requests", dialer.ops().len());
        assert_eq!(stands, want, "{members} members");
        let asked: Vec<Value> = dialer.frames("doc_metadata").iter().map(|f| f["docs"].clone()).collect();
        assert_eq!((dialer.ops().len(), asked), (1, vec![json!([E])]), "{members} members: one read, of the document");
    }
}

/// Checks that a base past the trunk's head, and a base the trunk's head
/// equals, both stand `AtHead`, and one behind it `Behind`: the standing is
/// the comparison of the base's version with the head's, the two being
/// trunk members of the one document.
#[test]
fn a_trunk_base_stands_behind_exactly_where_the_heads_version_is_past_its_own() {
    let (mut world, _) = World::base();
    for k in 2..=5 {
        world.doc(&format!("{E}.{k}"), true, ACCOUNT, Vec::new());
    }
    let (_, _, _, _, p) = publisher_over(world);
    let head = a(&format!("{E}.5"));
    for k in 1..=4u64 {
        assert_eq!(standing(&p, &a(E), &a(&format!("{E}.{k}"))), Ok(Standing::Behind { head: head.clone() }), "E.{k} is behind E.5");
    }
    assert_eq!(standing(&p, &a(E), &head), Ok(Standing::AtHead), "the head itself");
    assert_eq!(standing(&p, &a(E), &a(&format!("{E}.10"))), Ok(Standing::AtHead), "a member the trunk has not reached is behind nothing");
}

/// THE LANDED WALK FROM THE BARE DOCUMENT (B3-S10's draft begun before
/// version 1): two drafts are staged from the memberless `X`, each holding
/// `X`'s three positions by reference and words of its own. The first's
/// shot births `X.1`, and its landed test from the walk finds it there — the
/// chain was empty at the send, the shot made its first member. The second's
/// base is still the bare document, so its shot lands as `X.1`'s DAUGHTER,
/// `X.1.1`, and its landed test from the walk finds it: the first member
/// probed and passed over (it holds the first draft's words, not the
/// second's), then the first member's daughters in order — never `X.2`, the
/// trunk's second member, which no bare-based shot mints.
#[test]
fn the_landed_walk_from_a_bare_base_finds_the_first_member_then_its_daughters_and_never_the_second_member() {
    let (first_draft, second_draft) = ("1.0.1.0.99", "1.0.1.0.100");
    let (x1, x11, x2) = (format!("{X}.1"), format!("{X}.1.1"), format!("{X}.2"));
    let (mut world, _) = World::base();
    world.text(X, 1, "xyz");
    world.doc(X, true, ACCOUNT, vec![ispan(X, 1, 3)]);
    world.text(first_draft, 1, "ab");
    world.doc(first_draft, false, ACCOUNT, vec![ispan(X, 1, 3), ispan(first_draft, 1, 2)]);
    world.text(second_draft, 1, "wxyz");
    world.doc(second_draft, false, ACCOUNT, vec![ispan(X, 1, 3), ispan(second_draft, 1, 4)]);
    for d in [first_draft, second_draft] {
        world.stage(d, X);
    }
    let (dialer, _, _, _, p) = publisher_over(world);
    let bare = |draft: &str, selection: Vec<Ispan>| Inputs { doc: Some(a(X)), base: Some((a(X), 3)), draft: a(draft), also: Vec::new(), selection, notes: Vec::new(), readable_drafts: vec![a(draft)], published: vec![a(X)], ..inputs() };
    let request_of = |inputs: &Inputs| -> Request {
        let e = enumerate(&p, inputs).expect("enumerated");
        let panel = panel(&p, inputs, &e).expect("the panel");
        let Built::Request(request) = build(&p, inputs, &e, &panel, &Confirmed::default()).expect("built") else { panic!("inert") };
        *request
    };
    // The chain empty at the send: the shot births `X.1`, and the walk
    // finds it at the first member.
    let first = bare(first_draft, vec![ispan(X, 1, 3), ispan(first_draft, 1, 2)]);
    let mut request = request_of(&first);
    let Sent::Acknowledged(ack) = send(&p, &first, &mut request).unwrap() else { panic!("acknowledged") };
    assert_eq!(ack.member.to_string(), x1, "the birth version");
    dialer.clear();
    assert!(matches!(landed(&p, &first, &request, Base::Walk).unwrap(), Verdict::Passed(Ack { ref member, via: AckVia::Walk, .. }) if member.to_string() == x1), "the walk from the bare document finds the first member the shot made");
    // The chain opened since: the second draft's shot lands as `X.1`'s
    // daughter, and the walk passes over `X.1` to find it there.
    let second = bare(second_draft, vec![ispan(X, 1, 3), ispan(second_draft, 1, 4)]);
    let mut request = request_of(&second);
    let Sent::Acknowledged(ack) = send(&p, &second, &mut request).unwrap() else { panic!("acknowledged") };
    assert_eq!(ack.member.to_string(), x11, "beside version 1, as its daughter");
    dialer.clear();
    let verdict = landed(&p, &second, &request, Base::Walk).unwrap();
    assert!(matches!(verdict, Verdict::Passed(Ack { ref member, via: AckVia::Walk, .. }) if member.to_string() == x11), "the walk finds the daughter: {verdict:?}");
    let probed: Vec<String> = dialer.frames("doc_metadata").iter().filter_map(|f| f["docs"][0].as_str().map(str::to_string)).collect();
    assert_eq!(probed.first(), Some(&x1), "the first member first: {probed:?}");
    assert!(probed.len() > 1 && probed[1..].iter().all(|d| *d == x11), "then its first daughter, and nothing else: {probed:?}");
    assert!(dialer.frames("image").iter().all(|f| f["d"].as_str() != Some(x2.as_str())) && !probed.contains(&x2), "never the trunk's second member");
    // Nothing of the second draft's landed: the walk ends at the first
    // absent daughter, `X.1.2`, not found.
    let mut other = request.clone();
    other.ispans[1] = ispan(second_draft, 2, 3);
    assert_eq!(landed(&p, &second, &other, Base::Walk).unwrap(), Verdict::NotFound);
}

/// Checks that a base under a trunk member stands behind off its address.
///
/// Two drafts are staged from the memberless `X` (skep #807; PUB-2.37,
/// PUB-2.53). The first's shot births `X.1`; the second's lands `X.1.1`,
/// version 1's daughter, and the board moves the second draft's recorded
/// base there, `X.2` absent. That base stands `Behind` naming `X.1`, never
/// `AtHead` off the read of `X.2` that finds the head (skep #864), and so
/// does a deeper base, `X.1.1.1`. The draft's next shot, a word of its own
/// added, lands `X.1.1.1`, the base's own daughter, as its standing told,
/// and mints no `X.2`; the landed walk from that base finds it among the
/// base's daughters, the trunk's next member never read. Once a trunk
/// member `X.2` stands, the base still stands `Behind`, now naming it.
#[test]
fn a_base_under_a_trunk_member_stands_behind_off_its_address_and_its_shot_lands_its_daughter() {
    let (first_draft, second_draft) = ("1.0.1.0.99", "1.0.1.0.100");
    let (x1, x11, x111, x2) = (format!("{X}.1"), format!("{X}.1.1"), format!("{X}.1.1.1"), format!("{X}.2"));
    let (mut world, _) = World::base();
    world.text(X, 1, "xyz");
    world.doc(X, true, ACCOUNT, vec![ispan(X, 1, 3)]);
    world.text(first_draft, 1, "ab");
    world.doc(first_draft, false, ACCOUNT, vec![ispan(X, 1, 3), ispan(first_draft, 1, 2)]);
    world.text(second_draft, 1, "wxyz");
    world.doc(second_draft, false, ACCOUNT, vec![ispan(X, 1, 3), ispan(second_draft, 1, 4)]);
    for d in [first_draft, second_draft] {
        world.stage(d, X);
    }
    let (dialer, _, _, _, p) = publisher_over(world);
    // One shot of the whole draft off `base`: its inputs, its request and
    // the acknowledgment.
    let shot = |draft: &str, base: (Address, u64)| -> (Inputs, Request, Ack) {
        let selection = dialer.world().docs[draft].ispans.clone();
        let inputs = Inputs { doc: Some(a(X)), base: Some(base), draft: a(draft), also: Vec::new(), selection, notes: Vec::new(), readable_drafts: vec![a(draft)], published: vec![a(X)], ..inputs() };
        let e = enumerate(&p, &inputs).expect("enumerated");
        let panel = panel(&p, &inputs, &e).expect("the panel");
        let Built::Request(mut request) = build(&p, &inputs, &e, &panel, &Confirmed::default()).expect("built") else { panic!("inert") };
        let Sent::Acknowledged(ack) = send(&p, &inputs, &mut request).expect("sent") else { panic!("acknowledged") };
        (inputs, *request, ack)
    };
    assert_eq!(shot(first_draft, (a(X), 3)).2.member.to_string(), x1, "the birth version");
    assert_eq!(shot(second_draft, (a(X), 3)).2.member.to_string(), x11, "beside version 1, as its daughter");
    assert_eq!(draft_base(&p, &a(X), &a(second_draft)), recorded(&x11, 7), "the board moved the second draft's base to the daughter it made");
    dialer.clear();
    let behind_x1 = Ok(Standing::Behind { head: a(&x1) });
    assert_eq!(standing(&p, &a(X), &a(&x11)), behind_x1, "a daughter is never the head: X.1 the head while X.2 is absent");
    assert_eq!(standing(&p, &a(X), &a(&x111)), behind_x1, "nor is a member under a daughter");
    assert_eq!(dialer.frames("doc_metadata").iter().map(|f| f["docs"].clone()).collect::<Vec<_>>(), [json!([X]), json!([X])], "the head read off the document, one read each: the base itself never read as the head");
    // The next shot off the daughter: a word of the draft's own added.
    {
        let mut w = dialer.world();
        w.text(second_draft, 5, "!");
        w.docs.get_mut(second_draft).unwrap().ispans.push(ispan(second_draft, 5, 1));
    }
    let (third, request, ack) = shot(second_draft, (a(&x11), 7));
    assert_eq!(ack.member.to_string(), x111, "the base's own daughter, as its standing told");
    assert!(!dialer.world().docs.contains_key(&x2), "no trunk member X.2 minted");
    assert_eq!(dialer.world().trunk_head.get(X), Some(&x1), "the head did not move");
    dialer.clear();
    let verdict = landed(&p, &third, &request, Base::Walk).unwrap();
    assert!(matches!(verdict, Verdict::Passed(Ack { ref member, via: AckVia::Walk, .. }) if member.to_string() == x111), "the walk finds the base's daughter: {verdict:?}");
    let probed: Vec<String> = dialer.frames("doc_metadata").iter().filter_map(|f| f["docs"][0].as_str().map(str::to_string)).collect();
    assert_eq!(probed.first(), Some(&x111), "the base's first daughter first: {probed:?}");
    assert!(!probed.contains(&x2) && dialer.frames("image").iter().all(|f| f["d"].as_str() != Some(x2.as_str())), "never the trunk's next member: {probed:?}");
    // A later trunk member standing: still behind, now naming it.
    dialer.world().doc(&x2, true, ACCOUNT, Vec::new());
    dialer.clear();
    assert_eq!(standing(&p, &a(X), &a(&x11)), Ok(Standing::Behind { head: a(&x2) }), "a daughter, and X.2 stands");
    assert_eq!(dialer.frames("doc_metadata").iter().map(|f| f["docs"].clone()).collect::<Vec<_>>(), [json!([X])], "one read of the document, its head X.2");
}

/// THE FAMILY LEFT BEHIND (skep #744): every draft `also` names, in its
/// order, then — where the publication becomes the head — every other
/// draft of the person's own list whose recorded base is the rendering
/// draft's, in the list's order, off one `doc_metadata` each: at `E.1`,
/// `AtHead`, `Q` staged from `E.1` is left behind, `N` with no base and `R`
/// on another chain's base are not, `G` the board does not hold is passed
/// over, and the rendering draft and `A`, which `also` names, are never
/// read; at `Behind` the publication lands a daughter and `also` alone is
/// answered, nothing read; at the bare document, `First`, a draft staged
/// from it is left behind. A read refused otherwise is that fault.
#[test]
fn the_family_left_behind_is_also_then_the_drafts_on_this_base_where_the_publication_heads() {
    let e1 = format!("{E}.1");
    let (q, r, g) = ("1.0.1.0.94", "1.0.1.0.95", "1.0.1.0.96");
    let (mut world, _) = family_world();
    world.stage(D, &e1);
    world.stage(A, &e1);
    world.doc(q, false, ACCOUNT, vec![ispan(E, 1, 19)]);
    world.stage(q, &e1);
    world.doc(r, false, ACCOUNT, vec![ispan(S, 1, 7)]);
    world.stage(r, S);
    let (dialer, _, tok, _, p) = publisher_over(world);
    let own = [a(D), a(N), a(q), a(A), a(r), a(g)];
    let of_e1 = |standing: &Standing, own: &[Address]| left_behind(&p, &a(E), &a(&e1), &a(D), &[a(A)], standing, own);
    assert_eq!(of_e1(&Standing::AtHead, &own), Ok(vec![a(A), a(q)]), "`also` first, then the drafts on E.1 in the list's order");
    let asked: Vec<Value> = dialer.frames("doc_metadata").iter().map(|f| f["docs"].clone()).collect();
    assert_eq!(asked, [json!([N, q, r, g])], "one list of the other drafts, never the rendering draft's or one `also` names");
    assert_eq!(dialer.ops().len(), 1, "the one read alone: {:?}", dialer.ops());
    dialer.clear();
    assert_eq!(of_e1(&Standing::Behind { head: a(&e1) }, &own), Ok(vec![a(A)]), "the head does not move: `also` alone");
    assert!(dialer.ops().is_empty(), "nothing read at Behind: {:?}", dialer.ops());
    assert_eq!(of_e1(&Standing::AtHead, &[a(OTHER)]), Err(Fault::Unreadable(a(OTHER))), "a refused read is that fault, never a draft passed over");
    // The bare document: its first member leaves the drafts staged from it.
    let (first, second) = ("1.0.1.0.97", "1.0.1.0.98");
    let (mut world, _) = World::base();
    world.doc(X, true, ACCOUNT, Vec::new());
    for d in [first, second] {
        world.doc(d, false, ACCOUNT, vec![ispan(d, 1, 3)]);
        world.stage(d, X);
    }
    let (_, board, signer) = open(world);
    let p = publisher(&board, tok, &signer);
    assert_eq!(left_behind(&p, &a(X), &a(X), &a(first), &[], &Standing::First, &[a(first), a(second)]), Ok(vec![a(second)]), "the first version leaves the bare document's other drafts behind");
}

/// The other drafts' bases are read a list: with `n` other drafts of the
/// person's own staged from the head, the family a publication at the head
/// leaves behind is read by one `doc_metadata` list a wire list's worth,
/// where a draft at a time read `n`, and every one of them is answered, in
/// the list's order. Each figure is said before any is judged.
#[test]
fn the_other_drafts_bases_are_read_a_list() {
    let e1 = format!("{E}.1");
    let mut counted = Vec::new();
    for n in [1u64, 100, 1_613, 4_097] {
        let (mut world, _) = World::base();
        world.stage(D, &e1);
        let others: Vec<String> = (0..n).map(|i| format!("1.0.1.0.{}", 1_000 + i)).collect();
        for other in &others {
            world.doc(other, false, ACCOUNT, vec![ispan(E, 1, 19)]);
            world.stage(other, &e1);
        }
        let (dialer, _, _, _, p) = publisher_over(world);
        let own: Vec<Address> = std::iter::once(a(D)).chain(others.iter().map(|o| a(o))).collect();
        let left = left_behind(&p, &a(E), &a(&e1), &a(D), &[], &Standing::AtHead, &own).expect("the family");
        let lists = dialer.frames("doc_metadata").len() as u64;
        println!("C-MEASURE the family left behind, {n} other drafts: {lists} doc_metadata of {} requests", dialer.ops().len());
        assert_eq!(left, own[1..], "{n} other drafts: every one on this base, in the list's order");
        counted.push((n, lists));
    }
    for (n, lists) in counted {
        assert_eq!(lists, n.div_ceil(4_096), "{n} other drafts: one list a wire list's worth");
    }
}

// ── THE PRIVATE RIDER (the link-sets design §5.7 (vi′); skep #894) ───────

/// THE RIDER COMPOSED FROM THE COPY: a held removal's mark of the formatting
/// types with an accept claim in the draft — `orig` the claim's `old`, the
/// mark its `new` — composes one `originals` entry, `old` the original, no
/// rest (the copy covers every word), paired with the mark; the frame
/// carries `originals: [{"old": …}]` and no `rest`; the price counts the
/// rider's list and its retraction; a citation's held removal with the same
/// claim shape composes NO entry — notes, citations and typed links keep
/// their originals — and the mark of another type is no removal's original;
/// the send is acknowledged and the world ends the original at its home,
/// retracted beside the copy, the citation's original standing.
#[test]
fn a_held_removals_original_rides_the_rider_and_ends_with_its_copy() {
    let (mut world, named) = World::base();
    let e1 = format!("{E}.1");
    // The strong mark's original in D, claimed onto `mpub`; a citation's
    // held removal with its original in N, claimed onto its copy.
    let orig = world.typed(D, vec![], vec![iextent(E, 5, 5)], T_STRONG);
    world.claim(D, &orig, &named.mpub);
    let cpub = world.typed(&e1, vec![iextent(E, 1, 3)], vec![iextent(N, 1, 2)], T_CITATION);
    world.typed(D, vec![], vec![unit(&cpub)], T_HELD_REMOVAL);
    let orig_c = world.typed(N, vec![iextent(E, 1, 3)], vec![iextent(N, 1, 2)], T_CITATION);
    world.claim(N, &orig_c, &cpub);
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, panel, mut request) = built(&dialer, board, tok, signer, &switched(None));
    let removal = |mark: &str| panel.formatting.removals.iter().find(|r| r.mark.to_string() == mark).unwrap_or_else(|| panic!("{mark}'s removal"));
    assert_eq!(removal(&named.mpub).original.as_ref().map(|o| (o.link.to_string(), o.rest.clone())), Some((orig.clone(), vec![])), "the strong mark's original, every word covered");
    assert_eq!(removal(&cpub).original, None, "a citation's held removal composes no original");
    assert_eq!(removal(&named.mpub3).original, None, "a mark with no accept claim has no original");
    assert_eq!(request.retract.len(), 3, "mpub, cpub and mpub3: {:?}", request.retract);
    assert_eq!(request.originals.len(), 1);
    assert_eq!((request.originals[0].old.to_string(), request.originals[0].rest.clone(), request.originals[0].marks.clone()), (orig.clone(), vec![], vec![a(&named.mpub)]));
    let frame = request.frame(None).expect("the words looked through");
    assert_eq!(frame["originals"], json!([{"old": orig}]), "the rider, no rest spelled");
    assert_eq!(request.price.lists[5], 1, "the rider's list counted");
    let sent = send(&p, &inputs(), &mut request).unwrap();
    assert!(matches!(sent, Sent::Acknowledged(_)), "{sent:?}");
    let w = dialer.world();
    assert!(w.links.iter().find(|l| l.addr == orig).unwrap().retracted, "the original ended at its home");
    assert!(w.links.iter().any(|l| l.home == D && l.ty[0].0 == T_RETRACTION && l.to[0].0 == orig), "its retraction tuple in D");
    assert!(w.links.iter().find(|l| l.addr == named.mpub).unwrap().retracted, "the copy retracted beside it");
    assert!(!w.links.iter().find(|l| l.addr == orig_c).unwrap().retracted, "the citation's original stands");
}

/// THE REST, COMPUTED BY IDENTITY: an original over `E`'s words 10–15 whose
/// copy covers 10–14 composes its rest, 15, as one I-span; one over a
/// record's draft words `D` 20–23 whose copy lies on the published words the
/// record maps them to, `E` 16–17, composes its rest on the DRAFT's chain,
/// `D` 22–23, through the record; the frame spells each rest in the I-span
/// form; the price carries the fresh marks; and the world writes each fresh
/// mark of the original's type over exactly the rest, in the end the
/// original holds it in, ahead of the original's retraction. The selection
/// — `E`'s words 1–12 and 16–17, the draft's own and the window — holds
/// the copies' words and leaves the rests' out, so each original is folded
/// under its copy on the selection and offered nowhere.
#[test]
fn a_cut_copys_rest_is_composed_by_identity_through_the_records_and_kept_by_a_fresh_mark() {
    let (mut world, _named) = World::base();
    let e1 = format!("{E}.1");
    let heading = world.typed(D, vec![], vec![iextent(E, 10, 6)], T_HEADING);
    let hpub = world.typed(&e1, vec![], vec![iextent(E, 10, 5)], T_HEADING);
    world.typed(D, vec![], vec![unit(&hpub)], T_HELD_REMOVAL);
    world.claim(D, &heading, &hpub);
    // On the record's draft words (D 20–23 → E 16–19): the original on D's
    // chain, its copy on E's.
    let emph = world.typed(N, vec![], vec![iextent(D, 20, 4)], T_EMPHASIS);
    let epub = world.typed(&e1, vec![], vec![iextent(E, 16, 2)], T_EMPHASIS);
    world.typed(D, vec![], vec![unit(&epub)], T_HELD_REMOVAL);
    world.claim(N, &emph, &epub);
    let (dialer, _, _, _, p) = publisher_over(world);
    // The selection publishes E's words 1–12 and 16–17 and the draft's own:
    // the copies' words, the rests left out.
    let mut inputs = inputs();
    inputs.selection = vec![ispan(E, 1, 12), ispan(E, 16, 2), ispan(D, 1, 10), ispan(O, 1, 5)];
    let e = enumerate(&p, &inputs).expect("enumerated");
    let panel = panel(&p, &inputs, &e).expect("the panel");
    // The window onto `O` is the selection's fourth ispan here.
    let mut confirmed = switched(None);
    confirmed.answers = BTreeMap::from([(part(3, 0), OriginAnswer::KeepPrivate)]);
    let built = build(&p, &inputs, &e, &panel, &confirmed).expect("built");
    let Built::Request(mut request) = built else { panic!("{built:?}") };
    let entry = |old: &str| request.originals.iter().find(|o| o.old.to_string() == old).unwrap_or_else(|| panic!("{old}'s entry: {:?}", request.originals));
    assert_eq!(entry(&heading).rest, vec![StoredIspan { chain: format!("{E}.0.1"), first: 15, width: 1 }], "the word the copy left out");
    assert_eq!(entry(&emph).rest, vec![StoredIspan { chain: format!("{D}.0.1"), first: 22, width: 2 }], "on the draft's chain, through the record");
    let frame = request.frame(None).expect("the words looked through");
    let originals = frame["originals"].as_array().unwrap();
    let spelled = |old: &str| originals.iter().find(|o| o["old"] == old).unwrap()["rest"].clone();
    assert_eq!(spelled(&heading), json!([{"start": format!("{E}.0.1.15"), "width": "1"}]));
    assert_eq!(spelled(&emph), json!([{"start": format!("{D}.0.1.22"), "width": "2"}]));
    assert_eq!(request.price_frame()["originals"], frame["originals"], "the rider rides the frame the board prices, its rests spelled: the board reads each original's stored type for the fresh mark");
    let sent = send(&p, &inputs, &mut request).unwrap();
    assert!(matches!(sent, Sent::Acknowledged(_)), "{sent:?}");
    let w = dialer.world();
    let fresh = |home: &str, ty: &str, span: (String, String)| w.links.iter().any(|l| l.home == home && !l.retracted && l.ty[0].0 == ty && l.from.is_empty() && l.to == vec![span.clone()]);
    assert!(fresh(D, T_HEADING, iextent(E, 15, 1)), "the heading's rest keeps a fresh heading in D");
    assert!(fresh(N, T_EMPHASIS, iextent(D, 22, 2)), "the emphasis's rest keeps a fresh emphasis in N, on the draft's words");
    for (original, home, ty, rest) in [(&heading, D, T_HEADING, iextent(E, 15, 1)), (&emph, N, T_EMPHASIS, iextent(D, 22, 2))] {
        assert!(w.links.iter().find(|l| l.addr == *original).unwrap().retracted, "{original} ended");
        let mark = w.links.iter().position(|l| l.home == home && l.ty[0].0 == ty && l.to == vec![rest.clone()]).unwrap();
        let retraction = w.links.iter().position(|l| l.home == home && l.ty[0].0 == T_RETRACTION && l.to.first().is_some_and(|s| s.0 == *original)).unwrap();
        assert!(mark < retraction, "{original}: the fresh mark ahead of the retraction");
    }
}

/// THE ONE RE-SIGN DROPS THE ORIGINAL WITH ITS COPY: `mpub3`'s original
/// rides the rider paired with `mpub3`; `mpub3` retracted meanwhile — a
/// skipped `retract` entry — the board's `attestation_invalid:signature`
/// makes the one re-sign drop the entry AND the original paired with it, so
/// the second frame carries neither and the publication is acknowledged;
/// an original paired with two marks rides while either does.
#[test]
fn a_skipped_copys_original_is_dropped_with_it_at_the_one_re_sign() {
    let (mut world, named) = World::base();
    let orig3 = world.typed(D, vec![], vec![iextent(E, 15, 5)], T_HEADING);
    world.claim(D, &orig3, &named.mpub3);
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, _, mut request) = built(&dialer, board, tok, signer, &switched(None));
    assert_eq!(request.originals.iter().map(|o| (o.old.to_string(), o.marks.clone())).collect::<Vec<_>>(), vec![(orig3.clone(), vec![a(&named.mpub3)])]);
    dialer.world().retract(&format!("{E}.1"), &named.mpub3);
    dialer.world().refuse_next = Some(json!({"resp": "rejected", "code": "credential_refused", "detail": "attestation_invalid:signature", "disposition": "permanent", "op": "publish"}));
    dialer.clear();
    let sent = send(&p, &inputs(), &mut request).unwrap();
    assert!(matches!(sent, Sent::Acknowledged(_)), "{sent:?}");
    assert_eq!(request.retract, vec![a(&named.mpub)], "the retracted mark's entry dropped");
    assert!(request.originals.is_empty(), "and its original with it");
    let frames = dialer.frames("publish");
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0]["originals"], json!([{"old": orig3}]), "the first frame carried the rider");
    assert!(frames[1].get("originals").is_none(), "the second carries neither the entry nor the original: {}", frames[1]);
    assert!(!dialer.world().links.iter().find(|l| l.addr == orig3).unwrap().retracted, "the original stands: the other device's take-off is where it ends");
    // Paired with two marks: dropped only with the last.
    let mut two = Request { originals: vec![OriginalEntry { old: a(&orig3), rest: vec![], marks: vec![a(&named.mpub), a(&named.mpub3)] }], ..request.clone() };
    two.retract = vec![a(&named.mpub), a(&named.mpub3)];
    two.without(&[1], &[], &[]);
    assert_eq!(two.originals.len(), 1, "one mark still rides");
    two.without(&[0], &[], &[]);
    assert!(two.originals.is_empty(), "none does");
}

// ── THE BASE AND THE FOLD (E4; the 11-08 reading) ────────────────────────

/// Publishes `F`, a published document of the person's holding twenty
/// words, into `world` — the passage the cells below quote.
fn with_f(world: &mut World) {
    world.text(F_ORIGIN, 1, "another document one");
    world.doc(F_ORIGIN, true, ACCOUNT, vec![ispan(F_ORIGIN, 1, 20)]);
}

/// Mints `E.1`, the fixture's base, after every link made so far: its
/// position moved past theirs, so each of them was made before the base.
fn base_minted_after_the_links(world: &mut World) {
    world.position += 1;
    let at = world.position;
    world.docs.get_mut(&format!("{E}.1")).unwrap().at = at;
}

/// Checks the fold's test (E4 1.1) and a row's two counts (E4 1.8).
///
/// The base `E.1` minted after the fixture's links: the note on `E`'s
/// 5..9, which `E.1` holds, is unchanged; the note on an earlier shot's
/// words, read through its record onto `E`'s 16..19, is unchanged too; a
/// note made since the base is not, nor is a link on the draft's new words,
/// and a link on words left out with its far end on kept words is. The
/// notes' row counts two unchanged and one changed, the draft's own row one
/// and two, and P3 stands. Over `E`'s 1..3 alone, whose one private link was
/// made before the base on words it holds, the own row is compact, the
/// public rows hold nothing on new words, and P3 does not stand.
#[test]
fn a_link_made_before_the_base_on_words_it_holds_is_unchanged_and_one_made_since_or_on_new_words_is_not() {
    let (mut world, named) = World::base();
    base_minted_after_the_links(&mut world);
    let since = world.typed(N, vec![iextent(E, 5, 2)], vec![iextent(N, 6, 2)], T_CITATION);
    let (_, _, _, _, p) = publisher_over(world);
    let e = enumerate(&p, &inputs()).unwrap();
    let unchanged = |link: &str| candidate_at(&e, link).unchanged;
    assert!(unchanged(&named.l1_n), "made before the base, on E's 5..9, which it holds");
    assert!(unchanged(&named.l_rt), "on the draft's earlier words, read through their record onto E's 16..19");
    assert!(unchanged(&named.left_d), "its draft words left out, its far end on E's 1..3");
    assert!(!unchanged(&since), "made since the base");
    assert!(!unchanged(&named.cite_d) && !unchanged(&named.cut_d), "on the draft's new words");
    let pn = panel(&p, &inputs(), &e).unwrap();
    let row = |home: &str| pn.rows.iter().find(|r| r.home.to_string() == home).unwrap_or_else(|| panic!("no row for {home}"));
    assert_eq!(row(N).fold, FoldCounts { unchanged: 2, changed: 1 }, "the notes: two that stayed private, one made since");
    assert_eq!(row(D).fold, FoldCounts { unchanged: 1, changed: 2 }, "the draft's own: two on its new words");
    assert!(pn.p3_stands, "a whole private row, and the formatting line's marks");
    let narrow = Inputs { selection: vec![ispan(E, 1, 3)], ..inputs() };
    let e = enumerate(&p, &narrow).unwrap();
    let pn = panel(&p, &narrow, &e).unwrap();
    let homes: Vec<String> = pn.rows.iter().map(|r| r.home.to_string()).collect();
    assert_eq!(homes, [D, S, S2], "the draft's own row and the two public sets");
    assert_eq!(pn.rows[0].fold, FoldCounts { unchanged: 1, changed: 0 }, "compact: every link stayed private when E.1 was published");
    assert!(pn.rows[0].changed_types.is_empty() && !pn.rows[0].types.is_empty() && pn.rows[0].unchanged_types == pn.rows[0].types, "a compact row: no fold of changed links, its whole fold the unchanged one: {:?}", pn.rows[0]);
    assert!(pn.formatting.marks.is_empty() && pn.formatting.job_list().is_empty(), "no mark and no removal on E's 1..3");
    assert_eq!(pn.edition_links, 0, "no re-inserted word for a link of E's to lie on");
    assert!(!pn.p3_stands, "compact rows and public rows on kept words: nothing to decide");
}

/// Asserts that a row's two folds by type split its whole fold.
///
/// Each type's two counts sum to its whole count, each far document of the
/// whole stands on at least one side and neither side names any other, and
/// each side's counts sum to what [`Row::fold`] counts on that side.
fn assert_the_two_folds_split_the_whole(row: &Row) {
    let of = |folds: &[TypeFold], ty: &str| folds.iter().find(|t| t.ty == ty).cloned();
    for whole in &row.types {
        let (changed, unchanged) = (of(&row.changed_types, &whole.ty), of(&row.unchanged_types, &whole.ty));
        let sides = changed.iter().chain(&unchanged);
        assert_eq!(sides.clone().map(|t| t.n).sum::<usize>(), whole.n, "{} counted on its two sides: {row:?}", whole.ty);
        let far: BTreeSet<&String> = sides.flat_map(|t| &t.far).collect();
        assert_eq!(far, whole.far.iter().collect(), "{} far documents on its two sides: {row:?}", whole.ty);
    }
    let sum = |folds: &[TypeFold]| folds.iter().map(|t| t.n).sum::<usize>();
    assert_eq!(FoldCounts { unchanged: sum(&row.unchanged_types), changed: sum(&row.changed_types) }, row.fold, "the two folds count what the row's fold counts: {row:?}");
    assert!(row.changed_types.iter().chain(&row.unchanged_types).all(|t| t.n > 0 && of(&row.types, &t.ty).is_some()), "a side names a type of the whole: {row:?}");
}

/// Checks that a mixed row folds its changed links apart from the rest.
///
/// E4 1.3, over the notes' row. The two notes that stayed private are
/// citations with a far end in `N`. Two more were made since the base: a
/// citation, its far end in `N` as well, and a note of a type of its own
/// with a far end on `Z`. The changed fold names both new notes alone, with
/// `Z` and without the two that stayed private; the unchanged fold names
/// those two alone; `N` stands in each, a link of each kind reaching it;
/// the whole fold is both.
#[test]
fn a_mixed_row_folds_its_changed_links_apart_from_its_unchanged_ones() {
    let (mut world, _) = World::base();
    base_minted_after_the_links(&mut world);
    world.typed(N, vec![iextent(E, 5, 2)], vec![iextent(N, 6, 2)], T_CITATION);
    world.typed(N, vec![iextent(E, 7, 2)], vec![iextent(Z, 1, 3)], T_MARK);
    let (_, _, _, _, p) = publisher_over(world);
    let e = enumerate(&p, &inputs()).unwrap();
    let pn = panel(&p, &inputs(), &e).unwrap();
    let notes = pn.rows.iter().find(|r| r.home == a(N)).expect("the notes' row");
    let fold = |ty: &str, n: usize, far: &str| TypeFold { ty: ty.into(), n, far: vec![far.into()] };
    assert_eq!(notes.fold, FoldCounts { unchanged: 2, changed: 2 }, "the premise: a mixed row");
    assert_eq!(notes.changed_types, vec![fold(T_CITATION, 1, N), fold(T_MARK, 1, Z)], "the head: the links made since alone");
    assert_eq!(notes.unchanged_types, vec![fold(T_CITATION, 2, N)], "the folded line: the links that stayed private alone");
    assert_eq!(notes.types, vec![fold(T_CITATION, 3, N), fold(T_MARK, 1, Z)], "the whole row");
    assert!(pn.rows.len() > 1, "the premise: the draft's own and the public rows besides");
    pn.rows.iter().for_each(assert_the_two_folds_split_the_whole);
}

/// Checks that a window's answer moves a link between the row's two folds.
///
/// A note from `O`'s 1..2 to `E`'s 5..6, made before the base, of a type no
/// other link of the notes' row carries. Kept private, `O`'s words stand in
/// the selection and the base never held them, so the note is changed.
/// Left out, it touches `E`'s words alone, which the base holds, so it is
/// unchanged and `O` becomes its far document. The panel read once answers
/// each composition, no frame sent.
#[test]
fn a_window_answer_moves_a_links_type_between_the_rows_two_folds_and_reads_nothing() {
    let (mut world, _) = World::base();
    let across = world.typed(N, vec![iextent(O, 1, 2)], vec![iextent(E, 5, 2)], T_MARK);
    base_minted_after_the_links(&mut world);
    let (dialer, _, _, _, p) = publisher_over(world);
    let selected = Inputs { readable_drafts: vec![a(D), a(N), a(O)], ..inputs() };
    let e = enumerate(&p, &selected).unwrap();
    let pn = panel(&p, &selected, &e).unwrap();
    dialer.clear();
    let row_under = |answer: OriginAnswer| {
        let composed = e.composed(&selected, &BTreeMap::from([(part(2, 0), answer)]), &BTreeSet::new());
        assert!(candidate_at(&composed, &across).offered(), "the premise: offered under {answer:?}");
        let re_keyed = pn.composed(&selected, &composed);
        re_keyed.rows.into_iter().find(|r| r.home == a(N)).expect("the notes' row")
    };
    let citations = TypeFold { ty: T_CITATION.into(), n: 2, far: vec![N.into()] };
    let kept = row_under(OriginAnswer::KeepPrivate);
    assert_eq!(kept.changed_types, vec![TypeFold { ty: T_MARK.into(), n: 1, far: vec![] }], "kept private: on words the base never held");
    assert_eq!(kept.unchanged_types, vec![citations.clone()], "kept private");
    assert_the_two_folds_split_the_whole(&kept);
    let left_out = row_under(OriginAnswer::Drop);
    assert_eq!(left_out.changed_types, vec![], "left out: nothing of the row is news");
    assert_eq!(left_out.unchanged_types, vec![citations, TypeFold { ty: T_MARK.into(), n: 1, far: vec![O.into()] }], "left out: on `E`'s words alone, `O` far");
    assert_the_two_folds_split_the_whole(&left_out);
    assert!(dialer.ops().is_empty(), "no frame: {:?}", dialer.ops());
}

/// Checks that a fold's far documents stand in address order.
///
/// A citation with far ends in the documents numbered 10 and 9, beside the
/// notes' own 6: the fold over the row and the fold over its changed links
/// (at this base, every link) answer 6, 9, 10, the order of the addresses
/// and not of their spellings, in which `1.0.1.0.72` stands first.
#[test]
fn a_folds_far_documents_stand_in_address_order() {
    let (mut world, _) = World::base();
    with_f(&mut world);
    world.text(A, 1, A_TEXT);
    world.doc(A, false, ACCOUNT, vec![ispan(A, 1, 5)]);
    world.typed(N, vec![iextent(E, 1, 2)], vec![iextent(F_ORIGIN, 1, 2), iextent(A, 1, 2)], T_CITATION);
    let (_, _, _, _, p) = publisher_over(world);
    let e = enumerate(&p, &inputs()).unwrap();
    let pn = panel(&p, &inputs(), &e).unwrap();
    let notes = pn.rows.iter().find(|r| r.home == a(N)).expect("the notes' row");
    let far = vec![N.to_string(), A.to_string(), F_ORIGIN.to_string()];
    assert_eq!(notes.types[0].far, far, "the whole fold");
    assert_eq!(notes.changed_types[0].far, far, "the changed fold");
    assert!(notes.unchanged_types.is_empty(), "the base older than every link: nothing unchanged");
}

/// Checks that a note on a passage first quoted at this version is news.
///
/// A note of the person's on `F`'s 1..5, made before the base `E.1`, which
/// never quoted `F`: the draft quotes the passage at this version, so the
/// note touches words the base did not hold and is not unchanged.
/// Published with its set left off, the next version's base `E.2` arranges
/// the quote, and the same note is unchanged there.
#[test]
fn a_note_on_a_passage_first_quoted_at_this_version_is_not_unchanged_and_is_at_the_next() {
    let (mut world, _) = World::base();
    with_f(&mut world);
    let note = world.typed(N, vec![iextent(F_ORIGIN, 1, 5)], vec![iextent(N, 1, 2)], T_CITATION);
    base_minted_after_the_links(&mut world);
    world.docs.get_mut(D).unwrap().ispans.push(ispan(F_ORIGIN, 1, 5));
    let (dialer, _, _, _, p) = publisher_over(world);
    let quoted = Inputs { selection: vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5), ispan(F_ORIGIN, 1, 5)], ..inputs() };
    let e = enumerate(&p, &quoted).unwrap();
    assert!(!candidate_at(&e, &note).unchanged, "`E.1` never held `F`'s words");
    let pn = panel(&p, &quoted, &e).unwrap();
    let mut confirmed = Confirmed { answers: BTreeMap::from([(part(2, 0), OriginAnswer::KeepPrivate)]), ..Confirmed::default() };
    confirmed.switches.on.insert(a(D));
    let Built::Request(mut request) = build(&p, &quoted, &e, &pn, &confirmed).unwrap() else { panic!("inert") };
    let Sent::Acknowledged(ack) = send(&p, &quoted, &mut request).unwrap() else { panic!("refused") };
    let e2 = ack.member.to_string();
    let (selection, extent) = {
        let w = dialer.world();
        (w.docs[D].ispans.clone(), w.docs[&e2].ispans.iter().map(|r| r.width).sum::<u64>())
    };
    assert!(selection.contains(&ispan(F_ORIGIN, 1, 5)), "the premise: the quote stands in the draft: {selection:?}");
    let next = Inputs { base: Some((a(&e2), extent)), selection, ..inputs() };
    let e = enumerate(&p, &next).unwrap();
    assert!(candidate_at(&e, &note).unchanged, "made before `E.2`, on words `E.2` arranges");
}

/// Checks that a cut copy's original is offered once, where its rest arrives.
///
/// A note on `F`'s 1..5, accepted while the draft quoted 1..2 alone — its
/// copy at `E.1` cut to them, `E.1` arranging them. This version quotes the
/// rest, 3..5, which no version held: the note is offered again (E4 2.1's
/// save) and the board takes it. At the next version its base `E.2`
/// arranges the whole passage, the note is offered no more, and an entry
/// pushing it again is refused `superseded` — the panel and the board
/// agreeing before the rest arrives and after.
#[test]
fn a_cut_copys_original_is_offered_at_the_version_that_first_windows_its_rest_and_not_after() {
    let (mut world, _) = World::base();
    with_f(&mut world);
    let e1 = format!("{E}.1");
    world.docs.get_mut(&e1).unwrap().ispans.push(ispan(F_ORIGIN, 1, 2));
    world.docs.get_mut(D).unwrap().ispans.push(ispan(F_ORIGIN, 1, 5));
    let note = world.typed(N, vec![iextent(F_ORIGIN, 1, 5)], vec![iextent(N, 1, 2)], T_CITATION);
    let cut = world.typed(&e1, vec![iextent(F_ORIGIN, 1, 2)], vec![iextent(N, 1, 2)], T_CITATION);
    world.claim(N, &note, &cut);
    let (dialer, _, _, _, p) = publisher_over(world);
    let quoted = Inputs { base: Some((a(&e1), 21)), selection: vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5), ispan(F_ORIGIN, 1, 5)], ..inputs() };
    let e = enumerate(&p, &quoted).unwrap();
    let c = candidate_at(&e, &note);
    assert_eq!((keys_of(c), c.offered()), ((true, false, false), true), "`F`'s 3..5 arrive at this version, and its copy reaches 1..2 alone");
    let pn = panel(&p, &quoted, &e).unwrap();
    assert!(pn.p3_stands, "a re-offered original stands P3");
    let Built::Request(mut request) = build(&p, &quoted, &e, &pn, &switched(None)).unwrap() else { panic!("inert") };
    let entry = request.entries.iter().find(|en| en.old == Some(a(&note))).expect("the note's entry");
    let f = |first: u64, width: u64| End::Spans(vec![StoredIspan { chain: format!("{F_ORIGIN}.0.1"), first, width }]);
    assert_eq!(entry.from, f(1, 5), "the whole passage");
    let Sent::Acknowledged(ack) = send(&p, &quoted, &mut request).unwrap() else { panic!("the board takes the save") };
    let e2 = ack.member.to_string();
    // The next version: a word typed, the draft re-windowed onto `E.2`.
    let (selection, extent) = {
        let mut w = dialer.world();
        assert!(w.links.iter().any(|l| l.home == e2 && l.from == vec![iextent(F_ORIGIN, 1, 5)]), "the second copy over the whole passage");
        w.text(D, 30, "!");
        let mut ispans = w.docs[D].ispans.clone();
        ispans.insert(1, ispan(D, 30, 1));
        w.docs.get_mut(D).unwrap().ispans = ispans.clone();
        (ispans, w.docs[&e2].ispans.iter().map(|r| r.width).sum::<u64>())
    };
    assert_eq!(selection, vec![ispan(E, 1, 29), ispan(D, 30, 1), ispan(O, 1, 5), ispan(F_ORIGIN, 1, 5)], "the premise");
    let next = Inputs { base: Some((a(&e2), extent)), selection, ..inputs() };
    let e = enumerate(&p, &next).unwrap();
    let c = candidate_at(&e, &note);
    let keys: Vec<(bool, bool, bool)> = c.successors.iter().map(|s| (s.published_home, s.covers, s.candidate)).collect();
    assert_eq!((keys, c.offered()), (vec![(true, true, false), (true, true, false)], false), "the base holds every word: offered no more");
    let pn = panel(&p, &next, &e).unwrap();
    let Built::Request(mut request) = build(&p, &next, &e, &pn, &switched(None)).unwrap() else { panic!("inert") };
    assert!(request.entries.iter().all(|en| en.old != Some(a(&note))), "{:?}", request.entries);
    let candidate = e.candidates.iter().position(|c| c.link.to_string() == note).expect("a candidate");
    request.entries.push(Entry { home: EntryHome::Member, from: f(1, 5), to: End::Spans(vec![StoredIspan { chain: format!("{N}.0.1"), first: 1, width: 2 }]), ty: End::Addrs(vec![T_CITATION.into()]), old: Some(a(&note)), candidate });
    let position = dialer.world().position;
    let sent = send(&p, &next, &mut request).unwrap();
    assert!(matches!(&sent, Sent::Refused(Refusal::Lineage { original, cause: LineageCause::Superseded, .. }) if *original == a(&note)), "the board refuses the re-offer the panel no longer makes: {sent:?}");
    assert_eq!(dialer.world().position, position, "nothing committed");
}

/// Checks that a placeholder's passage folds while the hole stands.
///
/// The base `E.1` arranged `O`'s 1..5 behind a placeholder, and a note on
/// `O`'s 1..2, made before it, stayed private there. Kept private again,
/// the hole stands and the note is unchanged since `E.1`. Once `O` is
/// published — its 1..4 as `F`'s 16..19 — and its counterpart fills the
/// hole, the note reads as `F`'s 16..17, which `E.1` never held: news.
#[test]
fn a_placeholders_passage_folds_while_the_hole_stands_and_not_at_the_fill() {
    let (mut world, _) = World::base();
    with_f(&mut world);
    let e1 = format!("{E}.1");
    world.docs.get_mut(&e1).unwrap().ispans.push(ispan(O, 1, 5));
    let note = world.typed(N, vec![iextent(O, 1, 2)], vec![iextent(N, 1, 2)], T_CITATION);
    base_minted_after_the_links(&mut world);
    let (dialer, _, _, _, p) = publisher_over(world);
    let held = Inputs { base: Some((a(&e1), 24)), readable_drafts: vec![a(D), a(N), a(O)], ..inputs() };
    let e = enumerate(&p, &held).unwrap();
    let kept = e.composed(&held, &BTreeMap::from([(part(2, 0), OriginAnswer::KeepPrivate)]), &BTreeSet::new());
    assert!(candidate_at(&kept, &note).unchanged, "the hole stands: `E.1` arranged these very words");
    dialer.world().typed(O, vec![iextent(O, 1, 4)], vec![iextent(F_ORIGIN, 16, 4)], T_CORRESPONDENCE);
    let e = enumerate(&p, &held).unwrap();
    assert_eq!(e.windows[0].parts.len(), 2, "the record names `O`'s 1..4");
    let filled = e.composed(&held, &BTreeMap::from([(part(2, 0), OriginAnswer::Counterpart), (part(2, 1), OriginAnswer::KeepPrivate)]), &BTreeSet::new());
    assert!(!candidate_at(&filled, &note).unchanged, "the fill: `E.1` never held `F`'s words");
    assert!(candidate_at(&filled, &note).offered(), "offered on the words readers first read now");
}

/// Checks that version ⟨k⟩ is imaged once per open.
///
/// The enumeration reads the base's position and its image; the re-read
/// keeps them, and the build's inert check compares the request against
/// that image with no `image` of its own. A base that is the bare document
/// keys nothing and is not imaged.
#[test]
fn the_base_image_is_read_once_per_open_and_kept_for_the_reread_and_the_inert_check() {
    let (mut world, _) = World::base();
    world.docs.get_mut(D).unwrap().ispans = vec![ispan(E, 1, 19)];
    for l in world.links.iter_mut().filter(|l| l.home == D) {
        l.retracted = true;
    }
    let (dialer, _, _, _, p) = publisher_over(world);
    let e1 = format!("{E}.1");
    let images_of = |doc: &str| dialer.frames("image").iter().filter(|f| f["d"].as_str() == Some(doc)).count();
    let unchanged = Inputs { selection: vec![ispan(E, 1, 19)], ..inputs() };
    let e = enumerate(&p, &unchanged).unwrap();
    assert_eq!(images_of(&e1), 1, "the enumeration's one image of the base");
    let pn = panel(&p, &unchanged, &e).unwrap();
    dialer.clear();
    let rr = reread(&p, &unchanged, &e, &pn).unwrap();
    assert_eq!(rr.enumeration.base, e.base, "the re-read keeps the open's");
    assert_eq!(build(&p, &unchanged, &rr.enumeration, &rr.panel, &Confirmed::default()).unwrap(), Built::Inert(Inert::Unchanged));
    assert_eq!(images_of(&e1), 0, "neither the re-read nor the inert check images the base again: {:?}", dialer.ops());
    let bare = Inputs { base: Some((a(E), 19)), ..unchanged };
    dialer.clear();
    let e = enumerate(&p, &bare).unwrap();
    assert_eq!((e.base.clone(), images_of(E)), (None, 0), "the bare document keys nothing");
}

// ── `E`'S OWN LINKS ON THE RE-INSERTED WORDS (§5.2; E4 1.4) ──────────────

/// Types a word at the draft's ordinal 30, arranged last, and returns inputs.
///
/// They select `E`'s 1..3, which the own row folds over, and that word, the
/// one word the shot re-inserts.
fn typed_word(world: &mut World) -> Inputs {
    world.text(D, 30, "!");
    world.docs.get_mut(D).unwrap().ispans.push(ispan(D, 30, 1));
    Inputs { selection: vec![ispan(E, 1, 3), ispan(D, 30, 1)], ..inputs() }
}

/// Checks that `E`'s own line alone stands P3 and reaches the panel.
///
/// The link-sets design §5.2; E4 1.4. Over the compact selection of the
/// fold's cell, every other input of P3 silent: with no link of `E`'s on the
/// word the draft typed the count is zero and P3 does not stand; with one
/// homed in `E.1` on it the count is one, read by one region read over that
/// word's V-span and the link's own `read_link`, and P3 stands on it alone.
/// The re-read counts it again and re-states nothing: the line writes
/// nothing.
#[test]
fn a_documents_own_link_on_re_inserted_words_alone_stands_p3() {
    let (mut world, _) = World::base();
    let selected = typed_word(&mut world);
    base_minted_after_the_links(&mut world);
    let (dialer, _, _, _, p) = publisher_over(world);
    let e = enumerate(&p, &selected).unwrap();
    let pn = panel(&p, &selected, &e).unwrap();
    assert_eq!((pn.edition_links, pn.p3_stands), (0, false), "no link of E's on the word, and nothing else to decide");
    dialer.world().typed(&format!("{E}.1"), vec![iextent(D, 30, 1)], vec![], T_CITATION);
    dialer.clear();
    let pn = panel(&p, &selected, &e).unwrap();
    assert_eq!((pn.edition_links, pn.p3_stands), (1, true), "its own line alone: {:?}", pn.frames);
    assert_eq!(pn.frames.last(), Some(&("edition_links", 2)), "one region read and the link's own read");
    assert_eq!(dialer.frames("find_links_v"), [json!({"op": "find_links_v", "d": D, "region": [{"start": "1.35", "width": "0.1"}]})], "the typed word's V-span and no other");
    let rr = reread(&p, &selected, &e, &pn).unwrap();
    assert_eq!((rr.restatement, rr.panel.edition_links), (None, 1), "counted again at the confirm, and no difference to restate");
}

/// Checks that the count reads a link before it counts it.
///
/// Each of these is homed in `E`'s chain and answered by the region read
/// over the typed word, the first two through a whole-work end on the
/// draft: the edition claim, `to` the draft; a link whose only content end
/// lies on kept words; and an edition record on the word itself, a record
/// class. None is a link on these words, so the count is zero.
#[test]
fn an_edition_claim_or_whole_work_link_is_not_counted() {
    let (mut world, _) = World::base();
    let selected = typed_word(&mut world);
    let e1 = format!("{E}.1");
    let answered =
        [world.typed(E, vec![unit(E)], vec![unit(D)], T_EDITION), world.typed(&e1, vec![unit(D)], vec![iextent(E, 1, 3)], T_CITATION), world.typed(&e1, vec![], vec![iextent(D, 30, 1)], T_EDITION)];
    base_minted_after_the_links(&mut world);
    let (dialer, _, _, _, p) = publisher_over(world);
    let e = enumerate(&p, &selected).unwrap();
    dialer.clear();
    let pn = panel(&p, &selected, &e).unwrap();
    let read: Vec<String> = dialer.frames("read_link").iter().flat_map(|f| f["links"].as_array().cloned().unwrap_or_default()).filter_map(|link| link.as_str().map(str::to_string)).collect();
    assert!(answered.iter().all(|link| read.contains(link)), "the premise: the region read answered each, homed in E's chain: {read:?}");
    assert_eq!((pn.edition_links, pn.p3_stands), (0, false), "none is a link on the typed word");
}

/// Checks that the count takes `E`'s links on re-inserted words and no other.
///
/// The draft's own link on the typed word is a row's, homed in no document
/// of `E`'s chain; a link of `E.1` on kept words lies outside the region; and
/// one on words a twin names lies on words this shot sends by reference,
/// the earlier shot having stranded it.
#[test]
fn a_draft_homed_link_or_a_link_on_kept_or_twin_words_is_not_counted() {
    let (mut world, _) = World::base();
    let e1 = format!("{E}.1");
    world.text(D, 20, "abcd");
    world.docs.get_mut(D).unwrap().ispans.push(ispan(D, 20, 4));
    let selected = Inputs { selection: vec![ispan(E, 1, 3), ispan(D, 20, 4), ispan(D, 30, 1)], ..typed_word(&mut world) };
    world.typed(D, vec![iextent(D, 30, 1)], vec![], T_CITATION);
    world.typed(&e1, vec![iextent(E, 1, 3)], vec![], T_CITATION);
    world.typed(&e1, vec![iextent(D, 20, 4)], vec![], T_CITATION);
    let (_, _, _, _, p) = publisher_over(world);
    let e = enumerate(&p, &selected).unwrap();
    assert!(e.twins.iter().any(|r| r.from.first == 20), "the premise: the record names the draft's 20..23");
    let pn = panel(&p, &selected, &e).unwrap();
    assert_eq!(pn.frames.last(), Some(&("edition_links", 1)), "one region read, over the typed word alone");
    assert_eq!(pn.edition_links, 0);
}

/// Checks that the stretch a twin leaves of a held ispan is read at its place.
///
/// A held ispan of the draft whose first four words a record names: only its
/// rest is re-inserted, at the ispan's place past the words the twin takes,
/// and a link of `E.1` on that rest is counted.
#[test]
fn the_stretch_past_a_twin_is_read_at_its_own_place() {
    let (mut world, _) = World::base();
    world.text(D, 20, "abcdefgh");
    world.docs.get_mut(D).unwrap().ispans.push(ispan(D, 20, 8));
    world.typed(&format!("{E}.1"), vec![iextent(D, 26, 1)], vec![], T_CITATION);
    let selected = Inputs { selection: vec![ispan(E, 1, 3), ispan(D, 20, 8)], ..inputs() };
    let (dialer, _, _, _, p) = publisher_over(world);
    let e = enumerate(&p, &selected).unwrap();
    dialer.clear();
    let pn = panel(&p, &selected, &e).unwrap();
    assert_eq!(pn.edition_links, 1, "the link on the rest of the ispan");
    assert_eq!(dialer.frames("find_links_v"), [json!({"op": "find_links_v", "d": D, "region": [{"start": "1.39", "width": "0.4"}]})], "the ispan's place, 35, past the twin's four words");
}

/// Checks that a link two frames of the region read answer counts once.
///
/// One draft ispan holds 4,097 selected single words, each between two words
/// left out, so the region is one span past the wire's list cap and is read
/// in two frames; one link of `E.1` has an end on the first selected word
/// and an end on the last.
#[test]
fn a_link_two_region_frames_answer_counts_once() {
    let (mut world, _) = World::base();
    let words = MAX_WIRE_LIST as u64 + 1;
    world.text(D, 1000, &"x".repeat(2 * words as usize));
    world.docs.get_mut(D).unwrap().ispans.push(ispan(D, 1000, 2 * words));
    world.typed(&format!("{E}.1"), vec![iextent(D, 1000, 1), iextent(D, 1000 + 2 * (words - 1), 1)], vec![], T_CITATION);
    let selection: Vec<Ispan> = (0..words).map(|k| ispan(D, 1000 + 2 * k, 1)).collect();
    let selected = Inputs { selection, ..inputs() };
    let (dialer, _, _, _, p) = publisher_over(world);
    let e = enumerate(&p, &selected).unwrap();
    dialer.clear();
    let pn = panel(&p, &selected, &e).unwrap();
    let regions: Vec<usize> = dialer.frames("find_links_v").iter().map(|f| f["region"].as_array().unwrap().len()).collect();
    assert_eq!(regions, [MAX_WIRE_LIST, 1], "the premise: two frames, one end in each");
    assert_eq!(pn.edition_links, 1, "one link, whichever frames answer it");
}

/// Checks that a window's answer moves neither the count nor the board.
///
/// The count is the open's: an answer composes a window's words and never
/// a named draft's, so the panel re-decided under any answer holds it, and
/// P3 with it, with no frame.
#[test]
fn a_window_answer_leaves_the_count_and_reads_nothing() {
    let (mut world, _) = World::base();
    let selected = Inputs { selection: vec![ispan(E, 1, 3), ispan(O, 1, 5), ispan(D, 30, 1)], ..typed_word(&mut world) };
    world.typed(&format!("{E}.1"), vec![iextent(D, 30, 1)], vec![], T_CITATION);
    base_minted_after_the_links(&mut world);
    let (dialer, _, _, _, p) = publisher_over(world);
    let e = enumerate(&p, &selected).unwrap();
    let pn = panel(&p, &selected, &e).unwrap();
    assert_eq!(pn.edition_links, 1, "awaiting the answer");
    dialer.clear();
    for answer in [OriginAnswer::KeepPrivate, OriginAnswer::Drop] {
        let composed = e.composed(&selected, &BTreeMap::from([(part(1, 0), answer)]), &BTreeSet::new());
        let re_keyed = pn.composed(&selected, &composed);
        assert_eq!((re_keyed.edition_links, re_keyed.p3_stands), (1, true), "under {answer:?}");
    }
    assert!(dialer.ops().is_empty(), "no frame: {:?}", dialer.ops());
}

/// Checks that the count sends nothing where no line can stand.
///
/// At the mint form no `E` stands yet; a selection of `E`'s words holds no
/// named draft's; and a selection of the words a twin names sends them all
/// by reference. Each counts zero with no region read of its own.
#[test]
fn no_frame_at_the_mint_form_or_with_no_re_inserted_words() {
    let (mut world, _) = World::base();
    world.text(D, 20, "abcd");
    world.docs.get_mut(D).unwrap().ispans.push(ispan(D, 20, 4));
    let (_, _, _, _, p) = publisher_over(world);
    let minting = Inputs { doc: None, mint: Some(a(ACCOUNT)), claim: true, base: None, selection: vec![ispan(D, 1, 10)], published: vec![a(S), a(S2)], ..inputs() };
    let kept = Inputs { selection: vec![ispan(E, 1, 3)], ..inputs() };
    let twin_named = Inputs { selection: vec![ispan(D, 20, 4)], ..inputs() };
    for (cell, inputs) in [("the mint form", minting), ("E's words alone", kept), ("the twin's words alone", twin_named)] {
        let e = enumerate(&p, &inputs).unwrap();
        let pn = panel(&p, &inputs, &e).unwrap();
        assert!(pn.edition_links == 0 && pn.frames.iter().all(|(step, _)| *step != "edition_links"), "{cell}: {:?}", pn.frames);
    }
}

/// An image of `ispans` ispans, each `width` positions wide, no two I-adjacent.
fn image_of(ispans: u64, width: u64) -> Vec<ImageIspan> {
    (0..ispans).map(|k| ImageIspan { prefix: format!("{D}.0.1"), first: 1 + 2 * width * k, width, ordinal: 1 + width * k }).collect()
}

/// Returns how many ispans of `image` the spans of `part` reach, as a board
/// counts a region: an ispan a span clips one, an ispan two spans reach two.
///
/// The count is made the long way, every ispan asked of every span, so it
/// shares nothing with the cut it judges.
fn resolved_by(image: &[ImageIspan], part: &[(u64, u64)]) -> usize {
    part.iter().map(|&(from, width)| image.iter().filter(|ispan| ispan.ordinal < from + width && from < ispan.ordinal + ispan.width).count()).sum()
}

/// Holds one cut of `region` to what `region_parts` promises of it.
///
/// Every part is within the bound's ispans and spans, the parts hold the
/// region's positions exactly and in order, a span is cut only where an ispan
/// of the image ends, and the parts number no more than the card's bound.
fn check_the_cut(case: &str, image: &[ImageIspan], region: &[(u64, u64)], bound: RegionBound) -> Vec<Vec<(u64, u64)>> {
    let parts = region_parts(image, region, bound);
    let ispan_ends: BTreeSet<u64> = image.iter().map(|ispan| ispan.ordinal + ispan.width).collect();
    let span_ends: BTreeSet<u64> = region.iter().map(|(from, width)| from + width).collect();
    for (k, part) in parts.iter().enumerate() {
        assert!(!part.is_empty() && part.len() <= bound.spans, "{case}: part {k} carries {} spans, the bound {}", part.len(), bound.spans);
        let resolved = if image.len() * part.len() <= 1 << 22 { resolved_by(image, part) } else { part.iter().map(|&(from, width)| image.partition_point(|ispan| ispan.ordinal < from + width) - image.partition_point(|ispan| ispan.ordinal + ispan.width <= from)).sum() };
        assert!(resolved <= bound.ispans, "{case}: part {k} resolves {resolved} ispans, the bound {}", bound.ispans);
        assert!(part.iter().all(|(_, width)| *width > 0), "{case}: part {k} holds a span of no position");
        // A part ends inside a span only where an ispan of the image ends.
        let (last_from, last_width) = part[part.len() - 1];
        let end = last_from + last_width;
        assert!(span_ends.contains(&end) || ispan_ends.contains(&end), "{case}: part {k} ends at {end}, inside an ispan");
    }
    let held: Vec<(u64, u64)> = parts.iter().flatten().copied().collect();
    assert!(held.windows(2).all(|pair| pair[0].0 + pair[0].1 <= pair[1].0), "{case}: the parts' spans ascend and hold no position twice");
    assert_eq!(merged(held.clone()), merged(region.to_vec()), "{case}: the parts hold the region's positions and no other");
    assert_eq!(held.iter().map(|(_, width)| width).sum::<u64>(), region.iter().map(|(_, width)| width).sum::<u64>(), "{case}: each position once");
    let (r, s) = (resolved_total(image, region), region.len());
    let most = if s == 0 { 0 } else { r.div_ceil(bound.ispans).max(1) + s.div_ceil(bound.spans) - 1 };
    assert!(parts.len() <= most, "{case}: {} parts, the card's bound {most} ({r} ispans, {s} spans)", parts.len());
    parts
}

/// Returns how many ispans `region` resolves over `image`, by a search a span.
fn resolved_total(image: &[ImageIspan], region: &[(u64, u64)]) -> usize {
    region.iter().map(|&(from, width)| image.partition_point(|ispan| ispan.ordinal < from + width) - image.partition_point(|ispan| ispan.ordinal + ispan.width <= from)).sum()
}

/// THE CUT. A region is cut into parts a board answers: over images of 1,
/// 4,096, 4,097 and 65,536 ispans, and regions of one span, of many adjacent
/// spans and of more than 4,096 scattered spans deep in the longest draft,
/// every part resolves at most the bound's ispans and carries at most the
/// bound's spans, the parts hold the region exactly, and they number no
/// more than the card states — at the board's bound, and at bounds where
/// the ispans and the spans bind apart.
#[test]
fn a_region_is_cut_into_parts_within_the_ispans_and_the_spans_a_board_answers() {
    let board = RegionBound::BOARD;
    assert_eq!((board.ispans, board.spans), (1 << 12, MAX_WIRE_LIST), "the board's two numbers");
    let budget = board.ispans as u64;
    for ispans in [1u64, budget, budget + 1, 1 << 16] {
        let image = image_of(ispans, 3);
        let extent = 3 * ispans;
        // The whole draft: one span, a part for every budget of ispans.
        let whole = check_the_cut(&format!("{ispans} ispans, whole"), &image, &[(1, extent)], board);
        assert_eq!(whole.len() as u64, ispans.div_ceil(budget), "{ispans} ispans: ⌈ispans ÷ budget⌉ parts of the whole draft");
        if ispans <= budget {
            assert_eq!(whole, [vec![(1, extent)]], "{ispans} ispans: within the budget the region is its own one part");
        } else {
            assert_eq!(whole[0], [(1, 3 * budget)], "{ispans} ispans: the first part ends where its last ispan does");
        }
        // Many adjacent spans, two ispans each: every span a span of its part.
        let adjacent: Vec<(u64, u64)> = (0..ispans / 2).map(|k| (1 + 6 * k, 6)).collect();
        let parts = check_the_cut(&format!("{ispans} ispans, adjacent"), &image, &adjacent, board);
        assert_eq!(parts.len() as u64, (ispans / 2 * 2).div_ceil(budget), "{ispans} ispans: the adjacent spans' ispans, a budget a part");
        // A span opening and closing inside ispans: the clipped ispans count.
        if ispans > 1 {
            check_the_cut(&format!("{ispans} ispans, clipped"), &image, &[(2, extent - 2)], board);
        }
    }
    // More than 4,096 scattered spans deep in a 65,536-ispan draft: one
    // position of every sixth ispan, from the 20,000th ispan on.
    let image = image_of(1 << 16, 3);
    let scattered: Vec<(u64, u64)> = (0..5_000u64).map(|k| (3 * (20_000 + 6 * k) + 2, 1)).collect();
    let parts = check_the_cut("scattered", &image, &scattered, board);
    assert_eq!(parts.iter().map(Vec::len).collect::<Vec<_>>(), [MAX_WIRE_LIST, 5_000 - MAX_WIRE_LIST], "a span resolves an ispan, so the two bounds are met together");
    // The spans bound on its own, where the ispans do not bind: every part of
    // the scattered region is held to the spans one frame carries.
    let roomy = RegionBound { ispans: 1 << 16, spans: MAX_WIRE_LIST };
    let parts = check_the_cut("scattered, roomy ispans", &image, &scattered, roomy);
    assert_eq!(parts.iter().map(Vec::len).collect::<Vec<_>>(), [MAX_WIRE_LIST, 5_000 - MAX_WIRE_LIST], "the spans' cap cuts where the ispans' does not");
    // And at the board's own bound, over spans the image holds no ispan of:
    // they resolve no ispan, and are still a frame's spans.
    let past: Vec<(u64, u64)> = (0..5_000u64).map(|k| (3 * (1 << 16) + 10 + 2 * k, 1)).collect();
    let parts = check_the_cut("past the image", &image, &past, board);
    assert_eq!(parts.iter().map(Vec::len).collect::<Vec<_>>(), [MAX_WIRE_LIST, 5_000 - MAX_WIRE_LIST], "spans no ispan counts for are capped as spans");
    // Small bounds, where a span is cut many times and both bounds bind.
    let image = image_of(40, 5);
    for bound in [RegionBound { ispans: 1, spans: 1 }, RegionBound { ispans: 3, spans: 2 }, RegionBound { ispans: 7, spans: 3 }, RegionBound { ispans: 64, spans: 2 }] {
        for region in [vec![(1, 200)], vec![(3, 11), (20, 1), (22, 40), (90, 2), (93, 100)], (0..40).map(|k| (5 * k + 2, 2)).collect(), vec![(198, 30)], vec![(500, 4), (600, 1)]] {
            check_the_cut(&format!("{bound:?} over {region:?}"), &image, &region, bound);
        }
    }
    let cut = region_parts(&image, &[(3, 11)], RegionBound { ispans: 2, spans: 9 });
    assert_eq!(cut, [vec![(3, 8)], vec![(11, 3)]], "ispans 1–2 clipped at 3, then ispan 3 to the span's end: cut where ispan 2 ends");
    assert!(region_parts(&image, &[], board).is_empty() && region_parts(&image, &[(7, 0)], board).is_empty(), "no position, no part");
    assert_eq!(region_parts(&[], &[(1, 9)], board), [vec![(1, 9)]], "no image: the span is one part, resolving nothing");
}

/// THE JOIN. The parts' answers are one answer: every address once, in
/// address order — a component a number, never its text, and an address
/// before the addresses under it — whichever part answered it.
#[test]
fn the_parts_answers_join_into_each_address_once_in_address_order() {
    let text = |list: &[&str]| -> Vec<String> { list.iter().map(ToString::to_string).collect() };
    let first = text(&["1.0.1.0.67.0.2.2", "1.0.1.0.67.0.2.9", "1.0.1.0.67.0.2.10", "1.0.1.0.68.0.2.1"]);
    let second = text(&["1.0.1.0.67.0.2.9", "1.0.1.0.67.0.2.100", "1.0.1.0.68.0.2.1", "1.0.1.0.68.1.0.2.1"]);
    let third = text(&["1.0.1.0.9.0.2.4", "1.0.1.0.67.0.2.10", "18446744073709551616.0.1.0.1.0.2.1"]);
    assert_eq!(
        joined(vec![first.clone(), second, third, Vec::new()]),
        text(&["1.0.1.0.9.0.2.4", "1.0.1.0.67.0.2.2", "1.0.1.0.67.0.2.9", "1.0.1.0.67.0.2.10", "1.0.1.0.67.0.2.100", "1.0.1.0.68.0.2.1", "1.0.1.0.68.1.0.2.1", "18446744073709551616.0.1.0.1.0.2.1"]),
    );
    assert_eq!(joined(vec![first.clone()]), first, "one answer in order is itself");
    assert!(joined(Vec::new()).is_empty());
}

/// THE PARTS ARE THE ONE READ, at the scripted board. A draft of sixty ispans
/// with links of the person's on many of them — one whose ends lie in two
/// parts, one on the last ispan alone, one of another account's — read as one
/// region and read in parts under bounds that cut it many ways: the joined
/// answer is the one read's, address for address, a frame a part.
#[test]
fn a_region_read_in_parts_answers_what_one_read_answers() {
    let (mut world, _) = World::base();
    let ispans = 60u64;
    // Sixty one-word ispans of `D`, no two I-adjacent, after the fixture's own.
    let first_ordinal = 1 + world.docs[D].ispans.iter().map(|r| r.width).sum::<u64>();
    for k in 0..ispans {
        world.text(D, 2_000 + 2 * k, "w");
        world.docs.get_mut(D).unwrap().ispans.push(ispan(D, 2_000 + 2 * k, 1));
    }
    let word = |k: u64| iextent(D, 2_000 + 2 * k, 1);
    let straddler = world.typed(N, vec![word(3)], vec![word(41)], T_CITATION);
    let last = world.typed(N, vec![word(ispans - 1)], vec![], T_CITATION);
    for k in (0..ispans).step_by(7) {
        world.typed(S, vec![word(k)], vec![], T_CITATION);
    }
    let unread = world.typed(OTHER, vec![word(5)], vec![], T_CITATION);
    let (dialer, _, _, _, p) = publisher_over(world);
    let door = Door::new(p.board, p.token);
    let image = door.image(D, 1, first_ordinal + ispans - 1).unwrap();
    let region = vec![(first_ordinal, ispans)];
    let one = door.addrs(D, &frames::find_links_v(D, &region)).unwrap();
    assert!(one.contains(&straddler) && one.contains(&last) && !one.contains(&unread), "the premise: {one:?}");
    let in_address_order = joined(vec![one.clone()]);
    for bound in [RegionBound { ispans: 1, spans: 1 }, RegionBound { ispans: 7, spans: 4 }, RegionBound { ispans: 16, spans: 2 }, RegionBound { ispans: 59, spans: 9 }] {
        dialer.clear();
        let parts = region_parts(&image, &region, bound);
        let read = door.region_addrs(D, &image, &region, bound).unwrap();
        assert_eq!(read, in_address_order, "{bound:?}: the parts' answer is the one read's, each address once");
        assert_eq!(dialer.frames("find_links_v").len(), parts.len(), "{bound:?}: a frame a part");
        assert!(parts.len() > 1, "{bound:?}: the region falls in several parts");
    }
    // A scattered region: every third word, the straddler's two among them.
    let scattered: Vec<(u64, u64)> = (0..ispans).step_by(3).map(|k| (first_ordinal + k, 1)).chain([(first_ordinal + 41, 1)]).collect();
    let scattered = merged(scattered);
    let one = joined(vec![door.addrs(D, &frames::find_links_v(D, &scattered)).unwrap()]);
    let read = door.region_addrs(D, &image, &scattered, RegionBound { ispans: 4, spans: 3 }).unwrap();
    assert_eq!(read, one, "a region of many spans, in parts of three");
    // One part: the one frame over the region's own spans, its answer as
    // the board served it.
    dialer.clear();
    let whole = door.region_addrs(D, &image, &region, RegionBound::BOARD).unwrap();
    assert_eq!(dialer.frames("find_links_v"), [frames::find_links_v(D, &region)], "within the bound: one frame, the region as it stands");
    assert_eq!(whole, door.addrs(D, &frames::find_links_v(D, &region)).unwrap());
    dialer.clear();
    assert!(door.region_addrs(D, &image, &[], RegionBound::BOARD).unwrap().is_empty() && dialer.ops().is_empty(), "no span: nothing sent");
}

/// THE OPEN PAST THE BUDGET, at the scripted board, which refuses a region
/// read past 4,096 ispans as a board does: a draft of 4,097 ispans of its own
/// is enumerated in two region reads and its panel counts the edition's
/// links on its words, one on the last ispan among them; one frame over the
/// same region is refused `image_too_large`.
#[test]
fn a_draft_past_the_ispan_budget_is_enumerated_and_its_panel_read_in_parts() {
    let (mut world, _) = World::base();
    let ispans = RegionBound::BOARD.ispans as u64 + 1;
    world.docs.get_mut(D).unwrap().ispans.clear();
    for k in 0..ispans {
        world.text(D, 5_000 + 2 * k, "w");
        world.docs.get_mut(D).unwrap().ispans.push(ispan(D, 5_000 + 2 * k, 1));
    }
    let word = |k: u64| iextent(D, 5_000 + 2 * k, 1);
    let straddler = world.typed(N, vec![word(0)], vec![word(ispans - 1)], T_CITATION);
    let on_the_last = world.typed(N, vec![word(ispans - 1)], vec![], T_CITATION);
    world.typed(&format!("{E}.1"), vec![word(ispans - 1)], vec![], T_CITATION);
    world.typed(&format!("{E}.1"), vec![word(2)], vec![word(ispans - 2)], T_CITATION);
    let selection: Vec<Ispan> = (0..ispans).map(|k| ispan(D, 5_000 + 2 * k, 1)).collect();
    let selected = Inputs { selection, ..inputs() };
    let (dialer, _, _, _, p) = publisher_over(world);
    let e = enumerate(&p, &selected).unwrap();
    assert_eq!(e.region, [(1, ispans)], "the premise: one span holding every ispan");
    let find: Vec<usize> = dialer.frames("find_links_v").iter().map(|f| f["region"].as_array().unwrap().len()).collect();
    assert_eq!((find, e.frames.iter().find(|(step, _)| *step == "find_links_v")), (vec![1, 1], Some(&("find_links_v", 2))), "two parts, a span each");
    let offered: BTreeSet<String> = e.candidates.iter().map(|c| c.link.to_string()).collect();
    assert!(offered.contains(&straddler) && offered.contains(&on_the_last), "a link on the last ispan, and one in both parts: {offered:?}");
    assert_eq!(e.candidates.iter().filter(|c| c.link.to_string() == straddler).count(), 1, "the link both parts answer is one candidate");
    dialer.clear();
    let pn = panel(&p, &selected, &e).unwrap();
    assert_eq!(pn.edition_links, 2, "the edition's two links on the re-inserted words, the one two parts answer once");
    assert_eq!(dialer.frames("find_links_v").len(), 2, "the panel's read in the same two parts");
    let door = Door::new(p.board, p.token);
    let refused = door.addrs(D, &frames::find_links_v(D, &e.region)).unwrap_err();
    assert!(matches!(&refused, Fault::Halt(crate::halt::Halt::Refused(r)) if r.code == "image_too_large"), "one frame over the region is the board's refusal: {refused:?}");
}

/// The door images a long document whole, a page a frame and no frame
/// more: a draft of 5,000 ispans is two `image` frames and one of 12,289
/// four, each the rest of the span from the reach of the page before it,
/// the go-on sent back whole, none of a halved width, each counted under
/// its step; the ispans are the board's as it served them, each at its own
/// ordinal, none joined to its neighbour (the mutant that takes the first
/// page for the image answers 4,096 ispans).
#[test]
fn the_door_images_a_long_document_whole_a_page_a_frame() {
    /// A draft of the publisher's own, holding the long arrangement.
    const LONG: &str = "1.0.1.0.99";
    for (count, pages) in [(5_000u64, 2u64), (12_289, 4)] {
        let (mut world, _) = World::base();
        let long: Vec<Ispan> = (1..=count).map(|k| ispan(E, 2 * k, 1)).collect();
        world.doc(LONG, false, ACCOUNT, long);
        let (dialer, board, _) = open(world);
        let token = token();
        let door = Door::new(&board, &token);
        door.step("image");
        let ispans = door.image(LONG, 1, count).expect("the image, whole");
        assert_eq!(ispans.len() as u64, count);
        assert!(ispans.iter().enumerate().all(|(k, r)| (r.ordinal, r.first, r.width) == (k as u64 + 1, 2 * (k as u64 + 1), 1)), "every ispan at its own ordinal");
        let frames = dialer.frames("image");
        let spans: Vec<(u64, u64)> = frames.iter().map(|f| span_of(&f["region"][0])).collect();
        assert_eq!(spans, (0..pages).map(|page| (1 + page * 4_096, count - page * 4_096)).collect::<Vec<_>>(), "{count} ispans: ⌈R ÷ 4,096⌉ frames");
        assert!(frames[0].get("cur").is_none() && frames[1..].iter().all(|f| f["cur"]["surface"] == LONG), "the go-on sent back on every continuation");
        assert_eq!(door.counts(), [("image", pages as usize)], "each page a frame of the step");
        // A window inside the document, past the budget too.
        dialer.clear();
        let inner = door.image(LONG, 11, 4_500).expect("a window of it");
        assert_eq!((inner.len(), inner[0].ordinal, inner[4_499].ordinal), (4_500, 11, 4_510));
        assert_eq!(dialer.frames("image").iter().map(|f| span_of(&f["region"][0])).collect::<Vec<_>>(), [(11, 4_500), (4_107, 404)]);
    }
}

mod changed;
mod walks;

// ── THE CHANGE FORM ──────────────────────────────────────────────────────

/// A plain draft of the person's: no window, no link of its own, never
/// published.
const P9: &str = "1.0.1.0.79";

/// The fixture with its base `E.1` at `depth` of its chain of bases, as its
/// `doc_metadata` serves it.
fn base_at_depth(depth: u64) -> (World, Named) {
    let (mut world, named) = World::base();
    world.docs.get_mut(&format!("{E}.1")).unwrap().chain_depth = depth;
    (world, named)
}

/// The inputs of a publication of the plain draft `P9` off `base`, its
/// whole arrangement `selection`.
fn plain_inputs(base: (&str, u64), selection: Vec<Ispan>) -> Inputs {
    Inputs { base: Some((a(base.0), base.1)), draft: a(P9), selection, notes: vec![], readable_drafts: vec![a(P9)], published: vec![a(E)], ..inputs() }
}

/// A PUBLICATION NAMES ITS CHANGE AGAINST ITS BASE, AND THE LANDER BOUNDS
/// THE CHAIN. Off a base at depth 0, 1 and two short of the bound the
/// request carries the ispans of the change — the draft's new words and the
/// window, placed past the base's nineteen positions, which no ispan of it
/// repeats — with `stretches` saying where, every list beside the ispans cut
/// to them and each member-position end counted over them; the member the
/// board mints from the base is the whole arrangement, one deeper than its
/// base. Off a base ONE short of the bound the request names its whole
/// arrangement and no stretch, and the member stands at depth 0 (the mutant
/// that never sends the whole form mints a member at the bound). Either
/// form mints the same member.
#[test]
fn a_publication_names_its_change_against_its_base_and_sends_the_whole_once_in_every_bound() {
    for depth in [0, 1, WHOLE_FORM_EVERY - 2, WHOLE_FORM_EVERY - 1] {
        let (world, named) = base_at_depth(depth);
        let (dialer, board, tok, signer, p) = publisher_over(world);
        let (e, _, mut request) = built(&dialer, board, tok, signer, &switched(None));
        let bold = request.entries.iter().find(|entry| e.candidates[entry.candidate].link.to_string() == named.mark_d).expect("the bold's entry").to.clone();
        let frame = request.frame(None).expect("the words looked through");
        if depth == WHOLE_FORM_EVERY - 1 {
            assert!(request.stretches.is_empty() && frame.get("stretches").is_none(), "one short of the bound: the whole form");
            assert_eq!(request.ispans, vec![ispan(E, 1, 19), ispan(D, 1, 10), ispan(O, 1, 5)]);
            assert_eq!(request.places, vec![None, Some(20), None]);
            assert_eq!(bold, End::Member(vec![(21, 3)]), "counted over the whole arrangement");
        } else {
            assert_eq!(request.ispans, vec![ispan(D, 1, 10), ispan(O, 1, 5)], "depth {depth}: the change's ispans alone");
            assert_eq!(request.stretches, vec![Stretch { start: 20, width: 0, count: 2 }], "depth {depth}");
            assert_eq!(frame["stretches"], json!([{"start": "20", "width": "0", "count": "2"}]), "depth {depth}: on the wire");
            assert_eq!((request.places.clone(), request.stray_records.clone(), request.pieces.len()), (vec![Some(20), None], vec![0, 0], 2), "depth {depth}: each list cut to the ispans sent");
            assert_eq!(bold, End::Member(vec![(2, 3)]), "depth {depth}: counted over the request's own ispans, the new words the first of them");
        }
        let Sent::Acknowledged(ack) = send(&p, &inputs(), &mut request).unwrap() else { panic!("refused") };
        let member = dialer.world().docs[&ack.member.to_string()].clone();
        assert_eq!(member.ispans, vec![ispan(E, 1, 29), ispan(O, 1, 5)], "depth {depth}: one member under either form");
        let expected = if depth == WHOLE_FORM_EVERY - 1 { (0, Some(34), vec![]) } else { (depth + 1, Some(15), vec![(20, 0, 15)]) };
        assert_eq!((member.chain_depth, member.placed, member.stretches.clone()), expected, "depth {depth}");
        assert!(member.chain_depth < WHOLE_FORM_EVERY, "depth {depth}: no member this lander mints stands at the bound");
        // The copy's stored end is the member's fresh words under either
        // form: the end counted over the request's ispans names the same words.
        let copy = dialer.world().links.iter().find(|l| l.home == ack.member.to_string() && l.ty.first().is_some_and(|ty| ty.0 == T_STRONG)).expect("the bold's copy").to.clone();
        assert_eq!(copy, vec![iextent(E, 21, 3)], "depth {depth}: the bold on the words the draft's 2..4 became");
    }
}

/// A CHAIN OF LANDINGS, counted. One draft is published again and again,
/// a word typed before each: every publication names its one-word change
/// against the member the last one minted, and the depth the board serves
/// climbs 1, 2, … to one short of the bound; the publication that would
/// reach the bound sends the draft's whole arrangement with its base and the
/// depth is 0 again; and the next names its change once more.
#[test]
fn a_chain_of_publications_climbs_to_one_short_of_the_bound_and_starts_again() {
    let (mut world, _) = base_at_depth(0);
    world.doc(P9, false, ACCOUNT, vec![ispan(E, 1, 19)]);
    world.stage(P9, E);
    let (dialer, board, tok, _, p) = publisher_over(world);
    let mut base = (format!("{E}.1"), 19u64);
    for landing in 1..=WHOLE_FORM_EVERY + 1 {
        // A word typed at the draft's end.
        let selection = {
            let mut w = dialer.world();
            w.text(P9, landing, "w");
            let d = w.docs.get_mut(P9).unwrap();
            d.ispans.push(ispan(P9, landing, 1));
            d.ispans.clone()
        };
        let inputs = plain_inputs((&base.0, base.1), selection.clone());
        let e = enumerate(&p, &inputs).expect("enumerated");
        let pn = panel(&p, &inputs, &e).expect("the panel");
        let Built::Request(mut request) = build(&p, &inputs, &e, &pn, &Confirmed::default()).expect("built") else { panic!("inert at landing {landing}") };
        let whole = landing == WHOLE_FORM_EVERY;
        if whole {
            assert!(request.stretches.is_empty(), "landing {landing}: the whole form with its base");
            assert_eq!((request.ispans.clone(), request.base.as_ref().map(|b| b.0.to_string())), (selection.clone(), Some(base.0.clone())), "landing {landing}");
        } else {
            assert_eq!(request.ispans, vec![ispan(P9, landing, 1)], "landing {landing}: the one word");
            assert_eq!(request.stretches, vec![Stretch { start: base.1 + 1, width: 0, count: 1 }], "landing {landing}: past the base's positions");
        }
        let Sent::Acknowledged(ack) = send(&p, &inputs, &mut request).unwrap() else { panic!("refused at landing {landing}") };
        let member = ack.member.to_string();
        assert_eq!(member, format!("{E}.{}", landing + 1), "landing {landing}: the trunk's next member");
        let served = Door::new(board, tok).metadata(&member).expect("the member's metadata").chain_depth;
        let expected = if landing < WHOLE_FORM_EVERY { landing } else { landing - WHOLE_FORM_EVERY };
        assert_eq!(served, Some(expected), "landing {landing}: the depth the board serves");
        assert_eq!(dialer.world().docs[&member].ispans, vec![ispan(E, 1, 19 + landing)], "landing {landing}: the member holds every word");
        assert_eq!(dialer.world().docs[P9].ispans, vec![ispan(E, 1, 19 + landing)], "landing {landing}: the draft re-windowed onto it");
        base = (member, 19 + landing);
    }
}

/// A CHANGE WHOSE ANSWER WAS LOST IS FOUND BY ITS MEMBER'S ARRANGEMENT. The
/// request names its change; both acknowledgments are lost; the records
/// name the member, and the member is the request's base with the request's
/// stretches replaced — read where the two stretch lists lie, the member's
/// off its own `doc_metadata` — so the publication is acknowledged from the
/// board and never sent a third time (the mutant that reads the member's
/// first `placed` positions for the request's ispans finds none, and the
/// caller sends again). The same change SPELLED BY OTHER STRETCHES — a
/// wider stretch replacing the base's last word with itself, a stretch of
/// nothing ahead of it — finds the same member; a request of another change
/// to the same base does not; and a member born of another base, or holding
/// other words in the same stretch, is not taken for it.
#[test]
fn a_change_whose_answer_was_lost_is_found_by_its_members_arrangement() {
    let (world, _) = base_at_depth(0);
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, _, mut request) = built(&dialer, board, tok, signer, &switched(Some(S2)));
    assert_eq!(request.stretches, vec![Stretch { start: 20, width: 0, count: 2 }], "the premise: the request names its change");
    dialer.world().drop_acks = 2;
    dialer.clear();
    let sent = send(&p, &inputs(), &mut request).unwrap();
    let Sent::Acknowledged(ack) = sent else { panic!("{sent:?}") };
    let member = ack.member.clone();
    assert_eq!((member.to_string(), ack.via), (format!("{E}.2"), AckVia::Records));
    assert_eq!(dialer.frames("publish").len(), 2, "one re-ask under the same id, no third");
    assert!(!dialer.world().docs.contains_key(&format!("{E}.3")) && !dialer.world().docs.contains_key(&format!("{E}.1.1")), "one member, no second");
    let found = |request: &Request| landed(&p, &inputs(), request, Base::Member(member.clone())).expect("the landed test");
    assert!(matches!(found(&request), Verdict::Passed(_)));
    // Other spellings of the one change.
    let mut wider = request.clone();
    wider.ispans.insert(0, ispan(E, 19, 1));
    wider.places.insert(0, None);
    wider.stray_records.insert(0, 0);
    wider.stretches = vec![Stretch { start: 19, width: 1, count: 3 }];
    wider.entries.clear();
    wider.retract.clear();
    assert!(matches!(found(&wider), Verdict::Passed(_)), "a wider stretch, the base's last word replaced with itself: {:?}", found(&wider));
    let mut split = request.clone();
    split.stretches = vec![Stretch { start: 5, width: 0, count: 0 }, Stretch { start: 20, width: 0, count: 2 }];
    assert!(matches!(found(&split), Verdict::Passed(_)), "a stretch of nothing ahead of it: {:?}", found(&split));
    // Another change to the same base.
    let mut elsewhere = request.clone();
    elsewhere.stretches = vec![Stretch { start: 19, width: 0, count: 2 }];
    assert_eq!(found(&elsewhere), Verdict::NotFound, "the same ispans a position early");
    // A member of another base, and one holding other words there.
    dialer.world().docs.get_mut(&member.to_string()).unwrap().shot_base = Some(E.to_string());
    assert_eq!(found(&request), Verdict::NotFound, "born of another base");
    {
        let mut w = dialer.world();
        let d = w.docs.get_mut(&member.to_string()).unwrap();
        d.shot_base = Some(format!("{E}.1"));
        d.ispans = vec![ispan(E, 1, 19), ispan(Z, 1, 3), ispan(E, 23, 7), ispan(O, 1, 5)];
    }
    assert_eq!(found(&request), Verdict::NotFound, "another writer's words in the same stretch");
}

/// A MEMBER WHOSE STRETCHES DO NOT READ GIVES NO VERDICT. Whether a lost
/// publication landed is read off where its member's stretches lie, so an
/// answer whose list holds an entry that does not read, the first or a
/// later one, or that has no such member, is one this library cannot read:
/// the landed test is a fault that names the member, never that the member
/// is another's nor that it is this request's. The send that asked it stops
/// there, the change sent twice under one id and no third time.
#[test]
fn a_lost_answer_over_a_member_whose_stretches_do_not_read_is_a_fault() {
    let member = format!("{E}.2");
    let faced = |fault: Fault| match fault {
        Fault::Shape { op, body } => assert!(op == "doc_metadata" && body.contains("stretches") && body.contains(&member), "{op}: {body}"),
        other => panic!("{other:?}"),
    };
    let (world, _) = base_at_depth(0);
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, _, mut request) = built(&dialer, board, tok, signer, &switched(Some(S2)));
    assert!(matches!(send(&p, &inputs(), &mut request).unwrap(), Sent::Acknowledged(ack) if ack.member == a(&member)), "the premise: the change lands");
    let landed_as = |list: Option<Option<Value>>| {
        dialer.world().odd_stretches = list.into_iter().map(|list| (member.clone(), list)).collect();
        landed(&p, &inputs(), &request, Base::Member(a(&member)))
    };
    assert!(matches!(landed_as(None), Ok(Verdict::Passed(_))), "the premise: a list that reads is this request's change");
    let own = match dialer.world().docs[&member].stretches[..] {
        [(start, width, placed)] => json!({"start": start.to_string(), "width": width.to_string(), "placed": placed.to_string()}),
        ref other => panic!("the premise: one stretch: {other:?}"),
    };
    for (what, list) in [
        ("the first entry", Some(json!([{"start": "20", "width": "0"}, own]))),
        ("a later entry, past the request's own change", Some(json!([own, {"start": "21", "width": "0"}]))),
        ("a later entry, past another change", Some(json!([{"start": "5", "width": "0", "placed": "2"}, null]))),
        ("no such member", None),
    ] {
        match landed_as(Some(list)) {
            Err(fault) => faced(fault),
            Ok(verdict) => panic!("{what}: {verdict:?}"),
        }
    }

    // Through the send: both acknowledgments lost.
    let (mut world, _) = base_at_depth(0);
    world.odd_stretches.insert(member.clone(), Some(json!([{"start": "20", "width": "0"}])));
    world.drop_acks = 2;
    let (dialer, board, tok, signer, p) = publisher_over(world);
    let (_, _, mut request) = built(&dialer, board, tok, signer, &switched(Some(S2)));
    dialer.clear();
    faced(send(&p, &inputs(), &mut request).expect_err("no verdict"));
    assert_eq!(dialer.frames("publish").len(), 2, "one re-ask under the same id, no third");
}

/// A ONE-WORD PUBLICATION OF A DRAFT OF 5,000 ISPANS sends its change. The
/// draft arranges the base's 5,000 ispans — the edition's words at every
/// second address, none I-adjacent to the next — and one word typed among
/// them: the request carries ONE ispan and one stretch, the body's pieces are
/// that word's, and the one `publish` frame names no ispan of the 5,000 (the
/// mutant that sends the whole draft names 5,001). The member is the whole
/// arrangement, and the link the publication copies onto its new word, its
/// end counted over the request's own one ispan, is stored on the word.
#[test]
fn a_one_word_publication_of_a_draft_of_5_000_ispans_sends_one_ispan_and_one_stretch() {
    let (mut world, _) = base_at_depth(0);
    let count = 5_000u64;
    let held: Vec<Ispan> = (1..=count).map(|k| ispan(E, 100 + 2 * k, 1)).collect();
    world.text(E, 100, &"x".repeat(2 * count as usize + 4));
    let first = format!("{E}.1");
    world.docs.get_mut(&first).unwrap().ispans = held.clone();
    world.docs.get_mut(&first).unwrap().placed = Some(count);
    world.docs.get_mut(E).unwrap().ispans = held.clone();
    // The draft: the base's ispans, and one word typed before its position
    // 2,500, a mark of the draft's own on it.
    let mut arranged = held.clone();
    arranged.insert(2_499, ispan(P9, 1, 1));
    world.text(P9, 1, "w");
    world.doc(P9, false, ACCOUNT, arranged.clone());
    world.stage(P9, E);
    let mark = world.typed(P9, vec![], vec![iextent(P9, 1, 1)], T_STRONG);
    let (dialer, _, _, _, p) = publisher_over(world);
    let inputs = plain_inputs((&first, count), arranged.clone());
    let e = enumerate(&p, &inputs).expect("enumerated");
    let pn = panel(&p, &inputs, &e).expect("the panel");
    let mut confirmed = Confirmed::default();
    confirmed.switches.on.insert(a(P9));
    dialer.clear();
    let Built::Request(mut request) = build(&p, &inputs, &e, &pn, &confirmed).expect("built") else { panic!("inert") };
    assert_eq!(request.ispans, vec![ispan(P9, 1, 1)], "the change's one ispan");
    assert_eq!(request.stretches, vec![Stretch { start: 2_500, width: 0, count: 1 }], "before the base's position 2,500");
    assert_eq!((request.places.clone(), request.pieces.len()), (vec![Some(2_500)], 1));
    let entry = request.entries.iter().find(|entry| e.candidates[entry.candidate].link.to_string() == mark).expect("the mark's entry");
    assert_eq!(entry.to, End::Member(vec![(1, 1)]), "its end on the new word, the first position of the request's own ispans");
    let priced = dialer.frames("publish_cost");
    assert_eq!((priced.len(), priced[0]["ispans"].as_array().map(Vec::len), priced[0]["stretches"].clone()), (1, Some(1), json!([{"start": "2500", "width": "0", "count": "1"}])), "the board prices the request as it will be sent");
    dialer.clear();
    let Sent::Acknowledged(ack) = send(&p, &inputs, &mut request).unwrap() else { panic!("refused") };
    let frames = dialer.frames("publish");
    assert_eq!(frames.len(), 1, "one frame: {:?}", dialer.ops());
    assert_eq!(frames[0]["ispans"].as_array().map(Vec::len), Some(1), "one ispan sent, and none of the 5,000");
    let member = dialer.world().docs[&ack.member.to_string()].clone();
    assert_eq!(member.ispans.len(), count as usize + 1);
    let fresh = member.ispans[2_499].clone();
    assert_eq!((fresh.origin.to_string(), fresh.width), (E.to_string(), 1), "the word re-minted under the edition, at its place");
    let mut whole = held.clone();
    whole.insert(2_499, fresh.clone());
    assert_eq!(member.ispans, whole, "the member is the whole arrangement");
    let copy = dialer.world().links.iter().find(|l| l.home == ack.member.to_string() && l.ty.first().is_some_and(|ty| ty.0 == T_STRONG)).expect("the mark's copy").to.clone();
    assert_eq!(copy, vec![iextent(E, fresh.i_start, 1)], "stored on the word the draft's became");
}

/// The two reads of a member's positions as they were first spelled, each
/// asked of the ispans afresh and counted: the oracle the prepared image
/// ([`MemberImage`]) is held to, answer for answer.
///
/// A step is an ispan looked at: once for each ispan a piece or a span is
/// tested against, and once for each ispan holding a piece that a cut of it
/// is tested against.
mod first_spelling {
    use super::request::{End, SpellContext, Unspellable};
    use super::{positions_of, StoredIspan, LinkSpan, Ispan, Via};

    /// Whether every position of `span` lies in `ispans`, as the spelling
    /// asked it of every piece: every ispan gathered, then every ispan cut out
    /// of the span — two steps an ispan.
    pub(super) fn within(span: &StoredIspan, ispans: &[Ispan], steps: &mut impl FnMut(u64)) -> bool {
        steps(2 * ispans.len() as u64);
        span.within(ispans)
    }

    /// Whether any of `ispans` holds a position of `span`, as the panel asked
    /// it of every piece: a step an ispan, to the first that does.
    pub(super) fn touches(span: &StoredIspan, ispans: &[Ispan], steps: &mut impl FnMut(u64)) -> bool {
        let at = ispans.iter().position(|r| r.overlap(&span.chain, span.first, span.reach()).is_some());
        steps(at.map_or(ispans.len(), |at| at + 1) as u64);
        at.is_some()
    }

    /// Whether `value`'s ends touch `ispans`, as the open's walk asked it of
    /// every link: each content span of the two ends in turn, a step an
    /// ispan to the first that holds a position of it, to the first span
    /// that touches.
    pub(super) fn value_touches(value: &super::LinkValue, ispans: &[Ispan], steps: &mut impl FnMut(u64)) -> bool {
        value.from.iter().chain(&value.to).filter_map(StoredIspan::of).any(|span| touches(&span, ispans, steps))
    }

    /// The positions of `spans` that lie in `ispans`, as the open's walk
    /// read them for every candidate: every ispan looked at for every span,
    /// a step each.
    pub(super) fn selected_ranges(spans: &[StoredIspan], ispans: &[Ispan], steps: &mut impl FnMut(u64)) -> Vec<(String, u64, u64)> {
        let mut out = Vec::new();
        for s in spans {
            steps(ispans.len() as u64);
            for r in ispans {
                if let Some((lo, hi)) = r.overlap(&s.chain, s.first, s.reach()) {
                    out.push((s.chain.clone(), lo, hi));
                }
            }
        }
        out
    }

    /// The parts of `p` that `ispans` hold, as the spelling walked them for
    /// every piece: the ispans of the piece's chain gathered, a step an ispan;
    /// then from each position the first of them holding it, a step for
    /// each one looked at, and where none does, a step for each to find
    /// the next that opens.
    pub(super) fn native_pieces(ispans: &[Ispan], p: &StoredIspan, steps: &mut impl FnMut(u64)) -> Vec<StoredIspan> {
        steps(ispans.len() as u64);
        let native_ispans: Vec<&Ispan> = ispans.iter().filter(|r| r.chain() == p.chain).collect();
        let mut out = Vec::new();
        let mut cursor = p.first;
        while cursor < p.reach() {
            let found = native_ispans.iter().position(|r| r.i_start <= cursor && cursor < r.reach());
            steps(found.map_or(native_ispans.len(), |at| at + 1) as u64);
            match found.map(|at| native_ispans[at]) {
                Some(ispan) => {
                    let end = ispan.reach().min(p.reach());
                    out.push(StoredIspan { chain: p.chain.clone(), first: cursor, width: end - cursor });
                    cursor = end;
                }
                None => {
                    steps(native_ispans.len() as u64);
                    cursor = native_ispans.iter().filter(|r| r.i_start > cursor).map(|r| r.i_start).min().unwrap_or(p.reach()).min(p.reach());
                }
            }
        }
        out
    }

    /// One end spelled as it was first spelled, the shot's ispans walked for
    /// every piece: `spell_end` word for word, its two walks the ones above.
    pub(super) fn spell_end(slot: &[LinkSpan], via: &Via, ctx: &SpellContext<'_>, ispans: &[Ispan], formatting: bool, steps: &mut impl FnMut(u64)) -> Result<End, Unspellable> {
        if slot.is_empty() {
            return Ok(End::Addrs(Vec::new()));
        }
        let spans: Vec<Option<StoredIspan>> = slot.iter().map(StoredIspan::of).collect();
        if spans.iter().all(Option::is_none) {
            return Ok(End::Addrs(slot.iter().map(|s| s.start.clone()).collect()));
        }
        if spans.iter().any(Option::is_none) {
            return Err(Unspellable::MixedAddress);
        }
        let spans: Vec<StoredIspan> = spans.into_iter().flatten().collect();
        let mut sent: Vec<(StoredIspan, bool)> = Vec::new();
        for s in &spans {
            for piece in ctx.walk.pieces(s, via) {
                for p in ctx.kept(&piece.span, formatting) {
                    if piece.mapped || !ctx.walk.is_named_chain(&p.chain) {
                        sent.push((p, false));
                        continue;
                    }
                    sent.extend(native_pieces(ispans, &p, steps).into_iter().map(|held| (held, true)));
                }
            }
        }
        if sent.iter().any(|(_, new)| *new) {
            if sent.iter().any(|(s, new)| !new && !within(s, ispans, steps)) {
                return Err(Unspellable::MixedForms);
            }
            let pieces: Vec<StoredIspan> = sent.into_iter().map(|(s, _)| s).collect();
            let canonical = canonical_member_spans(ispans, &pieces, &mut |_| {}).ok_or(Unspellable::MixedForms)?;
            return Ok(End::Member(canonical));
        }
        if sent.is_empty() {
            return Ok(End::Spans(spans));
        }
        Ok(End::Spans(sent.into_iter().map(|(s, _)| s).collect()))
    }

    /// The canonical member-position spelling of `pieces` over `ispans`.
    pub(super) fn canonical_member_spans(ispans: &[Ispan], pieces: &[StoredIspan], steps: &mut impl FnMut(u64)) -> Option<Vec<(u64, u64)>> {
        let positions = positions_of(ispans);
        let chains: Vec<String> = ispans.iter().map(Ispan::chain).collect();
        let mut out: Vec<(u64, u64)> = Vec::new();
        for piece in pieces {
            let reach = piece.reach();
            steps(ispans.len() as u64);
            let holding: Vec<(usize, &Ispan)> = ispans.iter().enumerate().filter(|(k, r)| chains[*k] == piece.chain && r.i_start < reach && r.reach() > piece.first).collect();
            let mut cuts = std::collections::BTreeSet::from([piece.first, reach]);
            for (_, r) in &holding {
                for c in [r.i_start, r.reach()] {
                    if c > piece.first && c < reach {
                        cuts.insert(c);
                    }
                }
            }
            let cuts: Vec<u64> = cuts.into_iter().collect();
            for pair in cuts.windows(2) {
                let (x, y) = (pair[0], pair[1]);
                steps(holding.len() as u64);
                let best = holding.iter().filter(|(_, r)| r.i_start <= x && x < r.reach()).min_by_key(|(k, r)| positions[*k] + (x - r.i_start))?;
                let ordinal = positions[best.0] + (x - best.1.i_start);
                match out.last_mut() {
                    Some(last) if last.0 + last.1 == ordinal => last.1 += y - x,
                    _ => out.push((ordinal, y - x)),
                }
            }
        }
        Some(out)
    }

    /// The I-spans the member holds at `spans`, I-adjacent pieces merged.
    pub(super) fn resolve_member_spans(ispans: &[Ispan], spans: &[(u64, u64)], steps: &mut impl FnMut(u64)) -> Option<Vec<StoredIspan>> {
        let positions = positions_of(ispans);
        let placed: u64 = ispans.iter().map(|r| r.width).sum();
        let mut pieces: Vec<StoredIspan> = Vec::new();
        for &(ordinal, width) in spans {
            if ordinal == 0 || width == 0 || ordinal.checked_add(width)? - 1 > placed {
                return None;
            }
            let reach = ordinal + width;
            steps(ispans.len() as u64);
            for (k, r) in ispans.iter().enumerate() {
                let (p, p_reach) = (positions[k], positions[k] + r.width);
                let (lo, hi) = (ordinal.max(p), reach.min(p_reach));
                if lo >= hi {
                    continue;
                }
                let piece = StoredIspan { chain: r.chain(), first: r.i_start + (lo - p), width: hi - lo };
                match pieces.last_mut() {
                    Some(last) if last.chain == piece.chain && last.reach() == piece.first => last.width += piece.width,
                    _ => pieces.push(piece),
                }
            }
        }
        Some(pieces)
    }
}

/// A sequence of numbers that is the same on every run: a seed stepped by
/// xorshift, for the shapes of the member-position cells.
struct Seeded(u64);

impl Seeded {
    /// The next number below `bound`.
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }
}

/// THE PREPARED IMAGE ANSWERS AS THE FIRST SPELLING DOES. Over three
/// thousand small images — up to twelve ispans on up to three chains, ispans
/// repeating an address, overlapping, nesting and going on from one
/// another — every end's canonical spelling and every spelling's words are
/// the first spelling's, the ends no ispan holds and the spans past the
/// positions among them; and so over images of 4,096 ispans in the shapes
/// that cost the first spelling a step an ispan squared.
#[test]
fn the_prepared_member_image_answers_as_the_first_spelling_of_both_reads() {
    let docs = [D, O, Z];
    let mut seed = Seeded(0x9e37_79b9_7f4a_7c15);
    let (mut ends, mut spellings, mut unheld, mut outside) = (0u32, 0u32, 0u32, 0u32);
    for _ in 0..3_000 {
        let chains = 1 + seed.below(3) as usize;
        let ispans: Vec<Ispan> = (0..1 + seed.below(12)).map(|_| ispan(docs[seed.below(chains as u64) as usize], 1 + seed.below(14), 1 + seed.below(5))).collect();
        let image = MemberImage::of(&ispans);
        let placed: u64 = ispans.iter().map(|r| r.width).sum();
        for _ in 0..6 {
            let pieces: Vec<StoredIspan> = (0..1 + seed.below(3)).map(|_| StoredIspan { chain: format!("{}.0.1", docs[seed.below(chains as u64) as usize]), first: 1 + seed.below(16), width: seed.below(7) }).collect();
            let was = first_spelling::canonical_member_spans(&ispans, &pieces, &mut |_| {});
            assert_eq!(image.canonical_spans(&pieces), was, "{pieces:?} over {ispans:?}");
            ends += 1;
            unheld += u32::from(was.is_none());
            let spans: Vec<(u64, u64)> = (0..1 + seed.below(3)).map(|_| (seed.below(placed + 2), seed.below(placed + 2))).collect();
            let was = first_spelling::resolve_member_spans(&ispans, &spans, &mut |_| {});
            assert_eq!(image.resolve_spans(&spans), was, "{spans:?} over {ispans:?}");
            spellings += 1;
            outside += u32::from(was.is_none());
        }
    }
    assert!(unheld > 1_000 && unheld < ends - 1_000 && outside > 1_000 && outside < spellings - 1_000, "the shapes reach both answers of both reads: {unheld} of {ends} ends held by no ispan, {outside} of {spellings} spellings past the positions");
    // The shapes that cost the first spelling most, at 4,096 ispans: one
    // piece over a chain whose addresses descend as the positions rise;
    // short ispans under one wide ispan that holds them all again; and a piece
    // an ispan, scattered.
    let n = 4_096u64;
    let descending: Vec<Ispan> = (0..n).map(|k| ispan(D, n - k, 1)).collect();
    let nested: Vec<Ispan> = std::iter::once(ispan(D, 1, 2 * n)).chain((1..n).map(|k| ispan(D, 2 * k, 1))).collect();
    let scattered: Vec<StoredIspan> = (0..n).step_by(3).map(|k| StoredIspan { chain: format!("{D}.0.1"), first: n - k, width: 1 }).collect();
    let whole = [StoredIspan { chain: format!("{D}.0.1"), first: 1, width: 2 * n }];
    for (ispans, pieces) in [(&descending, &whole[..]), (&descending, &scattered[..]), (&nested, &whole[..]), (&nested, &scattered[..])] {
        let image = MemberImage::of(ispans);
        assert_eq!(image.canonical_spans(pieces), first_spelling::canonical_member_spans(ispans, pieces, &mut |_| {}));
        let placed: u64 = ispans.iter().map(|r| r.width).sum();
        let spans: Vec<(u64, u64)> = (0..placed).step_by(5).map(|k| (k + 1, 1 + k % 3)).filter(|(at, width)| at + width - 1 <= placed).collect();
        assert_eq!(image.resolve_spans(&spans), first_spelling::resolve_member_spans(ispans, &spans, &mut |_| {}));
        assert_eq!(image.resolve_spans(&[(1, placed)]), first_spelling::resolve_member_spans(ispans, &[(1, placed)], &mut |_| {}));
    }
}

/// THE PREPARED IMAGE READS BY SEARCH. At 65,536 ispans the preparation and
/// each read stay inside the bounds their cards state, which a search a
/// piece and the stretches it reads make up, where the first spelling
/// looks at every ispan for every piece and at every ispan holding a piece for
/// every cut of it: a step an ispan squared for one end over a chain that
/// descends, counted here at 4,096 ispans.
#[test]
fn the_prepared_member_image_reads_within_its_bounds_at_the_store_s_ispan_count() {
    /// A count of steps, as a read is handed one.
    type Steps<'s> = &'s mut dyn FnMut(u64);
    /// The steps `ask` charges the count it is handed.
    fn counted(ask: &mut dyn FnMut(Steps<'_>)) -> u64 {
        let mut steps = 0u64;
        ask(&mut |charged| steps += charged);
        steps
    }
    let chain = format!("{D}.0.1");
    // The first spelling, counted where it can be run: one end over all of
    // a descending chain, and a piece a third ispan.
    let small = 4_096u64;
    let descending = |n: u64| -> Vec<Ispan> { (0..n).map(|k| ispan(D, n - k, 1)).collect() };
    let scattered = |n: u64| -> Vec<StoredIspan> { (0..n).step_by(16).map(|k| StoredIspan { chain: chain.clone(), first: n - k, width: 1 }).collect() };
    let spans_of = |n: u64| -> Vec<(u64, u64)> { (0..n).step_by(16).map(|k| (k + 1, 1)).collect() };
    let ispans = descending(small);
    let whole = [StoredIspan { chain: chain.clone(), first: 1, width: small }];
    let first_whole = counted(&mut |steps| drop(first_spelling::canonical_member_spans(&ispans, &whole, &mut |n| steps(n))));
    let first_scattered = counted(&mut |steps| drop(first_spelling::canonical_member_spans(&ispans, &scattered(small), &mut |n| steps(n))));
    let first_resolved = counted(&mut |steps| drop(first_spelling::resolve_member_spans(&ispans, &spans_of(small), &mut |n| steps(n))));
    assert_eq!((first_whole, first_scattered, first_resolved), (small * small + small, (small + 1) * (small / 16), small * (small / 16)), "the first spelling at 4,096 ispans: a step an ispan squared for the one end, a step an ispan for each piece and each span");
    // The prepared image, at 4,096 and at 65,536 ispans.
    for n in [small, 1 << 16] {
        let ispans = descending(n);
        let search = u64::from((n + 2).next_power_of_two().trailing_zeros());
        let mut prepared = 0u64;
        let image = MemberImage::of_stepped(&ispans, &mut |charged| prepared += charged);
        assert!(prepared <= 8 * (n + 1) * (search + 1), "{n} ispans: prepared in {prepared} steps, past 8 × (n + 1) × (L + 1)");
        let whole = [StoredIspan { chain: chain.clone(), first: 1, width: n }];
        let one_end = counted(&mut |steps| assert_eq!(image.canonical_spans_stepped(&whole, &mut |charged| steps(charged)), Some((0..n).map(|k| (n - k, 1)).collect())));
        assert!(one_end <= (search + 3) + 2 * n, "{n} ispans: one end over the whole chain in {one_end} steps");
        let pieces = scattered(n);
        let many = counted(&mut |steps| assert!(image.canonical_spans_stepped(&pieces, &mut |charged| steps(charged)).is_some_and(|out| out.len() == pieces.len())));
        assert!(many <= pieces.len() as u64 * (search + 3) + 2 * pieces.len() as u64, "{n} ispans: {} scattered pieces in {many} steps", pieces.len());
        let spans = spans_of(n);
        let resolved = counted(&mut |steps| assert!(image.resolve_spans_stepped(&spans, &mut |charged| steps(charged)).is_some_and(|out| out.len() == spans.len())));
        assert!(resolved <= spans.len() as u64 * (search + 3) + 2 * spans.len() as u64, "{n} ispans: {} spans in {resolved} steps", spans.len());
        // Beside the first spelling's count for the same asks: a step an ispan
        // squared, and a step an ispan a piece.
        let (first_whole, first_scattered) = (u128::from(n) * u128::from(n) + u128::from(n), u128::from(n + 1) * u128::from(n / 16));
        assert!(u128::from(prepared + one_end) * 16 < first_whole && u128::from(prepared + many) < first_scattered, "{n} ispans: the preparation and the read together stay under the first spelling's {first_whole} and {first_scattered}");
    }
}

/// A stored content span of `width` positions from ordinal `first` of
/// `doc`'s content chain, as a link's slot carries it.
fn stored_span(doc: &str, first: u64, width: u64) -> LinkSpan {
    LinkSpan { start: format!("{doc}.0.1.{first}"), width: format!("0.0.0.0.0.0.0.{width}") }
}

/// THE PREPARED ISPANS ANSWER WHAT A WALK OF THEM ANSWERS. Over three
/// thousand small ispan sets — up to twelve ispans on up to three chains, ispans
/// repeating an address, overlapping, nesting, going on from one another
/// and holding no position — and every span asked of them, spans of no
/// position and spans on a chain no ispan lies on among them: whether the
/// ispans hold the span whole, whether they hold any position of it, and the
/// parts of it they hold, each ending where the first ispan to hold it ends,
/// are what the ispans walked for the one span answer.
#[test]
fn the_prepared_ispans_answer_what_a_walk_of_them_answers_for_every_span() {
    let docs = [D, O, Z];
    let mut seed = Seeded(0x51ed_270b_9f4a_7c15);
    let (mut asked, mut whole, mut touched, mut parted, mut gapped) = (0u32, 0u32, 0u32, 0u32, 0u32);
    for _ in 0..3_000 {
        let chains = 1 + seed.below(3) as usize;
        let ispans: Vec<Ispan> = (0..1 + seed.below(12)).map(|_| ispan(docs[seed.below(chains as u64) as usize], 1 + seed.below(14), if seed.below(10) == 0 { 0 } else { 1 + seed.below(5) })).collect();
        let image = MemberImage::of(&ispans);
        for _ in 0..8 {
            let span = StoredIspan { chain: format!("{}.0.1", docs[seed.below(3) as usize]), first: seed.below(18), width: seed.below(9) };
            let within = span.within(&ispans);
            assert_eq!(image.holds_stepped(&span, &mut |_| {}), within, "{span:?} whole in {ispans:?}");
            let touching = span.touches(&ispans);
            assert_eq!(image.touches_stepped(&span, &mut |_| {}), touching, "{span:?} touching {ispans:?}");
            let walked = first_spelling::native_pieces(&ispans, &span, &mut |_| {});
            assert_eq!(image.held_pieces_stepped(&span, &mut |_| {}), walked, "the parts of {span:?} held by {ispans:?}");
            asked += 1;
            whole += u32::from(within);
            touched += u32::from(touching);
            parted += u32::from(walked.len() > 1);
            gapped += u32::from(touching && walked.iter().map(|part| part.width).sum::<u64>() < span.width);
        }
    }
    assert!(whole > 1_000 && whole < asked - 1_000 && touched > whole + 1_000 && touched < asked - 1_000 && parted > 1_000 && gapped > 1_000, "the shapes reach every answer: of {asked} spans {whole} held whole, {touched} touched, {parted} held in several parts, {gapped} held in part");
}

/// The ispans of a request and the ends spelled over them, for the two cells
/// below: `ispans` in order, and a context over them through no record.
fn spelled_over<'r>(inputs: &Inputs, ispans: &'r [Ispan], held_back: Vec<StoredIspan>, placeholders: Vec<StoredIspan>) -> request::SpellContext<'r> {
    // No record and no window part: every span is read as stored, a span
    // on the draft's own chain as the shot's new words.
    request::SpellContext { walk: RecordWalk::new(inputs, &[]), image: MemberImage::of(ispans), held_back, placeholders }
}

/// AN END IS SPELLED AS A WALK OF THE ISPANS FOR EVERY PIECE SPELLS IT. Over
/// four thousand seeded requests — up to twelve ispans of the draft's own
/// words, of a window's and of the edition's, repeating, overlapping and
/// apart — every end of one to four stored spans on those chains and on one
/// no ispan lies on, a document's unit span among them, words held back and
/// words behind a placeholder cut out of it: the end spelled through the
/// ispans prepared once is the end the first spelling answers, form for form
/// and span for span, and so is each end it cannot spell, by its cause.
#[test]
fn an_end_is_spelled_as_a_walk_of_the_ispans_for_every_piece_spells_it() {
    let inp = inputs();
    let docs = [D, O, E];
    let mut seed = Seeded(0x7f4a_7c15_9e37_79b9);
    let (mut member, mut spans, mut addrs, mut mixed_forms, mut mixed_address) = (0u32, 0u32, 0u32, 0u32, 0u32);
    for _ in 0..4_000 {
        let ispans: Vec<Ispan> = (0..1 + seed.below(12)).map(|_| ispan(docs[seed.below(3) as usize], 1 + seed.below(14), 1 + seed.below(5))).collect();
        let words = |seed: &mut Seeded| -> Vec<StoredIspan> { (0..seed.below(3)).map(|_| StoredIspan { chain: format!("{}.0.1", docs[seed.below(3) as usize]), first: 1 + seed.below(16), width: 1 + seed.below(4) }).collect() };
        let (held_back, placeholders) = (words(&mut seed), words(&mut seed));
        let ctx = spelled_over(&inp, &ispans, held_back, placeholders);
        for _ in 0..4 {
            let slot: Vec<LinkSpan> = (0..1 + seed.below(4))
                .map(|_| match seed.below(12) {
                    0 => LinkSpan { start: S.to_string(), width: "0.0.0.0.1".to_string() },
                    1 => stored_span(Z, 1 + seed.below(16), 1 + seed.below(6)),
                    _ => stored_span(docs[seed.below(3) as usize], 1 + seed.below(16), 1 + seed.below(6)),
                })
                .collect();
            let (via, formatting) = (if seed.below(2) == 0 { Via::Region } else { Via::ReadThrough(Vec::new()) }, seed.below(2) == 0);
            let was = first_spelling::spell_end(&slot, &via, &ctx, &ispans, formatting, &mut |_| {});
            assert_eq!(request::spell_end_stepped(&slot, &via, &ctx, formatting, &mut |_| {}), was, "{slot:?} over {ispans:?}");
            match was {
                Ok(End::Member(_)) => member += 1,
                Ok(End::Spans(_)) => spans += 1,
                Ok(End::Addrs(_)) => addrs += 1,
                Err(Unspellable::MixedForms) => mixed_forms += 1,
                Err(Unspellable::MixedAddress) => mixed_address += 1,
            }
        }
    }
    assert!(member > 500 && spans > 1_000 && addrs > 100 && mixed_forms > 1_000 && mixed_address > 1_000, "the shapes reach every form and both causes: {member} member ends, {spans} I-span ends, {addrs} address ends, {mixed_forms} of mixed forms, {mixed_address} of a mixed address");
}

/// AN END's SPELLING READS THE ISPANS BY SEARCH, at 4,096 ispans and at the
/// 65,536 one request may carry. Two requests. EVERY PIECE ON THE DRAFT's
/// OWN ISPANS: the draft's words in as many ispans as the request holds, each
/// the next address, and one end over all of them — the walk of the ispans
/// took a step an ispan to gather them and then looked at every ispan before
/// the one holding each position, a step an ispan squared and halved; the
/// prepared ispans take a search a part. SCATTERED: half the ispans the
/// draft's and half a window's, and an end of a piece every sixteenth ispan
/// of each — the walk gathered every ispan for each of the draft's pieces,
/// and cut every ispan out of each of the window's; the prepared ispans take a
/// search a piece. The first spelling is run at 4,096 ispans, where it
/// answers the same end in the steps its arithmetic states; at 65,536 its
/// steps are that arithmetic's, two thousand million for the one end.
#[test]
fn an_ends_spelling_reads_the_shots_ispans_by_search_at_the_ispan_count_one_request_carries() {
    type Steps<'s> = &'s mut dyn FnMut(u64);
    fn counted<T>(ask: &mut dyn FnMut(Steps<'_>) -> T) -> (T, u64) {
        let mut steps = 0u64;
        let answer = ask(&mut |charged| steps += charged);
        (answer, steps)
    }
    let inp = inputs();
    for n in [4_096u64, 1 << 16] {
        let search = u64::from((n + 2).next_power_of_two().trailing_zeros());
        // EVERY PIECE ON THE DRAFT's OWN ISPANS, one end over them all.
        let own: Vec<Ispan> = (0..n).map(|k| ispan(D, 1 + k, 1)).collect();
        let ctx = spelled_over(&inp, &own, Vec::new(), Vec::new());
        let whole = [stored_span(D, 1, n)];
        let (end, steps) = counted(&mut |steps| request::spell_end_stepped(&whole, &Via::Region, &ctx, false, &mut |charged| steps(charged)));
        assert_eq!(end, Ok(End::Member(vec![(1, n)])), "{n} ispans: the member's every position, one span");
        assert!(steps <= (search + 2) * (n + 1), "{n} ispans: one end over every ispan in {steps} steps, past a search a part");
        // The walk: a step an ispan to gather them, then the k-th position
        // found behind k − 1 ispans.
        let walked = n + n * (n + 1) / 2;
        if n == 4_096 {
            let (was, first) = counted(&mut |steps| first_spelling::spell_end(&whole, &Via::Region, &ctx, &own, false, &mut |charged| steps(charged)));
            assert_eq!((was, first), (end, walked), "the first spelling: the same end, a step an ispan squared and halved");
        }
        assert!(u128::from(steps) * 100 < u128::from(walked), "{n} ispans: {steps} steps where the walk took {walked}");

        // SCATTERED: the draft's ispans and a window's, turn about, and an
        // end of a piece every sixteenth ispan of each.
        let mixed: Vec<Ispan> = (0..n).map(|k| if k % 2 == 0 { ispan(D, 1 + k, 1) } else { ispan(O, 1 + k, 1) }).collect();
        let ctx = spelled_over(&inp, &mixed, Vec::new(), Vec::new());
        let scattered: Vec<LinkSpan> = (0..n).step_by(16).flat_map(|k| [stored_span(D, 1 + k, 1), stored_span(O, 2 + k, 1)]).collect();
        let pieces = scattered.len() as u64;
        let (end, steps) = counted(&mut |steps| request::spell_end_stepped(&scattered, &Via::Region, &ctx, false, &mut |charged| steps(charged)));
        assert_eq!(end, Ok(End::Member((0..n).step_by(16).map(|k| (1 + k, 2)).collect())), "{n} ispans: each piece at its position, a draft's word and the window after it one span");
        assert!(steps <= (search + 2) * (2 * pieces), "{n} ispans: {pieces} scattered pieces in {steps} steps, past two searches a piece");
        // The walk: for each of the draft's pieces every ispan gathered and
        // the draft's ispans before its own looked at; for each of the
        // window's, every ispan gathered and every ispan cut out.
        let walked: u64 = (0..n).step_by(16).map(|k| (n + k / 2 + 1) + 2 * n).sum();
        if n == 4_096 {
            let (was, first) = counted(&mut |steps| first_spelling::spell_end(&scattered, &Via::Region, &ctx, &mixed, false, &mut |charged| steps(charged)));
            assert_eq!((was, first), (end, walked), "the first spelling: the same end in a step an ispan a piece and more");
        }
        assert!(steps * 100 < walked, "{n} ispans: {steps} steps where the walk took {walked}");
    }
}

/// THE PANEL's SPAN READINGS JUDGE BY SEARCH. A selection of 4,096 ispans and
/// of 65,536, every other address of one chain: a span read against it —
/// one it holds whole, one it holds in part, one it holds nothing of, and
/// one on another chain — touches and lies within as a walk of the ispans
/// says, by a search for each question, where the walk looked at an ispan
/// after another to the first holding a position of the span, and cut
/// every ispan out of it. And the ispan set a candidate is judged against is
/// prepared once for all of them: the words a reader receives for a
/// formatting mark, the selection for any other link.
#[test]
fn the_panels_span_readings_judge_by_search_at_the_ispan_count_one_request_carries() {
    let inp = inputs();
    let walk = RecordWalk::new(&inp, &[]);
    for n in [4_096u64, 1 << 16] {
        let search = u64::from((n + 2).next_power_of_two().trailing_zeros());
        let selection: Vec<Ispan> = (0..n).map(|k| ispan(O, 1 + 2 * k, 1)).collect();
        let prepared = MemberImage::of(&selection);
        let chain = format!("{O}.0.1");
        let spans = [
            StoredIspan { chain: chain.clone(), first: 2 * n - 1, width: 1 },
            StoredIspan { chain: chain.clone(), first: 2 * n - 1, width: 2 },
            StoredIspan { chain: chain.clone(), first: 2 * n, width: 1 },
            StoredIspan { chain: format!("{Z}.0.1"), first: 1, width: 1 },
        ];
        let (mut steps, mut walked) = (0u64, 0u64);
        let mut answers = Vec::new();
        for span in &spans {
            let read = panel::SpanReading::of_stepped(&walk, span, &Via::Region, &prepared, &mut |charged| steps += charged);
            assert_eq!(read.pieces.len(), 1, "no record: the span as stored");
            let touching = first_spelling::touches(span, &selection, &mut |charged| walked += charged);
            let within = first_spelling::within(span, &selection, &mut |charged| walked += charged);
            assert_eq!((read.touching, read.within), (touching, within), "{n} ispans: {span:?}");
            answers.push((touching, within));
        }
        assert_eq!(answers, [(true, true), (true, false), (false, false), (false, false)], "held whole, held in part, held nowhere, and on another chain");
        assert!(steps <= 2 * 4 * (search + 2), "{n} ispans: four spans read in {steps} steps, past two searches a span");
        assert_eq!(walked, (n + n + n + n) + 4 * 2 * n, "{n} ispans: the walk, every ispan looked at to the last for each span and every ispan cut out of it");
    }
    // Which ispans a candidate is judged against: one prepared set each.
    let (dialer, board, signer) = open(World::base().0);
    let tok = token();
    let p = publisher(&board, &tok, &signer);
    let e = enumerate(&p, &inp).unwrap();
    drop(dialer);
    let judged = panel::Judged::of(&e);
    assert!(!e.candidates.is_empty(), "the premise: the base world offers candidates");
    for c in &e.candidates {
        let against = e.judged(c);
        for span in c.end_spans() {
            assert_eq!(
                (judged.ispans(c).touches_stepped(&span, &mut |_| {}), judged.ispans(c).holds_stepped(&span, &mut |_| {})),
                (span.touches(against), span.within(against)),
                "{span:?} of {}: judged against the ispans the enumeration names for it",
                c.link
            );
        }
    }
}

/// THE OPEN'S WALKS JUDGE BY SEARCH. A selection of 4,096 ispans and of
/// 65,536, every other address of one chain, prepared once: the
/// stored-endset test of a value and the ranges of its spans that lie in
/// the selection are read by search — a span touching nothing, a span
/// touching one ispan, and a value of 64 spans, each touching one — where
/// the walk looked at an ispan after another for every span: a search and
/// two steps a span for the test, and for the ranges no more than three
/// searches and a few steps for a span and for each ispan it meets,
/// whatever the ispans number. And over every shape of selection and span —
/// ispans that overlap, one placed twice, several chains, a span over many
/// ispans, of no position, on a chain the selection holds nothing of — the
/// two answer exactly what the walks answer, the ranges in the selection's
/// own order (the mutants that walk the ispans for either pass the steps'
/// bounds).
#[test]
fn the_opens_walks_judge_by_search_at_the_ispan_count_one_request_carries() {
    let value_of = |spans: &[StoredIspan]| LinkValue { from: spans.iter().map(|s| stored_span(s.chain.strip_suffix(".0.1").expect("a content chain"), s.first, s.width)).collect(), to: Vec::new(), ty: Vec::new(), at: None, time: None, retracted_at: None };
    let chain = format!("{O}.0.1");
    for n in [4_096u64, 1 << 16] {
        let search = u64::from((n + 2).next_power_of_two().trailing_zeros());
        let selection: Vec<Ispan> = (0..n).map(|k| ispan(O, 1 + 2 * k, 1)).collect();
        let prepared = MemberImage::of(&selection);
        let nothing = [StoredIspan { chain: chain.clone(), first: 2 * n, width: 1 }];
        let one = [StoredIspan { chain: chain.clone(), first: 2 * n - 1, width: 1 }];
        let many: Vec<StoredIspan> = (0..64).map(|k| StoredIspan { chain: chain.clone(), first: 2 * n - 1 - 2 * (n / 64) * k, width: 1 }).collect();
        let missing: Vec<StoredIspan> = many.iter().map(|s| StoredIspan { first: s.first + 1, ..s.clone() }).collect();
        for (shape, spans, touching, ranges) in [("a span touching nothing", &nothing[..], false, 0usize), ("a span touching one ispan", &one[..], true, 1), ("64 spans, each touching one", &many[..], true, 64), ("64 spans touching nothing", &missing[..], false, 0)] {
            let value = value_of(spans);
            let (mut tested, mut walked_test, mut read, mut walked_read) = (0u64, 0u64, 0u64, 0u64);
            let answer = enumerate::touches_stepped(&value, &prepared, &mut |charged| tested += charged);
            assert_eq!(answer, first_spelling::value_touches(&value, &selection, &mut |charged| walked_test += charged), "{n} ispans, {shape}: the test's answer");
            let on = enumerate::selected_ranges_stepped(spans, &prepared, &mut |charged| read += charged);
            assert_eq!(on, first_spelling::selected_ranges(spans, &selection, &mut |charged| walked_read += charged), "{n} ispans, {shape}: the ranges");
            assert_eq!((answer, on.len()), (touching, ranges), "{n} ispans, {shape}: the premise");
            // The test stops at the first span that touches; the ranges read
            // every span, and each ispan a span meets.
            let asked = if touching { 1 } else { spans.len() as u64 };
            assert!(tested <= asked * (search + 2), "{n} ispans, {shape}: tested in {tested} steps, past a search and two steps a span asked");
            assert!(read <= (3 * (ranges + spans.len()) as u64) * (search + 2), "{n} ispans, {shape}: its ranges read in {read} steps, past three searches a span and an ispan met");
            // Beside the walk's count for the same asks: a step an ispan a
            // span, to the first holding a position for the test.
            assert_eq!(walked_read, spans.len() as u64 * n, "{n} ispans, {shape}: the walk read every ispan for every span");
            assert!(walked_test >= if touching { 1 } else { spans.len() as u64 * n }, "{n} ispans, {shape}: the walk's test in {walked_test} steps");
            assert!(read * 16 < walked_read, "{n} ispans, {shape}: the ranges' {read} steps stay far under the walk's {walked_read}");
        }
    }
    // Every shape, against the walks: ispans that overlap and repeat over
    // three chains, and spans of every width at every place.
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |bound: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % bound
    };
    let docs = [O, D, Z];
    let (mut asked, mut touched, mut met_several, mut repeated) = (0u32, 0u32, 0u32, 0u32);
    for _ in 0..400 {
        let selection: Vec<Ispan> = (0..next(24)).map(|_| ispan(docs[next(3) as usize], 1 + next(40), next(9))).collect();
        let prepared = MemberImage::of(&selection);
        for _ in 0..24 {
            let spans: Vec<StoredIspan> = (0..1 + next(3)).map(|_| StoredIspan { chain: format!("{}.0.1", docs[next(3) as usize]), first: 1 + next(48), width: next(12) }).collect();
            let on = enumerate::selected_ranges(&spans, &prepared);
            assert_eq!(on, first_spelling::selected_ranges(&spans, &selection, &mut |_| {}), "the ranges of {spans:?} in {selection:?}");
            let value = value_of(&spans.iter().filter(|s| s.width > 0).cloned().collect::<Vec<_>>());
            let touching = enumerate::touches(&value, &prepared);
            assert_eq!(touching, first_spelling::value_touches(&value, &selection, &mut |_| {}), "whether {spans:?} touch {selection:?}");
            asked += 1;
            touched += u32::from(touching);
            met_several += u32::from(on.len() > spans.len());
            repeated += u32::from(on.windows(2).any(|pair| pair[0] == pair[1]));
        }
    }
    assert!(touched > 1_000 && touched < asked - 1_000 && met_several > 1_000 && repeated > 10, "the shapes reach every answer: of {asked} asks {touched} touching, {met_several} meeting more ispans than spans, {repeated} a range read twice over");
}

// ── THE CHECK FOR SECRETS ────────────────────────────────────────────────

/// Returns a token of a service's, put together as the test runs, in two
/// halves, neither of which is one.
fn a_token_in_halves() -> (String, String) {
    (["gh", "p_", &"a1B2c3".repeat(3)].concat(), "d4E5f6".repeat(3))
}

/// The world in which `E` and its version 1 hold `published`, and the plain
/// draft `P9`, staged from that version, arranges `list`, `typed` its own
/// words; and the inputs of its publication.
fn typed_over(published: &str, typed: &str, list: Vec<Ispan>) -> (World, Inputs) {
    let (mut world, _) = base_at_depth(0);
    let width = published.len() as u64;
    world.text(E, 1, published);
    for doc in [E.to_string(), format!("{E}.1")] {
        world.docs.get_mut(&doc).unwrap().ispans = vec![ispan(E, 1, width)];
    }
    world.docs.get_mut(&format!("{E}.1")).unwrap().placed = Some(width);
    world.text(P9, 1, typed);
    world.doc(P9, false, ACCOUNT, list.clone());
    (world, plain_inputs((&format!("{E}.1"), width), list))
}

/// What `build` answers over `world` as it stands after `changed`, the panel
/// drawn before it, every window kept private but those `left_out` drops.
fn looked_through(world: World, inputs: &Inputs, left_out: &[usize], changed: impl FnOnce(&mut World)) -> (Arc<Scripted>, Result<Built, Fault>) {
    let (dialer, _, _, _, p) = publisher_over(world);
    let (e, panel) = enumeration_and_panel(&p, inputs);
    let mut confirmed = Confirmed::default();
    for window in &e.windows {
        confirmed.answers.insert(part(window.ispan, 0), if left_out.contains(&window.ispan) { OriginAnswer::Drop } else { OriginAnswer::KeepPrivate });
    }
    changed(&mut dialer.world());
    dialer.clear();
    let built = build(&p, inputs, &e, &panel, &confirmed);
    (dialer, built)
}

/// What the check stopped a build by.
///
/// # Panics
///
/// Where it did not stop it.
fn stopped(built: Result<Built, Fault>) -> Stopped {
    match built {
        Ok(Built::Refused(refusal)) => match *refusal {
            Refusal::LeakGate(stopped) => stopped,
            other => panic!("another refusal: {other:?}"),
        },
        other => panic!("the check stops it: {other:?}"),
    }
}

/// The matches of `stopped`, as they are told.
fn told(stopped: &Stopped) -> Vec<String> {
    stopped.matches.iter().map(ToString::to_string).collect()
}

/// THE BUILDER ITSELF JUDGES, whoever calls it: a build over a draft that
/// holds a token hands no request out and asks no price, and tells the match
/// by its line and its place. The build that is only priced, and never sent,
/// is not judged: its request holds no answer, so no frame of a publication
/// can be made of it.
#[test]
fn a_build_over_a_secret_hands_out_no_request_and_asks_no_price() {
    let (first, rest) = a_token_in_halves();
    let typed = format!("a line\nkey {first}{rest}\n");
    let (world, inputs) = typed_over("the page\n", &typed, vec![ispan(E, 1, 9), ispan(P9, 1, typed.len() as u64)]);
    let (dialer, built) = looked_through(world, &inputs, &[], |_| {});
    let stopped = stopped(built);
    assert_eq!(told(&stopped), [format!("draft {P9}, line 3, position 21: a token of GitHub's")]);
    assert!(stopped.unjudged.is_empty() && stopped.unlooked.is_empty(), "{stopped:?}");
    assert!(dialer.frames("publish_cost").is_empty() && dialer.frames("publish").is_empty(), "no price asked and nothing sent: {:?}", dialer.ops());
    // Built to be priced alone.
    let (world, inputs) = typed_over("the page\n", &typed, vec![ispan(E, 1, 9), ispan(P9, 1, typed.len() as u64)]);
    let (_, _, _, _, p) = publisher_over(world);
    let (e, panel) = enumeration_and_panel(&p, &inputs);
    let Built::Request(request) = build_unpriced(&p, &inputs, &e, &panel, &Confirmed::default()).expect("built") else { panic!("inert") };
    assert!(request.answer.is_none() && price(&p, &request).expect("priced").admits());
    assert!(request.frame(None).is_err(), "no frame of a request that was not looked through");
}

/// THE WHOLE LINE IS READ, AND ONLY NEW WORDS COUNT. A token whose first half
/// stands in published words and whose rest is typed after it is met; one that
/// stands whole in published words, on the line of new ones, is not; one that
/// an answer brings together, leaving out the window that stood between its
/// halves, is met, where the draft itself still parts them.
#[test]
fn a_secret_is_met_on_the_line_it_will_stand_on_where_a_word_of_it_is_new() {
    let (first, rest) = a_token_in_halves();
    let (half, whole) = (first.len() as u64, (first.len() + rest.len()) as u64);
    // The rest of it typed after its first half.
    let published = format!("one line\nkey {first}");
    let (world, inputs) = typed_over(&published, &rest, vec![ispan(E, 1, 13 + half), ispan(P9, 1, rest.len() as u64)]);
    let (_, built) = looked_through(world, &inputs, &[], |_| {});
    assert_eq!(told(&stopped(built)), [format!("draft {P9}, line 2, position 14: a token of GitHub's")]);
    // Whole in published words, new ones on its line.
    let published = format!("key {first}{rest}");
    let (world, inputs) = typed_over(&published, " new", vec![ispan(E, 1, 4 + whole), ispan(P9, 1, 4)]);
    let (_, built) = looked_through(world, &inputs, &[], |_| {});
    let Ok(Built::Request(request)) = built else { panic!("let by: {built:?}") };
    assert!(request.frame(None).is_ok());
    // Its halves on either side of a window, kept and left out.
    let list = vec![ispan(E, 1, 9), ispan(P9, 1, half), ispan(O, 1, 5), ispan(P9, half + 1, rest.len() as u64)];
    let parted = || {
        let (mut world, inputs) = typed_over("the page\n", &format!("{first}{rest}"), list.clone());
        world.text(O, 1, "a - b");
        (world, inputs)
    };
    let (world, inputs) = parted();
    let (_, kept) = looked_through(world, &inputs, &[], |_| {});
    assert!(matches!(kept, Ok(Built::Request(_))), "parted by the window: {kept:?}");
    let (world, inputs) = parted();
    let (_, left_out) = looked_through(world, &inputs, &[2], |_| {});
    assert_eq!(told(&stopped(left_out)), [format!("draft {P9}, line 2, position 10: a token of GitHub's")]);
}

/// A LINE IS READ WHOLE, HOWEVER LONG. The line holds more positions than one
/// read carries and no break; new words stand at its end, and with the last
/// tens of thousands of the ones before them they are one value.
#[test]
fn a_line_longer_than_one_read_carries_is_read_whole() {
    let value = ["fm", "2_", &"a1B2c3d4".repeat(2_500)].concat();
    let before = "word ".repeat(frames::MAX_DELIVERY_ITEMS as usize / 5 + 1);
    let published = format!("{before}{value}");
    let width = published.len() as u64;
    let (world, inputs) = typed_over(&published, "zz", vec![ispan(E, 1, width), ispan(P9, 1, 2)]);
    let (dialer, built) = looked_through(world, &inputs, &[], |_| {});
    let stopped = stopped(built);
    assert_eq!(told(&stopped), [format!("draft {P9}, line 1, position {}: a token of Fly.io's", before.len() + 1)]);
    let read: u64 = dialer.frames("retrieve_v").iter().filter(|f| f["specs"][0]["doc"] == P9).flat_map(|f| f["specs"].as_array().unwrap().clone()).map(|spec| span_of(&spec["span"]).1).sum();
    assert_eq!(read, width + 2, "the new words and every position before them, each once");
}

/// A NEIGHBOUR THE BOARD WITHHOLDS IS LET STAND AND NAMED; a neighbour that
/// does not read stops the build. The window is another account's, which the
/// publisher may not read, between new words and on their line: the line goes
/// on past it, and a stop names its document. Where nothing stops the act the
/// request's answer holds the name.
#[test]
fn a_neighbour_withheld_is_named_and_one_that_does_not_read_stops_the_build() {
    let (first, rest) = a_token_in_halves();
    let token = format!("{first}{rest}");
    let over = |typed: &str| typed_over("the page", typed, vec![ispan(E, 1, 8), ispan(OTHER, 1, 5), ispan(P9, 1, typed.len() as u64)]);
    let withheld = |w: &mut World| {
        w.masked.insert(OTHER.to_string(), Mask::Withheld);
    };
    let (world, inputs) = over(" new words");
    let (dialer, built) = looked_through(world, &inputs, &[], withheld);
    let Ok(Built::Request(request)) = built else { panic!("let stand: {built:?}") };
    assert_eq!(request.answer.as_ref().expect("judged").unlooked(), [Unlooked::Withheld(a(OTHER))]);
    assert!(request.frame(None).is_ok());
    let line = &dialer.frames("retrieve_v")[1];
    assert_eq!(line["specs"].as_array().map(Vec::len), Some(2), "the window and the words before it: {line}");
    let (world, inputs) = over(&format!(" {token}"));
    let (_, built) = looked_through(world, &inputs, &[], withheld);
    let stopped = stopped(built);
    assert_eq!(told(&stopped), [format!("draft {P9}, line 1, position 15: a token of GitHub's")]);
    assert_eq!(stopped.unlooked, [Unlooked::Withheld(a(OTHER))]);
    // An item of a kind that is no value: never read as a line that ended.
    let (world, inputs) = over(" new words");
    let (dialer, built) = looked_through(world, &inputs, &[], |w| {
        w.masked.insert(OTHER.to_string(), Mask::Unknown);
    });
    assert!(matches!(&built, Err(Fault::Shape { op, .. }) if op == "retrieve_v"), "{built:?}");
    assert!(dialer.frames("publish_cost").is_empty(), "nothing priced: {:?}", dialer.ops());
}

/// AN ANSWER HOLDS FOR ITS WORDS, THEIR ORDER AND THEIR NEIGHBOURS ALONE. The
/// request as built makes its frame. With its two new stretches in the other
/// order, with another ispan beside them, with one byte more, with one byte
/// changed, and with no answer, none is made.
#[test]
fn an_answer_makes_no_frame_for_other_words_another_order_or_other_neighbours() {
    let (world, inputs) = typed_over("one two\n", "abcd", vec![ispan(P9, 1, 2), ispan(E, 1, 8), ispan(P9, 3, 2)]);
    let (_, built) = looked_through(world, &inputs, &[], |_| {});
    let Ok(Built::Request(request)) = built else { panic!("{built:?}") };
    assert_eq!(request.ispans, [ispan(P9, 1, 2), ispan(P9, 3, 2)], "the change alone is sent");
    assert!(request.frame(None).is_ok(), "the premise: as built");
    let framed = |change: &dyn Fn(&mut Request)| {
        let mut changed = (*request).clone();
        change(&mut changed);
        changed.frame(None)
    };
    let values = |piece: &mut Piece| match piece {
        Piece::Values(values) => std::mem::take(values),
        Piece::Window { .. } => panic!("new words"),
    };
    assert_eq!(
        framed(&|r| {
            r.ispans.reverse();
            r.pieces.reverse();
            r.version.swap(0, 2);
        }),
        Err(Unanswered),
        "the same pieces in another order"
    );
    assert_eq!(framed(&|r| r.version[1] = ispan(E, 1, 7)), Err(Unanswered), "beside another neighbour");
    assert_eq!(framed(&|r| r.version[1] = ispan(Z, 1, 8)), Err(Unanswered), "beside another document's words");
    assert_eq!(
        framed(&|r| {
            let mut more = values(&mut r.pieces[1]);
            more.push(b"e".to_vec());
            r.pieces[1] = Piece::Values(more);
            r.ispans[1].width += 1;
            r.version[2].width += 1;
        }),
        Err(Unanswered),
        "one byte more"
    );
    assert_eq!(
        framed(&|r| {
            let mut other = values(&mut r.pieces[1]);
            other[1] = b"e".to_vec();
            r.pieces[1] = Piece::Values(other);
        }),
        Err(Unanswered),
        "another byte"
    );
    assert_eq!(framed(&|r| r.answer = None), Err(Unanswered), "no answer");
}

/// NO NEW CELL GOES WITHOUT ITS FILE IN THE ANSWER. A draft that holds a new
/// cell is stopped, the file told by its hash, the function that made it, its
/// size and its place, with what can be done; so is a value that names a
/// cell's kind and reads as no cell of it. A cell in published words, placed
/// again, passes, and so does the cell of a file its owner keeps.
#[test]
fn a_new_cell_whose_file_was_not_looked_through_stops_the_build() {
    let cell = skep_cell::Cell { hash: [0x5a; 32], size: 1_234 };
    let text = skep_cell::encode(&cell);
    let list = || vec![ispan(E, 1, 9), ispan(P9, 1, 5)];
    // " a b" typed around the value that stands third.
    let holding = |atom: &str| {
        let (mut world, inputs) = typed_over("the page\n", "a xb\n", list());
        world.values.remove(&(P9.to_string(), 3));
        world.atom(P9, 3, atom);
        looked_through(world, &inputs, &[], |_| {}).1
    };
    let new = stopped(holding(&text));
    assert!(new.matches.is_empty(), "{new:?}");
    let place = Place::Draft { draft: a(P9), line: Some(2), position: Some(12) };
    assert_eq!(new.unjudged, [Unjudged::File { place: place.clone(), cell: cell.clone() }]);
    let said = new.to_string();
    for word in [format!("blake3:{}", "5a".repeat(32)), "1234 bytes".to_string(), "line 2, position 12".to_string(), "leave the cell of the file that was not looked through out of what is published".to_string()] {
        assert!(said.contains(&word), "{word}: {said}");
    }
    // One of the same kind under no schema that is known.
    let odd = text.replacen(&cell.size.to_string(), "\"x\"", 1);
    assert_ne!(odd, text, "the premise: another value");
    assert!(matches!(skep_cell::classify(odd.as_bytes()), skep_cell::Class::Picture(Err(_))), "the premise: it names the kind");
    assert_eq!(stopped(holding(&odd)).unjudged, [Unjudged::Cell(place)]);
    // Published already, new words beside it.
    let (mut world, inputs) = typed_over("the xage\n", "new", vec![ispan(E, 1, 9), ispan(P9, 1, 3)]);
    world.values.remove(&(E.to_string(), 5));
    world.atom(E, 5, &text);
    let (_, public) = looked_through(world, &inputs, &[], |_| {});
    assert!(matches!(public, Ok(Built::Request(_))), "{public:?}");
}

/// THE READS A CONFIRM MAKES, by step, for one new stretch and for ten on ten
/// lines of their own: the lines around new words cost one read, however many
/// they are.
#[test]
fn the_lines_around_new_words_cost_a_build_one_read() {
    let text: String = (0..10).map(|k| format!("line {k:02} of it.\n")).collect();
    let width = text.len() as u64;
    for n in [1u64, 10] {
        let (mut list, mut at) = (Vec::new(), 1u64);
        for k in 0..n {
            let cut = k * 15 + 8;
            list.extend([ispan(E, at, cut - at), ispan(P9, k * 4 + 1, 4)]);
            at = cut;
        }
        list.push(ispan(E, at, width + 1 - at));
        let (world, inputs) = typed_over(&text, &"new ".repeat(n as usize), list);
        let (_, _, _, _, p) = publisher_over(world);
        let (e, panel) = enumeration_and_panel(&p, &inputs);
        let door = Door::new(p.board, p.token);
        let Built::Request(_) = request::build_with(&door, &p, &inputs, &e, &panel, &Confirmed::default()).expect("built") else { panic!("built") };
        assert_eq!(door.counts(), [("twin_precheck", 1), ("base", 1), ("values", n as usize), ("tree_record", 2), ("project_file", 1), ("of_a_change", 1), ("lines", 1), ("price", 1)], "{n} new stretches");
    }
}

/// The world in which `E` and its version 1 hold `published`, and the draft
/// `P9` has `typed` in place of each stretch of it, from and upto; and the
/// inputs of its publication.
fn typed_in(published: &str, typed: &[(usize, usize, &str)]) -> (World, Inputs) {
    let (mut list, mut at, mut own) = (Vec::new(), 0, 0);
    let old = |from: usize, upto: usize, list: &mut Vec<Ispan>| {
        if from < upto {
            list.push(ispan(E, from as u64 + 1, (upto - from) as u64));
        }
    };
    for (from, upto, words) in typed {
        old(at, *from, &mut list);
        list.push(ispan(P9, own + 1, words.len() as u64));
        (at, own) = (*upto, own + words.len() as u64);
    }
    old(at, published.len(), &mut list);
    typed_over(published, &typed.iter().map(|(.., words)| *words).collect::<String>(), list)
}

/// `page` with `words` of it published as a placeholder, and typed over it.
fn typed_for_a_placeholder(page: &str, words: &str) -> (World, Inputs) {
    const PLACEHOLDER: &str = "<here>";
    let at = page.find(words).expect("words of the page");
    typed_in(&page.replacen(words, PLACEHOLDER, 1), &[(at, at + PLACEHOLDER.len(), words)])
}

/// The page `key` stands in, under two lines and with one after it.
fn page_of(key: &str) -> String {
    format!("Set it up\n\n{key}\nThen start it.\n")
}

/// A PRIVATE KEY IS MET WHEREVER IN IT THE NEW WORDS STAND. Each key is made
/// for this run. Of the page that holds it one part is new and all the rest
/// public already: its body, its first line, one line in its middle, its last
/// line, or its opening line alone. Each time the build is stopped, the key
/// told by the line it opens on, and nothing is sent.
#[test]
fn a_private_key_is_met_wherever_in_it_the_new_words_stand() {
    for made in KEYS {
        let key = throwaway_key(made);
        let page = page_of(&key);
        let lines: Vec<&str> = key.trim_end().lines().collect();
        let body = lines[1..lines.len() - 1].join("\n");
        for (part, words) in [("its body", body.as_str()), ("its first line", lines[1]), ("a line in its middle", lines[lines.len() / 2]), ("its last line", lines[lines.len() - 2]), ("its opening line", lines[0])] {
            let (world, inputs) = typed_for_a_placeholder(&page, words);
            let (dialer, built) = looked_through(world, &inputs, &[], |_| {});
            assert_eq!(told(&stopped(built)), [format!("draft {P9}, line 3, position 12: a private key")], "{made}: {part}");
            assert!(dialer.frames("publish").is_empty() && dialer.frames("publish_cost").is_empty(), "{made}: {part}: nothing is sent");
        }
    }
}

/// A KEY PUT UNDER A PUBLIC HINT IS MET, whether that names the key's lines or
/// shows its public half, and so is a token typed in front of the placeholder
/// it was to take the place of.
#[test]
fn a_key_under_a_public_hint_and_a_token_beside_its_placeholder_are_met() {
    let key = throwaway_key(KEYS[0]);
    let body = key.lines().filter(|line| !line.starts_with('-')).collect::<Vec<_>>().join("\n");
    let public = harmless_runs().into_iter().map(|(_, run)| format!("Not {run}"));
    for hint in public.chain(["Paste here all that stands between -----BEGIN and -----END".to_string()]) {
        let page = page_of(&key.replacen('\n', &format!("\n{hint}\n\n"), 1));
        let (world, inputs) = typed_for_a_placeholder(&page, &body);
        let (_, built) = looked_through(world, &inputs, &[], |_| {});
        assert_eq!(told(&stopped(built)), [format!("draft {P9}, line 3, position 12: a private key")], "{hint}");
    }
    for (opening, token, kind) in [("sk_live_", "a1B2c3d4".repeat(3), "a key of Stripe's"), ("npm_", "a1B2c3".repeat(6), "a token of npm's")] {
        let left = "x".repeat(24);
        let page = format!("TOKEN={opening}{left}\n");
        let at = 6 + opening.len();
        let (world, inputs) = typed_in(&page, &[(at, at, &token)]);
        let (_, built) = looked_through(world, &inputs, &[], |_| {});
        assert_eq!(told(&stopped(built)), [format!("draft {P9}, line 1, position 7: {kind}")], "{opening}");
    }
}

/// A HARMLESS EDIT TO A PAGE ON KEYS GOES OUT: a word typed on any line of one
/// that shows a template and, close under it, what is public by its nature.
#[test]
fn harmless_edits_to_a_page_on_keys_go_out() {
    let template = format!("-----BEGIN PRIV{0}-----\n...\n-----END PRIV{0}-----\n", "ATE KEY");
    for (what, run) in harmless_runs() {
        let page = format!("Keep it.\n\n{template}\nThe other is no secret:\n\n{run}\n\nThat is all.\n");
        for (at, _) in page.match_indices('\n') {
            let (world, inputs) = typed_in(&page, &[(at, at, " again")]);
            let (_, built) = looked_through(world, &inputs, &[], |_| {});
            assert!(matches!(&built, Ok(Built::Request(_))), "{what}, at {at}: {built:?}");
        }
    }
}

/// A KEY LONGER THAN WHAT IS READ FIRST IS READ ON TO ITS TWO LINES, where one
/// line of it alone is new: its last one or one in its middle. Its body begins
/// as no key that is known here, so that it takes both lines to know it.
#[test]
fn a_long_key_is_read_on_to_its_opening_and_its_closing_line() {
    let line = |n: usize| format!("{n:04}{}", &"Q7Kd2Xw9RbTn".repeat(6)[..60]);
    let body: String = (0..180).map(|n| line(n) + "\n").collect();
    let page = page_of(&format!("-----BEGIN PRIV{0}-----\n{body}-----END PRIV{0}-----\n", "ATE KEY"));
    for new in [179, 90, 1] {
        let (world, inputs) = typed_for_a_placeholder(&page, &line(new));
        let (dialer, built) = looked_through(world, &inputs, &[], |_| {});
        assert_eq!(told(&stopped(built)), [format!("draft {P9}, line 3, position 12: a private key")], "line {new}");
        let reads = dialer.frames("retrieve_v").iter().filter(|f| f["specs"][0]["doc"] == P9).count();
        assert_eq!(reads, 3, "line {new}: the new words, what stands around them, and more of the key");
    }
}

/// A KEY FILE OF SKEP'S OVER SEVERAL LINES IS MET BY ITS SEED ALONE.
#[test]
fn a_key_file_whose_seed_alone_is_new_is_met() {
    let seed = "7d29b46e83c5f1a0".repeat(4);
    let page = page_of(&format!("{{\n  \"type\": \"skep{}\",\n  \"label\": \"of the desk\",\n  \"seed\": \"{seed}\"\n}}\n", "-key"));
    let (world, inputs) = typed_for_a_placeholder(&page, &seed);
    let (_, built) = looked_through(world, &inputs, &[], |_| {});
    let stopped = stopped(built);
    assert_eq!(stopped.matches.iter().map(|one| one.kind.told()).collect::<Vec<_>>(), ["a key file of skep's"]);
}

/// A KEY THAT IS PUBLIC ALREADY STOPS NOTHING, whichever line beside it the new
/// words stand on, or right against it.
#[test]
fn a_public_key_that_no_new_word_touches_stops_nothing() {
    let page = page_of(&throwaway_key(KEYS[2]));
    let (opens, closes) = (page.find("-----").expect("its first line"), page.rfind("-----").expect("its last line") + 5);
    for (at, words) in [(0, "First. "), (opens - 1, "on the line above it"), (opens, "against it: "), (closes, " and against its end"), (closes + 1, "under it\n"), (page.len(), "Last.\n")] {
        let (world, inputs) = typed_in(&page, &[(at, at, words)]);
        let (_, built) = looked_through(world, &inputs, &[], |_| {});
        assert!(matches!(&built, Ok(Built::Request(request)) if request.frame(None).is_ok()), "{words:?}: {built:?}");
    }
}

/// A PASSAGE WITHHELD PAST THE LINE IS NAMED AND STOPS NOTHING, though it may
/// stand between an opening line and a body; the trunk's own words withheld
/// stop the build, since they are public and what stands there is not known.
#[test]
fn a_passage_withheld_past_the_line_is_named_and_the_trunks_own_is_not_let_by() {
    let typed = "new words";
    let over = || typed_over("the page\nend\n", typed, vec![ispan(E, 1, 9), ispan(OTHER, 1, 5), ispan(E, 10, 4), ispan(P9, 1, typed.len() as u64)]);
    let withheld = |doc: &'static str| {
        move |w: &mut World| {
            w.masked.insert(doc.to_string(), Mask::Withheld);
        }
    };
    let (world, inputs) = over();
    let (_, built) = looked_through(world, &inputs, &[], withheld(OTHER));
    let Ok(Built::Request(request)) = built else { panic!("let stand: {built:?}") };
    assert_eq!(request.answer.as_ref().expect("judged").unlooked(), [Unlooked::Withheld(a(OTHER))]);
    assert!(request.frame(None).is_ok());
    let (world, inputs) = over();
    let (dialer, built) = looked_through(world, &inputs, &[], withheld(E));
    assert!(matches!(&built, Err(Fault::Unreadable(doc)) if *doc == a(E)), "{built:?}");
    assert!(dialer.frames("publish_cost").is_empty(), "nothing priced: {:?}", dialer.ops());
}

/// THE READS AROUND NEW WORDS DO NOT FOLLOW HOW MANY PLACES CHANGED: one read
/// for ten changed words of a page, and one for two hundred.
#[test]
fn one_read_carries_what_stands_around_new_words_at_every_place_of_a_page() {
    let page = "a line of twenty ch\n".repeat(500);
    for places in [10usize, 200] {
        let apart = page.len() / places;
        let typed: Vec<(usize, usize, &str)> = (0..places).map(|n| (n * apart + 2, n * apart + 6, "word")).collect();
        let (world, inputs) = typed_in(&page, &typed);
        let (_, _, _, _, p) = publisher_over(world);
        let (e, panel) = enumeration_and_panel(&p, &inputs);
        let door = Door::new(p.board, p.token);
        let Built::Request(request) = request::build_with(&door, &p, &inputs, &e, &panel, &Confirmed::default()).expect("built") else { panic!("built") };
        let lines = door.counts().into_iter().find(|(step, _)| *step == "lines").expect("the step").1;
        assert_eq!(lines, 1, "{places} places");
        let read = format!("{:?}", request.answer.expect("judged"));
        assert!(read.contains(&format!("{places} of new words")), "{read}");
    }
}

/// THE VERSION THAT A COMMIT MADE of a document, which a record of words put
/// out by it leads to: a publication's row names it first, whatever document
/// is asked about, and of the versions that a landing's row names it is that
/// document's (CHANGE-SETS-1179, CHANGE-SETS-1393). A row of an operation
/// that nobody knows, and one that lost its record, say none.
#[test]
fn the_version_a_commit_made_is_read_off_a_landings_row_too() {
    use crate::board::fake;
    let signer = crate::sign::signer_from_seed(&[42; 32]);
    let own = crate::leak_gate::OwnSecrets::none();
    let token = crate::board::Token::parse(&"9f".repeat(16)).unwrap();
    let of = |op: Value, docs: Value, trunk: &str| {
        let row = json!({"at": 20, "op": op, "docs": docs});
        let fake = fake::Fake::new(move |_| fake::json(200, json!({"changes": [row], "last": 20, "more": false})));
        let board = fake::board(&fake);
        let p = Publisher::new(&board, &token, "1.0.1", &signer, &own);
        landed::member_at(&Door::new(&board, &token), &p, trunk, 20).expect("read").map(|version| version.to_string())
    };
    let (tree, one, other) = ("1.0.1.0.60", "1.0.1.0.64", "1.0.1.0.65");
    let landing = json!([tree, "1.0.1.0.64.2", "1.0.1.0.65.7", "1.0.1.0.61"]);
    assert_eq!(of(json!("publish"), json!(["1.0.1.0.64.2", "1.0.1.0.70"]), one).as_deref(), Some("1.0.1.0.64.2"));
    assert_eq!(of(json!("land"), landing.clone(), one).as_deref(), Some("1.0.1.0.64.2"));
    assert_eq!(of(json!("land"), landing.clone(), other).as_deref(), Some("1.0.1.0.65.7"));
    assert_eq!(of(json!("land"), landing.clone(), "1.0.1.0.6"), None, "another document's");
    assert_eq!(of(json!("transmute"), landing, one), None);
    assert_eq!(of(Value::Null, Value::Null, one), None);
}
