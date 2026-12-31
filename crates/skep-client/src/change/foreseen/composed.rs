//! What a seal is to say, composed: its statement, and the page that stands behind it.
//!
//! **The page** ([`Composed::pieces`]) opens with the change's title and its summary, so
//! that whoever steps from a line to the place where it was published reads first what it
//! was for (CODE-ORGANIZATION-1134). Behind them stand the new words, file by file in the
//! order of the paths and stretch by stretch, each on a line of its own. A word that
//! stands at two places of the change stands on the page once, and both name it there.
//!
//! **Each version is a page of its own**, whole: it stands in the place of the one before
//! it. A word that an earlier seal of the change published is no new one, and is placed by
//! the address that it was given then, since the board lets out no word of a draft twice.
//! So is a summary that says what the last one said. What the change no longer has is on
//! no later page.
//!
//! **What is typed for it** ([`Composed::typed`]) is the summary, where that is another,
//! and the line ends between the stretches; and last the statement itself. All of it goes
//! into the staging draft by one write, ahead of everything public.

use std::collections::BTreeMap;

use serde_json::Value;

use super::{Read, Stands};
use crate::board::frames::shot_ispan;
use crate::change::sealed::says::{Counted, File, Part, Place, Says};
use crate::change::sealed::Sealed;
use crate::leak_gate::Thing;
use crate::publication::StoredIspan;

/// Where the words of a piece of the page come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::change) enum Comes {
    /// From what is typed for this seal, so many bytes in.
    Typed(usize),
    /// From a private draft of the change, by the first address: its components before the
    /// last, and that one.
    Draft(String, u64),
    /// From the edition, which holds them since an earlier seal.
    Edition(String, u64),
}

/// What a piece of the page is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::change) enum Is {
    /// Words of the title.
    Title,
    /// Words of the summary, so many bytes in.
    Summary(usize),
    /// Line ends between two stretches.
    Between,
    /// New words of a file, by its place among the files, so many bytes into it.
    File(usize, usize),
}

/// Words of the page that stand side by side, there and where they come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::change) struct Piece {
    /// The words.
    pub(in crate::change) words: Vec<u8>,
    /// Where they come from.
    pub(in crate::change) comes: Comes,
    /// What they are.
    pub(in crate::change) is: Is,
}

/// A seal, before anything of it is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::change) struct Composed {
    /// What it says.
    pub(in crate::change) says: Says,
    /// Its page, behind the statement.
    pub(in crate::change) pieces: Vec<Piece>,
    /// What is typed for it, ahead of the statement.
    pub(in crate::change) typed: String,
}

/// Which words of the change's drafts an earlier seal of it published, and where they
/// stand in the edition since: by the draft's chain of addresses, each stretch by its first.
#[derive(Debug, Default)]
pub(in crate::change) struct Published(BTreeMap<String, BTreeMap<u64, (u64, String, u64)>>);

impl Published {
    /// Adds that the words at `from` are those at `to`.
    pub(in crate::change) fn add(&mut self, from: StoredIspan, to: StoredIspan) {
        self.0.entry(from.chain).or_default().insert(from.first, (from.width, to.chain, to.first));
    }

    /// Cuts `width` addresses of a draft from `first` on where another record begins or one
    /// ends: how many, and where they come from.
    fn cut(&self, chain: &str, first: u64, width: u64) -> Vec<(u64, Comes)> {
        let (mut out, mut at, end) = (Vec::new(), first, first + width);
        let none = BTreeMap::new();
        let records = self.0.get(chain).unwrap_or(&none);
        while at < end {
            let holding = records.range(..=at).next_back().filter(|(from, (width, ..))| **from + width > at);
            let (until, comes) = match holding {
                Some((from, (width, to, start))) => (from + width, Comes::Edition(to.clone(), start + (at - from))),
                None => (records.range(at..).next().map_or(end, |(from, _)| *from), Comes::Draft(chain.to_string(), at)),
            };
            let until = until.min(end);
            out.push((until - at, comes));
            at = until;
        }
        out
    }
}

/// The page while it is put together.
struct Page {
    pieces: Vec<Piece>,
    typed: String,
    /// The position that the next word gets.
    next: u64,
    /// Where each stretch of words stands on the page, by its own address.
    placed: BTreeMap<String, BTreeMap<u64, (u64, u64)>>,
}

impl Page {
    fn types(&mut self, words: &str, is: Is) {
        let comes = Comes::Typed(self.typed.len());
        self.typed.push_str(words);
        self.puts(words.as_bytes().to_vec(), comes, is);
    }

    fn puts(&mut self, words: Vec<u8>, comes: Comes, is: Is) {
        self.next += words.len() as u64;
        self.pieces.push(Piece { words, comes, is });
    }

    /// Puts new words of a file on the page but where they stand there already, and returns
    /// their places. `parted` says whether they begin a stretch of their own.
    fn new_words(&mut self, words: &[u8], comes: &Comes, is: (usize, usize), mut parted: bool) -> Vec<Place> {
        let (Comes::Draft(chain, first) | Comes::Edition(chain, first)) = comes else { return Vec::new() };
        let (mut at, end, mut places) = (*first, first + words.len() as u64, Vec::new());
        while at < end {
            let own = self.placed.entry(chain.clone()).or_default();
            let into = (at - first) as usize;
            if let Some((from, (width, place))) = own.range(..=at).next_back().filter(|(from, (width, _))| **from + width > at) {
                let count = (from + width).min(end) - at;
                places.push(Place { at: place + (at - from), width: count });
                at += count;
                continue;
            }
            let until = own.range(at..).next().map_or(end, |(from, _)| (*from).min(end));
            if parted && self.pieces.last().is_some_and(|piece| piece.words.last() != Some(&b'\n')) {
                self.types("\n", Is::Between);
            }
            parted = false;
            let (count, place) = (until - at, self.next);
            self.placed.entry(chain.clone()).or_default().insert(at, (count, place));
            let comes = if matches!(comes, Comes::Draft(..)) { Comes::Draft(chain.clone(), at) } else { Comes::Edition(chain.clone(), at) };
            self.puts(words[into..into + count as usize].to_vec(), comes, Is::File(is.0, is.1 + into));
            places.push(Place { at: place, width: count });
            at = until;
        }
        places
    }
}

/// What a seal is composed of.
pub(in crate::change) struct Of<'o> {
    pub(in crate::change) maker: &'o str,
    pub(in crate::change) state: &'o str,
    pub(in crate::change) read_at: u64,
    pub(in crate::change) by: &'o str,
    pub(in crate::change) title: (&'o StoredIspan, &'o [u8]),
    pub(in crate::change) summary: &'o str,
    /// Where the edition holds these very words of a summary already.
    pub(in crate::change) summary_stands: Option<Vec<StoredIspan>>,
    pub(in crate::change) files: &'o [Read],
    pub(in crate::change) published: &'o Published,
}

/// Composes a seal.
pub(in crate::change) fn composed(of: &Of<'_>) -> Composed {
    let mut page = Page { pieces: Vec::new(), typed: String::new(), next: 2, placed: BTreeMap::new() };
    let (stands, words) = of.title;
    let title = Place { at: page.next, width: words.len() as u64 };
    let mut into = 0;
    for (width, comes) in of.published.cut(&stands.chain, stands.first, stands.width) {
        page.puts(words[into..into + width as usize].to_vec(), comes, Is::Title);
        into += width as usize;
    }
    page.types("\n\n", Is::Between);
    let summary = Place { at: page.next, width: of.summary.len() as u64 };
    match &of.summary_stands {
        Some(spans) => {
            let mut into = 0;
            for StoredIspan { chain, first, width } in spans {
                page.puts(of.summary.as_bytes()[into..into + *width as usize].to_vec(), Comes::Edition(chain.clone(), *first), Is::Summary(into));
                into += *width as usize;
            }
        }
        None => page.types(of.summary, Is::Summary(0)),
    }
    let mut files = Vec::with_capacity(of.files.len());
    let mut is_first = true;
    for (k, file) in of.files.iter().enumerate() {
        let mut parts: Vec<Part> = Vec::new();
        for stretch in &file.stretches {
            let width = stretch.at.len() as u64;
            match &stretch.stands {
                Stands::Kept(at) => joins(&mut parts, Part::Kept(Place { at: *at, width })),
                Stands::Public(chain, first) => parts.push(Part::Public { address: format!("{chain}.{first}"), width }),
                Stands::New(chain, first) => {
                    if std::mem::take(&mut is_first) {
                        page.types("\n\n", Is::Between);
                    }
                    let (mut from, mut parted) = (stretch.at.start, true);
                    for (width, comes) in of.published.cut(chain, *first, width) {
                        let words = &file.words[from..from + width as usize];
                        page.new_words(words, &comes, (k, from), parted).into_iter().for_each(|place| joins(&mut parts, Part::New(place)));
                        (from, parted) = (from + width as usize, false);
                    }
                }
            }
        }
        let super::lines::Lines { come, go, moved, is_exact } = file.touched.lines;
        files.push(File {
            path: file.touched.path.clone(),
            file: file.touched.document.clone(),
            version: file.touched.version.clone(),
            executable: file.touched.executable,
            lines: Counted { come, go, moved, is_exact, moves: file.moves.clone() },
            parts,
        });
    }
    let says = Says { maker: of.maker.to_string(), state: of.state.to_string(), read_at: of.read_at, title, summary, files, by: of.by.to_string() };
    Composed { says, pieces: page.pieces, typed: page.typed }
}

/// Puts `part` behind `parts`, as one with the last where it goes on from that.
fn joins(parts: &mut Vec<Part>, part: Part) {
    match (parts.last_mut(), &part) {
        (Some(Part::Kept(last)), Part::Kept(next)) | (Some(Part::New(last)), Part::New(next)) if last.at + last.width == next.at => last.width += next.width,
        _ => parts.push(part),
    }
}

impl Composed {
    /// Returns every byte of the page.
    pub(in crate::change) fn page(&self) -> Vec<u8> {
        self.pieces.iter().flat_map(|piece| piece.words.iter().copied()).collect()
    }

    /// Returns all that the version will hold, as the check for secrets takes it: where it
    /// stands, what it is, and whether it goes public for the first time. `statement` is
    /// [`Says::value`]'s.
    pub(in crate::change) fn things<'t>(&'t self, statement: &'t str) -> Vec<(u64, Thing<'t>, bool)> {
        let mut at = 2;
        let mut things = vec![(1, Thing::Value(statement.as_bytes()), true)];
        for piece in &self.pieces {
            things.push((at, Thing::Text(&piece.words), !matches!(piece.comes, Comes::Edition(..))));
            at += piece.words.len() as u64;
        }
        things
    }

    /// Returns the addresses of the version's words in their order, as a publication sends
    /// them: `typed` is where what is typed for it stands in the staging draft, the
    /// statement at its last address.
    pub(in crate::change) fn ispans(&self, typed: &StoredIspan) -> Vec<StoredIspan> {
        let one = |chain: &str, first: u64, width: u64| StoredIspan { chain: chain.to_string(), first, width };
        let mut spans = vec![one(&typed.chain, typed.first + self.typed.len() as u64, 1)];
        for piece in &self.pieces {
            let width = piece.words.len() as u64;
            let span = match &piece.comes {
                Comes::Typed(into) => one(&typed.chain, typed.first + *into as u64, width),
                Comes::Draft(chain, first) | Comes::Edition(chain, first) => one(chain, *first, width),
            };
            match spans.last_mut() {
                Some(last) if last.chain == span.chain && last.reach() == span.first => last.width += width,
                _ => spans.push(span),
            }
        }
        spans
    }

    /// Returns the private drafts beside `staging` that words of the page come from.
    pub(in crate::change) fn other_drafts(&self, staging: &str) -> Vec<String> {
        let mut drafts: Vec<String> = Vec::new();
        for piece in &self.pieces {
            let Comes::Draft(chain, first) = &piece.comes else { continue };
            let draft = StoredIspan { chain: chain.clone(), first: *first, width: 1 }.document().unwrap_or_default();
            if draft != staging && !drafts.contains(&draft) {
                drafts.push(draft);
            }
        }
        drafts
    }
}

/// Spells `spans` as a publication sends them.
pub(in crate::change) fn spelled(spans: &[StoredIspan]) -> Vec<Value> {
    spans.iter().map(|span| shot_ispan(&span.document().unwrap_or_default(), &format!("{}.{}", span.chain, span.first), span.width)).collect()
}

/// Returns the words of the summary that `prior` holds, by their addresses in the edition,
/// where they are `summary`; `image` is that version's.
pub(in crate::change) fn summary_in(prior: &Sealed, summary: &str, image: &crate::board::Image) -> Option<Vec<StoredIspan>> {
    if prior.summary != summary.as_bytes() {
        return None;
    }
    let Place { at, width } = prior.says.summary;
    let (mut spans, end) = (Vec::new(), at + width);
    for ispan in image.ispans() {
        let (from, until) = (ispan.ordinal.max(at), (ispan.ordinal + ispan.width).min(end));
        if from < until {
            spans.push(StoredIspan { chain: ispan.prefix.clone(), first: ispan.first + (from - ispan.ordinal), width: until - from });
        }
    }
    (spans.iter().map(|span| span.width).sum::<u64>() == width && spans.iter().all(|span| span.document().as_deref() == Some(prior.edition.as_str()))).then_some(spans)
}
