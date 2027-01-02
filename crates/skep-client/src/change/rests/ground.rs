//! The state beneath a change, held to its signatures (CHANGE-SETS-1487).
//!
//! [`Ground`] is a state as the board serves it, by which a file is found in it; nothing of
//! it is gone by. [`Reading::entry`] judges what gives one file its path and its version,
//! and [`Reading::beneath`] all that a landing over the state rests on, and hands back what
//! the signatures cover.
//!
//! **On the way to a file** stand the pieces that lead from the snapshot to its version and
//! to the link that gives its path. Every link that such a piece names is judged, since an
//! invented one could stand there, and the links under one name stand in one piece
//! (TREE-RECORD-1269): so a link that lets the file be run is among them, whatever the board
//! calls it. A piece of a folder beneath is none of these where it stands beside no name.
//!
//! **Where nothing is found at a path** every piece of the state is on the way, and every link
//! that one names, with the words of each path ([`Reading::whole`], CHANGE-SETS-1567). Which
//! piece could have named the path is told by nothing else: a state is well formed however its
//! writer divided it (TREE-RECORD-1262), so one piece can name things of several folders, and
//! pieces beneath pieces, in any order. It is gone from the snapshot down by what each
//! signature covers, and never by what the board calls a thing. That nothing stands there is
//! said only where all of it holds, no name in it gives the path, and each version has a name
//! and each name a version (TREE-RECORD-1234). Else something of it does not hold, and is
//! among what was judged: it is never left unknown with everything signed.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use super::reading::{as_read, Reading, Sought};
use super::thing::{Amiss, Side, Thing, What};
use crate::address::{document_of, own_document};
use crate::board::frames::{T_PIECE, T_SNAPSHOT};
use crate::board::LinkValue;
use crate::meta::{content, Link};
use crate::publication::StoredIspan;
use crate::tree::read::{home_of, Found, Reader, Refusal};
use crate::verify::word::LinkRead;

/// A state as the board serves it, whatever signs it.
pub(in crate::change) struct Ground {
    pub(super) snapshot: String,
    /// The account that owns the project.
    pub(super) owner: String,
    /// The state, where it reads as one; else what is wrong with it.
    pub(super) found: Result<Found, String>,
    /// Each link that the snapshot or a piece names, and those.
    served: BTreeMap<String, LinkValue>,
    /// What the snapshot and each piece name, in their order.
    namers: BTreeMap<String, Vec<String>>,
    /// Which of them name an address.
    above: BTreeMap<String, Vec<String>>,
    /// The path that each name link gives, by the words that were served.
    paths: BTreeMap<String, Vec<u8>>,
}

/// What stands at a path, by what its signatures cover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::change) struct Entry {
    /// The link that gives the path.
    pub(super) link: String,
    /// The file's document; `None` for a symlink.
    pub(super) document: Option<String>,
    /// The version that the state holds of it.
    pub(super) version: Option<String>,
}

/// What a look for a path came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::change) enum At {
    /// This stands there, and all that gives it holds.
    Stands(Entry),
    /// Nothing does: every piece of the state holds, with every name.
    Nothing,
    /// It is not known: of what was judged something does not hold.
    NotTold,
}

/// Every piece and every name of a state, as each was judged.
#[derive(Debug)]
pub(in crate::change) struct Whole {
    /// What was judged, in the order from the snapshot down.
    things: Vec<Thing>,
    /// The link that gives each path, by what was signed.
    paths: HashMap<Vec<u8>, String>,
}

/// A piece of the state, or its snapshot, by what its signature covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Piece {
    /// Its address.
    pub address: String,
    /// Every address that it names, in its order: what a landing that writes it again writes
    /// but for what it changes.
    pub names: Vec<String>,
    /// The links among them that give a file its path, let one be run or are a symlink, as
    /// each was signed.
    pub links: Vec<LinkRead>,
}

fn is_a_piece(link: &LinkValue) -> bool {
    link.typed_exactly(T_PIECE) && link.from.is_empty()
}

fn path_words(link: &LinkValue) -> Option<Vec<StoredIspan>> {
    match Link::of(link)? {
        Link::Path { words, .. } | Link::Symlink { words, .. } => Some(words),
        Link::Executable { .. } => None,
    }
}

impl Ground {
    /// Returns the pieces that lead to any of `names`, the snapshot among them.
    fn leads_to(&self, names: impl IntoIterator<Item = String>) -> BTreeSet<String> {
        let (mut left, mut pieces): (Vec<String>, BTreeSet<String>) = (names.into_iter().collect(), BTreeSet::from([self.snapshot.clone()]));
        while let Some(name) = left.pop() {
            for above in self.above.get(&name).into_iter().flatten() {
                if pieces.insert(above.clone()) {
                    left.push(above.clone());
                }
            }
        }
        pieces
    }

    /// Returns whether the board serves something at `path`.
    pub(super) fn stands(&self, path: &str) -> bool {
        self.paths.values().any(|own| own == path.as_bytes())
    }

    /// Returns the version of `document` that the state names.
    fn version_of(&self, document: &str) -> Option<&String> {
        self.above.keys().find(|name| home_of(name).is_none() && document_of(name).as_deref() == Some(document) && own_document(name).is_none())
    }

    /// Returns the link that gives the file `document` its path.
    fn link_of(&self, document: &str) -> Option<&String> {
        self.served.iter().find(|(_, link)| matches!(Link::of(link), Some(Link::Path { document: own, .. }) if own == document)).map(|(address, _)| address)
    }

    /// Returns whether the board serves `name` as a piece.
    fn is_piece(&self, name: &str) -> bool {
        self.namers.contains_key(name)
    }
}

impl Reading<'_> {
    /// Reads the state at `snapshot` as the board serves it.
    ///
    /// # Errors
    ///
    /// A read that failed. A state that does not read is none: what of it can be read is
    /// there to be judged.
    pub(super) fn ground(&mut self, finds: &mut Reader<'_>, snapshot: &str, owner: &str) -> Result<Ground, Refusal> {
        let found = match finds.at_address(snapshot) {
            Ok(found) => Ok(found),
            Err(refusal) if refusal.is_of_the_read() => return Err(refusal),
            Err(refusal) => Err(refusal.to_string()),
        };
        // What was read to find it is what is judged: no link is asked for a second time. One
        // that was judged before, and that the board then gave otherwise, makes no state.
        let otherwise = self.acts.holds(finds.links_read(home_of(snapshot).unwrap_or_default()));
        let found = otherwise.map_or(found, |link| Err(format!("the board gave the link {link} in two ways")));
        let mut ground = Ground { snapshot: snapshot.to_string(), owner: owner.to_string(), found, served: BTreeMap::new(), namers: BTreeMap::new(), above: BTreeMap::new(), paths: BTreeMap::new() };
        let mut level = vec![snapshot.to_string()];
        let mut named = 0;
        while !level.is_empty() {
            let Ok(links) = self.acts.links_at(&level).map_err(Refusal::Halt)? else { break };
            let mut next = BTreeSet::new();
            for (address, link) in std::mem::take(&mut level).into_iter().zip(links) {
                let Some(link) = link else { continue };
                if address == snapshot || is_a_piece(&link) {
                    let names: Vec<String> = link.to.iter().map(|span| span.start.clone()).collect();
                    named += names.len() as u64;
                    for name in &names {
                        ground.above.entry(name.clone()).or_default().push(address.clone());
                    }
                    next.extend(names.iter().filter(|name| home_of(name).is_some()).cloned());
                    ground.namers.insert(address.clone(), names);
                }
                ground.served.insert(address, link);
            }
            if named > crate::tree::read::BUDGET {
                break;
            }
            level = next.into_iter().filter(|address| !ground.served.contains_key(address)).collect();
        }
        match &ground.found {
            Ok(found) => ground.paths = found.state.names().iter().map(|entry| (link_of(entry).to_string(), entry.path().as_bytes().to_vec())).collect(),
            Err(_) => {
                let spans: Vec<(String, StoredIspan)> = ground.served.iter().flat_map(|(address, link)| path_words(link).into_iter().flatten().map(|span| (address.clone(), span))).collect();
                let asked: Vec<StoredIspan> = spans.iter().map(|(_, span)| span.clone()).collect();
                if let Ok(words) = self.acts.served_at(&asked).map_err(Refusal::Halt)? {
                    let mut words = words.into_iter();
                    for (address, span) in spans {
                        let text = ground.paths.entry(address).or_default();
                        words.by_ref().take(span.width as usize).flatten().for_each(|word| text.extend(word));
                    }
                }
            }
        }
        Ok(ground)
    }

    /// Judges a piece or the snapshot of `ground`, and returns what it names, where it holds.
    fn piece(&mut self, ground: &Ground, address: &str, things: &mut Vec<Thing>) -> Result<Option<Vec<String>>, Refusal> {
        let (what, ty) = if address == ground.snapshot { (What::Snapshot, T_SNAPSHOT) } else { (What::Piece, T_PIECE) };
        let (mut thing, link) = self.link_of(Side::State, what, address, &ground.owner).map_err(Refusal::Halt)?;
        let names = link.map(|link| {
            let read = as_read(&link);
            if !read.typed_exactly(ty) {
                thing.amiss = Some(Amiss::Another("it is a link of another type".to_string()));
            }
            let names = link.to.into_iter().map(|span| span.start).collect::<Vec<String>>();
            if ground.found.as_ref().is_ok_and(|found| found.state.namers().get(address) != Some(&names)) {
                thing.amiss = Some(Amiss::Another("the board gave it otherwise when it was asked for among others".to_string()));
            }
            names
        });
        let holds = thing.holds();
        things.push(thing);
        Ok(names.filter(|_| holds))
    }

    /// Judges a link that a piece names, and returns it, where it holds and is one that says
    /// something of a file.
    fn name(&mut self, ground: &Ground, address: &str, things: &mut Vec<Thing>) -> Result<Option<LinkRead>, Refusal> {
        let (mut thing, link) = self.link_of(Side::State, What::Name, address, &ground.owner).map_err(Refusal::Halt)?;
        let is_one = link.as_ref().is_none_or(|link| {
            let read = as_read(link);
            Link::of(&read).is_some() || is_a_piece(&read)
        });
        if !is_one {
            thing.amiss = Some(Amiss::Another("it says nothing that a state knows".to_string()));
        }
        let holds = thing.holds();
        things.push(thing);
        Ok(link.filter(|_| holds))
    }

    /// Reads the path that the link `address` gives by the publication in which its words
    /// first went out, where that holds.
    fn path_of(&mut self, ground: &Ground, address: &str, link: &LinkRead, things: &mut Vec<Thing>) -> Result<Option<Vec<u8>>, Refusal> {
        let Some(spans) = path_words(&as_read(link)) else { return Ok(None) };
        let (mut path, mut is_read) = (Vec::new(), true);
        for span in &spans {
            let sought = Sought { side: Side::State, what: What::PathWords, before: What::BeforeThePathWords, of: None };
            let out = self.first_out(sought, span).map_err(Refusal::Halt)?;
            is_read &= out.things.iter().all(Thing::holds);
            things.extend(out.things);
            match out.words {
                Some(words) => path.extend(words.into_iter().flatten()),
                None => is_read = false,
            }
        }
        if is_read && ground.paths.get(address).is_some_and(|served| *served != path) {
            // The file was found by other words than those that its signature covers.
            let at = spans.first().map(|span| format!("{}.{}", span.chain, span.first)).unwrap_or_default();
            if let Some(last) = things.last_mut() {
                last.amiss = Some(Amiss::OtherWords { at });
            }
            return Ok(None);
        }
        Ok(is_read.then_some(path))
    }

    /// Judges what gives the file or the symlink at `path` its place in `ground`.
    ///
    /// # Errors
    ///
    /// A read that failed.
    pub(super) fn entry(&mut self, ground: &Ground, path: &str, things: &mut Vec<Thing>) -> Result<At, Refusal> {
        let from = things.len();
        let Some(address) = ground.paths.iter().find(|(_, own)| *own == path.as_bytes()).map(|(link, _)| link.clone()) else {
            return self.nothing_at(ground, path, things);
        };
        let document = ground.served.get(&address).and_then(Link::of).as_ref().and_then(Link::document).map(str::to_string);
        let version = document.as_deref().and_then(|document| ground.version_of(document)).cloned();
        if document.is_some() && version.is_none() {
            // The name of a file stands there whose version the board does not show.
            things.extend(self.whole(ground)?.things.iter().cloned());
            return Ok(At::NotTold);
        }
        for piece in ground.leads_to([address.clone()].into_iter().chain(version.clone())) {
            self.piece(ground, &piece, things)?;
        }
        if let Some(link) = self.name(ground, &address, things)? {
            self.path_of(ground, &address, &link, things)?;
        }
        // What led here is what was judged: each link was served in one way ([`Reading::ground`]).
        let holds = things[from..].iter().all(Thing::holds);
        Ok(if holds { At::Stands(Entry { link: address, document, version }) } else { At::NotTold })
    }

    /// Tells whether nothing stands at `path`, where the board shows nothing there.
    fn nothing_at(&mut self, ground: &Ground, path: &str, things: &mut Vec<Thing>) -> Result<At, Refusal> {
        let whole = self.whole(ground)?;
        things.extend(whole.things.iter().cloned());
        if let Some(mut thing) = whole.paths.get(path.as_bytes()).and_then(|link| whole.things.iter().find(|thing| thing.address == *link)).cloned() {
            thing.amiss.get_or_insert_with(|| Amiss::Another(format!("it gives the path `{path}`, at which the board showed nothing")));
            things.push(thing);
            return Ok(At::NotTold);
        }
        Ok(if whole.things.iter().all(Thing::holds) { At::Nothing } else { At::NotTold })
    }

    /// Judges every piece of `ground` from the snapshot down and every link that one names,
    /// with the words of each path: once for a state, whatever is asked of it.
    ///
    /// **Cost.** What the reader of signatures asks for very many links
    /// ([`hears_each`](crate::verify::reader::Reader::hears_each)): beside some few lists one
    /// request for each file that went out with its name. What was judged of a state that
    /// shares its pieces with this one is not asked for again.
    fn whole(&mut self, ground: &Ground) -> Result<Rc<Whole>, Refusal> {
        if let Some(whole) = self.wholes.get(&ground.snapshot) {
            return Ok(whole.clone());
        }
        let (mut things, mut paths): (Vec<Thing>, HashMap<Vec<u8>, String>) = (Vec::new(), HashMap::new());
        // Each version by its document, and each name by the file's, with what gives it.
        let (mut versions, mut names): (BTreeMap<String, (String, String)>, BTreeMap<String, String>) = (BTreeMap::new(), BTreeMap::new());
        let (mut words, mut met) = (BTreeSet::new(), BTreeSet::from([ground.snapshot.clone()]));
        let (mut level, mut named, mut amiss) = (vec![ground.snapshot.clone()], 0, Vec::new());
        while !level.is_empty() && named <= crate::tree::read::BUDGET {
            self.judges_each(&level, &ground.owner).map_err(Refusal::Halt)?;
            let mut next = Vec::new();
            for address in std::mem::take(&mut level) {
                if address != ground.snapshot && !ground.is_piece(&address) {
                    let Some(link) = self.name(ground, &address, &mut things)? else { continue };
                    if !is_a_piece(&as_read(&link)) {
                        if let Some(Link::Path { document, .. }) = Link::of(&as_read(&link)) {
                            names.insert(document, address.clone());
                        }
                        let mut of_its_words = Vec::new();
                        match self.path_of(ground, &address, &link, &mut of_its_words)? {
                            Some(path) => drop(paths.insert(path, address.clone())),
                            None if path_words(&as_read(&link)).is_some() && of_its_words.iter().all(Thing::holds) => amiss.push((address.clone(), Amiss::Another("the words of its path were not read".to_string()))),
                            None => {}
                        }
                        // The paths of an import went out in one publication.
                        things.extend(of_its_words.into_iter().filter(|thing| words.insert((thing.what, thing.address.clone())) || !thing.holds()));
                        continue;
                    }
                }
                let Some(all) = self.piece(ground, &address, &mut things)? else { continue };
                named += all.len() as u64;
                for name in all {
                    if home_of(&name).is_none() {
                        versions.insert(document_of(&name).unwrap_or_else(|| name.clone()), (address.clone(), name));
                    } else if met.insert(name.clone()) {
                        next.push(name);
                    }
                }
            }
            level = next;
        }
        if !level.is_empty() {
            amiss.push((ground.snapshot.clone(), Amiss::NoState("it names more than any state may".to_string())));
        }
        // What one of the two lacks is kept back where something else does not hold, which is
        // told then; and else the state was never one.
        if things.iter().all(Thing::holds) {
            amiss.extend(versions.iter().filter(|(document, _)| !names.contains_key(*document)).map(|(_, (piece, version))| (piece.clone(), Amiss::Another(format!("it names the version {version}, and nothing in the state gives that file a path")))));
            amiss.extend(names.iter().filter(|(document, _)| !versions.contains_key(*document)).map(|(document, link)| (link.clone(), Amiss::Another(format!("the state names no version of {document}, to which it gives a path")))));
        }
        for (address, what) in amiss {
            if let Some(thing) = things.iter_mut().find(|thing| thing.address == address) {
                thing.amiss.get_or_insert(what);
            }
        }
        let whole = Rc::new(Whole { things, paths });
        self.wholes.insert(ground.snapshot.clone(), whole.clone());
        Ok(whole)
    }

    /// Judges the state beneath a change of `files`, each by its document and its path, as far
    /// as a landing over it rests on it, and returns each piece on the way; and the path of
    /// each file that is not found in the state and of which it is not known whether anything
    /// stands there.
    ///
    /// # Errors
    ///
    /// A read that failed.
    pub(super) fn beneath(&mut self, ground: &Ground, files: &[(String, String)], things: &mut Vec<Thing>) -> Result<(Vec<Piece>, Vec<String>), Refusal> {
        if let Err(why) = &ground.found {
            let (mut thing, _) = self.link_of(Side::State, What::Snapshot, &ground.snapshot, &ground.owner).map_err(Refusal::Halt)?;
            thing.amiss.get_or_insert_with(|| Amiss::NoState(why.clone()));
            things.push(thing);
        }
        let (mut named, mut not_told) = (Vec::new(), Vec::new());
        for (document, path) in files {
            let found = ground.link_of(document).zip(ground.version_of(document));
            // Where the seal has it at another path no digest is made of it, and the board may
            // be the one that gives it another.
            if !found.is_some_and(|(link, _)| ground.paths.get(link).is_some_and(|own| own == path.as_bytes())) && self.entry(ground, path, things)? == At::NotTold {
                not_told.push(path.clone());
            }
            let Some((link, version)) = found.map(|(link, version)| (link.clone(), version.clone())) else { continue };
            if let Some(own) = self.name(ground, &link, things)? {
                self.path_of(ground, &link, &own, things)?;
            }
            named.extend([link, version]);
        }
        Ok((self.pieces(ground, named, things)?, not_told))
    }

    /// Judges every piece on the way to `named`, with every link that each names, and returns
    /// them by what their signatures cover.
    pub(super) fn pieces(&mut self, ground: &Ground, named: impl IntoIterator<Item = String>, things: &mut Vec<Thing>) -> Result<Vec<Piece>, Refusal> {
        let mut pieces = Vec::new();
        for address in ground.leads_to(named) {
            let Some(names) = self.piece(ground, &address, things)? else { continue };
            let mut links = Vec::new();
            for name in linked(ground, &names) {
                links.extend(self.name(ground, &name, things)?.filter(|link| !is_a_piece(&as_read(link))));
            }
            pieces.push(Piece { address, names, links });
        }
        Ok(pieces)
    }
}

/// Returns the links that `piece` names and that are to be judged as names: all of them
/// where the board serves one of them as a name, and else none, since it is a piece of
/// pieces or of versions then.
///
/// A board that calls a link a piece could else hide a file's leave to be run.
fn linked(ground: &Ground, names: &[String]) -> Vec<String> {
    let links: Vec<String> = names.iter().filter(|name| home_of(name).is_some()).cloned().collect();
    if links.iter().any(|link| !ground.is_piece(link)) { links } else { Vec::new() }
}

fn link_of(entry: &crate::tree::names::Entry) -> &str {
    match entry {
        crate::tree::names::Entry::File(file) => &file.link,
        crate::tree::names::Entry::Symlink(symlink) => &symlink.link,
    }
}

/// Returns the first word of the record that a snapshot names.
pub(super) fn first_of_the_record(link: &LinkRead) -> Option<StoredIspan> {
    content(&link.from)?.into_iter().next().map(|span| StoredIspan { width: 1, ..span })
}
