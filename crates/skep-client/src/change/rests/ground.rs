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
//! **Where nothing stands at a path** the pieces that could have named it are on the way, and
//! the words of each name there ([`Reading::could_name`]). Which those are is told by how a
//! state is cut (TREE-RECORD-1263): a folder's names stand in pieces of their own, one of
//! them is enough to tell of which folder such a piece is, and the version of each file of
//! the top folder is named by the snapshot or a part of it. Whatever tells it is judged.

use std::collections::{BTreeMap, BTreeSet};

use super::reading::{as_read, Reading, Sought};
use super::thing::{Amiss, Side, Thing, What};
use crate::address::{document_of, own_document};
use crate::board::frames::{T_PIECE, T_SNAPSHOT};
use crate::board::LinkValue;
use crate::meta::{content, Link};
use crate::publication::StoredIspan;
use crate::tree::read::{home_of, Found, Reader, Refusal};
use crate::tree::state::order;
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
    /// Nothing does, and each piece that could have named it holds, with its names.
    Nothing,
    /// It is not known: of what was judged something does not hold.
    NotTold,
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

/// Returns the folder of `path`, and the empty one for a path of the top folder.
fn folder_of(path: &[u8]) -> &[u8] {
    path.iter().rposition(|byte| *byte == b'/').map_or(&[], |at| &path[..at])
}

/// Returns whether `folder` is `other` or stands above it.
fn is_above(folder: &[u8], other: &[u8]) -> bool {
    folder.is_empty() || other.strip_prefix(folder).is_some_and(|rest| rest.is_empty() || rest[0] == b'/')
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

    fn names_of(&self, piece: &str) -> &[String] {
        self.namers.get(piece).map_or(&[], Vec::as_slice)
    }

    /// Returns whether the board serves `name` as a piece.
    fn is_piece(&self, name: &str) -> bool {
        self.namers.contains_key(name)
    }
}

/// What the look for the pieces that could have named a path met at a piece.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Met {
    /// What tells of which folder it is does not hold.
    NotTold,
    /// It is on the way, or something beneath it is.
    OnTheWay,
    /// It names nothing of that folder.
    Elsewhere,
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
            let is_told = self.could_name(ground, folder_of(path.as_bytes()), things)?;
            return Ok(if is_told && things[from..].iter().all(Thing::holds) { At::Nothing } else { At::NotTold });
        };
        let document = ground.served.get(&address).and_then(Link::of).as_ref().and_then(Link::document).map(str::to_string);
        let version = document.as_deref().and_then(|document| ground.version_of(document)).cloned();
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

    /// Judges the pieces that could have named something in `folder`, with the words of each
    /// name there, and returns whether it is told which they are, if all of it holds.
    fn could_name(&mut self, ground: &Ground, folder: &[u8], things: &mut Vec<Thing>) -> Result<bool, Refusal> {
        let snapshot = ground.snapshot.clone();
        let Some(names) = self.piece(ground, &snapshot, things)? else { return Ok(false) };
        let versions: Vec<&String> = names.iter().filter(|name| home_of(name).is_none()).collect();
        if folder.is_empty() && !versions.is_empty() {
            // Files of the top folder stand in the snapshot itself: their names tell where
            // that folder's stand.
            let (mut links, mut is_told) = (Vec::new(), true);
            for version in versions {
                match document_of(version).and_then(|document| ground.link_of(&document)) {
                    Some(link) => links.push(link.clone()),
                    // A file with no name: the rest tell where it would stand.
                    None => is_told = false,
                }
            }
            let pieces = ground.leads_to(links);
            let mut beside = pieces.clone();
            // A folder's names that take several pieces stand beneath one of their own.
            for piece in pieces.iter().filter(|piece| **piece != snapshot) {
                let names = ground.names_of(piece);
                if !names.is_empty() && names.iter().all(|name| ground.is_piece(name)) {
                    beside.extend(names.iter().cloned());
                }
            }
            for piece in beside {
                self.names_there(ground, &piece, things)?;
            }
            return Ok(is_told);
        }
        let met = self.beneath_of(ground, &snapshot, names, folder, things)?;
        Ok(met != Met::NotTold)
    }

    /// Judges `piece` and every link that it names, with the words of each path; the pieces
    /// that it names beside no name are left to whoever asks for them.
    fn names_there(&mut self, ground: &Ground, piece: &str, things: &mut Vec<Thing>) -> Result<(), Refusal> {
        let Some(names) = self.piece(ground, piece, things)? else { return Ok(()) };
        for name in linked(ground, &names) {
            if let Some(link) = self.name(ground, &name, things)? {
                self.path_of(ground, &name, &link, things)?;
            }
        }
        Ok(())
    }

    /// Looks beneath `piece`, which holds and names `names`, for what could have named
    /// something in `folder`.
    fn beneath_of(&mut self, ground: &Ground, piece: &str, names: Vec<String>, folder: &[u8], things: &mut Vec<Thing>) -> Result<Met, Refusal> {
        let (is_top, mut all) = (piece == ground.snapshot, Met::Elsewhere);
        let links = linked(ground, &names);
        let versions: Vec<&String> = names.iter().filter(|name| home_of(name).is_none()).collect();
        // A piece stands below the one that names it, so this ends whatever was written.
        let pieces: Vec<&String> = names.iter().filter(|name| ground.is_piece(name) && order(name, piece).is_lt()).collect();
        if !links.is_empty() {
            // One name tells of which folder a piece of names is. One that holds versions as
            // well, or is the snapshot, is cut otherwise than skep cuts, and is read whole.
            if !is_top && versions.is_empty() {
                let first = links.iter().find(|link| ground.paths.contains_key(*link)).unwrap_or(&links[0]);
                let Some(link) = self.name(ground, first, things)? else { return Ok(Met::NotTold) };
                let Some(path) = self.path_of(ground, first, &link, things)? else { return Ok(Met::NotTold) };
                if folder_of(&path) != folder {
                    return Ok(Met::Elsewhere);
                }
            }
            self.names_there(ground, piece, things)?;
        } else if !is_top && !versions.is_empty() {
            if folder.is_empty() {
                // The names of the top folder stand beneath no piece of versions.
                return Ok(Met::Elsewhere);
            }
            let named = versions.iter().find_map(|version| ground.link_of(&document_of(version)?)).cloned();
            let path = match &named {
                Some(first) => match self.name(ground, first, things)? {
                    Some(link) => self.path_of(ground, first, &link, things)?,
                    None => None,
                },
                None => None,
            };
            match path {
                Some(path) if !is_above(folder_of(&path), folder) => return Ok(Met::Elsewhere),
                Some(_) => {}
                // What stands beneath it is looked at all the same.
                None => all = Met::NotTold,
            }
        }
        if !links.is_empty() {
            all = Met::OnTheWay;
        }
        for (index, beneath) in pieces.iter().enumerate() {
            let Some(names) = self.piece(ground, beneath, things)? else {
                all = Met::NotTold;
                continue;
            };
            match self.beneath_of(ground, beneath, names, folder, things)? {
                Met::NotTold => all = Met::NotTold,
                Met::OnTheWay if all == Met::NotTold => {}
                Met::OnTheWay => all = Met::OnTheWay,
                // The first part of another folder's names tells of the rest of them.
                Met::Elsewhere if index == 0 && !is_top && versions.is_empty() && is_of_one_other_folder(ground, &pieces, folder) => return Ok(Met::Elsewhere),
                Met::Elsewhere => {}
            }
        }
        Ok(all)
    }

    /// Judges the state beneath a change of `files`, each by its document and its path, as far
    /// as a landing over it rests on it, and returns each piece on the way.
    ///
    /// # Errors
    ///
    /// A read that failed.
    pub(super) fn beneath(&mut self, ground: &Ground, files: &[(String, String)], things: &mut Vec<Thing>) -> Result<Vec<Piece>, Refusal> {
        if let Err(why) = &ground.found {
            let (mut thing, _) = self.link_of(Side::State, What::Snapshot, &ground.snapshot, &ground.owner).map_err(Refusal::Halt)?;
            thing.amiss.get_or_insert_with(|| Amiss::NoState(why.clone()));
            things.push(thing);
        }
        let (mut named, mut lacks) = (Vec::new(), BTreeSet::new());
        for (document, path) in files {
            match (ground.link_of(document), ground.version_of(document)) {
                (Some(link), Some(version)) => {
                    // Where the seal has it at another path no digest is made of it.
                    named.extend([link.clone(), version.clone()]);
                    let link = link.clone();
                    if let Some(own) = self.name(ground, &link, things)? {
                        self.path_of(ground, &link, &own, things)?;
                    }
                }
                _ => drop(lacks.insert(folder_of(path.as_bytes()).to_vec())),
            }
        }
        for folder in lacks {
            self.could_name(ground, &folder, things)?;
        }
        self.pieces(ground, named, things)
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

/// Returns whether all that the board serves beneath `pieces` are names of one folder that is
/// not `folder`.
fn is_of_one_other_folder(ground: &Ground, pieces: &[&String], folder: &[u8]) -> bool {
    let mut folders = BTreeSet::new();
    let mut left: Vec<&str> = pieces.iter().map(|piece| piece.as_str()).collect();
    while let Some(piece) = left.pop() {
        for name in ground.names_of(piece) {
            if ground.is_piece(name) {
                left.push(name);
            } else if home_of(name).is_none() {
                return false;
            } else if let Some(path) = ground.paths.get(name) {
                folders.insert(folder_of(path));
            }
        }
    }
    folders.len() == 1 && !folders.contains(folder)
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

#[cfg(test)]
mod tests {
    use super::{folder_of, is_above};

    #[test]
    fn a_folder_is_told_by_its_parts() {
        assert_eq!([&b"a.txt"[..], b"src/a", b"src/b/c"].map(folder_of), [&b""[..], b"src", b"src/b"]);
        assert!(is_above(b"", b"src") && is_above(b"src", b"src") && is_above(b"src", b"src/b"));
        assert!(!is_above(b"src", b"") && !is_above(b"src", b"srcs") && !is_above(b"src/b", b"src"));
    }
}
