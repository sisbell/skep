//! A sealed change written into a folder of its own, for whoever judges it to look at, to
//! build and to test (CHANGE-SETS-1110).
//!
//! What such a folder holds is the state that the change was made over, with what was
//! handed in laid over it, and nothing of what its maker did since or of what the project
//! has come to (CHANGE-SETS-1015). It is read by anybody, with no account too. The files
//! are planned, staged and put in their places as at any other export.
//!
//! **Said ahead of the first file** ([`Seat::foretold`](super::Seat::foretold)): whose
//! change it is, by its title and its seal; the state beneath, and a later one of the
//! project; the digest of what was read of it, made of the very bytes that are written
//! (CHANGE-SETS-1481); that every other file is there on the board's word alone, and that
//! nothing was held to a signature; and, where it is not the reader's own, that the code
//! is another's, and is to be run only where it can read no key (CHANGE-SETS-1253,
//! CHANGE-SETS-1456). This build starts no such run, and has no command for one.
//!
//! **A new or an empty folder alone,** and none that stands in a project's: whoever builds
//! there builds what was handed in and nothing else. No later export brings such a folder
//! on, the same line neither, since a build or a test may have written there. What a line
//! typed in it is told is [`what_it_holds`].
//!
//! **The record names the seal from its first writing on** (CHANGE-SETS-1127), and the
//! state that is still being written beside it until every file stands. So a folder that a
//! stop left is known for one that does not hold all of it, and the same line goes on
//! there; but not where a file was altered or put there meanwhile, or skep's list of the
//! files is lost: a new folder is asked for then.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt::Display;
use std::fs;
use std::path::Path;

use crate::address::{account_of, document_of};
use crate::change::sealed::{self, At, Look, NoSeal, Sealed, Side};
use crate::sheet::shell_path;
use crate::tree::plan::said::sentence;
use crate::tree::read::{Found, Notice, Reader};
use crate::tree::record::{self, Base, Config, Fault, Held, MadeBy, FOLDER};
use crate::tree::source::shown;
use crate::tree::typed::{Settings, Typed};

use super::disk::{self, Seen, Way};
use super::said::notice_line;
use super::{paths_of, Ending, RefusedPath, Run, Stop, Taken, Wanted, Wants, Where};

/// The most paths that the statement names one by one.
const NAMED: usize = 12;

/// The sealed change that an export writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seal {
    /// The seal, by its version's address, as the line names it.
    pub address: String,
    /// What was read of it; `None` where the run ended before that.
    pub read: Option<SealRead>,
}

/// What an export tells of a sealed change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealRead {
    /// The change's edition.
    pub edition: String,
    /// The account that handed it in.
    pub maker: String,
    /// Whether that is the account that the export reads as; `None` where it reads as a
    /// guest.
    pub is_own: Option<bool>,
    /// Its title.
    pub title: Vec<u8>,
    /// The digest of what was read of it (CHANGE-SETS-1479).
    pub digest: String,
    /// What it does not say by its form.
    pub silence: Option<&'static str>,
    /// The files that it changes, by path.
    pub changes: Vec<String>,
    /// The project's current state, where that is another than the one beneath the change.
    pub current: Option<String>,
}

impl Seal {
    /// Returns its title and its address, as a sentence names it.
    pub(super) fn named(&self) -> String {
        match &self.read {
            Some(read) => format!("the sealed change \"{}\" ({})", shown(&read.title), self.address),
            None => format!("the sealed change {}", self.address),
        }
    }
}

/// The files of a sealed change that is laid over the state.
pub(super) struct Lay {
    /// The seal.
    pub seal: String,
    /// The bytes of each file that it changes, by path.
    pub texts: BTreeMap<String, Vec<u8>>,
}

/// Returns what the folder at `at` holds, where its record names a sealed change: with what
/// the folder is for, and, where it does not hold all of the change, the line that goes on.
/// `settings` are those that stand behind that line.
pub fn what_it_holds(at: &Path, config: &Config, settings: &Settings) -> Option<String> {
    let seal = config.sealed.as_ref()?;
    let folder = shown(at.as_os_str().as_encoded_bytes());
    let state = config.base.as_ref().or(config.going.as_ref()).map_or_else(String::new, |state| format!(" the state {} of", state.snapshot));
    let is = if config.going.is_some() {
        let line = Typed::over(Path::new(""), None, settings.clone()).exports_seal(seal, at);
        format!("{folder} is to hold the sealed change {seal}, laid over{state} the project {}, and does not hold all of it: the export that writes it was stopped, or is still at work. `{line}` goes on with it.", config.tree)
    } else {
        format!("{folder} holds the sealed change {seal}, laid over{state} the project {}.", config.tree)
    };
    Some(format!("{is} The folder is there to look at, to build and to test, and what was handed in is not edited: no change is made in it."))
}

/// Finds the nearest folder above `folder`, or above where it would be made, that has a
/// record of skep's.
fn within_another(folder: &Path) -> Result<Option<(std::path::PathBuf, Config)>, Fault> {
    let whole = std::path::absolute(folder).unwrap_or_else(|_| folder.to_path_buf());
    // Where it stands itself, what is above it is its own way's and not the typed one's.
    let stands = whole.ancestors().find_map(|at| Some((at == whole, fs::canonicalize(at).ok()?)));
    match stands {
        Some((true, at)) => at.parent().map_or(Ok(None), record::nearest),
        Some((false, at)) => record::nearest(&at),
        None => Ok(None),
    }
}

impl Run<'_> {
    /// Refuses a folder above which another has a record of skep's, and which the sealed
    /// change of this line is therefore not written into.
    pub(super) fn stands_by_itself(&self, folder: &Path, at: &str) -> Result<(), Stop> {
        let Some((above, _)) = within_another(folder)? else { return Ok(()) };
        Err(Stop::refused(format!("{at} stands in {}, which is a folder that skep writes, or that a project or a look was made of. A sealed change is written into a new or an empty folder that stands in none of those. Name one elsewhere.", shown(above.as_os_str().as_encoded_bytes()))))
    }

    /// Asks whether the run may write `seal` into the folder at `at`, whose record is
    /// `config`: only where an export of the same one was stopped there.
    pub(super) fn goes_on_with(&self, seal: &str, config: &Config, chain: &str, folder: &Path, at: &str) -> Result<(), Stop> {
        let elsewhere = "A sealed change is written into a new or an empty folder: name one.";
        if config.chain != chain {
            return Err(Stop::refused(format!("{at} is the working folder of {} on another board, {}. {elsewhere}", config.tree, shown(config.origin.as_bytes()))));
        }
        match (&config.sealed, &config.going) {
            (Some(own), Some(_)) if own == seal => Ok(()),
            (Some(own), None) if own == seal => Err(Stop::refused(format!("{at} holds the sealed change {seal} already, since an export of it ended there. What was written or built there since is not looked at. {elsewhere}"))),
            (Some(_), _) => Err(Stop::refused(format!("{} {elsewhere}", what_it_holds(folder, config, &self.answer.typed.settings).unwrap_or_default()))),
            (None, _) => Err(Stop::refused(format!("{at} is the folder of the project {}, and nothing was written there. {elsewhere}", config.tree))),
        }
    }

    /// Writes the sealed change at `seal` into the folder that the line names.
    pub(super) fn exported_seal(&mut self, seal: &str, wanted: &Wanted, chain: &str) -> Result<Ending, Stop> {
        let Where::Folder(folder) = &wanted.into else {
            return Err(Stop::refused("No folder is named. A sealed change is written into a new or an empty folder: name one."));
        };
        let taken = self.taken(folder, None, Some(chain))?;
        self.answer.halfway = taken.record.is_some();
        let ended = self.seal_into(seal, chain, &taken);
        if ended.is_err() && !self.answer.wrote && taken.record.is_none() {
            taken.leave();
        }
        ended
    }

    fn seal_into(&mut self, address: &str, chain: &str, taken: &Taken) -> Result<Ending, Stop> {
        let mut reader = Reader::new(self.board, self.token);
        let sealed = self.sealed_at(&reader, address)?;
        let (Found { acted, state, others }, Look { files, digest, .. }) = sealed::look(&mut reader, &sealed)?.map_err(|no| match no {
            NoSeal::Unknown(met) => not_whole(address, &met),
            NoSeal::Another(another) => Stop::refused(format!("Of the seal {address}: {another}. So nothing of it is written.")),
            NoSeal::NoVersion | NoSeal::NoSeal => not_whole(address, &"it reads otherwise than it did a moment ago"),
        })?;
        let tree = acted.tree.address.clone();
        let current = acted.notices.iter().find_map(|notice| if let Notice::NotCurrent { current } = notice { current.clone() } else { None });
        self.answer.tree = Some(tree.clone());
        self.answer.published = Some(acted.tree.published);
        self.answer.seal = Some(Seal {
            address: address.to_string(),
            read: Some(SealRead {
                edition: sealed.edition.clone(),
                maker: sealed.says.maker.clone(),
                is_own: self.account.map(|account| account == sealed.says.maker),
                title: sealed.title.clone(),
                digest,
                silence: sealed.says.form.silence(),
                changes: files.iter().map(|file| file.path.clone()).collect(),
                current,
            }),
        });
        // One that brings a file in or takes one out is refused above.
        let texts: Vec<(String, Side)> = files.into_iter().filter_map(|file| Some((file.path, file.after?))).collect();
        let may_run: BTreeMap<String, bool> = texts.iter().map(|(path, side)| (path.clone(), side.executable)).collect();
        let found = Found { state: state.with_modes(&may_run, address), acted, others };
        let target = Base { snapshot: found.acted.snapshot.clone(), position: found.state.at(), change: None };
        self.answer.snapshot = Some(target.clone());
        let (left_out, statement) = reader.left_out(&found)?;
        self.answer.left_out = left_out;

        self.answer.foretold = self.foretells(&found);
        self.seat.foretold(&self.answer.foretold);

        let first = taken.record.is_none();
        let config = Config {
            origin: self.board.dialed().to_string(),
            chain: chain.to_string(),
            tree,
            principal: self.principal.or_else(|| taken.record.as_ref().and_then(|record| record.config.principal)),
            change: None,
            sealed: Some(address.to_string()),
            base: None,
            going: Some(target),
            passed: Vec::new(),
            made_by: MadeBy::Export,
        };
        let lay = Lay { seal: address.to_string(), texts: texts.into_iter().map(|(path, side)| (path, side.bytes)).collect() };
        let wants = Wants { state: &found.state, commit: statement.and_then(|statement| statement.commit), laid: None, sealed: Some(&lay) };
        let ended = self.written(&wants, taken, Some(&config), &BTreeMap::new(), &mut reader);
        self.tells_of_every_copy(Some((found.state.names(), true)));
        let ending = ended?;
        self.answer.ending = ending;
        self.answer.say_sealed(first);
        Ok(ending)
    }

    /// Reads the seal at `address`.
    ///
    /// # Errors
    ///
    /// Where that is another address of a change's page, the refusal gives the newest
    /// seal's, which whoever typed the line may not have read (SOURCE-CLIENT-1722).
    fn sealed_at(&self, reader: &Reader<'_>, address: &str) -> Result<Sealed, Stop> {
        let is_a_page = document_of(address).as_deref() == Some(address);
        Err(Stop::refused(match sealed::at(reader, address)? {
            At::Seal(sealed) => return Ok(*sealed),
            At::OfAChange { newest } => {
                let is = if is_a_page { "is the page of a change, and not one of its seals" } else { "is no seal, and the page that it names is that of a change" };
                format!("{address} {is}: a change can be sealed again, so a seal is named by its own address. The newest is {newest}. Look at that one before you go by it: `skep change show {newest}{}`.", self.answer.typed.settings.words())
            }
            At::WithPaths(sealed) => format!("{} This build of skep cannot write that out yet, so nothing of it is written: a part would pass for the whole. A later build can.", sealed.of_its_paths()),
            At::NotKnown { version, met } if version == address => return Err(not_whole(address, &met)),
            At::NotKnown { version, met } => sentence(&format!("{address} is no seal. The newest version of its page, {version}, says that it is one, and {met}")),
            At::Public | At::Private | At::Nothing if is_a_page => format!("{address} is no seal: a seal is one version of the public page on which a change was handed in, with an address such as {address}.1, which `skep seal` gave to whoever handed it in."),
            At::Public => format!("What stands at {address} is public, of {}'s, and does not say that it is a seal.", account_of(address).unwrap_or_default()),
            At::Private | At::Nothing => format!("No public version stands at {address}, so it is no seal. `skep seal` gave the seal's address to whoever handed the change in."),
        }))
    }

    /// Says what the folder will hold, ahead of the first file.
    fn foretells(&self, found: &Found) -> Vec<String> {
        let (Some(seal), Some(folder)) = (&self.answer.seal, &self.answer.folder) else { return Vec::new() };
        let Some(read) = &seal.read else { return Vec::new() };
        let (maker, state, tree) = (&read.maker, &found.acted.snapshot, &found.acted.tree.address);
        let own = if read.is_own == Some(true) { ", which is your own account" } else { "" };
        let mut said = vec![format!("{} will hold {}. It was handed in by {maker}{own}.", shown(folder.as_os_str().as_encoded_bytes()), seal.named())];
        if read.is_own != Some(true) {
            let whose = if read.is_own.is_none() { format!("Nobody is signed in here, so the code of the change is taken for another's, {maker}'s.") } else { format!("The code of the change is another's, {maker}'s, and not yours.") };
            said.push(format!("{whose} Build it and run it, its tests too, only where it can read no key of yours, no session and nothing else that you would not give to {maker}: as another user of the machine, in a closed box or on another machine. This build of skep starts no such run, and takes no command for one."));
        }
        let notices = &found.acted.notices;
        let is_older = !notices.iter().any(|notice| matches!(notice, Notice::NeverCurrent | Notice::TakenBack { .. }));
        let later = read.current.as_ref().map_or_else(String::new, |current| format!(" The project has {} state by now, {current}, and nothing of that one is in this folder.", if is_older { "a later" } else { "another" }));
        said.push(format!("Beneath the change stands the state {state} of the project {tree}, the one that it was made over.{later}"));
        said.extend(notices.iter().filter(|notice| !matches!(notice, Notice::NotCurrent { current: Some(_) })).filter_map(|notice| notice_line(notice, tree)));
        let n = read.changes.len();
        let mut paths = read.changes.iter().take(NAMED).map(|path| shown(path.as_bytes())).collect::<Vec<_>>().join(", ");
        if n > NAMED {
            paths += &format!(" and {} more", n - NAMED);
        }
        let over = match n {
            0 => " alone, which changes no file".to_string(),
            1 => format!(" and the one file that the change changes, as it was and as it is now: {paths}"),
            n => format!(" and the {n} files that the change changes, each as it was and as it is now: {paths}"),
        };
        said.push(format!("The digest of what was read of the seal is {}. It is over the seal{over}.", read.digest));
        said.push("Every other file of the folder is there on the board's word alone: the change leaves it as it is, and the digest does not hold it. Nothing at all was held to a signature, the seal neither.".to_string());
        said
    }
}

/// Refuses to go on in a folder that a stop left, where anything in it is not as the runs
/// before this one wrote it: `edited` are the files of skep's that are others by now.
///
/// What was handed in would else stand beside what somebody put there, and be built with it.
pub(super) fn is_as_left(held: &Held, edited: &BTreeSet<String>, is_a_states: impl Fn(&str) -> bool) -> Result<(), Stop> {
    let mut paths: Vec<RefusedPath> = edited.iter().map(|path| RefusedPath::of(path, "it was altered since skep wrote it")).collect();
    paths.extend(strangers(held, is_a_states)?.into_iter().map(|path| RefusedPath::of(path, "neither the change nor the state beneath it has it")));
    if paths.is_empty() {
        return Ok(());
    }
    paths.sort_by(|a, b| a.path.cmp(&b.path));
    let said = format!("An export of this sealed change was stopped here, and since then something in the folder is not as skep left it, at {}. So it is not gone on with here. Export the change into a new folder: what stands in this one stays as it is.", paths_of(paths.len()));
    Err(Stop::Refused { said: vec![said], paths })
}

/// Returns whatever stands in the folder at a path that is none of the state's, but for
/// folders with nothing in them, what skep keeps and what Finder puts there.
fn strangers(held: &Held, is_a_states: impl Fn(&str) -> bool) -> Result<Vec<String>, Fault> {
    let (mut found, mut folders) = (Vec::new(), vec![String::new()]);
    while let Some(within) = folders.pop() {
        let Way::To(dir) = disk::folder(held, &within)? else { continue };
        for name in dir.names().map_err(record::disk(dir.at(), "listed"))? {
            let is_skeps = within.is_empty() && [FOLDER.to_string(), format!("._{FOLDER}")].iter().any(|own| name == OsString::from(own));
            if is_skeps || record::is_finders(name.as_encoded_bytes()) {
                continue;
            }
            let Some(text) = name.to_str() else {
                found.push(shown(name.as_encoded_bytes()));
                continue;
            };
            let path = if within.is_empty() { text.to_string() } else { format!("{within}/{text}") };
            match disk::look_in(&dir, OsStr::new(text))? {
                Seen::Folder => folders.push(path),
                Seen::Nothing => {}
                _ if is_a_states(&path) => {}
                _ => found.push(path),
            }
        }
    }
    Ok(found)
}

/// Returns the refusal of the seal at `address`, of which not all is read.
fn not_whole(address: &str, met: &dyn Display) -> Stop {
    Stop::refused(sentence(&format!("the seal {address} is not one that this build of skep reads whole, so nothing of it is written: {met}")))
}

impl Typed {
    /// Returns the line that writes the sealed change at `seal` into the folder at `into`.
    pub(super) fn exports_seal(&self, seal: &str, into: &Path) -> String {
        format!("skep export --seal {seal} {}{}", shell_path(into), self.settings.words())
    }
}
