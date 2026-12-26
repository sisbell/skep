//! The secrets this client itself holds, which the check compares exactly.
//!
//! They are the seed of every key file in the key store and the token of the
//! session an act is made under (PUB-2833). Nothing tells such a value apart
//! by its form, 64 or 32 digits like any hash, so each is compared with the
//! digits of what goes out, in either case and past any white space among
//! them. So a seed is met in one run, as a key file writes it, and in the
//! eight groups over two lines that the sheet prints.
//!
//! **A key file that cannot be read** stops an act that publishes, though the
//! act is signed by another key (PUB-2837): what goes out could not be
//! compared with it. The type that holds the seeds holds the names of those
//! files too, and making it never fails, so a caller that publishes nothing
//! meets no refusal.

use std::fmt;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::OnceLock;

use super::by_the_list;
use super::kinds::Kind;
use crate::board::Token;
use crate::sheet::{KeyFileError, Seed};
use crate::store::{FileStore, StoreError};

/// How many digits a session's token has.
const TOKEN_DIGITS: usize = 32;

/// The seeds that this machine's key store holds, for the check to compare.
///
/// The store makes it ([`FileStore::own_secrets`]). It reads the store's key
/// files at the first act it judges, once, and wipes the seeds as it is
/// dropped; so it is made for one act and not kept.
pub struct OwnSecrets {
    store: Option<FileStore>,
    keys: OnceLock<Keys>,
}

/// What a store's key files gave.
#[derive(Default)]
struct Keys {
    seeds: Vec<Seed>,
    unread: Vec<UnreadKey>,
}

/// A key file, or the folder of them, that could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadKey {
    /// Its name in the store, which holds no path of this machine; nothing
    /// where the name is itself a secret, or could not be judged.
    pub name: Option<String>,
    /// Its path, for whoever may be shown one; the folder it lies in where it
    /// is not named.
    pub path: PathBuf,
    /// Why it was not read.
    pub why: Unread,
}

/// Why a key file was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unread {
    /// Its contents are no key.
    Damaged,
    /// A newer skep wrote it.
    Newer,
    /// The file, or the store's folder of keys, refused the read.
    Refused,
}

impl UnreadKey {
    fn of(error: StoreError) -> UnreadKey {
        let (path, why) = match error {
            StoreError::KeyFile { path, error: KeyFileError::Newer { .. } } => (path, Unread::Newer),
            StoreError::KeyFile { path, .. } => (path, Unread::Damaged),
            StoreError::Io { path, .. } | StoreError::KeysUnreadable { path, .. } => (path, Unread::Refused),
            _ => (PathBuf::new(), Unread::Refused),
        };
        UnreadKey { name: path.file_name().map(|name| name.to_string_lossy().into_owned()), path, why }
    }

    /// Takes the name out where it holds one of the kinds the check looks for,
    /// `own` among them.
    pub(super) fn unnamed_if_secret(&mut self, own: Own<'_>) {
        let judged = self.path.file_name().map(|name| by_the_list(own, &[name.as_encoded_bytes()]));
        if judged.is_some_and(|judged| judged.map_or(true, |found| !found.is_empty())) {
            self.name = None;
            self.path.pop();
        }
    }

    /// Returns what it is told by: its name, or that it has none to tell.
    pub(super) fn told(&self) -> String {
        self.name.as_ref().map_or_else(|| "a file whose name is not spelled here, since a secret stands in it,".to_string(), |name| format!("`{name}`"))
    }

    /// Returns what can be done, in the words of the store's own refusal.
    pub fn way_on(&self) -> &'static str {
        match self.why {
            Unread::Damaged => "move that file out of the store's `keys/` directory — aside, not deleted, since it may be a key you hold nowhere else",
            Unread::Newer => "upgrade skep: a newer skep wrote this key",
            Unread::Refused => "restore the read of it to the user that runs skep",
        }
    }
}

/// The name alone, where it is no secret, and why.
impl fmt::Display for UnreadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let why = match self.why {
            Unread::Damaged => "it holds no key that skep can read",
            Unread::Newer => "a newer skep than this one wrote it",
            Unread::Refused => "it could not be read",
        };
        write!(f, "{} in this machine's key store: {why}", self.told())
    }
}

impl OwnSecrets {
    /// Returns the secrets of a client that has no key store.
    pub const fn none() -> OwnSecrets {
        OwnSecrets { store: None, keys: OnceLock::new() }
    }

    pub(crate) fn of(store: FileStore) -> OwnSecrets {
        OwnSecrets { store: Some(store), keys: OnceLock::new() }
    }

    fn keys(&self) -> &Keys {
        self.keys.get_or_init(|| {
            let mut keys = Keys::default();
            match self.store.as_ref().map(FileStore::seeds) {
                None => {}
                Some(Err(folder)) => keys.unread.push(UnreadKey::of(folder)),
                Some(Ok(files)) => {
                    for file in files {
                        match file {
                            Ok(seed) => keys.seeds.push(seed),
                            Err(error) => keys.unread.push(UnreadKey::of(error)),
                        }
                    }
                }
            }
            // A name is compared with the seeds too, once every one is read.
            let mut unread = std::mem::take(&mut keys.unread);
            let read = OwnSecrets { store: None, keys: OnceLock::from(keys) };
            unread.iter_mut().for_each(|key| key.unnamed_if_secret(read.beside(None)));
            Keys { unread, ..read.keys.into_inner().unwrap_or_default() }
        })
    }

    /// Returns the key files that could not be read, in name order.
    pub fn unread(&self) -> &[UnreadKey] {
        &self.keys().unread
    }

    /// Returns what an act under `token` is compared with.
    pub fn beside<'o>(&'o self, token: Option<&'o Token>) -> Own<'o> {
        Own { secrets: self, token }
    }
}

/// It prints as none of itself, nor of where it lies.
impl fmt::Debug for OwnSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OwnSecrets(…)")
    }
}

/// The secrets of a client that has no key store.
#[cfg(any(feature = "tree", test))]
pub(crate) static NO_SECRETS: OwnSecrets = OwnSecrets::none();

/// The secrets one act is compared with: the store's and the session's.
#[derive(Debug, Clone, Copy)]
pub struct Own<'o> {
    secrets: &'o OwnSecrets,
    token: Option<&'o Token>,
}

impl<'o> Own<'o> {
    /// Returns the key files that could not be read ([`OwnSecrets::unread`]).
    #[cfg(feature = "tree")]
    pub(crate) fn unread(self) -> &'o [UnreadKey] {
        self.secrets.unread()
    }

    /// Returns where one of the secrets stands in `text` from `from` on, in
    /// order.
    pub(super) fn among(self, text: &[u8], from: usize) -> Vec<(Range<usize>, Kind)> {
        let seeds = self.secrets.keys().seeds.iter().map(|seed| (Digits::Bytes(seed.bytes()), Kind::OwnKey));
        let token = self.token.map(|token| (Digits::Text(token.as_str().as_bytes()), Kind::OwnSession));
        let sought: Vec<(Digits<'o>, Kind)> = seeds.chain(token).collect();
        let (mut found, mut run) = (Vec::new(), Vec::new());
        for (at, byte) in text.iter().enumerate().skip(from) {
            match digit(*byte) {
                Some(digit) => run.push((at, digit)),
                None if byte.is_ascii_whitespace() => {}
                None => {
                    in_a_run(&run, &sought, &mut found);
                    run.clear();
                }
            }
        }
        in_a_run(&run, &sought, &mut found);
        found
    }
}

/// Finds each of `sought` in one run of digits.
fn in_a_run(run: &[(usize, u8)], sought: &[(Digits<'_>, Kind)], found: &mut Vec<(Range<usize>, Kind)>) {
    let mut start = 0;
    while run.len() - start >= TOKEN_DIGITS {
        let rest = &run[start..];
        let met = sought.iter().find(|(digits, _)| rest.len() >= digits.count() && rest.iter().zip(0..digits.count()).all(|((_, digit), n)| *digit == digits.nth(n)));
        match met {
            Some((digits, kind)) => {
                found.push((rest[0].0..rest[digits.count() - 1].0 + 1, *kind));
                start += digits.count();
            }
            None => start += 1,
        }
    }
}

/// The digits of a secret, read where they lie and never copied out.
enum Digits<'o> {
    /// Two digits a byte, the high one first.
    Bytes(&'o [u8; 32]),
    /// The digits as text.
    Text(&'o [u8]),
}

impl Digits<'_> {
    fn count(&self) -> usize {
        match self {
            Digits::Bytes(bytes) => bytes.len() * 2,
            Digits::Text(text) => text.len(),
        }
    }

    fn nth(&self, n: usize) -> u8 {
        match self {
            Digits::Bytes(bytes) => bytes[n / 2] >> (if n.is_multiple_of(2) { 4 } else { 0 }) & 0xf,
            // A token is lowercase hex alone (`Token::parse`).
            Digits::Text(text) => digit(text[n]).unwrap_or_default(),
        }
    }
}

/// Returns the value of a digit of base 16, in either case.
fn digit(byte: u8) -> Option<u8> {
    char::from(byte).to_digit(16).map(|digit| digit as u8)
}

