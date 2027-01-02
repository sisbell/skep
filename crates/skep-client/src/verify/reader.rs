//! The reader that gives one act its word, from what a board serves.
//!
//! [`Reader::word_of`] is asked about the address of a version or of a link. It takes the
//! act that wrote it, reads its row of the feed, puts together what its author signed,
//! and tries the signature by each key that counted for the account at that position. Its
//! answer is one [`Word`], with what the signature covers and what it does not show
//! (`word`). It writes nothing, and asks for no past state of the board.
//!
//! **The order.** An act at or below the board's claim reads *before attestation*,
//! whatever it carries. Then its row is read: an act that this reader does not put
//! together is named and never called unsigned, a signature that is lost or cut away is
//! said to be, and one that is not there makes the act *unsigned*. Then the body is put
//! together and the signature tried. Only once it verifies are the addresses that the
//! board gave held to what they have to be, and a disavowal looked for.
//!
//! **The account is the address's own.** An act counts for the account under which its
//! address stands and for no other (SIGNED-OPS-1502), so a board that
//! names another owner gets no word for that one: the act is not determinable here.
//!
//! **What is not known is never a forgery** (SIGNED-OPS-1493). Where a signature does not
//! verify and something was missing that it may cover, that is what is told, and not that
//! the act is unsigned. A request that fails ends the read with its own fault and gives
//! no word.
//!
//! **A landing is judged whole** (`landing`), whichever thing of it was asked about: its
//! one signature covers every version, every document and every link that it wrote, and
//! whatever else stands at its position is told to be none of these.
//!
//! **Kept between two questions** are the claim, the keys of each account, and each landing
//! that was read whole and found signed, since what stands at an address never changes.
//! Nothing else is, and nothing of a read that failed, so a question asked again after a
//! failure is answered as if it had been the first. Whether the account has disavowed an act
//! is looked for at each question. Keys that were read before a question can have been
//! retired since: of a landing it is said as of when they were read. Whoever asks about many
//! things in one go ([`Reader::words_of`]) has each link, each row and each look made once.
//!
//! **One reading of many acts** ([`Reader::in_one_reading`]) is a go that lasts as long as
//! the reader, and keeps all that it was answered and each act that it judged: what rests on
//! several acts asks for each thing once, a publication is judged once however many of its
//! links are asked about, and no second answer of the board's stands beside the first. It is
//! for one answer, and a later one is made by a reader of its own. Of very many links that it
//! judges one after another ([`many`]) it keeps no page.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;
use std::sync::Arc;

use serde_json::Value;
use skep_address::{Address, Level};
use skep_identity::{entry_body_make_link, entry_body_make_link_replacing, entry_frame, signed_form, DocTerm, EntryBody, EntrySlot, LinkSlots, SigAlgRow};
use skep_registry::{t_allow_line, t_binding, t_disavowal, t_endpoint, RegistrationKind};

use super::door::{Door, Stop};
use super::places::Stretch;
use super::keys::{home_of, FirstKeys, KeyReader};
use super::landing::{self, Spelled};
use super::publication::{base_fits, link_read, spans, written_at, Lineage, Rides, Shot};
use super::word::{Act, AtThisAddress, Before, Begins, Beside, Covers, FirstWentOut, Judged, Landing, LandingUnfit, LinkRead, Met, NotDeterminable, Other, Publication, Signed, WhatWasThere, WhyUnfit, Word, RESTS_ON};
use super::{verdict, Bounds, Entry, Verdict};
use crate::address::{account_of, doc_1_of, document_of, parse_address};
use crate::board::answered::Answered;
use crate::board::answers::{row_docs, versions_made};
use crate::board::frames::{self, T_REPLACES};
use crate::board::{Board, LinkValue, Token, T_ENROLL, T_RETIRE};
use crate::halt::Halt;
use crate::publication::StoredIspan;

#[cfg(feature = "tree")]
mod many;

/// A reader of acts over one board.
pub struct Reader<'b> {
    door: Door<'b>,
    keys: KeyReader,
    every: bool,
    /// Whether it tells the key of a signature and looks for no disavowal.
    key_alone: bool,
    /// The publications judged in this reading, by their versions.
    acts: RefCell<HashMap<String, Once>>,
    /// Whether a word was given, and whether what they rest on was said.
    given: Cell<bool>,
    said: Cell<bool>,
    /// The landings that were read whole, by their positions: those that are signed, and in
    /// one go every other too.
    landings: RefCell<HashMap<u64, Rc<Landed>>>,
    /// The links of a disavowal's type that were found in this go, by account.
    disavowals: RefCell<HashMap<String, Vec<String>>>,
    /// How many goes are under way, each within the one before.
    goes: Cell<usize>,
}

/// A landing that was read whole.
struct Landed {
    /// The account that owns its project.
    account: String,
    /// The state that it made, where that is known.
    state: Option<String>,
    /// Everything that it was put together of, where anything was.
    spelled: Option<BTreeSet<String>>,
    came: Result<Came, Met>,
}

/// What a landing's signature came to.
enum Came {
    Signed { key: skep_identity::Fingerprint, landing: Arc<Landing>, beside: Beside },
    Not(WhatWasThere),
}

/// Many questions asked in one go, for as long as this lives.
pub(crate) struct Go<'r, 'b>(&'r Reader<'b>);

impl Drop for Go<'_, '_> {
    fn drop(&mut self) {
        let goes = self.0.goes.get() - 1;
        self.0.goes.set(goes);
        if goes == 0 {
            self.0.door.keeps(false);
            self.0.forget();
        }
    }
}

/// The word of a publication, and the links that were taken for signed with it, where it
/// carries a signature.
type Publicly = (Rc<Word>, Option<Rc<Vec<String>>>);

/// What a publication came to, and whether every version before it was read for that.
type Once = (bool, Result<Publicly, Met>);

/// The versions of a document, each with its position, where the board gives one.
pub(crate) type Versions = Vec<(String, Option<u64>)>;

/// What a reader says of one act, its word shared with whoever else asked about the act.
#[derive(Debug, Clone)]
pub(crate) struct Heard {
    /// The account under which the address stands.
    pub(crate) account: Option<String>,
    /// The act that was judged, where one was found.
    pub(crate) act: Option<Act>,
    /// The word.
    pub(crate) word: Rc<Word>,
}

/// What is told of one link by the link itself and by its own signature.
#[derive(Debug, Clone)]
pub(crate) struct Written {
    /// When it was written, in milliseconds since the Unix epoch, where the board gives it.
    pub(crate) time: Option<u64>,
    /// The word of its signature.
    ///
    /// # Errors
    ///
    /// The request that failed.
    pub(crate) word: Result<Word, Halt>,
    /// The name under which the key that signed was enrolled: whatever its enroller typed.
    pub(crate) name: Option<String>,
}

/// What a board answered, or the limit that kept it from being told.
pub(crate) type Told<T> = Result<T, NotDeterminable>;

/// The signature that a row shows.
enum Shown {
    Nothing,
    Is { algorithm: String, bytes: Vec<u8> },
}

/// What is judged: an act's body with its document, and what was missing of it.
struct Composed<'c> {
    account: &'c str,
    doc: &'c str,
    at: u64,
    body: &'c EntryBody,
    /// Whether the row lost its record, so that what it was is a guess.
    bare: bool,
    /// What may be missing of the act.
    missing: Option<Met>,
}

/// What a signature came to.
enum Tried {
    Signed(skep_identity::Fingerprint),
    Not(WhatWasThere),
}

fn unit_at(link: &[crate::board::LinkSpan]) -> Option<&str> {
    match link {
        [one] if one.is_unit() => Some(&one.start),
        _ => None,
    }
}

/// Returns whether a link of this type names a record that carries its signature in
/// itself.
fn names_a_record(link: &LinkValue) -> bool {
    if link.typed_exactly(T_ENROLL) || link.typed_exactly(T_RETIRE) {
        return true;
    }
    let ty = unit_at(&link.ty).and_then(parse_address);
    ty.is_some_and(|ty| [t_binding(), t_endpoint(), t_allow_line()].contains(&&ty) || RegistrationKind::at(&ty).is_some())
}

/// Returns the signature that `row`, the one at `at`, shows this reader.
fn shown(row: &Value, at: u64) -> Result<Shown, Met> {
    match row.get("attest") {
        Some(Value::Null) => Err(Met::SignatureLost(at)),
        Some(attest) => {
            let (algorithm, bytes) = (attest["alg"].as_str(), attest["sig"].as_str().and_then(crate::hex::decode));
            algorithm.zip(bytes).map(|(algorithm, bytes)| Shown::Is { algorithm: algorithm.to_string(), bytes }).ok_or(Met::SignatureUnread(at))
        }
        // An unsigned act's row names who the board says wrote it. One that names nobody was
        // cut for this reader, and one that says `null` has lost it.
        None => match row.get("key") {
            None => Err(Met::RowCut(at)),
            Some(Value::Null) => Err(Met::RecordLost(at)),
            Some(_) => Ok(Shown::Nothing),
        },
    }
}

impl<'b> Reader<'b> {
    /// Returns a reader over `board`, which asks under `token` where there is one.
    pub fn new(board: &'b Board, token: Option<&'b Token>) -> Reader<'b> {
        Reader { door: Door::new(board, token), keys: KeyReader::default(), every: false, key_alone: false, acts: RefCell::default(), given: Cell::new(false), said: Cell::new(false), landings: RefCell::default(), disavowals: RefCell::default(), goes: Cell::new(0) }
    }

    /// Returns the board that it reads, and the session that it asks under.
    #[cfg(feature = "tree")]
    pub(super) fn door(&self) -> &Door<'b> {
        &self.door
    }

    /// Begins a go: until what it returns is dropped, nothing is asked for twice.
    pub(crate) fn one_go(&self) -> Go<'_, 'b> {
        if self.goes.replace(self.goes.get() + 1) == 0 {
            self.forget();
            self.door.keeps(true);
        }
        Go(self)
    }

    /// Lets go of what holds within one go alone.
    fn forget(&self) {
        self.landings.borrow_mut().retain(|_, landed| matches!(landed.came, Ok(Came::Signed { .. })));
        self.disavowals.borrow_mut().clear();
    }

    /// Has the reader read every version made before one that it is asked about, as
    /// whoever takes words in by their addresses has to, and not the recorded base alone
    /// (SIGNED-OPS-1839).
    ///
    /// It judges none of them: each is an act of its own, to be asked about.
    pub fn with_every_version(mut self) -> Reader<'b> {
        self.every = true;
        self
    }

    /// Has the reader say by which key an act was signed whether or not the account has
    /// disavowed it: a signature's key is a fact of its own, and whoever once held a key of
    /// the account can have left a disavowal there, which would hide it.
    ///
    /// Its *signed* is no word to go by on what an account stands behind.
    pub(crate) fn by_the_key_alone(mut self) -> Reader<'b> {
        self.key_alone = true;
        self
    }

    /// Returns what is told of the link at `address` by the link itself and by its own
    /// signature.
    pub(crate) fn written(&self, address: &str) -> Written {
        let link = self.door.links(&[address.to_string()]).ok().and_then(|mut links| links.pop().flatten());
        let word = self.word_of(address).map(|judged| judged.word);
        let name = match (&word, link.as_ref().and_then(|link| link.at)) {
            (Ok(Word::Signed(signed)), Some(at)) => self.name_of(&signed.account, at, &signed.key),
            _ => None,
        };
        Written { time: link.and_then(|link| link.time), word, name }
    }

    fn name_of(&self, account: &str, at: u64, key: &skep_identity::Fingerprint) -> Option<String> {
        let term = self.door.term().ok()?;
        self.keys.of(&self.door, account, at, term).ok()?.name(&parse_address(account)?, at, key)
    }

    /// Reads the links at `addresses`, and the one behind each, in lists, so that a go which
    /// asks about each of them next asks for none by itself. What fails here is asked for
    /// again there, and is told there.
    pub(crate) fn reads_ahead(&self, addresses: &[String]) {
        let behind = addresses.iter().filter_map(|address| home_of(address).map(|(home, number)| format!("{home}.0.2.{}", number + 1)));
        let _ = self.door.links(&addresses.iter().cloned().chain(behind).collect::<Vec<_>>());
    }

    /// Returns the first record that gave `account` keys of its own, by the records as they
    /// stood at `position` or later; `None` where that cannot be told.
    ///
    /// # Errors
    ///
    /// A request that failed.
    pub(crate) fn first_keys_of(&self, account: &str, position: u64) -> Result<Told<Option<FirstKeys>>, Halt> {
        let read = || Ok(self.keys.of(&self.door, account, position, self.door.term()?)?.first(account));
        self.told(read())
    }

    /// Has the reader make one reading of all that it is asked from here on: it asks the
    /// board for nothing twice, nor for what `answered` holds.
    #[cfg_attr(not(feature = "tree"), allow(dead_code))]
    pub(crate) fn in_one_reading(mut self, answered: Rc<Answered>) -> Reader<'b> {
        self.door = self.door.in_one_reading(answered);
        // A go that nobody ends: what was judged in it is not let go of either.
        self.goes.set(self.goes.get() + 1);
        self
    }

    /// Returns what has to be said once a run beside the words given, once one was given,
    /// and `None` ever after ([`RESTS_ON`]).
    pub fn rests_on(&self) -> Option<&'static str> {
        (self.given.get() && !self.said.replace(true)).then_some(RESTS_ON)
    }

    /// Returns the word of the act that wrote the version or the link at `address`.
    ///
    /// **Cost.** For the reader once the claim's three requests, and for each account the
    /// key records of its own and of the accounts above it (`verify::keys`). For a link
    /// its own read, its row, its home and the look for a disavowal. For a publication the
    /// same, its page and its base's, and its links by the homes that its row names; for a
    /// change's seal every version before it too. For a landing the same of each version that
    /// it made, and its links by the homes that its row names; once it was found signed, each
    /// other thing of it costs the look for a disavowal alone. None of it grows with the
    /// board's past.
    ///
    /// # Errors
    ///
    /// A request that failed, a session that ended, and an answer that is none of the
    /// wire's: no word on the act.
    pub fn word_of(&self, address: &str) -> Result<Judged, Halt> {
        let Heard { account, act, word } = self.hears(address, self.every)?;
        Ok(Judged { asked: address.to_string(), account, act, word: Rc::unwrap_or_clone(word) })
    }

    /// Returns the word of each of `addresses`, in their order, asked about in one go.
    ///
    /// **Cost.** As [`Reader::word_of`] for each act. What two of them share, a landing that
    /// wrote both or the look for a disavowal, is read once.
    ///
    /// # Errors
    ///
    /// As [`Reader::word_of`]: then there is no word on any of them.
    pub fn words_of<S: AsRef<str>>(&self, addresses: &[S]) -> Result<Vec<Judged>, Halt> {
        let _go = self.one_go();
        addresses.iter().map(|address| self.word_of(address.as_ref())).collect()
    }

    /// Returns what [`Reader::word_of`] does, its word shared, with every version before read
    /// where `every` asks for it ([`Reader::with_every_version`]). Of a landing that is
    /// answered as the reader was made: it brings no new word into a file, so whoever looks
    /// for where words first went out is not told more by it.
    ///
    /// # Errors
    ///
    /// [`Reader::word_of`]'s.
    pub(crate) fn hears(&self, address: &str, every: bool) -> Result<Heard, Halt> {
        if self.goes.get() == 0 {
            self.forget();
        }
        let parsed = parse_address(address);
        let mut act = None;
        let word = match self.told(self.judge(parsed.as_ref(), &mut act, every))? {
            Ok(word) => word,
            Err(limit) => Rc::new(Word::NotDeterminable(limit)),
        };
        self.given.set(true);
        Ok(Heard { account: account_of(address), act, word })
    }

    /// Tells a limit that was met from a request that failed.
    fn told<T>(&self, read: Result<T, Stop>) -> Result<Told<T>, Halt> {
        match read {
            Ok(read) => Ok(Ok(read)),
            Err(Stop::Met(met)) => Ok(Err(met.told(self.door.token.is_some()))),
            Err(Stop::Halt(halt)) => Err(halt),
        }
    }

    /// Takes in links that this reading was answered already, by another reader, and returns
    /// the first that leads otherwise than the board gave it here.
    #[cfg_attr(not(feature = "tree"), allow(dead_code))]
    pub(crate) fn holds<'l>(&self, links: impl IntoIterator<Item = (&'l String, &'l LinkValue)>) -> Option<String> {
        self.door.holds(links)
    }

    /// Returns the limit that the board serves nothing at `address`.
    #[cfg_attr(not(feature = "tree"), allow(dead_code))]
    pub(crate) fn nothing_at(&self, address: &str) -> NotDeterminable {
        Met::NothingThere(address.to_string()).told(self.door.token.is_some())
    }

    /// Returns the links at `addresses` as the board serves them, whatever signs them:
    /// `None` where none stands for this reader.
    ///
    /// # Errors
    ///
    /// A request that failed.
    #[cfg_attr(not(feature = "tree"), allow(dead_code))]
    pub(crate) fn links_at(&self, addresses: &[String]) -> Result<Told<Vec<Option<LinkValue>>>, Halt> {
        self.told(self.door.links(addresses))
    }

    /// Returns every version of `document`, each with its position, where the board gives
    /// one: those of no known position first, and then in their time.
    ///
    /// # Errors
    ///
    /// A request that failed.
    #[cfg_attr(not(feature = "tree"), allow(dead_code))]
    pub(crate) fn versions_of(&self, document: &str) -> Result<Told<Versions>, Halt> {
        let read = super::state::versions(&self.door, document).map(|versions| {
            let mut versions: Versions = versions.into_iter().map(|(version, meta)| (version, meta.at)).collect();
            versions.sort_by_key(|(_, at)| *at);
            versions
        });
        self.told(read)
    }

    /// Returns the addresses at the first `count` places of `version`, or at all of them,
    /// one after another.
    ///
    /// # Errors
    ///
    /// A request that failed.
    #[cfg_attr(not(feature = "tree"), allow(dead_code))]
    pub(crate) fn addresses_of(&self, version: &str, count: Option<u64>) -> Result<Told<Vec<StoredIspan>>, Halt> {
        let read = || {
            let count = match count {
                Some(count) => count,
                None => self.door.metadata(version)?.own_count.ok_or_else(|| Met::NoTerms(version.to_string()))?,
            };
            let runs = self.door.image(version, count, false)?;
            Ok(runs.into_iter().map(|run| StoredIspan { chain: run.prefix, first: run.first, width: run.width }).collect())
        };
        self.told(read())
    }

    /// Returns the words that the board serves at `spans`, whatever signs them: `None` for
    /// one that it does not give.
    ///
    /// # Errors
    ///
    /// A request that failed.
    #[cfg_attr(not(feature = "tree"), allow(dead_code))]
    pub(crate) fn served_at(&self, spans: &[StoredIspan]) -> Result<Told<Vec<Option<Vec<u8>>>>, Halt> {
        let runs: Vec<Stretch> = spans.iter().map(|span| Stretch { prefix: span.chain.clone(), first: span.first, width: span.width, place: 0 }).collect();
        if runs.is_empty() {
            return Ok(Ok(Vec::new()));
        }
        self.told(self.door.by_address(&runs))
    }

    fn judge(&self, address: Option<&Address>, act: &mut Option<Act>, every: bool) -> Result<Rc<Word>, Stop> {
        let Some(address) = address else { return Err(Met::NoAddress.into()) };
        let name = address.to_string();
        // What a landing wrote that was read whole is not asked about again.
        let known = self.landings.borrow().iter().find(|(_, landed)| matches!(landed.came, Ok(Came::Signed { .. })) && landed.spelled.as_ref().is_some_and(|spelled| spelled.contains(&name))).map(|(at, landed)| (*at, landed.clone()));
        if let Some((at, landed)) = known {
            return self.of_the_landing(&name, at, &landed, act);
        }
        match (address.level(), address.document_field(), address.element_field()) {
            (Level::Document, Some([_]), _) => self.document(&name, act),
            (Level::Document, ..) => self.version(&name, act, every),
            (Level::Element, _, Some([kind, _])) if kind.to_string() == "2" => self.link(&name, act, every),
            (Level::Element, _, Some([kind, _])) if kind.to_string() == "1" => Err(Met::NotPutTogether(Other::Word).into()),
            _ => Err(Met::NoAddress.into()),
        }
    }

    /// Returns the act's row and whether the row has lost its record, or `None` where the
    /// act stands at or below the claim.
    fn above_the_claim(&self, at: u64) -> Result<Option<(Value, bool)>, Stop> {
        if at <= self.keys.claim(&self.door)?.at {
            return Ok(None);
        }
        let row = self.door.row(at)?;
        let bare = row.get("docs").is_none_or(Value::is_null);
        Ok(Some((row, bare)))
    }

    fn version(&self, version: &str, act: &mut Option<Act>, every: bool) -> Result<Rc<Word>, Stop> {
        let at = self.door.metadata(version)?.at.ok_or_else(|| Met::NoPosition(version.to_string()))?;
        *act = Some(Act { address: version.to_string(), position: at });
        let Some((row, bare)) = self.above_the_claim(at)? else { return Ok(Rc::new(Word::BeforeAttestation)) };
        match row["op"].as_str() {
            Some("publish") => {}
            Some("land") => return self.landing(version, at, &row, bare, act),
            None if bare && row["link"].is_null() => {}
            Some(operation) => return Err(not_put_together(operation).into()),
            None => return Err(Met::RowOfAnother(at).into()),
        }
        if !bare && versions_made(&row) != [version] {
            return Err(Met::RowOfAnother(at).into());
        }
        Ok(self.publicly(version, at, &row, bare, every)?.0)
    }

    /// Returns the word of a document by its own address: a landing's, where one made it.
    /// Any other is no act by itself, and each of its versions is one.
    fn document(&self, document: &str, act: &mut Option<Act>) -> Result<Rc<Word>, Stop> {
        let no_act = || Stop::Met(Met::NotPutTogether(Other::Document));
        let meta = match self.door.metadata(document) {
            Err(Stop::Met(_)) => return Err(no_act()),
            meta => meta?,
        };
        let Some(at) = meta.at else { return Err(no_act()) };
        let row = match self.above_the_claim(at) {
            Ok(row) => row,
            // One that has versions is asked about by those.
            Err(Stop::Met(_)) if meta.head.is_some() || !meta.published => return Err(no_act()),
            Err(stop) => return Err(stop),
        };
        match row {
            Some((row, bare)) if row["op"] == "land" => {
                *act = Some(Act { address: document.to_string(), position: at });
                self.landing(document, at, &row, bare, act)
            }
            _ => Err(no_act()),
        }
    }

    /// Returns the word of the landing at `at`, whose row is `row`, for `asked`, which
    /// stands at its position.
    fn landing(&self, asked: &str, at: u64, row: &Value, bare: bool, act: &mut Option<Act>) -> Result<Rc<Word>, Stop> {
        let kept = self.landings.borrow().get(&at).cloned();
        let landed = match kept {
            Some(landed) => landed,
            None => {
                let landed = Rc::new(self.read_landing(at, row, bare)?);
                self.landings.borrow_mut().insert(at, landed.clone());
                landed
            }
        };
        self.of_the_landing(asked, at, &landed, act)
    }

    fn of_the_landing(&self, asked: &str, at: u64, landed: &Landed, act: &mut Option<Act>) -> Result<Rc<Word>, Stop> {
        if account_of(asked).as_deref() != Some(&landed.account) {
            return Err(Met::RowOfAnother(at).into());
        }
        *act = Some(Act { address: landed.state.clone().unwrap_or_else(|| asked.to_string()), position: at });
        let came = landed.came.as_ref().map_err(Clone::clone)?;
        if landed.spelled.as_ref().is_some_and(|spelled| !spelled.contains(asked)) {
            return Err(Met::NotOfTheLanding { state: landed.state.clone() }.into());
        }
        match came {
            Came::Not(was_there) => Ok(Rc::new(Word::Unsigned(was_there.clone()))),
            Came::Signed { key, landing, beside } => {
                let keys_as_of = self.keys.of(&self.door, &landed.account, at, self.door.term()?)?.head;
                self.signed(&landed.account, at, *key, Covers::Landing { landing: landing.clone(), keys_as_of }, beside.clone()).map(Rc::new)
            }
        }
    }

    /// Reads the landing at `at` whole, and tries its signature. What the board lacks or
    /// contradicts is part of what it came to; a request that failed is not.
    fn read_landing(&self, at: u64, row: &Value, bare: bool) -> Result<Landed, Stop> {
        let signature = shown(row, at)?;
        if bare {
            return Err(Met::OperationLost(at).into());
        }
        let named: Vec<String> = row_docs(row).unwrap_or_default().into_iter().map(str::to_string).collect();
        let account = named.first().and_then(|project| account_of(project)).ok_or(Met::RowOfAnother(at))?;
        let mut landed = Landed { account, state: None, spelled: None, came: Ok(Came::Not(WhatWasThere::Nothing)) };
        let Shown::Is { algorithm, bytes } = &signature else { return Ok(landed) };
        let Some(form) = SigAlgRow::of_token(algorithm) else { return Err(Met::UnknownAlgorithm(algorithm.clone()).into()) };
        let together = match landing::read(&self.door, &named, at, self.every, &mut landed.state) {
            Ok(together) => together,
            Err(Stop::Met(met)) => return Ok(Landed { came: Err(met), ..landed }),
            Err(halt) => return Err(halt),
        };
        landed.spelled = Some(together.spelled());
        let tried = together.tried_as().and_then(|spelled| {
            let unfit = LandingUnfit { algorithm: algorithm.clone(), bytes: bytes.len(), expected: form.sig_len(), keys: None, digest: None, why: WhyUnfit::FitsNoKey, a_link_may_be_kept_back: true };
            let body = match spelled {
                Spelled::Body(body) => body,
                Spelled::Unfit(why) => return Ok(Err(LandingUnfit { why, a_link_may_be_kept_back: false, ..unfit })),
            };
            Ok(match self.tried(&Composed { account: &landed.account, doc: &named[0], at, body: &body, bare: false, missing: None }, &signature)? {
                Tried::Signed(key) => Ok(key),
                Tried::Not(WhatWasThere::FitsNoKey { keys, digest, .. }) => Err(LandingUnfit { keys: Some(keys), digest: Some(digest), ..unfit }),
                Tried::Not(WhatWasThere::WrongWidth { digest, .. }) => Err(LandingUnfit { digest: Some(digest), ..unfit }),
                Tried::Not(_) => Err(unfit),
            })
        });
        landed.came = match tried {
            Ok(Ok(key)) => match &landed.state {
                Some(state) => {
                    let (landing, beside) = together.covered(state);
                    Ok(Came::Signed { key, landing: Arc::new(landing), beside })
                }
                None => Err(Met::NoReplaces(at)),
            },
            Ok(Err(unfit)) => match together.signs(&self.door)? {
                Some(met) => Err(met),
                None => Ok(Came::Not(WhatWasThere::OverALanding(unfit))),
            },
            Err(Stop::Met(met)) => Err(met),
            Err(halt) => return Err(halt),
        };
        Ok(landed)
    }

    fn link(&self, address: &str, act: &mut Option<Act>, every: bool) -> Result<Rc<Word>, Stop> {
        let link = self.door.links(&[address.to_string()])?.pop().flatten().ok_or_else(|| Met::NothingThere(address.to_string()))?;
        let at = link.at.ok_or_else(|| Met::NoPosition(address.to_string()))?;
        *act = Some(Act { address: address.to_string(), position: at });
        let Some((row, bare)) = self.above_the_claim(at)? else { return Ok(Rc::new(Word::BeforeAttestation)) };
        let named = row["link"].as_str();
        match row["op"].as_str() {
            Some("make_link") => {}
            None if bare && named.is_some() => {}
            Some("publish") => return self.link_of_a_publication(address, at, &row, bare, act, every),
            Some("land") => return self.landing(address, at, &row, bare, act),
            // No other write of a link loses both its operation and its link.
            None if bare => return Err(shown(&row, at).map_or_else(|met| met, |_| Met::OperationLost(at)).into()),
            Some(operation) => return Err(not_put_together(operation).into()),
            None => return Err(Met::RowOfAnother(at).into()),
        }
        if named == Some(address) {
            return self.lone(address, &link, at, &row, bare).map(Rc::new);
        }
        // The link that says what another replaces is part of that one's act, and stands
        // directly behind it.
        let before = home_of(address).filter(|(_, number)| *number > 1).map(|(home, number)| format!("{home}.0.2.{}", number - 1));
        match before.filter(|before| named == Some(before) && link.typed_exactly(T_REPLACES)) {
            Some(before) => {
                let record = self.door.links(std::slice::from_ref(&before))?.pop().flatten().ok_or_else(|| Met::NothingThere(before.clone()))?;
                *act = Some(Act { address: before.clone(), position: at });
                self.lone(&before, &record, at, &row, bare).map(Rc::new)
            }
            None => Err(Met::RowOfAnother(at).into()),
        }
    }

    /// Returns the word of a link that was written alone.
    fn lone(&self, address: &str, link: &LinkValue, at: u64, row: &Value, bare: bool) -> Result<Word, Stop> {
        let signature = match shown(row, at) {
            // Its signature stands in the record, so that the row has none decides nothing.
            Err(Met::RowCut(_) | Met::RecordLost(_)) | Ok(Shown::Nothing) if names_a_record(link) => return Err(Met::NotPutTogether(Other::Record).into()),
            Ok(Shown::Nothing) => return Ok(Word::Unsigned(WhatWasThere::Nothing)),
            shown => shown?,
        };
        let Some((home, number)) = home_of(address) else { return Err(Met::NoAddress.into()) };
        let account = self.account_over(home)?;
        // What it replaces is told by the link directly behind it.
        let behind = format!("{home}.0.2.{}", number + 1);
        let behind = self.door.links(&[behind])?.pop().flatten().filter(|next| next.at == Some(at) && next.typed_exactly(T_REPLACES) && unit_at(&next.from) == Some(address));
        let replaces = behind.as_ref().map(|next| unit_at(&next.to).map(str::to_string).ok_or(Met::RowOfAnother(at))).transpose()?;
        let unread = || Met::TooMuch(address.to_string());
        let slots = [&link.from, &link.to, &link.ty].map(|slot| spans(slot));
        let [Some(from), Some(to), Some(ty)] = &slots else { return Err(unread().into()) };
        let slots = LinkSlots { from: EntrySlot(from), to: EntrySlot(to), ty: EntrySlot(ty) };
        let body = match replaces.as_deref().map(|replaced| parse_address(replaced).ok_or_else(unread)).transpose()? {
            Some(replaced) => entry_body_make_link_replacing(slots, &replaced),
            None => entry_body_make_link(slots),
        };
        let composed = Composed { account: &account, doc: home, at, body: &body, bare, missing: None };
        let key = match self.tried(&composed, &signature)? {
            Tried::Signed(key) => key,
            Tried::Not(was_there) => return Ok(Word::Unsigned(was_there)),
        };
        let beside = Beside { at_this_address: AtThisAddress::NotSigned, quoted: None, kept: None, before: Before::None, begins: Begins::NoNewWords, words_left_unread: false };
        self.signed(&account, at, key, Covers::Link(link_read(address, home, link, replaces)), beside)
    }

    /// Returns the word of a link that stands at the position of a publication: that
    /// one's, judged whole, where the link is among those signed with it.
    fn link_of_a_publication(&self, address: &str, at: u64, row: &Value, bare: bool, act: &mut Option<Act>, every: bool) -> Result<Rc<Word>, Stop> {
        let home = home_of(address).map(|(home, _)| home.to_string()).ok_or(Met::NoAddress)?;
        let version = match versions_made(row).first() {
            Some(version) => version.to_string(),
            None if !bare => return Err(Met::RowOfAnother(at).into()),
            // The row names no document any more: the version is told by the link's home, where
            // that is the version or its document.
            None if document_of(&home).is_some_and(|document| document != home) => home,
            None => {
                let versions = super::state::versions(&self.door, &home)?;
                versions.into_iter().find(|(_, meta)| meta.at == Some(at)).map(|(version, _)| version).ok_or(Met::RecordLostAndUnfit(at))?
            }
        };
        *act = Some(Act { address: version.clone(), position: at });
        if self.door.metadata(&version)?.at != Some(at) {
            return Err(Met::RowOfAnother(at).into());
        }
        let (word, links) = self.publicly(&version, at, row, bare, every)?;
        match links {
            Some(links) if !links.iter().any(|link| link == address) => Err(Met::NotAmongTheSigned { publication: version }.into()),
            _ => Ok(word),
        }
    }

    /// Returns what [`Reader::publication`] does, and in one reading judges each once.
    fn publicly(&self, version: &str, at: u64, row: &Value, bare: bool, every: bool) -> Result<Publicly, Stop> {
        let shared = |(word, links): (Word, Option<Vec<String>>)| (Rc::new(word), links.map(Rc::new));
        if !self.door.is_of_one_reading() {
            return self.publication(version, at, row, bare, every).map(shared);
        }
        // One that read every version before says all that one which did not would.
        if let Some((read_every, known)) = self.acts.borrow().get(version) {
            if *read_every || !every {
                return known.clone().map_err(Stop::Met);
            }
        }
        let judged = match self.publication(version, at, row, bare, every) {
            Ok(judged) => Ok(shared(judged)),
            Err(Stop::Met(met)) => Err(met),
            Err(halt) => return Err(halt),
        };
        self.acts.borrow_mut().insert(version.to_string(), (every, judged.clone()));
        judged.map_err(Stop::Met)
    }

    /// Returns the word of the publication that made `version`, and the links that were
    /// taken for signed with it, where it carries a signature.
    fn publication(&self, version: &str, at: u64, row: &Value, bare: bool, every: bool) -> Result<(Word, Option<Vec<String>>), Stop> {
        let signature = match shown(row, at)? {
            Shown::Nothing => return Ok((Word::Unsigned(WhatWasThere::Nothing), None)),
            signature => signature,
        };
        let document = document_of(version).ok_or(Met::NoAddress)?;
        let account = account_of(version).ok_or(Met::NoAddress)?;
        let mut both = self.door.metadata_of(&[version.to_string(), document.clone()])?;
        let (of_document, of_version) = (both.pop(), both.pop());
        let (Some(of_document), Some(of_version)) = (of_document.transpose()?, of_version.transpose()?) else { return Err(Met::NothingThere(version.to_string()).into()) };
        owned(&of_version.owner, &account)?;
        // A document that the same commit made is signed by its account: no signer knew it.
        let made = of_document.at.ok_or_else(|| Met::NoPosition(document.clone()))? == at;
        let shot = Shot::read(&self.door, &document, version, made, &of_version)?;
        let (links, missing) = self.links_with(&shot, at, row, bare)?;
        let mut lineage = Lineage::of_the_base(&self.door, &shot, &of_document, at)?;
        let doc = if made { &account } else { &document };
        let try_now = |lineage: &Lineage| -> Result<Tried, Stop> {
            let body = shot.body(&lineage.new, &links)?;
            self.tried(&Composed { account: &account, doc, at, body: &body, bare, missing: missing.clone() }, &signature)
        };
        let mut tried = try_now(&lineage);
        // An end on a word that the base lacks was spelled as one on a new word. Where the
        // signature does not say so, the versions before tell whether it was an old one.
        if !matches!(tried, Ok(Tried::Signed(_)) | Err(Stop::Halt(_))) && lineage.decides_an_end(&links) {
            lineage.read_all(&self.door, &shot, &of_document)?;
            tried = try_now(&lineage);
        }
        let taken = Some(links.iter().map(|rides| rides.address.clone()).collect());
        let key = match tried? {
            Tried::Signed(key) => key,
            Tried::Not(was_there) => return Ok((Word::Unsigned(was_there), taken)),
        };
        if !base_fits(&document, version, shot.base.as_ref().map(|(base, _)| base.as_str())) {
            return Err(Met::BaseAgainstAddress { base: shot.base.map(|(base, _)| base) }.into());
        }
        let settled = lineage.settle(&self.door, &shot, &of_document, every)?;
        let (quotes, keeps) = shot.quotes_and_keeps(&lineage.new);
        let beside = Beside {
            at_this_address: AtThisAddress::NotSigned,
            quoted: quotes.then_some(FirstWentOut::NotLookedAt),
            kept: keeps.then_some(FirstWentOut::NotLookedAt),
            before: settled.before,
            begins: settled.begins,
            words_left_unread: settled.words_left_unread,
        };
        let places = shot.places(&lineage.new);
        let links: Vec<LinkRead> = links.iter().map(|rides| link_read(&rides.address, &rides.home, &rides.link, None)).collect();
        let Shot { document, version, made, base, replaced, .. } = shot;
        let covers = Covers::Publication(Publication { document, version, made_the_document: made, base, replaced, places, links });
        Ok((self.signed(&account, at, key, covers, beside)?, taken))
    }

    /// Returns the links that went out with `shot`, in the order in which they were signed:
    /// the version's own, those of a document made with it, and then each other public
    /// home's by its address (SIGNED-OPS-1833); and what may be missing of them.
    fn links_with(&self, shot: &Shot, at: u64, row: &Value, bare: bool) -> Result<(Vec<Rides>, Option<Met>), Stop> {
        let mut homes = vec![shot.version.clone()];
        let mut missing = None;
        let named: Vec<String> = match (bare, row_docs(row)) {
            (true, _) => vec![shot.document.clone()],
            (false, Some(docs)) => docs.into_iter().map(str::to_string).collect(),
            (false, None) => return Err(Met::RowOfAnother(at).into()),
        };
        if shot.made {
            homes.push(shot.document.clone());
        }
        let mut others: Vec<(Option<Address>, String)> = named.into_iter().filter(|doc| !homes.contains(doc)).map(|doc| (parse_address(&doc), doc)).collect();
        others.sort();
        others.dedup();
        let others: Vec<String> = others.into_iter().map(|(_, doc)| doc).collect();
        if !others.is_empty() {
            for (doc, meta) in others.iter().zip(self.door.metadata_of(&others)?) {
                match meta {
                    // Nothing in a private document is signed.
                    Ok(meta) if !meta.published => {}
                    Ok(_) => homes.push(doc.clone()),
                    Err(Stop::Met(met)) => missing = missing.or(Some(met)),
                    Err(halt) => return Err(halt),
                }
            }
        }
        let mut links = Vec::new();
        for home in &homes {
            let (found, lacks) = written_at(&self.door, home, at)?;
            links.extend(found.into_iter().filter(|rides| !rides.is_a_record_of_words()));
            missing = missing.or(lacks);
        }
        Ok((links, missing))
    }

    /// Returns the account that `home` stands under, held to the owner that the board
    /// answers for it.
    fn account_over(&self, home: &str) -> Result<String, Stop> {
        let account = account_of(home).ok_or(Met::NoAddress)?;
        owned(&self.door.metadata(home)?.owner, &account)?;
        Ok(account)
    }

    /// Tries `signature` over what was put together.
    fn tried(&self, composed: &Composed<'_>, signature: &Shown) -> Result<Tried, Stop> {
        let Shown::Is { algorithm, bytes } = signature else { return Ok(Tried::Not(WhatWasThere::Nothing)) };
        let Some(form) = SigAlgRow::of_token(algorithm) else { return Err(Met::UnknownAlgorithm(algorithm.clone()).into()) };
        let Composed { account, doc, at, body, bare, missing } = composed;
        let (Some(signer), Some(names)) = (parse_address(account), parse_address(doc)) else { return Err(Met::NoAddress.into()) };
        let term = self.door.term()?;
        let frame = entry_frame(algorithm, term, &signer, DocTerm::One(&names), body);
        let keys = self.keys.of(&self.door, account, *at, term)?;
        let bounds = Bounds { boundary: Some(self.keys.claim(&self.door)?.at), floor: None };
        let was_there = match verdict(&Entry { position: *at, frame: &frame, attest: Some((algorithm, bytes)) }, &keys.table, &signer, bounds) {
            Verdict::Signed(key) => return Ok(Tried::Signed(key)),
            Verdict::Unsigned => {
                let digest = crate::hex::encode(blake3::hash(&frame).as_bytes());
                if bytes.len() == form.sig_len() {
                    let tried = keys.table.opening_at(&signer, *at).unwrap_or_default().iter().filter(|one| one.key.alg() == algorithm).count();
                    WhatWasThere::FitsNoKey { algorithm: algorithm.clone(), keys: tried, digest }
                } else {
                    WhatWasThere::WrongWidth { algorithm: algorithm.clone(), bytes: bytes.len(), expected: form.sig_len(), digest }
                }
            }
            _ => return Err(keys.not_known(account, *at).into()),
        };
        // What does not fit is no forgery while a part of the act may be missing.
        match missing {
            Some(met) => Err(met.clone().into()),
            None if *bare => Err(Met::RecordLostAndUnfit(*at).into()),
            None => Ok(Tried::Not(was_there)),
        }
    }

    /// Returns *signed* with what it rests on, once no disavowal was found.
    fn signed(&self, account: &str, at: u64, key: skep_identity::Fingerprint, covers: Covers, beside: Beside) -> Result<Word, Stop> {
        let disavowals = if self.key_alone { Vec::new() } else { self.disavowals_of(account)? };
        if !disavowals.is_empty() {
            return Err(Met::Disavowals(disavowals).into());
        }
        let signer = parse_address(account).ok_or(Met::NoAddress)?;
        let term = self.door.term()?;
        let retired = self.keys.of(&self.door, account, at, term)?.retired(&signer, at, &key);
        Ok(Word::Signed(Box::new(Signed { account: account.to_string(), key, retired, covers, beside })))
    }

    /// Looks for a disavowal by `account`, and returns each link that is or may be one: once
    /// in a go.
    fn disavowals_of(&self, account: &str) -> Result<Vec<String>, Stop> {
        if let Some(found) = self.disavowals.borrow().get(account) {
            return Ok(found.clone());
        }
        let home = doc_1_of(account);
        let ty = t_disavowal().to_string();
        let found = match self.door.found(&frames::find_links_ftt_home(&ty, &home), &home) {
            Err(Stop::Met(Met::Refused { code, .. })) => return Err(Met::DisavowalsNotLookedFor(code).into()),
            found => found?,
        };
        // The search answers a link whose type only holds the one asked for too. One that is
        // not served may be of it.
        let links = self.door.links(&found)?;
        let disavowals: Vec<String> = found.into_iter().zip(links).filter(|(_, link)| link.as_ref().is_none_or(|link| link.typed_at_or_under(&ty))).map(|(address, _)| address).collect();
        if self.goes.get() > 0 {
            self.disavowals.borrow_mut().insert(account.to_string(), disavowals.clone());
        }
        Ok(disavowals)
    }
}

/// Holds the owner that the board answers to the account that an address stands under.
///
/// The two are one for every document that a board has. A board that names another could
/// else have that one's own signed act read as an act of this one's document.
fn owned(owner: &str, account: &str) -> Result<(), Met> {
    if owner == account { Ok(()) } else { Err(Met::OwnerElsewhere(owner.to_string())) }
}

/// Returns why an act by `operation` is not put together.
fn not_put_together(operation: &str) -> Met {
    match signed_form(operation) {
        Ok(_) => Met::NotPutTogether(Other::Operation(operation.to_string())),
        // The operations that are never signed stand here too, as a delegation does: what they
        // are, this build does not say.
        Err(_) => Met::UnknownOperation(operation.to_string()),
    }
}
