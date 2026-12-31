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
//! **Kept between two questions** are the claim and the keys of each account, each once it
//! was read whole. Nothing else is, and nothing of a read that failed, so a question asked
//! again after a failure is answered as if it had been the first.

use std::cell::Cell;

use serde_json::Value;
use skep_address::{Address, Level};
use skep_identity::{entry_body_make_link, entry_body_make_link_replacing, entry_frame, signed_form, DocTerm, EntryBody, EntrySlot, LinkSlots, SigAlgRow};
use skep_registry::{t_allow_line, t_binding, t_disavowal, t_endpoint, RegistrationKind};

use super::door::{Door, Stop};
use super::keys::{home_of, KeyReader};
use super::publication::{base_fits, link_read, spans, written_at, Lineage, Rides, Shot};
use super::word::{Act, AtThisAddress, Before, Begins, Beside, Covers, FirstWentOut, Judged, LinkRead, Met, Other, Publication, Signed, WhatWasThere, Word, RESTS_ON};
use super::{verdict, Bounds, Entry, Verdict};
use crate::address::{account_of, doc_1_of, document_of, parse_address};
use crate::board::answers::{row_docs, versions_made};
use crate::board::frames::{self, T_REPLACES};
use crate::board::{Board, LinkValue, Token, T_ENROLL, T_RETIRE};
use crate::halt::Halt;

/// A reader of acts over one board.
pub struct Reader<'b> {
    door: Door<'b>,
    keys: KeyReader,
    every: bool,
    /// Whether a word was given, and whether what they rest on was said.
    given: Cell<bool>,
    said: Cell<bool>,
}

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
        Reader { door: Door { board, token }, keys: KeyReader::default(), every: false, given: Cell::new(false), said: Cell::new(false) }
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
    /// change's seal every version before it too. None of it grows with the board's past.
    ///
    /// # Errors
    ///
    /// A request that failed, a session that ended, and an answer that is none of the
    /// wire's: no word on the act.
    pub fn word_of(&self, address: &str) -> Result<Judged, Halt> {
        let parsed = parse_address(address);
        let mut judged = Judged { asked: address.to_string(), account: account_of(address), act: None, word: Word::BeforeAttestation };
        judged.word = match self.judge(parsed.as_ref(), &mut judged.act) {
            Ok(word) => word,
            Err(Stop::Met(met)) => Word::NotDeterminable(met.told(self.door.token.is_some())),
            Err(Stop::Halt(halt)) => return Err(halt),
        };
        self.given.set(true);
        Ok(judged)
    }

    fn judge(&self, address: Option<&Address>, act: &mut Option<Act>) -> Result<Word, Stop> {
        let Some(address) = address else { return Err(Met::NoAddress.into()) };
        match (address.level(), address.document_field(), address.element_field()) {
            (Level::Document, Some([_]), _) => Err(Met::NotPutTogether(Other::Document).into()),
            (Level::Document, ..) => self.version(&address.to_string(), act),
            (Level::Element, _, Some([kind, _])) if kind.to_string() == "2" => self.link(&address.to_string(), act),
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

    fn version(&self, version: &str, act: &mut Option<Act>) -> Result<Word, Stop> {
        let at = self.door.metadata(version)?.at.ok_or_else(|| Met::NoPosition(version.to_string()))?;
        *act = Some(Act { address: version.to_string(), position: at });
        let Some((row, bare)) = self.above_the_claim(at)? else { return Ok(Word::BeforeAttestation) };
        match row["op"].as_str() {
            Some("publish") => {}
            None if bare && row["link"].is_null() => {}
            Some(operation) => return Err(not_put_together(operation).into()),
            None => return Err(Met::RowOfAnother(at).into()),
        }
        if !bare && versions_made(&row) != [version] {
            return Err(Met::RowOfAnother(at).into());
        }
        Ok(self.publication(version, at, &row, bare)?.0)
    }

    fn link(&self, address: &str, act: &mut Option<Act>) -> Result<Word, Stop> {
        let link = self.door.links(&[address.to_string()])?.pop().flatten().ok_or_else(|| Met::NothingThere(address.to_string()))?;
        let at = link.at.ok_or_else(|| Met::NoPosition(address.to_string()))?;
        *act = Some(Act { address: address.to_string(), position: at });
        let Some((row, bare)) = self.above_the_claim(at)? else { return Ok(Word::BeforeAttestation) };
        let named = row["link"].as_str();
        match row["op"].as_str() {
            Some("make_link") => {}
            None if bare && named.is_some() => {}
            Some("publish") => return self.link_of_a_publication(address, at, &row, bare, act),
            Some(operation) => return Err(not_put_together(operation).into()),
            None => return Err(Met::RowOfAnother(at).into()),
        }
        if named == Some(address) {
            return self.lone(address, &link, at, &row, bare);
        }
        // The link that says what another replaces is part of that one's act, and stands
        // directly behind it.
        let before = home_of(address).filter(|(_, number)| *number > 1).map(|(home, number)| format!("{home}.0.2.{}", number - 1));
        match before.filter(|before| named == Some(before) && link.typed_exactly(T_REPLACES)) {
            Some(before) => {
                let record = self.door.links(std::slice::from_ref(&before))?.pop().flatten().ok_or_else(|| Met::NothingThere(before.clone()))?;
                *act = Some(Act { address: before.clone(), position: at });
                self.lone(&before, &record, at, &row, bare)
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
    fn link_of_a_publication(&self, address: &str, at: u64, row: &Value, bare: bool, act: &mut Option<Act>) -> Result<Word, Stop> {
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
        let (word, links) = self.publication(&version, at, row, bare)?;
        match links {
            Some(links) if !links.iter().any(|link| link == address) => Err(Met::NotAmongTheSigned { publication: version }.into()),
            _ => Ok(word),
        }
    }

    /// Returns the word of the publication that made `version`, and the links that were
    /// taken for signed with it, where it carries a signature.
    fn publication(&self, version: &str, at: u64, row: &Value, bare: bool) -> Result<(Word, Option<Vec<String>>), Stop> {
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
        let settled = lineage.settle(&self.door, &shot, &of_document, self.every)?;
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
        if !disavowals.is_empty() {
            return Err(Met::Disavowals(disavowals).into());
        }
        let signer = parse_address(account).ok_or(Met::NoAddress)?;
        let term = self.door.term()?;
        let retired = self.keys.of(&self.door, account, at, term)?.retired(&signer, at, &key);
        Ok(Word::Signed(Box::new(Signed { account: account.to_string(), key, retired, covers, beside })))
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
