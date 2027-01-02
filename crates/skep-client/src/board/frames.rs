//! The wire's frames, spelled once (wire.md §Operations).
//!
//! Every frame this crate sends through [`Board::op`](super::Board::op) is
//! built here. Every address is carried as the caller spells it; the daemon
//! parses leniently and this client composes canonically.

use serde_json::{json, Value};

/// The grants class type address.
///
/// wire.md §The read predicate: "`ty` the grants class
/// `1.1.0.1.0.1.0.3.90`". It is the type slot of every grant, of the record
/// that revokes one (PUB-5.13, PUB-5.15), and of the principal-keyed
/// discovery read's `ty`. The one home of the constant, which the `share`
/// module and the search consumer both name.
pub const T_GRANT: &str = "1.1.0.1.0.1.0.3.90";

/// The `replaces` class type address (wire.md §Links (writes)).
///
/// PUB-1.27's row, PUB-5.15: it is the type of the second link a
/// `make_link` carrying a `replaces` member deposits beside the first —
/// `from` the first link's address, `to` the state it names — which is how
/// a listed grant's `replaces` is read back.
pub const T_REPLACES: &str = "1.1.0.1.0.1.0.3.12";

/// The most elements one wire array carries: 4,096, the board's cap on every
/// list of a request and every four-set slot (wire.md §Rejection codes,
/// `slot_too_large`). A read of many addresses goes this many a list.
pub const MAX_WIRE_LIST: usize = 4096;

/// The most positions one delivery holds: 131,072, the board's
/// `MAX_DELIVERY_ITEMS` (wire.md §Content & provenance reads).
///
/// It bounds a `retrieve_v` and a `retrieve_i` alike: a read of more is
/// refused whole, `too_many_items`, and is made in parts of at most this
/// many. The number alone is mirrored here, once for the crate.
pub const MAX_DELIVERY_ITEMS: u64 = 1 << 17;

/// The correspondence record class (wire.md §The publish shot and head-float,
/// the correspondence records).
///
/// The wire: "a link typed the correspondence class `1.1.0.1.0.1.0.3.102.1`
/// (§Credential refusals — the class's one writer is this shot; no request
/// deposits one), `from` the piece's draft-native I-span and `to` the
/// member's I-span it became". The publication composition reads them and
/// never writes one, and keeps a row only where the STORED type slot is this
/// address exactly (the wire's type match is by overlap, so a query answers
/// the parent `3.102` too).
pub const T_CORRESPONDENCE: &str = "1.1.0.1.0.1.0.3.102.1";

/// The held-removal type (the registry's vocabulary, `3.24`; the link-sets
/// design §2, §5.2).
///
/// The vocabulary's row: "The held removal: a published mark taken off in a
/// draft, written at the chord and retracted at the next publication of its
/// words" — `from` empty, `to` the published mark by address. The panel
/// reads `D`'s records of this exact type as the formatting line's job list.
pub const T_HELD_REMOVAL: &str = "1.1.0.1.0.1.0.3.24";

/// The marks type (the registry's vocabulary, `3.25`).
///
/// The vocabulary's row: "A mark: a private copy holding a draft's whole
/// content by identity, kept to diff against later; the link says what the
/// copy is and which draft it marks" — `from` the mark's whole content, `to`
/// the draft, homed in the mark. An embedder's text calls write the one link
/// of a mark so typed ([`make_link_spec`]), and the publication composition
/// reads the exact type as a record class: the link's `from` is the marked
/// draft's own bytes, and no publication of the draft offers it.
pub const T_MARKS: &str = "1.1.0.1.0.1.0.3.25";

/// The `fixes` type (the registry's vocabulary, `3.63.1`).
///
/// A kind under the code-link family `3.63`. The vocabulary's row: "A change
/// fixes an issue: the issue is closed while such a link to it stands" —
/// `from` the link's own words and the changed text, `to` the issue. An
/// issue's record, read from every home that may hold one, so the
/// publication composition reads the exact type as a record class
/// (commons-map decision 11 (g)) and no publication offers it: a carried
/// copy would be a second `fixes` the issue's owner cannot take back by
/// unlinking the first.
pub const T_FIXES: &str = "1.1.0.1.0.1.0.3.63.1";

/// The `concerns` type (the registry's vocabulary, `3.63.2`).
///
/// A kind under the code-link family `3.63`. The vocabulary's row: "An issue
/// is about this code; one to a tree makes its document an issue of that
/// tree" — `from` the issue's words, or its title in the one to the tree,
/// `to` the code or the tree. An issue's record, its kind and its subject,
/// so the publication composition reads the exact type as a record class
/// (commons-map decision 11 (g)) and no publication offers it: a carried
/// copy's home would read as an issue.
pub const T_CONCERNS: &str = "1.1.0.1.0.1.0.3.63.2";

/// The parent of the types of the links on code that is held in a tree (the registry's
/// vocabulary, `3.63`): no link is typed at it, and each kind stands beneath it.
pub const T_CODE_LINK: &str = "1.1.0.1.0.1.0.3.63";

/// The type of the link by which a test says which code it checks (`3.63.3`).
///
/// The vocabulary's row: `from` the link's own words and the test, `to` the code it checks.
pub const T_TESTS: &str = "1.1.0.1.0.1.0.3.63.3";

/// The type of the link by which a text says which code it explains (`3.63.4`).
///
/// The vocabulary's row: `from` the link's own words and the text, `to` the code it explains.
pub const T_EXPLAINS: &str = "1.1.0.1.0.1.0.3.63.4";

/// The type of the link by which guidance says what it governs (`3.63.5`).
///
/// The vocabulary's row: `from` the link's own words and the guidance, `to` what it governs.
pub const T_GUIDES: &str = "1.1.0.1.0.1.0.3.63.5";

/// The `found-while` type (the registry's vocabulary, `3.63.6`).
///
/// A kind under the code-link family `3.63`. The vocabulary's row: "An issue
/// was found while this work was being done" — `from` the issue's words,
/// `to` the work or the tree. An issue's record, its origin, so the
/// publication composition reads the exact type as a record class
/// (commons-map decision 11 (g)) and no publication offers it.
pub const T_FOUND_WHILE: &str = "1.1.0.1.0.1.0.3.63.6";

/// The read-with type (wire.md §The publish shot and head-float, the
/// deposits).
///
/// The wire: "a read-with is typed `3.71`, `from` the edition, `to` the set,
/// homed in the set".
pub const T_READ_WITH: &str = "1.1.0.1.0.1.0.3.71";

/// The edition-claim type (wire.md §The publish shot and head-float, the
/// deposits).
///
/// The wire: "the edition claim (`claim: true`, typed `3.14`, `from` the
/// edition, `to` the `draft`) homed in it".
pub const T_EDITION: &str = "1.1.0.1.0.1.0.3.14";

/// The mail type (the registry's vocabulary, `3.15`; the mailbox design §4).
///
/// It is the type slot of a mail link — `from` what is mailed, `to` each
/// reader's mailbox and, for a reply, the letter answered — and the `ty` the
/// mail search and the thread search ask by (the mailbox design §5, §6). Its
/// subtypes lie under it, so a search by it answers theirs too. No code of
/// this crate reads mail: the constant stands for an embedder, the `ty` its
/// [`window_ftt`] takes.
pub const T_MAIL: &str = "1.1.0.1.0.1.0.3.15";

/// The type of a file tree's snapshot (the registry's vocabulary, `3.31.1`).
///
/// The vocabulary's row: "A snapshot: one state of a file tree, homed in the
/// tree" — `from` the words of the record that made the state, or empty where
/// there is none, `to` what the state holds, each by address: a file's
/// version, or in a private tree its document, a name link of the tree, a
/// piece. A later snapshot names the one it follows in its `replaces`. The
/// board refuses the retraction of one homed in a published tree
/// (`nullify_audit_view`).
pub const T_SNAPSHOT: &str = "1.1.0.1.0.1.0.3.31.1";

/// The type of a piece of a file tree's state (the registry's vocabulary,
/// `3.31.2`).
///
/// The vocabulary's row: "A piece: a part of a file tree's state, a folder's
/// share of it, homed in the tree" — `from` empty, `to` what a snapshot's may
/// name. The board refuses the retraction of one homed in a published tree,
/// as it does a snapshot's.
pub const T_PIECE: &str = "1.1.0.1.0.1.0.3.31.2";

/// The type of a file's path in a tree (the registry's vocabulary, `3.27.1`).
///
/// The vocabulary's row: "A tree's statement of a document's path" — `from`
/// the path's text, which is text of the tree's record in a file tree and text
/// of the tree's own document in any other, `to` the document, homed in the
/// tree. The board refuses the retraction of one whose home is published and
/// holds a snapshot, and of [`T_EXECUTABLE`] and [`T_SYMLINK`] with it.
pub const T_PATH: &str = "1.1.0.1.0.1.0.3.27.1";

/// The type that says a file of a tree is executable (the registry's
/// vocabulary, `3.27.2.1`).
///
/// The vocabulary's row: "The mode executable (git 100755)" — `from` empty,
/// `to` the document, homed in the tree. A file tree's file is executable
/// while a state names its link, and the tree writes none of the mode
/// `regular`.
pub const T_EXECUTABLE: &str = "1.1.0.1.0.1.0.3.27.2.1";

/// The type of a symlink in a tree (the registry's vocabulary, `3.27.3`).
///
/// The vocabulary's row: "A tree's statement that a path is a symlink to a
/// target" — `from` the symlink's own path text, `to` its target's text, both
/// of them words and neither a document, homed in the tree.
pub const T_SYMLINK: &str = "1.1.0.1.0.1.0.3.27.3";

/// The type of a file tree's designation (the registry's vocabulary, `3.28`).
///
/// The vocabulary's row: "The tree designation: an account's doc 1 names a
/// file tree's home" — `from` the account's doc 1, `to` the tree. A listing
/// of an account's file trees asks by it. Its owner may retract it, whatever
/// the tree holds.
pub const T_TREE_DESIGNATION: &str = "1.1.0.1.0.1.0.3.28";

/// The type of a title (the registry's vocabulary, `3.100`).
///
/// The vocabulary's row: "The title: a link from the title's principal
/// appearance to the whole document" — `from` the title's text, `to` the
/// document.
pub const T_TITLE: &str = "1.1.0.1.0.1.0.3.100";

/// The type of an author's name (the registry's vocabulary, `3.101`).
///
/// The vocabulary's row: "The author: a link from the author's name to the
/// whole document" — `from` the author's name, `to` the document, or the
/// passages of it the named author wrote.
pub const T_AUTHOR: &str = "1.1.0.1.0.1.0.3.101";

/// The type of the link from an account's staging draft for a file tree to that
/// tree (the registry's vocabulary, `3.65.1`).
///
/// The vocabulary's row: "The private draft in which an account stages words for
/// a file tree, homed in that draft" — `from` the draft and `to` the tree, each
/// by its own address.
pub const T_STAGES_FOR: &str = "1.1.0.1.0.1.0.3.65.1";

/// The type of the link from a change's document to the file tree that it is a
/// change of (the registry's vocabulary, `3.65.2`).
///
/// The vocabulary's row: "A change of a file tree, by the private document that
/// says what belongs to it, whatever became of the change; homed in the draft in
/// which its maker stages words for that tree" — `from` the document and `to`
/// the tree, each by its own address.
pub const T_WORKS_ON: &str = "1.1.0.1.0.1.0.3.65.2";

/// The type of a comment on what stands anywhere (the registry's vocabulary, `3.5`),
/// and the parent of its kinds: a search by it finds them all.
///
/// The vocabulary's row: `from` the comment's words and `to` what they are on.
pub const T_COMMENT: &str = "1.1.0.1.0.1.0.3.5";

/// The parent of the types of a judgment (the registry's vocabulary, `3.63.8`):
/// what an account says of a sealed change or of an issue (CHANGE-SETS-1081).
///
/// A judgment is typed at one of the three kinds under it, and never at this
/// parent. A search by it finds all three, and any that a later build adds.
pub const T_JUDGMENT: &str = "1.1.0.1.0.1.0.3.63.8";

/// The type of a judgment that accepts what it names (the registry's
/// vocabulary, `3.63.8.1`).
///
/// The vocabulary's row: `from` the words that say why, and `to` what is
/// judged, a sealed change by the address of the version that is its seal, and
/// beside it each earlier judgment of the same account that this one corrects.
pub const T_ACCEPTED: &str = "1.1.0.1.0.1.0.3.63.8.1";

/// The type of a judgment that declines what it names (the registry's
/// vocabulary, `3.63.8.2`), its ends as [`T_ACCEPTED`]'s.
pub const T_DECLINED: &str = "1.1.0.1.0.1.0.3.63.8.2";

/// The type of a judgment that asks for another seal of a change (the
/// registry's vocabulary, `3.63.8.3`), its ends as [`T_ACCEPTED`]'s.
pub const T_ASKED: &str = "1.1.0.1.0.1.0.3.63.8.3";

/// The type of the link from a landing's record to what was sealed for that
/// landing (the registry's vocabulary, `3.67.1`).
///
/// The vocabulary's row: `from` the first position of the landing's record, and
/// any words there that say why it was made, and `to` the version that was
/// sealed, by that version's own address.
pub const T_SEALED_FOR: &str = "1.1.0.1.0.1.0.3.67.1";

/// The type of the public link from a change of a file tree to that tree (the
/// registry's vocabulary, `3.66.1`), by which anybody finds the change.
///
/// `from` the change's edition and `to` the tree, each by its document's own address
/// (CHANGE-SETS-1377).
pub const T_FOR_TREE: &str = "1.1.0.1.0.1.0.3.66.1";

/// The registry document the commons types are defined in (wire.md §Link
/// discovery reads, "The name of a type").
///
/// A formatting type's parameter span — a heading's level — names a position
/// in this document, the one other span the formatting line's type slot may
/// carry (the link-sets design §5.2).
pub const REGISTRY_DOCUMENT: &str = "1.1.0.1.0.1";

/// Builds `{"op":"principal_prefix","principal":n}`.
pub fn principal_prefix(principal: u64) -> Value {
    json!({"op": "principal_prefix", "principal": principal})
}

/// Builds `{"op":"next_account_prefix","parent":…}`.
pub fn next_account_prefix(parent: &str) -> Value {
    json!({"op": "next_account_prefix", "parent": parent})
}

/// Builds `{"op":"effective_owner","addr":…}` (AUTH-6.37).
pub fn effective_owner(addr: &str) -> Value {
    json!({"op": "effective_owner", "addr": addr})
}

/// Builds `{"op":"key_set","account":…}` (AUTH-6.18).
pub fn key_set(account: &str) -> Value {
    json!({"op": "key_set", "account": account})
}

/// Builds `{"op":"delegate","new_prefix":…,"new_id":…}`.
pub fn delegate(new_prefix: &str, new_id: u64, id: Option<&str>) -> Value {
    with_id(json!({"op": "delegate", "new_prefix": new_prefix, "new_id": new_id}), id)
}

/// Builds `{"op":"create_new_document","account":…,"published":true}`.
///
/// The flag is passed affirmatively at every mint this crate makes
/// (PUB-8.21; AUTH RES-182).
pub fn create_home(account: &str, id: Option<&str>) -> Value {
    with_id(json!({"op": "create_new_document", "account": account, "published": true}), id)
}

/// Builds `{"op":"create_new_document","account":…,"published":<flag>}`.
///
/// The three-valued flag is passed affirmatively either way (wire.md
/// §Namespace): `true` a mint born published, `false` a private draft, the
/// merge journal's (the merge record's decision 7). [`create_home`] is the
/// `true` form every home mint takes.
pub fn create_document(account: &str, published: bool, id: Option<&str>) -> Value {
    with_id(json!({"op": "create_new_document", "account": account, "published": published}), id)
}

/// Builds `{"op":"stage","from":…}` (wire.md §Namespace; B3-S10).
///
/// It is the staging act as one board operation: the board mints a private
/// draft in the caller's own account holding `from`'s whole content by
/// identity — the member staged from, the bare document while its chain is
/// empty, or another draft of the caller's for an alternative of it — and
/// records the draft's base, its source and the extent the copy took, in
/// one commit; `doc_metadata` of the draft answers them as `base`,
/// `source` and `base_copied`.
pub fn stage(from: &str, id: Option<&str>) -> Value {
    with_id(json!({"op": "stage", "from": from}), id)
}

/// Builds `{"op":"create_well_known_document","account":…,"slot":2}`
/// (wire.md §Namespace; the mailbox design §3).
///
/// It asks for `account`'s mailbox, the private document at
/// [`mailbox_of`](crate::address::mailbox_of): its owner's alone, and made
/// once, a later call answered the same address with nothing committed.
/// The board creates every account's mailbox with its home page, in the
/// commit that mints the account's doc 1 (the mailbox design §3), so on
/// every account whose home the board minted the frame finds the mailbox
/// standing and is answered `committed: false`. It is
/// [`create_well_known_document`] at the mailbox's slot,
/// [`MAILBOX_SLOT`](crate::address::MAILBOX_SLOT), with no `attest`: the
/// mailbox is private, so its creation is no publish-class act and signs
/// nothing, from a bare session and a signed one alike. The frame stands
/// for an embedder, as [`T_MAIL`] does; no ceremony of this crate needs it.
pub fn create_mailbox(account: &str, id: Option<&str>) -> Value {
    create_well_known_document(account, crate::address::MAILBOX_SLOT, None, id)
}

/// Builds `{"op":"create_well_known_document","account":…,"slot":…}`
/// (wire.md §Namespace), with its `attest` member where the caller composed
/// one.
///
/// It creates `account`'s document at the well-known slot `slot` names, at
/// [`well_known_of`](crate::address::well_known_of): the mailbox at 2,
/// private; the bio at 3, the link page at 4 and the account's policy
/// document at 5, each published and empty, its first words arriving by an
/// ordinary `stage` and `publish` naming it. `slot` is required on the wire
/// and rides as a number; the board refuses any but the four
/// ([`WELL_KNOWN_SLOTS`](crate::address::WELL_KNOWN_SLOTS)) at its parse.
/// Made once per slot: a second call is answered the same address with
/// nothing committed. On a claimed board the creation at 3, 4 or 5 is
/// publish-class — a signed session, and an `attest` over the slot
/// document's own address under this op's token (wire.md §Credential
/// refusals), which the `acting` half composes (`ceremony`'s
/// `well_known_frame`); at 2 an `attest` is dropped unread.
pub fn create_well_known_document(account: &str, slot: u64, attest: Option<Value>, id: Option<&str>) -> Value {
    let mut frame = with_id(json!({"op": "create_well_known_document", "account": account, "slot": slot}), id);
    if let Some(a) = attest {
        frame["attest"] = a;
    }
    frame
}

/// Builds `{"op":"retrieve_doc_v_span_set","doc":…}`.
///
/// It reads the extents a deposit's next free content ordinal is read off.
pub fn span_set(doc: &str) -> Value {
    json!({"op": "retrieve_doc_v_span_set", "doc": doc})
}

/// Builds `{"op":"line_numbers","doc":…,"positions":[…],"lines":[…]}`.
///
/// wire.md §Content & provenance reads: the line read — the line each
/// content ordinal of `positions` lies on, the position each line of `lines`
/// starts at, and `doc`'s line count, in numbers and no text. Both lists
/// ride always, empty where nothing is asked, as the board's canonical frame
/// carries them; each is one wire list
/// ([`MAX_WIRE_LIST`](crate::publication::MAX_WIRE_LIST)), refused past it.
pub fn line_numbers(doc: &str, positions: &[u64], lines: &[u64]) -> Value {
    let positions: Vec<Value> = positions.iter().map(|&ordinal| place(ordinal)).collect();
    let lines: Vec<String> = lines.iter().map(u64::to_string).collect();
    json!({"op": "line_numbers", "doc": doc, "positions": positions, "lines": lines})
}

/// Builds `retrieve_v` over content ordinals `from ..` of `doc`.
///
/// It reads `width` of them.
pub fn retrieve_v(doc: &str, from: u64, width: u64) -> Value {
    retrieve_v_of(doc, &[(from, width)])
}

/// Builds `retrieve_v` over SEVERAL V-spans of `doc`, each `(from, width)`.
///
/// wire.md §Content & provenance reads: one spec a span, in the order given,
/// the delivery's items in that order. The list is one wire list
/// ([`MAX_WIRE_LIST`](crate::publication::MAX_WIRE_LIST)), refused past it,
/// and the read is refused past the delivery budget's items.
pub fn retrieve_v_of(doc: &str, spans: &[(u64, u64)]) -> Value {
    let specs: Vec<Value> = spans.iter().map(|&(from, width)| json!({"doc": doc, "span": v_span(from, width)})).collect();
    json!({"op": "retrieve_v", "specs": specs})
}

/// Builds `retrieve_v` over V-spans of several documents, each `(doc, from, width)`.
///
/// It is [`retrieve_v_of`] with a document of its own for each span, under the same bounds.
pub fn retrieve_v_across(spans: &[(&str, u64, u64)]) -> Value {
    let specs: Vec<Value> = spans.iter().map(|&(doc, from, width)| json!({"doc": doc, "span": v_span(from, width)})).collect();
    json!({"op": "retrieve_v", "specs": specs})
}

/// Builds `image` over content ordinals `from ..` of `doc`.
pub fn image(doc: &str, from: u64, width: u64) -> Value {
    json!({"op": "image", "d": doc, "region": [{"start": format!("1.{from}"), "width": format!("0.{width}")}]})
}

/// Builds the continuation of the paged `image` frame `page`.
///
/// It is `page` with its one span cut to the rest — from the go-on's
/// ordinal `next.at` to the span's own reach — and `next` beside it as
/// `cur`, whole as the board handed it back (wire.md §Link discovery reads,
/// `image`): the board reads the page from the arrangement the go-on names,
/// and refuses it where a draft has changed since. `own` and every other
/// member ride as they stood. A [`project`] frame continues the same way,
/// its region one content span and its go-on the image's.
///
/// `None` where `page` is no frame of one content span in this crate's
/// spelling, or `next` names no ordinal inside that span past its start: no
/// continuation of this frame begins there.
pub fn image_continued(page: &Value, next: &Value) -> Option<Value> {
    let natural = |text: &str| text.parse::<u64>().ok().filter(|n| n.to_string() == text);
    let [span] = page["region"].as_array()?.as_slice() else { return None };
    let from = natural(span["start"].as_str()?.strip_prefix("1.")?)?;
    let width = natural(span["width"].as_str()?.strip_prefix("0.")?)?;
    let at = natural(next["at"].as_str()?)?;
    // The span's positions run from `from` for `width`; the rest is what
    // lies at and past `at`, which the page before stopped short of.
    let read = at.checked_sub(from).filter(|read| (1..width).contains(read))?;
    let mut frame = page.clone();
    frame["region"] = json!([{"start": format!("1.{at}"), "width": format!("0.{}", width - read)}]);
    frame["cur"] = next.clone();
    Some(frame)
}

/// Builds `image` with `own: true` over content ordinals `from ..` of `doc`.
///
/// It reads `doc`'s own arrangement, never floated to a head (wire.md §Link
/// discovery reads, `image`; PUB-2.66): for a published document with
/// versions, the arrangement it held before version 1, which
/// `doc_metadata`'s `own_count` counts; on every other document the answer
/// [`image`] gives.
pub fn image_own(doc: &str, from: u64, width: u64) -> Value {
    json!({"op": "image", "d": doc, "own": true, "region": [{"start": format!("1.{from}"), "width": format!("0.{width}")}]})
}

/// The most one position of a per-byte value weighs in a `retrieve_i`
/// answer, its address apart.
///
/// An `i_delivery` answer carries one item a stretch of the positions asked
/// (wire.md §The response envelope, `i_delivery`), so text read by identity
/// takes a byte or so a position. The most a position takes is an item of
/// its own — a per-byte value between two composite values, or the one
/// position of a span: `{"at":"<address>","value":{"content":"<byte>"},"width":"1"}`
/// and the comma after it, 46 bytes beside the address where the byte is
/// spelled as itself and 51 where JSON spells it `\u00XX`. The board weighs
/// each such item at the 51, however its byte is spelled, before it answers,
/// and refuses a read past [`MAX_ANSWER_BYTES`](crate::dial::MAX_ANSWER_BYTES);
/// a stretch of several and a `null` weigh no more a position. A reader that
/// cannot read a part again sizes a read of per-byte values by it, so no part
/// is refused for its size or answered past its dialer's cap, whatever the
/// values are; a composite value's item is as long as the value, which no
/// count of positions bounds.
pub const I_ITEM_ROOM: usize = 51;

/// The room an `i_delivery` answer takes beside its items, as the board
/// weighs it.
///
/// The board weighs an answer's envelope — its `as_of`, its `items` member
/// and its `resp` — and the head it sends before the body at 1,024 bytes
/// together, though they take some 280. A reader sizes a read by identity so
/// its items at [`I_ITEM_ROOM`] each, their addresses and this room stay
/// within what the board lets an answer weigh, which is its dialer's cap
/// ([`MAX_ANSWER_BYTES`](crate::dial::MAX_ANSWER_BYTES)): sized by the
/// envelope's own bytes instead, a part filled to the brim would be refused.
pub const I_DELIVERY_ENVELOPE: usize = 1024;

/// Returns the content read `frame`, a [`retrieve_v`] or a [`retrieve_i`],
/// wanting the bytes of no composite value longer than `bytes`.
///
/// The board answers a longer one by its length, in an item of its own kind
/// at the value's one position (wire.md §Content values, `long_value`), and
/// weighs it as that mark. At 0 no composite value's bytes come at all; a run
/// of per-byte values comes whole whatever is asked. A board that does not
/// know the member refuses the frame, `malformed` under the op `unparseable`.
pub fn with_longest_value(mut frame: Value, bytes: u64) -> Value {
    frame["longest_value"] = Value::from(bytes);
    frame
}

/// Builds `{"op":"retrieve_i","spans":[{"start":…,"width":…},…]}`.
///
/// wire.md §Content & provenance reads: the read by identity (AUTH-6.38 to
/// AUTH-6.40) — the values at the I-addresses the spans name, each `(start,
/// width)` an ispan of `width` content positions from the element address
/// `start`, spelled as [`end_span`] spells one, in span order. The answer
/// is one item a stretch of them — single-byte values that follow one
/// another, one composite value, or positions the document minted nothing
/// at, `null` — each with its first address and its width, none crossing
/// from one span into the next ([`I_ITEM_ROOM`] the most a position takes);
/// a span into a document the session may not read refuses the
/// whole read `withheld`, naming that document. The list is one wire list
/// ([`MAX_WIRE_LIST`](crate::publication::MAX_WIRE_LIST)), refused past it,
/// and the read is refused past the delivery budget's positions.
///
/// The merge reads by it the values of words a draft or a fork held, at the
/// addresses that side's image served: a value at an I-address is written
/// once, so the read needs no past position, whatever the side has become
/// since (the `merge::reads` module's doc). This crate's own readers of a
/// credential record never read by it: they reach its bytes through the
/// arrangement, since an atom a later edit un-arranged must fail their
/// read-back (AUTH-2.114, AUTH-2.115).
pub fn retrieve_i(spans: &[(&str, u64)]) -> Value {
    let spans: Vec<Value> = spans.iter().map(|&(start, width)| end_span(start, width)).collect();
    json!({"op": "retrieve_i", "spans": spans})
}

/// Builds one depth-2 content V-span: `width` positions from ordinal `from`.
///
/// It is the element of every `region` array (wire.md §Link discovery
/// reads: "arrays of depth-2 content V-spans in `d`").
pub fn v_span(from: u64, width: u64) -> Value {
    json!({"start": format!("1.{from}"), "width": format!("0.{width}")})
}

/// Builds a `region` array over several V-spans, each `(from, width)`.
pub fn region_of(spans: &[(u64, u64)]) -> Vec<Value> {
    spans.iter().map(|&(from, width)| v_span(from, width)).collect()
}

/// Builds `{"op":"find_links_v","d":…,"region":[…]}` over SEVERAL V-spans.
///
/// wire.md §Link discovery reads: "the active links whose endsets touch the
/// region". The region is one array of every span given, so a selection in
/// pieces is one frame — the frontend's builder takes one span; this one
/// is the publication composition's region read (the link-sets design
/// §5.1's `find_links_v {d: D, region: ⟨the selection's V-spans, as one
/// region array⟩}`). A board answers a frame whose spans resolve at most
/// its ispan budget of ispans and number at most the wire's list cap, so the
/// composition hands this builder a whole region where it is within both
/// and one part of it where it is not (`publication::region_parts`), a
/// frame a part. It draws on the per-document pool.
pub fn find_links_v(d: &str, region: &[(u64, u64)]) -> Value {
    json!({"op": "find_links_v", "d": d, "region": region_of(region)})
}

/// Builds `{"op":"count_v_by_home","d":…,"region":[…],"n":…,"except":[…]}`.
///
/// wire.md §Link discovery reads: the count by home that lifts no link, per
/// readable home holding an active link that touches the region; `except`
/// the homes passed uncounted, sent only where any is named.
pub fn count_v_by_home(d: &str, region: &[(u64, u64)], n: u64, except: &[&str]) -> Value {
    let mut frame = json!({"op": "count_v_by_home", "d": d, "region": region_of(region), "n": n});
    if !except.is_empty() {
        frame["except"] = json!(except);
    }
    frame
}

/// Builds `{"op":"find_links_v_history","d":…,"region":[…],"cur":…,"n":…}`.
///
/// wire.md §Link discovery reads: the retracted-links read, every link ever
/// made whose endsets touch the region, windowed past the cursor `cur` —
/// `null` at the start — up to `n` rows.
pub fn find_links_v_history(d: &str, region: &[(u64, u64)], cur: Option<&str>, n: u64) -> Value {
    json!({"op": "find_links_v_history", "d": d, "region": region_of(region), "cur": cur, "n": n})
}

/// Builds `{"op":"project","a":…,"slot":…,"d":…,"region":[…]}` over content
/// ordinals `from ..` of `d`, `width` of them.
///
/// wire.md §Link discovery reads: the I→V projection of link `a`'s slot
/// (1 from, 2 to, 3 type) into that stretch of document `d` → `span_set`,
/// or, where the stretch holds more ispans than one page of the read,
/// `project_page`: the page's set and where the rest begins, continued as
/// an image's page is ([`image_continued`]).
pub fn project(a: &str, slot: u8, d: &str, from: u64, width: u64) -> Value {
    json!({"op": "project", "a": a, "slot": slot, "d": d, "region": [v_span(from, width)]})
}

/// Builds `{"op":"edition_claims","target":…}` (wire.md §Link discovery
/// reads; PUB-8.46).
///
/// It reads every admitted, unsuperseded claim of the edition class whose
/// `to` denotes `target`, retracted or not, each with its home.
pub fn edition_claims(target: &str) -> Value {
    json!({"op": "edition_claims", "target": target})
}

/// Builds one I-span `{"start":…,"width":…}` of `width` positions from the
/// content I-address `start`.
///
/// The width is spelled at the start's depth — zeros then the count — as a
/// stored slot spells it (wire.md §Value encodings).
pub fn i_span(start: &str, width: u64) -> Value {
    let depth = start.split('.').count();
    json!({"start": start, "width": format!("{}{width}", "0.".repeat(depth - 1))})
}

/// Builds one span of a `links` entry's I-span form: `{"start":…,"width":…}`
/// with the width a plain decimal natural, `width` positions from the
/// content I-address `start`.
///
/// It is the request's spelling (wire.md §Arrangement, `publish`: "the
/// I-span form `{"spans": […]}`", as the daemon's own suite spells it,
/// `"width": "5"`), where a STORED span and a four-set slot spell the width
/// as a displacement at the start's depth ([`i_span`]).
pub fn end_span(start: &str, width: u64) -> Value {
    json!({"start": start, "width": width.to_string()})
}

/// One slot constraint of a four-set query (wire.md §Link discovery reads).
#[derive(Debug, Clone, Copy)]
pub enum Slot<'a> {
    /// `"any"` — unconstrained.
    Any,
    /// `"empty"` — constrained to nothing.
    Empty,
    /// A span list: each an I-span as [`i_span`] or [`unit_span`] spells it.
    Spans(&'a [Value]),
}

impl Slot<'_> {
    fn wire(&self) -> Value {
        match self {
            Slot::Any => Value::from("any"),
            Slot::Empty => Value::from("empty"),
            Slot::Spans(spans) => Value::Array(spans.to_vec()),
        }
    }
}

/// Builds the GENERAL four-set query, each slot `"any"`, `"empty"` or a span
/// list.
///
/// wire.md §Link discovery reads: `find_links_ftt`'s descriptor. The three
/// one-span builders below stay for their readers; this one is the
/// publication composition's — the read-through's `{to: [the selection's
/// I-spans]}` and the two batched reads over the records' `from` spans (the
/// link-sets design §5.1), the twin pre-check's `{home: [D], ty: [the
/// subtype], from: [the draft-native spans]}` (§5.7) and the record reads.
/// A query constraining a `from` or a `to`, or a `home` naming one
/// document, takes no permit; one constraining `ty` alone is a class scan
/// (the wire's bound) and this crate sends none.
pub fn find_links_four(home: Slot<'_>, from: Slot<'_>, to: Slot<'_>, ty: Slot<'_>) -> Value {
    json!({"op": "find_links_ftt", "q": {"home": home.wire(), "from": from.wire(), "to": to.wire(), "ty": ty.wire()}})
}

/// Builds the GENERAL windowed four-set query: up to `n` links past `cur`.
///
/// wire.md §Link discovery reads, `window_ftt`: [`find_links_four`]'s
/// descriptor with a cursor and `n`, answered as a `page`. `cur` is the
/// `next` of the page before — `None`, spelled `"cur": null`, at the start
/// — and the board resumes strictly past it; any address is a cursor and
/// the board checks none. `n` is sent as given: the board reads `0` as `1`,
/// and neither its codec nor its window walk holds `n` to an upper bound,
/// so a page's size is its caller's to choose. The cursor and `n` narrow the
/// page and never the population, so the permit rule is
/// [`find_links_four`]'s: a query constraining a `from` or a `to`, or a
/// `home` naming one document, takes no permit, and the all-`"any"` four-set
/// this builder can spell is a class scan, as one constraining `ty` alone is
/// (the wire's bound).
pub fn window_four(home: Slot<'_>, from: Slot<'_>, to: Slot<'_>, ty: Slot<'_>, cur: Option<&str>, n: u64) -> Value {
    json!({"op": "window_ftt", "q": {"home": home.wire(), "from": from.wire(), "to": to.wire(), "ty": ty.wire()}, "cur": cur, "n": n})
}

/// Builds [`window_four`]'s frame asked for the links themselves: the same
/// four-set, cursor and `n`, with `"values": true`.
///
/// The board answers it a `link_value_page` — a row a link, its address
/// beside its value — where the plain frame answers the addresses
/// ([`link_value_page`](super::answers::link_value_page) reads it). The rows
/// are a prefix of the batch the plain frame is answered; a page holds at
/// most 4,096 of them whatever `n` says, and ends before the row that would
/// take it past what an answer may weigh, saying `exhausted: false`.
pub fn window_four_values(home: Slot<'_>, from: Slot<'_>, to: Slot<'_>, ty: Slot<'_>, cur: Option<&str>, n: u64) -> Value {
    let mut frame = window_four(home, from, to, ty, cur, n);
    frame["values"] = Value::Bool(true);
    frame
}

/// Builds `{"op":"read_link","links":[…]}` (wire.md §Links (raw reads)).
///
/// One read of the link at each address of `links`, in order, a single link
/// a list of one: the answer carries one entry an address, each what a read
/// of that address alone answers — [`link_value`](super::link_value) reads
/// one — with `link` null in its place where no link reads there. Up to the
/// wire's list cap a frame; the board refuses a list whose link values would
/// carry more than `MAX_DELIVERY_ITEMS` spans in all whole,
/// `too_many_items`.
pub fn read_link<S: AsRef<str>>(links: &[S]) -> Value {
    json!({"op": "read_link", "links": links.iter().map(AsRef::as_ref).collect::<Vec<&str>>()})
}

/// Builds `{"op":"doc_metadata","docs":[…]}` (wire.md §Namespace; PUB-8.12).
///
/// It reads the publication bit and the chain's facts of each document of
/// `docs`, in order, a single document a list of one: one entry a document,
/// each what a read of it alone answers — a version member answers its
/// document's state, an unregistered address `doc_not_registered` in its
/// place, which is how the feed consumer probes a trunk's members
/// (`search.md` §2.4). It is the doc-1 resume read too (REG-1.52): a
/// span-set read stops on any document at the address, where this one
/// tells a published home from a draft.
pub fn doc_metadata<S: AsRef<str>>(docs: &[S]) -> Value {
    json!({"op": "doc_metadata", "docs": docs.iter().map(AsRef::as_ref).collect::<Vec<&str>>()})
}

/// Builds `universal_grants` (wire.md §Grants; PUB-8.47).
///
/// It is the any-principal discovery read, run beside the principal-keyed
/// grant query at every poll of the feed consumer (`client.md` §4e.3;
/// R90 (b)): a page of up to `n` rows past `cur`, `None` at the start. `cur`
/// is the `next` of the page before, or any address, whether or not anything
/// stands there.
pub fn universal_grants(cur: Option<&str>, n: u64) -> Value {
    json!({"op": "universal_grants", "cur": cur, "n": n})
}

/// Builds the `universal_grants` that names no page: all of it in one answer.
///
/// A board older than the pages knows no other, and answers it whole. One that
/// has pages refuses it where one page does not hold all.
pub fn universal_grants_whole() -> Value {
    json!({"op": "universal_grants"})
}

/// Builds `issued_grants` over `account` (wire.md §Grants; PUB-1289).
///
/// It asks what the account has shared, each grant with its state: a page of
/// up to `n` past `cur`, `None` at the start. `cur` is the `next` of the page
/// before, or any address, whether or not anything stands there.
pub fn issued_grants(account: &str, cur: Option<&str>, n: u64) -> Value {
    json!({"op": "issued_grants", "account": account, "cur": cur, "n": n})
}

/// Builds one region of a `compare` operand.
///
/// It covers content ordinals `from ..` of `doc`, `width` of them.
pub fn region(doc: &str, from: u64, width: u64) -> Value {
    json!({"doc": doc, "spans": [{"start": format!("1.{from}"), "width": format!("0.{width}")}]})
}

/// Builds one region of a `compare` operand carrying `own: true`.
///
/// It covers content ordinals `from ..` of `doc`'s own arrangement, never
/// floated to a head (wire.md §Content & provenance reads, `compare`;
/// PUB-2.66), `width` of them: for a published document with versions, the
/// arrangement it held before version 1; on every other document what
/// [`region`] covers.
pub fn region_own(doc: &str, from: u64, width: u64) -> Value {
    json!({"doc": doc, "own": true, "spans": [{"start": format!("1.{from}"), "width": format!("0.{width}")}]})
}

/// Builds `{"op":"compare","rho1":[…],"rho2":[…]}`.
///
/// It reads the shared-content correspondence between two region sets
/// (wire.md §Content & provenance reads), each a list of [`region`]s — the
/// jump's one read (`search.md` §3.4), its `rho1` the band the page
/// composes and never the hit's span. Operands past the board's operand
/// budget answer in pages (`compare_page`), which a reader follows with
/// [`compare_continued`]; `answers::paged_compare` reads the whole report.
pub fn compare(rho1: &[Value], rho2: &[Value]) -> Value {
    json!({"op": "compare", "rho1": rho1, "rho2": rho2})
}

/// Builds the continuation of the paged `compare` frame `first`.
///
/// It is `first` — both operands as first sent, cut nowhere — with `next`
/// beside it as `cur`, whole as the board handed it back (wire.md §Content
/// & provenance reads, `compare`): one go-on an operand, naming where each
/// operand's next page begins and the state the pages are of. The board
/// refuses it where an arrangement either operand reads has changed since
/// the first page.
pub fn compare_continued(first: &Value, next: &Value) -> Value {
    let mut frame = first.clone();
    frame["cur"] = next.clone();
    frame
}

/// Builds a declared deposit of one atom into `doc` at `ordinal`.
///
/// `deposit` names the record's class type address (AUTH-5.4; PUB-2.64).
/// `as_of` is the document state the deposit is typed against (wire.md
/// §Arrangement, `insert`; skep #442): the `as_of` of the read that found
/// `ordinal`, which the board refuses `arrangement_moved` where the
/// arrangement the deposit lands in has changed since.
pub fn insert_atom(doc: &str, ordinal: u64, atom: &str, deposit_type: &str, as_of: u64, id: Option<&str>) -> Value {
    with_id(
        json!({
            "op": "insert",
            "doc": doc,
            "at": {"subspace": "1", "ordinal": ordinal.to_string()},
            "values": [{"atom": atom}],
            "deposit": deposit_type,
            "as_of": as_of,
        }),
        id,
    )
}

/// Builds a plain insert of one atom into the draft `doc`.
///
/// It lands at content ordinal `ordinal` (wire.md §Arrangement, `insert`):
/// `values` one composite `atom` and no `deposit` member — an append into
/// the writer's own draft, the merge journal's (the merge record's §4),
/// where a declaration would be inert. [`insert_atom`] is the declared form
/// a credential record takes. `as_of` is the draft state the insert is
/// typed against: the `as_of` of the read that found `ordinal`.
pub fn insert_plain_atom(doc: &str, ordinal: u64, atom: &str, as_of: u64, id: Option<&str>) -> Value {
    with_id(
        json!({
            "op": "insert",
            "doc": doc,
            "at": {"subspace": "1", "ordinal": ordinal.to_string()},
            "values": [{"atom": atom}],
            "as_of": as_of,
        }),
        id,
    )
}

/// Builds a plain insert of `text` into the draft `doc`, one value a byte.
///
/// It lands from content ordinal `ordinal` on (wire.md §Arrangement,
/// `insert`; §Value encodings): `values` one string, which the board reads
/// as text — each byte of its UTF-8 one single-byte value at a position of
/// its own, `text.len()` positions in all — and no `deposit` member. It is
/// how a document's words are written, where [`insert_plain_atom`] places
/// one composite value at one position, which a reader of text never reads
/// as text: a door's policy is written so, since its readers — a console, a
/// sign-up page, a guest — each read the document's text (REG-4.131).
/// `as_of` is the draft state the insert is typed against: the `as_of` of
/// the read that found `ordinal`. The ack's address is the first value's
/// I-address, the ispan's `i_start`.
pub fn insert_text(doc: &str, ordinal: u64, text: &str, as_of: u64, id: Option<&str>) -> Value {
    with_id(
        json!({
            "op": "insert",
            "doc": doc,
            "at": {"subspace": "1", "ordinal": ordinal.to_string()},
            "values": [text],
            "as_of": as_of,
        }),
        id,
    )
}

/// One stretch of an insert's content, by what its values are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content<'a> {
    /// Text, one value a byte.
    Text(&'a str),
    /// Bytes that need be no text, one value a byte.
    Bytes(&'a [u8]),
    /// One value that holds the whole text: a statement, a stored file's cell.
    Atom(&'a str),
}

/// Builds a plain insert of `values` into the draft `doc`, in their order.
///
/// It lands before content ordinal `ordinal` (wire.md §Arrangement,
/// `insert`), and one insert may mix the three kinds a [`Content`] is. The
/// board gives every value its position in the order written here, so a
/// writer knows where each stretch stands from the counts alone. An insert
/// of no value at all is refused `empty_content`. `as_of` is the draft state
/// the insert is typed against, as [`insert_plain_atom`]'s is.
pub fn insert_values(doc: &str, ordinal: u64, values: &[Content<'_>], as_of: u64, id: Option<&str>) -> Value {
    let values: Vec<Value> = values
        .iter()
        .map(|value| match value {
            Content::Text(text) => json!(text),
            Content::Bytes(bytes) => json!({"hex": crate::hex::encode(bytes)}),
            Content::Atom(atom) => json!({"atom": atom}),
        })
        .collect();
    with_id(json!({"op": "insert", "doc": doc, "at": place(ordinal), "values": values, "as_of": as_of}), id)
}

/// Builds `{"op":"delete","doc":…,"p":{…},"width":…,"as_of":…}` (wire.md
/// §Arrangement).
///
/// It removes `width` content positions of the draft `doc` from ordinal `p`
/// — one of the five in-place edits — typed against the draft state
/// `as_of`, the position the writer read the draft at, raised by each of
/// its own acks. The merge's draft landing sends none of these: it is one
/// [`set_arrangement`].
pub fn delete(doc: &str, p: u64, width: u64, as_of: u64, id: Option<&str>) -> Value {
    with_id(
        json!({"op": "delete", "doc": doc, "p": {"subspace": "1", "ordinal": p.to_string()}, "width": width.to_string(), "as_of": as_of}),
        id,
    )
}

/// Builds `{"op":"rearrange","doc":…,"cuts":[{…},…],"as_of":…}`.
///
/// It moves the draft `doc`'s content about `cuts`, content ordinals strictly
/// ascending, by identity (wire.md §Arrangement, `rearrange`) — another of
/// the in-place edits: three exchange the two regions between them, four the
/// two outer regions around the middle one, and any other count the board
/// refuses `bad_cut_count`. It is typed against the draft state `as_of`, as
/// [`delete`]'s is.
pub fn rearrange(doc: &str, cuts: &[u64], as_of: u64, id: Option<&str>) -> Value {
    let cuts: Vec<Value> = cuts.iter().map(|&cut| place(cut)).collect();
    with_id(json!({"op": "rearrange", "doc": doc, "cuts": cuts, "as_of": as_of}), id)
}

/// Builds one V-spec: a stretch of a document's content.
///
/// It is `width` content positions of `source` from the ordinal `from`.
/// wire.md §Value encodings: "`{"source": "<address>", "span": {…}}`", the
/// span one depth-2 content V-span ([`v_span`]).
fn v_spec(source: &str, from: u64, width: u64) -> Value {
    json!({"source": source, "span": v_span(from, width)})
}

/// Builds `{"op":"copy","doc":…,"at":{…},"specs":[…],"as_of":…}`.
///
/// It places the content the `specs` name before content ordinal `at` of
/// the draft `doc`, by identity and minting none (wire.md §Arrangement,
/// `copy`) — another of the in-place edits. Each spec is `(source, from,
/// width)`, `width` content positions of `source` from the ordinal `from`,
/// which the board clips to what `source` arranges at the commit: a spec
/// reaching past its source's end takes what stands there. A source that
/// arranges no content is refused `empty_source`, and specs that clip to
/// nothing `empty_result`. It is typed against the state `as_of` of `doc`,
/// the destination, as [`delete`]'s is; the sources are not judged for it.
pub fn copy(doc: &str, at: u64, specs: &[(&str, u64, u64)], as_of: u64, id: Option<&str>) -> Value {
    let specs: Vec<Value> = specs.iter().map(|&(source, from, width)| v_spec(source, from, width)).collect();
    with_id(json!({"op": "copy", "doc": doc, "at": place(at), "specs": specs, "as_of": as_of}), id)
}

/// Builds `{"op":"reinstate","doc":…,"at":{…},"ispans":[…],"as_of":…}`.
///
/// It places `ispans` by identity before content ordinal `at` of the draft
/// `doc` (wire.md §Arrangement, `reinstate`), each as [`shot_ispan`] spells it
/// — another of the in-place edits — typed against the draft state `as_of`,
/// as [`delete`]'s is.
pub fn reinstate(doc: &str, at: u64, ispans: &[Value], as_of: u64, id: Option<&str>) -> Value {
    with_id(
        json!({"op": "reinstate", "doc": doc, "at": {"subspace": "1", "ordinal": at.to_string()}, "ispans": ispans, "as_of": as_of}),
        id,
    )
}

/// Builds `{"op":"set_arrangement","doc":…,"changes":[…],"as_of":…}` with
/// its three optional members (wire.md §Arrangement, `set_arrangement`).
///
/// It makes `changes` to the draft `doc`'s content arrangement by identity
/// in one commit — each change as [`placed`] spells it, in the coordinates
/// of the draft as it stands at `as_of`, ascending and apart — typed
/// against the draft state `as_of`, which the board refuses
/// `arrangement_moved` with nothing changed where the draft's arrangement
/// has moved since. A frame names what it changes, never the draft's whole
/// ispan list: the whole arrangement is one change over every position the
/// draft holds, and no change at all is admitted beside a `base` or a
/// `merge`. The members: `head`, the version the merge was composed on
/// with its content count AS READ at the compose, `{"at": …, "extent":
/// "6"}`, the extent a decimal string; `base`, the base to record in the
/// same pair form — a landing sends the head's pair, and only where the
/// board records a base for `doc` (N4: a baseless document and a fork
/// record none, and the board refuses one named for them
/// `no_base_to_record`); `merge`, the sides the draft is to carry,
/// `{"sides": [addresses]}`, possibly empty, recorded as the marker beside
/// the base, with `"at"` beside the sides where the second member of the
/// pair names the position of a marker put back (skep #870; the board
/// refuses any position that is no marker it put on the draft
/// `marker_not_restorable`). Each is left out where `None`. The merge's
/// one draft landing, its two take-backs, the withdrawal's undo and the
/// restore go through this builder, the undo putting back the marker the
/// draft carried before the landing (skep #964).
pub fn set_arrangement(doc: &str, changes: &[Value], as_of: u64, head: Option<(&str, u64)>, base: Option<(&str, u64)>, merge: Option<(&[&str], Option<u64>)>, id: Option<&str>) -> Value {
    let pair = |(at, extent): (&str, u64)| json!({"at": at, "extent": extent.to_string()});
    let mut frame = with_id(json!({"op": "set_arrangement", "doc": doc, "changes": changes, "as_of": as_of}), id);
    if let Some(head) = head {
        frame["head"] = pair(head);
    }
    if let Some(base) = base {
        frame["base"] = pair(base);
    }
    if let Some((sides, at)) = merge {
        frame["merge"] = json!({"sides": sides});
        if let Some(at) = at {
            frame["merge"]["at"] = json!(at);
        }
    }
    frame
}

/// Builds one change of a [`set_arrangement`] frame: `{"at", "width",
/// "ispans"}`.
///
/// It removes `width` content positions of the draft from ordinal `at` on
/// and places `ispans` there by identity, each as [`shot_ispan`] spells it: a
/// removal alone where `ispans` is empty, a placement before `at` alone
/// where `width` is 0.
pub fn placed(at: u64, width: u64, ispans: &[Value]) -> Value {
    json!({"at": place(at), "width": width.to_string(), "ispans": ispans})
}

/// Builds `{"op":"edit","doc":…,"changes":[…],"as_of":…}` (wire.md
/// §Arrangement, `edit`).
///
/// It makes `changes` to the draft `doc`'s content in one commit, each
/// change as [`minted`] spells it — in the coordinates of the draft as it
/// stands at `as_of`, ascending and apart — typed against the draft state
/// `as_of`: every change lands or none does. The ack's address is the
/// first value's the frame minted, every change's text standing from there
/// in the frame's order. It is how `text.edit` and `text.replace` write.
pub fn edit(doc: &str, changes: &[Value], as_of: u64, id: Option<&str>) -> Value {
    with_id(json!({"op": "edit", "doc": doc, "changes": changes, "as_of": as_of}), id)
}

/// Builds one change of an [`edit`] frame: `{"at", "width", "values"}`.
///
/// It removes `width` content positions of the draft from ordinal `at` on
/// and mints `text` there, one value a byte as [`insert_text`] writes it: a
/// removal alone where `text` is empty, a placement before `at` alone
/// where `width` is 0.
pub fn minted(at: u64, width: u64, text: &str) -> Value {
    let values: Vec<&str> = if text.is_empty() { Vec::new() } else { vec![text] };
    json!({"at": place(at), "width": width.to_string(), "values": values})
}

/// Builds one change of an [`edit`] frame that mints whole values: it removes
/// `width` content positions from ordinal `at` on, and mints each of `atoms`
/// there as one composite value, a position each.
pub fn minted_atoms(at: u64, width: u64, atoms: &[String]) -> Value {
    let values: Vec<Value> = atoms.iter().map(|atom| json!({"atom": atom})).collect();
    json!({"at": place(at), "width": width.to_string(), "values": values})
}

/// Builds one ispan of a `publish`, a `reinstate` or a `set_arrangement`
/// frame.
///
/// It holds `origin`, `i_start`, `width` (wire.md §Arrangement, `publish`):
/// `origin` the document that minted the ispan's addresses, `i_start` the
/// first, `width` the count.
pub fn shot_ispan(origin: &str, i_start: &str, width: u64) -> Value {
    json!({"origin": origin, "i_start": i_start, "width": width.to_string()})
}

/// The members that a `publish` request and the read of its price share
/// (wire.md §Arrangement, `publish`; §The publish shot and head-float): `doc`,
/// `draft`, `also`, `stretches`, `places`, `also_places`, `keep_base`,
/// `base`, `base_extent`, `require_head`, `account`, `mint`, `claim`,
/// `links`, `retract`, `originals`, `read_with`, `supersede`. The `ispans`
/// stand beside them in each frame, [`PublishFrame`] and [`PriceFrame`]: a
/// publication's are the ones the check for secrets answered for.
///
/// The two forms the link-sets design §5.7 draws: the DOCUMENT form, `doc`
/// present and `account` absent; THE MINT FORM, `account` present with
/// `mint` and `doc` ABSENT — the edition minted in the commit, named by the
/// tag `edition` and its member by the tag `member`. `claim` rides either
/// form (skep #692): with `mint`, the claim homed in the edition minted; at
/// the document form, homed in `doc` where that edition holds no member yet
/// (the board refuses `claim_refused` where one stands). A member left at
/// its default is not spelled, so a frame carrying none of the optional
/// members is the bare shot byte for byte — `{"op":"publish","doc":…,
/// "ispans":[…]}` with `base` and `base_extent` together where the shot is
/// staged from a member, `require_head` where the shot is to land as the
/// trunk's next member or not at all, `draft` where one is named, `also`
/// where the family's other drafts are named beside it, `keep_base` where
/// the shot keeps the draft's base, `attest` where the caller composed one
/// and `id` the per-session idempotency key — and [`publication`] is the one
/// builder every shot goes through, the merge landing's and the dev board's
/// included.
#[derive(Debug, Clone, Default)]
pub struct PublishMembers<'a> {
    /// The published document, the trunk — the document form.
    pub doc: Option<&'a str>,
    /// The parent account the edition is minted under — the mint form.
    pub account: Option<&'a str>,
    /// `mint: true`, with `account` and no `doc`.
    pub mint: bool,
    /// `claim: true`: the edition claim homed in the edition — the one
    /// minted, or the one `doc` names — `to` the draft.
    pub claim: bool,
    /// The base member and `base_extent`, together or neither.
    pub base: Option<(&'a str, u64)>,
    /// `require_head: true`: the publication lands as the trunk's next
    /// member or is refused whole (wire.md §Arrangement, `publish`).
    ///
    /// Sent only where true, beside `base`: the board refuses it beside none,
    /// `malformed`. Where the trunk has moved past the base the refusal is
    /// `head_moved`, its `site.addr` the trunk's head, with no index and no
    /// `detail`, and nothing of the publication is kept.
    pub require_head: bool,
    /// The stretches of the base the ispans replace, each
    /// `(start, width, count)`: `width` positions of the base from `start`
    /// on replaced by the next `count` entries of `ispans` (wire.md
    /// §Arrangement, `publish`, `stretches`). Sent only where non-empty,
    /// beside `base`: empty is the whole form, whose `ispans` are the whole
    /// arrangement.
    pub stretches: &'a [(u64, u64, usize)],
    /// The rendering draft.
    pub draft: Option<&'a str>,
    /// The family's other drafts whose identity the shot re-mints beside
    /// the rendering draft's (the Nelson way, B3-S10), in the request's
    /// order; sent only where non-empty.
    pub also: &'a [&'a str],
    /// `keep_base: true`: the rendering draft's base and marker stand.
    ///
    /// It is the merge's shot from the head (wire.md §Arrangement,
    /// `publish`; skep #944); sent only where true, beside `draft`.
    pub keep_base: bool,
    /// The kept places, parallel to `ispans` — each a [`place`] or `null`;
    /// sent only where some entry is a place.
    pub places: &'a [Value],
    /// Each `also` draft's own kept places (wire.md §Arrangement, `publish`,
    /// `also_places`; skep #739), in `also`'s order — each entry's `places`
    /// parallel to `ispans` as `places` is; an entry carrying no place is left
    /// out, and the member is sent only where some entry remains.
    pub also_places: &'a [AlsoPlacesFrame<'a>],
    /// The `links` entries, each as [`link_entry`] spells it.
    pub links: &'a [Value],
    /// The `retract` entries: link addresses.
    pub retract: &'a [&'a str],
    /// The `originals` rider (wire.md §Arrangement, `publish`; the link-sets
    /// design §5.7 (vi′)): the originals the commit ends with the marks
    /// `retract` names, each as [`original_entry`] spells it — outside the
    /// signed preimage; sent only where non-empty.
    pub originals: &'a [Value],
    /// The `read_with` entries: published documents.
    pub read_with: &'a [&'a str],
    /// The `supersede` entries: THE DAUGHTERS the member takes in (wire.md
    /// §Arrangement, `publish`; the merge bridge lane) — version members of
    /// `doc`'s own chain by address, each deposited as one supersession
    /// claim in the trunk; sent only where non-empty, the document form's
    /// alone.
    pub supersede: &'a [&'a str],
}

/// A `publish` request: its ispans as the check for secrets judged them, the
/// members beside them, and its `attest` and `id`.
///
/// It has no default, and what holds its ispans is made by one comparison
/// alone, of the check's answer with the words the frame sends
/// ([`Judged`](crate::leak_gate::Judged)). So no publication is built that no
/// check answered for (`PATTERNS.md`, SP-41):
///
/// ```compile_fail,E0277
/// fn by_default<T: Default>() -> T {
///     T::default()
/// }
/// let frame: skep_client::board::frames::PublishFrame<'_> = by_default();
/// ```
///
/// ```compile_fail,E0063
/// use skep_client::board::frames::{PublishFrame, PublishMembers};
///
/// let frame = PublishFrame { members: PublishMembers::default(), attest: None, id: None };
/// ```
///
/// With an answer the check gave, it is one:
///
/// ```
/// use skep_client::board::frames::{publication, shot_ispan, PublishFrame, PublishMembers};
/// use skep_client::leak_gate::{look, Matter, OwnSecrets};
///
/// let words = b"plain words";
/// let own = OwnSecrets::none();
/// let answer = look(Matter::of_text("a page", words, &own)).expect("nothing stops it");
/// let judged = answer.over_text(words, vec![shot_ispan("1.1.0.1.0.3", "1.1.0.1.0.3.0.1.1", 11)]).expect("the words judged");
/// let members = PublishMembers { doc: Some("1.1.0.1.0.3"), ..PublishMembers::default() };
/// let frame = publication(&PublishFrame { judged: &judged, members, attest: None, id: None });
/// assert_eq!(frame["op"], "publish");
/// ```
#[cfg(feature = "acting")]
#[derive(Debug, Clone)]
pub struct PublishFrame<'a> {
    /// The ispans in V-order, each as [`shot_ispan`] spells it, whose words
    /// the check answered for.
    pub judged: &'a crate::leak_gate::Judged,
    /// The members beside them.
    pub members: PublishMembers<'a>,
    /// The `attest` member where the caller composed one.
    pub attest: Option<Value>,
    /// The per-session idempotency key.
    pub id: Option<&'a str>,
}

/// The read of a publication's price: `publish_cost`, over the members a
/// `publish` of them carries (wire.md §Arrangement).
///
/// It publishes nothing and asks for no answer of the check for secrets. It
/// has no `id`, a read being memoized under no key, and no `attest`, which the
/// board refuses on one.
#[derive(Debug, Clone, Default)]
pub struct PriceFrame<'a> {
    /// The ispans in V-order, each as [`shot_ispan`] spells it.
    pub ispans: &'a [Value],
    /// The members beside them.
    pub members: PublishMembers<'a>,
}

/// One `also_places` entry of a `publish` request: a draft `also` names and
/// its own kept places, parallel to `ispans` — each a [`place`] or `null`.
#[derive(Debug, Clone, Default)]
pub struct AlsoPlacesFrame<'a> {
    /// The draft `also` names.
    pub draft: &'a str,
    /// Its kept places, parallel to `ispans`.
    pub places: &'a [Value],
}

/// Builds a `publish` request.
#[cfg(feature = "acting")]
pub fn publication(p: &PublishFrame<'_>) -> Value {
    let PublishFrame { judged, members, attest, id } = p;
    let mut frame = with_id(shot("publish", judged.ispans(), members), *id);
    if let Some(attest) = attest {
        frame["attest"] = attest.clone();
    }
    frame
}

/// Builds the read that asks the board what a publication of `p`'s members is
/// priced at.
pub fn price(p: &PriceFrame<'_>) -> Value {
    shot("publish_cost", p.ispans, &p.members)
}

/// Builds the frame `op` over `ispans` and every member of `members`: the one
/// spelling of a publication's members, so that its frame and its price's
/// carry the same.
///
/// The members are spelled as wire.md §Arrangement spells them; `places` is
/// sent only where an entry is a place (a list of `null`s is the shot as
/// before, so it is left out), `also_places` only with the entries whose
/// list carries a place, in `also`'s order, and only where one remains (the
/// canonical form the codec writes), `stretches`, `also`, `links`,
/// `retract`, `originals`, `read_with` and `supersede` only where non-empty,
/// `mint`, `claim`, `require_head` and `keep_base` only where true.
///
/// Every field of them is named, with no `..`, so a field added fails to
/// compile here until it is spelled.
fn shot(op: &str, ispans: &[Value], members: &PublishMembers<'_>) -> Value {
    let PublishMembers {
        doc,
        account,
        mint,
        claim,
        base,
        require_head,
        stretches,
        draft,
        also,
        keep_base,
        places,
        also_places,
        links,
        retract,
        originals,
        read_with,
        supersede,
    } = members;
    let mut frame = json!({"op": op, "ispans": ispans});
    if let Some(doc) = doc {
        frame["doc"] = Value::String(doc.to_string());
    }
    if let Some(account) = account {
        frame["account"] = Value::String(account.to_string());
    }
    if *mint {
        frame["mint"] = Value::Bool(true);
    }
    if *claim {
        frame["claim"] = Value::Bool(true);
    }
    if let Some((member, extent)) = base {
        frame["base"] = Value::String(member.to_string());
        frame["base_extent"] = Value::String(extent.to_string());
    }
    if *require_head {
        frame["require_head"] = Value::Bool(true);
    }
    if !stretches.is_empty() {
        let stretches = stretches.iter().map(|(start, width, count)| {
            json!({"start": start.to_string(), "width": width.to_string(), "count": count.to_string()})
        });
        frame["stretches"] = Value::Array(stretches.collect());
    }
    if let Some(draft) = draft {
        frame["draft"] = Value::String(draft.to_string());
    }
    if !also.is_empty() {
        frame["also"] = json!(also);
    }
    if *keep_base {
        frame["keep_base"] = Value::Bool(true);
    }
    if places.iter().any(|place| !place.is_null()) {
        frame["places"] = Value::Array(places.to_vec());
    }
    let also_places: Vec<Value> = also_places.iter().filter(|entry| entry.places.iter().any(|place| !place.is_null())).map(|entry| json!({"draft": entry.draft, "places": entry.places})).collect();
    if !also_places.is_empty() {
        frame["also_places"] = Value::Array(also_places);
    }
    if !links.is_empty() {
        frame["links"] = Value::Array(links.to_vec());
    }
    if !retract.is_empty() {
        frame["retract"] = json!(retract);
    }
    if !originals.is_empty() {
        frame["originals"] = Value::Array(originals.to_vec());
    }
    if !read_with.is_empty() {
        frame["read_with"] = json!(read_with);
    }
    if !supersede.is_empty() {
        frame["supersede"] = json!(supersede);
    }
    frame
}

/// Builds the request that asks the board what `publication` is priced at,
/// out of a `publish` request that a caller holds whole: `publish_cost`
/// (wire.md §Arrangement).
///
/// The price read carries the same members under its own name, so the frame
/// priced is the frame sent; its `id` and its `attest` are left out — a
/// read is memoized under no key, and the board refuses a signature on one.
/// A caller that holds the members builds it by [`price`].
pub fn publish_cost(mut publication: Value) -> Value {
    if let Some(members) = publication.as_object_mut() {
        members.insert("op".to_string(), Value::from("publish_cost"));
        members.remove("id");
        members.remove("attest");
    }
    publication
}

/// Builds one entry of a `publish` request's `originals` rider (wire.md
/// §Arrangement, `publish`; the link-sets design §5.7 (vi′)): `old` the
/// original's address and `rest` its spans in the I-span form, each as
/// [`i_span`] spells one — the member left out where the rest is empty.
pub fn original_entry(old: &str, rest: &[Value]) -> Value {
    let mut entry = json!({"old": old});
    if !rest.is_empty() {
        entry["rest"] = Value::Array(rest.to_vec());
    }
    entry
}

/// Builds one kept place: the content V-position at `ordinal`.
///
/// wire.md §The publish shot and head-float, the kept places: "the V-place
/// the ispan held in the draft when the client composed the request".
pub fn place(ordinal: u64) -> Value {
    json!({"subspace": "1", "ordinal": ordinal.to_string()})
}

/// Builds one `links` entry: `{home, from, to, ty, old?}`.
///
/// `home` is the tag `member` or a published document's address; each end
/// one of the three forms — [`addrs_end`], [`spans_end`],
/// [`member_end`]; `ty` the address or the I-span form; `old` the private
/// original where one stands behind the copy (wire.md §Arrangement,
/// `publish`).
pub fn link_entry(home: &str, from: Value, to: Value, ty: Value, old: Option<&str>) -> Value {
    let mut entry = json!({"home": home, "from": from, "to": to, "ty": ty});
    if let Some(old) = old {
        entry["old"] = Value::String(old.to_string());
    }
    entry
}

/// Builds an end in the address form: `{"addrs": […]}`.
///
/// The tags `member` and `edition` are admitted among the addresses.
pub fn addrs_end(addrs: &[&str]) -> Value {
    json!({"addrs": addrs})
}

/// Builds an end in the I-span form: `{"spans": […]}`, each as [`end_span`]
/// spells it.
///
/// A request spells a span's width as a plain natural. [`i_span`]'s
/// spelling, a displacement at the start's depth, is a stored slot's and a
/// four-set query's, and the board parses none of it here.
pub fn spans_end(spans: &[Value]) -> Value {
    json!({"spans": spans})
}

/// Builds an end in THE MEMBER-POSITION FORM: `{"member": [{ordinal,
/// width}, …]}`, each span `(ordinal, width)` of the member's own positions
/// inside `[1, placed]`.
///
/// The spelling must be canonical — the lowest member positions holding
/// each value, consecutive positions merged (wire.md §Arrangement,
/// `publish`) — which the publication composition computes from its own
/// ispans; this builder spells what it is handed.
pub fn member_end(spans: &[(u64, u64)]) -> Value {
    let rows: Vec<Value> = spans.iter().map(|&(ordinal, width)| json!({"ordinal": ordinal.to_string(), "width": width.to_string()})).collect();
    json!({"member": rows})
}

/// Builds `{"op":"in_claims","view":"active","y":…}`.
///
/// It reads the active supersession claims whose `old` is `y` (wire.md
/// §Link discovery reads) — the merge's read ahead of its claim (the merge
/// record's §1.5), and the publication's filter's first read per candidate
/// (the link-sets design §5.1).
pub fn in_claims(y: &str) -> Value {
    json!({"op": "in_claims", "view": "active", "y": y})
}

/// Builds `{"op":"out_claims","view":"active","x":…}`.
///
/// It reads the active supersession claims whose `new` is `x` (wire.md
/// §Link discovery reads) — the publication's filter's second read per
/// candidate, which finds the original a candidate supersedes (the
/// link-sets design §5.1, W17).
pub fn out_claims(x: &str) -> Value {
    json!({"op": "out_claims", "view": "active", "x": x})
}

/// Builds an address-form `make_link` homed in `home`.
///
/// AUTH-5.4: deposit slots are address-form only.
pub fn make_link(home: &str, from: &[&str], to: &[&str], ty: &str, id: Option<&str>) -> Value {
    make_link_ends(home, addrs_end(from), addrs_end(to), ty, id)
}

/// Builds a `make_link` homed in `home` whose `from` and `to` are ends the
/// caller made: [`addrs_end`]'s or [`spans_end`]'s, either in either slot.
///
/// wire.md §Links (writes): an I-span end is stored as given, and nothing
/// of its document is read, so a link can name published words by where they
/// were minted, whatever arranges them. `ty` is in the address form and `id`
/// optional, as [`make_link`]'s are. The board refuses an I-span end that
/// starts at no content element `not_content_subspace`.
pub fn make_link_ends(home: &str, from: Value, to: Value, ty: &str, id: Option<&str>) -> Value {
    with_id(json!({"op": "make_link", "home": home, "from": from, "to": to, "ty": {"addrs": [ty]}}), id)
}

/// Builds [`make_link`]'s frame with the optional `replaces` member.
///
/// wire.md §Links (writes); PUB-5.15 (iv): `replaces` is the address of the
/// record whose state this link replaces — a re-share's the revocation it
/// follows — or `None`, the empty state, where the member is not sent and
/// the frame is [`make_link`]'s exactly. The one builder that spells the
/// member; a caller of [`make_link`] sends no `replaces`.
pub fn make_link_replacing(home: &str, from: &[&str], to: &[&str], ty: &str, replaces: Option<&str>, id: Option<&str>) -> Value {
    let mut frame = make_link(home, from, to, ty, id);
    if let Some(r) = replaces {
        frame["replaces"] = Value::String(r.to_string());
    }
    frame
}

/// Builds a `make_link` homed in `home` whose `from` is in the V-spec form.
///
/// wire.md §Links (writes): a V-spec slot is "resolved against current
/// arrangements; the recorded endset is the permanent I-spans". `from` is
/// each `(source, from, width)` as [`copy`] takes one, clipped to what its
/// source arranges at the commit, so the link's stored `from` is the
/// I-spans those positions hold, in order: the content itself, where
/// [`make_link`]'s address form would store the document's name and touch
/// none of its bytes. An empty list is an empty `from`. `to` and `ty` are
/// in the address form, as [`make_link`]'s are. The board refuses a `from`
/// that resolves past its slot budget `slot_too_large`.
pub fn make_link_spec(home: &str, from: &[(&str, u64, u64)], to: &[&str], ty: &str, id: Option<&str>) -> Value {
    let from: Vec<Value> = from.iter().map(|&(source, at, width)| v_spec(source, at, width)).collect();
    with_id(json!({"op": "make_link", "home": home, "from": from, "to": {"addrs": to}, "ty": {"addrs": [ty]}}), id)
}

/// Builds `{"op":"find_docs_containing",…}`: the documents that arrange any of
/// the `width` positions of `doc` from `from`.
///
/// wire.md §Content & provenance reads. The region reads the address named
/// and carries no `own`.
pub fn find_docs_containing(doc: &str, from: u64, width: u64) -> Value {
    json!({"op": "find_docs_containing", "regions": [region(doc, from, width)]})
}

/// Builds `{"op":"nullify","home":…,"target":…}`: the link `target`
/// retracted by a link homed in `home`.
///
/// wire.md §Links (writes). The link stays, and says from then on that it is
/// retracted. A published `home` asks for a signature, which this frame does
/// not carry; a private one of the caller's own asks for none.
pub fn nullify(home: &str, target: &str, id: Option<&str>) -> Value {
    with_id(json!({"op": "nullify", "home": home, "target": target}), id)
}

/// Builds the unit subtree span at `addr` as a four-set slot.
///
/// It is the spelling M7's `enc` stores for an address-form slot.
pub fn unit_span(addr: &str) -> Value {
    let depth = addr.split('.').count();
    let width = format!("{}1", "0.".repeat(depth - 1));
    json!([{"start": addr, "width": width}])
}

/// Builds `find_links_ftt` over `ty` and `to`.
///
/// Two slots are constrained, so it is no class scan and takes no permit
/// (wire.md §Link discovery reads). The board matches both slots by
/// overlap, so a hit is a link whose stored slots overlap the two asked — a
/// link typed by an ancestor of `ty`, or aimed at an address that only
/// contains `to`, among them — and a reader keeps a record by its stored
/// slots ([`LinkValue::typed_exactly`](super::LinkValue::typed_exactly),
/// [`LinkValue::to_exactly`](super::LinkValue::to_exactly)). It is no test
/// of a link's state: whether a link is retracted already is its own
/// `retracted_at`, read by `read_link`, never a hit of this search over the
/// retraction type.
pub fn find_links_ftt(ty: &str, to: &str) -> Value {
    json!({"op": "find_links_ftt", "q": {"home": "any", "from": "any", "to": unit_span(to), "ty": unit_span(ty)}})
}

/// Builds `window_ftt` over `ty` and `to`: [`find_links_ftt`]'s query, paged.
///
/// It is the mail search's shape and the thread search's (the mailbox
/// design §5, §6): the `q` is [`find_links_ftt`]'s exactly, answered as a
/// `page` of up to `n` links past `cur`. `cur` is the `next` of the page
/// before — `None`, spelled `"cur": null`, at the start — and the read is
/// drained by sending each page's `next` until one answers `exhausted`.
/// `n` is sent as given: the board reads `0` as `1`, and neither its codec
/// nor its window walk holds `n` to an upper bound. With `to` and `ty` both
/// constrained it is no class scan and takes no permit, whatever `cur` and
/// `n` say (wire.md §Link discovery reads: "Every other link read takes NO
/// permit: a four-set constraining a `from` or a `to`, with or without
/// `ty`"). The board matches both slots by overlap, so the page also names
/// links whose stored `to` or type only contains the one asked: the reader
/// keeps by the stored slots
/// ([`LinkValue::to_at_or_under`](super::LinkValue::to_at_or_under),
/// [`LinkValue::typed_at_or_under`](super::LinkValue::typed_at_or_under)).
pub fn window_ftt(ty: &str, to: &str, cur: Option<&str>, n: u64) -> Value {
    json!({"op": "window_ftt", "q": {"home": "any", "from": "any", "to": unit_span(to), "ty": unit_span(ty)}, "cur": cur, "n": n})
}

/// Builds [`window_ftt`] over `ty` and any of `to`.
pub fn window_ftt_any(ty: &str, to: &[String], cur: Option<&str>, n: u64) -> Value {
    let to: Vec<Value> = to.iter().flat_map(|to| unit_span(to).as_array().cloned().unwrap_or_default()).collect();
    json!({"op": "window_ftt", "q": {"home": "any", "from": "any", "to": to, "ty": unit_span(ty)}, "cur": cur, "n": n})
}

/// Builds `find_links_ftt` over `ty` and `from`.
///
/// It is the claim link's shape, and the supersession trail's resume read
/// (`from` the old enroll link).
pub fn find_links_ftt_from(ty: &str, from: &str) -> Value {
    json!({"op": "find_links_ftt", "q": {"home": "any", "from": unit_span(from), "to": "any", "ty": unit_span(ty)}})
}

/// Builds `find_links_ftt` over `ty` and `home`.
///
/// It reads every deposit of `ty` homed under `home`. A `home` naming one
/// document reads that document's links, the head invariant's enumeration
/// read (AUTH-5.59's head: "every account whose honored genesis stands in
/// the doc 1 of an account the enumeration already holds"), and takes no
/// permit. One naming an account walks every home under it, a class scan
/// the board admits under its class-scan permits (wire.md §Link discovery
/// reads); the merge journal's find walks an account's homes windowed
/// instead ([`window_four`]; the `merge::journal` module's doc).
pub fn find_links_ftt_home(ty: &str, home: &str) -> Value {
    json!({"op": "find_links_ftt", "q": {"home": unit_span(home), "from": "any", "to": "any", "ty": unit_span(ty)}})
}

/// Builds `{"op":"assert_sup","home":…,"old":…,"new":…}`.
///
/// It is the supersession trail (AUTH-5.59 step 2; wire.md §Links
/// (writes)), with its `attest` member where the caller composed one
/// (signed ops: publish-class into a published doc 1 from a signed
/// session).
pub fn assert_sup(home: &str, old: &str, new: &str, attest: Option<Value>, id: Option<&str>) -> Value {
    let mut frame = with_id(json!({"op": "assert_sup", "home": home, "old": old, "new": new}), id);
    if let Some(a) = attest {
        frame["attest"] = a;
    }
    frame
}

fn with_id(mut frame: Value, id: Option<&str>) -> Value {
    if let Some(id) = id {
        frame["id"] = Value::String(id.to_string());
    }
    frame
}
