//! The codec's marshal side: the operation channel's shapes and name tables.
//!
//! It holds every shape this crate renders on the operation channel —
//! M10's `Response`s, the canonical request encoding
//! `JsonCodec::marshal_request` writes, the daemon's own rejections
//! (`credential_refused_reply`, `registry_refused_reply`, the `key_set` row),
//! the `doc_metadata` list the daemon answers itself at a past position
//! (`doc_metadata_reply`) — and the two name tables (`op_name`, `code_name`)
//! both directions spell the wire through. Every object goes through [`obj`].

use serde_json::Value;
use skep_address::{Address, Nat, Span, SpanSet, Tumbler};
use skep_arrangement::{Base, Change, Marker, Placed, Ispan, ShotIspan, VPos, VSpec};
use skep_content::Val;
use skep_discovery::{FourSet, GoOn, LinkRow, LinkValueRow, SlotSpec, SupClaim, Window};
use skep_febe::{
    Deposit, Disposition, DocumentMetadata, EditionClaim, FaultSite, IItem, IValue, AskedIspan, IssuedGrant, IssuedState, LinkRead, MintTime, Op,
    OpKind, RejectCode, Rejection, Response, SlotArg, SuccessorSpec, TimeSource, UniversalGrant,
};
use skep_identity::{KeySet, SigAlgRow};
use skep_kernel::{Attestation, Seq};
use skep_links::{
    EndArg, Endset, Invalid, Link, LinkEntry, NamedAddress, OriginalEntry, PublishDeposits, PublishTarget, ReadPrice,
    View,
};
use skep_retrieval::{
    CompareGoOn, CompareRegion, CorrPair, Deletions, DeliveryItem, Flagged, Operand, OperandGoOn, RegionSpec,
    SpanFault, Spec,
};
use skep_util::json::{hex_string, obj};

use super::{append_bytes, to_bytes};

/// A rejection the *daemon* originates, in the wire's one rejection shape.
///
/// It is the `credential_refused` and `registry_refused` families, and the
/// `key_set` row's `not_an_account`, byte-shaped exactly as [`j_rejection`]
/// marshals M10's: `{"code","disposition","op","resp"}` plus the optional
/// `detail`. The daemon cannot construct M10's `Rejection` for codes M10
/// does not carry (the `RejectCode` delta lies upstream), so the wire shape
/// is built here — one shape on the wire either way.
///
/// One value rather than three adjacent `&str`s: `op` and `code` are the
/// same type and mean opposite things, so as arguments they would sit one
/// transposition away from a well-formed rejection naming the code as its
/// op — the same reason `skepd::HttpRequest` is one value rather than
/// seven. `disposition` is typed because [`disposition_name`] is the table
/// that spells it, and `code` takes [`code_name`]'s output wherever M10
/// carries the code.
struct DaemonRejection<'a> {
    /// The refused op's wire name.
    ///
    /// It is [`op_name`]'s output, or the daemon's own name for a row M10
    /// has no `OpKind` for.
    op: &'a str,
    /// [`code_name`]'s output, or a code M10 does not carry.
    ///
    /// Those codes are [`CREDENTIAL_REFUSED`] and [`REGISTRY_REFUSED`].
    code: &'a str,
    disposition: Disposition,
    detail: Option<String>,
}

fn daemon_rejected(r: DaemonRejection<'_>) -> Vec<u8> {
    let mut pairs = vec![
        ("resp", Value::String("rejected".into())),
        ("op", Value::String(r.op.into())),
        ("code", Value::String(r.code.into())),
        ("disposition", Value::String(disposition_name(r.disposition).into())),
    ];
    if let Some(d) = r.detail {
        pairs.push(("detail", Value::String(d)));
    }
    to_bytes(&obj(pairs))
}

/// One entry of a `doc_metadata` list the daemon answers itself.
///
/// It is the answer a past position's list takes where the daemon cannot
/// read the position for it (wire.md §Reading history): each document is
/// answered in its place, the list never refused whole for the position's
/// load.
#[derive(Debug)]
pub enum EntryReply<'a> {
    /// M10's refusal of the document, spelled as every refused entry is:
    /// the head-set check's `withheld`.
    Rejected(&'a Rejection),
    /// The daemon's own refusal of the entry, by its name under `code` and
    /// the members the single read's refusal carries beside its name —
    /// `history_busy`'s `detail`, `history_reclaimed`'s `floor` — and no
    /// `disposition`, which that refusal does not carry.
    Refused {
        /// The refusal's name.
        code: &'a str,
        /// The members beside it.
        members: Vec<(&'static str, Value)>,
    },
}

/// Marshals a `doc_metadata` list the daemon answers itself.
///
/// It is the list answer of a past position whose reconstruction the daemon
/// refused for its load — every permit in use, or the position reclaimed —
/// written as M10's list answer is (the marshal's `doc_metadata` arm):
/// `docs`, one entry a document asked in the request's order, `as_of` the
/// position asked, `resp` `doc_metadata`. A refused entry M10 judged is
/// spelled as every refused entry is; the daemon's own is its name under
/// `code` with its members. The daemon owes the order and the position;
/// this function checks neither.
pub fn doc_metadata_reply(as_of: Seq, entries: &[EntryReply<'_>]) -> Vec<u8> {
    let docs = entries
        .iter()
        .map(|entry| match entry {
            EntryReply::Rejected(rej) => j_entry_refusal(rej),
            EntryReply::Refused { code, members } => {
                let mut pairs = vec![("code", Value::String((*code).into()))];
                pairs.extend(members.iter().cloned());
                obj(pairs)
            }
        })
        .collect();
    to_bytes(&obj(vec![
        ("docs", Value::Array(docs)),
        ("as_of", j_seq(as_of)),
        ("resp", Value::String("doc_metadata".into())),
    ]))
}

/// Marshals the `key_set` answer (AUTH-6.18–6.20).
///
/// It is the daemon's own operation-channel shape, rendered here because
/// this is where that channel's shapes are rendered (the codec's module doc
/// draws the line, and the transport's own shapes sit on the other side of
/// it).
///
/// `set` is [`crate::auth::key_set_of`]'s answer over the world the
/// route holds, read off that world's own identity slice: `None` is the
/// not-an-account case and answers the existing code `not_an_account`; a
/// keyless account answers empty lists. Entries ride in the key set's own
/// fingerprint order.
///
/// `as_of` is a stamp *and* a bound: every entry is the account's set as of
/// that position, since the world the route holds carries its table
/// (AUTH-2.79) and the caller stamps the answer with that world's own
/// coordinate — the head snapshot's `seq` on `/op`, the requested position on
/// `/op-at` — which is what lets a client correlate the answer with
/// `/changes` and re-read it at `/op-at`. The caller owes stamping the
/// position of the world it handed [`crate::auth::key_set_of`]; this
/// function cannot check it.
pub fn key_set_reply(as_of: Seq, set: Option<&KeySet>) -> Vec<u8> {
    let Some(set) = set else {
        // M10's own code, so M10's own advice: the table is asked rather than
        // its row transcribed, since one code advised two ways on one wire is
        // a divergence nothing would fail on.
        return daemon_rejected(DaemonRejection {
            op: "key_set",
            code: code_name(RejectCode::NotAnAccount),
            disposition: RejectCode::NotAnAccount.disposition(),
            detail: None,
        });
    };
    let enrolled: Vec<Value> = set
        .enrolled()
        .map(|(fp, e)| {
            obj(vec![
                ("alg", Value::String(e.key.alg().into())),
                ("anchor", Value::Bool(e.anchor)),
                ("fingerprint", Value::String(fp.to_hex())),
                ("key", Value::String(e.key.to_hex())),
            ])
        })
        .collect();
    let retired: Vec<Value> = set
        .retired()
        .map(|(fp, anchor)| {
            obj(vec![("anchor", Value::Bool(anchor)), ("fingerprint", Value::String(fp.to_hex()))])
        })
        .collect();
    to_bytes(&obj(vec![
        ("as_of", Value::Number(as_of.0.into())),
        ("enrolled", Value::Array(enrolled)),
        ("resp", Value::String("key_set".into())),
        ("retired", Value::Array(retired)),
    ]))
}

/// Marshals one daemon-originated credential refusal (AUTH-3.53–3.54).
///
/// Its fields: `code: credential_refused` always; `detail` the machine token
/// the refusal names itself by; `disposition` the class it names for itself
/// — `permanent` for the family, the attestation codes' own and the media
/// door's `index_rebuilding`, `retry`, beside it; and `op` the refused op's
/// own wire name, lowered from its `OpKind` through [`op_name`]'s table so
/// no caller holds one to pass on.
///
/// Here rather than at the route, for [`key_set_reply`]'s reason: this is
/// the family's wire shape and this is where those shapes are rendered. The
/// `code` is the one field the spec fixes, so choosing it here leaves a
/// caller the three that vary and leaves `CREDENTIAL_REFUSED`,
/// `DaemonRejection` and `daemon_rejected` with no reader outside this
/// module.
///
/// The token rides as an owned `String` — a credential refusal's own
/// `token()` answer, moved rather than copied, or a media door refusal's
/// token, copied in by its caller — so this module renders the family's
/// vocabulary without depending on the types that enumerate it, the
/// arrangement [`key_set_reply`] has with the identity slice.
pub fn credential_refused_reply(
    op: OpKind,
    token: String,
    disposition: Disposition,
) -> Vec<u8> {
    daemon_rejected(DaemonRejection {
        op: op_name(op),
        code: CREDENTIAL_REFUSED,
        // `Permanent` for the whole family but the two attestation codes
        // (signed ops; the design record §7.3 (iii)) and the media door's
        // `index_rebuilding`, `Retry`: the refusal names its own class, so the
        // family's uniformity is the producers' and not this renderer's.
        disposition,
        detail: Some(token),
    })
}

/// Marshals one registry-sequence refusal (wire.md §Registry).
///
/// The sequence is the record grade for registry records (2b). The refusal
/// is the credential family's row under a code of its own,
/// `REGISTRY_REFUSED`, so a client tells the two families apart — `detail`
/// the refusal's one token, `disposition` its own class, `op` lowered
/// through [`op_name`]. Here for [`credential_refused_reply`]'s reason: the
/// family's wire shape is rendered where every operation-channel shape is,
/// through `daemon_rejected`.
pub fn registry_refused_reply(
    op: OpKind,
    token: String,
    disposition: Disposition,
) -> Vec<u8> {
    daemon_rejected(DaemonRejection {
        op: op_name(op),
        code: REGISTRY_REFUSED,
        disposition,
        detail: Some(token),
    })
}

/// Renders an attestation as the wire's `attest` member.
///
/// It is [`p_attest`](super::p_attest)'s inverse: the tag back to its token,
/// the blob to hex — the request's `attest` member, and (wire v7.11) the
/// change feed's, rendered from the marker slot the attest store mirrors, so
/// the two are one spelling.
pub(crate) fn j_attest(a: &Attestation) -> Value {
    let alg = SigAlgRow::of_tag(a.sig_alg())
        .map_or_else(|| format!("<unknown tag {}>", a.sig_alg()), |row| row.token.to_string());
    obj(vec![("alg", Value::String(alg)), ("sig", Value::String(hex_string(a.sig())))])
}

// ── marshal (Request → wire, the canonical inverse) ──────────────────────

/// Returns the optional `published` pair on a minting op.
///
/// It is emitted only when the flag is present (PUB-8.16 — absent is the
/// wire default, so a `None` marshals to no field and `parse ∘ marshal` is a
/// fixpoint). `Some` renders the bare boolean.
fn published_pair(published: &Option<bool>) -> Vec<(&'static str, Value)> {
    match published {
        Some(b) => vec![("published", Value::Bool(*b))],
        None => Vec::new(),
    }
}

/// Returns an op's wire name and member pairs, one arm per `Op` variant.
///
/// The name comes from the *same* [`op_name`] table the rejection marshal
/// uses, so the two directions cannot drift.
pub(super) fn req_pairs(op: &Op) -> (&'static str, Vec<(&'static str, Value)>) {
    match op {
        Op::CreateNewDocument { account, published } => {
            let mut pairs = vec![("account", j_addr(account))];
            pairs.extend(published_pair(published));
            (op_name(OpKind::CreateNewDocument), pairs)
        }
        Op::Delegate { new_prefix, new_id } => (
            op_name(OpKind::Delegate),
            vec![("new_prefix", j_tum(new_prefix)), ("new_id", j_u64(new_id.0))],
        ),
        Op::RegisterNode { addr } => (op_name(OpKind::RegisterNode), vec![("addr", j_tum(addr))]),
        Op::Fork { published } => (op_name(OpKind::Fork), published_pair(published)),
        // The well-known creation names its account and its slot, the slot
        // by its document number: no flag, the slot fixing the state.
        Op::CreateWellKnownDocument { account, slot } => (
            op_name(OpKind::CreateWellKnownDocument),
            vec![("account", j_addr(account)), ("slot", j_u64(u64::from(slot.number())))],
        ),
        Op::NextAccountPrefix { parent } => {
            (op_name(OpKind::NextAccountPrefix), vec![("parent", j_addr(parent))])
        }
        Op::PrincipalPrefix { id } => {
            (op_name(OpKind::PrincipalPrefix), vec![("principal", j_u64(id.0))])
        }
        Op::EffectiveOwner { addr } => {
            (op_name(OpKind::EffectiveOwner), vec![("addr", j_addr(addr))])
        }
        Op::DocMetadata { docs } => (op_name(OpKind::DocMetadata), vec![("docs", j_addrs(docs))]),
        // The five in-place edits marshal their typed state `as_of` as a
        // position, the form a response's `at` and `as_of` take (skep #442);
        // the member is required on the wire, so it always rides.
        Op::Insert { doc, at, values, deposit, as_of } => {
            let mut pairs = vec![
                ("doc", j_addr(doc)),
                ("at", j_vpos(at)),
                ("values", j_values(values)),
                ("as_of", j_seq(*as_of)),
            ];
            // Canonical: the declaration rides only when made, as the class
            // type it names (PUB-2.64) — absent *is* `Undeclared` on the wire,
            // so an undeclared insert marshals to no field and
            // `parse ∘ marshal` is a fixpoint.
            match deposit {
                Deposit::Declared(ty) => pairs.push(("deposit", j_addr(ty))),
                Deposit::Undeclared => {}
            }
            (op_name(OpKind::Insert), pairs)
        }
        Op::Delete { doc, p, width, as_of } => (
            op_name(OpKind::Delete),
            vec![
                ("doc", j_addr(doc)),
                ("p", j_vpos(p)),
                ("width", j_nat(width)),
                ("as_of", j_seq(*as_of)),
            ],
        ),
        Op::Copy { doc, at, specs, as_of } => (
            op_name(OpKind::Copy),
            vec![
                ("doc", j_addr(doc)),
                ("at", j_vpos(at)),
                ("specs", j_vspecs(specs)),
                ("as_of", j_seq(*as_of)),
            ],
        ),
        Op::Reinstate { doc, at, ispans, as_of } => (
            op_name(OpKind::Reinstate),
            vec![
                ("doc", j_addr(doc)),
                ("at", j_vpos(at)),
                ("ispans", j_shot_ispans(ispans)),
                ("as_of", j_seq(*as_of)),
            ],
        ),
        Op::Rearrange { doc, cuts, as_of } => (
            op_name(OpKind::Rearrange),
            vec![("doc", j_addr(doc)), ("cuts", j_vposes(cuts)), ("as_of", j_seq(*as_of))],
        ),
        // The edit under its two names: one frame, its changes in order.
        // Canonical: the head pair, the base pair, the merge and its
        // position ride only where present, so a frame without them
        // marshals to no member and `parse ∘ marshal` is a fixpoint; the
        // typed state always rides. Each change carries the member its own
        // content names — `values` or `ispans` — which is the one its frame's
        // name admits wherever the request came off this codec's parse.
        Op::SetArrangement { doc, arrangement: edit, as_of } | Op::Edit { doc, edit, as_of } => {
            let mut pairs = vec![
                ("doc", j_addr(doc)),
                ("changes", Value::Array(edit.changes.iter().map(j_change).collect())),
                ("as_of", j_seq(*as_of)),
            ];
            if let Some(head) = &edit.head {
                pairs.push(("head", j_extent_pair(head)));
            }
            if let Some(base) = &edit.base {
                pairs.push(("base", j_extent_pair(base)));
            }
            if let Some(merge) = &edit.merge {
                let mut members = vec![("sides", j_addrs(&merge.sides))];
                if let Some(at) = merge.at {
                    members.push(("at", j_seq(at)));
                }
                pairs.push(("merge", obj(members)));
            }
            (op_name(op.kind()), pairs)
        }
        Op::Version { d_src, published } => {
            let mut pairs = vec![("d_src", j_addr(d_src))];
            pairs.extend(published_pair(published));
            (op_name(OpKind::Version), pairs)
        }
        Op::Stage { from } => (op_name(OpKind::Stage), vec![("from", j_addr(from))]),
        // Canonical: `base`/`base_extent` and `draft` ride only when present,
        // so an absent one marshals to no field and `parse ∘ marshal` is a
        // fixpoint — and so do the kept places: `places` rides only where
        // one is present, the list `ispans`' length with `null` at an ispan with
        // none, the form the parse pads a shorter list to; `also_places`
        // only where some entry carries a place, those entries alone, in
        // `also`'s order, each list as `places` is — and so do the
        // deposits (the link-sets design §5.7): the target in its one form
        // (`doc`, or `account` with `mint: true`), `claim: true` where the
        // deposits claim, at either form, and `require_head: true` where the
        // request asks to land as the trunk's next member (an unset flag is
        // no field), and each of `links`, `retract`, `originals`, `read_with`
        // and `supersede` only where it holds an entry — and so does the
        // stretch list: `stretches` rides only where the shot names one, each
        // entry its three naturals as decimal strings, and the whole form
        // marshals to no member. The price read carries the same members
        // under its own name, so one arm writes both.
        Op::Publish { target, shot, places, also_places, deposits }
        | Op::PublishCost { target, shot, places, also_places, deposits } => {
            // Every field is named, with no `..`, so a field added to the
            // deposits fails to compile here until it is spelled.
            let PublishDeposits {
                claim,
                links,
                retract,
                read_with,
                supersede,
                originals,
                require_head,
                // The board's own read of the base, no member of the wire's.
                base_ispans: _,
            } = deposits;
            let mut pairs = match target {
                PublishTarget::Document(doc) => vec![("doc", j_addr(doc))],
                PublishTarget::Mint { account } => vec![("account", j_addr(account)), ("mint", Value::Bool(true))],
            };
            if *claim {
                pairs.push(("claim", Value::Bool(true)));
            }
            pairs.push(("ispans", j_shot_ispans(&shot.ispans)));
            if let Some(base) = &shot.base {
                pairs.push(("base", j_addr(&base.member)));
                pairs.push(("base_extent", j_nat(&base.extent)));
            }
            // The trunk's head required of the base rides only where set, as
            // `claim` does.
            if *require_head {
                pairs.push(("require_head", Value::Bool(true)));
            }
            if !shot.stretches.is_empty() {
                let stretches = shot.stretches.iter().map(|stretch| {
                    obj(vec![
                        ("start", j_nat(&stretch.start)),
                        ("width", j_nat(&stretch.width)),
                        ("count", j_nat(&Nat::from(stretch.count))),
                    ])
                });
                pairs.push(("stretches", Value::Array(stretches.collect())));
            }
            if let Some(draft) = &shot.draft {
                pairs.push(("draft", j_addr(draft)));
            }
            // The family's other drafts ride only where named: the empty
            // list is the one-draft shot and marshals to no member, so
            // `parse ∘ marshal` is a fixpoint.
            if !shot.also.is_empty() {
                pairs.push(("also", j_addrs(&shot.also)));
            }
            // The rendering draft's base kept rides only where set: an unset
            // flag is no field, as `claim`'s is.
            if shot.keep_base {
                pairs.push(("keep_base", Value::Bool(true)));
            }
            if places.iter().any(Option::is_some) {
                let places = places.iter().map(|p| p.as_ref().map_or(Value::Null, j_vpos));
                pairs.push(("places", Value::Array(places.collect())));
            }
            // Each `also` draft's own places, in `also`'s order, an entry
            // only where it carries a place.
            let also_places: Vec<Value> = shot
                .also
                .iter()
                .filter_map(|draft| also_places.iter().find(|entry| entry.draft == *draft && entry.carries_a_place()))
                .map(|entry| {
                    let places = entry.places.iter().map(|p| p.as_ref().map_or(Value::Null, j_vpos));
                    obj(vec![("draft", j_addr(&entry.draft)), ("places", Value::Array(places.collect()))])
                })
                .collect();
            if !also_places.is_empty() {
                pairs.push(("also_places", Value::Array(also_places)));
            }
            if !links.is_empty() {
                pairs.push(("links", Value::Array(links.iter().map(j_link_entry).collect())));
            }
            if !retract.is_empty() {
                pairs.push(("retract", j_addrs(retract)));
            }
            if !originals.is_empty() {
                pairs.push(("originals", Value::Array(originals.iter().map(j_original_entry).collect())));
            }
            if !read_with.is_empty() {
                pairs.push(("read_with", j_addrs(read_with)));
            }
            if !supersede.is_empty() {
                pairs.push(("supersede", j_addrs(supersede)));
            }
            (op_name(op.kind()), pairs)
        }
        Op::MakeLink { home, from, to, ty, replaces } => {
            let mut pairs = vec![
                ("home", j_addr(home)),
                ("from", j_slotarg(from)),
                ("to", j_slotarg(to)),
                ("ty", j_slotarg(ty)),
            ];
            // Canonical: the `replaces` member rides only when present —
            // absent *is* the empty state on the wire — so a member-less
            // `make_link` marshals to no field and `parse ∘ marshal` is a
            // fixpoint.
            if let Some(named) = replaces {
                pairs.push(("replaces", j_addr(named)));
            }
            (op_name(OpKind::MakeLink), pairs)
        }
        Op::Emit { home, ty, from, to } => (
            op_name(OpKind::Emit),
            vec![
                ("home", j_addr(home)),
                ("ty", j_endset(ty)),
                ("from", j_addr(from)),
                ("to", j_addrs(to)),
            ],
        ),
        Op::Nullify { home, target } => {
            (op_name(OpKind::Nullify), vec![("home", j_addr(home)), ("target", j_addr(target))])
        }
        Op::AssertSup { home, old, new } => (
            op_name(OpKind::AssertSup),
            vec![("home", j_addr(home)), ("old", j_addr(old)), ("new", j_addr(new))],
        ),
        Op::EditLink { original, successor, d_s, d_a } => (
            op_name(OpKind::EditLink),
            vec![
                ("original", j_addr(original)),
                ("successor", j_successor(successor)),
                ("d_s", j_addr(d_s)),
                ("d_a", j_addr(d_a)),
            ],
        ),
        Op::ReadLink { links } => (op_name(OpKind::ReadLink), vec![("links", j_addrs(links))]),
        Op::FollowLink { a, slot } => {
            (op_name(OpKind::FollowLink), vec![("a", j_addr(a)), ("slot", j_usize(*slot))])
        }
        // The canonical form carries `longest_value` only where the read names
        // one: the frame without it is every value's whole, byte for byte.
        Op::RetrieveV { specs, longest_value } => {
            (op_name(OpKind::RetrieveV), with_longest_value(("specs", j_specs(specs)), *longest_value))
        }
        Op::RetrieveI { spans, longest_value } => {
            (op_name(OpKind::RetrieveI), with_longest_value(("spans", j_asked_ispans(spans)), *longest_value))
        }
        Op::ContentFrontier { doc } => {
            (op_name(OpKind::ContentFrontier), vec![("doc", j_addr(doc))])
        }
        Op::RetrieveDocVSpan { doc } => {
            (op_name(OpKind::RetrieveDocVSpan), vec![("doc", j_addr(doc))])
        }
        Op::RetrieveDocVSpanSet { doc } => {
            (op_name(OpKind::RetrieveDocVSpanSet), vec![("doc", j_addr(doc))])
        }
        // The canonical form carries both lists always, the empty list where
        // the request named none, as `count_v_by_home`'s carries `except`.
        Op::LineNumbers { doc, positions, lines } => (
            op_name(OpKind::LineNumbers),
            vec![
                ("doc", j_addr(doc)),
                ("positions", j_vposes(positions)),
                ("lines", Value::Array(lines.iter().map(j_nat).collect())),
            ],
        ),
        Op::ShowOrigin { doc, span } => {
            (op_name(OpKind::ShowOrigin), vec![("doc", j_addr(doc)), ("span", j_span(span))])
        }
        Op::ShowDeletions { d_a, d_b } => {
            (op_name(OpKind::ShowDeletions), vec![("d_a", j_addr(d_a)), ("d_b", j_addr(d_b))])
        }
        // `cur` is written only where the frame carries one, as `image`'s
        // is: a first page keeps the canonical form it had without it.
        Op::Compare { rho1, rho2, cur } => {
            let mut pairs = vec![("rho1", j_compare_regions(rho1)), ("rho2", j_compare_regions(rho2))];
            if let Some(cur) = cur {
                pairs.push(("cur", j_compare_go_on(cur)));
            }
            (op_name(OpKind::Compare), pairs)
        }
        Op::FindDocsContaining { regions } => {
            (op_name(OpKind::FindDocsContaining), vec![("regions", j_regions(regions))])
        }
        // `own` is written only where set, so a frame that asks nothing of
        // it keeps the canonical form it had without the member; `cur`
        // likewise, a first page carrying none.
        Op::Image { d, region, own, cur } => {
            let mut pairs = vec![("d", j_addr(d)), ("region", j_spans(region))];
            if *own {
                pairs.push(("own", Value::Bool(true)));
            }
            if let Some(cur) = cur {
                pairs.push(("cur", j_go_on(cur)));
            }
            (op_name(OpKind::Image), pairs)
        }
        Op::FindLinksV { d, region } => {
            (op_name(OpKind::FindLinksV), vec![("d", j_addr(d)), ("region", j_spans(region))])
        }
        Op::FindLinksFtt { q } => (op_name(OpKind::FindLinksFtt), vec![("q", j_fourset(q))]),
        Op::CountV { d, region } => {
            (op_name(OpKind::CountV), vec![("d", j_addr(d)), ("region", j_spans(region))])
        }
        Op::CountFtt { q } => (op_name(OpKind::CountFtt), vec![("q", j_fourset(q))]),
        // The canonical form carries `values` only where it is set, as an
        // `image`'s carries `own`: the frame without it is the plain page's,
        // byte for byte.
        Op::WindowV { d, region, cur, n, values } => {
            let mut pairs = vec![("d", j_addr(d)), ("region", j_spans(region)), ("cur", j_cursor(cur)), ("n", j_usize(*n))];
            if *values {
                pairs.push(("values", Value::Bool(true)));
            }
            (op_name(OpKind::WindowV), pairs)
        }
        Op::WindowFtt { q, cur, n, values } => {
            let mut pairs = vec![("q", j_fourset(q)), ("cur", j_cursor(cur)), ("n", j_usize(*n))];
            if *values {
                pairs.push(("values", Value::Bool(true)));
            }
            (op_name(OpKind::WindowFtt), pairs)
        }
        // The canonical form carries `except` always, the empty list where
        // the request named none, as a window's carries `cur: null`.
        Op::CountVByHome { d, region, n, except } => (
            op_name(OpKind::CountVByHome),
            vec![
                ("d", j_addr(d)),
                ("region", j_spans(region)),
                ("n", j_usize(*n)),
                ("except", j_addrs(except)),
            ],
        ),
        // The retracted-links read: `window_v`'s four members, the canonical
        // form carrying `cur: null` where the request named none.
        Op::FindLinksVHistory { d, region, cur, n } => (
            op_name(OpKind::FindLinksVHistory),
            vec![
                ("d", j_addr(d)),
                ("region", j_spans(region)),
                ("cur", j_cursor(cur)),
                ("n", j_usize(*n)),
            ],
        ),
        Op::RetrieveEndsets { d, region } => {
            (op_name(OpKind::RetrieveEndsets), vec![("d", j_addr(d)), ("region", j_spans(region))])
        }
        // The pointwise pair's `region` rides always, as `image`'s does,
        // and `cur` only where the frame carries one.
        Op::Project { a, slot, d, region, cur } => {
            let mut pairs = vec![("a", j_addr(a)), ("slot", j_usize(*slot)), ("d", j_addr(d)), ("region", j_spans(region))];
            if let Some(cur) = cur {
                pairs.push(("cur", j_go_on(cur)));
            }
            (op_name(OpKind::Project), pairs)
        }
        Op::DiscoverableFrom { a, d, region, cur } => {
            let mut pairs = vec![("a", j_addr(a)), ("d", j_addr(d)), ("region", j_spans(region))];
            if let Some(cur) = cur {
                pairs.push(("cur", j_go_on(cur)));
            }
            (op_name(OpKind::DiscoverableFrom), pairs)
        }
        Op::DeleteOrphans { d, p, width } => (
            op_name(OpKind::DeleteOrphans),
            vec![("d", j_addr(d)), ("p", j_vpos(p)), ("width", j_nat(width))],
        ),
        Op::InClaims { y, view } => {
            (op_name(OpKind::InClaims), vec![("y", j_addr(y)), ("view", j_view(*view))])
        }
        Op::OutClaims { x, view } => {
            (op_name(OpKind::OutClaims), vec![("x", j_addr(x)), ("view", j_view(*view))])
        }
        Op::EditionClaims { target } => {
            (op_name(OpKind::EditionClaims), vec![("target", j_addr(target))])
        }
        // A page's `cur` is written at the start too, as a window's is; a frame
        // that names no page carries no `n`, as it was asked.
        Op::UniversalGrants { cur, n: Some(n) } => (op_name(OpKind::UniversalGrants), vec![("cur", j_cursor(cur)), ("n", j_usize(*n))]),
        Op::UniversalGrants { cur, n: None } => (op_name(OpKind::UniversalGrants), cur.iter().map(|cur| ("cur", j_addr(cur))).collect()),
        Op::IssuedGrants { account, cur, n } => (
            op_name(OpKind::IssuedGrants),
            vec![("account", j_addr(account)), ("cur", j_cursor(cur)), ("n", j_usize(*n))],
        ),
    }
}

// ── marshal (Response → wire) ────────────────────────────────────────────

/// Renders a response into its canonical bytes.
///
/// A delivery's items are written one at a time ([`listed_bytes`]); every
/// other answer is built as one tree and written.
pub(super) fn response_bytes(r: &Response) -> Vec<u8> {
    let (name, mut pairs): (&'static str, Vec<(&'static str, Value)>) = match r {
        // The tell rides only where an edit, under either of its names,
        // named a head the trunk moved past; absent on every other ack,
        // whose bytes are as they were.
        Response::Ack { at, head_moved } => {
            let mut pairs = vec![("at", j_seq(*at))];
            if let Some(head) = head_moved {
                pairs.push(("head_moved", j_addr(head)));
            }
            ("ack", pairs)
        }
        // `committed: false` rides only where the write found its work done
        // and committed nothing — a dedup hit, a mailbox standing — its `at`
        // then the base it was read at; absent on every ack that committed,
        // whose bytes are as they were.
        // The tell beside it, as on `ack`: an edit that minted and named a
        // head the trunk moved past.
        Response::AckAddr { addr, at, committed, head_moved } => {
            let mut pairs = vec![("addr", j_addr(addr)), ("at", j_seq(*at))];
            if !committed {
                pairs.push(("committed", Value::Bool(false)));
            }
            if let Some(head) = head_moved {
                pairs.push(("head_moved", j_addr(head)));
            }
            ("ack_addr", pairs)
        }
        Response::AckEdit { successor, claim, at } => (
            "ack_edit",
            vec![("successor", j_addr(successor)), ("claim", j_addr(claim)), ("at", j_seq(*at))],
        ),
        Response::Delivery { items, as_of } => {
            return listed_bytes("delivery", *as_of, |write| each_item(items.as_slice(), write));
        }
        // The read by identity (AUTH-6.38–6.40): one object per stretch of
        // the positions asked, `at` its first address, `width` its
        // positions and `value` what they hold as the delivery renders it —
        // or `null`, a payload option, where they hold nothing.
        Response::IDelivery { items, as_of } => {
            return listed_bytes("i_delivery", *as_of, |write| items.iter().map(j_iitem).for_each(write));
        }
        // The content-frontier read: `next`, the next unminted content
        // ordinal, a natural as every ordinal rides.
        Response::Frontier { next, as_of } => {
            ("frontier", vec![("next", j_nat(next)), ("as_of", j_seq(*as_of))])
        }
        Response::SpanSet { set, as_of } => {
            ("span_set", vec![("set", j_spanset(set)), ("as_of", j_seq(*as_of))])
        }
        // The line read (wire.md §Content & provenance reads): one item for
        // each listed position and each listed line, in request order — a
        // line and its flag; a starting position and its flag, or `null`, a
        // payload option, where the number names no line — and the count
        // with its flag. Each number rides as every natural does.
        Response::LineNumbers { numbers, as_of } => {
            let positions = numbers.positions.iter().map(|at| j_flagged("line", at, j_nat));
            let lines = numbers.lines.iter().map(|line| {
                line.as_ref().map_or(Value::Null, |start| j_flagged("start", start, j_vpos))
            });
            (
                "line_numbers",
                vec![
                    ("positions", Value::Array(positions.collect())),
                    ("lines", Value::Array(lines.collect())),
                    ("count", j_flagged("n", &numbers.count, j_nat)),
                    ("as_of", j_seq(*as_of)),
                ],
            )
        }
        Response::Addrs { addrs, as_of } => {
            ("addrs", vec![("addrs", j_addrs(addrs)), ("as_of", j_seq(*as_of))])
        }
        // The payload option: always present, null = absent/ineligible.
        Response::MaybeAddr { addr, as_of } => (
            "maybe_addr",
            vec![
                ("addr", addr.as_ref().map(j_addr).unwrap_or(Value::Null)),
                ("as_of", j_seq(*as_of)),
            ],
        ),
        // The owner-of-address answer (AUTH-6.37): ω *unprojected*. `prefix`
        // and `principal` are two wire keys over *one* optional value — M3's
        // own registry entry — so they are always present and null together,
        // exactly where no registered principal's prefix contains the address
        // asked (`doc_metadata`'s `birth`/`birth_extent` pairing, and for its
        // reason). Allocated iff `prefix` equals the address asked: that test
        // is the caller's, and nothing here pre-draws it.
        Response::EffectiveOwner { owner, as_of } => (
            "effective_owner",
            vec![
                ("prefix", owner.as_ref().map(|(p, _)| j_addr(p)).unwrap_or(Value::Null)),
                ("principal", owner.as_ref().map(|(_, id)| j_u64(id.0)).unwrap_or(Value::Null)),
                ("as_of", j_seq(*as_of)),
            ],
        ),
        Response::Count { n, as_of } => {
            ("count", vec![("n", j_usize(*n)), ("as_of", j_seq(*as_of))])
        }
        Response::Page { window, as_of } => {
            ("page", vec![("window", j_window(window)), ("as_of", j_seq(*as_of))])
        }
        // A page of links' values (wire.md §The response envelope,
        // `link_value_page`): a `resp` of its own, so a reader that takes
        // `page` for a window's answer never takes rows for addresses; the
        // rows under `links`, each `{a, at, link}` ([`j_link_value_rows`]),
        // and `next` and `exhausted` as a `page`'s window carries them,
        // beside the rows and never inside a `window` member.
        Response::LinkValuePage { links, next, exhausted, as_of } => (
            "link_value_page",
            vec![
                ("links", j_link_value_rows(links)),
                ("next", j_cursor(next)),
                ("exhausted", Value::Bool(*exhausted)),
                ("as_of", j_seq(*as_of)),
            ],
        ),
        // The count by home (wire.md §Link discovery reads): one row per
        // home counted, `{home, n}`, in the read's address order, and the
        // budget's terminal signal beside them.
        Response::Homes { homes, exhausted, as_of } => (
            "homes",
            vec![
                ("homes", j_home_counts(homes)),
                ("exhausted", Value::Bool(*exhausted)),
                ("as_of", j_seq(*as_of)),
            ],
        ),
        // The retracted-links read (wire.md §Link discovery reads): one row
        // per link, `{a, at, retracted_at}`, the two positions `null` where
        // unknown or, for `retracted_at`, where the link is active; `next`
        // and `exhausted` as a `page`'s window carries them.
        Response::Links { links, next, exhausted, as_of } => (
            "links",
            vec![
                ("links", j_link_rows(links)),
                ("next", j_cursor(next)),
                ("exhausted", Value::Bool(*exhausted)),
                ("as_of", j_seq(*as_of)),
            ],
        ),
        Response::Endsets { pairs: ps, as_of } => {
            ("endsets", vec![("pairs", j_endset_pairs(ps)), ("as_of", j_seq(*as_of))])
        }
        Response::Ispans { ispans, as_of } => {
            ("ispans", vec![("ispans", j_ispans(ispans)), ("as_of", j_seq(*as_of))])
        }
        // An image cut short at the ispan budget (wire.md §The response
        // envelope, `image_page`): a `resp` of its own over the member the
        // whole image carries, `ispans`, so a reader that takes the whole
        // image by its `resp` never takes a first page for it; `next` beside
        // them, the go-on a continuation sends back whole.
        Response::ImagePage { ispans, next, as_of } => (
            "image_page",
            vec![("ispans", j_ispans(ispans)), ("next", j_go_on(next)), ("as_of", j_seq(*as_of))],
        ),
        // A page of a projection: the page's footprint under the member the
        // whole projection carries, `set`, told from it by `resp` alone, and
        // the go-on beside it.
        Response::ProjectPage { set, next, as_of } => (
            "project_page",
            vec![("set", j_spanset(set)), ("next", j_go_on(next)), ("as_of", j_seq(*as_of))],
        ),
        Response::Bool { val, as_of } => {
            ("bool", vec![("val", Value::Bool(*val)), ("as_of", j_seq(*as_of))])
        }
        // A page of a discoverability read that found no touch: its go-on
        // alone, under its own `resp`, never a `bool` with a member beside
        // it — nothing is found yet, and `false` is a later page's to say.
        Response::DiscoverablePage { next, as_of } => {
            ("discoverable_from_page", vec![("next", j_go_on(next)), ("as_of", j_seq(*as_of))])
        }
        // The link list (wire.md §Links (raw reads)): one entry an address
        // asked, in the request's order, each the link a read of it alone
        // answers with the link's age and its state ([`j_link_read`]), and
        // one `as_of`.
        Response::LinkValue { links, as_of } => (
            "link_value",
            vec![
                ("links", Value::Array(links.iter().map(j_link_read).collect())),
                ("as_of", j_seq(*as_of)),
            ],
        ),
        Response::Follow { result, as_of } => {
            ("follow", vec![("result", j_follow_result(result)), ("as_of", j_seq(*as_of))])
        }
        Response::Deletions { rep, as_of } => {
            ("deletions", vec![("rep", j_deletions(rep)), ("as_of", j_seq(*as_of))])
        }
        Response::Compare { rep, as_of } => {
            ("compare", vec![("pairs", j_corrs(&rep.0)), ("as_of", j_seq(*as_of))])
        }
        // A page of a compare: the call's pairs under the member the whole
        // report carries, `pairs`, told from it by `resp` alone, and the
        // go-on beside it — one go-on an operand.
        Response::ComparePage { rep, next, as_of } => (
            "compare_page",
            vec![("pairs", j_corrs(&rep.0)), ("next", j_compare_go_on(next)), ("as_of", j_seq(*as_of))],
        ),
        Response::Orphans { report, as_of } => {
            ("orphans", vec![("orphaned", j_addrs(&report.orphaned)), ("as_of", j_seq(*as_of))])
        }
        Response::Claims { claims, as_of } => {
            ("claims", vec![("claims", j_claims(claims)), ("as_of", j_seq(*as_of))])
        }
        // The doc-metadata list (wire v7.6, PUB-8.12): one entry a document
        // asked, in the request's order — its metadata where it was read
        // ([`j_document_metadata`]), the refusal a read of it alone answers
        // where it was refused ([`j_entry_refusal`]) — and one `as_of`.
        Response::DocMetadata { docs, as_of } => (
            "doc_metadata",
            vec![
                ("docs", Value::Array(docs.iter().map(j_doc_entry).collect())),
                ("as_of", j_seq(*as_of)),
            ],
        ),
        // The audit-view edition-claim lookup (wire v7.6, PUB-8.46): one row
        // per admitted, unsuperseded claim, retracted or not.
        Response::EditionClaims { claims, as_of } => {
            ("edition_claims", vec![("claims", j_edition_claims(claims)), ("as_of", j_seq(*as_of))])
        }
        // The any-principal discovery read (PUB-8.47): one row per covered
        // content prefix with the issuers who granted it, in prefix order;
        // `rows` is always present and empty for the guest — an answer —
        // and `next` and `exhausted` as a `page`'s window carries them.
        Response::UniversalGrants { rows, next, exhausted, as_of } => (
            "universal_grants",
            vec![
                ("rows", j_universal_grants(rows)),
                ("next", j_cursor(next)),
                ("exhausted", Value::Bool(*exhausted)),
                ("as_of", j_seq(*as_of)),
            ],
        ),
        // What an account has shared (PUB-1289): a row a grant, in address
        // order, and `next` and `exhausted` as a `page`'s window carries them.
        Response::IssuedGrants { rows, next, exhausted, as_of } => (
            "issued_grants",
            vec![
                ("rows", Value::Array(rows.iter().map(j_issued_grant).collect())),
                ("next", j_cursor(next)),
                ("exhausted", Value::Bool(*exhausted)),
                ("as_of", j_seq(*as_of)),
            ],
        ),
        // The price of a publication (wire.md §The response envelope,
        // `publish_cost`): the price's seven figures, a member each, then
        // the five budgets — the three the reads, the entries' reads among
        // them and the staged bytes are held to ahead of the lock, and the
        // two the store holds the shot's re-insert to, its units and its
        // distinct positions — and the position read. This is the one
        // place the answer is built, off `ReadPrice` alone: a figure the
        // price gains is a member added here.
        Response::PublishCost { price, as_of } => {
            let ReadPrice { homes, entries, rewindow, fence, by_reference, staged_bytes, units } = *price;
            (
                "publish_cost",
                vec![
                    ("homes", j_usize(homes)),
                    ("entries", j_usize(entries)),
                    ("rewindow", j_usize(rewindow)),
                    ("fence", j_usize(fence)),
                    ("by_reference", j_usize(by_reference)),
                    ("staged_bytes", j_u64(staged_bytes)),
                    ("units", j_u64(units)),
                    ("read_budget", j_usize(ReadPrice::BUDGET)),
                    ("entry_budget", j_usize(ReadPrice::ENTRY_BUDGET)),
                    ("byte_budget", j_u64(ReadPrice::BYTE_BUDGET)),
                    ("unit_budget", j_u64(ReadPrice::UNIT_BUDGET)),
                    ("position_budget", j_u64(ReadPrice::POSITION_BUDGET)),
                    ("as_of", j_seq(*as_of)),
                ],
            )
        }
        Response::Rejected(rej) => return to_bytes(&j_rejection(rej)),
    };
    pairs.push(("resp", Value::String(name.into())));
    to_bytes(&obj(pairs))
}

/// Writes a list answer's bytes, `{"as_of":…,"items":[…],"resp":…}`, each item
/// as `each` hands it over.
///
/// The three members are the whole of both deliveries, and they stand in
/// their keys' order, as [`obj`] would sort them.
fn listed_bytes(resp: &'static str, as_of: Seq, each: impl FnOnce(&mut dyn FnMut(Value))) -> Vec<u8> {
    let mut out = br#"{"as_of":"#.to_vec();
    append_bytes(&mut out, &j_seq(as_of));
    out.extend_from_slice(br#","items":["#);
    let mut separator: &[u8] = b"";
    each(&mut |item| {
        out.extend_from_slice(std::mem::replace(&mut separator, b","));
        append_bytes(&mut out, &item);
    });
    out.extend_from_slice(br#"],"resp":"#);
    append_bytes(&mut out, &Value::String(resp.into()));
    out.push(b'}');
    out
}

fn j_rejection(rej: &Rejection) -> Value {
    obj(j_rejection_pairs(rej))
}

/// The members of a `rejected` answer, for one that carries more beside them.
pub(super) fn j_rejection_pairs(rej: &Rejection) -> Vec<(&'static str, Value)> {
    let mut pairs = vec![
        ("resp", Value::String("rejected".into())),
        ("op", Value::String(op_name(rej.op).into())),
    ];
    pairs.extend(refusal_pairs(rej));
    pairs
}

/// Renders a refused entry of a list answer (wire.md §The response
/// envelope, `doc_metadata`).
///
/// It is the `rejected` document a read of that entry alone answers, less
/// `resp` and `op`, which the list answer and its request say: the code and
/// its disposition, and the site and the detail where the refusal carries
/// them — one spelling with [`j_rejection`]'s, so an entry refused in its
/// place tells a reader nothing the single read would not.
fn j_entry_refusal(rej: &Rejection) -> Value {
    obj(refusal_pairs(rej))
}

/// The members a refusal carries beside `resp` and `op`: `code`,
/// `disposition`, and the diagnostic options `site` and `detail`, each
/// omitted where absent (payload options are null, diagnostic ones absent).
fn refusal_pairs(rej: &Rejection) -> Vec<(&'static str, Value)> {
    let mut pairs = vec![
        ("code", Value::String(code_name(rej.code).into())),
        ("disposition", Value::String(disposition_name(rej.disposition).into())),
    ];
    if let Some(site) = &rej.site {
        pairs.push(("site", j_site(site)));
    }
    if let Some(d) = &rej.detail {
        pairs.push(("detail", Value::String(d.clone())));
    }
    pairs
}

/// Renders one entry of a `doc_metadata` list: the document's metadata
/// ([`j_document_metadata`]) where it was read, else its refusal in its
/// place ([`j_entry_refusal`]).
fn j_doc_entry(entry: &Result<DocumentMetadata, Rejection>) -> Value {
    match entry {
        Ok(meta) => j_document_metadata(meta),
        Err(rej) => j_entry_refusal(rej),
    }
}

/// Renders one document's metadata, an entry of the `doc_metadata` list
/// (wire v7.6, PUB-8.12).
///
/// It is the trunk document, its publication bit, its owner account, its
/// birth version with that version's base extent, and — the signed-ops
/// design record's D25 — the shot terms of the address named. `owner` is a
/// payload option — null stands only so the shape never invents an
/// account; a registered document always carries one. `birth` and
/// `birth_extent` are two wire keys over *one* optional value, so they are
/// null together while the document has no member yet and carried together
/// once it has. `head` is the trunk's newest version member, a payload
/// option: null while the chain has no member, and the same member
/// whichever address of the document was named. `placed`, `base_extent` and `shot_base` are three wire keys
/// over the terms: all null where the address named carries none (a trunk,
/// a version-minted birth, a member minted without terms); `placed`
/// carried and the other two null for a member the birth shape minted — the
/// nulls *are* the birth bit there; all carried otherwise, `shot_base` the
/// base the shot's request named as the board recorded it (skep #1111).
/// `stretches` and `chain_depth` are two more keys over the same terms:
/// `stretches` the shot's stretch list in the member's terms, each entry
/// `{start, width, placed}` as decimal strings — null where the address
/// carries no terms and where its shot carried no list, the null beside a
/// carried `placed` being the whole form's mark — and `chain_depth` how
/// many shots that carried a list stand between the member and the nearest
/// base none minted, a number, 0 for a member of a shot with no list, null
/// where the address carries no terms. `source` (the fork-source design
/// record) is a payload option over the fork source of the address named:
/// the member or bare document a `version` snapshotted or a `stage` copied
/// into it, null where neither minted it, and `source_copied` beside it the
/// count of it the copy took, a decimal string, null exactly where `source`
/// is. `base` and `base_copied` (the staging act, B3-S10) are two payload
/// options over the draft base of the address named: the member or bare
/// document the draft's next publication lands after, moved by each
/// publication of the draft itself — never by a shot keeping it
/// (`keep_base`) — and each landing that names a base, and the extent the
/// copy took of it — both null where the board records no base, every
/// address that is no staged draft among them. `merge` (the landing lane)
/// is a payload option over the marker beside them: the sides, the head,
/// the head's extent as read and the position the marker was put on the
/// document, null where the draft carries no merge. `own_count` is the
/// content count of the address named's own arrangement, a decimal string,
/// never null and never floated: for a bare published document whose chain
/// has a member, the count of the arrangement it held before its first
/// version. `arranged_at` is the position the arrangement a reader of the
/// address named reads last changed at, a number as `at` is, null where the
/// board keeps no entry — the one member that floats: for a bare published
/// document whose chain has a member, its trunk head's. `at`, `time` and
/// `time_from` are the age of the address named, as a `link_value` entry
/// carries a link's: the mint position off the world's map, null for an
/// address a build before it minted; the time and its source null together
/// where no testimony holds a reading.
fn j_document_metadata(m: &DocumentMetadata) -> Value {
    let DocumentMetadata {
        doc,
        published,
        owner,
        birth,
        head,
        terms,
        source,
        source_copied,
        base,
        base_copied,
        merge,
        own_count,
        arranged_at,
        at,
        time,
    } = m;
    obj(vec![
        ("doc", j_addr(doc)),
        ("published", Value::Bool(*published)),
        ("owner", owner.as_ref().map(j_addr).unwrap_or(Value::Null)),
        ("birth", birth.as_ref().map(|b| j_addr(&b.addr)).unwrap_or(Value::Null)),
        ("birth_extent", birth.as_ref().map(|b| j_nat(&b.extent)).unwrap_or(Value::Null)),
        ("head", head.as_ref().map(j_addr).unwrap_or(Value::Null)),
        ("placed", terms.as_ref().map(|t| j_nat(&t.placed)).unwrap_or(Value::Null)),
        (
            "base_extent",
            terms.as_ref().and_then(|t| t.base_extent.as_ref()).map(j_nat).unwrap_or(Value::Null),
        ),
        ("shot_base", terms.as_ref().and_then(|t| t.base.as_ref()).map(j_addr).unwrap_or(Value::Null)),
        (
            "stretches",
            terms
                .as_ref()
                .filter(|t| !t.stretches.is_empty())
                .map(|t| {
                    Value::Array(
                        t.stretches
                            .iter()
                            .map(|stretch| {
                                obj(vec![
                                    ("start", j_nat(&stretch.start)),
                                    ("width", j_nat(&stretch.width)),
                                    ("placed", j_nat(&stretch.placed)),
                                ])
                            })
                            .collect(),
                    )
                })
                .unwrap_or(Value::Null),
        ),
        ("chain_depth", terms.as_ref().map(|t| Value::from(t.chain_depth)).unwrap_or(Value::Null)),
        ("source", source.as_ref().map(j_addr).unwrap_or(Value::Null)),
        ("source_copied", source_copied.as_ref().map(j_nat).unwrap_or(Value::Null)),
        ("base", base.as_ref().map(j_addr).unwrap_or(Value::Null)),
        ("base_copied", base_copied.as_ref().map(j_nat).unwrap_or(Value::Null)),
        ("merge", merge.as_ref().map(j_marker).unwrap_or(Value::Null)),
        ("own_count", j_nat(own_count)),
        ("arranged_at", arranged_at.map(j_seq).unwrap_or(Value::Null)),
        ("at", at.map(j_seq).unwrap_or(Value::Null)),
        ("time", time.map(j_mint_time).unwrap_or(Value::Null)),
        ("time_from", time.map(j_time_from).unwrap_or(Value::Null)),
    ])
}

/// Renders one entry of a `link_value` list: the link a read of the one
/// address answers, the link's age and its state (wire.md §Links (raw
/// reads)).
///
/// `link` is the payload option, null = ⊥ (no link at that address, or one
/// homed where the reader may not read). Beside it `at`, the position of
/// the commit that minted the link, and `time` with `time_from` — three
/// wire keys over two optional values, `time` and `time_from` null together
/// where no testimony holds a reading, all three null where the position is
/// unknown or the link reads as absent. And `retracted_at`, a fifth key
/// always present: the position of the link's earliest retraction, null for
/// an active link and null wherever `link` is.
fn j_link_read(read: &LinkRead) -> Value {
    obj(vec![
        ("link", read.link.as_ref().map(j_link).unwrap_or(Value::Null)),
        ("at", read.at.map(j_seq).unwrap_or(Value::Null)),
        ("time", read.time.map(j_mint_time).unwrap_or(Value::Null)),
        ("time_from", read.time.map(j_time_from).unwrap_or(Value::Null)),
        ("retracted_at", read.retracted_at.map(j_seq).unwrap_or(Value::Null)),
    ])
}

fn j_site(s: &FaultSite) -> Value {
    let mut pairs: Vec<(&'static str, Value)> = Vec::new();
    if let Some(o) = s.operand {
        let name = match o {
            Operand::First => "first",
            Operand::Second => "second",
        };
        pairs.push(("operand", Value::String(name.into())));
    }
    if let Some(r) = s.region {
        pairs.push(("region", j_usize(r)));
    }
    if let Some(sl) = s.slot {
        pairs.push(("slot", j_usize(sl)));
    }
    if let Some(i) = s.index {
        pairs.push(("index", j_usize(i)));
    }
    if let Some(f) = s.fault {
        pairs.push(("fault", Value::String(fault_name(f).into())));
    }
    if let Some(a) = &s.addr {
        pairs.push(("addr", j_addr(a)));
    }
    // The stale-edit refusal's two positions (skep #442), as positions: the
    // typed state echoed and the document's current one.
    if let Some(typed) = s.as_of {
        pairs.push(("as_of", j_seq(typed)));
    }
    if let Some(current) = s.current {
        pairs.push(("current", j_seq(current)));
    }
    // A refused delivery's two numbers: the budget it met, and how many of
    // the positions asked that budget lets by.
    if let Some(budget) = s.budget {
        pairs.push(("budget", j_u64(budget)));
    }
    if let Some(fits) = s.fits {
        pairs.push(("fits", j_u64(fits)));
    }
    obj(pairs)
}

/// Returns a content read's members, `asked` and the longest value it wants
/// where it names one.
fn with_longest_value(asked: (&'static str, Value), longest_value: Option<u64>) -> Vec<(&'static str, Value)> {
    std::iter::once(asked).chain(longest_value.map(|bytes| ("longest_value", j_u64(bytes)))).collect()
}

// ── leaf marshalers ──

pub(super) fn j_seq(s: Seq) -> Value {
    j_u64(s.0)
}

fn j_u64(n: u64) -> Value {
    Value::Number(n.into())
}

/// Renders an age read's `time`: the testimony's unix milliseconds.
fn j_mint_time(t: MintTime) -> Value {
    j_u64(t.millis)
}

/// Renders an age read's `time_from`: which testimony the time is.
///
/// `"feed"` is the change feed's own line for the position, exact to the
/// minute; `"anchor"` the newest hourly `skep-time` record at or below it
/// (wire.md §Links (raw reads)). The two spellings are the wire's, pinned by
/// the wire doc's examples.
fn j_time_from(t: MintTime) -> Value {
    Value::String(
        match t.source {
            TimeSource::Feed => "feed",
            TimeSource::Anchor => "anchor",
        }
        .to_string(),
    )
}

pub(super) fn j_usize(n: usize) -> Value {
    j_u64(n as u64)
}

pub(super) fn j_nat(n: &Nat) -> Value {
    Value::String(n.to_string())
}

/// Renders a tumbler in its wire form.
///
/// The form is dotted-decimal, zeros explicit, components canonical decimal
/// — M1's own `Display`, so the wire form and a tumbler's canonical text are
/// *one* rendering rather than two that must be kept equal. (The conformance
/// goldens read the same encoding.)
fn j_tum(t: &Tumbler) -> Value {
    Value::String(t.to_string())
}

pub(super) fn j_addr(a: &Address) -> Value {
    j_tum(a.tumbler())
}

fn j_addrs(addrs: &[Address]) -> Value {
    Value::Array(addrs.iter().map(j_addr).collect())
}

fn j_span(s: &Span) -> Value {
    obj(vec![("start", j_tum(s.start())), ("width", j_tum(s.width()))])
}

fn j_spans(spans: &[Span]) -> Value {
    Value::Array(spans.iter().map(j_span).collect())
}

fn j_spanset(s: &SpanSet) -> Value {
    Value::Array(s.iter().map(j_span).collect())
}

pub(super) fn j_endset(e: &Endset) -> Value {
    Value::Array(e.spans().map(j_span).collect())
}

fn j_vpos(u: &VPos) -> Value {
    obj(vec![("subspace", j_nat(&u.subspace)), ("ordinal", j_nat(&u.ordinal))])
}

fn j_vposes(us: &[VPos]) -> Value {
    Value::Array(us.iter().map(j_vpos).collect())
}

fn j_vspec(v: &VSpec) -> Value {
    obj(vec![("source", j_addr(&v.source)), ("span", j_span(&v.span))])
}

fn j_vspecs(vs: &[VSpec]) -> Value {
    Value::Array(vs.iter().map(j_vspec).collect())
}

/// Renders a shot ispan: the origin, the ispan's start and its width.
///
/// It is [`p_shot_ispan`](super::p_shot_ispan)'s inverse.
fn j_shot_ispan(r: &ShotIspan) -> Value {
    obj(vec![
        ("origin", j_addr(&r.origin)),
        ("i_start", j_addr(r.ispan.i_start())),
        ("width", j_nat(r.ispan.width())),
    ])
}

/// Renders one change of an edit's frame: `at`, `width`, and `values` or
/// `ispans` by what it places (wire.md §Arrangement, `edit`).
fn j_change(change: &Change) -> Value {
    let placed = match &change.placed {
        Placed::Values(values) => ("values", j_values(values)),
        Placed::Ispans(ispans) => ("ispans", j_shot_ispans(ispans)),
    };
    obj(vec![("at", j_vpos(&change.at)), ("width", j_nat(&change.width)), placed])
}

/// Renders a member with the extent read of it: an edit's `head` and `base`
/// pairs, under either of its names, `{"at": <address>, "extent": <nat>}`.
fn j_extent_pair(b: &Base) -> Value {
    obj(vec![("at", j_addr(&b.member)), ("extent", j_nat(&b.extent))])
}

/// Renders a draft's merge marker as `doc_metadata` serves it: the sides,
/// the head, the head's extent as read and the position the marker was put
/// on the document.
fn j_marker(m: &Marker) -> Value {
    obj(vec![
        ("sides", j_addrs(&m.sides)),
        ("head", j_addr(&m.head)),
        ("head_copied", j_nat(&m.head_copied)),
        ("at", j_seq(m.at)),
    ])
}

fn j_shot_ispans(rs: &[ShotIspan]) -> Value {
    Value::Array(rs.iter().map(j_shot_ispan).collect())
}

/// Renders a slot argument, [`p_slotarg`](super::p_slotarg)'s inverse.
///
/// The Resolve form is the bare v-spec array (byte-identical to v4), the
/// Addrs form and the Spans form each their tagged object.
fn j_slotarg(s: &SlotArg) -> Value {
    match s {
        SlotArg::Resolve(v) => j_vspecs(v),
        SlotArg::Addrs(a) => obj(vec![("addrs", j_addrs(a))]),
        SlotArg::Spans(spans) => obj(vec![("spans", j_ispan_slot(spans))]),
    }
}

/// Renders one `links` entry of a `publish` (the link-sets design §5.7) —
/// [`p_link_entry`](super::p_link_entry)'s inverse: `home`, `ty`, `from`,
/// `to`, and `old` only where the entry names one.
fn j_link_entry(entry: &LinkEntry) -> Value {
    let mut pairs = vec![
        ("home", j_named(&entry.home)),
        ("ty", j_end(&entry.ty)),
        ("from", j_end(&entry.from)),
        ("to", j_end(&entry.to)),
    ];
    if let Some(old) = &entry.old {
        pairs.push(("old", j_addr(old)));
    }
    obj(pairs)
}

/// Renders one entry of a `publish`'s `originals` rider (the link-sets
/// design §5.7 (vi′)) — [`p_original_entry`](super::p_original_entry)'s
/// inverse: `old`, and `rest` only where the entry names one.
fn j_original_entry(entry: &OriginalEntry) -> Value {
    let mut pairs = vec![("old", j_addr(&entry.old))];
    if !entry.rest.is_empty() {
        pairs.push(("rest", j_ispan_slot(&entry.rest)));
    }
    obj(pairs)
}

/// Renders an address or a tag standing for one the commit mints —
/// [`p_named`](super::p_named)'s inverse: the string `member`, the string
/// `edition`, or the address.
fn j_named(named: &NamedAddress) -> Value {
    match named {
        NamedAddress::Member => Value::String("member".into()),
        NamedAddress::Edition => Value::String("edition".into()),
        NamedAddress::Address(a) => j_addr(a),
    }
}

/// Renders one end of a `links` entry — [`p_end`](super::p_end)'s inverse:
/// the address form, the I-span form, or the member-position form, each its
/// tagged object; a member span's `ordinal` and `width` as decimal strings,
/// as `reinstate`'s `at` spells its naturals.
fn j_end(end: &EndArg) -> Value {
    match end {
        EndArg::Addrs(named) => obj(vec![("addrs", Value::Array(named.iter().map(j_named).collect()))]),
        EndArg::Spans(spans) => obj(vec![("spans", j_ispan_slot(spans))]),
        EndArg::Member(spans) => obj(vec![(
            "member",
            Value::Array(
                spans
                    .iter()
                    .map(|s| {
                        obj(vec![
                            ("ordinal", Value::String(s.ordinal.to_string())),
                            ("width", Value::String(s.width.to_string())),
                        ])
                    })
                    .collect(),
            ),
        )]),
    }
}

/// Renders an I-span slot's spans as the I-spans they were sent as —
/// [`p_ispan_slot`](super::p_ispan_slot)'s inverse: each span's start as an
/// address and its width's last component as the count, `retrieve_i`'s
/// I-span shape.
///
/// Exact for every span the parse admits (a start of any shape, a width
/// `0…0.n` at the start's length): what a caller rebuilt some other way
/// renders by the same two fields.
fn j_ispan_slot(spans: &[Span]) -> Value {
    Value::Array(
        spans
            .iter()
            .map(|s| {
                // The width's last component (`Tumbler::get` is 1-based).
                let width = s.width();
                let count = width.get(width.len()).expect("a tumbler is nonempty");
                obj(vec![("start", j_tum(s.start())), ("width", j_nat(count))])
            })
            .collect(),
    )
}

fn j_spec(s: &Spec) -> Value {
    obj(vec![("doc", j_addr(&s.doc)), ("span", j_span(&s.span))])
}

fn j_specs(ss: &[Spec]) -> Value {
    Value::Array(ss.iter().map(j_spec).collect())
}

/// Renders an I-span: the span's start address and its width.
///
/// It is [`p_asked_ispan`](super::p_asked_ispan)'s inverse.
fn j_asked_ispan(s: &AskedIspan) -> Value {
    obj(vec![("start", j_addr(&s.start)), ("width", j_nat(&s.width))])
}

fn j_asked_ispans(ss: &[AskedIspan]) -> Value {
    Value::Array(ss.iter().map(j_asked_ispan).collect())
}

fn j_region(r: &RegionSpec) -> Value {
    obj(vec![("doc", j_addr(&r.doc)), ("spans", j_spans(&r.spans))])
}

fn j_regions(rs: &[RegionSpec]) -> Value {
    Value::Array(rs.iter().map(j_region).collect())
}

/// Renders one region of a `compare` operand: [`j_region`]'s two members,
/// and `own: true` where the region is read as named — never `false`, so an
/// unflagged region renders exactly as a plain one.
///
/// It is [`p_compare_region`](super::p_compare_region)'s inverse.
fn j_compare_region(r: &CompareRegion) -> Value {
    let mut pairs = vec![("doc", j_addr(&r.region.doc)), ("spans", j_spans(&r.region.spans))];
    if r.own {
        pairs.push(("own", Value::Bool(true)));
    }
    obj(pairs)
}

fn j_compare_regions(rs: &[CompareRegion]) -> Value {
    Value::Array(rs.iter().map(j_compare_region).collect())
}

/// The canonical rendering of a position-value sequence into wire items.
///
/// The items are a request's `values` array or a delivery's `items` array,
/// and this is the one place the rendering's rule lives: consecutive
/// single-byte values accumulate into a run rendered as *one* item (UTF-8
/// judged on the whole run, else `{"hex"}`); a composite value flushes the
/// run and renders as its own atom item, never coalesced with a neighbor; a
/// delivery's byte-run item, M6's `Bytes` — a maximal run of single-byte
/// positions read out of one stored stretch — feeds the pending run byte by
/// byte, so the wire item is the same whether the store held the ispan as one
/// entry or as one value per byte. Maximal ispans are what make the rendering
/// injective — two distinct position-value sequences never render alike —
/// and what re-canonicalize the parse-side normalizations (element
/// boundaries between adjacent per-byte forms, one-byte atoms), so
/// `parse(marshal_request(r))` reproduces `r`.
///
/// `utf8` is the only thing the two renderings differ by: a request
/// `values` element is the bare string, a delivery item is
/// `{"content": …}`. Each item is handed to `out` as it is rendered: a
/// request's into its array, a delivery's into the answer's bytes, so no
/// more than one stands rendered at a time.
struct ValueItems<F: FnMut(Value)> {
    out: F,
    byte_run: Vec<u8>,
    utf8: fn(String) -> Value,
}

impl<F: FnMut(Value)> ValueItems<F> {
    fn new(utf8: fn(String) -> Value, out: F) -> ValueItems<F> {
        ValueItems { out, byte_run: Vec::new(), utf8 }
    }

    /// Adds one position's value to the items.
    ///
    /// A single-byte value joins the pending run, a composite one breaks it
    /// and becomes its own atom item.
    fn value(&mut self, v: &Val) {
        if let [b] = v.as_bytes() {
            self.byte_run.push(*b);
        } else {
            self.flush();
            (self.out)(j_atom(v));
        }
    }

    /// Adds a run of single-byte positions, one delivery item.
    ///
    /// Every byte joins the pending ispan — the ispan a one-byte value joins — so
    /// the item rendered is the one a per-value delivery renders, and a run
    /// that meets a one-byte value at its edge coalesces with it.
    fn bytes(&mut self, run: &[u8]) {
        self.byte_run.extend_from_slice(run);
    }

    /// Adds a rendered item that is not a content value.
    ///
    /// It is a delivery `{"ref"}`, `{"withheld"}` or `{"long_value"}`, and it
    /// breaks the ispan, since an ispan is consecutive by definition.
    fn item(&mut self, v: Value) {
        self.flush();
        (self.out)(v);
    }

    /// Emits the pending ispan, if any.
    ///
    /// The item is `utf8`'s form when the whole run decodes, else `{"hex"}`
    /// over its raw bytes.
    fn flush(&mut self) {
        if self.byte_run.is_empty() {
            return;
        }
        let item = match String::from_utf8(std::mem::take(&mut self.byte_run)) {
            Ok(s) => (self.utf8)(s),
            Err(e) => obj(vec![("hex", Value::String(hex_string(e.as_bytes())))]),
        };
        (self.out)(item);
    }

    /// Emits the last ispan, if one is pending.
    fn finish(mut self) {
        self.flush();
    }
}

/// Renders the canonical `values` encoding.
///
/// It is [`p_values`](super::p_values)'s inverse, under [`ValueItems`]' rule
/// with the bare-string ispan form.
fn j_values(vs: &[Val]) -> Value {
    let mut items = Vec::new();
    let mut out = ValueItems::new(Value::String, |item| items.push(item));
    for v in vs {
        out.value(v);
    }
    out.finish();
    Value::Array(items)
}

/// Renders one composite value as its atom item, in the shorter of its two
/// forms.
///
/// The item is `{"atom"}` where the value's bytes are UTF-8 and the JSON
/// string that spells them is no longer than their hex, else `{"atom_hex"}`
/// (DAEMON-1246) — exactly one value per item, never coalesced with its
/// neighbors. So a value is spelled in at most two characters a byte, and no
/// value comes back at greater length than it was sent: a frame spells a byte
/// in two characters as hex, and as text in no fewer than this. The count is
/// made before either form is, so a value whose text would be long is never
/// spelled as text to find that out.
fn j_atom(v: &Val) -> Value {
    let bytes = v.as_bytes();
    match std::str::from_utf8(bytes) {
        Ok(text) if escapes(bytes) <= bytes.len() => obj(vec![("atom", Value::String(text.to_owned()))]),
        _ => obj(vec![("atom_hex", Value::String(hex_string(bytes)))]),
    }
}

/// Returns how many characters a JSON string of `bytes` takes past one a byte.
///
/// The string uses JSON's shortest escapes (DAEMON-1247), which are the ones
/// serde_json writes: two characters for the quotation mark, the backslash
/// and each of the five controls that have a letter, six for any other byte
/// below 20 (hex), and one for every other byte.
fn escapes(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .map(|byte| match byte {
            b'"' | b'\\' | 0x08 | b'\t' | b'\n' | 0x0c | b'\r' => 1,
            0x00..=0x1f => 5,
            _ => 0,
        })
        .sum()
}

fn j_view(v: View) -> Value {
    Value::String(
        match v {
            View::Audit => "audit",
            View::Active => "active",
            View::Default => "default",
        }
        .into(),
    )
}

fn j_slotspec(s: &SlotSpec) -> Value {
    match s {
        SlotSpec::Any => Value::String("any".into()),
        SlotSpec::Empty => Value::String("empty".into()),
        SlotSpec::Spans(e) => j_endset(e),
    }
}

fn j_fourset(q: &FourSet) -> Value {
    obj(vec![
        ("home", j_slotspec(&q.home)),
        ("from", j_slotspec(&q.from)),
        ("to", j_slotspec(&q.to)),
        ("ty", j_slotspec(&q.ty)),
    ])
}

/// Renders a go-on: where a paged read goes on, and the state it is of.
///
/// The object is `{at, surface, arranged_at}` (wire.md §Value encodings,
/// **Go-ons**): `at` a natural, as every ordinal rides; `surface` an
/// address; `arranged_at` a position, `null` where the board keeps none.
/// One rendering for the page's `next` and the continuation's `cur`, which
/// is what lets a reader send back what it was handed.
fn j_go_on(g: &GoOn) -> Value {
    obj(vec![
        ("at", j_nat(&g.at)),
        ("surface", j_addr(&g.surface)),
        ("arranged_at", g.arranged_at.map(j_seq).unwrap_or(Value::Null)),
    ])
}

/// Renders a paged compare's go-on, M6's [`CompareGoOn`]: `{rho1, rho2}`,
/// each operand's go-on in the one shape ([`j_go_on`]'s) — `at` the place
/// in the operand its next page begins at, `surface` the arrangement read
/// there, `arranged_at` the operand's position.
fn j_compare_go_on(g: &CompareGoOn) -> Value {
    let operand = |o: &OperandGoOn| {
        obj(vec![
            ("at", j_nat(&o.at)),
            ("surface", j_addr(&o.surface)),
            ("arranged_at", o.arranged_at.map(j_seq).unwrap_or(Value::Null)),
        ])
    };
    obj(vec![("rho1", operand(&g.rho1)), ("rho2", operand(&g.rho2))])
}

fn j_cursor(c: &Option<Address>) -> Value {
    c.as_ref().map(j_addr).unwrap_or(Value::Null)
}

fn j_window(w: &Window) -> Value {
    obj(vec![
        ("batch", j_addrs(&w.batch)),
        ("next", j_cursor(&w.next)),
        ("exhausted", Value::Bool(w.exhausted)),
    ])
}

/// Renders one number of the line read with its flag, under `key`.
///
/// The shape is `{<key>: <number>, "masked": <bool>}`, the number as
/// `number` renders it.
fn j_flagged<T>(key: &'static str, flagged: &Flagged<T>, number: impl Fn(&T) -> Value) -> Value {
    obj(vec![(key, number(&flagged.number)), ("masked", Value::Bool(flagged.masked))])
}

/// Renders the count by home's rows: `[{"home": <address>, "n": <count>}]`,
/// in the order the read answered them.
fn j_home_counts(homes: &[(Address, usize)]) -> Value {
    Value::Array(
        homes
            .iter()
            .map(|(home, n)| obj(vec![("home", j_addr(home)), ("n", j_usize(*n))]))
            .collect(),
    )
}

/// Renders the retracted-links read's rows: `[{"a": <address>, "at":
/// <position>|null, "retracted_at": <position>|null}]`, in the order the
/// read answered them — `at` null for a link a build before the position
/// map minted, `retracted_at` null for an active link and for one whose
/// every retraction predates the map.
fn j_link_rows(rows: &[LinkRow]) -> Value {
    Value::Array(
        rows.iter()
            .map(|row| {
                obj(vec![
                    ("a", j_addr(&row.a)),
                    ("at", row.at.map(j_seq).unwrap_or(Value::Null)),
                    ("retracted_at", row.retracted_at.map(j_seq).unwrap_or(Value::Null)),
                ])
            })
            .collect(),
    )
}

/// Renders a page of links' values' rows: `[{"a": <address>, "at":
/// <position>|null, "link": {"slots": […]}}]`, in the order the read
/// answered them — `a` the link's address, `link` the link as a `link_value`
/// entry carries one ([`j_link`]) and never `null`, a row's link being a
/// link by its type, and `at` the position of the commit that minted it,
/// null for a link a build before the position map minted. No time and no
/// retraction: a row carries what the ruled row names.
fn j_link_value_rows(rows: &[LinkValueRow]) -> Value {
    Value::Array(
        rows.iter()
            .map(|row| {
                obj(vec![
                    ("a", j_addr(&row.a)),
                    ("at", row.at.map(j_seq).unwrap_or(Value::Null)),
                    ("link", j_link(&row.link)),
                ])
            })
            .collect(),
    )
}

/// Renders a delivery's items, each handed to `write` in order.
///
/// They follow [`ValueItems`]' rule with the `{"content"}` run form, plus
/// link positions as `{"ref"}`, withheld ispans as `{"withheld"}` and a value
/// given by its length as `{"long_value"}`. The item
/// key names the granularity, so a client always knows which world it is
/// looking at.
pub(super) fn each_item(items: &[DeliveryItem], write: &mut dyn FnMut(Value)) {
    let mut out = ValueItems::new(|s| obj(vec![("content", Value::String(s))]), write);
    for it in items {
        match it {
            DeliveryItem::Content(v) => out.value(v),
            DeliveryItem::Bytes(run) => out.bytes(run),
            DeliveryItem::Ref(a) => out.item(obj(vec![("ref", j_addr(a))])),
            // The withheld arm (PUB-6.41): one item per masked *ispan* at its
            // own position, `{"withheld": {"origin", "width"}}` — `out.item`
            // breaks the pending run, so it is never coalesced with a
            // neighbour (PUB-6.58).
            DeliveryItem::Withheld { origin, width } => out.item(obj(vec![(
                "withheld",
                obj(vec![("origin", j_addr(origin)), ("width", j_nat(width))]),
            )])),
            DeliveryItem::LongValue { bytes } => out.item(j_long_value(*bytes)),
        }
    }
    out.finish();
}

/// Renders a composite value by its length, `{"long_value": {"bytes",
/// "width"}}` (DAEMON-1249).
///
/// It has the withheld item's shape: `width` the positions it holds, one, in
/// a natural's form, where a client that does not know the kind looks for it
/// (DAEMON-1111); and the value's length in bytes, a number, under a name of
/// its own.
fn j_long_value(bytes: u64) -> Value {
    obj(vec![("long_value", obj(vec![("bytes", j_u64(bytes)), ("width", Value::String("1".into()))]))])
}

/// Renders one item of the read by identity, `i_delivery`.
///
/// It is one object for a stretch of the positions asked (wire.md §The
/// response envelope): `at` the stretch's first address,
/// `width` its positions, a natural as every count rides, and `value` what
/// M4 holds there, rendered as the delivery renders it — `{"content"}` for
/// a maximal stretch of single-byte values that is UTF-8 as a whole, else
/// `{"hex"}`; `{"atom"}` or `{"atom_hex"}` for a composite value, an item of
/// its own, or `{"long_value"}` where it is given by its length; or `null`, a
/// payload option, for a stretch of positions that hold none. A reader takes
/// the address of a position inside an item by adding its offset to `at`'s
/// last component.
fn j_iitem(item: &IItem) -> Value {
    let value = match &item.value {
        IValue::Bytes(bytes) => match std::str::from_utf8(bytes) {
            Ok(text) => obj(vec![("content", Value::String(text.to_owned()))]),
            Err(_) => obj(vec![("hex", Value::String(hex_string(bytes)))]),
        },
        IValue::Atom(value) => j_atom(value),
        IValue::LongValue { bytes } => j_long_value(*bytes),
        IValue::Absent => Value::Null,
    };
    obj(vec![("at", j_addr(&item.at)), ("width", j_nat(&item.width)), ("value", value)])
}

/// Renders a link as its positional slots, 1-based on the wire as in M7.
///
/// The slots are 1 = from, 2 = to, 3 = type.
fn j_link(l: &Link) -> Value {
    let slots: Vec<Value> = l.slots().map(j_endset).collect();
    obj(vec![("slots", Value::Array(slots))])
}

fn j_ispan(r: &Ispan) -> Value {
    obj(vec![("i_start", j_addr(r.i_start())), ("width", j_nat(r.width()))])
}

fn j_ispans(rs: &[Ispan]) -> Value {
    Value::Array(rs.iter().map(j_ispan).collect())
}

fn j_corr(p: &CorrPair) -> Value {
    obj(vec![
        ("d1", j_addr(&p.d1)),
        ("u1", j_vpos(&p.u1)),
        ("d2", j_addr(&p.d2)),
        ("u2", j_vpos(&p.u2)),
        ("width", j_nat(&p.width)),
    ])
}

fn j_corrs(ps: &[CorrPair]) -> Value {
    Value::Array(ps.iter().map(j_corr).collect())
}

fn j_claim(c: &SupClaim) -> Value {
    obj(vec![
        ("claim", j_addr(&c.claim)),
        ("old", j_addr(&c.old)),
        ("new", j_addr(&c.new)),
        ("home", j_addr(&c.home)),
        ("active", Value::Bool(c.active)),
    ])
}

fn j_claims(cs: &[SupClaim]) -> Value {
    Value::Array(cs.iter().map(j_claim).collect())
}

/// Renders one edition-claim row (wire.md §edition_claims).
///
/// The row is the claim's address, its home (the edition), its `to` endset
/// as deposited, and whether it is active — `false` names a retracted claim
/// the audit view still lists.
fn j_edition_claim(c: &EditionClaim) -> Value {
    obj(vec![
        ("claim", j_addr(&c.claim)),
        ("home", j_addr(&c.home)),
        ("to", j_endset(&c.to)),
        ("active", Value::Bool(c.active)),
    ])
}

fn j_edition_claims(cs: &[EditionClaim]) -> Value {
    Value::Array(cs.iter().map(j_edition_claim).collect())
}

/// Renders one row of the any-principal discovery read.
///
/// The row (wire.md §universal_grants) is the covered content prefix — the
/// stored prefix where the registry's `effective_owner` answers the issuer
/// for it, or the issuer's own account where the stored prefix is wider
/// (PUB-8.47; RES-298), so every issuer listed owns it — and the issuing
/// accounts, in address order: the set's own iteration order, rendered as
/// the list the shape rules.
fn j_universal_grant(g: &UniversalGrant) -> Value {
    obj(vec![
        ("prefix", j_addr(&g.prefix)),
        ("issuers", Value::Array(g.issuers.iter().map(j_addr).collect())),
    ])
}

fn j_universal_grants(gs: &[UniversalGrant]) -> Value {
    Value::Array(gs.iter().map(j_universal_grant).collect())
}

/// Renders one grant of an account, with its state (wire.md §The response
/// envelope, `issued_grants`).
///
/// Every member is always there. `grantee` is `null` for every account on the
/// board, which is the widest thing a row can say: a reader that finds no such
/// member has not been told that, and so none is ever left out.
fn j_issued_grant(g: &IssuedGrant) -> Value {
    let maybe = |a: &Option<Address>| a.as_ref().map_or(Value::Null, j_addr);
    let (state, by) = match &g.state {
        IssuedState::Stands => ("stands", Value::Null),
        IssuedState::TakenBack { by } => ("taken_back", j_addr(by)),
        IssuedState::CountsForNothing => ("counts_for_nothing", Value::Null),
    };
    obj(vec![
        ("at", j_addr(&g.at)),
        ("prefix", j_addr(&g.prefix)),
        ("opens", maybe(&g.opens)),
        ("grantee", maybe(&g.grantee)),
        ("replaces", maybe(&g.replaces)),
        ("state", Value::from(state)),
        ("taken_back_by", by),
    ])
}

/// Renders one `retrieve_endsets` pair: the 1-based slot and its endset.
fn j_endset_pair(slot: usize, e: &Endset) -> Value {
    obj(vec![("slot", j_usize(slot)), ("endset", j_endset(e))])
}

fn j_endset_pairs(ps: &[(usize, Endset)]) -> Value {
    Value::Array(ps.iter().map(|(slot, e)| j_endset_pair(*slot, e)).collect())
}

/// Renders `show_deletions`' two directions, each an address list.
///
/// The wire keys are `a_with_b`/`b_with_a` (wire.md §showdeletions), the
/// contracted spelling of M6's
/// `deleted_from_a_with_b`/`deleted_from_b_with_a`.
fn j_deletions(d: &Deletions) -> Value {
    obj(vec![
        ("a_with_b", j_addrs(&d.deleted_from_a_with_b)),
        ("b_with_a", j_addrs(&d.deleted_from_b_with_a)),
    ])
}

/// Renders `follow_link`'s in-band `Result`.
///
/// The empty span set is a defined answer, so ⟨⟩ and ⊥ are distinct wire
/// shapes rather than one nullable field.
fn j_follow_result(r: &Result<SpanSet, Invalid>) -> Value {
    match r {
        Ok(set) => obj(vec![("ok", j_spanset(set))]),
        Err(_) => obj(vec![("err", Value::String("invalid".into()))]),
    }
}

fn j_successor(s: &SuccessorSpec) -> Value {
    obj(vec![
        ("from", j_successor_end(&s.from)),
        ("to", j_successor_end(&s.to)),
        ("ty", j_successor_ty(&s.ty)),
    ])
}

/// Renders a successor's `from` or `to`,
/// [`p_successor_end`](super::p_successor_end)'s inverse: the bare v-spec
/// array, or the `spans` object. An address-form end renders as its `addrs`
/// object, which the parse refuses — the narrowing M10 keeps, stated at the
/// parse and not here.
fn j_successor_end(e: &SlotArg) -> Value {
    j_slotarg(e)
}

fn j_successor_ty(t: &SlotArg) -> Value {
    match t {
        SlotArg::Addrs(a) => obj(vec![("addrs", j_addrs(a))]),
        SlotArg::Resolve(v) => obj(vec![("resolve", j_vspecs(v))]),
        SlotArg::Spans(spans) => obj(vec![("spans", j_ispan_slot(spans))]),
    }
}

// ── the two name tables (marshal-side; parse mirrors op_name) ──

/// Returns an `OpKind` variant's name in snake_case, its wire name.
///
/// It is the request tag *and* the rejection's `op` field, one table for
/// both.
pub fn op_name(k: OpKind) -> &'static str {
    match k {
        OpKind::CreateNewDocument => "create_new_document",
        OpKind::Delegate => "delegate",
        OpKind::RegisterNode => "register_node",
        OpKind::Fork => "fork",
        OpKind::CreateWellKnownDocument => "create_well_known_document",
        OpKind::NextAccountPrefix => "next_account_prefix",
        OpKind::PrincipalPrefix => "principal_prefix",
        OpKind::EffectiveOwner => "effective_owner",
        OpKind::DocMetadata => "doc_metadata",
        OpKind::Insert => "insert",
        OpKind::Delete => "delete",
        OpKind::Copy => "copy",
        OpKind::Reinstate => "reinstate",
        OpKind::Rearrange => "rearrange",
        OpKind::SetArrangement => "set_arrangement",
        OpKind::Edit => "edit",
        OpKind::Version => "version",
        OpKind::Stage => "stage",
        OpKind::Publish => "publish",
        OpKind::MakeLink => "make_link",
        OpKind::Emit => "emit",
        OpKind::Nullify => "nullify",
        OpKind::AssertSup => "assert_sup",
        OpKind::EditLink => "edit_link",
        OpKind::ReadLink => "read_link",
        OpKind::FollowLink => "follow_link",
        OpKind::RetrieveV => "retrieve_v",
        OpKind::RetrieveI => "retrieve_i",
        OpKind::ContentFrontier => "content_frontier",
        OpKind::RetrieveDocVSpan => "retrieve_doc_v_span",
        OpKind::RetrieveDocVSpanSet => "retrieve_doc_v_span_set",
        OpKind::LineNumbers => "line_numbers",
        OpKind::ShowOrigin => "show_origin",
        OpKind::ShowDeletions => "show_deletions",
        OpKind::Compare => "compare",
        OpKind::FindDocsContaining => "find_docs_containing",
        OpKind::Image => "image",
        OpKind::FindLinksV => "find_links_v",
        OpKind::FindLinksFtt => "find_links_ftt",
        OpKind::CountV => "count_v",
        OpKind::CountFtt => "count_ftt",
        OpKind::WindowV => "window_v",
        OpKind::WindowFtt => "window_ftt",
        OpKind::CountVByHome => "count_v_by_home",
        OpKind::FindLinksVHistory => "find_links_v_history",
        OpKind::RetrieveEndsets => "retrieve_endsets",
        OpKind::Project => "project",
        OpKind::DiscoverableFrom => "discoverable_from",
        OpKind::DeleteOrphans => "delete_orphans",
        OpKind::InClaims => "in_claims",
        OpKind::OutClaims => "out_claims",
        OpKind::EditionClaims => "edition_claims",
        OpKind::UniversalGrants => "universal_grants",
        OpKind::IssuedGrants => "issued_grants",
        OpKind::PublishCost => "publish_cost",
        OpKind::LandPreview => super::land::LAND_PREVIEW,
        OpKind::Land => super::land::LAND,
        OpKind::Unparseable => "unparseable",
    }
}

pub(super) fn disposition_name(d: Disposition) -> &'static str {
    match d {
        Disposition::Permanent => "permanent",
        Disposition::Reorder => "reorder",
        Disposition::Retry => "retry",
        Disposition::Halt => "halt",
    }
}

fn fault_name(f: SpanFault) -> &'static str {
    match f {
        SpanFault::NotOrdinalLevel => "not_ordinal_level",
        SpanFault::NotLevelUniform => "not_level_uniform",
        SpanFault::StartNotZeroFree => "start_not_zero_free",
        SpanFault::StartTooShallow => "start_too_shallow",
    }
}

/// The code of AUTH's credential family, spelled by hand.
///
/// The rejection codes M10 does not carry are the ones this crate spells by
/// hand rather than through [`code_name`] (wire.md §Credential refusals,
/// §Registry): AUTH's credential family's, and the registry sequence's.
/// Each retires the day `RejectCode` grows a variant for it.
const CREDENTIAL_REFUSED: &str = "credential_refused";
/// The registry sequence's code — [`CREDENTIAL_REFUSED`]'s sibling.
const REGISTRY_REFUSED: &str = "registry_refused";

/// Returns a `RejectCode` variant's wire name, its name in snake_case.
///
/// The one variant spelled otherwise is `NotOrdinalVSpan`, whose `VSpan` is
/// one word (`not_ordinal_vspan`). Exhaustive, so a new code cannot ship
/// without a wire name.
fn code_name(c: RejectCode) -> &'static str {
    match c {
        RejectCode::Unauthenticated => "unauthenticated",
        RejectCode::Malformed => "malformed",
        RejectCode::Durability => "durability",
        RejectCode::TxnUnencodable => "txn_unencodable",
        RejectCode::TxnOverBudget => "txn_over_budget",
        RejectCode::Poisoned => "poisoned",
        RejectCode::HomeNotRegistered => "home_not_registered",
        RejectCode::DocNotRegistered => "doc_not_registered",
        RejectCode::SourceNotRegistered => "source_not_registered",
        RejectCode::ParentNotRegistered => "parent_not_registered",
        RejectCode::NotRegistered => "not_registered",
        RejectCode::OriginalNotResident => "original_not_resident",
        RejectCode::EndpointNotResident => "endpoint_not_resident",
        RejectCode::NotOwner => "not_owner",
        RejectCode::NotAnAccount => "not_an_account",
        // M3's own refusal of the system account at a well-known creation,
        // under the name the door's credential refusal carries as its
        // token (§Credential refusals): the door answers first on every
        // dispatched path, so no frame through `/op` is answered this code.
        RejectCode::SystemAccountNoWellKnown => "system_account_no_well_known",
        RejectCode::Gate => "gate",
        RejectCode::DelegatorUnknown => "delegator_unknown",
        RejectCode::DuplicateId => "duplicate_id",
        RejectCode::NotAncestor => "not_ancestor",
        RejectCode::NotAuthorized => "not_authorized",
        RejectCode::NotAccountTier => "not_account_tier",
        RejectCode::NotTopDown => "not_top_down",
        RejectCode::NotNextForm => "not_next_form",
        RejectCode::NotValid => "not_valid",
        RejectCode::NotNode => "not_node",
        RejectCode::TooDeep => "too_deep",
        RejectCode::NotDescendantOfBootstrap => "not_descendant_of_bootstrap",
        RejectCode::NotFresh => "not_fresh",
        RejectCode::EmptyContent => "empty_content",
        RejectCode::Content => "content",
        RejectCode::EmptySource => "empty_source",
        RejectCode::NotOrdinalVSpan => "not_ordinal_vspan",
        RejectCode::DanglingSource => "dangling_source",
        RejectCode::TooManyIspans => "too_many_ispans",
        // The publish shot's two re-insert budgets (M5's
        // `MAX_REINSERTED_VALUES`, its distinct positions, and
        // `MAX_REINSERTED_UNITS`, the atoms and whole byte-runs it stages),
        // one code for both, beside the ispan budget it is not.
        RejectCode::TooManyValues => "too_many_values",
        RejectCode::EmptyResult => "empty_result",
        RejectCode::NotArranged => "not_arranged",
        RejectCode::OutOfBounds => "out_of_bounds",
        // The stale-edit refusal (skep #442), tabled with the Arrangement
        // family in §Rejection codes.
        RejectCode::ArrangementMoved => "arrangement_moved",
        RejectCode::EmptyWidth => "empty_width",
        RejectCode::BadCutCount => "bad_cut_count",
        RejectCode::NotAscending => "not_ascending",
        RejectCode::EmptyContentSubspace => "empty_content_subspace",
        RejectCode::NotAPrincipal => "not_a_principal",
        RejectCode::NodeTierCrossOwner => "node_tier_cross_owner",
        RejectCode::NotLinkAddress => "not_link_address",
        RejectCode::NotHomeLink => "not_home_link",
        RejectCode::AlreadySeated => "already_seated",
        RejectCode::NotContentSubspace => "not_content_subspace",
        // The version-chain model's three write-path refusals (PUB-8.2's
        // routed item; PUB-kickoff D2b) — the wire's own tokens, tabled with
        // their dispositions and faces in §The version-chain refusals.
        RejectCode::PublishedTarget => "published_target",
        RejectCode::PrivateVersionOfPublished => "private_version_of_published",
        RejectCode::PrivateSourceVersionless => "private_source_versionless",
        // The publish shot's codes: `withheld` is PUB-8.4's pinned token, and
        // the four beside it are the wire's own, tabled with their
        // dispositions in §The publish shot and head-float.
        RejectCode::Withheld => "withheld",
        RejectCode::BadIspan => "bad_ispan",
        RejectCode::BaseNotInChain => "base_not_in_chain",
        RejectCode::BaseSuperseded => "base_superseded",
        RejectCode::BaseExtentTooLarge => "base_extent_too_large",
        // The landing's three (the landing lane; skep #764, #870), tabled
        // with the version-chain family in §Rejection codes.
        RejectCode::ForkBaseMoved => "fork_base_moved",
        RejectCode::NoBaseToRecord => "no_base_to_record",
        RejectCode::MarkerNotRestorable => "marker_not_restorable",
        // The publication's twin fence and its re-window's check (the
        // link-sets design §5.7), tabled with the shot's codes in §The publish
        // shot and head-float.
        RejectCode::AlreadyPublished => "already_published",
        RejectCode::KeptPlaceMoved => "kept_place_moved",
        // The stray places' record read (the link-sets design §5.7; lane
        // F4), tabled beside the two.
        RejectCode::StrayPlaceUnrecorded => "stray_place_unrecorded",
        RejectCode::IllFormedSpec => "ill_formed_spec",
        RejectCode::SlotTooLarge => "slot_too_large",
        RejectCode::EmptyTypeResolution => "empty_type_resolution",
        RejectCode::ShapeViolation => "shape_violation",
        RejectCode::RetractionClass => "retraction_class",
        RejectCode::NonAddressDenotingType => "non_address_denoting_type",
        RejectCode::BadTarget => "bad_target",
        RejectCode::SelfSupersession => "self_supersession",
        RejectCode::IllFormedSuccessor => "ill_formed_successor",
        RejectCode::DcViolation => "dc_violation",
        // The publication's deposits (the link-sets design §5.7; lane S3),
        // tabled in §Rejection codes — the supersession claim's the merge
        // bridge lane's (brief A) — and beside them the edition claim's own
        // (skep #692) and `require_head`'s, which name no entry.
        RejectCode::LinkHomeRefused => "link_home_refused",
        RejectCode::OldRefused => "old_refused",
        RejectCode::DuplicateOriginal => "duplicate_original",
        RejectCode::ReadWithInLinks => "read_with_in_links",
        RejectCode::RecordInLinks => "record_in_links",
        RejectCode::RetractRefused => "retract_refused",
        RejectCode::OriginalRefused => "original_refused",
        RejectCode::ReadWithRefused => "read_with_refused",
        RejectCode::SupersedeRefused => "supersede_refused",
        RejectCode::ClaimRefused => "claim_refused",
        RejectCode::HeadMoved => "head_moved",
        // The publication's in-lock reads priced past their budget ahead of
        // the daemon's lock (the link-sets design §5.7; lane S4), tabled in
        // §Rejection codes beside the deposits'.
        RejectCode::PublicationOverBudget => "publication_over_budget",
        RejectCode::NoSuchSubspace => "no_such_subspace",
        RejectCode::EmptySubspace => "empty_subspace",
        RejectCode::DepthIncompatible => "depth_incompatible",
        RejectCode::RangeNotPresent => "range_not_present",
        RejectCode::MalformedSpan => "malformed_span",
        RejectCode::TooManyBlocks => "too_many_blocks",
        RejectCode::TooManyPairs => "too_many_pairs",
        RejectCode::TooMuchCoverage => "too_much_coverage",
        RejectCode::TooManyItems => "too_many_items",
        RejectCode::NotALink => "not_a_link",
        RejectCode::BadRegion => "bad_region",
        RejectCode::PageMoved => "page_moved",
        RejectCode::ImageTooLarge => "image_too_large",
        RejectCode::EndsetsTooLarge => "endsets_too_large",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{p_hex, p_slotspec, p_val_form, p_view, INSERT_VALUES};

    /// Checks value granularity at the leaf.
    ///
    /// Per-byte forms mint one single-byte value per byte, atom forms one
    /// composite value; the canonical marshal coalesces maximal per-byte runs
    /// (UTF-8 judged on the whole run) and never coalesces atoms.
    #[test]
    fn value_forms_parse_per_byte_and_atoms_marshal_apart() {
        let mut vs: Vec<Val> = Vec::new();
        p_val_form(&Value::String("hé".into()), &mut vs, 0, &INSERT_VALUES).expect("a string value form parses");
        assert_eq!(vs.len(), 3, "'h' plus the two bytes of 'é'");
        assert!(vs.iter().all(|v| v.len() == 1));
        p_val_form(&obj(vec![("atom", Value::String("hé".into()))]), &mut vs, 0, &INSERT_VALUES)
            .expect("an atom value form parses");
        assert_eq!(vs.len(), 4);
        assert_eq!(vs[3].as_bytes(), "hé".as_bytes());
        // Canonical inverse: the ispan reassembles, the atom stays its own form.
        let canon = j_values(&vs);
        let expect: Value = serde_json::from_str(r#"["hé",{"atom":"hé"}]"#).unwrap();
        assert_eq!(canon, expect);
        // Empty per-byte forms are vacuous; empty atoms are inexpressible;
        // multi-key objects and non-string/object elements are malformed.
        let mut none: Vec<Val> = Vec::new();
        p_val_form(&Value::String(String::new()), &mut none, 0, &INSERT_VALUES).expect("\"\" is vacuous");
        p_val_form(&obj(vec![("hex", Value::String(String::new()))]), &mut none, 0, &INSERT_VALUES)
            .expect("an empty hex string is vacuous");
        assert!(none.is_empty());
        for bad in [
            obj(vec![("atom", Value::String(String::new()))]),
            obj(vec![("atom_hex", Value::String(String::new()))]),
            obj(vec![("atom", Value::String("a".into())), ("hex", Value::String("00".into()))]),
            Value::Bool(true),
        ] {
            assert!(p_val_form(&bad, &mut none, 0, &INSERT_VALUES).is_err(), "{bad} must not parse");
        }
        assert!(p_hex("abc").is_err()); // odd length
        assert!(p_hex("zz").is_err());
    }

    /// Checks that all three documented view values round-trip.
    ///
    /// They are wire.md §Value encodings' `"audit"`, `"active"` and
    /// `"default"`. The request fixtures carry all three
    /// (`tests/it/codec_roundtrip.rs`), and this test holds each value's parse
    /// arm and marshal arm to its documented name: a typo in either makes a
    /// frame the document offers a client come back `unparseable`, which tells
    /// them their frame is malformed when the value is one wire.md invited.
    #[test]
    fn every_documented_view_value_round_trips() {
        for name in ["audit", "active", "default"] {
            let v = p_view(&Value::String(name.into()))
                .unwrap_or_else(|e| panic!("'{name}' is a documented view: {e}"));
            assert_eq!(j_view(v), Value::String(name.into()), "'{name}' must be its own inverse");
        }
        for bad in ["Audit", "", "all", "actives"] {
            assert!(p_view(&Value::String(bad.into())).is_err(), "'{bad}' must not parse");
        }
    }

    /// Checks that an empty slot constraint normalizes to its canonical name.
    ///
    /// It is the one parse-side normalization
    /// [`JsonCodec::marshal_request`]'s precondition names rather than
    /// excludes: an empty span array *is* the empty constraint (M8 documents
    /// the empty endset as exactly that zero), so it reads back under the
    /// canonical name and a `SlotSpec::Spans` over an empty endset
    /// round-trips *equal* rather than identical. Nothing else pins that the
    /// two spellings meet.
    #[test]
    fn an_empty_slot_constraint_normalizes_onto_its_canonical_name() {
        assert!(
            matches!(p_slotspec(&Value::Array(vec![])), Ok(SlotSpec::Empty)),
            "an empty span array is the empty constraint, not an empty span list"
        );
        assert_eq!(
            j_slotspec(&SlotSpec::Spans(Endset::from_spans([]))),
            Value::Array(vec![]),
            "which is the form an empty Spans marshals as"
        );
        assert_eq!(j_slotspec(&SlotSpec::Empty), Value::String("empty".into()));
    }
}
