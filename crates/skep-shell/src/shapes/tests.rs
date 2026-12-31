//! The pin (F8): every declared type's sample held to its declaration.
//!
//! A sample of every declared type, built as the crate's code builds it, is
//! round-tripped through `serde_json` and its field names held equal to the
//! table's — every required field present, no field outside the table — so
//! a field renamed in the declaration alone, or in the code alone, fails
//! here; and the file names every shape, every call and every event, the
//! refusal union naming the held-lines, window-parts-owed, landing-unread,
//! no-own-node and other-panel refusals whole beside the shell's open one.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::{json, Value};
use skep_client::halt::{Blocked, Face, Refused};
use skep_client::search::{Range, State};
use skep_client::{Board, DialError, Origin, PlainHttp, Token};
use skep_identity::Fingerprint;

use super::*;
use crate::feed::{answer_without_index, places_without_index, state_json};
use crate::refs::BoardEntry;
use crate::refusal::{Name, Refusal};
use crate::sessions::{self, Facts, Open, SessionEntry, SessionKind, Sessions, Supplements};

/// Returns one sample per declared type.
///
/// Each is the value the crate's code answers or
/// emits for it — the refusals through `Refusal::to_value`, the search
/// answer through `feed::answer_without_index`, the listing through
/// `feed::places_without_index`, the index state through `feed::state_json`,
/// the death through `sessions`, the rest in the shape `shell`'s and its
/// rows' children's `json!` spell (the publication family's, the merge
/// family's, the past state's, the restore's and the text family's answers
/// are held to their declarations against the real board by the shell's own
/// suite, `shell/tests/publication.rs`, `merge.rs`, `history.rs` and
/// `text.rs`, and `text.edit`'s, `text.move`'s, `text.mark`'s and
/// `text.diff`'s against a scripted one by their unit suites,
/// `shell/text/edit/tests.rs`, `shell/text/moving/tests.rs`,
/// `shell/text/mark/tests.rs` and `shell/text/diffing/tests.rs`).
fn samples() -> Vec<(&'static str, Value)> {
    let facts = json!({"principal": 1, "account": "1.0.1", "origin": "http://127.0.0.1:8642"});
    vec![
        ("BoardRow", json!({"board": "b-0", "name": "http://127.0.0.1:8642", "origin": "http://127.0.0.1:8642"})),
        ("SessionOpened", json!({"session": "s-0", "principal": 1, "account": "1.0.1", "writes": true, "fingerprint": "5a".repeat(32), "opened_at": 5, "another_window": true})),
        ("Keygen", json!({"fingerprint": "ab", "payload": "{}", "outstanding": "x"})),
        ("FingerprintRow", json!({"fingerprint": "ab", "label": "phone", "bindings": [], "unbound": true, "payload": null})),
        ("Claimed", json!({"account": "1.0.1", "principal": 1, "fingerprint": "ab", "agent_space": "1.0.1.1", "display_name": null, "warnings": []})),
        ("Facts", facts.clone()),
        ("Enrolled", json!({"facts": facts, "fingerprints": ["ab"], "reconciled": false, "warnings": []})),
        ("Bound", json!({"warning": "w", "warnings": []})),
        ("Recovered", json!({"facts": facts, "enrolled": [], "retired": [], "containment": false, "recovery_read": [], "warnings": []})),
        ("Rotated", json!({"facts": facts, "old": "ab", "new": "cd", "trail": "1.0.1.0.1.0.2.3", "warnings": []})),
        ("HandoffDelegated", json!({"address": "1.0.1.2", "principal": 7, "already": false})),
        ("Accepted", json!({"payload": "{}"})),
        ("Health", json!({"health": {"ok": true}, "mode": "UNCLAIMED"})),
        ("Probe", json!({"daemon": "head_unreadable", "reason": "the board's head record (`H.1`) served garbled", "dialed": "http://127.0.0.1:8642", "signed": "http://127.0.0.1:8642"})),
        ("SearchAnswer", answer_without_index()),
        ("Hit", json!({"doc": "1.0.1.0.1", "member": null, "as_of": 3, "span": {"start": 1, "width": 5}, "score": 1.5, "snippet": null, "kind": "edition", "standing": "public", "occurrences": 1, "matched": []})),
        ("SpanText", json!({"start": 1, "width": 5})),
        ("Snippet", json!({"text": "t", "start": 1, "marks": []})),
        ("Mark", json!({"offset": 0, "len": 1, "kind": {"span": true}})),
        ("Matched", json!({"word": "w", "term": "t"})),
        ("Place", json!({"doc": "1.0.1.0.1", "kind": "draft", "label": null, "standing": "yours_to_read"})),
        ("PlacesAnswer", places_without_index()),
        ("AccountCount", json!({"account": "1.0.1", "documents": 2})),
        ("ChangesAnswer", json!({"entries": [{"position": 3, "at": 3, "op": "insert", "docs": ["1.0.1.0.1"], "class": "published", "key": "bare", "time": 1}], "next": 3, "head": 3})),
        ("RefusedByBoard", Refusal::Board(Refused { status: 200, code: "credential_refused".into(), detail: Some("signed_session_required".into()), op: Some("publish".into()), body: json!({}) }).to_value()),
        ("HaltFace", Refusal::named(Name::NO_KEY, Face { state: "s".into(), cause: "c".into(), act: "a".into(), path: Some("/a/store".into()) }).to_value()),
        ("BlockedFace", Refusal::Blocked(Blocked { record: "1.0.1.0.69.1".into(), named_by: "http://x".into(), ground: None }).to_value()),
        ("Unreachable", Refusal::Unreachable(DialError::Connect("refused".into())).to_value()),
        ("HeldLinesRefusal", Refusal::shell(Name::HELD_LINES, json!({"doc": "1.0.1.0.67", "held": 2})).to_value()),
        ("LandingUnreadRefusal", Refusal::shell(Name::LANDING_UNREAD, json!({"held": 1, "why": "undecided"})).to_value()),
        ("NoOwnNodeRefusal", Refusal::shell(Name::NO_OWN_NODE, json!({"call": "node.start"})).to_value()),
        ("OtherPanelRefusal", Refusal::shell(Name::OTHER_PANEL, json!({"draft": "1.0.1.0.67", "mint": "1.0.1"})).to_value()),
        (
            "MergeRefusal",
            Refusal::shell(
                Name::MERGE_REFUSED,
                json!({"arm": "side_moved", "at": 13, "floor": null, "head": "1.0.1.0.64.2", "nearest": 12, "draft": "1.0.1.0.67", "current": 14, "side": "1.0.1.0.66", "before": 13, "after": null, "fork": "1.0.2.0.69", "source": "1.0.1.0.64.1", "base": "1.0.1.0.64.1", "into": "1.0.1.0.67", "origin": "1.0.2.0.65", "positions": [{"ordinal": 1, "width": 5}], "doc": "1.0.2.0.65", "index": 0, "detail": "head_moved", "member": "1.0.1.0.64.2", "bytes": 9, "budget": 8, "matches": [{"kind": "a private key", "draft": "1.0.1.0.67", "line": 3, "position": 41}], "not_judged": [{"what": "a thing the check could not judge", "draft": null, "line": null, "position": null}], "not_looked_into": ["words of another's"], "list": "a list", "version": "0.1.0", "acts": ["take it out"], "journal": "1.0.1.0.1", "position": 13, "gap": 1}),
            )
            .to_value(),
        ),
        (
            "BaseUnknownRefusal",
            Refusal::shell(Name::BASE_UNKNOWN, json!({"reason": "bare_source", "side": "1.0.1.0.66", "source": "1.0.1.0.64", "hop": "1.0.1.0.64.1.1", "named": "1.0.1.0.64.1", "served": "1.0.1.0.64.2"})).to_value(),
        ),
        ("TwoDraftsRefusal", Refusal::shell(Name::TWO_DRAFTS, json!({})).to_value()),
        ("ShellRefusal", Refusal::shell(Name::SESSION_ENDED, json!({})).to_value()),
        ("ModeEvent", json!({"board": "b-0", "mode": "ENFORCING", "claimant": "1.0.1", "local_trust": false})),
        ("SessionDiedEvent", json!({"session": "s-0", "reason": sessions::closed()})),
        ("DeathReason", sessions::closed()),
        ("DaemonEvent", json!({"board": "b-0", "state": "head_unreadable", "reason": "the board's head record (`H.1`) served garbled"})),
        ("FeedEvent", json!({"board": "b-0", "update": {"position": 3, "at": 3, "op": "insert", "docs": ["1.0.1.0.1"], "class": "published", "key": "bare", "time": 1}})),
        ("FeedUpdate", json!({"position": 3, "at": 3, "op": "insert", "docs": ["1.0.1.0.1"], "class": "drafts", "session": "s-0", "by": "s-1", "burst": "b-1", "key": "bare", "time": 1, "attest": null, "new_prefix": "1.0.2", "new_id": 2, "link": "1.0.1.0.1.0.2.1", "placed": "3", "base_extent": null})),
        ("IndexEvent", json!({"board": "b-0", "session": null, "state": state_json(&State::None)})),
        ("IndexState", state_json(&State::Widening { range: Range::Board })),
        ("MomentEvent", json!({"id": "m-0", "kind": "label", "data": {}, "walk": "claim", "board": "b-0", "answerable": true})),
        ("Answer", json!({"id": "m-0", "value": "phone"})),
        ("Cancel", json!({"id": "m-0"})),
        ("HeldAnswer", json!({"resp": "held", "held": 1, "cause": "unreachable", "unwritable": "No space left on device (os error 28)", "unwritable_class": "full", "never_lands": crate::never::never_lands("published_target", "1.0.1.0.5.1", Some(1))})),
        ("NeverLands", crate::never::never_lands("not_owner", "1.0.2.0.5", Some(1)).expect("it never lands")),
        (
            "HeldRow",
            json!({"held": 1, "doc": "1.0.1.0.1", "base": 5, "frame": {"op": "delete"}, "anchors": {"before": "1.0.1.0.1.0.1.3", "after": null, "span": [{"start": "1.0.1.0.1.0.1.4", "width": "2"}]}, "cause": "moved", "sent": false, "time": 1, "sendable": true, "hands": [{"key": "other", "fingerprint": "ab"}], "again": true, "unwritable": "No space left on device (os error 28)", "unwritable_class": "full"}),
        ),
        (
            "Anchors",
            crate::held::Anchors::of(&json!({"before": "1.0.1.0.1.0.1.3", "after": {"burst": "b-1", "offset": 2}, "span": [{"start": "1.0.1.0.1.0.1.4", "width": "2"}]}))
                .expect("the anchors' form")
                .json(),
        ),
        ("AnchorPiece", json!({"burst": "b-1", "offset": 2})),
        ("BurstPiece", json!({"burst": "b-1", "offset": 6, "width": 5})),
        ("FollowerAnchors", json!({"before": {"burst": "b-1", "offset": 5}, "after": null, "span": [{"burst": "b-1", "offset": 6, "width": 5}, {"start": "1.0.1.0.1.0.1.4", "width": "2"}]})),
        (
            "CloseFrame",
            json!({"frame": {"op": "delete", "doc": "1.0.1.0.1", "p": {"subspace": "1", "ordinal": "7"}, "width": "5", "as_of": 3}, "anchors": {"before": {"burst": "b-1", "offset": 5}, "after": null, "span": [{"burst": "b-1", "offset": 6, "width": 5}]}, "after": "b-1"}),
        ),
        (
            "CloseSent",
            json!({"sent": [{"resp": "ack", "at": 4}, {"resp": "held", "held": 1, "cause": "unreachable"}, {"refused": Refusal::shell(Name::SESSION_ENDED, json!({"session": "s-0"})).to_value()}]}),
        ),
        (
            "HeldEvent",
            json!({"board": "b-0", "session": "s-0", "doc": "1.0.1.0.1", "held": 2, "state": "moved", "hands": [{"key": "bare"}], "again": true, "sendable": false, "unwritable": "Read-only file system (os error 30)", "unwritable_class": "read_only", "landed": [{"held": 1, "burst": "b-1", "at": 50, "addr": "1.0.1.0.1.0.1.9"}]}),
        ),
        ("LandedLine", json!({"held": 1, "burst": "b-1", "at_most": 50, "addr": "1.0.1.0.1.0.1.9"})),
        ("Hand", json!({"key": "other", "fingerprint": "ab", "label": "phone"})),
        ("Resolve", json!({"session": "s-0", "held": 1, "act": "drop"})),
        ("AnotherWindowEvent", json!({"board": "b-0", "another_window": true})),
        ("Ispan", json!({"origin": "1.0.1.0.67", "i_start": 1, "width": 10})),
        ("PublicationStanding", json!({"base": "1.0.1.0.64.1", "standing": "behind", "head": "1.0.1.0.64.3", "left_behind": ["1.0.1.0.71"]})),
        (
            "PublicationPanel",
            json!({"statement": "st-0", "draft": "1.0.1.0.67", "rows": [], "formatting": {"marks": [], "cut": 0, "removals": []}, "read_with": {"1.0.1.0.65": true}, "count": {"l": 0, "n": 0, "r": 0, "e": 0, "claim": false, "read_with": []}, "price": {"lists": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0], "body": 0, "values": 0, "units": 0, "reads": 0, "entry_reads": 0, "bytes": 0, "over": []}, "windows": [], "parts": [], "inherited": [{"draft": "1.0.1.0.71", "passages": 2}], "merge_records": [{"draft": "1.0.1.0.73", "n": 2}], "edition_links": 1, "p3_stands": true, "standing": "behind", "head": "1.0.1.0.64.3", "left_behind": ["1.0.1.0.71"], "hold": {"since": 1}}),
        ),
        ("PublicationRow", json!({"home": "1.0.1.0.67", "kind": {"public": {"read_with": false}}, "label": "notes here", "links": ["1.0.1.0.67.0.2.1"], "types": [], "line": {"p": 0, "d": 0, "c": 0, "t": 0, "u": 0}, "read_through": 0, "unchanged": ["1.0.1.0.67.0.2.1"], "fold": {"unchanged": 1, "changed": 0}, "changed_types": [], "unchanged_types": []})),
        ("TypeFold", json!({"ty": "1.1.0.1.0.1.0.3.13", "n": 1, "far": ["1.0.1.0.70"]})),
        ("RowFold", json!({"unchanged": 40, "changed": 1})),
        ("RowLine", json!({"p": 1, "d": 0, "c": 0, "t": 0, "u": 0})),
        ("Formatting", json!({"marks": ["1.0.1.0.67.0.2.1"], "cut": 1, "removals": []})),
        ("Removal", json!({"record": "1.0.1.0.67.0.2.9", "mark": "1.0.1.0.64.1.0.2.1", "mark_value": {"from": [], "to": [], "ty": [], "at": 7}, "on_selection": true, "spent": false, "remake": null, "original": "1.0.1.0.67.0.2.3", "rest": [{"chain": "1.0.1.0.64.0.1", "first": 8, "width": 2}]})),
        ("LinkValue", json!({"from": [{"start": "1.0.1.0.64.0.1.5", "width": "0.0.0.0.0.0.0.5"}], "to": [], "ty": [{"start": "1.1.0.1.0.1.0.3.13", "width": "0.0.0.0.0.0.0.0.1"}], "at": 7})),
        ("LinkSpan", json!({"start": "1.0.1.0.64.0.1.5", "width": "0.0.0.0.0.0.0.5"})),
        ("WayStep", json!({"call": "copy", "with": {"doc": "$stage.addr", "at": {"subspace": "1", "ordinal": "9"}, "specs": [], "as_of": "$last.at"}})),
        ("Count", json!({"l": 3, "n": 2, "r": 1, "e": 0, "claim": false, "read_with": ["1.0.1.0.66"], "supersede": ["1.0.1.0.64.1.1"]})),
        ("Price", json!({"lists": [3, 1, 4, 1, 1, 0, 1, 1, 1, 1], "body": 120, "values": 10, "units": 2, "reads": 20, "entry_reads": 12, "bytes": 5000, "over": [{"term": "lists", "by": 1}]})),
        ("PriceOver", json!({"term": "links", "by": 4})),
        (
            "PublicationPriced",
            json!({
                "price": {"lists": [3, 1, 4, 1, 1, 0, 1, 1, 1, 1], "body": 120, "values": 10, "units": 2, "reads": 20, "entry_reads": 12, "bytes": 5000, "over": []},
                "read_budget": 708608, "entry_budget": 65536, "byte_budget": 67108864, "unit_budget": 131072, "position_budget": null
            }),
        ),
        ("Window", json!({"ispan": 2, "origin": "1.0.1.0.69", "owner": "1.0.1", "i_start": 1, "width": 5, "parts": [{"part": 0, "from": {"chain": "1.0.1.0.69.0.1", "first": 1, "width": 4}, "ordinal": 30, "admits": ["counterpart", "drop"], "record": "1.0.1.0.69.0.2.1", "to": {"chain": "1.0.1.0.64.0.1", "first": 16, "width": 4}}]})),
        ("PartCounts", json!({"ispan": 2, "part": 0, "marks": 1, "links": 1, "kept_marks": 0})),
        ("Part", json!({"part": 1, "from": {"chain": "1.0.1.0.69.0.1", "first": 5, "width": 1}, "ordinal": 34, "admits": ["publish_first", "drop", "keep_private"]})),
        ("Inherited", json!({"draft": "1.0.1.0.71", "passages": 2})),
        ("MergeRecords", json!({"draft": "1.0.1.0.73", "n": 2})),
        ("StoredIspan", json!({"chain": "1.0.1.0.69.0.1", "first": 1, "width": 4})),
        ("Hold", json!({"since": 1_761_696_000_000u64})),
        ("Switches", json!({"on": ["1.0.1.0.68"], "destinations": {"1.0.1.0.68": {"set": "1.0.1.0.66"}}})),
        ("Acknowledged", json!({"outcome": "acknowledged", "member": "1.0.1.0.64.2", "edition": null, "claim": false, "supersede": ["1.0.1.0.64.1.1"], "at": 412, "via": "answer"})),
        ("Restated", json!({"outcome": "restated", "left": [], "superseded": [], "came": ["1.0.1.0.68.0.2.3"], "removals_undone": [], "removals_came": [], "selection": [{"ispan": 1, "placement": {"split": [[1, 2, 1], [3, 3, 1]]}}], "parts": [{"ispan": 2, "part": 0, "record": "1.0.1.0.69.0.2.1"}], "left_out": [{"entry": 3, "original": "1.0.1.0.68.0.2.1", "cause": "superseded"}], "race": {"at": 999, "key": "bare", "signed": false}, "base": "1.0.1.0.64.3", "standing": "behind", "head": "1.0.1.0.64.5", "marker": {"sides": ["1.0.1.0.64.1.1"], "head": "1.0.1.0.64.2", "head_copied": "13", "at": 412}})),
        ("RaceKey", json!({"at": 999, "key": "bare", "signed": false})),
        ("DraftStretch", json!({"ordinal": 47, "width": 30, "origin": "1.0.1.0.67"})),
        ("AlreadyPublished", json!({"member": "1.0.1.0.64.1", "doc": "1.0.1.0.64", "own": true, "lacks": [{"ordinal": 47, "width": 30, "origin": "1.0.1.0.67"}], "ways": {"next_version": [{"call": "publication.open", "with": {"draft": "1.0.1.0.67", "doc": "1.0.1.0.64"}}]}})),
        ("LetPass", json!({"kind": "a token of GitHub's", "draft": "1.0.1.0.67", "line": 3, "position": 41, "by": "1.0.1.0.1.0.2.7"})),
        ("PublicationRefused", json!({"outcome": "refused", "arm": "claim_refused", "edition": "1.0.1.0.64"})),
        ("PublicationEvent", json!({"board": "b-0", "session": "s-0", "draft": "1.0.1.0.67", "state": "acknowledged", "member": "1.0.1.0.64.2", "edition": null, "at": 412})),
        (
            "MergeReport",
            json!({"outcome": "landed", "doc": "1.0.1.0.64", "head": "1.0.1.0.64.1", "base": "1.0.1.0.64.1", "side": "1.0.2.0.69", "form": "fork", "sides": [{"at": "1.0.1.0.64.1", "role": "head", "position": null}, {"at": "1.0.2.0.69", "role": "fork", "position": null, "arranged": 11}], "ispans": [{"origin": "1.0.1.0.64", "i_start": 1, "width": 19, "side": null, "family": "own"}], "gaps": [], "counts": {"a": 1, "b": 1, "m": 1}, "cap": 4096, "over_cap": false, "record": {"type": "merge"}, "as_of": 12, "deduped": [], "into": "1.0.1.0.67", "position": 13, "fresh": false, "head_moved": null, "record_link": "1.0.1.0.1.0.2.3", "member": "1.0.1.0.64.2", "claims": [], "replaced": [{"ordinal": 20, "width": 3, "origin": "1.0.1.0.67", "i_start": 1}]}),
        ),
        ("MergeSide", json!({"at": "1.0.1.0.67", "role": "draft", "position": 12, "arranged": null})),
        ("ReplacedStretch", json!({"ordinal": 20, "width": 3, "origin": "1.0.1.0.67", "i_start": 1})),
        ("MergeIspan", json!({"origin": "1.0.1.0.64", "i_start": 1, "width": 19, "side": 1, "family": "draft_native"})),
        ("MergeGap", json!({"id": 1, "kind": "order", "after": "1.0.1.0.64.0.1.4", "before": null, "ispans": [{"side": 1, "i_start": "1.0.1.0.64.0.1.20", "width": 6}], "placed": [0, 1], "settled": false, "resolved_by": null})),
        ("GapIspan", json!({"side": 1, "i_start": "1.0.1.0.64.0.1.20", "width": 6})),
        ("GapSpot", json!({"side": 1, "after": "1.0.1.0.64.0.1.8", "before": null})),
        ("GapRemoved", json!({"side": 0, "after": "1.0.1.0.64.0.1.9", "before": "1.0.1.0.64.0.1.15"})),
        ("MergeDedup", json!({"gap": 2, "kept": [0], "dropped": [{"side": 1, "i_start": "1.0.1.0.64.0.1.20", "width": 6}]})),
        ("IspanCounts", json!({"a": 1, "b": 2, "m": 3})),
        ("MergeLanded", json!({"outcome": "landed", "member": "1.0.1.0.64.2", "at": 412, "via": "answer", "claim": false, "supersede": ["1.0.1.0.64.1.1"], "daughter": false, "record": "1.0.1.0.1.0.2.3", "claims": ["1.0.1.0.64.0.2.1"], "retries": 0, "answers": [], "left_private": [{"set": "1.0.1.0.68", "links": 2}], "defaults": [], "deduped": []})),
        ("WindowPart", json!({"ispan": 2, "part": 0, "words": "the words", "after": "and", "ordinal": 9, "origin": "1.0.1.0.69", "owner": null, "span": {"chain": "1.0.1.0.69.0.1", "first": 1, "width": 9}, "record": null, "counterpart": null, "version": null, "sides": ["1.0.1.0.64.1"], "admits": ["publish_first", "drop", "keep_private"], "answer": null, "named_since": false})),
        ("WindowMisfit", json!({"flag": "window", "key": "1.0.1.0.64.1", "published_in": []})),
        ("WindowPartsOwedRefusal", json!({"kind": "shell", "name": "window_parts_owed", "parts": [], "answers": [], "misfits": [], "left_private": [], "defaults": []})),
        ("LeftPrivate", json!({"set": "1.0.1.0.68", "links": 2})),
        ("MergeDefault", json!({"id": 1, "kind": "order", "after": null, "before": null, "placed": [0]})),
        ("UnsettledGaps", json!({"as_of": 412, "gaps": [], "how": {}})),
        (
            "HowToSettle",
            json!({"take": {"call": "merge.compose", "with": {}}, "keep": {"call": "merge.land", "with": {}}, "write": {"call": "replace_text", "with": {}}, "again": {"call": "merge.compose", "with": {}}}),
        ),
        ("WayToSettle", json!({"call": "replace_text", "with": {"doc": "1.0.1.0.67"}})),
        (
            "OpenGap",
            json!({
                "gap": "1", "kind": "order", "what": "both sides put words in at the same place", "place": {"doc": "1.0.1.0.67", "from": 1, "width": 4, "first": null, "last": null, "before": {"text": ""}, "after": {"text": ""}},
                "stood": {"text": ""}, "sides": [], "alike": false, "now": {"text": "a b"}, "again_at": [{"from": 9, "width": 4}], "landed_in": "1.0.1.0.68", "choices": [{"answer": "keep_both", "reads": {"text": "a b"}}],
            }),
        ),
        ("Reach", json!({"from": 9, "width": 4})),
        ("GapPlace", json!({"doc": "1.0.1.0.67", "from": 1, "width": 4, "first": "1.0.1.0.64.0.1.1", "last": "1.0.1.0.64.0.1.4", "before": {"text": ""}, "after": {"text": "End.\n"}})),
        ("GapSide", json!({"side": 1, "role": "draft", "at": "1.0.1.0.68", "account": "1.0.1", "yours": true, "reads": {"text": "a\n"}, "took_out": false})),
        ("GapChoice", json!({"answer": {"keep_only": 1}, "reads": {"text": "a\n"}})),
        ("GapText", json!({"text": "a", "cut": {"left_out": 9, "goes_on": false, "whole": null}, "withheld": ["1.0.2.0.64"], "secret": ["a private key"]})),
        ("TextCut", json!({"left_out": 9, "goes_on": true, "whole": {"doc": "1.0.1.0.67", "from": 1, "width": 1009}, "read": {"call": "retrieve_v", "with": {}}})),
        ("TextWhole", json!({"doc": "1.0.1.0.67", "from": 1, "width": 1009})),
        ("NotTaken", json!({"gap": "1", "why": "not_held"})),
        (
            "PutAside",
            json!({"stretches": [], "until": {"call": "merge.undo", "with": {}, "holds": "until_the_next_write"}, "then": {"call": "restore_text", "with": {"draft": "1.0.1.0.67", "at": 412, "as_of": 413}}}),
        ),
        ("AsideStretch", json!({"ordinal": 1, "width": 3, "origin": "1.0.1.0.67", "i_start": 1, "reads": {"text": "zz "}})),
        ("UntilWritten", json!({"call": "merge.undo", "with": {}, "holds": "until_the_next_write"})),
        (
            "Undone",
            json!({"draft": "1.0.1.0.67", "position": 14, "record": null, "restored": {"base": "1.0.1.0.64.1", "extent": 19}, "marker": {"sides": ["1.0.1.0.64.1.1"], "head": "1.0.1.0.64.2", "head_copied": "13", "at": 12}}),
        ),
        ("Withdrawn", json!({"draft": "1.0.1.0.67", "position": 14, "record": "1.0.1.0.1.0.2.4"})),
        (
            "Past",
            json!({"draft": "1.0.1.0.67", "at": 9, "as_of": 15, "state": [{"origin": "1.0.1.0.67", "i_start": 1, "width": 19}], "sent": [{"origin": "1.0.1.0.64", "i_start": 1, "width": 19}], "written": [{"origin": "1.0.1.0.64", "i_start": 1, "width": 19}], "covered": 19, "marker": null}),
        ),
        ("Restored", json!({"draft": "1.0.1.0.67", "at": 9, "position": 16, "as_of": 15, "marker": {"sides": ["1.0.1.0.64.1.1"], "head": "1.0.1.0.64.2", "head_copied": "13", "at": 12}})),
        ("MergeMarker", json!({"sides": ["1.0.1.0.64.1.1"], "head": "1.0.1.0.64.2", "head_copied": null, "at": null})),
        ("TextReplaced", json!({"outcome": "replaced", "doc": "1.0.1.0.64", "ordinal": "7", "removed": "1", "inserted": "1", "addr": "1.0.1.0.64.0.1.80", "at": 45})),
        ("TextUnchanged", json!({"outcome": "unchanged", "doc": "1.0.1.0.64", "ordinal": "7", "as_of": 40})),
        ("TextRefused", json!({"outcome": "refused", "cause": "unreachable", "doc": "1.0.1.0.64", "error": true})),
        (
            "TextAnswerLost",
            json!({"outcome": "answer_lost", "doc": "1.0.1.0.64", "as_of": 40, "cause": "unreachable", "refusal": {"kind": "unreachable", "name": "unreachable"}, "error": true}),
        ),
        ("TextEditPair", json!({"old": "add(", "new": "addition("})),
        (
            "TextEdited",
            json!({
                "outcome": "edited", "doc": "1.0.1.0.64", "pairs": [[{"ordinal": "32", "removed": "0", "inserted": "5", "addr": "1.0.1.0.64.0.1.80", "at": 41}], []], "at": 41,
                "lines": [" 1\tfn main() {", "+2\t    let total = addition(left, right);", " 3\t    println!(\"{total}\");", " 4\t}"], "masked": true,
            }),
        ),
        ("TextEditChange", json!({"ordinal": "32", "removed": "0", "inserted": "5", "addr": "1.0.1.0.64.0.1.80", "at": 41})),
        ("TextEditUnchanged", json!({"outcome": "unchanged", "doc": "1.0.1.0.64", "as_of": 40})),
        (
            "TextMoved",
            json!({
                "outcome": "moved", "doc": "1.0.1.0.64", "first": 3, "last": 3, "to_first": 2, "to_last": 2, "cuts": ["13", "47", "72"], "at": 41,
                "lines": [" 1\tfn main() {", "+2\t    println!(\"{total}\");", " 3\t    let total = add(left, right);", "-\t(line 3 moved to 2)", " 4\t}"], "masked": true,
            }),
        ),
        ("TextMoveUnchanged", json!({"outcome": "unchanged", "doc": "1.0.1.0.64", "as_of": 40})),
        ("TextMoveHeld", json!({"outcome": "held", "doc": "1.0.1.0.64", "held": 8, "cause": "unreachable", "write": "rearrange", "error": true})),
        ("TextMarked", json!({"outcome": "marked", "doc": "1.0.1.0.64", "mark": "1.0.1.0.65", "link": "1.0.1.0.65.0.2.1", "at": 47})),
        ("TextMarkHeld", json!({"outcome": "held", "doc": "1.0.1.0.64", "mark": "1.0.1.0.65", "held": 8, "cause": "unreachable", "write": "copy", "error": true})),
        (
            "TextMarkPartial",
            json!({"outcome": "partial", "doc": "1.0.1.0.64", "mark": "1.0.1.0.65", "at": 44, "cause": "slot_too_large", "refusal": {"kind": "refused", "name": "slot_too_large"}, "op": "make_link", "error": true}),
        ),
        ("ImageIspan", json!({"i_start": "1.0.1.0.64.0.1.7", "width": "3"})),
        (
            "TextDiffed",
            json!({
                "outcome": "diffed", "doc": "1.0.1.0.64", "since": "1.0.1.0.65", "as_of": 40, "shared": "61", "bytes": {"new": "12", "gone": "9", "moved": "24"},
                "lines": {"added": "1", "removed": "1", "moved": "1"},
                "rows": ["@@ -1,4 +1,4 @@", ">1\t    println!(\"{total}\");", " 2\tfn main() {", "-2\t    let total = add(left, right);", "+3\t    let total = sum(left, right);", "<\t(line 3 moved to 1)", " 4\t}"],
                "notes": [{"kind": "moved", "before": [3, 3], "now": [1, 1]}], "masked": true, "next_hunk": 2,
            }),
        ),
        ("TextDiffNote", json!({"kind": "moved_within_lines", "before": [3, 3], "now": [1, 1], "bytes": "9"})),
        ("TextDiffUnchanged", json!({"outcome": "unchanged", "doc": "1.0.1.0.64", "since": "1.0.1.0.65", "as_of": 40})),
    ]
}

fn keys(v: &Value) -> BTreeSet<String> {
    v.as_object().expect("an object").keys().cloned().collect()
}

/// Every declared type has a sample and every sample a declaration; each
/// sample's keys hold every required field and nothing outside the table.
#[test]
fn every_declared_type_round_trips_its_sample_against_the_table() {
    let samples = samples();
    let declared: BTreeSet<&str> = SHAPES.iter().map(|s| s.name).collect();
    let sampled: BTreeSet<&str> = samples.iter().map(|(n, _)| *n).collect();
    assert_eq!(declared, sampled, "a declared type without a sample, or a sample of no declared type");
    for (name, sample) in &samples {
        let shape = shape(name).unwrap();
        let text = serde_json::to_string(sample).unwrap();
        let back: Value = serde_json::from_str(&text).unwrap();
        let got = keys(&back);
        let all: BTreeSet<String> = shape.fields.iter().map(|f| f.name.to_string()).collect();
        let required: BTreeSet<String> = shape.fields.iter().filter(|f| f.required).map(|f| f.name.to_string()).collect();
        assert!(required.is_subset(&got), "{name}: a required field is missing — declared {required:?}, built {got:?}");
        if !shape.open {
            assert!(got.is_subset(&all), "{name}: a built field is not declared — declared {all:?}, built {got:?}");
        }
    }
}

/// Checks that the file names every shape, every call and every event.
///
/// The calls are §4b.1's, the notebook's three acts, the document index's
/// listing, the text family's three and the change feed's page — its rows the
/// dispatch's calls, in the dispatch's order, each form of a row's argument
/// object its members in their order, the forms joined as a union and a
/// form of no member `{}` — with both answers and the nine events; a
/// field's optionality renders as `?`, as the field spells itself.
#[test]
fn the_file_names_every_shape_call_and_event() {
    assert_eq!([req("position", "number").to_string(), opt("warning", "string").to_string()], ["position: number", "warning?: string"], "a field spells itself as the declarations spell it");
    let text = declarations();
    for shape in SHAPES {
        assert!(text.contains(&format!("export interface {} {{", shape.name)), "{}", shape.name);
    }
    for row in CALL_ROWS {
        assert!(text.contains(&format!("  {}(args: ", method_name(row.name))), "{}", row.name);
    }
    assert_eq!(
        CALL_ROWS.len(),
        45,
        "the forty-five calls: §4b.1's with the publication family's four, the merge family's four, `history.restore` and `held.show`, the notebook's three acts, the read of a draft's standing, the price of a publication with no panel stood, the read of a draft's past state, the document index's listing, the text family's five and the change feed's page"
    );
    assert_eq!(CALL_ROWS.iter().map(|row| row.name).collect::<Vec<_>>(), crate::CALLS, "the declared rows are the dispatch's calls, in its order");
    for line in [
        "  boards(args: {}): Promise<Outcome<BoardRow[]>>;\n",
        "  session(args: { board: string; principal?: number }): Promise<Outcome<SessionOpened>>;\n",
        "  probe(args: {}): Promise<Outcome<Probe>>;\n  'node.start'(args: {}): Promise<Outcome<Probe>>;\n  'node.stop'(args: {}): Promise<Outcome<Probe>>;\n  'node.restart'(args: {}): Promise<Outcome<Probe>>;\n",
        "  op(args: { session: string; frame: unknown; anchors?: Anchors | FollowerAnchors; after?: string } | { guest: true; board?: string; origin?: string; frame: unknown }): Promise<Outcome<unknown>>;\n",
        "  close(args: { session: string; after?: string[]; frames?: CloseFrame[] }): Promise<Outcome<Empty | CloseSent>>;\n",
        "export interface CloseFrame {\n  frame: unknown;\n  anchors?: Anchors | FollowerAnchors;\n  after?: string;\n}\n",
        "export interface FollowerAnchors {\n  before: string | AnchorPiece | null;\n  after: string | AnchorPiece | null;\n  span?: ({ start: string; width: string } | BurstPiece)[];\n}\n",
        "  'publication.open'(args: { session: string; draft: string; also?: string[]; doc?: string; mint?: string; claim?: boolean; selection?: Ispan[]; notes?: string[]; readable_drafts?: string[]; published?: string[] }): Promise<Outcome<PublicationPanel>>;\n",
        "  'publication.count'(args: { session: string; statement?: string; switches?: Switches; answers?: Record<string, OriginAnswer> }): Promise<Outcome<{ statement: string; draft: string; count: Count; price: Price; rows: PublicationRow[]; formatting: Formatting; windows: Window[]; parts: PartCounts[]; edition_links: number; p3_stands: boolean }>>;\n",
        "  'publication.confirm'(args: { session: string; statement?: string; switches?: Switches; answers?: Record<string, OriginAnswer>; resolutions?: Record<string, MergeChoice>; as_of?: number }): Promise<Outcome<Acknowledged | Restated | PublicationRefused>>;\n",
        "  'publication.cancel'(args: { session: string }): Promise<Outcome<Empty>>;\n",
        "  'publication.standing'(args: { session: string; draft: string; doc: string; also?: string[] }): Promise<Outcome<PublicationStanding>>;\n",
        "export interface PublicationStanding {\n  base: string;\n  standing: BaseStanding;\n  head?: string;\n  left_behind: string[];\n}\n",
        "  'publication.price'(args: { session: string; draft: string; also?: string[]; doc?: string; mint?: string; claim?: boolean; selection?: Ispan[]; notes?: string[]; readable_drafts?: string[]; published?: string[]; switches?: Switches; answers?: Record<string, OriginAnswer> } | { session: string; ispans: unknown[]; doc?: string; mint?: true; account?: string; claim?: boolean; base?: string; base_extent?: string; draft?: string; also?: string[]; keep_base?: boolean; require_head?: boolean; stretches?: unknown[]; places?: unknown[]; also_places?: unknown[]; links?: unknown[]; retract?: string[]; originals?: unknown[]; read_with?: string[]; supersede?: string[] }): Promise<Outcome<PublicationPriced>>;\n",
        "export interface PublicationPriced {\n  price: Price;\n  read_budget: number | null;\n  entry_budget: number | null;\n  byte_budget: number | null;\n  unit_budget: number | null;\n  position_budget: number | null;\n}\n",
        "  'merge.compose'(args: { session: string; doc: string; alternative?: string; draft?: string; fork?: string; into?: string; resolutions?: Record<string, MergeChoice>; as_of?: number }): Promise<Outcome<MergeReport | PublicationRefused>>;\n",
        "  'merge.land'(args: { session: string; resolutions?: Record<string, MergeChoice>; as_of?: number; into?: string; answers?: Record<string, OriginAnswer> }): Promise<Outcome<MergeLanded | Restated | PublicationRefused>>;\n",
        "  'merge.undo'(args: { session: string } | { session: string; draft: string; withdrawal: number }): Promise<Outcome<Undone>>;\n",
        "  'merge.withdraw'(args: { session: string; draft: string }): Promise<Outcome<Withdrawn>>;\n",
        "  'history.past'(args: { session: string; draft: string; at: number }): Promise<Outcome<Past>>;\n",
        "export interface Past {\n  draft: string;\n  at: number;\n  as_of: number;\n  state: Ispan[];\n  sent: Ispan[];\n  written: Ispan[];\n  covered: number;\n  marker: MergeMarker | null;\n}\n",
        "  'history.restore'(args: { session: string; draft: string; at: number; as_of: number }): Promise<Outcome<Restored>>;\n",
        "  marker: MergeMarker | null;\n",
        "  head_copied: string | null;\n",
        "  'held.show'(args: { session: string }): Promise<Outcome<{ shown: boolean }>>;\n",
        "  'text.replace'(args: { session: string; doc: string; old: string; new: string }): Promise<Outcome<TextReplaced | TextUnchanged | TextRefused | TextAnswerLost>>;\n",
        "export interface TextRefused {\n  outcome: 'refused';\n  cause: string;\n  doc: string;\n  error?: true;\n  [member: string]: unknown;\n}\n",
        "  'text.edit'(args: { session: string; doc: string; edits: TextEditPair[] }): Promise<Outcome<TextEdited | TextEditUnchanged | TextRefused | TextAnswerLost>>;\n",
        "export interface TextEditPair {\n  old: string;\n  new: string;\n}\n",
        "export interface TextEdited {\n  outcome: 'edited';\n  doc: string;\n  pairs: TextEditChange[][];\n  at?: number;\n  lines: string[];\n  masked?: true;\n}\n",
        "export interface TextAnswerLost {\n  outcome: 'answer_lost';\n  doc: string;\n  as_of: number;\n  cause: string;\n  refusal: unknown;\n  error: true;\n}\n",
        "export interface TextEditChange {\n  ordinal: string;\n  removed: string;\n  inserted: string;\n  addr?: string;\n  at?: number;\n}\n",
        "  'text.move'(args: { session: string; doc: string; first: number; last?: number; before?: number }): Promise<Outcome<TextMoved | TextMoveUnchanged | TextRefused | TextMoveHeld>>;\n",
        "export interface TextMoved {\n  outcome: 'moved';\n  doc: string;\n  first: number;\n  last: number;\n  to_first: number;\n  to_last: number;\n  cuts: string[];\n  at?: number;\n  lines: string[];\n  masked?: true;\n}\n",
        "export interface TextMoveUnchanged {\n  outcome: 'unchanged';\n  doc: string;\n  as_of: number;\n}\n",
        "export interface TextMoveHeld {\n  outcome: 'held';\n  doc: string;\n  held: number;\n  cause: string;\n  write: 'rearrange';\n  error: true;\n}\n",
        "  'text.mark'(args: { session: string; doc: string }): Promise<Outcome<TextMarked | TextRefused | TextMarkHeld | TextMarkPartial>>;\n",
        "export interface TextMarked {\n  outcome: 'marked';\n  doc: string;\n  mark: string;\n  link: string;\n  at: number;\n}\n",
        "export interface TextMarkHeld {\n  outcome: 'held';\n  doc: string;\n  mark: string;\n  held: number;\n  cause: string;\n  write: 'copy';\n  error: true;\n}\n",
        "export interface TextMarkPartial {\n  outcome: 'partial';\n  doc: string;\n  mark: string;\n  at?: number;\n  cause: string;\n  refusal?: unknown;\n  op?: string;\n  error: true;\n}\n",
        "  'text.diff'(args: { session: string; doc: string; since: string; stat?: boolean; hunk?: number } | { session: string; ispans: ImageIspan[]; since: string; stat?: boolean; hunk?: number }): Promise<Outcome<TextDiffed | TextDiffUnchanged | TextRefused>>;\n",
        "export interface ImageIspan {\n  i_start: string;\n  width: string;\n}\n",
        "export interface TextDiffed {\n  outcome: 'diffed';\n  doc: string;\n  since: string;\n  as_of: number;\n  shared: string;\n  bytes: { new: string; gone: string; moved: string };\n  lines?: { added: string; removed: string; moved: string };\n  rows?: string[];\n  notes?: TextDiffNote[];\n  masked?: true;\n  next_hunk?: number;\n}\n",
        "export interface TextDiffNote {\n  kind: 'moved' | 'placed_twice' | 'retyped' | 'moved_within_lines';\n  before?: [number, number];\n  now?: [number, number];\n  bytes?: string;\n}\n",
        "export interface TextDiffUnchanged {\n  outcome: 'unchanged';\n  doc: string;\n  since: string;\n  as_of: number;\n}\n",
        "  supersede: string[];\n",
        "  over_cap: boolean;\n",
        "  unrecorded?: Refusal;\n",
        "export type MergeChoice = 'keep_both' | 'omit' | 'as_it_reads' | { order: number[] } | { keep_only: number } | { after: string } | { before: string };\n",
        "  places(args: { session: string; board?: string; opts?: PlacesOpts } | { guest: true; board?: string; origin?: string; opts?: PlacesOpts }): Promise<Outcome<PlacesAnswer>>;\n",
        "  changes(args: { session: string; since: number; limit?: number; class?: 'drafts'; under?: string } | { guest: true; board?: string; origin?: string; since: number; limit?: number; under?: string }): Promise<Outcome<ChangesAnswer>>;\n",
        "  opened_at?: number;\n",
        "  reopened?: boolean;\n",
        "export interface PlacesOpts { under?: string }\n",
        "export type OriginAnswer = 'publish_first' | 'drop' | 'keep_private' | 'counterpart';\n",
        "export type RowKind = 'own' | 'notes' | 'private' | { public: { read_with: boolean } };\n",
        "  writes: boolean;\n  fingerprint: string | null;\n",
        "  entries: FeedUpdate[];\n",
        "  session?: string;\n  by?: string;\n  burst?: string;\n",
        "  hands?: Hand[];\n",
        "  landed?: LandedLine[];\n",
        "export interface LandedLine {\n  held: number;\n  burst?: string;\n  at?: number;\n  at_most?: number;\n  addr?: string;\n}\n",
        "  anchors?: Anchors;\n",
        "  sendable?: boolean;\n",
        "  sendable?: boolean;\n  hands?: Hand[];\n  again?: true;\n  unwritable?: string;\n",
        "  hands?: Hand[];\n  again?: true;\n  sendable?: boolean;\n",
        "  standing?: BaseStanding;\n",
        "  race?: RaceKey;\n  base?: string;\n  standing?: BaseStanding;\n",
        "  left_behind: string[];\n",
        "export type BaseStanding = 'at_head' | 'behind' | 'first' | 'superseded_first';\n",
        "  before: string | null;\n",
        "  before: string | AnchorPiece | null;\n  after: string | AnchorPiece | null;\n",
        "export interface AnchorPiece {\n  burst: string;\n  offset: number;\n}\n",
        "  span?: { start: string; width: string }[];\n",
        "  site: { addr?: string; index?: number; operand?: 'first' | 'second'; region?: number; slot?: number; fault?: string; as_of?: number; current?: number; budget?: number; fits?: number };\n",
        "  unwritable?: string;\n  unwritable_class?: 'full' | 'read_only' | 'other';\n",
        "  opened_at?: number;\n  another_window?: true;\n",
        "export interface AnotherWindowEvent {\n  board: string;\n  another_window: boolean;\n}\n",
        "export type Refusal = RefusedByBoard | HaltFace | BlockedFace | Unreachable | HeldLinesRefusal | WindowPartsOwedRefusal | LandingUnreadRefusal | NoOwnNodeRefusal | OtherPanelRefusal | MergeRefusal | BaseUnknownRefusal | TwoDraftsRefusal | ShellRefusal;\n",
        "export interface TwoDraftsRefusal {\n  kind: 'shell';\n  name: 'two_drafts';\n}\n",
        "export interface NoOwnNodeRefusal {\n  kind: 'shell';\n  name: 'no_own_node';\n  call: string;\n}\n",
        "export interface OtherPanelRefusal {\n  kind: 'shell';\n  name: 'other_panel';\n  draft: string;\n  doc?: string;\n  mint?: string;\n}\n",
        "export interface HeldLinesRefusal {\n  kind: 'shell';\n  name: 'held_lines';\n  doc: string;\n  held: number;\n}\n",
        "export interface LandingUnreadRefusal {\n  kind: 'shell';\n  name: 'landing_unread';\n  held: number;\n  why: 'unanswered' | 'unread' | 'undecided' | 'stopped' | 'poisoned' | 'halted';\n}\n",
        "  resolve(args: { session: string; held: number; act: 'drop' | 'send' }): Promise<Outcome<{ kept?: true; may_have_landed?: number[] }>>;\n",
    ] {
        assert!(text.contains(line), "the row renders as declared: {line}");
    }
    for alias in ALIASES {
        assert!(text.contains(&format!("{alias}\n")), "the alias renders ahead of the shapes: {alias}");
    }
    assert!(text.contains("  answer(args: Answer)") && text.contains("  cancel(args: Cancel)"));
    assert!(
        text.contains("export type EventName = 'mode' | 'session-died' | 'daemon' | 'feed' | 'index' | 'moment' | 'held' | 'publication' | 'another-window';\n\n"),
        "the nine event names render from the enum, in its order"
    );
    assert!(text.contains("  warning?: string;"), "an optional field renders with `?`");
    assert!(text.contains("  position: number;"), "a required field renders bare");
    let open = SHAPES.iter().filter(|s| s.open).count();
    assert_eq!(open, 6, "the shell refusal, the death's reason, the index state, the publication's refusal and its event, and the text family's refusal carry their own members");
    let landed = shape("TextEdited").expect("the text family's second call's landing is declared").doc;
    assert!(landed.contains(&format!("fewer than {} characters that are no whitespace", skep_client::text::MIN_KEPT_BETWEEN)), "the declared threshold is the finder's: {landed}");
    for said in [
        format!("the {} lines either side of it", crate::ROWS_CONTEXT_LINES),
        format!("an ispan of more than {} `+` rows its first {}", crate::ROWS_MAX_RUN, crate::ROWS_RUN_HEAD),
        format!("and its last {}", crate::ROWS_RUN_TAIL),
        format!("cut past {} characters", crate::ROWS_MAX_LINE_CHARS),
        format!("past {} bytes", crate::ROWS_MAX_BYTES),
    ] {
        assert!(landed.contains(&said), "the declared rows' figures are the rows' own: `{said}` in {landed}");
    }
    assert_eq!(text.matches("  [member: string]: unknown;\n").count(), open, "an open shape, and it alone, renders its index signature");
    assert!(text.starts_with("// skep-shell — the bridge's declarations"));
}

/// Checks that the declared orphan line reads the kept links off `written`.
///
/// The page builds its orphan count from the past state's declaration
/// (B3-S7; skep #1122): its sentence takes the links a restore keeps from
/// `written`, the ispans a restore made now would send, and from no other
/// list; `sent` is declared as the core's ispans, never as what the write
/// sends; and `Ispan` names the two lists of `Past` whose ispans name no
/// identity where a member's own words stand (the declaration that sends
/// the page to `sent` counts a link on a member's word orphaned, which the
/// restore keeps, and a link on the trunk's word of the same ordinal kept,
/// which the restore drops).
#[test]
fn the_past_states_declaration_reads_the_kept_links_off_the_written_ispans() {
    let past = shape("Past").expect("the past state's answer is declared").doc;
    assert!(past.contains("less the links whose ends `written` keeps"), "the orphan line reads over `written`: {past}");
    assert_eq!(past.matches("whose ends `").count(), 1, "and over no other list: {past}");
    assert!(past.contains("`written` the ispans a restore made now would send"), "`written` is what the write sends: {past}");
    assert_eq!(past.matches("a restore made now would send").count(), 1, "and no other list is: {past}");
    assert!(past.contains("for drawing and never what the write sends"), "`sent` is the core's ispans: {past}");
    let ispan = shape("Ispan").expect("an ispan is declared").doc;
    assert!(ispan.contains("in `Past`'s `state` and `sent`") && ispan.contains("no identity of theirs"), "the lists whose ispans name no identity are named: {ispan}");
}

/// Supplements that mount nothing: a session registered for its reason alone.
struct Unmounted;

impl Supplements for Unmounted {
    fn widen(&mut self, _: &Arc<SessionEntry>) {}

    fn narrow(&mut self, _: u64) {}
}

/// Returns a signed session under the key `fp`, registered in a table of its
/// own at a board nothing is dialed at: the session a restart re-opens.
fn reopened_under(fp: Fingerprint) -> Arc<SessionEntry> {
    let board = BoardEntry { reference: "b-0".into(), board: Arc::new(Board::new(Origin::parse("http://127.0.0.1:9").unwrap(), PlainHttp::new())) };
    let facts = Facts { principal: 1, account: Some("1.0.1".into()), kind: SessionKind::Signed { fingerprint: fp, set_account: "1.0.1".into() } };
    let open = Open { token: Token::parse(&"9f".repeat(16)).unwrap(), facts, opened_at: 0 };
    Sessions::new(None, Arc::new(|_: &str| {})).register(&board, open, &mut Unmounted)
}

/// Checks that the death's members and the `session` answer's are declared.
///
/// `session_died`'s `session` and `reason` are required (skep #571); every
/// member each arm of the reason is built with — the restart arm's
/// `reopened`, `session`, `fingerprint` and `refused` among them — is a
/// declared optional member of `DeathReason`, and every declared member is
/// built by some arm, so a rename or a removal in the code alone, or in the
/// table alone, fails here. The re-opened arm names the re-opened session's
/// reference and its key, both read off its one entry, and an arm that
/// re-opens nothing names neither (skep #579). The `session` answer's
/// `fingerprint` is declared required, a string or null, and its
/// `opened_at` optional, a number.
#[test]
fn the_deaths_members_and_the_session_answers_members_are_declared() {
    let event = shape("SessionDiedEvent").unwrap();
    assert_eq!(event.fields.iter().map(|f| (f.name, f.required)).collect::<Vec<_>>(), [("session", true), ("reason", true)]);
    let reason = shape("DeathReason").unwrap();
    assert_eq!(reason.fields.iter().filter(|f| f.required).map(|f| f.name).collect::<Vec<_>>(), ["arm"], "the arm alone is required");
    let declared: BTreeSet<&str> = reason.fields.iter().filter(|f| !f.required).map(|f| f.name).collect();
    let fp = Fingerprint::parse_hex(&"5a".repeat(32)).unwrap();
    let key = Fingerprint::parse_hex(&"6b".repeat(32)).unwrap();
    let entry = reopened_under(key);
    let arms = [
        sessions::closed(),
        sessions::unreachable_reason("connect: refused"),
        sessions::mode_reason(skep_client::derive::Mode::Enforcing),
        sessions::restart_reason(None, None),
        sessions::restart_reason(Some(&entry), None),
        sessions::restart_reason(None, Some("busy")),
        sessions::retired_reason(&fp, None, None),
        sessions::seeded_reason("1.0.1.1", 9, Some("ab")),
        sessions::blocked_reason("1.0.1.0.69.1", None),
    ];
    let mut built: BTreeSet<String> = BTreeSet::new();
    for arm in &arms {
        assert_declared("DeathReason", arm);
        built.extend(keys(arm).into_iter().filter(|member| member != "arm"));
    }
    let built: BTreeSet<&str> = built.iter().map(String::as_str).collect();
    assert_eq!(built, declared, "every member an arm is built with is declared, and none is declared that no arm builds");
    for member in ["reopened", "session", "fingerprint", "refused"] {
        assert!(declared.contains(member), "the restart arm's `{member}` is declared");
    }
    let reopened = sessions::restart_reason(Some(&entry), None);
    assert_eq!(
        (reopened["reopened"].as_bool(), reopened["session"].as_str(), reopened["fingerprint"].as_str(), reopened.get("refused")),
        (Some(true), Some(entry.reference.as_str()), Some(key.to_hex().as_str()), None),
        "the re-opened session's reference and its key: {reopened}"
    );
    let refused = sessions::restart_reason(None, Some("busy"));
    assert_eq!((refused["reopened"].as_bool(), refused.get("session"), refused.get("fingerprint"), refused["refused"].as_str()), (Some(false), None, None, Some("busy")), "{refused}");
    let not_reopened = sessions::restart_reason(None, None);
    assert_eq!(not_reopened, json!({"arm": "restart", "reopened": false}), "an arm that re-opens nothing names no session and no key");
    let member = |name: &str| shape("SessionOpened").unwrap().fields.iter().find(|f| f.name == name).map(|f| (f.required, f.ty));
    assert_eq!(member("fingerprint"), Some((true, "string | null")), "every `session` answer names its key, or null");
    assert_eq!(member("opened_at"), Some((false, "number")));
}

/// The board's `site` crosses with every member the wire names (skep #713).
///
/// A verdict whose `site` carries the wire's eight — `addr`, `index`,
/// `operand`, `region`, `slot`, `fault`, and an `arrangement_moved`'s
/// `as_of` and `current` — reaches the page's value with each, typed as the
/// board fills it and as the declaration spells it; a member the board
/// fills in another type, or the page could not read, crosses not at all
/// (the mutant that copies `addr` and `index` alone leaves the page reading
/// untyped members off the body, which the contract never promised).
#[test]
fn the_boards_site_crosses_with_every_member_the_wire_names() {
    let site = json!({"addr": "1.0.1.0.1", "index": 2, "operand": "first", "region": 1, "slot": 3, "fault": "not_ordinal_level", "as_of": 7, "current": 9, "other": true, "region_text": "x"});
    let body = json!({"resp": "rejected", "code": "arrangement_moved", "disposition": "permanent", "op": "insert", "site": site});
    let refused = Refusal::Board(Refused { status: 200, code: "arrangement_moved".into(), detail: None, op: Some("insert".into()), body }).to_value();
    assert_eq!(refused["site"], json!({"addr": "1.0.1.0.1", "index": 2, "operand": "first", "region": 1, "slot": 3, "fault": "not_ordinal_level", "as_of": 7, "current": 9}), "{refused}");
    let declared = shape("RefusedByBoard").unwrap().fields.iter().find(|f| f.name == "site").unwrap().ty;
    for member in ["addr?: string", "index?: number", "operand?: 'first' | 'second'", "region?: number", "slot?: number", "fault?: string", "as_of?: number", "current?: number"] {
        assert!(declared.contains(member), "the declaration spells `{member}`: {declared}");
    }
    let mistyped = Refusal::Board(Refused { status: 200, code: "x".into(), detail: None, op: None, body: json!({"site": {"addr": 7, "index": "2", "as_of": "7"}}) }).to_value();
    assert_eq!(mistyped["site"], json!({}), "a member of another type crosses not at all: {mistyped}");
}

/// Returns `n` as a card writes a figure: its digits grouped in threes.
fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (k, digit) in digits.chars().enumerate() {
        if k > 0 && (digits.len() - k).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// THE PRICE's CARD STATES THE BOARD's NUMBERS. Every figure the `Price`
/// shape's card states is the constant the board, or the client's shape
/// check, holds the term to, read back here: the two list caps, the body's
/// cap, and the five budgets a `publish_cost` answers — the positions', the
/// units', the reads', the entries' reads' and the bytes' — so a budget
/// that moves moves its card, and the card tells no caller a number the
/// board no longer holds (the mutant that leaves one figure stale names a
/// budget the board has left).
#[test]
fn the_prices_card_states_each_figure_as_its_constant_holds_it() {
    use skep_client::publication::{MAX_WIRE_ISPANS, MAX_WIRE_LIST};
    use skep_links::REQUEST_BODY_BYTES;
    const MIB: u64 = 1024 * 1024;
    let card = shape("Price").expect("the Price shape").doc;
    assert_eq!(MAX_WIRE_ISPANS, skep_arrangement::MAX_PLACED_ISPANS, "the premise: the client's cap on what one frame places is the board's");
    let stated = [
        format!("`ispans`, the `places` beside them and each draft's own in `also_places`, {} each, the board's number for what one frame places", grouped(MAX_WIRE_ISPANS as u64)),
        format!("`links`, `retract`, `read_with`, `originals`, `supersede`, `stretches` and `also`, {} each", grouped(MAX_WIRE_LIST as u64)),
        format!("`body` the signed body ({} MiB)", REQUEST_BODY_BYTES / MIB),
        format!("held to the positions budget the board answers ({})", grouped(skep_arrangement::MAX_REINSERTED_VALUES as u64)),
        format!("held to the units budget it answers ({})", grouped(skep_arrangement::MAX_REINSERTED_UNITS as u64)),
        format!("each held to the budget the board answers beside it ({} reads, {} MiB)", grouped(skep_links::MAX_PUBLICATION_READS as u64), skep_links::ReadPrice::BYTE_BUDGET / MIB),
        format!("which the board holds by itself to the entries' budget it answers ({} entry reads)", grouped(skep_links::MAX_PUBLICATION_ENTRY_READS as u64)),
    ];
    for figure in &stated {
        assert!(card.contains(figure.as_str()), "the Price card states `{figure}`: {card}");
    }
    assert_eq!(REQUEST_BODY_BYTES % MIB, 0, "the premise: the body's cap is whole mebibytes");
    assert_eq!(skep_links::ReadPrice::BYTE_BUDGET % MIB, 0, "the premise: the bytes' budget is whole mebibytes");
    // And no figure stands in the card but those: every count it writes —
    // a number grouped in threes, or one of mebibytes — is one of the seven
    // read back above.
    let read_back: BTreeSet<String> = stated.iter().flat_map(|figure| figures_of(figure)).collect();
    let written: BTreeSet<String> = figures_of(card).into_iter().collect();
    assert_eq!(written, read_back, "every figure of the card is read back from its constant");
    assert_eq!(read_back.len(), 7, "the premise: seven figures, no two alike but the two caps of 65,536, and the mebibytes: {read_back:?}");
}

/// Returns the figures `text` states: each number it writes grouped in
/// threes, and each it writes of mebibytes, with its unit.
fn figures_of(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(|c: char| c.is_ascii_digit()) {
        let run = &rest[start..];
        let end = run.find(|c: char| !(c.is_ascii_digit() || c == ',')).unwrap_or(run.len());
        let number = run[..end].trim_end_matches(',');
        if number.contains(',') {
            out.push(number.to_string());
        } else if run[number.len()..].starts_with(" MiB") {
            out.push(format!("{number} MiB"));
        }
        rest = &run[end.max(1)..];
    }
    out
}
