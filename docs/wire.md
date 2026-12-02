# skepd wire protocol

The HTTP/JSON contract between `skepd` and its clients. This document is
written for a client author who will never read the Rust; it is also
executable documentation — every fenced JSON example annotated with a
`<!-- wire: … -->` marker is asserted byte-for-byte-canonically by
`skep/crates/skepd/tests/it/wire_doc.rs`, so an example that drifts from the
daemon fails the build. (Two exceptions: the commit-stream event example is
asserted structurally — its framing, not its illustrative position — and
the change-feed examples are asserted against live daemon bytes in
`tests/it/changes.rs` with the `time` values normalized, the one field a live
daemon cannot reproduce; the bare-entry example is byte-exact.) The
keygen-from-seed rule (§The claim ceremony and credentials) — its formula,
recomputed from RFC 5869; its key and blob layout, rebuilt without the
signer; and its two vectors — is asserted against the KDF, each half's
keygen, the signer and the verify by
`skep/crates/skep-signature/tests/it/wire_doc.rs`.

The wire is in DEVELOPMENT: this document is the contract as it stands at
HEAD, and no compatibility with an earlier reading is promised.
Versioning begins at the first release.

## The model

One `skepd` process owns one world. Any number of local clients speak to it
concurrently; the daemon serializes writes internally and answers every read
from a consistent snapshot. At most `MAX_CONCURRENT_WRITES` (4) write
requests are admitted at once — the write permit pool, taken before the
credential lock and the guard — and the next is refused `503 write_busy`,
retry-class, nothing committed (§HTTP status codes). Every response reports
its position in the one committed log: writes carry `at` (the commit that
made them true), reads carry `as_of` (the snapshot they were answered from).
A write is acknowledged only after it is durable on disk.

### Endpoints

| Method & path    | Purpose                                                    |
|------------------|------------------------------------------------------------|
| `POST /session`  | Bind a principal — bare, or signed over a challenge; returns an opaque session token. |
| `GET /challenge` | Issue a signed-handshake nonce for a principal (§Sessions). |
| `POST /session/close` | End the presented session; idempotent `204` (§Sessions). |
| `POST /op`       | One operation frame in, one response document out.         |
| `POST /op-at`    | One **read** frame answered as of a committed position (§Reading history). |
| `GET /health`    | Liveness, current log position, and the head commit's time. |
| `GET /chain`     | The commit chain's value as of a committed position, `?at=N` (§Reading history). |
| `GET /events`    | Server-sent stream of committed positions (§The commit stream). |
| `GET /changes`   | The pull delta feed of committed writes, masked at the presented token's class (§The change feed). |
| `POST /blob/upload` | Create a blob upload — the PUT — declaring its length, with or without its first bytes; `GET` on the same path is the deposit read (§Media). |
| `PATCH /blob/upload/<id>` | Resume an upload from its offset; `GET` its progress; `DELETE` ends it (§Media). |
| `GET /blob?i=<address>` | THE FETCH — serve a picture's whole file by the I-address of its cell, gated as the read is; `HEAD` for the head alone (§Media). |
| `GET /`          | The embedded GUEST READER, one self-contained HTML file that presents no token and acts on nothing (only in `client` builds — the feature is default-off; §The other endpoints). |
| `GET /dump`      | Deterministic world dump; `?at=N` for a committed position (only in `observe` builds). |

There are no other routes; every known path additionally answers `OPTIONS`
— the CORS preflight (§Cross-origin access): the common one names `GET,
POST, OPTIONS`, the blob upload's family names its own four methods, and the
blob fetch `/blob` names its own two (`GET, HEAD, OPTIONS`). The daemon
listens on `--bind` (default `127.0.0.1`); a peer's loopback-ness is read
off the socket, whatever the bind (§Identity).

### Transport

One request per connection: every response carries `Connection: close`, so
a client opens a fresh connection per call. `GET /events` is the one
long-lived response — a single unbounded body, ended by the daemon (clean
close) at shutdown. `GET /blob?i=` is the one response the daemon STREAMS —
a whole file written chunk by chunk, its `Content-Length` the file's size —
and the one it may end by a RESET (TCP `SO_LINGER` zero) short of that
length rather than a clean close: a stream whose requester is re-resolved
away mid-transfer, or whose idle or transfer bound fires, is cut so no
client reads a truncated file as the whole (§Media, THE FETCH). HTTP/1.0 and 1.1 are accepted; request bodies ride
with `Content-Length` (absent means empty; `Transfer-Encoding` is refused
with `400 malformed_http`); `Expect: 100-continue` is honored. Bodies are
capped per route — **8 MiB** on the frame routes (`/op`, `/op-at`),
**64 MiB** on the blob upload's two body-carrying methods (`POST
/blob/upload`, `PATCH /blob/upload/<id>` — the per-file cap, a body that
STREAMS to disk one 64 KiB chunk at a time and never sits whole in memory,
§Media), **16 KiB** everywhere else, the family's other methods included
(the session bodies ride the small cap: a signed body under the production
key kind is about 7 KB, its `sig` the hybrid blob in hex — §Sessions): a
larger declared `Content-Length` is refused with `413 payload_too_large`
before any body byte is read. A streamed body is bounded in time by an
idle bound of 30 s renewed by any byte and a transfer bound of 10 minutes;
a connection cut by either keeps its upload at the bytes it had received
(§Media). Every other exchange runs under the transport's three
deadlines, 30 s each: the socket's read deadline and write deadline, per
call and renewed by any byte, bound SILENCE — a request whose bytes stall
that long is refused `400 malformed_http`, an answer whose reader stops
draining is dropped — and the transfer deadline, checked between socket
calls, bounds SLOWNESS: the request in (head and body) and the answer out
each have 30 s of their own, so a peer pacing one byte per interval is
refused rather than served for as long as it likes, a request not
delivered within its deadline answered `400 malformed_http` under the
reply's own deadline and an answer not taken within its dropped.
(`GET /events`, once open, is written under the write deadline per event
and no transfer deadline; the two blob routes' streamed bodies — the
upload's in, the fetch's out — run under the idle and transfer bounds
above instead.) The request HEAD — the request line and the headers — is
capped at **64 KiB**: a longer one is refused `400 malformed_http` with
the detail `request head exceeds the 65536-byte cap`, before the body is
read; frames ride in the body, under the caps above.

A FRAME THE DAEMON HAS RECEIVED IS APPLIED whatever became of its
connection: the request is read whole, then routed, and nothing between
the two looks at the socket — a write whose client closed before its
answer still waits its turn at the serialization lock, commits, is
recorded and announced, and the answer not taken is dropped as a stalled
reader's is. A client that lost its connection therefore never reads the
loss as the frame dropped: it re-asks under the request's `id`
(§Correlation and idempotency), or reads the board, before it sends the
write again.

THE LARGEST SINGLE ANSWER a reader must accept is the route's, and no one
figure bounds every route: `GET /blob?i=` streams one file up to the
per-file cap, **64 MiB**, its `Content-Length` the file's size and a RESET
the one end short of it; a `GET /changes` page carries at most **2 MiB**
of marshaled entries — the page byte budget, a page past it refused whole
with `400 malformed_changes` carrying `budget` and `fits` (§The change
feed) — under the page's own envelope of a few dozen bytes; a frame
answer on `/op` or `/op-at` is bounded in ITEMS where it is bounded at all
and in bytes by no constant of the daemon's — a delivery at
`MAX_DELIVERY_ITEMS` = 131072 items (§Content & provenance reads), an
endset or projection answer at `MAX_ANSWER_SPANS` = 65536 spans and a
compare report at `MAX_COMPARE_PAIRS` = 65536 pairs (§Rejection codes),
each item or span as large as the value or the addresses it carries, and
a list answer — the links or documents found, the claims, the grant rows,
the orphan preview — as long as the world makes it; `GET /dump` (`observe`
builds) is the whole world at the reader's class; and every other route
answers one JSON object of a few members or nothing (`204`), the deposit
read's listing the requester's own deposits and standing uploads (§Media).

### Identity — modes, principals, credentials

Identity has two layers. A **principal** (a small integer) is the account
system's actor: principal `0` is the bootstrap principal, which owns the
root of the namespace; any other principal must first be minted with a
`delegate` operation before its writes will be accepted by the stores.
Each distinct principal is its own account, so every write is attributed.
A **credential** is a public key enrolled for an account, of one of the
TWO `ALGS` kinds §The claim ceremony and credentials lists — the HYBRID
keys `mldsa65-ed25519` (ML-DSA-65 + Ed25519, 1,984 raw bytes; the
production kind) and `fndsa512-preview-ed25519` (FN-DSA-512 + Ed25519,
929 raw bytes; a preview) — each ONE key over one concatenated raw
value, the post-quantum key then the Ed25519 key. There is no classical
`ed25519` kind: every board is hybrid from its genesis, and tag `2`'s
token `fndsa512-ed25519` is reserved with no kind yet. Keys ride the wire
as lowercase hex of the raw key (3,968 and 1,858 hex), and a key is named
by its **fingerprint** — 64 lowercase hex of `SHA-256("skep-key-v1" ‖
be32-framed alg token ‖ be32-framed raw key)` — the flat form every
identity surface below emits (grouping is a client display convention).

The board is always in exactly one of three MODES, derived from two facts
`GET /health` publishes (`auth.claimant` and `auth.local_trust` — there
is deliberately no `mode` field; clients derive it from the pair):

* **UNCLAIMED** — no claimant yet. Bare sessions bind on loopback, and
  the write surface admits only the claim ceremony's own opening shape —
  everything else refuses `claim_first`, and the claim itself refuses
  `claim_residue` over a second top-level principal (§Credential
  refusals). Reads are open throughout.
* **CLAIMED-PERMISSIVE** — claimed, `--local-trust` on (the default). A
  bare session still binds on loopback: any local party may write as any
  principal. That is the default's disclosed cost, and the daemon warns
  about it at startup and again at the claim flip. Credential deposits,
  bare writes landing in the published world and a bare `register_node`
  still refuse (`signed_session_required`).
* **ENFORCING** — claimed, `--local-trust` off. Bare sessions are
  refused; only signed sessions write.

One write is admitted from ONE account's signed sessions and no other's,
in either claimed mode: `register_node` is the board's REGISTRAR's alone
— the claimant account's own principal in a signed session — and a
signed session of anyone else is refused `not_registrar` (§Credential
refusals, the registrar's gate).

The signed session is cryptographic identity — a challenge signed by a
key enrolled for the account the session authenticates against
(§Sessions). The bare session is **local trust**, a mode rather than the
whole model; the daemon binds `--bind` (default `127.0.0.1`), and a bare
session's loopback is the PEER's, read off the socket whatever the bind,
so a Remote peer's bare bind is refused in every mode.

**Ownership**: attribution gates. A write into a document's
space — its content arrangement or its link subspace — is accepted only
from the document's owner: the principal whose account is **exactly** the
document's account (the nearest registered account prefix of its address —
never mere prefix containment, so a parent account does not own a
sub-delegated account's documents and a sub-account does not own its
parent's). Anything else is the `not_owner` rejection with the failing
address in `site.addr`. Reads answer through the read predicate (§The read
predicate). The sanctioned way to
build on someone else's document is `version` (fork it into your own
account, content shared) and `copy` (transclude their content into your own
document) — proposing a change is forking, never editing in place.

### The read predicate

**Reads are class-gated**: every read answers through ONE predicate —
`readable(doc, principal) =
published(doc) ∨ principal ∈ owner_subtree(doc) ∨ grant_exists(doc,
principal)` — evaluated against the one committed snapshot the read is
answered from. The reader classes: the GUEST (no token, or a dead one)
sees published documents alone; a session principal additionally sees
every document of its own account, of the accounts above it and of the
accounts beneath it — the subtree runs BOTH WAYS (PUB-1.32), two prefix
compares, so a sub-account reads its parent account's drafts and a
parent account reads its sub-accounts' drafts, each transitively; a read
and never ownership (§Identity: a parent account still owns none of a
sub-account's documents); org members are siblings to each other and
read nothing of each other's, and the node-tier principal 0 — seated at
the node, above every account — is excluded by name and reads no draft
by subtree, by grant alone; a GRANT-HOLDER sees
what a grant record opens to it. A grant is an ordinary `make_link` in
the owner's doc 1: `ty` the grants class `1.1.0.1.0.1.0.3.90`, `from`
the content-prefix (a document, or an account — covering every document
under it, those minted later included), `to` the grantee account, or
empty for EVERY bound principal. Opening a draft to every bound principal
this way is PRIVASHING (PUB-5.108): the draft stays a draft, its readers
every account and never a guest, until revoked. A grant never opens
anything to the guest. A later grant whose `from` names an earlier grant's own address
revokes it, and a record whose `from` is anything else but a document or
an account — a grant already revoked, a revoking record, a node, a
version, any other address — is neither a grant nor a revocation: it
opens nothing and lifts no revocation. A grant homed anywhere but the
issuer's own doc 1, or issued by anyone but the document's owner, opens
nothing. And a grant opens only where the state it REPLACES is its
KEY's current one (PUB-5.15 (iv)): the key is the issuer, the
content-prefix and the grantee; a grant written with no `replaces`
member names the EMPTY state and opens only where no record of that key
has ever stood — no grant, live or revoked, and no revocation, a
retracted one still counting — and a re-share, written with `replaces`
naming the revocation it follows (§Links, `make_link`), opens only where
that revocation is the key's latest record. So a share REPLAYED after
its revocation — the same request re-sent, signature and all — opens
nothing, and neither does the duplicate of a grant that stands, a
re-share naming a revocation a later one has passed, or the second of two
re-shares naming one revocation: each is deposited and acknowledged, and
honored for nothing. The grant a revocation withdrew is never re-opened;
a re-share is a fresh grant beside it.

How a masked read answers:

* **A document argument you may not read is the `withheld` rejection**
  (§Rejections): `disposition` reorder, `site.addr` the document, no
  `detail`, ever. Every document argument of a read is consulted, in
  declaration order, before the read runs — save a `doc_metadata` list's,
  each consulted in its own entry's place, where the same `withheld`
  answers for that document and the list is answered. An UNREGISTERED
  address is never masked — it answers the store's own
  `doc_not_registered` — so a withheld answer is only ever a registered
  private document.
* **A result set is filtered** at your class: `find_links_v`,
  `find_links_ftt`, `count_v`, `count_ftt`, `window_v`, `window_ftt`,
  `count_v_by_home`, `find_links_v_history`, `retrieve_endsets`,
  `find_docs_containing` and `delete_orphans` answer the rows whose home
  you may read — the census counts the filtered set, the page turns over
  it, the count by home counts the readable homes, and the retracted-links
  read lists a retracted link by ITS home while the position of a
  retraction homed where you may not read still crosses on its row
  (§Link discovery reads).
* **A link address you may not read is absent**: `read_link` answers
  `link: null` in that address's entry, `follow_link` answers `{"err": "invalid"}`, `project` and
  `discoverable_from` answer `not_a_link` — exactly as a never-deposited
  address, never a distinct signal. Where a read carries both a document
  and a link address (`project`, `discoverable_from`), the document is
  consulted FIRST.
* **A delivery masks per ispan**: a published arrangement that windows a
  draft you may not read delivers the `withheld` item at that ispan's own
  position (§Value encodings); extents are never shrunk.
* **A line read masks per ispan too**: `line_numbers` counts NO line break
  of an ispan you may not read, and flags `masked` on each number such an ispan
  lies at or before, so its numbers are the ones you would count in the
  delivery you are served (§Content & provenance reads).
* The namespace reads (`next_account_prefix`, `principal_prefix`,
  `effective_owner`) are exempt — registry data, served to every class
  (AUTH-6.37) — and so is `key_set` (§Identity reads), which reads
  credential records alone, born published by law: PUB-6.50's rule, a
  surface exempt iff its answer is invariant across classes, and these
  four answer a guest and a bound principal byte-identically.
  `universal_grants` (§Grants) is NOT exempt and is no class scan either:
  it names no document and walks no link store, and it is gated by class
  at the door — every bound principal is answered the same rows, the
  guest `rows: []`, an answer and never a rejection (PUB-8.47,
  PUB-5.109). The lineage reads
  (`in_claims`, `out_claims`) are NOT: each takes the result-set filter
  at the claim's HOME (PUB-6.13) — a claim homed in a document you may
  not read is absent from the answer; `y`/`x` is a filter value, never
  a consulted address, and a shown claim's `old`/`new` are the addresses
  it names, as recorded.
* **The change feed is masked per entry** (§The change feed): an
  entry every one of whose `docs` you may not read is OMITTED from your
  page, and a shown entry's `docs` are REDUCED to the ones you may read;
  `limit`, `last` and `more` are computed over what you see. `/events` is
  untouched — positions are class-invariant.

The two publication reads take the consult too:
each document of `doc_metadata`'s `docs` and `edition_claims`'s `target`
are each a document argument — unreadable is `withheld`, unregistered is
`doc_not_registered`, a `doc_metadata` document's answered in that
document's own entry's place, the list answered (§The response envelope,
`doc_metadata`) — and `edition_claims` additionally filters its
result set at your class, dropping every claim whose HOME (the edition)
you may not read, so a draft edition's claim is invisible to a stranger
and listed for its owner (PUB-6.13).

The same predicate answers `/op-at` (against the HEAD's sets, §Reading
history) and the source gate of `publish` (§The publish shot and
head-float).

**Writes that READ a source take the same predicate** (PUB-6.23,
PUB-6.24): `copy`'s `specs[].source`, `version`'s
`d_src`, and every V-SPEC slot of `make_link` and of `edit_link`'s
successor are consulted at the write door, pre-dispatch, before any
content of the source is read. A source the session principal may not
read is the `withheld` rejection — `reorder`, `site.addr` the FIRST
unreadable source in declared order (`copy`'s specs by index; the link
writes' slots `from`, `to`, `ty`, specs by index within a slot), no
`detail`, ever. The gate is per ARGUMENT document and delivery stays per
ORIGIN: a principal MAY copy, fork or link from a PUBLIC document over ispans
whose origin is a draft it cannot read, and the minted document holds
those I-positions withheld to it exactly as the source does. ADDRESS-FORM
and I-SPAN slots (§Links (writes)) are ungated — an address is not secret
and needs no read to write, and an I-span is an address with a width:
nothing of the document an I-span names is read at the write, so naming
positions you cannot read tells you nothing of them (the read check,
§Links (writes)).
`fork` reads no source and takes no gate. The consult stands BEHIND the
destination's `not_owner`, MINT-FIRST, the publish-class gate
(§Credential refusals) and the model's in-place refusal
(PUB-6.36 slot 5 ahead of slot 6): a `copy` from a source you may not
read INTO a published destination you own answers `published_target`,
the door pre-evaluating the destination's publication state, in the
store's own bytes, before it consults the source — a session refused the
write is never told whether it may read the source (the store's own
refusal stands behind the door's). The consult stands ahead of the
store's read of the source; registration stands ahead of it too — an
unregistered source answers the
store's own `source_not_registered`, never `withheld`. The link-address
rule reaches the write side too:
`edit_link`'s `original` and `assert_sup`'s `old`/`new` homed in a
document you may not read answer the op's own `original_not_resident` /
`endpoint_not_resident` — exactly as for a never-deposited address, never
a `withheld` that confirms a draft-homed link exists (§Links (writes)).
`nullify`'s `target` takes no such rule; its ω-first order stands.

**The serving bound** (PUB-8.43): the wire serves the subtree clause,
the read-surface sweep above, the routed write refusals
(`published_target` and its two siblings), the write side's source
consult, the audit-view edition-claim lookup
(`edition_claims`, PUB-8.46) and the doc-metadata read (`doc_metadata`,
PUB-8.12) the client's own admission test needs. That interval is
CLOSED.

### Cross-origin access — a scope decision

Every response — every status, every endpoint, rejections and transport
errors included — carries `Access-Control-Allow-Origin: *` and
`Access-Control-Expose-Headers: Skepd-Session` (the death signal below
is not a CORS-safelisted response header; without the exposure a page on
a configured non-loopback origin could never read it). The
CLASS-VARYING routes carry two more:
`Cache-Control: no-store` and `Vary: Skepd-Session` ride every answer of
`POST /op`, `POST /op-at`, `GET /changes` and `GET /dump`, the blob
upload's family and the blob fetch `GET /blob?i=` — each a function of the
presented token's class and so neither stored nor served to another
requester. The fetch's admitted answer carries two more still, inert ones
over the bytes it serves: `X-Content-Type-Options: nosniff`, so no browser
reads a type off bytes the daemon declared none for, and
`Content-Security-Policy: sandbox`, so a file navigated to directly runs
nothing and reaches nothing of the daemon's origin (§Media, THE FETCH).
`GET /health` is class-invariant and carries neither of the varying pair;
`GET /events` carries its own `Cache-Control:
no-cache` (§The commit stream). `OPTIONS` on any known path — the
session endpoints included — answers the preflight:

```
OPTIONS /op
→ 204
Access-Control-Allow-Origin: *
Access-Control-Expose-Headers: Skepd-Session
Access-Control-Allow-Methods: GET, POST, OPTIONS
Access-Control-Allow-Headers: Content-Type, Skepd-Session
Access-Control-Max-Age: 86400
```

(`OPTIONS` on an unknown path is the ordinary 404.) The `*` is
deliberate, authentication notwithstanding. Reads are guest-free, and
neither credential is browser-ambient — the signed session binds its
origin inside the signature (no cookies; §Sessions), the bare bind — the
one ambient credential — is refused server-side when the request's
`Origin` header is not one the bare origin set answers for, and the
session token is 128 bits of CSPRNG output a foreign page cannot guess.
A narrower ACAO is declined: the foreign page's POST is fenced by the
daemon, not by what the browser lets it read back, and narrowing would
break local pages that only read.

### Sessions

The token is **32 lowercase hex** — 128 bits of fresh OS-CSPRNG output
minted per session open, never derived from process state. Admission is
strict: a presented header value that is not exactly 32 lowercase hex IS
no token — the request runs as a guest, nothing is closed, no signal is
sent. (A `prefix.suffix` token is refused.) Send it on
subsequent calls as the header:

```
Skepd-Session: 9f3a6c21d4b8e07a5c1b2d4e6f708192
```

**`POST /session`** accepts exactly three body forms. Anything else — an
unknown field, a missing member of the signed triple, a malformed value,
a `scope` that is not exactly `"content"` or that rides a bare body — is
`400 malformed_session_request` with a `detail`, and a 400 never spends a
nonce: a syntax fault costs no re-challenge.

*Bare* — `{"principal": 2}`. Honored only when ALL
of: the board is not ENFORCING (§Identity); the TCP peer is loopback;
and the request's `Origin` header, when present, parses as a canonical
origin in the **bare origin set** (§The claim ceremony and credentials;
`Origin: null` parses to nothing and refuses). Refusal is the one 401
below. A bare body carries no `scope`.

*Signed* — `{"principal": 2, "nonce": "<64 hex>", "origin":
"<origin>", "sig": "<6746 or 1460 hex>"}` — verified in every mode,
UNCLAIMED included. The fields are strict bytes: `origin` must arrive
already canonical (lowercase `scheme://host[:port]`, no path, no
trailing slash, the scheme's default port omitted), `nonce` is 64
LOWERCASE hex, and `sig` is THE HYBRID SIGNATURE BLOB in hex (case-free
— it is decoded, never framed): the post-quantum signature then the
Ed25519 signature, both over the signed bytes below, at exactly ONE of
the two key kinds' widths — **6,746 hex (3,373 bytes)** for an
`mldsa65-ed25519` key, **1,460 hex (730 bytes)** for an
`fndsa512-preview-ed25519` key. The width is the syntax check alone: a
`sig` of any other width — the 128 hex of a bare Ed25519 signature
included — is the 400 above with a `detail`, and the nonce survives.
The body carries NO `alg` member and names no key. The daemon
canonicalizes nothing on this path.

*Scoped signed* — `{"principal": 2, "nonce": "<64 hex>", "origin":
"<origin>", "scope": "content", "sig": "<6746 or 1460 hex>"}` — the signed form
carrying one more strict field. `scope` is OPTIONAL on the signed body
and takes exactly ONE value, the JSON string `"content"`: no other
value, no other type, no case variant, and no `full` spelling — a signed
body WITHOUT it is a FULL session, the form above byte for byte. It
opens a **content-scoped session**: a signed session of its principal
that reads, holds its draft visibility, writes content, publishes,
grants and closes exactly as a full session does, and CANNOT deposit,
retire or claim a credential — every credential-typed deposit from it
answers `credential_refused` with `content_session` (§Credential
refusals), whatever key opened it, an anchor key included. The scope is
the SIGNER's own declaration, inside the signed bytes (below), set once
at the opening and held for the session's life: the success answer does
not echo it (a client knows the scope it asked for), it is in no record,
and `GET /health` publishes nothing of it. A daemon that predates the
field answers a scoped body the 400 above, so a client asking for the
limit is never silently opened full.

The handshake starts at the challenge:

```
GET /challenge?principal=7
→ 200
{"nonce":"<64 lowercase hex>","principal":7,"ttl_ms":60000}
```

A nonce is issued for ANY principal — nothing about issuance is secret;
the burn is the credential. It lives 60 seconds (`ttl_ms` is a byte pin
of that constant) and is **single-use**: verification removes it
whether or not the signature validates, so a failed signed attempt
costs a fresh challenge. At most 4096 nonces are live at once; past the
cap the oldest is evicted. A malformed query is
`400 malformed_challenge`.

The signed bytes are VERSIONED, never extended in place. An UNSCOPED
body signs the v1 layout

```
"skep-session-v1" ‖ be32(|origin|)‖origin ‖ be32(|nonce|)‖nonce ‖ be32(|principal|)‖principal
```

and a SCOPED body the v2 layout — the same three fields, then the scope:

```
"skep-session-v2" ‖ be32(|origin|)‖origin ‖ be32(|nonce|)‖nonce ‖ be32(|principal|)‖principal ‖ be32(|scope|)‖scope
```

each over the body's OWN strings — `principal` as shortest ASCII decimal,
`scope` the body's own `content` bytes, `be32` the 4-byte big-endian byte
length. The daemon verifies a scoped body under the v2 bytes ONLY and an
unscoped body under the v1 bytes ONLY: the tag names the grammar, so a v1
signature never opens a scoped session and a v2 signature never opens an
unscoped one — either is a signature failure, the one 401 below, its
nonce spent. (The scope sits INSIDE the signed bytes because a limit the
signer did not sign could be lifted on the path by dropping the field.)
The v2 layout binds the same signers as v1. Under EITHER name the
signature is the hybrid blob: BOTH halves of the key sign these same
bytes — the post-quantum half, then the Ed25519 half — and no half opens
a session alone; there is no `skep-session-v3` or `-v4`. Sign with a
private key whose public key is enrolled for the account that
principal's session
AUTHENTICATES AGAINST: principal `0` signs with the CLAIMANT account's
keys (none exist while unclaimed); every other principal with its own
account's — or, where its own account holds NO enrolled key, with the
keys of the NEAREST ACCOUNT ABOVE it that does (an unseeded sub-account
opens against its holder's set, at every depth, until a genesis hands it
away; `key_set` still answers such an account its own, empty lists —
read it at the account, then at each account above, and take the first
that is not empty). Verification order: the origin must be in the
**signed origin set**; the nonce burns (unknown, expired,
wrong-principal and reused all die here, and the entry is gone either
way); the principal must name an account; **the blocked-prefix test** —
the daemon's operator may supply a list of blocked prefixes, and a
principal whose OWN account sits at or under one is refused here, its
nonce spent, BEFORE any key set is read or signature verified (the 403
below); the authenticating account's key set must be non-empty; then
every enrolled key is tried in fingerprint order, EACH UNDER ITS OWN
KIND — both halves of the blob verified over the signed bytes, the
Ed25519 half by strict verification, either failing failing; a blob
whose width is not that kind's simply fails under it — no cutoff, ever.
A well-formed blob no enrolled key verifies is the one 401 below.

**Every handshake failure OF THE CREDENTIAL — bare and signed alike —
answers the ONE auth transport error**, permanent, byte-identical across
causes, carrying no detail by design:

```
→ 401
{"error":"session_rejected"}
```

**The one exception, by status.** A signed body naming a principal whose
account sits at or under a BLOCKED PREFIX answers

```
→ 403
{"error":"prefix_blocked","record":"1.0.1.0.69.1"}
```

— never the 401, which is every failure of the credential: this party's
credential is not read. It is refused for what it is — an account under
a prefix the board's operator has listed — on public facts, and `record`
is the one datum the answer carries: the version address of the takedown
record the covering entry cites (the LONGEST covering prefix's, where
more than one covers), in the registry's global form, so a client reads
the ground at the board that homes it. The test is of the session's OWN
account — never of the account whose keys open it — so a prefix over
`X.1` covers a session as `X.1` and never reaches one as `X`. The 403 is
permanent until the operator LIFTS the entry: the nonce is spent and no
re-challenge is owed, and a garbage `sig` answers the same 403, the
signature never being reached. The list is the operator's configuration,
supplied at every start and re-issued while the daemon runs; it is in no
record and `/health` publishes nothing of it. An entry that would cover
the operator's own account — or, where the operator's account is
off-board (not under the node prefix the daemon was launched with,
`--node-prefix` in §The claim ceremony and credentials; with none
supplied every operator reads as this board's own and the test is off),
the account that writes this board's bindings — is ignored: the block
never reaches the hand that lifts it. The bare form is not
tested at the handshake; a bare session under a listed prefix dies at
its first presentation (below).

Success is the familiar answer — the token, and `principal` echoed so
the client can name its own account later via `principal_prefix`:

```
→ 200
{"principal":7,"session":"9f3a6c21d4b8e07a5c1b2d4e6f708192"}
```

Every successful `POST /session` mints a distinct session, principal
`0` included.

**`POST /session/close`** (token in `Skepd-Session`) → `204`,
idempotent. Closing a live session is a bare 204 — the close is the
caller's own act, so no signal rides it; presenting an unknown or
already-dead token answers 204 **with** the death signal below.

Rules:

* **Sessions can end before restart** — six ways: `POST
  /session/close`; a daemon restart (every token dies; a stale token
  then reads as unknown); **retirement** — a signed session dies when
  its establishing key leaves the enrolled set of the account it
  authenticated against; **a genesis** — a session opened against an
  account ABOVE its own (its own account holding no key) dies when the
  account it acts as is seeded, or any account between it and the one
  whose set it authenticated against, the giver's own sessions
  untouched; **a block** — a session, signed or bare, dies when the
  operator re-issues the blocked-prefix list with an entry covering its
  own account (a LIFT resurrects nothing: it admits the next handshake);
  and **mode** — a bare session's entry dies when the board is ENFORCING
  at presentation. Dead entries are evicted lazily, at the next
  presentation. There is no session TTL and no session cap.
* **The death signal.** When a token-accepting route is presented an
  UNKNOWN token, or a token whose entry is dead, the daemon closes the
  binding and the response carries the header `Skepd-Session: closed`
  — a read presenting a dead token is never silently a guest read. The
  token-accepting routes: `POST /op`, `POST /op-at`, `GET /changes`,
  `GET /dump`, `POST /session/close`, and `GET /events` — checked
  before the stream opens, the header written once on the stream head.
  `GET /health`, `GET /chain`, `GET /challenge`, `POST /session` and
  `GET /` are token-blind.
* **Refused-for-this-request is not death.** A LIVE bare session
  presented from a request whose `Origin` header falls outside the bare
  set (or from a non-loopback peer) runs that one request as a guest:
  the entry lives untouched and no header is sent.
* A request with **no token** (or an unparseable one) still gets a full
  answer: read operations run at GUEST class — a published document
  answers normally, a private draft is the `withheld` rejection (§The
  read predicate); write operations are rejected with code
  `unauthenticated` (permanent) — still the first gate in the write
  order, ahead of every credential token (§Credential refusals). That
  rejection is your signal to (re)open a session.
* The signal is additive: reads and writes are otherwise unchanged.

### The claim ceremony and credentials

Credential state is written THROUGH the ordinary link surface — no
write op of its own exists. A **credential deposit** is a `make_link` whose type
slot names one of three reserved credential type addresses — ghost
tumblers in subspace 3 of the same ghost document that carries the
reserved link classes; nothing is ever minted at them, and a resolved
content span can never equal them:

| Kind | Type address | Deposit shape |
|------|--------------|---------------|
| enroll | `1.1.0.1.0.1.0.3.1` | `from` = the record's positions (in the home's own space), `to` = the subject account (one address), homed in a **doc 1** — the subject's own for a holder act, its delegator's (the genesis registry) for the first seeding |
| retire | `1.1.0.1.0.1.0.3.2` | the same shape, homed in the subject's OWN doc 1 only — no ancestor retires a holder's keys |
| claim | `1.1.0.1.0.1.0.3.3` | `from` = the claiming account (one address), `to` = `[]`, no payload, homed in that account's doc 1 |

Deposit slots are **address-form only** (`{"addrs": […]}`): a V-spec
`from`/`to` refuses `resolved_from`, a credential-typed `emit` always
refuses `emit_not_make_link`, and a credential-typed `edit_link` always
refuses `resolved_from` (§Credential refusals). The home pin (RES-17):
a credential link homed in any document of its account other than
doc 1 refuses `not_doc_one`. The deposit class the insert door tests a
declared deposit's class type against holds enroll and retire beside
the registry's parsed rows — the binding, the endpoint and the
registration's deposit-carrying rows — its members stated once at
§Registry under §Operations, where the registry's own record grade is.

The records themselves are plain content. Write the record's bytes into
the home document first — the convention is ONE composite atom, so one
address names the whole record — then deposit a link whose `from` names
those positions (endset order, bytes concatenated; every named position
must be in the home's own space and occupied). A record is capped at
128 KiB and is ONE JSON OBJECT, admitted only in its canonical encoding:

```
{"type":"skep-enroll","keys":[{"alg":"mldsa65-ed25519","key":"<3968 hex public key>","anchor":true,"label":"<label>"},{"alg":"mldsa65-ed25519","key":"<3968 hex public key>","anchor":false}]}
```

```
{"type":"skep-retire","fingerprints":["<64 hex fingerprint>"]}
```

`type` is the record kind, byte-exact and keyed to the link's type slot;
`keys` (or `fingerprints`) is a non-empty array in the record's own
order; each key entry is `{alg, key, anchor, label?}` in that member
order — `anchor` a REQUIRED boolean marking an anchor key (the flag is
fixed for the fingerprint's lifetime), `label` OPTIONAL (present only
where a label exists, never empty, never containing a newline, and at
most 128 bytes of UTF-8, counted in bytes — a longer label is
`bad_record`, as any other grammar fault is). The
optional `sig` member, canonically LAST, is THE RECORD'S OWN SIGNATURE
(signed ops; the record grade, below): IGNORED by the fold whatever it
holds, and above the claim verified at the record's deposit — a record
carrying none is refused there. `alg` is an `ALGS` token, matched as bytes,
lowercase, and the token set is frozen (adding one is a coordinated
grammar upgrade): the two HYBRID tokens, each ONE entry over ONE
concatenated raw value — the post-quantum public key THEN the Ed25519
public key — with one fingerprint and one label per sheet:
`mldsa65-ed25519` (ML-DSA-65 + Ed25519, 1,952 + 32 = 1,984 bytes, 3,968
hex; the PRODUCTION kind, the marker tag `1`) and
`fndsa512-preview-ed25519` (FN-DSA-512 + Ed25519 under `fn-dsa` 0.4.0's
pre-standard format, 897 + 32 = 929 bytes, 1,858 hex; a PREVIEW, the
marker tag `3`, whose ENROLLMENT the daemon refuses unless launched with
`--allow-preview-keys` — §Credential refusals, `preview_key`). There is
no classical `ed25519` token: a record naming it is
`bad_record`; tag `2`'s token `fndsa512-ed25519` (the final FIPS 206 +
Ed25519) is RESERVED and has no kind yet. A hybrid entry opens sessions
(§Sessions) and signs entries (the `attest` member, §Operations) under
both halves; each tag names one exact, frozen verification rule and one
frozen keygen-from-seed rule, never edited — a change to what verifies,
or to what a seed derives, is a new tag and a new token. The canonical encoding pins members in schema order,
no whitespace outside strings, lowercase hex, the shortest JSON escapes
and no others, and no byte after the closing brace — a record is
admitted only where its bytes are that encoding of every member it
carries, `sig` included. An unparseable or non-canonical record makes
the deposit permanently inert — the daemon refuses it up front as
`malformed_payload:<sub>` (§Credential refusals).

**The record's own signature — the record grade** (signed ops, 2a).
ABOVE THE CLAIM on a claimed board, an enrolment or retirement record
carries in `sig` the hybrid signature blob in hex (the post-quantum
signature then the Ed25519 signature, as `attest` carries one; 6,746 hex
under tag `1`, 1,460 under tag `3` — the blob's width says the row, and
the record names no `alg` beside it), made by the WRITING HAND's key
over the entry frame under the `record` grammar:
`framed("skep-entry-v1", [alg, board, account, doc, "record", body])` —
`alg` the signing key's token, `board` the head document `H.1`'s
`(position, chain)` pair, `account` the HOME's account (the record's own
doc 1 belongs to it — the delegator's for a genesis, the subject's for a
holder act — never the acting session's), `doc` the home, `op` the token
`record` (a grammar token: no wire op spells it), and `body` FIVE rows in
this order: (1) the link's TYPE address as an address-form slot row of
one element; (2) the link's `to` slot as an address-form slot row — the
subject account, EMPTY at a targetless kind; (3) the `replaces` row —
one length-delimited group, EMPTY, since a credential deposit carries no
`replaces` member (below); (4) the LINEAGE row — the same form, EMPTY,
no lineage having forked; (5) the SIG-LESS CANONICAL RECORD — the record
with its `sig` member removed — as one length-delimited element. `from`
is no row: the atom's address does not exist when the `sig` is made. The
hand signs at THE GRADE THE ACT NEEDS: an ANCHOR of the set that opens
the home's account where the act is anchor-grade (an anchor retirement,
an anchor-flagged enrolment, a handoff — the `anchor_session_required`
cases, §Credential refusals), any enrolled key of that set otherwise.
Then the client inserts the atom (its `insert` takes no `attest`) and
deposits the `make_link` naming it, which carries no `attest` either:
the record's `sig` covers both positions, and the daemon VERIFIES it at
that `make_link` — the frame composed from the stored atom and the
link's own slots and address, the candidates the enrolled keys of the
set that opens the home's account as of the link's base, the anchors
alone at an anchor-grade act — refusing `attestation_required` where the
record carries no `sig` and `attestation_invalid:<cause>` where it
carries one no such key verifies (§Credential refusals). A record carried
into ANOTHER account's doc 1 on this board, or onto another board,
verifies under nothing: the frame names the home, its account and `H.1`.
A mirror composes the same bytes from the stored link and atom alone
(`read_link`, `retrieve_v`, `H.1`'s pair, `effective_owner` of the
home). At or below the claim nothing runs: the ceremony's own genesis
record carries no `sig`, and the claim deposit carries no record.

**The keygen-from-seed rule** each tag names, stated. ONE 32-byte seed —
the paper backup's 64 hex — derives both halves of a key, and neither
half is ever handed the seed itself: each half's own 32 bytes are

```
half_seed = HKDF-SHA-256(salt = "skep-kdf-v1", IKM = seed,
                         info = <alg token> ‖ 0x00 ‖ <half label>, L = 32)
```

with the half labels `ed25519` for the Ed25519 half and, for the
post-quantum half, `ml-dsa-65` under tag `1` and `fn-dsa-512` under tag
`3` — the token is in the `info`, so one seed derives different Ed25519
halves under the two tags. The Ed25519 half's 32 bytes are its private
key; the ML-DSA-65 half's are FIPS 204's ξ, its keygen
`ML-DSA.KeyGen_internal(ξ)`; the FN-DSA-512 half's are the one 32-byte
draw `fn-dsa` 0.4.0's keygen makes, and nothing else. The raw public key
is the post-quantum key THEN the Ed25519 key's 32 bytes; a signature blob
is the post-quantum signature THEN the Ed25519 signature's 64 bytes, both
over the same bytes, two fixed-width fields with no length prefix. The
vectors: the seed
`000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
derives, under tag `1` (`mldsa65-ed25519`), the key whose fingerprint is
`8c7d0b0e21969ffa5039ccebce2c857614740c3be9498ab8c697bc9320c30623`, and
under tag `3` (`fndsa512-preview-ed25519`), the key whose fingerprint is
`d38e5be29f0c62fe1a51cb09d00250ea18bfd2ba799536c0596077d1d1d65fca`.

**The ceremony** is the unclaimed board's one admitted write sequence
(worked end-to-end in §A first board): `delegate` from principal 0 →
the home mint (`create_new_document`, which becomes doc 1) → the record
`insert` into doc 1 (declared under the enroll type, `deposit:
"1.1.0.1.0.1.0.3.1"` — the home is published from birth, and a record
atom declared under its class's type is the deposit-class write it
admits, §Arrangement) → the genesis enroll deposit, its `ty` that same
type → the claim deposit.
The genesis deposit seeds the account's key set (the enrolled-set cap
does not bind it — though ONE genesis record names at most **16** keys, a
bound on the record and not on the set, past which it is refused
`too_many_enrolled` too, §Credential refusals — and the anchor gate is
exempt of THIS genesis — the seeding hand records the initial set, flags
included: a top-level
account's own genesis, with no keyed account above it; a genesis that
hands a SUB-account away is anchor-grade wherever the set that opens the
account holds an anchor, the hire, the spawn and a forked seat's
admission apart — AUTH-3.21, §Credential refusals); the claim deposit
flips the board claimed — first claim wins, permanently. Only a top-level
(bootstrap-delegated) account with a non-empty key set can claim. The
ceremony's convention signs the claim with a just-enrolled key, proving
custody before the flip; the unclaimed window itself admits the deposit
from a bare session too. THE CLAIM REFUSES OVER RESIDUE
(PUB-6.63): it is admitted only where the top-level account space holds
exactly one principal above the genesis floor — the one this ceremony's
own `delegate` minted — and refuses `claim_residue` otherwise
(§Credential refusals), so a board that a second hand's partial, or a
crashed ceremony's own retry, has left with two top-level principals is
claimable by nobody, and its one cure is re-genesis. A client can read
the same fact ahead of step 1 off `next_account_prefix` under node `1`,
which answers `1.0.1` on a board with no residue.

**Origins, and the claim-time drop.** Origins are configured at launch
(`--origin`, repeatable) and published verbatim by `GET /health`
(§The other endpoints); the canonical form is lowercase
`scheme://host[:port]`, no path, no trailing slash, the scheme's
default port omitted. Two sets derive from the config:

* the **bare set** — configured ∪ the three loopback defaults of the
  bound port (`http://127.0.0.1:P`, `http://[::1]:P`,
  `http://localhost:P`) — in every mode;
* the **signed set** — the bare set while unclaimed; **the configured
  origins alone** once claimed. The drop is the point: a signed
  handshake binds its origin inside the signature, and after the claim
  only origins the operator affirmatively configured are signable.

The empty-origins consequence: a board claimed with NO `--origin` has
an empty signed set, so **every signed session is refused** (the one
401) until the daemon is relaunched with an origin. The daemon says so
— at startup and again, unconditionally, at the claim flip it warns:
`board is claimed with no configured origin: signed_origins is empty
and every signed session will be refused`. Its two sibling warnings:
claimed with `--local-trust` still on (any loopback party may write as
any principal — CLAIMED-PERMISSIVE), and a configured loopback-host
origin naming a port the daemon is not bound to (re-issue the origin for
the bound port, at a restart, origins being read at start; no key strands
— a key is bound to no origin).

**The preview-key setting.** `--allow-preview-keys`, a DEV setting
beside `--local-trust` and off by default: with it the daemon admits the
ENROLLMENT of keys of the preview kind (`fndsa512-preview-ed25519`, the
marker tag `3`); without it every enrollment record naming one — a
genesis included — is refused `preview_key` (§Credential refusals). It
gates enrollment alone: verification of tag `3` stays compiled in, an
already-enrolled preview key opens sessions and signs entries as any
other, and the record grammar admits the token as syntax. A served board
is launched without it; the test fixtures run with it on. It is daemon
config, never board state, and `GET /health` publishes nothing of it.

**The node prefix.** `--node-prefix 1.N` (env `SKEPD_NODE_PREFIX`),
optional, names the board's full node prefix in the registry: a node
address under the root `1` — an org's `1.3`, a subnode's `1.3.2` —
never the root itself, and nothing under another first component. It
is EGRESS AND ASSERTION CONFIG (REG-1.69): per daemon, supplied at
launch as `--origin` is, in no record, journal, sidecar or fold, and
never a journaled genesis fact — a board carries on under a fresh
prefix by a reconfigure and restart (REG-1.70), the journal untouched.
What this daemon decides by it is TWO things. The blocked-prefix list's
off-board test (§Sessions) — whether the list's configured operator
account is an account of this board — runs against this prefix and
never against the local `1`, under which every address in the
registry's global form would read as this board's own. And a daemon
started at `1.1` is the REGISTRY ROOT, the registry's own board, by
that prefix alone (REG-1.69), which keeps its journal from genesis: it
starts under `--reclaim-journal never` alone, and under any other word
the start is refused before anything is served (REG-3.15). The
daemon's start-up log names the prefix in force or its absence; with
none supplied that test is off, every operator reads as on-board, and a
hosted board must supply one.

### Correlation and idempotency

The HTTP request/response exchange **is** the correlation envelope: the
answer to your `POST /op` is the response to that frame, and nothing else
rides in it. Responses never echo a request id.

The optional envelope field `"id"` is a **per-session idempotency key** (any
string, unique within your session). If a committed write's acknowledgment
is lost and you repeat the identical request with the same `id` on the same
session, the daemon returns the original acknowledgment instead of
re-executing — whole, its `at` the original's, and an `ack_addr` that
said `"committed": false` saying it again (§The response envelope). It
is a best-effort hint: it does not survive a daemon
restart, it is never applied to reads or rejections (a `reorder`/`retry`
reissue always re-executes), an `id` reused across different op kinds
misses, and a write answered `500 internal_panic` may have committed with
its acknowledgment never memoized, so its retry may re-execute (§HTTP
status codes). One credential-path difference: a credential deposit (§The
claim ceremony and credentials) rides its own per-session memo with the
same contract — the original acknowledgment, byte-identical, no
re-execution — except the hit is KIND-BLIND (`id` already ran on this
session) and the memo dies with its session, close included. On the
plain path the memo is read BEFORE the write is judged, under the same
locks the judgment takes: a retry of a committed `publish` that carried
deposits is answered its acknowledgment and is never refused for what
its own commit changed (§The publish shot and head-float, the
deposits).

THE `id` ANSWERS A PENDING FRAME. A re-ask under an `id` whose frame the
daemon has admitted and not yet answered — one still waiting at the
serialization lock behind another's commit, its connection closed or
not (§Transport) — WAITS at that lock for the first frame's turn and is
judged on the state it left: an acknowledgment is answered from the
memo, executing nothing, never a second execution queued behind the
first; a refusal is not memoized, so the re-ask is judged afresh on the
same state and meets the same refusal. The one gap is the `500` above: a
first frame that committed and was then answered `500 internal_panic`
left no memo, so a re-ask after it re-executes — which is why a client
reads the board before any re-send after a `500`, and never the memo
alone. A frame refused `arrangement_moved` (§Arrangement, the typed
state) is a refusal like any other: not memoized, so a re-send under
the same `id` — the same frame, or one re-typed against a fresh read —
is judged afresh. The memo is the best-effort hint it was: nothing here
survives a restart.

### HTTP status codes

`POST /op` returns **`200` whenever the daemon produced an operation
response — including every rejection**. The response document, not the HTTP
status, is the operation protocol; clients dispatch on the `resp` field.
Non-200 statuses are transport-level failures with a body of the shape
`{"error": "<name>", "detail": "…"?}`:

| Status | `error`                     | When                                    |
|--------|-----------------------------|-----------------------------------------|
| 400    | `malformed_session_request` | `POST /session` body is none of the three session forms (§Sessions); the nonce survives |
| 400    | `malformed_challenge`       | the `/challenge` query isn't `principal=<non-negative integer>` |
| 401    | `session_rejected`          | the `POST /session` handshake refused — one code for every failure of the credential, no detail (§Sessions) |
| 403    | `prefix_blocked`            | the `POST /session` signed body names a principal whose account sits at or under a prefix the operator has blocked; carries `record` — the takedown record's version address — and no `detail`; the nonce is spent; permanent until a lift (§Sessions) |
| 400    | `malformed_op_at`           | `POST /op-at` body isn't `{"at": n, "frame": {…}}` |
| 400    | `write_at_history`          | the `/op-at` frame is a write operation |
| 400    | `beyond_head`               | the position exceeds the committed head (carries `head`) |
| 400    | `not_a_position`            | the number is not a committed position (carries `nearest`) |
| 400    | `malformed_at`              | the `/dump` or `/chain` query isn't `at=<position>` (`/chain` requires it) |
| 400    | `malformed_changes`         | the `/changes` query isn't `since=<position>` with an optional in-range `limit`, an optional dotted-decimal `under`, and an optional `drafts=true|false` — or its `limit` names a page that would pass the page byte budget (carries `budget` and `fits`, §The change feed) |
| 400    | `malformed_http`            | the request is not the HTTP subset skepd speaks (bad head, chunked body, a body cut short) |
| 404    | `no_such_endpoint`          | unknown path (including `/dump` on a build without `observe` and `/` on a build without `client`) |
| 405    | `method_not_allowed`        | known path, wrong method                |
| 413    | `payload_too_large`         | the declared `Content-Length` exceeds the route's request-body cap — 8 MiB on the frame routes, 64 MiB on the blob upload's body-carrying methods, 16 KiB everywhere else (§Transport); or a blob upload's declared `length` exceeds the per-file cap (§Media) |
| 400    | `malformed_blob`            | a blob upload request's query or identifier is not the documented shape — `length=<bytes>` at the creation, `offset=<bytes>` at a resume, 32 lowercase hex in the path (§Media) |
| 403    | `upload_refused`            | the blob upload's session-layer gate: `detail` is `unauthenticated` (no live session), `claim_first` (the board is unclaimed), or `node_tier` (principal 0 of a node, which owns no documents) — before any body byte (§Media) |
| 404    | `no_upload`                 | the identifier names no upload of the requester's own — expired, ended, another's, or never minted: one answer (§Media) |
| 409    | `upload_held`               | another stream holds the upload; retry once that connection ends (§Media) |
| 409    | `upload_offset`             | a resume stated an offset other than the record's; carries `offset`, the record's (§Media) |
| 400    | `upload_length`             | the request's bytes would pass the upload's declared length; nothing taken (§Media) |
| 507    | `deposit_refused`           | the media gate refused the deposit: `scope` names `own`, `venue`, `floor` or `standing`, `ended` whether the upload was ended (refused as the body was written) or kept (refused before it), `offset` the bytes received (§Media) |
| 500    | `blob_io`                   | the blob store refused I/O; the upload stands at its last durable point (§Media) |
| 503    | `index_rebuilding`          | the cell index is being rebuilt from the board after an open, and this request is one of its three readers — the blob upload's creation or resume, or the deposit read; retry shortly (§Media) |
| 503    | `index_failed`              | the cell index's rebuild after an open DIED on its thread and the index FAILED for the life of the process, and this request is one of its three readers — the blob upload's creation or resume, or the deposit read; `detail` names the state and the act, a restart, the operator's: no second ask succeeds before it (§Media) |
| 503    | `feed_rebuilding`           | a `/changes` page that would reach a position the daemon is still making good behind the listener after an open — one a lost or torn `commits.log` left uncovered, or a bare position a lost or cut `feed-index.log` left unclassified, which the open no longer sorts before it serves — pages below and above the pending positions serve, and `/events` is untouched; retry shortly, as `history_busy` is — save where the walk's thread has died, which `detail` says: the positions then stay so until a restart, and no retry succeeds before it (§The change feed) |
| 404    | `no_value`                  | the blob fetch's `i` names an element position the document never minted (§Media, THE FETCH) |
| 404    | `not_a_cell`                | the fetch's `i` holds a value naming no media cell — prose, a def, a record of another kind (§Media, THE FETCH) |
| 404    | `unknown_cell_schema`       | the fetch's `i` holds a value naming a media kind under no schema this board reads — D13's halt (§Media, THE FETCH) |
| 404    | `blind_cell`                | the fetch's `i` holds a BLIND document's cell: its picture is its owner's, and this board holds no byte of it (§Media, THE FETCH) |
| 404    | `blob_missing`              | the fetch's cell names a hash the store has no file for; carries `hash` and `size`, the cell's (§Media, THE FETCH) |
| 404    | `blob_damaged`              | the fetch's file is not the deposit the cell names — the wrong length, or the wrong bytes under the right name; carries `hash` and `size` (§Media, THE FETCH) |
| 503    | `fetch_busy`                | all fetch permits are in use; retry shortly (§Media, THE FETCH) |
| 503    | `upload_busy`               | all upload permits are in use — the blob upload's creation or resume past the upload pool, before any body byte; retry shortly (§Media, THE PERMIT) |
| 410    | `history_reclaimed`         | the position (`/op-at`) predates retained history — never where the journal is kept whole (`--reclaim-journal never`) — or the `since` fence (`/changes`) lies below the first line the change feed's files hold — a hole an earlier build's compaction or an un-re-coverable lost region left, never the journal's reclamation, which the feed outlives (carries `floor` when known); an `/op-at` `doc_metadata` list is never refused so: each document it needed the position for answers the code in its entry's place, the list `200` (§Reading history) |
| 503    | `history_busy`              | all historical-reconstruction permits (`/op-at`, `/dump?at`, `/chain?at`) are in use; retry shortly; an `/op-at` `doc_metadata` list is never refused so: each document it needed the position for answers the code in its entry's place, the list `200` (§Reading history) |
| 503    | `scan_busy`                 | the class-scan bound refused the read — a `find_links_ftt`/`count_ftt`/`window_ftt` on `/op` whose four-set is a class scan (`ty` alone, all-`"any"`, or a `home` span that does not lie inside one document: at an account or the node, or reaching past the document it starts at or under) with every class-scan permit in use, or a `find_links_v`/`count_v`/`window_v`/`retrieve_endsets`/`delete_orphans` whose document still holds its two region reads after a bounded wait (2 ms at most) or whose board holds its six (§Link discovery reads); `detail` names the bound that refused — the class pool, the document's width or the ceiling — in one fixed sentence each, the three §Link discovery reads quotes; carries `op`; retry shortly |
| 503    | `write_busy`                | all write permits are in use — a write on `/op` past the write permit pool, refused before the credential lock and the guard are taken, nothing committed (§The model); carries `op`; retry shortly |
| 500    | `internal_panic`            | a handler bug; the daemon stays up. On `POST /op` the `500` is no verdict on a write, only its lost answer: the write may have committed before the panic — its position then on the change feed as a bare entry, its testimony lost (§The change feed) — or reached the journal with the kernel halting its write paths (`writes.halted` true, §The other endpoints), a restart then replaying it; or it committed nothing. Read the feed before reissuing it: its acknowledgment may never have reached the idempotency memo (§Correlation and idempotency) |
| 500    | `history_io` / `history_corrupt` | reading the journal for a historical position failed / found at-rest corruption; a history read's `history_io` carries one fixed `detail`, naming nothing on the daemon's host — no path, no file, no OS words |
| 500    | `no_journal`                | the daemon runs without a journal (in-memory mode); history is unavailable |

### Determinism

Response marshaling is canonical: object keys are emitted in sorted
(alphabetical) order, with no insignificant whitespace, and two marshals of
one response are byte-identical. Clients may hash or diff response bodies.
Request parsing is lenient about field order and accepts the documented
lenient forms (numbers for naturals, uppercase hex); the daemon's own output
always uses the canonical forms.

One pin rides beside the marshal: the **base determinism conditioning**
of the positioned reads. The byte-identity promises this document makes
— `/op-at` (same `at`, same frame), `GET /dump?at` (same `at`),
`GET /changes` (same `since`, same `limit`) — hold across repeats and
across daemon restarts **while the position, or the history behind the
fence, remains within retained history**. `GET /dump` conditions on one
term more (PUB-8.26): its bytes are a function of the world AND the
reader's class — the head's publication state, its grant state, and the
presented token's principal — so two dumps are byte-equal when those
agree, and a guest's dump differs from an owner's of the same world by
design. `GET /changes` takes the same term (PUB-8.26): a page is a
function of the journal, the sidecar, AND the reader's class — the head's
publication state (which only grows), its grant state, and the presented
token's principal — so two pages at one class agree byte for byte, across
repeats, restarts and daemons over one journal, and a guest's page
differs from an owner's of the same feed by design. The reclaim floor advances
between repeats; a position that has aged out answers
`410 history_reclaimed`, never different bytes. That conditioning is the
wire's own base; a surface that widens it states any further
conditioning terms of its own on top of it.

## Value encodings

**Tumblers and addresses** are dotted-decimal strings — `"1.1.0.1.0.2"` —
one decimal natural per component, zeros explicit, no leading zeros in
canonical form. An *address* is a tumbler that passes the address validator;
where a field is documented as an address, a non-address tumbler is a parse
failure.

**Naturals** (widths, V-position components) are unbounded, so they ride as
decimal **strings**: `"width": "3"`. On parse, a non-negative JSON integer
is also accepted; canonical output is always the string form.

**Machine-bounded integers** (`at`/`as_of` log positions, `slot`, `n`,
counts, principal ids) are plain JSON numbers. They are `u64` server-side,
and a value beyond 2^53 − 1 would lose precision in every
JavaScript-backed READER of the wire — the browser's guest reader among
them, which reads a number as a JSON number; the Rust frontend reads it
exactly. A log position or a count approaching that is unreachable in
practice: both are bounded by what a board has committed. A **principal
id** is not a count: it is a number a client CHOOSES (`delegate`'s
`new_id`), so the board bounds it where it is minted: `delegate` refuses a
`new_id` above 2^53 − 1 at the parse (§Namespace), and so registers no id a
client cannot read exactly.

**Spans** are `{"start": "<tumbler>", "width": "<tumbler>"}` — half-open
intervals of the tumbler order. A zero-width span is invalid and rejected at
parse. A depth-2 content V-span looks like
`{"start": "1.1", "width": "0.5"}`: subspace 1 (content), ordinal 1, five
elements.

**Span sets and endsets** are JSON arrays of spans, order preserved
verbatim.

**V-positions** are `{"subspace": "<nat>", "ordinal": "<nat>"}` (subspace 1
= content, 2 = links; ordinals are 1-based).

**V-specs** (a span of some document's arrangement) are
`{"source": "<address>", "span": {…}}`. **Specs** for `retrieve_v` are
`{"doc": "<address>", "span": {…}}`. **Regions** are
`{"doc": "<address>", "spans": [{…}, …]}`.

**Content values** carry granularity explicitly. The store holds
a sequence of *values*, each an opaque byte payload occupying **one
V-position**; a value's interior has no addresses of its own. The
substrate's text discipline is one single-byte value per position — the
granularity under which V-span widths measure exact bytes and any byte
range can be linked, partially transcluded, or compared. The wire defaults
to it and requires the coarse choice to be spelled out.

*Write forms* — each element of an `insert`'s `values` array is one of:

* `"str"` — one single-byte value per UTF-8 **byte** of the string.
  `"hello"` is five values at five positions; a two-byte character like `é`
  is two values.
* `{"hex": "<hex>"}` — one single-byte value per byte of the payload.
* `{"atom": "<str>"}` — a **single composite value** holding the string's
  UTF-8 bytes, at one position.
* `{"atom_hex": "<hex>"}` — a single composite value of those raw bytes, at
  one position.

Mixed arrays are legal and concatenate in order. `""` and `{"hex": ""}`
contribute zero values (vacuous in the array; an insert whose total is zero
values is still rejected by the store with `empty_content`). `{"atom": ""}`
and `{"atom_hex": ""}` are parse failures — a zero-byte atom is not
expressible. A one-byte atom is the same write as its per-byte form
(granularity distinguishes only multi-byte payloads) and canonicalizes to
it. Hex is lowercase canonically; uppercase parses.

**What a composite value does.** I-addresses are write-once, so a composite
value's interior bytes are **permanently unaddressable**: no link can ever
target inside it, no transclusion can carry part of it, and no compare can
align against its interior — for the value's whole lifetime, in every
document that ever transcludes it. That is the operation's meaning, not
advice; write an atom only for a payload that is indivisible in your data
model.

*Read form* (`delivery` items) — injective and canonical: two different
position-value sequences never render alike.

* A **maximal run of consecutive single-byte values** renders as ONE item —
  `{"content": "<str>"}` when the run's concatenated bytes are valid UTF-8
  (validity is judged on the whole run: per-byte values routinely
  concatenate into multi-byte UTF-8 characters), else `{"hex": "<hex>"}`.
* A **composite value** renders as its own item — `{"atom": "<str>"}` when
  its bytes are valid UTF-8, else `{"atom_hex": "<hex>"}` — exactly one
  value per item, never coalesced.
* A **link position** renders `{"ref": "<address>"}`.

* A **withheld ispan** renders `{"withheld": {"origin": "<address>",
  "width": "<nat>"}}`: an ispan the reading
  principal may not read, emitted at its OWN position rather than
  dropped — `origin` the ispan's origin DOCUMENT, `width` its position
  count. One item per withheld ISPAN: two non-contiguous withheld ispans,
  even from one origin, are two items, never one coalesced item of the
  summed width. Only `retrieve_v` emits it (the extent forms deliver no
  positions); a masked ispan is the reader's, not the named document's —
  a document the reader may not read at all is a `withheld` REJECTION
  (§Rejections), never a delivery.

* **An item kind you do not know** is no fault of the delivery: a client
  MUST NOT fail the read on it. Keep the item at its own place in the
  sequence — never dropped, never coalesced into a neighbour, the items
  after it still read — and show it as not rendered. A later delta adds
  position-preserving item kinds beside `withheld` (PUB-8.38), and such a
  kind carries its `width`, as `withheld` does, so a client's position
  count runs past it. The daemon stays strict about what it is SENT
  (§The request envelope); this is what a client does with what it is
  HANDED.

Count positions, not items: `{"content": "hello"}` spans five positions,
`{"atom": "hello"}` spans one.

The canonical *request* rendering (the form this document's examples are
asserted in) applies the same coalescing: maximal per-byte runs as one bare
string (or one `{"hex"}` when the run is not UTF-8), each composite value
as its atom form.

**Views** are `"audit"` (everything ever created), `"active"` (not
retracted), or `"default"`.

**Slot constraints** (in four-set queries) are `"any"` (unconstrained),
`"empty"` (constrained to nothing — annihilates the query), or a nonempty
span array. An empty array is the empty constraint and is read as
`"empty"`.

**Four-set descriptors** are `{"home": <slot>, "from": <slot>, "to":
<slot>, "ty": <slot>}` — all four required.

**Cursors** (windowed enumeration) are `null` (start) or a link address
(resume strictly past it). An absent `cur` field means `null`. The whole
continuation is the cursor value you hold; there is no server-side
iterator.

**Go-ons** (a paged read) are `{"at": <nat>, "surface": <address>,
"arranged_at": <position or null>}`: where a read cut short at a budget
goes on, and the ONE STATE its pages are of. `at` is where the next page
begins — the ordinal the first position not read sits at, in the span of
the region the page stopped in; `surface` the arrangement the page was answered
from — the address the read named, or the trunk head a bare published
document's readers floated to when the first page was read; and
`arranged_at` that arrangement's position as the page read it
(`doc_metadata`'s member of that name, asked of `surface`), `null` where
the board keeps none. A short page hands one back as `next`; the
continuation sends it back WHOLE under `cur`, the one member name a
continuation rides on this wire, and absent or `null` it is a first
page. The board holds no iterator here either: a continuation is
answered from what it carries — read from `surface`, wherever the
document's readers float by then, and for an arrangement that changes in
place, a draft's or a private document's, only while its `arranged_at`
is still the one sent, else refused with the page-moved code
(§Rejection codes), nothing answered. A published document's arrangement
and a version's take no in-place edit, only a deposit past their end, so
their continuation is answered whatever has landed since. THREE READS of
one document page so (§Link discovery reads) — `image`, `project` and
`discoverable_from` — each under a short page's own `resp`,
`image_page`, `project_page` and `discoverable_from_page`, beside the
`resp` it answers whole. `compare` pages over TWO OPERANDS (§Content &
provenance reads): its short page, `compare_page`, hands back one go-on
an operand, `{"rho1": <go-on>, "rho2": <go-on>}`, sent back whole under
`cur` as the others are. There `at` is a PLACE in the operand — the
positions its spans name, end to end in the order sent and counted from
1 — `surface` the arrangement read at that place, and `arranged_at` the
latest position among the arrangements the operand reads, so that
continuation is answered only while EVERY one of them stands as the
first page read it, a published one's among them. A page read at a past
position is the one place the board keeps something between two frames,
the position's reconstruction (§Reading history).

**Windows** are `{"batch": [addresses…], "exhausted": bool, "next":
cursor}` — `batch` in ascending address order; `exhausted: true` (a batch
shorter than `n`) is the terminal signal. A window asked for its links'
values answers `link_value_page` in place of a window: rows under
`links`, with `next` and `exhausted` beside them, and there `exhausted`
is said by the read and never told by the rows' count.

**Links** (read back raw) are `{"slots": [<endset>, …]}` — positional,
1-based on the wire: slot 1 = FROM, slot 2 = TO, slot 3 = TYPE.

**Ispans** (V→I images) are `{"i_start": "<address>", "width": "<nat>"}` —
`width` consecutive permanent I-addresses starting at `i_start`.

## The request envelope

A frame is a single JSON object:

```
{"op": "<name>", "id": "<idempotency key>"?, …operation arguments…}
```

`op` is the snake_case operation name. Unknown `op` values and **unknown or
misspelled fields are parse failures** — the daemon never silently ignores
part of a frame. A frame that fails to parse still gets exactly one
response: the `unparseable` rejection (see §Rejections).

## The response envelope

Every response is a single JSON object tagged by `resp`. The shapes, each
with its tested example:

**`ack`** — delete / copy / reinstate / rearrange succeeded, or an
`edit` or a `set_arrangement` that minted nothing; committed at `at`.

<!-- wire: response ack -->
```json
{"at":7,"resp":"ack"}
```

An `edit` or a `set_arrangement` that named a `head` the trunk has since
moved past carries `head_moved`, the trunk's current head (§Arrangement,
`edit`: the write landed all the same, recorded on the head
named, and this is the tell that a newer version stands); the member is
ABSENT where the head named is the trunk's head, and on every other
op's `ack`. A consumer reads it where present and dispatches on `resp`
and `at` as before:

<!-- wire: response ack_head_moved -->
```json
{"at":14,"head_moved":"1.0.1.0.1.3","resp":"ack"}
```

**`ack_addr`** — a write that minted (or found) an address:
create_new_document / insert (start address) / edit, where it minted
(the first address minted) / version / publish (the
member) / make_link / emit / nullify / assert_sup / fork / stage /
create_well_known_document / delegate / register_node. Not to be read
for `ack_edit`, below, which is `edit_link`'s: an `edit` answers `ack`
or `ack_addr`, never that.

<!-- wire: response ack_addr -->
```json
{"addr":"1.0.1.0.1.0.1.1","at":7,"resp":"ack_addr"}
```

An `edit` that minted and named a `head` the trunk has since moved past
carries `head_moved` beside the address, as its `ack` does where it
mints nothing; the member is ABSENT on every other `ack_addr`:

<!-- wire: response ack_addr_head_moved -->
```json
{"addr":"1.0.1.0.64.0.1.3","at":14,"head_moved":"1.0.1.0.1.3","resp":"ack_addr"}
```

A write that found its work done carries `committed`, `false`: an
`emit`, `nullify` or `assert_sup` answered with the incumbent it
deduplicated against (§Links (writes)), and a
`create_well_known_document` that found its slot's document standing
(§Namespace). Nothing committed: `addr` is the address that stands, and
`at` the position the call was judged at — the board's head then, where
some other write committed. A client counts no such `at` as a position
it wrote at: the `/changes` row there is that other write's. The member
is ABSENT on every `ack_addr` that committed:

<!-- wire: response ack_addr_committed_nothing -->
```json
{"addr":"1.0.1.0.2","at":9,"committed":false,"resp":"ack_addr"}
```

**`ack_edit`** — edit_link: the successor link and its supersession claim.

<!-- wire: response ack_edit -->
```json
{"at":7,"claim":"1.0.1.0.1.0.2.3","resp":"ack_edit","successor":"1.0.1.0.1.0.2.2"}
```

**`delivery`** — retrieve_v: items in submitted-spec order, granularity
intact (§Content values): a maximal run of single-byte values is one
`content` item (or `hex` when the run is not UTF-8), a composite value is
its own `atom`/`atom_hex` item, a link position is a `ref`. This example
delivers five per-byte positions and one link position:

<!-- wire: response delivery -->
```json
{"as_of":9,"items":[{"content":"hello"},{"ref":"1.0.1.0.1.0.2.1"}],"resp":"delivery"}
```

Two per-byte positions followed by one composite value — the atom is never
coalesced into the run beside it:

<!-- wire: response delivery_atom -->
```json
{"as_of":9,"items":[{"content":"hi"},{"atom":"chunk"}],"resp":"delivery"}
```

One readable per-byte position, then an ISPAN the reader may not read — a
withheld item at its own position, never coalesced:

<!-- wire: response delivery_withheld -->
```json
{"as_of":9,"items":[{"content":"a"},{"withheld":{"origin":"1.0.1.0.64","width":"3"}}],"resp":"delivery"}
```

**`i_delivery`** — retrieve_i (the read by identity): the positions
asked, in span order, at `delivery`'s granularity: one item per STRETCH
of them, `at` the stretch's first I-address, `width` its positions — a
natural, as every count rides the wire — and `value` what M4 holds
there. A maximal run of single-byte values is one `content` item (or
`hex` when the run is not UTF-8), whichever stored values hold the
bytes; a composite value is its own `atom`/`atom_hex` item, one position
wide, never coalesced into the run beside it; and a run of positions
holding no value — never minted, or link positions — is one item whose
`value` is `null`. No item runs from one span of the request into the
next, and the widths sum to the positions asked. The address of position
`k` of an item is `at` with `k` added to its last component, so a reader
that wants a value at an address it asked takes it by arithmetic. This
example answers two per-byte values, a composite value and three
positions holding nothing:

<!-- wire: response i_delivery -->
```json
{"as_of":9,"items":[{"at":"1.0.1.0.1.0.1.1","value":{"content":"hi"},"width":"2"},{"at":"1.0.1.0.1.0.1.3","value":{"atom":"chunk"},"width":"1"},{"at":"1.0.1.0.1.0.1.4","value":null,"width":"3"}],"resp":"i_delivery"}
```

**`frontier`** — content_frontier: `next`, the next unminted content
ordinal under the document — its mint count plus one — a natural as every
count rides the wire.

<!-- wire: response frontier -->
```json
{"as_of":9,"next":"5","resp":"frontier"}
```

**`line_numbers`** — line_numbers (§Content & provenance reads): the line
read's numbers, each a natural as every count rides the wire, each beside
`masked` — `true` where an ispan you may not read lies at or before what the
number numbers, its line breaks then counted nowhere. `positions` is one
`{line, masked}` for each position asked, and `lines` one `{start,
masked}` for each line asked — `start` the V-position the line begins at
— or `null`, in the line's own place, where the number names no line of
the document; both in request order, a repeated entry answered each time
it is asked. `count` is `{n, masked}`, the document's line count, always
present. This example asks position 3 and lines 2 and 9 of a document
holding `a`, a line break, `b`, a line break:

<!-- wire: response line_numbers -->
```json
{"as_of":9,"count":{"masked":false,"n":"2"},"lines":[{"masked":false,"start":{"ordinal":"3","subspace":"1"}},null],"positions":[{"line":"2","masked":false}],"resp":"line_numbers"}
```

The same request from a reader who may not read the ispan at that
document's first position: the ispan holds no line break here, so the
numbers agree, and it lies before every one of them, so each is flagged:

<!-- wire: response line_numbers_masked -->
```json
{"as_of":9,"count":{"masked":true,"n":"2"},"lines":[{"masked":true,"start":{"ordinal":"3","subspace":"1"}},null],"positions":[{"line":"2","masked":true}],"resp":"line_numbers"}
```

**`span_set`** — retrieve_doc_v_span / retrieve_doc_v_span_set / project,
and the last page of a projection read in pages.

<!-- wire: response span_set -->
```json
{"as_of":9,"resp":"span_set","set":[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}]}
```

**`project_page`** — project, cut short: the region resolves more ispans
than one page joins against the slot, and this is the page that fits.
`set` is the slot's footprint among the ispans the page read, in the
form the whole projection carries, EVERY ISPAN READ WHOLE — a page ends
at an ispan's reach, never inside one. `next` is the go-on (§Value
encodings, **Go-ons**): `at` the content ordinal the first ispan not
read sits at. The whole projection and a page carry the one member,
`set`, and are told apart by `resp` alone: a reader takes an answer for
the projection over its whole region only where its `resp` is
`span_set`, so it cannot take a first page for it.

<!-- wire: response project_page -->
```json
{"as_of":9,"next":{"arranged_at":7,"at":"6","surface":"1.0.1.0.64"},"resp":"project_page","set":[{"start":"1.1","width":"0.5"}]}
```

**`addrs`** — show_origin / find_docs_containing / find_links_v /
find_links_ftt.

<!-- wire: response addrs -->
```json
{"addrs":["1.0.1.0.1.0.2.1"],"as_of":9,"resp":"addrs"}
```

**`maybe_addr`** — next_account_prefix / principal_prefix. `addr` is always
present; `null` means absent/ineligible (not an error).

<!-- wire: response maybe_addr -->
```json
{"addr":"1.0.2","as_of":9,"resp":"maybe_addr"}
```

<!-- wire: response maybe_addr_none -->
```json
{"addr":null,"as_of":9,"resp":"maybe_addr"}
```

**`effective_owner`** — effective_owner (§Namespace): who owns the address
asked — `prefix` the LONGEST registered prefix containing it and
`principal` the principal seated there. Both are always present, carried
together, and `null` TOGETHER only where no registered principal's prefix
contains the address; the address is an allocated seat iff `prefix` equals
it (the row states the test).

<!-- wire: response effective_owner -->
```json
{"as_of":9,"prefix":"1.0.1","principal":900,"resp":"effective_owner"}
```

<!-- wire: response effective_owner_none -->
```json
{"as_of":9,"prefix":null,"principal":null,"resp":"effective_owner"}
```

**`count`** — count_v / count_ftt.

<!-- wire: response count -->
```json
{"as_of":9,"n":2,"resp":"count"}
```

**`page`** — window_v / window_ftt.

<!-- wire: response page -->
```json
{"as_of":9,"resp":"page","window":{"batch":["1.0.1.0.1.0.2.1"],"exhausted":true,"next":"1.0.1.0.1.0.2.1"}}
```

**`link_value_page`** — window_v / window_ftt asked `"values": true`: one
page of THE LINKS THEMSELVES, under a `resp` of its own, so a reader that
takes `page` for a window's answer never takes rows for addresses.
`links` holds one row a link, in ascending address order strictly past
the cursor — `a` the link's address; `link` the link as a `link_value`
entry carries one, every slot whole and none clipped; `at` the POSITION
of the commit that minted it, as `read_link`'s `at` is, `null` for a link
a build before the position map minted — and `next` and `exhausted` stand
beside the rows as a `page`'s window carries them, the cursor a link
address. A ROW IS WHAT `read_link` OF ITS ADDRESS ANSWERS you at this
`as_of`, less the time: no `time`, no `time_from` and no `retracted_at`,
which stay `read_link`'s. A row's `link` is NEVER `null`: a link homed
where you may not read is no row at all, so a page spells nothing of it,
and the count of its rows tells nothing of how many it left out (§The
read predicate). WHAT A PAGE PROMISES: the rows are a PREFIX of the batch
the plain window answers the same frame — the same links, in the same
order, under the same reader; there are at most 4,096 of them, whatever
`n` says; and the page ENDS BEFORE the row that would take the answer
past what a client reads of one, 8,454,144 bytes head and body, or its
rows past 65,536 spans in all — never a refusal, and never a clipped
slot. So `exhausted` is SAID here, never read off the rows' count: it is
`true` only where the read ran out of links, and `false` wherever a bound
ended the page, which then carries at least one row, its `next` the last
of them, the next page beginning with the row the bound stopped at. A
page shorter than `n` is the last one only where it says so — the one
place this page and `page` differ. Every member but `as_of` is taken over
the rows you may read, so none of them moves for a link you may not. One
refusal: where the single row a page would BEGIN with weighs more than an
answer may — one link of thousands of spans at very deep addresses — the
page is refused with the list reads' own code for an answer too large
(§Rejection codes), as a `read_link` of that one link is; step past it
with the plain window, and read it a slot at a time with `follow_link`.
This example's page of one row is the last:

<!-- wire: response link_value_page -->
```json
{"as_of":9,"exhausted":true,"links":[{"a":"1.0.1.0.1.0.2.1","at":7,"link":{"slots":[[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}],[{"start":"1.0.1.0.64.0.1.1","width":"0.0.0.0.0.0.0.6"}],[{"start":"1.0.1.0.65.0.1.1","width":"0.0.0.0.0.0.0.1"}]]}}],"next":"1.0.1.0.1.0.2.1","resp":"link_value_page"}
```

**`homes`** — count_v_by_home: one row per home counted, `home` the home
and `n` how many of its distinct active links touch the region, in
ascending address order, a row only for a home holding one; `exhausted`
`true` where the walk ended under the budget — the rows are every readable
home the request did not except — and `false` where their sum reached it,
the home that filled it counted whole and more homes possibly past it
(§Link discovery reads). This example counts two homes and ends under its
budget:

<!-- wire: response homes -->
```json
{"as_of":9,"exhausted":true,"homes":[{"home":"1.0.1.0.1","n":2},{"home":"1.0.1.0.64","n":1}],"resp":"homes"}
```

**`links`** — find_links_v_history: one window of the retracted-links
read, `links` one row per link in ascending address order strictly past
the cursor — `a` the link; `at` the POSITION of the commit that minted
it, as `read_link`'s `at` is, `null` for a link a build before the
position map minted; `retracted_at` the position of its EARLIEST
retraction across every home, `null` where the link is active and `null`
where every retraction of it predates the position map — and `next` and
`exhausted` as a `page`'s window carries them, the cursor a link address.
Positions only, no time: how old a link is stays `read_link`'s `time` at
the act. A retraction's address is never carried, so a link retracted
from a draft you may not read shows its retraction's position and nothing
of its home (§Link discovery reads). This example's window of two is
full: an active link beside one retracted at position 8:

<!-- wire: response links -->
```json
{"as_of":9,"exhausted":false,"links":[{"a":"1.0.1.0.1.0.2.1","at":5,"retracted_at":null},{"a":"1.0.1.0.1.0.2.2","at":6,"retracted_at":8}],"next":"1.0.1.0.1.0.2.2","resp":"links"}
```

**`endsets`** — retrieve_endsets: `(slot, endset)` pairs.

<!-- wire: response endsets -->
```json
{"as_of":9,"pairs":[{"endset":[{"start":"1.1","width":"0.5"}],"slot":1}],"resp":"endsets"}
```

**`ispans`** — image: the V→I image of the region — its positions in order,
never a set: an ispan the document places twice appears twice, at each place.
The whole image of the region, always: at most `MAX_IMAGE_ISPANS` = 4096
ispans, and the last page of an image read in pages.

<!-- wire: response ispans -->
```json
{"as_of":9,"ispans":[{"i_start":"1.0.1.0.1.0.1.1","width":"5"}],"resp":"ispans"}
```

**`image_page`** — image, cut short: the region resolves more than
`MAX_IMAGE_ISPANS` ispans, and this is the page that fits. `ispans` is its
first 4096 ispans, each `{"i_start", "width"}` in the form the whole image
carries, its V-position given by the order, EVERY ONE WHOLE — a
page ends at an ispan's reach, never inside one. `next` is the go-on (§Value
encodings, **Go-ons**): `at` the ordinal the first ispan not answered sits
at, `surface` the arrangement the page was read from and `arranged_at`
its position. The whole image and a page carry the one member, `ispans`,
and are told apart by `resp` alone: a reader takes an answer for the whole
image only where its `resp` is `ispans`, so it cannot take a first page —
`resp` `image_page`, its `next` beside its `ispans` — for the document.

<!-- wire: response image_page -->
```json
{"as_of":9,"ispans":[{"i_start":"1.0.1.0.1.0.1.1","width":"5"}],"next":{"arranged_at":7,"at":"6","surface":"1.0.1.0.1"},"resp":"image_page"}
```

**`bool`** — discoverable_from: the read's answer, `true` from the page
that finds a touch and `false` from the page that reads the region's
last ispan and finds none.

<!-- wire: response bool -->
```json
{"as_of":9,"resp":"bool","val":true}
```

**`discoverable_from_page`** — discoverable_from, cut short: the page
found no touch and the region holds more. It carries NO `val` — nothing
is found yet, and `false` is the last page's to say — so a reader cannot
take a page for the answer: only `next`, the go-on (§Value encodings,
**Go-ons**), `at` the ordinal the first ispan not read sits at, in the
content span or the link span the rest begins in (§Link discovery
reads).

<!-- wire: response discoverable_from_page -->
```json
{"as_of":9,"next":{"arranged_at":7,"at":"4097","surface":"1.0.1.0.1"},"resp":"discoverable_from_page"}
```

**`link_value`** — read_link: `links`, one entry an address the request
listed, in its order, each what a read of that one address answers — an
address named twice answered twice — and `as_of` once, the one position
the list was read at. Every address is answered in its place and none
fails the list. An entry's `link` is always present; `null` means no
link resides at that address. Beside it, THE LINK'S AGE, three members
always present: `at` is the POSITION of the commit that minted the link —
the same coordinate the `/changes` row for that commit carries as `at`,
and the one `/op-at` answers the link at (at `at − 1` the address is
`link: null`; at `at` it is the link) — kept IN THE WORLD, in the name
space's position map, so it is answered at any age, below the journal's
reclaim floor and after a lost feed alike; `time` is the daemon's
testimony of when that position committed, unix milliseconds, and
`time_from` says which testimony it is: `"feed"` where the change feed
holds the row for `at` — the row's own `time`, exact to the minute
(§The change feed, which is kept whole from genesis) — else `"anchor"`,
the `time` of the newest hourly `skep-time` record at or below `at` (§The
other endpoints, the time document), exact to the hour, which survives a
lost `commits.log` as checkpoint state. `time` and `time_from` are
`null` together where neither testimony holds a reading — a board
younger than an hour whose feed line is gone — and all three are `null`
where `link` is: a never-deposited address and a link homed where you
may not read are one absence (§The read predicate), and so is a link a
build before the position map minted. Served to whoever may read the
link, as the link is. And THE LINK'S STATE, a fifth member always
present: `retracted_at` is the POSITION of the link's EARLIEST
retraction — the least position among every record that retracted it,
whatever home each sits in, as `find_links_v_history`'s rows carry it
(§Link discovery reads) — and `null` for a link that stands. It is the
board's own word on the link, the tombstone a `publish` judges a
`retract` entry's target by, so IT IS HOW A CLIENT ASKS "ALREADY
RETRACTED", and never by a search: a `find_links_ftt` over the retraction
type aimed at the link matches by overlap, so it answers a link typed by
an ancestor of that type too — one such link aimed at the node answers it
for every link on the board — and it answers nothing for a link whose
retraction was itself retracted, which is retracted still, a retraction
restoring nothing. `retracted_at` is `null` wherever `link` is: a
retracted link homed where you may not read answers every member `null`,
the entry of an address no link was ever deposited at, so the member says
nothing a link's presence would. PUB-6.47's bound holds here as at the
history read: what crosses of a retraction homed where you may not read
— a draft-homed `nullify` of a public link, which the write admits — is
its commit position, on the link's own entry, and never its home, its
record or a byte of it, the record itself findable by `read_link` only
where you may read its home. A position and no time: how old a
retraction is stays its own record's `time`, where you may read it.
`null` too where every retraction of the link was minted by a build
before the position map; an entry so served cannot be told from an
active link's. The example's link was minted at 7, the row still
in the feed, and stands, read as a list of one:

<!-- wire: response link_value -->
```json
{"as_of":9,"links":[{"at":7,"link":{"slots":[[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}],[{"start":"1.0.1.0.64.0.1.1","width":"0.0.0.0.0.0.0.6"}],[{"start":"1.0.1.0.65.0.1.1","width":"0.0.0.0.0.0.0.1"}]]},"retracted_at":null,"time":1786838400047,"time_from":"feed"}],"resp":"link_value"}
```

<!-- wire: response link_value_null -->
```json
{"as_of":9,"links":[{"at":null,"link":null,"retracted_at":null,"time":null,"time_from":null}],"resp":"link_value"}
```

A list of two — the link above read after its retraction at 8, and an
address no link you may read holds, answered in its place:

<!-- wire: response link_value_two -->
```json
{"as_of":9,"links":[{"at":7,"link":{"slots":[[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}],[{"start":"1.0.1.0.64.0.1.1","width":"0.0.0.0.0.0.0.6"}],[{"start":"1.0.1.0.65.0.1.1","width":"0.0.0.0.0.0.0.1"}]]},"retracted_at":8,"time":1786838400047,"time_from":"feed"},{"at":null,"link":null,"retracted_at":null,"time":null,"time_from":null}],"resp":"link_value"}
```

**`follow`** — follow_link. The result is in-band because "empty endset"
and "no such link/slot" are *different defined answers*: `{"ok": [spans…]}`
(possibly empty) versus `{"err": "invalid"}`.

<!-- wire: response follow -->
```json
{"as_of":9,"resp":"follow","result":{"ok":[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}]}}
```

<!-- wire: response follow_invalid -->
```json
{"as_of":9,"resp":"follow","result":{"err":"invalid"}}
```

**`deletions`** — show_deletions: each half is the set of I-addresses
deleted from one document yet current in the other.

<!-- wire: response deletions -->
```json
{"as_of":9,"rep":{"a_with_b":["1.0.1.0.1.0.1.1"],"b_with_a":[]},"resp":"deletions"}
```

**`compare`** — compare: correspondences; each pair names a shared ispan of
`width` positions at `u1` in `d1` and `u2` in `d2`. The pairs stand in
ONE ORDER: by `d1`, `u1`, `d2`, `u2` and then `width` — addresses in
tumbler order, a position by its subspace and then its ordinal — the
pair's own five members, so two pairs the order does not separate are
the same pair. Also the last page of a compare read in pages.

<!-- wire: response compare -->
```json
{"as_of":9,"pairs":[{"d1":"1.0.1.0.1","d2":"1.0.1.0.64","u1":{"ordinal":"1","subspace":"1"},"u2":{"ordinal":"3","subspace":"1"},"width":"5"}],"resp":"compare"}
```

**`compare_page`** — compare, cut short: an operand resolves more than
`MAX_COMPARE_OPERAND_BLOCKS` = 4096 ispans, and this is one page of each
operand joined. `pairs` is that page's correspondences, each in the form
the whole report carries and in its order; `next` is one go-on an
operand (§Value encodings, **Go-ons**). The report and a page carry the
one member, `pairs`, and are told apart by `resp` alone: a reader takes
an answer for the whole report only where its `resp` is `compare`, so it
cannot take a first page for it.

<!-- wire: response compare_page -->
```json
{"as_of":9,"next":{"rho1":{"arranged_at":7,"at":"1","surface":"1.0.1.0.1"},"rho2":{"arranged_at":8,"at":"4097","surface":"1.0.1.0.64"}},"pairs":[{"d1":"1.0.1.0.1","d2":"1.0.1.0.64","u1":{"ordinal":"1","subspace":"1"},"u2":{"ordinal":"3","subspace":"1"},"width":"5"}],"resp":"compare_page"}
```

**`orphans`** — delete_orphans: the links the proposed delete would orphan
in that document (a preview; nothing is written).

<!-- wire: response orphans -->
```json
{"as_of":9,"orphaned":["1.0.1.0.1.0.2.1"],"resp":"orphans"}
```

**`claims`** — in_claims / out_claims: supersession lineage records.

<!-- wire: response claims -->
```json
{"as_of":9,"claims":[{"active":true,"claim":"1.0.1.0.1.0.2.3","home":"1.0.1.0.1","new":"1.0.1.0.1.0.2.2","old":"1.0.1.0.1.0.2.1"}],"resp":"claims"}
```

**`doc_metadata`** — doc_metadata (§Namespace): `docs`, one entry a
document the request listed, in its order — an address named twice
answered twice — and `as_of` once, the one position the list was read
at. A document read answers its METADATA, below. A document refused
answers, in its place, the refusal a read of it alone answers less `resp`
and `op`, which the answer and the request say: its `code`, its
`disposition`, and `site` and `detail` where that refusal carries them —
`withheld` for a document you may not read (`reorder`, `site.addr` the
document, no `detail`), `doc_not_registered` for an address no document
holds — and the list is answered: no entry fails it. The METADATA is the
publication state a
client's own admission tests need, and the shot terms a verifier of a
member's entry signature needs. `doc` is the trunk document the
argument projects to (a version member answers its document's state);
`head` is THE NEWEST MEMBER OF THAT DOCUMENT'S CHAIN — the trunk member
`D.k` of the greatest `k`, the member a head-moving `publish` lands
after — the same whichever address of the document is named, a member
or a daughter among them, `null` while the chain holds no member, and on
`/op-at` the head as it stood at the position; a reader finds a
document's newest version in this one read, never by asking member after
member, and an entry refused in its place carries none;
`published` its publication bit; `owner` its owner account (always
present for a registered document); `birth` its birth version `D.1` and
`birth_extent` that version's BIRTH CONTENT — the content `D.1` was
minted with, the leading ispans of its arrangement at the mint, counted; a
deposit is no part of it — both present together once the document has a
chain member and both `null` before it. `birth_extent` is FROZEN at the
mint (PUB-3.19): while `D.1` is still the chain's head a declared
deposit appends to its arrangement (`insert`, §Arrangement), so its
arranged content count grows and this value does not — the same at every
later position, on `/op-at` as on `/op` — and a client subtracts
nothing. A `publish` with NO ispans journals its placing record all the
same, so a birth version born EMPTY that way answers `0` for good; no
conforming mint is empty.

`placed`, `base_extent`, `shot_base` and `stretches` are THE SHOT TERMS
OF THE ADDRESS NAMED (signed ops; the design record's D25, arm (c′)),
and `chain_depth` stands beside them: asked of
a version member the `publish` shot minted, `placed` is the number of
content positions the shot's client runs covered, `base_extent` is the
shot's own
`base_extent`, the positions of its base the staged copy took, and
`shot_base` is the shot's own `base`, the member or memberless document
the shot was made against, as the board RECORDED it at the shot.
`stretches` is THE SHOT's STRETCH LIST IN THE MEMBER's TERMS: `null` for
a member whose shot named none — the whole form, positions `1` through
`placed` of the member the client's ispans and the base's carried tail
following them — and else a list of `{"start", "width", "placed"}`,
decimal strings, one entry per stretch the request named, in its order:
`width` positions of the base from `start` on were replaced by `placed`
positions of the shot's ispans — the request's `count` of ispans read as the
positions those ispans hold, which is what a member can be read back by,
its ispan boundaries being the arrangement's and never the request's. The
positions the client placed are then THE STRETCHES' IMAGES in the
member: each stretch's `placed` positions open at its `start` plus the
positions the stretches before it placed, less the widths they
replaced; `placed` is their sum; and between and past the images stand
the base's own positions, its carried tail among them. `chain_depth` is
THE DEPTH OF THE MEMBER's CHAIN OF BASES, a number: how many shots that
named `stretches` stand between the member and the nearest base none
minted — `0` for a member of a shot that named none, and for one that
named them one more than its base's, a base no shot minted counting
`0`. It is how many changes a verifier of the member's WHOLE arrangement
composes before it meets one spelled whole, each a signature, a
`doc_metadata` read and the ispans of one change. The board enforces no
bound on it: a lander keeps it under one of its own by sending the
whole form with its base once in so many landings (the client library's
landers once in 64), and a member past any bound verifies as every
other does, by a longer walk.
`base_extent` and `shot_base` are `null` together for a member the
birth shape minted (no base — the `null`s ARE the birth bit, and there
`placed` is the birth extent). All five are `null` where the address
named carries no terms: the trunk document itself, a birth version an
owned `version` minted, a member minted before the record carried them.
Journaled in the shot's own placing record, so they ride the commit
chain, every checkpoint and every replica. With the member's ispans they
are everything a reader needs to re-compose the `publish` signature's
frame (§Arrangement, `publish`): the stretch row is `stretches`, absent
where it is `null`, and the base group is `shot_base` with
`base_extent` — the recorded base, never one read off the member's
address, which does not name it in every case: a draft begun from the
memberless document `D` and published once `D.1` stands lands as
`D.1`'s daughter `D.1.k`, and its `shot_base` is `D`.

`source` is THE SOURCE OF THE ADDRESS NAMED: the address whose
arrangement a `version` snapshotted into it at the mint — the version
member where `d_src` had a chain (its head, pinned then, or the member
`d_src` named), the bare document where it had none — or a `stage`
copied into it (§Namespace): the member or memberless document staged
from, or the draft an alternative was made from; and `null` where
neither minted the address named: the trunk document itself, a member a
`publish` shot minted, a document `create_new_document` or `fork`
minted. It is answered for an owned version, a cross-owner fork and a
staged draft alike, ONE HOP — a fork of a fork names the fork it was
taken from, an alternative of an alternative the alternative — and the
same at every position from the mint on. It is kept in the board's
state, so it outlives the journal entry that recorded it, and it is
served to every reader who may read the address named, whether or not
they may read the source: an address is not secret, and a reader who
wants more of the source asks the source under its own gate. A merge of
a cross-account fork takes the fork's anchor (the merge record's case
(j)) from where the board records it standing: its `base` where the
board records one — a staged draft, whose base each landing into it
moves — else this source, where it names the trunk being merged or a
member of its chain.

`source_copied` is beside it, `null` exactly where `source` is: the
number of content positions of the source the copy took, a decimal
string, noted at the mint and never moved. A source that is a trunk's
head or a memberless edition keeps growing by declared deposits after
the copy, and this count stays where the copy ended: it says how much of
the source the document held at its mint. For a staged draft it is the
count its own copy took: the recorded base's `base_copied` at the stage
where the draft was staged from a published surface, and its source
draft's whole count where it is an alternative, whose `base_copied` is
inherited; it stays put when the draft's publications or landings move
`base_copied`. It is the document's own content count at its mint, so
it tells a reader of the address named nothing of the source that
document did not hold, and is served as `source` is.

`base` and `base_copied` are THE DRAFT BASE OF THE ADDRESS NAMED (the
staging act, `stage` in §Namespace): `base` the member — or the
memberless document — the draft's next publication lands after, as the
board records it, and `base_copied` the number of content positions the
copy took of it, a decimal string. Recorded by the `stage` that minted
the draft — the surface copied at its count, measured at the commit, or
an alternative's inherited base — and MOVED by every `publish` naming the
draft as its rendering `draft` that is the draft's own publication: `base`
to the member the shot minted and `base_copied` to that member's whole
count, so the next publication lands after it and `base_copied` is the
`base_extent` a shot off that base carries — a `publish` setting
`keep_base` (§Arrangement, `publish`) moves neither, the draft standing
behind the member it published; and by every `set_arrangement` naming
a `base` to record (§Arrangement): `base` and `base_copied` to the pair
the frame named —
the head a merge was composed on at the extent read, or the old base an
undo restores. Both `null` where the board records no base: a document
`create_new_document` or `fork` minted and never published as a draft,
an alternative of a draft the board held no base for, a version member,
the trunk itself; a draft whose own first publication minted its edition
gains that edition's first member as its base at the shot. Kept in the
board's state and carried by every checkpoint, so `/op-at` answers it as
of any position — the base that stood there, whatever later publications
and landings moved it to — and served to every reader who may read the
draft, as `source` is — never read off a record the client wrote and
never the trunk's head where the board records none.

`merge` is THE MERGE THE DRAFT CARRIES, the marker beside the base: an
object `{"sides": [addresses], "head": <address>, "head_copied": <nat>,
"at": <position>}` — `sides` the sides merged, by address, possibly empty
(the draft itself was the side); `head` the version the merge was
composed on and `head_copied` that version's content count AS READ at
the compose, which is what the base beside it records; `at` the position
of the commit that first put the marker on THIS document — a landing's,
or a stage's for an inherited marker — kept when a `set_arrangement`
puts the marker back after a take-back (`merge.at`, §Arrangement) — or
`null` where the draft carries no merge. It TRAVELS WITH THE BASE: set
or cleared by a `set_arrangement` that names a `base` (set where the
frame carries `merge`, cleared where it does not — the undo's shape),
PUT BACK as it stood by one whose `merge` names the marker's `at`,
INHERITED by a
`stage` of a marked draft beside the base it inherits, with `at` the
stage's own position — the position the marker was put on the
alternative, so an undo of the alternative that reads before `at` (the
`nearest` `/op-at` answers for `at − 1`, which lies inside the stage's
one commit) reads before the alternative's own mint — CLEARED by the
`publish` that moves the base (the merge is the member's now), and
untouched by every write
that leaves the base untouched, a plain `set_arrangement` naming no
`base`, the publication's re-window of an `also` draft and a `publish`
setting `keep_base` among them.
Its content is the client's statement, as the shot's `base` is: the
board checks that the head is a registered member of the draft's chain
and nothing against the ispans. Served as `base` is; a client that decodes neither `base` nor
`merge` ignores both.

`own_count` is THE ADDRESS NAMED'S OWN CONTENT COUNT, a decimal string,
always present: the number of content positions in the arrangement of
the address itself, never floated to a head (§The publish shot and
head-float, head-float). For a version member, a draft or a private
document it is that document's own count. For a bare published document
whose chain has a member it is the count of the arrangement the document
held before its first version — what its declared deposits placed while
it had no member — frozen since that version's mint, since a published
document refuses every in-place edit and a later deposit lands in the
head. That arrangement is what a draft begun before version 1 was copied
from, and what a shot naming the bare document as its base reads
`base_extent` against; `image` and a `compare` region carrying `own`
read it (§Link discovery reads, §Content & provenance reads). On most
documents it is `"0"`: a published document is born empty and holds
words of its own only by a declared deposit before its first version, so
a client reads the arrangement only where this count is above `0`. Its
cost is a sum over the address's content ispans, as the content extent of
`retrieve_doc_v_span_set` is. Served as `source` is.

`arranged_at` is THE POSITION THE TEXT A READER OF THE ADDRESS NAMED
READS LAST CHANGED AT, a number as `at` and `as_of` are: the commit
position of the last placement, removal, rearrangement or shot into that
arrangement, or of the `version` or `stage` that minted it; a link write
homed in the document never moves it. It is the one member of this
response that FLOATS (§The publish shot and head-float, head-float): a
version member, a private document and a published document with no
member yet answer their own entry, and a bare published document whose
chain has a member answers its trunk head's, so a new head, or a
declared deposit landing in the head, moves it. A client holding a
position `p` reads `arranged_at > p` as that text having changed since
`p`. It is the entry the typed state is checked against (§Arrangement,
the typed state) for an owner's in-place edit or `set_arrangement` of a
draft and for a declared deposit naming the bare document or its head:
a frame whose `as_of` is at or past it passes that check, and one below
it is refused — `arrangement_moved`, its `site.current` this entry,
wherever no refusal standing ahead of the typed state answers first. A
deposit naming an older member is checked against the head's entry,
which the bare document answers. `null` where the board keeps no entry —
a document never arranged since its mint (one `create_new_document` or
`fork` minted and nobody has edited), or one a build before the position
map minted and nothing has arranged since — and then no frame is refused
for its typed state. Kept in the board's state, so `/op-at` answers it
as of any position. Served as `source` is.

`at`, `time` and `time_from` are THE AGE OF THE ADDRESS NAMED, exactly as
`link_value` carries a link's: `at` the position of the commit that
minted it — a version member answers ITS OWN mint, not its document's,
so a `version`'s member and a `publish` shot's member each date
themselves, and the trunk document dates its own creation — kept in the
board's state, so it is answered at any age and `/op-at` at `at − 1`
answers the address `doc_not_registered`; `time` the daemon's testimony
of when that position committed and `time_from` which testimony,
`"feed"` (the `/changes` row's own `time`, the exact source) or
`"anchor"` (the newest hourly `skep-time` record at or below `at`),
`null` together where neither holds a reading; and `at` `null` — the two
with it — for an address a build before the position map minted. Served
to whoever may read the address named, as `source` is. The system
account's four seeded documents answer `at: 0`, the genesis coordinate,
with no time.

Each example below is a list of one. This one is asked of the birth
version `1.0.1.0.1.1`, which a shot
placing five positions minted from the memberless document taken at
three — its `shot_base` that document — a shot member, so `source` is
`null` and the board records no base for it, its own arrangement the
five positions the shot placed — the shot at 7, which is both its `at`
and its `arranged_at`, its row still in the feed:

<!-- wire: response doc_metadata -->
```json
{"as_of":9,"docs":[{"arranged_at":7,"at":7,"base":null,"base_copied":null,"base_extent":"3","birth":"1.0.1.0.1.1","birth_extent":"5","chain_depth":0,"doc":"1.0.1.0.1","head":"1.0.1.0.1.1","merge":null,"own_count":"5","owner":"1.0.1","placed":"5","published":true,"shot_base":"1.0.1.0.1","source":null,"source_copied":null,"stretches":null,"time":1786838400047,"time_from":"feed"}],"resp":"doc_metadata"}
```

The trunk's second member, asked by its own address after a shot at 12
that named its change against the birth version — its fourth position
replaced by two of the shot's own, so `placed` is 2 and `stretches`
says where they stand; `base_extent` is the five positions the copy
took and `shot_base` the birth version; the member is one deep in its
chain of bases, its base a whole arrangement's; and it holds six
positions, the base's five with the one replaced by two:

<!-- wire: response doc_metadata_change -->
```json
{"as_of":13,"docs":[{"arranged_at":12,"at":12,"base":null,"base_copied":null,"base_extent":"5","birth":"1.0.1.0.1.1","birth_extent":"5","chain_depth":1,"doc":"1.0.1.0.1","head":"1.0.1.0.1.2","merge":null,"own_count":"6","owner":"1.0.1","placed":"2","published":true,"shot_base":"1.0.1.0.1.1","source":null,"source_copied":null,"stretches":[{"placed":"2","start":"4","width":"1"}],"time":1786838400061,"time_from":"feed"}],"resp":"doc_metadata"}
```

A private draft the staging act minted at 8 off that birth version —
`source` the member copied and `source_copied` the five positions the
copy took, `base` that member and `base_copied` the same five, so a
`publish` off it carries `base_extent` 5, its own count the same five,
and its arrangement last changed by that stage, so `arranged_at` is 8
too — whose feed line is gone, dated by the hour's anchor:

<!-- wire: response doc_metadata_unborn -->
```json
{"as_of":9,"docs":[{"arranged_at":8,"at":8,"base":"1.0.1.0.1.1","base_copied":"5","base_extent":null,"birth":null,"birth_extent":null,"chain_depth":null,"doc":"1.0.1.0.64","head":null,"merge":null,"own_count":"5","owner":"1.0.1","placed":null,"published":false,"shot_base":null,"source":"1.0.1.0.1.1","source_copied":"5","stretches":null,"time":1786838400052,"time_from":"anchor"}],"resp":"doc_metadata"}
```

A cross-owner fork — a private document of another account, minted by
`version` off `1.0.1.0.1` while `1.0.1.0.1.1` headed its chain, so born
sharing that member, which is its `source`, the five positions its copy
took its `source_copied` and its own count; its own chain has no member,
no shot minted it and no staging act recorded a base for it — and minted
by a build before the position map, which also predates the arranged-at
positions, so neither its age nor its `arranged_at` is known:

<!-- wire: response doc_metadata_fork -->
```json
{"as_of":9,"docs":[{"arranged_at":null,"at":null,"base":null,"base_copied":null,"base_extent":null,"birth":null,"birth_extent":null,"chain_depth":null,"doc":"1.0.2.0.1","head":null,"merge":null,"own_count":"5","owner":"1.0.2","placed":null,"published":false,"shot_base":null,"source":"1.0.1.0.1.1","source_copied":"5","stretches":null,"time":null,"time_from":null}],"resp":"doc_metadata"}
```

The staged draft above after a merge's landing: a `set_arrangement` at
14, composed on version 2 read at six positions with the daughter
`1.0.1.0.1.1.1` as its one side, moved the draft's base to that version
and put the marker beside it — the draft stands behind nothing until
version 3 is published, when the landing's ack tells it (`ack`'s
`head_moved`), and the marker ends at the draft's next `publish`; its
`source_copied` is still the five its stage copied, beside the six the
landing moved `base_copied` to, and the landing left it holding seven
positions, its `own_count`, and is the last change to its arrangement,
its `arranged_at` 14 beside the `at` 8 of its mint:

<!-- wire: response doc_metadata_marked -->
```json
{"as_of":15,"docs":[{"arranged_at":14,"at":8,"base":"1.0.1.0.1.2","base_copied":"6","base_extent":null,"birth":null,"birth_extent":null,"chain_depth":null,"doc":"1.0.1.0.64","head":null,"merge":{"at":14,"head":"1.0.1.0.1.2","head_copied":"6","sides":["1.0.1.0.1.1.1"]},"own_count":"7","owner":"1.0.1","placed":null,"published":false,"shot_base":null,"source":"1.0.1.0.1.1","source_copied":"5","stretches":null,"time":1786838400052,"time_from":"anchor"}],"resp":"doc_metadata"}
```

A list of two — the birth version above, and the staged draft
`1.0.1.0.64` asked by a reader who may not read it, refused in its place:

<!-- wire: response doc_metadata_withheld -->
```json
{"as_of":9,"docs":[{"arranged_at":7,"at":7,"base":null,"base_copied":null,"base_extent":"3","birth":"1.0.1.0.1.1","birth_extent":"5","chain_depth":0,"doc":"1.0.1.0.1","head":"1.0.1.0.1.1","merge":null,"own_count":"5","owner":"1.0.1","placed":"5","published":true,"shot_base":"1.0.1.0.1","source":null,"source_copied":null,"stretches":null,"time":1786838400047,"time_from":"feed"},{"code":"withheld","disposition":"reorder","site":{"addr":"1.0.1.0.64"}}],"resp":"doc_metadata"}
```

**`edition_claims`** — edition_claims (§Link discovery reads): the
audit-view edition-claim lookup over `target`. Each row is one admitted,
unsuperseded claim of the edition class — `claim` the link's address,
`home` the edition it is homed in, `to` the endset it denotes, `active`
false when the home has retracted it (the audit view lists it either
way). Only rows whose home you may read are returned.

<!-- wire: response edition_claims -->
```json
{"as_of":9,"claims":[{"active":true,"claim":"1.0.1.0.67.0.2.1","home":"1.0.1.0.67","to":[{"start":"1.0.1.0.1","width":"0.0.0.0.1"}]}],"resp":"edition_claims"}
```

**`universal_grants`** — universal_grants (§Grants): the grant fold's live
any-principal set, as a bound principal may display it. `rows` is always
present: one row per COVERED content prefix — `prefix`, a document or an
account — with the `issuers` who granted it to every principal, in prefix
order, each issuer list in address order; `[]` for a guest, under this
same tag — an answer, never a rejection.

<!-- wire: response universal_grants -->
```json
{"as_of":9,"resp":"universal_grants","rows":[{"issuers":["1.0.1"],"prefix":"1.0.1.0.64"}]}
```

<!-- wire: response universal_grants_empty -->
```json
{"as_of":9,"resp":"universal_grants","rows":[]}
```

**`publish_cost`** — publish_cost (§Arrangement): what a publication is
priced at, before it is sent. The six figures of the price a `publish`
is refused `publication_over_budget` on (§The publish shot and
head-float, the in-lock reads' budget) — `homes`, your link-holding
homes; `entries`, the `links`, `originals`, `read_with` and `supersede`
entries, summed; `rewindow`, per draft the commit re-windows a bound on
what the commit reads at its places; `fence`, one per
re-inserted ispan; `by_reference`, one per ispan placed by reference, each
ispan the shot does not re-insert; `staged_bytes`, the bytes the commit
would stage — and
the three budgets they are held to: `read_budget`, which
`homes × entries + rewindow + fence + by_reference` is held to;
`entry_budget`, which `homes × entries` is held to by itself, inside
the reads', so a request may be past it with reads to spare; and
`byte_budget`, which `staged_bytes` is. Beside them, the re-insert the store itself refuses `too_many_values`
on: `units`, the units the shot's draft-native ispans would be staged as —
an atom, or a whole run of single bytes, two records each, counted off
the drafts' stored values as the commit will stage them — with
`unit_budget`, which `units` is held to, and `position_budget`, which
the distinct positions those ispans name are held to; the positions are
the request's own arithmetic, a position two ispans name counted once, and
no figure here. `units` is the count as far as the store would take it:
`0` for a shot naming no draft, and for one whose positions pass
`position_budget`, where no stored value is read; `unit_budget` and one
more where the units pass it, the count stopping there; and the units
standing ahead of the first position that holds no value, where one
does not. A stray place counts the records you may read and no other, so
no figure moves with what a document you may not read holds. Each is a
JSON integer. The answer is the same shape inside the
budgets and past them: the read never answers `publication_over_budget`,
nor `too_many_values`.

<!-- wire: response publish_cost -->
```json
{"as_of":9,"by_reference":2554,"byte_budget":67108864,"entries":4,"entry_budget":65536,"fence":1613,"homes":3,"position_budget":1048576,"read_budget":708608,"resp":"publish_cost","rewindow":150261,"staged_bytes":2471033,"unit_budget":131072,"units":1613}
```

**`key_set`** — key_set: an account's credential table (§Identity
reads). `enrolled` and `retired` entries ride in fingerprint order;
`anchor` per entry is the flag the fingerprint was ENROLLED under,
retired entries included. A keyless account answers two empty arrays.
(The example is illustrative — this shape is asserted by the daemon's
auth suite against live bytes, not by the codec fixtures.)

```json
{"as_of":9,"enrolled":[{"alg":"mldsa65-ed25519","anchor":true,"fingerprint":"abababababababababababababababababababababababababababababababab","key":"<3968 hex — the ML-DSA-65 public key then the Ed25519 public key>"}],"resp":"key_set","retired":[{"anchor":false,"fingerprint":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"}]}
```

## Rejections

Every failure of a parsed operation — and every unparseable frame — is the
`rejected` shape. **A client that cannot decode a rejection has been
silently failed; decode this first.**

<!-- wire: response rejected -->
```json
{"code":"unauthenticated","disposition":"permanent","op":"insert","resp":"rejected"}
```

Fields:

* `op` — the snake_case operation name the rejection answers, or
  `"unparseable"` when the frame never became an operation.
* `code` — the authoritative machine-readable cause (full list below).
* `disposition` — an **advisory** retry hint:
  * `"permanent"` — reissuing the same request cannot succeed;
  * `"reorder"` — a *future* committed state may satisfy the precondition
    (e.g. the document it names isn't registered *yet*); reissue after the
    state you're waiting on commits;
  * `"retry"` — the operation did nothing. A transient fault may clear on
    reissue; but where the cause is the volume's room — `durability` at a
    full volume, below — NO reissue succeeds until the operator frees it,
    and the operator stream names it. The person's act is to tell the
    operator, never to reissue blindly;
  * `"halt"` — the board has stopped accepting writes (operator
    condition): its kernel halted, or the daemon's attest store failed a
    signature's line (`poisoned`, below); reads still work.
  The code is authoritative; a client that knows its own context may
  reissue despite a conservative hint. Note `not_next_form`/`not_fresh` are
  `permanent` *by design*: recover by re-deriving a fresh prefix via
  `next_account_prefix` and issuing a *different* request.
* `site` — optional fault localization, present only when the store
  reported one: `{"operand": "first"|"second"?, "region": n?, "slot": n?,
  "index": n?, "fault": "<span fault>"?, "addr": "<address>"?,
  "as_of": n?, "current": n?}`.
  `index`/`fault` localize a malformed span in a multi-span request;
  `operand`/`region` localize compare inputs; `slot` localizes an
  `edit_link` successor fault to one of its three slots, in the read-back
  slot numbering (`1` = from, `2` = to, `3` = ty), so the `index` beside it
  is a position *within* that slot; `addr` names the offending document in
  multi-document lookups — on a `not_owner` rejection, the document
  (or target link) that failed the ownership check; on a `withheld`
  rejection, the origin DOCUMENT a `publish` shot may not read,
  or the document argument a READ may not — a read carrying
  several document arguments names the first, in declaration order;
  `as_of` and `current` ride an `arrangement_moved` rejection alone, as
  positions — the document state the refused edit named, echoed, and
  the position the document's arrangement last changed at (§Arrangement,
  the typed state), the state a writer reads again before placing its
  text afresh — served ahead of any write as `doc_metadata`'s
  `arranged_at` of the address the edit names, or of the bare document
  for a deposit naming an older member (§The response envelope).
  Span faults: `not_ordinal_level`, `not_level_uniform`,
  `start_not_zero_free`, `start_too_shallow`. On the publication's two
  re-window refusals, `kept_place_moved` and `stray_place_unrecorded`,
  `addr` names the draft being re-windowed at the place `index` names —
  the rendering `draft`, or a draft `also` names whose `also_places`
  entry carries it (§The publish shot and head-float, the kept places).
* `detail` — optional message (always present on `unparseable`, where
  it says what failed to parse). On `credential_refused` the field is a
  MACHINE token — the code:detail convention, one pinned token per
  refusal, e.g. `signed_session_required` — and the one place clients
  dispatch on `detail` (§Credential refusals). One exclusion is
  pinned: `withheld` carries no `detail`, ever — its whole diagnosis is
  `code` plus `site.addr` — so no daemon drifts into describing, one
  field over, the extent that code exists to withhold.

<!-- wire: response rejected_site -->
```json
{"code":"malformed_span","disposition":"permanent","op":"retrieve_v","resp":"rejected","site":{"fault":"not_ordinal_level","index":1}}
```

An unparseable frame (unknown op, bad JSON, unknown field, malformed
address…) is answered on the same channel:

<!-- wire: response rejected_unparseable -->
```json
{"code":"malformed","detail":"unknown op 'frobnicate'","disposition":"permanent","op":"unparseable","resp":"rejected"}
```

### Rejection codes

Transport/lifecycle: `unauthenticated`, `malformed`, `durability` (the
commit's durability barrier failed and the operation did nothing — retry
class, since the code is one many transient faults share; where the cause
is a FULL VOLUME the same request fails the same way until the operator
frees room, which the operator stream says, so the act is the operator's
and no retry succeeds before it), `txn_unencodable` (a record the operation staged could not be encoded
into a journal frame at all — permanent; reissuing the same request
stages the same record), `txn_over_budget` (the request's records all
encode, but the transaction as a whole exceeds the kernel's
per-transaction byte budget — permanent; split the request), `poisoned`
(the board has stopped accepting writes — halt: the kernel halted its
write paths, or the daemon's attest store (§The change feed) failed to
write or sync a signature's line, after which every write is refused
until a restart, whose open rebuilds the line from the journal — the
repeat of an acknowledged write included, unless a credential deposit's
own memo answers it; reads are served throughout).

Credentials: `credential_refused` — the auth work's one new code,
always carrying a machine `detail` token, and `permanent` at every token
but the two attestation tokens, which carry their own classes
(§Credential refusals below).

Media (lanes A and B): a value naming the picture cell's kind at a
published target answers `published_target` whatever the insert's
declaration; a shot re-inserting one from a draft the caller does not own
answers `not_owner` naming the draft; in a draft, and at the owner's own
shot, a cell is ADMITTED where its hash is one this principal deposited
under its own live lease and otherwise answers `credential_refused` with
one of the media door's four tokens — unbound cell, unknown cell schema,
and lease lapsed, `permanent` all three, and the rebuild window's index
rebuilding, retry-class — spelled and tabled in §Media under §Operations.

The registry: registry refused — the registry sequence's one code, the
credential family's shape under a code of its own, always carrying a
machine detail token, permanent at every token but the two attestation
tokens, which carry their own classes; a link write typed the registry's
binding or endpoint, or a registration row that carries a deposit,
answers it, spelled and tabled in §Registry under §Operations.

Registration/residence: `home_not_registered`, `doc_not_registered`,
`source_not_registered` (a copy spec's source, a version's source, a
shot's base, a draft it names — the rendering draft, or one of the
family's other drafts — or ispan origin, a reinstate's ispan origin, a
set_arrangement's head, on every draft, or the base it names to record,
asked ahead of the chain, or the origin of an ispan one of its changes
places, that change named in `site.index`),
`parent_not_registered`, `not_registered`, `original_not_resident`,
`endpoint_not_resident`.

Namespace/authority: `not_owner`, `not_an_account`,
`system_account_no_well_known` (the STORE's own refusal of a well-known
creation that names the system account, which creates none: its slots
are its own table, seeded at genesis — permanent, no state admits the
request; the daemon's door answers
`credential_refused:system_account_no_well_known` first, whoever asks
and at every slot (§Credential refusals), so no daemon request reaches
it today: it answers a caller that reaches the store without that
door), `gate` (M3's inc
gate, which every op that mints an address lowers — create-new-document,
fork, insert, version, publish and the five link writes — with a fixed
`detail` naming an operator condition, a corrupted frontier: M3
documents the gate as defensive, so no well-formed request against a
healthy store reaches it), `delegator_unknown`, `duplicate_id`,
`not_ancestor`, `not_authorized`, `not_account_tier` (delegate: the new
prefix is not account-tier — its zero component must be exactly one),
`not_top_down` (delegate: a principal already sits strictly under the
new prefix), `not_next_form`, `not_valid` (delegate: the new prefix is
not T4-valid; register-node: the address is not), `not_node`,
`too_deep`, `not_descendant_of_bootstrap` (register-node: the address is
not a descendant of the bootstrap node, 1), `not_fresh`.

Arrangement: `empty_content`, `content` (insert and publish: M4 refused
the content write because a value is already stored at the address M3
just minted, or refused the stretch a run of single-byte values is
written as — empty, or reaching over a stored address — an upstream
invariant no sound store breaks, so, like `gate`, a defence rather than
a well-formed request's refusal),
`empty_source`, `not_ordinal_vspan`, `dangling_source` (copy, reinstate
and set_arrangement: an address a placed ispan names holds no value — a
copy probes each resolved ispan's start, a reinstate and a set_arrangement
every address of every ispan),
`empty_result` (copy: the net placement is empty once the specs are
clipped; reinstate: its ispan list is empty; edit and set_arrangement: the
frame names no change beside neither a base nor a merge, naming no site,
or one of its changes removes nothing and places nothing, named in
`site.index`),
`not_arranged` (delete: the position's ordinal names no arranged content
position; edit and set_arrangement: a change that removes, its start
naming none, the change in `site.index`), `out_of_bounds` (an edit's or a
set_arrangement's change whose positions pass the document's too, by
`site.index`), `arrangement_moved` (the five in-place
edits, edit and set_arrangement: the typed state the frame names — its as_of
member, §Arrangement — is below the position the document's content
arrangement last changed at — permanent, the same frame can never land
and the act that does is another frame typed against a fresh read;
refused behind `published_target` and ahead of every shape check, so a
stale frame never meets `out_of_bounds`, and a stale edit or
set_arrangement changes nothing; carries `site.as_of`, the typed state echoed, and
`site.current`, that last change's position; a link write homed in the
document moves no arrangement and never raises it), `empty_width`,
`bad_cut_count`,
`not_ascending` (rearrange: its cuts; edit and set_arrangement: a change
that begins before the change before it ends, the changes being
ascending and apart in the typed state's coordinates, named in
`site.index`), `empty_content_subspace` (rearrange: the document's
content subspace is empty), `not_a_principal` (version: the caller's id
names no principal), `node_tier_cross_owner` (version of a document the
caller does not own: a cross-owner version takes an account-tier forker,
never a node-tier one), `not_home_link`, `already_seated` (both
make-link's seat step, with `not_link_address` below: the link it seats
in the home's link subspace is not that home's own, or is seated there
already — defences on a link the same transaction just minted there,
never a well-formed request's refusal), `not_content_subspace`,
`published_target`, `private_version_of_published`,
`private_source_versionless` (the version-chain model's three write-path
refusals — §The version-chain refusals below), and the publish shot's
own (§The publish shot and head-float below): `withheld` — the
source gate, and every READ's document-argument consult
(§The read predicate); the one code of this family whose disposition is
reorder, carrying `site.addr` (the document) and never a `detail` —
`bad_ispan` (a shot's, a reinstate's or a set_arrangement's ispan: its start
is no content element, or its stated origin is not the document that
minted it — a set_arrangement's by `site.index`, the change that places
it), `base_not_in_chain` (a shot's base; a set_arrangement's head,
or the base it names to record, off the chain the draft's recorded base
lies in — or, for a fork, off its source's document),
`base_superseded`, `base_extent_too_large` (a shot's base extent; a
set_arrangement's head extent as read, on a draft with a chain, or the
extent of the base it names to record, past that member's current
count),
`fork_base_moved` (set_arrangement into a FORK — a document with no
recorded base whose source is a published surface — whose source is not
the frame's head: the source the board records is immutable, and a
landing composed on another head would make it false; `site.addr` the
source; permanent, the act that exists is a fresh fork from the head,
landed into — a fork whose source IS the head is admitted, gaining no
base and no marker; §The version-chain refusals' faces),
`no_base_to_record` (set_arrangement naming a base to record for a
document the board records no base for — a free-standing draft, an
alternative of one, an admitted fork — so there is no record to move;
permanent, the frame lands without the member and moves nothing),
`marker_not_restorable` (set_arrangement whose merge names a position
that is no marker the board put on the document since a publication of
the document last moved its base — the same sides, the frame's head pair
and that position — so the marker would name a position where nothing
landed; permanent, the merge lands anew naming no position; nothing is
written; each refusal this list gives a set_arrangement's head, base or
merge it gives an edit's alike, the two being one operation under two
names, §Arrangement),
`already_published` (the publication's
twin fence: a draft-native ispan of the shot whose I-span overlaps a span
a correspondence record homed in the ispan's own draft — the rendering
draft, or one of the family's other drafts — already names as its
from-span — the words were re-inserted by an earlier shot, and
`site.addr` is the member they were published into; permanent, the
record standing for good), `kept_place_moved` (the publication's
re-window: a re-windowed draft no longer arranges an ispan's draft words —
a draft-native ispan's identity, a stray ispan's record from-span — at the
kept place the request carries for it in that draft's list, the places
member for the rendering draft or its also_places entry for a draft
also names — moved, split, deleted or rearranged since the client read
it — `site.index` the ispans entry and `site.addr` that draft; permanent,
the client re-reads that draft and composes its places afresh) and
`stray_place_unrecorded` (the re-window's stray arm: a kept place beside
an ispan of published identity — the document's own, or another document's
words — that no correspondence record the caller may read names whole
as its to-span, wherever homed — `site.index` the ispans entry and
`site.addr` the draft being re-windowed at it; permanent, a record
naming fresh identity once, so the client re-reads the records and
re-composes the ispan by them); the publication's deposits (§The
publish shot and head-float, the deposits), each permanent, each
carrying `site.index` — the entry's position in its own list, the links
list, the retract list or the read-with list: `link_home_refused` (a
links entry's home is neither the tag member nor a published document of
yours — a private document, a member address, an unregistered address,
or the tag edition with no mint; a home of another's answers
`not_owner` naming it instead), `old_refused` (a links entry's original,
with `detail` naming which: absent, public, retracted, not_owner,
whole_work — the original reaches the words the shot publishes through a
whole-work end alone, a unit span at a document's address or an
account's, and through no content span: the corner's link, which no
panel offers — or superseded, where an active claim of yours names a
public successor covering the entry's published spans the member the
request's base names does not hold and the entry has no end on the
shot's own new words, or where the original is a revision
whose own original has such a claim, whatever new words the entry
holds), `duplicate_original`
(a second links entry naming one original; the second's index),
`read_with_in_links`
(a links entry whose stored type names the read-with type, which the
read-with list alone deposits), `retract_refused` (a retract entry, with
`detail` naming which: absent, not_owner, not_published — the target not
homed in a published document of yours — or the target's class, which
the nullify class refuses to retract: audit_view, not_retraction for a
credential, not_revocation for a grant), `original_refused` (an entry
of the originals rider — the private original a retracted mark stands
for, which the commit ends — with `detail` naming which: absent,
not_owner, public — homed in a published document — duplicate, a
second entry naming one original; not_content_span, too_large,
fenced_type, rest_outside — the rest's spans no content I-spans, past
the slot budget, of an original of a class no fresh mark may take, or
outside the original's ends; unclaimed — no active claim of yours names
the original as old and a mark of this request's retract list as new;
or the target's class as `retract_refused` carries it: audit_view,
not_retraction, not_revocation), `read_with_refused` (a
read-with entry, with `detail` naming which: not_registered,
not_document, not_owner, not_published), and `supersede_refused` (a
supersede entry — the merge bridge lane — with `detail` naming which:
head_moved, a member stands and the base is not the trunk's head, so
the shot would mint the base's daughter and not the trunk's next
member — the list refused whole ahead of every entry's own check,
`site.index` 0 and `site.addr` the trunk's head, the head to compose
the merge again on; not_member, the daughter no registered version
member of the document's own chain — the trunk itself, a document or
member outside the chain, an element address, a member not yet
minted, or any entry at the mint form; base, the daughter the member
the shot appends to; duplicate, a second entry naming one daughter,
the second's index — a daughter a claim of yours already names being
skipped, never refused); the edition claim's own,
`claim_refused` (the document form carries claim: true and doc already
holds a member — the edition claim is a first version's alone, written
with the edition's first member: `site.addr` the edition, `detail`
member_stands; permanent, the member standing for good, so the client
sends the shot without its claim); and the publication's budget on
its in-lock reads and its staged bytes, `publication_over_budget` (the reads the one commit
makes under the daemon's serialization lock, priced AHEAD of the lock
off a lock-free snapshot — the caller's link-holding home count × the
links, originals, read-with and supersede entries, plus, per draft the
commit re-windows, a bound on what the commit reads at its places,
plus one per re-inserted ispan and one per ispan placed by reference — past
M7's `MAX_PUBLICATION_READS` = 708608; or the first of those terms by
itself, the home count × the entries, past M7's
`MAX_PUBLICATION_ENTRY_READS` = 65536, whatever room the reads' budget
leaves; or the
bytes the commit would stage, priced from M7's worst-case table off the
request — a record per piece an ispan mints, a copy at its slots' spans and
its claim per links entry, a retraction, a read-with, a claim per
supersede entry, the re-window's two
records per piece at a kept place, the shot's placement and its values
by the unit, an atom or a whole run of single bytes
— past the kernel's `MAX_TXN_BYTES` = 67108864, so the kernel's own
`txn_over_budget` is met only by a bug or a race; permanent,
no site, `detail` naming each bound passed with its figures;
nothing committed, no write permit taken and no lock — §The publish
shot and head-float, the in-lock reads' budget); and three more of M5's — `not_link_address`
(make-link's seat step, M5 §8: the address it is to seat is not a full
element position in the home's link subspace — with `not_home_link` and
`already_seated` above, a defence on the link the same transaction just
minted, never a well-formed request's refusal), `too_many_ispans` (two
budgets of M5's under one code, each with one cause. THE PLACEMENT — a
copy's, a set_arrangement's or a shot's — past M5's `MAX_PLACED_ISPANS` =
65536 ispans: the ispans a request places are all it counts. A copy's spec
reaches its span by a descent of its source's arrangement, whatever the
source holds, so a spec aimed past its source's arranged end places
nothing and is never refused for the source's fragmentation; permanent,
no site and no `detail`; a copy past it is split by its caller, a
set_arrangement composed into fewer ispans — its frame's own cap, the same
65536 ispans over all its changes, is the parse's, ahead of this one; a
shot's placement is the ispans it places, each stretch's accumulated
apart, and no ispan of its base is counted, the shot's own list of ispans
held to the same 65536 at the parse. A reinstate never reaches it: its
frame's ispans are one list under the wire's list cap, 4096 ispans, a frame
past that `malformed` at the parse, so a reinstate of more ispans is split
by its caller at 4096 ispans a frame. THE LIST — a write that would leave
a document's ispan list longer than M5's `MAX_LIST_ISPANS` = 262144 ispans:
the ispans the list would hold once the write is made are all it counts,
whatever the write places. Every write that can grow a list answers it —
an insert, a copy, a reinstate, an edit and a set_arrangement by what
they place; a delete and a rearrange where a cut falls inside an ispan and
leaves it two; a publish, of the member it mints and of each draft it
re-windows; a make-link's seat, of its home's link list — judged on the
list as the write would leave it, behind that write's own checks;
permanent, `site.addr` the document whose list it is and `detail` the
count the write would have left beside the cap, so a rejection that
names a site is the list's and one that names none is the placement's;
nothing is written, a write that leaves the list at the cap exactly
lands, and so does every write that adds no ispan. It caps how finely a
list is cut, never what a document holds: the same content in fewer,
wider ispans is admitted; the
publish table below carries both) and `too_many_values` (a shot's
re-insert past either of M5's two budgets — one code for both causes,
told apart by the store's message. THE POSITIONS: its draft-native ispans
name more than `MAX_REINSERTED_VALUES` = 1048576 distinct positions — a
position two ispans name counted once, each draft identity being minted
once per shot — arithmetic on the request, asked after the source gate
and ahead of every stored value. THE UNITS: those positions come to more
than `MAX_REINSERTED_UNITS` = 131072 units — a unit a value that is not
one byte, or a whole ispan of one-byte values standing together in a
stretch of positions the shot mints at one time, two staged records
either way — counted off the drafts' stored values as the commit will
stage them, in the ispans' order and ahead of anything staged; the count
stops at the first unit past the budget or at the first position that
holds no value, whichever it meets first, and that one answers: this
code, or `dangling_source`. Permanent, a shot cannot be split to meet
either; the publish table carries both).

Links: `ill_formed_spec`, `empty_type_resolution`, `shape_violation`,
`retraction_class` (make-link and emit: the type resolves into the
retraction class, which only nullify writes — M7's K ≁ R fence),
`non_address_denoting_type`, `bad_target`,
`self_supersession`, `ill_formed_successor` (also an edit-link
successor's FROM or TO end sent in the address form, naming the slot in
`site.slot`), `dc_violation`, the arrangement's `not_content_subspace`
once more (an I-SPAN slot of a make-link or of an edit-link successor
whose span is no content I-span — its start no content-subspace element
position, or its width no ordinal displacement — `site.slot` the slot in
declared order and `site.index` the span, by request arithmetic alone;
§Links (writes)),
`slot_too_large` (a slot past M7's per-slot budget, its one cause: more
than `MAX_SLOT_SPANS` = 4096 spans, in any of the three forms — the three
slots of a make-link, the to- and type-slots of an emit, and the successor slots of
an edit-link, the last naming the slot in `site.slot`. The spans a slot
keeps are all it counts: a V-spec reaches its span by a descent of its
source's arrangement, whatever the source holds, so a spec aimed past
its source's arranged end keeps no span and is never refused for the
source's fragmentation;
permanent — no retry shrinks a slot).

Content/provenance reads: `no_such_subspace`, `empty_subspace`,
`depth_incompatible`, `range_not_present` (also a line read's listed
position at ordinal 0 or more than one past its document's end, never
clipped — `site.index` its place in the request's list of positions, as
it is for the arrangement's `not_content_subspace`, which a line read
answers for a listed position outside the content subspace),
`malformed_span`, and M6's
four budget refusals — `too_many_blocks` (a compare operand NAMES more
than `MAX_COMPARE_OPERAND_BLOCKS` = 4096 spans, one resolution apiece
whatever it yields; refused before a span is walked, ρ₁ counted first.
NO operand is refused for the ispans it RESOLVES: past 4096 of them the
read answers in pages, §Content & provenance reads), `too_many_pairs`
(one answer of a compare — the report, or one page of it — would exceed
`MAX_COMPARE_PAIRS` = 65536 correspondences: a fan-out is the content's
own repetition, which no page of ispans divides, so it stays a refusal
and the reader asks narrower operands), `too_much_coverage`
(the find family's request passes `MAX_FIND_COVERAGE_SPANS` = 4096 on
either of its two counts: more region spans handed to the arrangement or
more coverage spans produced; refused as the request resolves, before
the candidate scan runs), `too_many_items` (a retrieve-v delivery would
exceed `MAX_DELIVERY_ITEMS` = 131072 items — one per delivered position,
one per withheld ispan; refused as the delivery is produced, a delivered
ispan's positions admitted as one batch, so a single spec naming a document
whose extent transclusion has multiplied is refused rather than built; a
read by identity's spans, their widths summed, past the same number,
refused before the first position is read; a read-link list whose
link values would carry more than the same number of spans in all — every
slot's spans of every link answered, an address answered `link: null`
counting none — refused whole before any value is built, and one whose
answer would weigh more than a client reads of one, 8454144 bytes head
and body, refused whole at the entry that would pass it, with no entry
and no cursor, so a reader sends fewer links a request, §Links (raw
reads); a find by four-set whose answer would hold more than 65536
links, counted before the answer is built, which a reader pages with the
window form instead; and a window's page of values whose first row alone
would weigh more than an answer may, §Link discovery reads).
None of the three operations is refused for the way to its spans: the
arrangement reaches a span by a descent, whatever the document holds
left of it, and reads from there the ispans the span yields, so a request
of spans that each resolve to nothing — one opening past the arranged
end, a depth-incompatible one — is answered, empty, however fragmented
the documents it names. A compare's CONTINUATION answers two codes of
the link-discovery reads' continuations, below: `page_moved`, and
`bad_region` for a go-on that names no place in its operand or an
arrangement that is not the one read there. One read is priced by its document's
fragmentation, at `MAX_COMPARE_OPERAND_BLOCKS`² = 16777216 ispans: a line
read answers `too_many_items`
where its document holds more content ispans than that. It walks them once,
whatever its two lists hold, so its price is the document's ispan count and
no narrower request passes — the act is a version of fewer ispans.
All permanent — no retry shrinks the request.

Link-discovery reads: `not_a_link`, `bad_region` (also a paged read's
continuation — the image read's, the project read's, the
discoverable-from read's — naming an arrangement that is not its
document's own nor a version its readers floated to, or whose region
does not begin where its go-on says the rest does; and a
discoverable-from region that names a content span after a link span),
`page_moved` (a paged read's continuation — the image read's, the
project read's, the discoverable-from read's, the compare's —
of a draft or a private document written since its page was read: the
go-on names the arrangement's position, that position has moved, and
the pages read and the page asked for would be of two states — nothing
is answered, the site naming the document. Permanent: a position only
rises, so the same continuation is never answered, and the read that is
answered is begun again from its first page. A compare's continuation
answers it for ANY arrangement an operand reads that has changed since
the first page, a published one's among them: a deposit on it, or a
version landed that a region's readers now float to), `image_too_large` (a
read past the ispan budget its own work is held to — each read counting
the ispans that work multiplies: on the region family — find-links-v,
count-v, window-v, retrieve-endsets — the ispans its spans
resolve, summed across the spans and counted as M5's lazy resolution
pulls them — the ispan past the budget refused as it is pulled, before the
next is built, so no region materializes a fragmented surface whole —
past M8's `MAX_IMAGE_ISPANS` = 4096, where the image read, the project
read and the discoverable-from read, never refused for those ispans, end
a page and name where the rest begins (§Link discovery reads), and
none is refused for how far along its document a region lies, the
arrangement reaching each span by a descent; on the
project read and the discoverable-from read, only a link whose OWN
coverage is past the product one ispan's page is held to — a slot of
more than `MAX_ANSWER_SPANS` = 65536 spans projected, or a link of more
than `MAX_IMAGE_ISPANS`² = 16777216 spans over its slots — which no
deposit the link store admits holds (`slot_too_large`, at 4096 spans a
slot), so no request reaches it today; and on the delete-orphans
preview, the document's own ispans as the range splits them — content and
link, plus a piece for each ispan an end of the range cuts — past
`MAX_PLACED_ISPANS` = 65536, the number one placement is held to
(`too_many_ispans`, above), the preview's own refusal lowered to this
code: the preview is ONE answer and has no page, and a document within
that number is previewed whatever its fragmentation), `endsets_too_large` (a
retrieve-endsets answer would carry more than M8's `MAX_ANSWER_SPANS` =
65536 spans — the answer budget, priced on what the store hands back
rather than on what the request names; a page of the project read is
sized to the same number and is never refused for it).

The supersession-class fence — M7's `[K_sup]` sole-writer rule, a
make-link or emit whose resolved type lands in the supersession
class, which is written only by the two supersession ops (assert-sup
and edit-link, §Links) — has no code of its own and rides
`dc_violation`, the claim-schema code the edit-link DC guard names.

### The version-chain refusals

A document is either edited in place or versioned, never both: a
private document is a draft, edited in place and versionless; a
published document advances by versions and admits no edit in place.
Three refusals hold that line. They are the STORE's — typed
errors out of the arrangement's own transaction, evaluated in the one
slot after registration and ownership (PUB-6.36 slot 5, PUB-6.37) and
before the operation's own shape checks — so they answer from every
session the daemon's gates admit, signed sessions included, and the
daemon adds no gate of its own for them. (One qualification: the write
door pre-evaluates `published_target` on a `copy`'s, a `reinstate`'s, an
`edit`'s or a `set_arrangement`'s destination ahead of its source consult, in the
store's own bytes, so the model's refusal speaks ahead of `withheld` —
PUB-6.36 slot 5 before slot 6, §The read predicate; the store's own
refusal stands behind it.) A version member is judged as
the document it projects to (PUB-2.15): `1.0.1.0.1.2` refuses exactly as
`1.0.1.0.1`. All three are `permanent`, carry no `detail` and no `site`,
and a refused request commits nothing. The daemon's own publish-class
gate (`signed_session_required`, slot 4) stands ahead: a bare session
never reaches these codes on a published document.

| code | op | when |
| --- | --- | --- |
| `published_target` | `insert`, `copy`, `reinstate`, `delete`, `rearrange`, `edit`, `set_arrangement` | `doc` is a PUBLISHED document (or a member of one) — the one exemption is a **declared deposit**, `insert` whose `deposit` names a type the deposit class holds, at fresh content positions past the arranged extent; a `deposit` naming any other type answers this code as an undeclared append does (§Arrangement) |
| `private_version_of_published` | `version` | you own `d_src`, `d_src` is PUBLISHED, and an explicit `published:false` asks for a private member |
| `private_source_versionless` | `version`, `publish` | you own `d_src` (or the shot's `doc`) and it is PRIVATE — whatever the flag; a private document has no chain to append to (on `publish` this is the flag-`true` face below) |

The faces, keyed on the code (PUB-6.7): the client renders them, the
wire carries the token. ⟨D⟩ is the document named.

* `published_target` — "⟨D⟩ is published — it advances by versions.
  Stage your change in a draft, then publish it as the next version."
* `private_version_of_published` — "⟨D⟩ is published — its versions are
  published. To keep a private copy of it, mint a sibling draft to hold
  it; the version chain is publication's own. To change what the world
  reads, stage your change in a draft, then publish it as the next
  version."
* `private_source_versionless` — ONE code; the face splits on the flag
  the client itself sent. Flag absent or `false`: "⟨D⟩ is private —
  private documents are versionless. Mint a sibling draft to hold the
  alternative; the version chain is publication's own." Flag `true`:
  "⟨D⟩ is private — publishing means minting a separate edition: select
  what to publish and it is minted published-born, your draft
  re-windowing it; private documents are versionless."
* `fork_base_moved` (§Rejection codes; the fork gate of
  `set_arrangement`, §Arrangement) — ⟨F⟩ the fork named, ⟨D.k⟩ the
  source the board records for it (`site.addr`) and ⟨D.h⟩ the head the
  frame named: "⟨F⟩ was forked from ⟨D.k⟩, and this merge was composed
  on ⟨D.h⟩ — fork ⟨D.h⟩ afresh and land the merge there." The source a
  fork records never moves, so the frame is never reissued as it stands.

The sibling draft both faces name — the one that holds a private copy
of ⟨D⟩, the one the change is staged in — is `stage`'s (§Namespace): one
frame mints it in your own account holding ⟨D⟩'s words by identity and
records where it began, so neither refusal leaves you to assemble the
draft from a mint and a copy. `private_version_of_published` stands:
`version` keeps refusing the private member, and `stage` is the second
op, never a private arm of the first.

Neither `version` refusal reaches a document you do NOT own: the
cross-owner `version` mints a fresh document in YOUR account (the
source's state plus your flag, §Arrangement) and is refused by neither
rule.

### The publish shot and head-float

A published document advances by the **shot**: `publish`
(§Arrangement) appends the next member of `doc`'s
version chain, born published, in ONE commit, its arrangement taken
from the ispans the client supplies (PUB-2.33, PUB-8.1) and from nothing
any draft holds at commit. The draft is the client's rendering surface;
what it holds when the shot lands is not read.

**Destination** (PUB-2.37, PUB-2.39, PUB-2.44, PUB-2.55): the next
member of the chain anchored at `base`, decided at commit. A base that
is still the trunk head yields the trunk's next member (`1.0.1.0.1.2`
after `1.0.1.0.1.1`); a base the trunk has moved past yields the base's
own DAUGHTER, in the nested form (`1.0.1.0.1.1.1`) — so two shots
staged off one head both land, the first on the trunk and the second
under it, and nothing is refused for want of a base, a shot carrying
`supersede` aside: its claims name the trunk's next member, so once a
member stands, off any base but the head it is refused `head_moved`
(the deposits, below). A memberless
document is its own base (`base` = `doc`), and `base` absent is that
same **birth version** (PUB-2.34): the chain's first member, `.1`,
either way while the chain is empty. Once a member exists the two part:
the memberless base — a draft begun before any version — yields the
FIRST member's daughter, in the nested form (`1.0.1.0.1.1.1`), its
`base_extent` and its carried tail read against the document's own
pre-chain arrangement, the one its copy was taken from, and the board
records `doc` as its base (`doc_metadata`'s `shot_base`), which the
daughter's address does not name; `base` absent
names nothing to land under and is refused (`base_superseded`) — the
one shape that code names. A member address given as `doc` is the
document's shot.

**The member's arrangement** (PUB-2.40, PUB-2.41, PUB-2.42): `ispans` is
the client's WHOLE rendered arrangement, in order, each ispan its
`origin`, its `i_start` and its `width` — or, where the shot names
`stretches` (§Arrangement, `publish`), THE CHANGE: the ispans that replace
the stretches of the base the list names, the member the base with
those stretches replaced. An ispan is placed alike under either form, and
what follows of the ispans is said of the ispans the request carries. An ispan is placed by its
origin's relation to `doc`: the document's own I-space (its own chain
or any member's) by reference; a NAMED draft's — the rendering
`draft`'s, or one `also` names — RE-INSERTED as
fresh identity under the document's own I-space — one content mint
and one write per maximal run of single-byte values and per atom, the
bytes read at the draft's addresses, EACH DRAFT IDENTITY ONCE PER SHOT
across every named draft:
in `ispans`' order the shot mints a draft-native ispan the first time it
meets it and places every later occurrence of it, whole or in part, by
reference to the fresh identity it minted (an ispan overlapping an earlier
one in part splits into a referenced piece and a minted piece), so one
draft identity has one fresh identity in the member and words a draft
holds as one text stay one text in the edition — so no address of any
named draft survives in the member; any OTHER document's
stays a window, answering its origin. Every named draft must be the
caller's OWN: a shot naming a draft the session principal does not own
— as `draft` or among `also`; a grantee's, an ancestor's or a
descendant's, readable or not — is refused `not_owner` with `site.addr`
that draft, each named draft judged in the request's order right after
its own registration and ahead of the next draft, the ispans and every
readability question, since the records below are homed in the named
drafts. `origin` must be the document
that minted the ispan's addresses (`bad_ispan` otherwise; a link element is
no content ispan). Then the composite APPENDS the base's positions past
`base_extent` — the extent the staged copy took: a published member
changes only by declared deposits at fresh positions (PUB-2.43), so
what lies past that extent is exactly the deposits the render
post-dates, carried unchanged after the client's ispans (PUB-2.45,
PUB-2.67). That is how the whole-arrangement reading (PUB-2.33) and the
deposit cell (PUB-2.42) hold together: the client renders, the
composite appends what the client could not have seen; nothing is
positionally applied to an advanced head. A shot naming `stretches`
appends nothing and loses nothing: its member is built from the base's
own arrangement, read at the commit, so every position of the base no
stretch names stands in it where the base holds it — those past
`base_extent` among them, the same deposits the whole form carries.
`base` and `base_extent`
travel together — either both or neither. An empty `ispans` with no
`stretches` lands an empty member.

**What a shot journals and keeps.** The commit's placing record carries
THE ISPANS THE SHOT PLACED and its stretch list in positions — never the
member's arrangement — so a shot that names its change journals its
change: a one-ispan change into a document of five thousand ispans is the
same bytes as into one of a thousand, where the whole form journals an
ispan's bytes for every ispan of the document. The member's arrangement is
built from its base's when the record is folded, every stretch replaced
in one build that reads the base's list at the stretches alone and
shares the rest of it with the base. And the board stores NO SPAN OF A
MEMBER's PROVENANCE: a published member's arrangement only grows — an
edit of it is refused and a deposit lands at fresh positions past its
arranged extent — so what a member ever contained is what it arranges,
and the reads that ask (`show_deletions`, the candidates of
`find_docs_containing`) take it from the arrangement. A `stage`, a
`version` and a fork likewise append none: what the new document was
born holding is the list it shares with its source, kept as it stood,
and only what it places afterwards is recorded span by span.

**The correspondence records** (the link-sets design §5.5, §5.7). The
shot's ONE commit carries, for every piece of draft identity it minted,
one private record homed in the named draft whose identity the piece
was — the rendering `draft` for its own, a draft `also` names for its
(A-328: the client writes none): a link typed the
correspondence class `1.1.0.1.0.1.0.3.102.1` (§Credential refusals —
the class's one writer is this shot; no request deposits one), `from`
the piece's draft-native I-span and `to` the member's I-span it became,
both stored as the permanent I-spans they are and of one width, so a
position of either maps onto the other by its offset; the records are
seated in their draft's link subspace in minting order, and each
draft's readers read them as they read any link of that draft
(`read_link`, `find_links_ftt` with `home` the draft and `ty` the class
— per draft, the rendering draft's records for the ispans of its identity
and each other named draft's for the ispans of its own — each row
kept by the stored type slot's exact test, the parent `counterpart`
being an ordinary type). They lie outside the shot's signed preimage,
which spells a draft-native ispan by its values and never by a draft
address. THE TWIN FENCE: a draft-native ispan of a later shot — of
whichever named draft, from whichever draft of the family it is shot —
whose I-span overlaps a span a record homed in that ispan's own draft
already names as its `from`
— any part of it, so a sub-ispan of published words split from its ispan by
an edit on a stale device is no way past — is refused
`already_published`, permanent, `site.addr` the member the record's `to`
was minted into, nothing committed; the client re-composes such an ispan
by reference to the record's `to`, at the ispan's offset into the
record's `from`. The fence reads each named draft's own records alone —
the rendering draft's for the ispans of its identity, then each `also`
draft's for its, in the request's order — one
stab per ispan, inside the transaction — so a second shot of the same
new words from a stale device, a restarted runtime or a raw op commits
nothing, at every principal. A shot naming no draft at all, or
re-inserting nothing, mints no record and commits as the shot alone. The board's own
producers — the published head document's writer, the time writer and
the registry seed — shoot from the system account's staging draft and
mint their records there (§The other endpoints; §Registry; §The change
feed's positions), each ispan fresh, so the fence never meets them.

**The kept places** (the link-sets design §5.7 (viii); B3-S11 P5;
skep #739, EVERY NAMED DRAFT RE-WINDOWED). The request may carry,
per ispan of ANY named draft's identity — the rendering `draft`'s own,
or a draft `also` names, which the rendering draft holds by identity —
the V-place the ispan held in the RENDERING draft when the client composed
the request — `places`, beside `ispans` (§Arrangement), read off that
draft's image at the confirmation — and, per draft `also` names, THAT
DRAFT's OWN kept places — `also_places`, one entry per `also` draft
re-windowed, each a list parallel to `ispans` the same way, read off that
draft's image — and the shot's ONE commit then RE-WINDOWS EVERY NAMED
DRAFT at its own places, after the records: the rendering draft first,
then each `also` draft in `also`'s order. For each place it checks
that the draft still arranges that ispan's identity at that place, by
identity — the V-span of the ispan's width at the place resolves to
exactly the ispan's addresses, in its order — and replaces it THERE by
the fresh ispan the member holds. Every place of a draft is checked on
one pass over its arrangement, and all of them are replaced by one
record of that draft, an ispan a piece, each as wide as the words it
replaces, so no place moves another: each re-windowed draft reads the same bytes at
every position afterwards and arranges the member's identity where it
arranged its own, at every principal, with no client step between the
version and the re-window and no crash that leaves a draft showing
published words as its own. The pieces are the same whichever named
draft is re-windowed at an ispan: an ispan of an `also` draft's identity is
that draft's own words and, in the rendering draft, words it holds by
identity, and both drafts window the one fresh ispan the shot minted for
it. A named draft no list carries a place for is left as it stands —
"each shows the words it contributed as a COUNTERPART from then on,
through the record the shot homed in it (P57) … and is healed at its
own next shot by the stray path" (B3-S11 P5) — and no `also` draft's
RECORDED BASE MOVES: the shot moves the rendering draft's base alone to
the member it renders (§Namespace, `stage`; `doc_metadata`), so a
re-windowed `also` draft stands behind the member it now windows, its
next publication a daughter's. A shot setting `keep_base` (§Arrangement,
`publish`) moves no base at all: its rendering draft is re-windowed at
`places` as ever and stands behind the member as an `also` draft does.
The check is by MEMBERSHIP of the named place: a draft arranging an
ispan's identity twice is re-windowed at the place the
request names and left standing at the other, which the twin fence
meets at its own publication; an ispan named twice in `ispans` with a place
on each re-windows both onto the one fresh ispan the first entry minted.
Every place of a draft is judged against the draft as it stood before
any of them was replaced, and the entry that answers is the earliest in
`ispans`' order that fails, so of two places in one list whose V-spans
overlap the later is refused `kept_place_moved`; a client names
no place overlapping another in its list, an ispan lying inside a place
another entry names taking none, that entry's re-window covering its
words.
Where the check fails in any draft — that draft moved the ispan, split
it, deleted it, or arranges it elsewhere or in another order since the
place was read — the whole publication is refused `kept_place_moved`,
permanent, `site.index` the `ispans` entry and `site.addr` THE DRAFT that
no longer honours the place — the rendering draft, or the `also` draft
whose entry failed — nothing committed, every other draft's re-window
discarded with it: the client re-reads that draft and composes its
places afresh (the editor orders its own bursts around the act, and the
race face that names whose write moved the ispan is the client's, read
off the change feed under the draft `site.addr` names). AND THE STRAY PLACES WITH
THEM: where the draft arranges words a correspondence record the
caller may read already names as its `from` — a record homed in the
draft itself, its words left there by an act the editor's mapping does
not reach, a second device's undo made before it learned the records,
an agent's raw `reinstate`; or a record homed in another draft the
caller reads — the quoted draft's, an `also` draft's, a granted
draft's — whose words the draft holds by transclusion and an earlier
shot of that draft published, into this document or into another (the
link-sets design §5.5, the counterpart first) — the client re-composes
such an ispan BY REFERENCE to the record's `to`, the published identity
(an ispan whose `origin` is `doc`'s own trunk, or the other published
document the record's `to` lies in), and sends its kept place beside
it as it sends a draft-native ispan's — in `places` for the rendering
draft, in a draft's `also_places` entry for a stray ispan that draft
arranges; the commit reads every
correspondence record the caller may read whose `to` covers the ispan,
wherever homed — one record, a piece of one at its offset, or several
adjoining records a piece each, the two slots of a record being of
one width — checks that the draft still arranges the record's `from`
words at the place, by identity as above, and re-windows them there
onto the record's `to` in the same transaction: the member places the
ispan by reference as any ispan of a published document, no identity is
minted and no record written, the draft's link ispan-list is untouched
(links move with identity), and the words show as published wherever
the draft is read from then on. A record the caller may not read is
never used. A stray ispan no record the caller may read covers whole is
refused `stray_place_unrecorded`, permanent, `site.index` the `ispans`
entry and `site.addr` the draft being re-windowed at it, nothing
committed — a place beside an ordinary
window onto another document, which no record names, among them: a
placed window is re-windowed through a record or refused, never
silently kept; a record names fresh identity once, at the publication
that minted it, so the client re-reads the records and re-composes the
ispan by them. A request that sends no places, or `null` at every entry,
in either list is the shot as before: every draft is left as it
stands. The shape is the codec's, refused ahead of every store: a
`places` list longer than `ispans`, a place in a request naming no
`draft`, one outside the content subspace, or one that is no
V-position is `malformed` with `site.index` the entry; a place in
`places` stands beside any ispan, at either form, and whether it
re-windows is the commit's to decide. For `also_places` (§Arrangement,
`publish`): an entry naming a draft `also` does not name, repeating an
earlier entry's draft, or that is no object of `draft` and `places`,
and more entries than `also` names drafts, are `malformed` with
`site.index` the ENTRY; a list longer than `ispans`, a place that is no
content V-position, and a place beside an ispan of the rendering draft's
or of another `also` draft's identity — which that draft alone is
re-windowed at, through its own list — are `malformed` with
`site.index` the PLACE within the entry's list. The board's own
producers send none.

**The deposits** (the link-sets design §5.7). A publication may carry,
beside its shot, THE LINKS it accepts, THE RETRACTIONS it makes, THE
READ-WITHS it declares and THE DAUGHTERS it supersedes — `links`,
`retract`, `read_with`, `supersede`
(§Arrangement) — and THE EDITION CLAIM (`claim: true`, typed `3.14`,
`from` the edition, `to` the `draft`), homed in the edition the commit
mints OR names: its target may be THE MINT FORM, an edition minted
under `account` in the same commit with its first member, the claim
homed in it; or the document form's `doc` may be an edition holding no
member yet, the claim then homed in `doc` and landing with its first
version. The claim is a first version's alone: where `doc` already
holds a member the publication is refused `claim_refused`, permanent,
`detail` `member_stands`, `site.addr` the edition, nothing committed —
read with the plan, behind the shot's own table and the twin fence —
and the act that exists is the shot without its claim. All of it lands
in the shot's ONE commit, in one order: the mint, the shot's own table
through the source gate, the twin fence, THE PLAN — the validation
below, the first refused entry refusing the whole, nothing committed —
the shot, the records, then the deposits per home (the member first,
then a minted edition, then every other home in address order, an
edition `doc` names among them; inside a home the edition claim, the
copies, the retractions, the read-withs, the supersession claims, each
list in its declared order), then THE ORIGINALS the private rider
`originals` ends, in declared order, each at its own home — over a
rest, the fresh mark of the original's type first, seated as any draft
formatting is, then the original's retraction, `nullify`'s tuple,
unseated — then the re-window. Within one commit a home's link
addresses RISE in that order, so a reader sorting a home's links by
address reads them as the signed entry lists them. THE PLAN, read on
the committed state the transaction opens on: (3) each `links` entry's
home is the tag `member` or a registered, published trunk document of
yours (`link_home_refused`; another's home `not_owner` naming it); its
slots take the make-link checks — the content clause by slot, the
budget, an empty type, the retraction class and the three fenced
classes (`not_content_subspace`, `slot_too_large`,
`empty_type_resolution`, `retraction_class`, `dc_violation` — the two
commons fences answering `credential_refused` with their own tokens
ahead of the store, as a `make_link`'s do), each with `site.index` the
entry; a type naming the read-with is `read_with_in_links`; its `old`,
where named, must be resident, private, active and yours, standing on
the words the shot publishes through a content span — an original
reaching them through a whole-work end alone, a unit span at a
document's address or an account's, is refused with `whole_work`: the
corner's link, which no panel offers — and not superseded by an active
claim of yours naming a public successor homed in a published document
of yours whose ends cover every published content span of the entry
that the member the request's `base` names does not arrange over its
positions 1..`base_extent` — a span the base holds is no successor's to
cover, so an original is offered again only at a version that brings in
words of it its copy does not reach, and every published span held, the
claim supersedes it; the bare document and a request with no base hold
none — an entry with an end on the shot's own new words never so
superseded, as nothing standing covers fresh words, nor, where `old` is
itself a successor, its own original superseded by such a claim over the
entry's published content spans whole, whatever new words the entry
holds (`old_refused`, `detail` the cause); a second
entry naming one `old` is `duplicate_original` at the second. (4) each
`retract` entry names a resident link of yours homed in a published
document of yours (`retract_refused`: absent, not_owner,
not_published), and one of a class the nullify class refuses to
retract (§Links (writes)) is `retract_refused` with that class's token
— audit_view, not_retraction, not_revocation; a target ALREADY
RETRACTED is SKIPPED, the entry committing nothing. (4′) each
`originals` entry — THE PRIVATE RIDER beside `retract` — names a
resident link of yours homed in a PRIVATE document of yours
(`original_refused`: absent, not_owner, public), once (duplicate at the
second); its `rest`, where it names one, content I-spans within the
slot budget (not_content_span, too_large) of an original whose type is
no class the open surface never writes — the retraction, supersession,
`replaces` and correspondence classes, each with one writer that is
never a fresh mark (fenced_type) — each span within some content span
of the original's ends (rest_outside), the fresh mark then the
original's type over the rest's spans, each in the end of the original
it lies within; and an ACTIVE claim of yours names the original as
`old` and, as `new`, a mark of THIS request's `retract` list, as sent
(unclaimed) — so only the original of a mark taken off in this commit
can ride, never an arbitrary private retraction; one of a class the
nullify class refuses to retract is `original_refused` with that
class's token, as a `retract` entry is; an original ALREADY RETRACTED
is SKIPPED, the entry committing nothing, as (4) skips its target. (5) each
`read_with` entry names a registered trunk document of yours,
published (`read_with_refused`: not_registered, not_document,
not_owner, not_published); a read-with from the edition to it already
standing in a published home of yours is SKIPPED; at the mint form
none can stand, and every entry is written. (6) a `supersede` list
stands only beside a shot that lands on the TRUNK: where a member
stands and the base is not the trunk's head — an older member, a
daughter, or the bare document, each landing as a daughter (the
destination, above) — the list is refused whole, ahead of every
entry's own check (`supersede_refused`, `detail` `head_moved`,
`site.index` 0 and `site.addr` the trunk's head); then each `supersede`
entry names a REGISTERED VERSION MEMBER of `doc`'s own chain
(`supersede_refused`, `detail` `not_member`: the trunk itself, a
document or member outside the chain, an element address, a member not
yet minted, and every entry at the mint form, whose edition has no
chain before the commit), other than the member the shot appends to —
its base (`detail` `base`) — and once (a second entry naming one
daughter is `detail` `duplicate` at the second); a daughter an ACTIVE
claim of yours already names as its `old`, homed in any document of
yours and whatever its `new`, is SKIPPED, never refused — the entry
commits nothing, the publication lands. A copy is homed where the
entry says, typed as given, its ends as stored — the tags resolved to
the addresses the commit mints, a member-position end to the I-spans
the shot's own ispans hold at those positions as the commit placed them,
the ordinals counted over `ispans` (the member's leading positions for a
shot naming no `stretches`, the positions of its change for one naming
them, the same I-spans under either form) — and its original's supersession
claim beside it in the original's home; a retraction is `nullify`'s
tuple at the target's home; a read-with is typed `3.71`, `from` the
edition, `to` the set, homed in the set; a supersession claim is
`assert_sup`'s tuple — typed the supersedes class `1.1.0.1.0.1.0.1.4`,
`from` the daughter's unit span, `to` the unit span of THE MEMBER THIS
COMMIT MINTED — homed in `doc`'s TRUNK (the edition's own link
subspace, where the edition claim lands at the document form: one home
for every daughter's claim, a key that stands before the commit, the
signer naming it from the request's `doc` alone, the feed row naming it
as it names the edition), unseated as `assert_sup` leaves its claim,
the one writer of a claim over two version members. The deposits are IN THE
SIGNED FRAME (§Arrangement, `publish`'s body): behind the shot's rows,
one group per PUBLIC deposit in the order above — the home, one
length-delimited element, the tag `member` or `edition` where the
commit mints the home, else its address; the kind, one byte, `0x01`
the edition claim, `0x02` a copy, `0x03` a retraction, `0x04` a
read-with, `0x05` a supersession claim; then the four rows the deposit's own act signs — the type,
`from` and `to` slots as the store will hold them in the `0x03` slot
row, a tag spelled as its token where a span's start goes and the EMPTY
element where its width goes, or, for a member-position end, the
`0x04` row `be64(n) ‖ (be64(ordinal) ‖ be64(width))*` as the request
spells it; then the `replaces` row EMPTY. A supersession claim's group
is the trunk's address delimited, `0x05`, the supersedes class's one
unit span, the daughter's unit span, and `to` ONE TAG ELEMENT, `member`
— the member the commit mints, whose address no signer holds before the
commit — then the EMPTY row. A skipped entry has no
group — the signer reads the skip as the board does — and the private
claims are in no group, nor is the `originals` rider: its writes are
private, a retraction and a fresh mark at the original's own home, so a
request carrying the rider alone signs today's body byte for byte,
while the board plans it and refuses it by entry ahead of the signature
check as it does every deposit. A request carrying no deposit signs today's
body byte for byte. A signature over a body missing a deposit's rows,
or naming a skipped one, is `attestation_invalid:signature`. A retry
of a committed publication under the same `id` on the same session is
answered from the retry memo BEFORE the admission judges it — the
originals its own commit made public would refuse it `old_refused`
otherwise (§Correlation and idempotency). The feed row of the commit
names the member first, then the edition at the mint form, then the
draft where a record landed in it, then every other home the deposits
touched in address order — the edition `doc` names, where the claim
landed in it or where a supersession claim landed in it, among them;
a skipped daughter names no home (§The change feed). THE EDITION CLAIM's
reader is `edition_claims` (§Namespace), and a minting publication's
member is `E.1` of the edition `E` the ack's address lies under, as a
first version claimed into an empty edition is `E.1` of the `doc` it
named. THE SUPERSESSION CLAIM's readers are `in_claims` at the
daughter and `out_claims` at the member (§Link discovery reads):
`in_claims{y: the daughter, view: active}` answers the claim, its
`new` the member and its `home` the trunk, so a client that lands a
merged version and loses the acknowledgment reads whether the shot
landed off the daughter — a landed shot carried its claim.

**The race at a supersession claim.** The claim's `new` is the member
BY TAG — the one address of the claim no signer holds before the
commit — and that member is always the TRUNK's next. Where the head
moved under the shot, so that the commit would mint the BASE's
DAUGHTER (the destination, above), a request carrying `supersede` is
refused whole: `supersede_refused`, permanent, `detail` `head_moved`,
`site.index` 0 and `site.addr` the trunk's head, nothing committed. No
claim names a side version: one would stand for good (the permanence,
below), and a later publication naming the daughter would be SKIPPED on
it. The refusal is the plan's (6), which the daemon runs as it composes
the body a signature is checked against, ahead of that check: a signed
request over the old head is answered this code with its signature
unchecked, never `attestation_invalid`. The client composes the merge
again on the head `site.addr` names and signs the new body. A shot
carrying no `supersede` keeps the destination's rule and lands as the
base's daughter.

**The permanence of a supersession claim over members** (§Credential
refusals, item 5, the supersession claim): its `new` is a published
member and its `old` a member of the claim's owner's own chain, so the
claim joins the class `nullify` refuses to retract — a merged version
stands for good, and so does the fact that it took the daughter in; the
owner's `nullify` of it is `nullify_audit_view`, and no act retracts it.

**The in-lock reads' budget** (the link-sets design §5.7). The reads
the one commit makes under the daemon's serialization lock — the claim
read per `links` entry and per `originals` entry, the presence read per
`read_with` entry and the claim read per `supersede` entry, each over
the caller's link-holding homes; the twin fence's stab per re-inserted
ispan; the shot's lookup of each ispan placed by reference, that every
address it names holds a value; and the re-window's ispan-list steps, the
check of every kept place
of each re-windowed draft and the one record that replaces them — are
PRICED BEFORE THE LOCK IS TAKEN, off a lock-free snapshot of the head:
the caller's link-holding home count × (`links` entries + `originals`
entries + `read_with` entries + `supersede` entries), plus, per draft the
commit re-windows — the rendering draft where `places` carries a place,
each `also` draft where its `also_places` entry does — A BOUND ON WHAT
THE COMMIT READS AT ITS PLACES, whatever the draft holds and wherever
the places fall. The check descends to each kept place that stands
apart from the one before it and steps along the list to one that opens
where the one before it ends, reading no ispan between two; the record's
one fold splices the list where the places cut it, at its push — the
board answers a transaction's seal itself and folds no record again. With `E` the ispans the
draft's lists carry a place at, `P` their pieces, `A` the places that do
not open where the place before them, in the request's order, ends, and
`L` the height of the draft's ispan-list's tree and one — a level for
every eight to sixteen times the ispans — the commit that lands takes at
most `3 × E + 5 × P + ⌈P ÷ 7⌉ + A × (2 × L + 15) + (A − 1) × (4 × L + 46) + 5 × L + 63`
steps (`17 × (A + 1)` in place of the kept stretches' last two terms where
the draft's list is one leaf, sixteen ispans or fewer), and the commit
that refuses, a place having moved, `E × (2 × L + 18) + 3 × P + ⌈(P + E)
÷ 7⌉` for its check alone, every place found by a descent; the term is
the greater. So the places are priced at the places, few or many, with
no step for an ispan no place reaches, and the charge is within four times
what the commit takes in a draft past one leaf;
plus one per re-inserted ispan; plus one per ispan placed by reference —
every ispan the shot does not re-insert, each looked up once at most,
where the walk under a lookup, a step a stored piece of the words the
ispan windows, is priced by no term — against
`MAX_PUBLICATION_READS` = 708608 (173 × `MAX_SLOT_SPANS`), THE FIRST TERM
HELD BESIDES BY ITSELF: the home count × the entries against
`MAX_PUBLICATION_ENTRY_READS` = 65536 (16 × `MAX_SLOT_SPANS`), since a
probe of a home is no step of a list, and as many probes as the reads'
budget has steps hold the lock far longer than those steps do — an ispan no list
places costs the re-window nothing, and a piece is an ispan's share of the
pairing, or a stray ispan's per record covering it that the caller may
read, a record homed in a document the caller may not read counting for
nothing; and the height of a draft's tree is read
only where the caller may read that draft, a draft the caller may not
read adding the pieces placed in it and nothing of its own, whatever it
holds; and a link-holding home is
counted only where the caller may read it, a home the caller may not
read counting nothing, whatever it holds — every home under its account
for a principal seated at one, and for the node's own principal, seated
above every account, the homes it may read and no private draft of
another account's — AND THE STAGED
BYTES, beside the reads (the link-sets design §5.6, M6): the
bytes the one commit
would stage, priced from the worst-case table off the request, every
ispan of the request at the bytes of the addresses it is journaled with —
per draft-native ispan its placement and its correspondence record, per
piece the pairing cuts it into, the words placed as the fresh identity
they become and the record in the draft the words were, and its values
BY THE UNIT: an atom, or a
whole run of single bytes, each priced one fixed figure and its own
bytes, the units being the ones M5's count answers (`too_many_values`,
below), so a long run of typed bytes is priced near its length and
never a record a byte, and counted only where the caller may read every
draft the request names — the price is taken ahead of the store's own
judgment of who owns a draft, so of a draft the caller may not read it
counts no unit and reads no value, whatever that draft holds; per draft
the commit
re-windows its one record of kept places, and per kept place that
record's change per piece, a stray place's per record covering
it that the caller may read; per `links` entry its copy at the spans its slots spell (an address
as its unit span, an I-span as itself, a member-position span as up to
the fewer of its width, the request's ispans and one slot's 4096 spans —
the commit resolves such an end no further than one span past a slot's
budget before it refuses it `slot_too_large`) and its claim; a
retraction per `retract` entry, a read-with per `read_with` entry, a
claim per `supersede` entry; a retraction per `originals` entry and,
where the entry names a `rest`, a fresh mark at the rest's spans and the
original's stored type — the type read only where the caller may read
the original's home, a link homed where the caller may not read priced
as an address where no link stands; the
shot's own records — its placing record carrying an ispan's bytes per ispan
the request places, an ispan placed by reference at its own start and
width as the request spells them, 104 bytes at eight components and
some three kilobytes at the 256 an address may have, and one entry per
stretch of `stretches`, so a shot
that names its change is priced at the ispans of the change and one that
sends its whole arrangement at every ispan of it; the member's own
address in its mint and in that record, a daughter's a component longer
than a trunk member's, twelve bytes in each — and, at the mint form,
the edition's mint and claim
— against the kernel's transaction budget, `MAX_TXN_BYTES` = 67108864
(64 MiB), an upper bound on what the kernel charges, so the kernel's
own `txn_over_budget` is met only by a bug or a race; and a request
past any of the three is refused `publication_over_budget` — permanent,
no `site`, `detail` naming each bound passed with its figures: the
entries' reads and their budget, the five
read terms, their total and budget, the bytes and the transaction
budget — ahead of the write permit, both locks and every other refusal
of a publication's, the publish-class gate included, so a refused
request costs no permit, parks behind no writer and commits nothing.
The counts may move between the pricing and the commit: the budget is
conservative by design, a request it admits may cost a little more
under the lock and one it refuses would have cost at least its price.
The budget is the 65536 reads were first held to, raised by what the
re-window's term rose by when it became a bound: a first publication
placed ispan for ispan was charged three steps an ispan — the ispan, its piece,
its fence stab — and is charged `2 × L + 21` and two sevenths an ispan, the
commit that refuses finding each place by a descent, with its fence
stab 32 2/7 at five levels, the tallest a draft of 21,845 ispans stands
and what one typed in order does: 10.76 times, and sixteen times that
is 172.2, so 173, the least that admits those ispans still.
What the entries' budget admits: 4096 entries over 16 link-holding
homes, 1024 over 64, 16384 — four lists at their cap — over 4. What the reads admit beside them: one typed word — one placed ispan — in a draft of
any length, at its place: 60 steps in a draft of one leaf, 108 in a draft
of 4,096 ispans and 115 in one of 65,536, their leaves full, seven steps
a level where a draft built by edits stands taller, and its one fence
stab; 6,903
typed words, a place each, among the windows of a draft of 65,536 ispans,
93 steps a word, its fence stab and a lookup a window; 1,613
placed pieces in a draft of 4,167 ispans, at
150,261 steps and 1,613 fence stabs; a first publication placed ispan for
ispan of a draft of up to 21,948 ispans at five levels, 32 2/7 steps an ispan
with its fence stab, and of up to 23,397 at four levels, two steps
fewer an ispan; which is inside the 65,536 ispans one request's
list carries, so a publication that re-windows a draft at more places
than that is refused here though its frame parses; every ispan one
request carries placed by reference, 65,536 lookups; the terms share
the one budget. What the bytes refuse that the
caps alone do not: a request within the 8 MiB body can command far more
staged bytes than one
transaction holds — a `links` entry's member-position slot is up to
4096 stored spans for 36 bytes of body, a stored span is about ten
times its spelling, and an ispan re-supplying the positions of many
earlier ispans is re-windowed a piece each — so the price, not the
body cap, is what keeps a publication's staging inside the budget. The
same board prices the same request the same, so the act that exists is
a narrower request — fewer entries, narrower slots, or fewer places —
which the ceremony prices before the act: `publish_cost` (§Arrangement)
answers a request's six figures and the three budgets, by the function
this refusal reads, to a client that asks before it sends — and, beside
them, the units its re-insert comes to and the two budgets the store
holds that to, the shot's own refusal (`too_many_values`, below). Off the same
snapshot, a request whose `links` name an `old` has its BASE read too:
the ispans the member its `base` names arranges over its positions
1..`base_extent`, which (3) leaves out of what a successor must cover. A
published member's positions never change, so the read the lock does
not cover is the read the commit would make, and it is no term of the
price.

**The position-fenced read** (the link-sets design §5.7). A home's link
ordinals RISE WITH COMMIT POSITION — within one commit in the order
above, and across commits: the frontier a mint reads is folded state,
moved by every committed mint and by nothing else, so a later commit's
links in a home take ordinals above every ordinal an earlier commit
minted there, and `read_link`'s `at` rises with the ordinal. A commit's
deposits in a home are therefore ONE CONTIGUOUS ISPAN of the home's
ordinals — those whose `at` is the row's position — and a verifier or a
log holding the row's position and its `docs` finds them home by home
with `O(log n)` `read_link`s: a binary search over the home's ordinals
for the first whose `at` is at or past the position, and for the first
past it. No read serves a home's link frontier by itself: `read_link`
past the frontier answers `link_value` with a null `link` and a null `at`,
exactly as an address in a home the reader may not read does, so a
reader of a home it may read finds the frontier by a galloping probe —
ordinals 1, 2, 4, 8, … until the null, then a binary search between
the last link and the first null — `O(log n)` `read_link`s more; a
retracted link still answers its value and its `at`, so the ispan has no
hole.

**Head-float** (PUB-2.49, PUB-2.50, PUB-2.53). Every arrangement reader
of a bare DOCUMENT address answers the document's trunk HEAD — the
latest trunk member — and not the pre-chain arrangement a shot
superseded, unless the request asks for it (below): `retrieve_v`,
`line_numbers`, `retrieve_doc_v_span`,
`retrieve_doc_v_span_set`, `show_origin`, `compare`, the whole region
family — `image`, `find_links_v`, `count_v`, `window_v`,
`count_v_by_home`, `find_links_v_history`, `retrieve_endsets` — and the
pointwise pair, `project` and
`discoverable_from`, which read the link against the arrangement a
reader of `d` sees, so a projection's V-coordinates are the head's, as
`image`'s are; `version` of a bare address shares the head's
arrangement; and `doc_metadata`'s `arranged_at` is the head's entry —
when the text a reader of the bare address reads last changed — though
its `own_count` does not float (below). Daughters never float: the bare
address is the trunk's.
A VERSION address answers its own member, forever. A memberless
published document answers its own arrangement — the pin taken here:
until the first shot, the document's pre-chain arrangement (the home's
ceremony atom, say) IS its reading surface, and the birth version then
carries what the client re-supplies of it. A private document is
untouched: it has no chain, and a stamped member under one does not
move it. The registration check runs on the address named, ahead of
the float (PUB-6.37). NOT floated, pinned as the seam it is:
`show_deletions`, `find_docs_containing`, `delete_orphans`, `copy`'s
source spans, and `image` and each `compare` region carrying `own: true`
read the address named — a client comparing versions names the members.

The pre-chain arrangement is KEPT, and `own` is how a reader asks for
it (PUB-2.66). Once a published document has a member, its own
arrangement is frozen: an in-place edit is refused on every address of
the chain, and a declared deposit lands in the head. It is what a draft
begun before version 1 was copied from, and what a shot naming the bare
document as its base reads `base_extent` against. `image` with
`own: true`, and a `compare` region with `own: true`, read it
un-floated; `doc_metadata`'s `own_count` is its count, `"0"` on most
documents, so a client reads it only where that count is above `0`. On
every other address — a version
member, a draft, a private document, a memberless published document —
the address named is its own reading surface and `own` changes nothing.
The read check is the one the document's other reads take: whoever may
read the document reads this arrangement too.

**The deposit cell** (PUB-2.65, PUB-2.66). A declared deposit into a
published chain — `insert` with `deposit` naming a deposit-class type
(§Arrangement), named by the bare address, by the head, or by a pinned
older member — lands in the HEAD member's arrangement and nowhere else,
judged fresh against the head's extent; the atom's identity is minted under the chain of the address
named (`1.0.1.0.1.0.1.4` for the bare address, `1.0.1.0.1.1.0.1.1` for
the member). A pinned member's arrangement never grows. The in-place
refusal (`published_target`) stands on every address of the chain.
The change feed's entry for the deposit names the address
written to (§The change feed).

**The source gate** (PUB-8.1's second constraint, PUB-8.4, PUB-8.5,
PUB-6.23, PUB-6.24). Every ispan's origin must be readable to the
session principal, consulted per DISTINCT origin in ispan order, after
ownership and before any existence answer: the FIRST unreadable
origin refuses `withheld` — disposition reorder (a later grant is the
one event that fills it), `site.addr` the origin's DOCUMENT, no
`detail` and no other site field, whether or not the ispan's addresses
exist. The document's own I-space needs no consult, and an ispan the base
already arranges is carried without one. The consult is the read
predicate (§The read predicate): an origin is readable when
published, or in the reader's subtree, or granted to the reader — a
sharing grant widens what the consult admits without changing this
shape.

The shot's refusals, in the order they answer — the table is in ANSWER
order, the store's door putting the destination's registration ahead of
its ownership (PUB-6.37) and PUB-6.36's slots following — every one
commits nothing:

| code | disposition | `site` | when |
| --- | --- | --- | --- |
| `publication_over_budget` | permanent | — | the request's in-lock reads are priced past `MAX_PUBLICATION_READS`, or the bytes its commit would stage past the kernel's `MAX_TXN_BYTES` (the in-lock reads' budget, above) — off a lock-free snapshot ahead of the write permit, both locks and every refusal below, the daemon's publish-class gate included; `detail` names the bound passed with its figures, the reads' five terms — the ispans placed by reference the last of them — or the bytes |
| `doc_not_registered` | reorder | — | `doc` is not registered — answered ahead of ownership, so an unregistered address never discloses an ownership verdict |
| `not_owner` | permanent | `addr` = `doc` | the session principal does not own `doc` (PUB-6.36's slot 1, judged once `doc` is registered) |
| `source_not_registered` | reorder | — | `base`, `draft`, each draft `also` names in its order, or an ispan's `origin` is not registered (in that order) |
| `not_owner` | permanent | `addr` = the named draft at fault | the session principal does not own a draft the shot names — `draft`, or one among `also` — the unowned-draft edge PER HOME: each named draft asked in the request's order right after its own registration and ahead of the next draft, the ispans, the source gate and every readability question |
| `bad_ispan` | permanent | — | an ispan's `origin` is not the document that minted its `i_start`, or `i_start` is not a content element |
| `private_source_versionless` | permanent | — | `doc` is PRIVATE — a private document has no chain (PUB-2.9's flag-`true` face) |
| `base_not_in_chain` | permanent | — | `base` is a document, or a member, outside `doc`'s chain |
| `base_superseded` | permanent | — | the shot names no base and `doc` already has a member |
| `base_extent_too_large` | permanent | — | `base_extent` exceeds the base's arranged content count |
| `withheld` | reorder | `addr` = the origin's document | an ispan's origin is not readable to the session principal |
| `already_published` | permanent | `addr` = the member the words were published into | a draft-native ispan overlaps the `from` of a correspondence record homed in the draft (the twin fence, above) — read inside the transaction, after the shot's own table through the source gate and ahead of the count and the existence walk |
| `too_many_values` | permanent | — | the distinct positions the draft-native ispans name exceed the re-insert's position budget (M5's `MAX_REINSERTED_VALUES` = 1048576 positions; a position two ispans name counts once) — arithmetic on the request, asked ahead of every stored value |
| `too_many_values` | permanent | — | the units those positions come to exceed the re-insert's unit budget (M5's `MAX_REINSERTED_UNITS` = 131072 units: a value that is not one byte, or a whole ispan of one-byte values standing together in a stretch of positions the shot mints at one time, two staged records either way) — counted off the drafts' stored values as the commit will stage them, in the ispans' order, ahead of anything staged; the count stops at the first unit past the budget or at the first position that holds no value, whichever it meets first; the code of the row above, told apart by the store's message |
| `dangling_source` | permanent | — | an address an ispan names holds no value — a draft-native ispan's met by the count above where it stands ahead of a unit past the budget, any other ispan's asked after the count |
| `too_many_ispans` | permanent | — | the placement exceeds the arrangement's ispan budget |
| `too_many_ispans` | permanent | `addr` = the document whose list it is | the list cap (§Rejection codes): the member the shot would mint would hold more ispans than an ispan list may (M5's `MAX_LIST_ISPANS` = 262144; its base's list with every stretch spliced in, which no count of the shot's own ispans tells) — `addr` the `doc` the shot names, judged at the end of the shot's own table; or a draft the commit re-windows would — `addr` that draft, judged at the end of its re-window; or a record's seat would leave its home's link list longer — `addr` the home; `detail` the count the write would have left beside the cap; the code of the row above, told apart by its site |
| `kept_place_moved` | permanent | `index` = the `ispans` entry, `addr` = the draft | the draft `addr` names — the rendering `draft`, or a draft `also` names — no longer arranges the entry's draft words at the kept place the request carries for it in that draft's list (the kept places, above) — a draft-native ispan's own identity, a stray ispan's record `from` — checked inside the transaction, last, draft by draft (the rendering draft first, then each `also` draft in `also`'s order), the earliest failing entry in `ispans`' order answering; a published document named as the `draft` answers `published_target` instead, ahead of every entry's check |
| `stray_place_unrecorded` | permanent | `index` = the `ispans` entry, `addr` = the draft | a kept place in the draft `addr` names stands beside an ispan of published identity the shot does not mint — `doc`'s own, or another document's words — and no correspondence record the caller may read names that identity whole as its `to`, wherever homed (the stray places, above) — read inside the transaction at that draft's re-window, ahead of the entry's check |
| `not_owner` | permanent | `addr` = the account | the mint form's parent account is not the session principal's (the deposits, above) — the shot's slot 1 on the account the edition is minted under |
| `claim_refused` | permanent | `addr` = the edition | the document form carries `claim: true` and `doc` already holds a member (the claim is a first version's alone; the deposits, above) — read inside the transaction with the plan, after the twin fence and ahead of the shot; `detail` is `member_stands` |
| `link_home_refused`, `old_refused`, `duplicate_original`, `read_with_in_links`, `retract_refused`, `read_with_refused` | permanent | `index` = the entry in its own list | the plan's refusal of a deposit (the deposits, above) — read inside the transaction after the twin fence and ahead of the shot, the first refused entry answering; `old_refused`, `retract_refused` and `read_with_refused` carry the cause as `detail` |
| `supersede_refused` | permanent | `index` = the entry in `supersede`; at `head_moved`, `index` = 0 and `addr` = the trunk's head | the plan's refusal of a `supersede` entry (the deposits, above) — read as the other lists' are, after them, the cause as `detail`: `head_moved` (a member stands and the base is not the trunk's head, so the shot would mint the base's daughter: the list refused whole, ahead of every entry's own check), then `not_member`, `base`, `duplicate` |
| `original_refused` | permanent | `index` = the entry in `originals` | the plan's refusal of an entry of the private rider (the deposits, above) — read after the retract list's and ahead of the read-with list's, the cause as `detail`: `absent`, `not_owner`, `public`, `duplicate`, `not_content_span`, `too_large`, `fenced_type`, `rest_outside`, `unclaimed`; or the target's class, the daemon's own cell ahead of the store, as `retract_refused` carries it: `audit_view`, `not_retraction`, `not_revocation` |

The daemon's mint class stands ahead of every row above: a `publish` at
the mint form by the owner of an `account` that holds no document is
refused `credential_refused:mint_home_first` (§Credential refusals) —
the edition would be the account's doc 1, and an account's doc 1 is its
home, minted by `create_new_document` with the mailbox beside it.
The daemon's own publish-class gate (`signed_session_required`, slot 4)
stands ahead of the store: a shot is publication's own act whatever
`doc`'s state, so from a bare session it is refused there even on a
private document — and the in-lock reads' price stands ahead of the
gate, before the daemon takes any lock. The faces (PUB-6.7), ⟨D⟩ the
document named and ⟨O⟩ the origin withheld:

* `withheld` — "⟨O⟩ is not shared with you — the shot windows it.
  Remove that window, or wait for its owner's grant." Nothing about
  how much of ⟨O⟩ the shot named (PUB-8.5).
* `base_superseded` — "the publish names no base and ⟨D⟩ has versions
  now — name the version the draft was staged from."
* `base_not_in_chain` — "the base is not a version of ⟨D⟩."
* `bad_ispan`, `base_extent_too_large` — the client's own arithmetic is
  wrong; there is no user-facing act to offer.
* `already_published` — "these words are already published as version
  ⟨k⟩ — reload this draft, and publish again only what you have changed
  since" (the link-sets design's DRAFT face; the member `site.addr`
  names is ⟨k⟩).
* `kept_place_moved` — "⟨D⟩ changed under this publication — the words
  you selected moved since you read them; look again and publish" (the
  DRAFT face, ⟨D⟩ the draft `site.addr` names — the one being
  published from, or another of the family it names; the race face that
  names whose write moved them is the client's, read off the change
  feed under that draft).
* `stray_place_unrecorded` — the client's own arithmetic is wrong: it
  re-composed an ispan by reference to published words no record the
  person may read names, wherever homed, or sent a place beside a
  window no record names; there is no user-facing act to offer, the
  client re-reads the records.
* `not_owner` naming a draft — ⟨D⟩ the named draft at fault, `draft` or
  one `also` names; the DRAFT face stands — "⟨D⟩ is not yours — a
  publication keeps its records in the draft it was staged in; publish
  from a draft of your own" (DRAFT).
* `private_source_versionless` on `publish` — the flag-`true` face of
  §The version-chain refusals: "⟨D⟩ is private — publishing means
  minting a separate edition."
* `old_refused` with `superseded` — "this link was already accepted
  into an earlier version — reload and offer only what is new" (the
  deposits, above; the DRAFT face); `old_refused` with `whole_work` is
  the client's own arithmetic — the composition offers no whole-work
  link, so no request it sends names one as an original — and so are the
  other deposit codes, with no user-facing act to offer.

### Credential refusals

Every `credential_refused` is the ordinary `rejected` shape with
`disposition: "permanent"` uniformly — the two attestation codes below
excepted, each carrying its own class — and `detail` carrying exactly one
machine token — key client behavior on the token, never on prose. A
bare session depositing a credential on a claimed board, for example:

```json
{"code":"credential_refused","detail":"signed_session_required","disposition":"permanent","op":"make_link","resp":"rejected"}
```

**The two attestation codes** (signed ops; the write-path check, which
runs on every CLAIMED board, with no operator switch, on a dispatched
publish-class write of the ELEVEN KINDS that have an entry frame —
`create_new_document`, `fork`, `version`, `create_well_known_document`,
`insert`, `publish`, `make_link`, `emit`, `nullify`, `assert_sup`,
`edit_link` — ABOVE the
claim entry, from a signed session, BEFORE the transaction — beside the
publish-class gate below, after it, and ahead of the store's own gates
(`delete`, `copy`, `reinstate` and `rearrange` have no frame: a published
document admits none of them, `published_target`); and, at THE RECORD
GRADE, on
every credential deposit above the claim, over the record's own `sig` at
the deposit's `make_link` — §The claim ceremony and credentials):

* `attestation_required` — the write carries no `attest` member.
  Disposition REORDER: the answer is a different request, the same
  content signed and attached — under ATTACH WHEN IN DOUBT the ordinary
  path, since the publish class is the daemon's classification over the
  resolved publication state and not a property of an op kind. An
  `attest` on a write outside the class, or on the UNCLAIMED board, is
  DROPPED — never verified, never written, never refused. AND, at a
  credential deposit above the claim, THE RECORD CARRIES NO `sig` AT ALL —
  the record grade's fence, answered at the deposit's `make_link` (the
  record's `sig` member is its one carrier) — a fence with NO POPULATION
  on a conforming daemon: a record-kind atom carrying no `sig` is refused
  at its own `insert`, `record_sig_required` (below), and lands nowhere,
  so the only atom this reaches was deposited below the claim or past the
  check by the operator's hand; REORDER, the act that exists being a new
  record composed with its `sig`, inserted and linked.
* `attestation_invalid:<cause>` — the `attest` does not verify; the
  `detail` is the code joined to its cause: `signature` (no enrolled key
  of the algorithm verifies both halves over the frame the daemon
  composed — wrong bytes, a wrong `board` term, a body composed
  otherwise, a `publish` re-submitted over another base; PERMANENT: the
  same request is refused the same, and the client's next act is a
  different one, the frame re-composed and re-signed),
  `not_enrolled_at_position` (the set
  that opens the writer's account as of the write's base holds no key of
  the algorithm — an empty set included; PERMANENT, no retry under that
  key succeeds), `malformed` (the blob is not the tag's fixed width;
  PERMANENT, a re-compose), `board_unavailable` (the board has no `H.1`, so the frame's
  `board` term has no value — on a claimed board only while a refused
  `H.1` is owed: the next write's own turn writes the head, or the daemon
  does with no write sent, whichever comes first — its first try 5 s after
  the refusal, its tries never more than a minute apart — so at most the
  ONE write that comes before the head meets this (§The other endpoints);
  or on a journal damaged below `H.1`; REORDER: the retry is
  admitted), `withheld` (a `publish` COPIES IN an ispan whose origin the
  writer may not read — a staging draft's ispan onto a draft the read
  predicate withholds from it — and the store would admit the shot, the
  base carrying the ispan: no frame is composed over a value its author may
  not read, so no signature is verified over one; REORDER, as the store's
  `withheld` is — re-compose without the ispan, or re-send once a grant lets
  you read its origin), `frame_too_large` (a `publish` whose entry-frame
  body — the values its copied ispans name, read off the store — would pass
  the body budget, 8 MiB at parity with the frame routes' request cap;
  PERMANENT, as `too_many_values` is: a member is born whole, so publish
  in smaller parts). At a
  credential deposit above the claim the same causes over the record's
  `sig`, each with its class: `signature` (no key of the set that opens
  the record's HOME — the anchors alone where the act is anchor-grade —
  verifies it over the `record` frame the daemon composed: the record was
  signed over another home, another board, or by no key of that set),
  `not_enrolled_at_position` (that set, at that grade, holds no key of the
  blob's row), `malformed` (the `sig` is no hybrid blob's hex — an odd or
  non-hex string, or a width no row takes), `board_unavailable` (as for an
  entry).

**The entry frame's rows** (signed ops; the design record's one table,
stated by encoding). Every entry signature is made over
`framed("skep-entry-v1", [alg, board, account, doc, op, body])` — the tag,
then each member `be32(len) ‖ bytes`: `alg` the signing key's token;
`board` the head document `H.1`'s `(position, chain)` pair, `be64(position)
‖ chain` (§The other endpoints); `account` the writer's account in the
board's local form, dotted decimal; `doc` per op (below), one address in
dotted decimal — or, for `edit_link` alone, THE PAIR'S ROW, its two homes
as an address-list row of two: `0x01 ‖ be64(2) ‖ be32(len) ‖ d_s ‖ be32(len)
‖ d_a`, the successor's home then the claim's, no separator and no other
form byte; `op` the op-kind token as this document spells it; `body` per
op. The body's rows: THE SLOT ROW, a link slot AS THE STORE HOLDS IT — the
stored endset's spans, verbatim and in stored order — `0x03 ‖ be64(n) ‖ per
span: be32(len) ‖ start ‖ be32(len) ‖ width`, each tumbler in dotted
decimal; a slot given by ADDRESS stores as one unit span per address (the
address as the start, the unit at the address's own length as the width —
`1.0.1` is the span from `1.0.1` of width `0.0.1`), and a slot given as
V-SPECS stores as the I-extents the store resolves them to, which the
signer reads through `image` over each source before signing, against the
base the transaction will take, and which a later reader takes off
`read_link` or `find_links`; the EMPTY slot has one spelling, `0x03 ‖
be64(0)`; a slot signed over a resolution the base has since moved is
refused `attestation_invalid:signature`, re-composed and re-signed. THE
ADDRESS-LIST ROW, `0x01 ‖ be64(n) ‖ each address be32(len) ‖ dotted
decimal` — never a link slot's row: the `record` body's two slot rows (the
credential grade's, address-form by its own refusal), the one address an
optional row names, the base group's member, the pair's row. THE
OPTIONAL-ADDRESS ROW, one length-delimited group, EMPTY (`be32(0)`) where
no address is named, else the address as an address-list row of one. THE
VALUE-SEQUENCE ROW, `be64(count)` then each value `be32(len) ‖ bytes`. THE
EMPTY BODY, the three mints' and the well-known creation's: the member
PRESENT and empty, `be32(0)` in the frame, each under its op's own token.
Each op's `doc` and `body` are stated at the op: the mints' and the
well-known creation's (§Namespace, `version` under §Arrangement) — a
mint's `doc` the parent account, the creation's THE SLOT DOCUMENT's OWN
ADDRESS, `<account>.0.<slot>` — `insert`'s and `publish`'s
(§Arrangement), the five link writes' (§Links (writes)), the record
grade's (§The claim ceremony and credentials). The armed set of
`attestation_invalid`'s causes above is the whole of it: the widening to
the eleven kinds added no cause.

**Round 7's two refusals** (signed ops; `credential_refused`, PERMANENT
like the family's, each naming the act that exists):

* `record_sig_required` — an `insert` above the claim DECLARED under a
  credential kind whose one value PARSES as a record of that kind and
  carries no `sig` member. Refused at the `insert`, the earliest act the
  fault is decidable from: nothing lands, no orphan atom is minted. The
  act that exists is a different record — the same entries composed WITH
  their `sig` over the `record` frame (§The claim ceremony and
  credentials) — inserted and linked. Beside it, the check's reading of a
  declared deposit as a whole: an `insert` declared under a credential
  kind is EXEMPT from the entry signature only where its one value parses
  as a record of that kind, carries its `sig`, and lands in a doc 1 (the
  home a credential link can name); prose or any other bytes declared
  under the kind, and a signed record landed outside a doc 1, take the
  entry signature like any `insert` — `attestation_required` unsigned,
  committed SIGNED with `attest` otherwise.
* `system_account_keyless` — a credential deposit whose SUBJECT (the
  account the link's `to` names) or whose HOME's owner is the system
  account `1.1.0.1` (§The other endpoints, PUB-6.65): the system account
  holds no key and enrols none, ever. Refused ahead of the fold's own
  verdict on claimed and unclaimed boards alike, and — on the unclaimed
  board — a declared credential-kind `insert` into that account's doc 1 is
  refused the same at the pre-claim gate. The head writer's own rows are
  no credential deposits and never meet it. The act that exists is an
  enrolment under an account of your own.

**The system account's well-known refusal** (`credential_refused`,
PERMANENT like the family's, naming the act that exists), beside
`system_account_keyless`:

* `system_account_no_well_known` — a `create_well_known_document`
  (§Namespace) whose `account` is the system account `1.1.0.1`, at
  EVERY `slot`. The system account's documents stand from the board's
  birth, at their fixed addresses, so it has no well-known document to
  create: its document 2 is the head document (§The other endpoints),
  no mailbox, its documents 3 and 4 the board's own staging draft and
  time document, and its number 5 holds no document, ever.
  Refused WHOEVER ASKS — the token reads the request's `account` and
  nothing of the caller, the system account's own principal included —
  on claimed and unclaimed boards alike: it stands in the MINT class of
  the write order below, ahead of the board-state gate, so no caller is
  asked to claim first, to sign or to attach an `attest`, and none is
  told `not_owner`. The act that exists is a well-known document of an
  account of your own.

**The registrar's gate** (`credential_refused`; REG-2.1): `register_node`
(§Namespace) admits a node address to the board, and only the board's
REGISTRAR runs it — the CLAIMANT account's own principal in a SIGNED
session, under ANY key of that account's enrolled set: an anchor, a
device key, the labeled device key an unattended console signs with. A
content-scoped session of the registrar's (§Sessions) is admitted as a
full one is. Every other caller is answered by what it is, at the
board-state gate of the write order below, and commits nothing:

* on an UNCLAIMED board, `claim_first` — from bare and signed sessions
  alike, the claimant-to-be's own included: a board with no claimant has
  no registrar.
* from a BARE session on a claimed board, `signed_session_required` —
  whatever principal it binds, the claimant's own and principal `0`
  included.
* `not_registrar` — from a SIGNED session on a claimed board that is not
  the registrar's: another account's; principal `0`'s; and one of a
  keyless account beneath the claimant's. The last two are opened by the
  claimant's own keys (§Sessions) and are refused all the same — the gate
  reads the principal the session names, never the key set that opened
  it. PERMANENT like the family's: a session's principal is fixed at its
  open and a board's claimant never changes, so the same request is never
  admitted; the act that exists is the registrar's own.

A guest answers `unauthenticated` ahead of all three, as on every write.
The gate stands ahead of the store, so a refused caller is told nothing
of the address it named — not whether the node stands (`not_fresh`), not
whether it is too deep (`too_deep`).

**The media door's four tokens** (media lanes A and B; §Media under
§Operations): `unbound_cell`, `unknown_cell_schema` and `lease_lapsed`,
PERMANENT like the family's, and `index_rebuilding`, RETRY — the rebuild window's
answer while the cell index is rebuilt at open, in the binding's position
alone — answered at the write path's media step — behind every gate above
and ahead of the store — to a value naming the picture cell's kind in a
draft, or at the owner's own shot; stated with their faces and their
interim standing at their own section.

**The registry sequence's family** (§Registry under §Operations): a
`make_link` typed the registry's binding or endpoint, or a registration
row that carries a deposit, takes a sequence of its own, whose refusals
ride the same `rejected` shape under a code of its own,
`registry_refused` — `claim_first`, `signed_session_required`,
`not_doc_one`, `registry_form`, `malformed_record:<cause>`,
`attestation_required` and `attestation_invalid:<cause>` — the tokens
that family shares with this one spelled alike and never renamed, and
tabled with their classes at that section. The registry record's ATOM
takes this family's `record_sig_required` at its `insert`, as a
credential record's does: a record of the declared kind carrying no `sig`
lands nowhere.

Every publish-class write of the eleven kinds on a claimed board is judged;
the board's own daemon's writes as the system account's principal (the
head document's, the time document's and the registry's, in documents
`1.1.0.1` owns) are exempt by ownership and never dispatched. Every other
write, and every write at or below the claim, is outside the check and
answers as it does without one. Every credential deposit above the claim
is judged at the record grade; the ceremony's own deposits, at or below
it, are not.

The write order, as built. `unauthenticated` is slot 0 on every path: a
guest write (no token, unknown token, dead entry) answers M10's own
`unauthenticated` and never reaches a credential token. `not_owner`
stays `execute`'s own code — never a `credential_refused` detail — and
resolves AFTER every token below.

**Ordinary (non-deposit) writes** pass five gates, in the built order
(PUB-6.36 as RES-195 places the `nullify` cells), after the actor resolves:

1. The MINT class:
   * `mint_home_first` — MINT-FIRST: a `fork`, a `version` or a `stage`
     by a principal whose account's space has never held a document; a
     `create_well_known_document` (§Namespace) by the owner of the
     `account` it names, at any `slot`, where that account holds no
     document; and a `publish` at its mint form (`mint: true`, §The
     publish shot and head-float) by the owner of the `account` it names,
     where that account holds no document — its edition would be the
     account's doc 1. Mint the home first (`create_new_document`, which
     becomes the account's doc 1 and creates its mailbox in the same
     commit). The well-known creation's cell and the minting publish's
     answer the account's OWNER alone: anyone else falls through to the
     gates below and to `not_owner`, and is never told whether the
     account is empty.
   * `mint_home_public` — the first-mint publication door (PUB-8.20): an
     explicit `published:false` on the **first** `create_new_document`
     into an empty account you own. The home is public from birth;
     create it flagless (or `published:true`), then later documents may
     be private. A non-owner answers `not_owner` instead, and a later
     mint refuses nothing.
2. The `replaces` class — `replaces_not_standalone` (PUB-5.15; RES-309,
   RES-310): a link write whose OWN type slot names the `replaces` type
   `1.1.0.1.0.1.0.3.12` — a `make_link`'s `ty`, an `emit`'s, an
   `edit_link` successor's, alone or beside a subtype of its own. The
   type has ONE writer, `make_link`'s `replaces` member (§Links), which
   deposits the link beside its record in one transaction; nothing
   deposits one by itself. PERMANENT. It answers the owner of every home
   the write names; anyone else falls through to `execute`'s own
   `not_owner` (or `home_not_registered`), as for any link. Ahead of the
   board-state gate, so the owner is told before being asked to claim,
   to sign or to attach an `attest`.
3. The correspondence class — `correspondence_not_standalone` (the
   link-sets design §5.7, "the CLASS HAS ONE WRITER"; PUB-6.64's member):
   a link write whose OWN type slot names the correspondence record's type
   `1.1.0.1.0.1.0.3.102.1` — a `make_link`'s `ty`, an `emit`'s, an
   `edit_link` successor's, alone or beside a subtype of its own; the
   parent `counterpart` `1.1.0.1.0.1.0.3.102` is no member and stays the
   ordinary type a picker lists. The type has ONE writer, the `publish`
   shot's own record class — one record per ispan of draft identity the
   shot re-minted, `from` the ispan's draft-native span and `to` the
   member's span it became, minted in the shot's own transaction and
   homed in the draft (§The publish shot and head-float, the
   correspondence records); nothing deposits one by itself. PERMANENT. It answers
   the owner of every home the write names; anyone else falls through to
   `execute`'s own `not_owner` (or `home_not_registered`), as for any
   link. Ahead of the board-state gate, beside the `replaces` fence, so
   the owner is told before being asked to claim, to sign or to attach an
   `attest`. Its `nullify` is refused `nullify_audit_view` (item 5): the
   records are read on the ACTIVE view, so a retraction would
   un-correspond an ispan the version already holds.
4. The board-state gate, one arm per mode:
   * claimed — `signed_session_required` (the publish class): a
     bare-session op whose write lands in the PUBLISHED world. The
     inputs (PUB-6.43): an **explicit** `published:true` on any mint
     (`create`/`fork`/`version`) except the content-empty home mint — an
     account's FIRST `create_new_document`, exempt from a BARE session
     ALONE (RES-311): from a SIGNED session it is publish-class whatever
     its flag, the flagless first mint being the home born published
     (PUB-8.21), and takes the write-path check (§Credential refusals);
     a `create_well_known_document` by the account's owner at a slot
     whose document is created PUBLISHED — the bio's (3), the link
     page's (4), the policy document's (5); the slot's own state is the
     input, no member of the request, and no first-mint exemption
     reaches it, an account with no home being refused in the MINT class
     above (§Namespace);
     a flagless `version` of a **published** source (the inherit
     resolving published); an
     `insert`/`delete`/`copy`/`reinstate`/`rearrange`
     whose `doc` is a published document the caller owns — a version
     member reading as its document (PUB-2.15, §Arrangement); a link
     write homed in one (`edit_link` reads BOTH its deposits' homes
     — the successor's `d_s` and the supersession claim's `d_a` — a
     bare edit refused where either is published, registration and ω on
     both standing ahead); and — PUB-6.43's `nullify` row — a
     `nullify` whose record `home` OR whose
     `target` link's own home is published (a retraction LANDS at its
     target, so a draft-homed record against a published-homed link is a
     published write, while a draft-homed record against a draft-homed
     target stays a draft write). A foreign or unregistered argument
     answers `execute`'s own code instead (`not_owner`,
     `*_not_registered`) — for `nullify`, ω on BOTH the home and the
     target stands ahead of the gate, so a caller owning either alone
     answers `not_owner` and is never told what is published. Signed
     sessions, draft mints (flagless or `published:false`, into an account
     holding a document), the mailbox's creation
     (`create_well_known_document` at slot 2, the one slot whose document
     is private), draft writes, bare
     reads, `delegate` and the home mint from a bare session are outside
     the gate; the home mint from a signed session is publish-class and
     takes the check (§Namespace). ONE write is judged by none of this and
     takes the arm below, from every session: `register_node`.
   * claimed, `register_node` alone — THE REGISTRAR'S ARM (REG-2.1; the
     registrar's gate, above): `signed_session_required` from a BARE
     session, whatever its principal, and `not_registrar` from a SIGNED
     session that is not the registrar's, the claimant account's own
     principal under any key of its set. The registrar's `register_node`
     is admitted and carries no `attest`: the op is none of the eleven kinds,
     and a member presented beside it is dropped, never verified.
   * unclaimed — `claim_first`: an unclaimed daemon admits only the
     ceremony's own shape — `delegate` from principal 0, a
     `create_new_document` into an account holding no documents, an
     `insert` into the caller's own doc 1 — from bare and signed
     sessions alike; every other write refuses, `register_node` among
     them. Reads are untouched.
5. The `nullify` CLASS — three cells, one for each class of target link
   the write path recognizes off its own type-recognition input (the
   credential kinds, the GRANTS class, and PUB-6.64's audit-view classes;
   a subtype by prefix is its class's member). Evaluated **behind** the
   board-state gate (PUB-6.36 slot 5 behind slot 4): a session that may
   not write here is never told what the target link is — so pre-claim
   any `nullify` answers `claim_first` (the unclaimed arm), and once
   claimed a BARE owner's retraction that lands in the published world
   answers `signed_session_required` (the gate's `nullify` row above),
   never a class token. Once claimed and admitted by the gate, the
   record's OWNER gets the token while any other caller falls through and
   answers plain `not_owner`, byte-identical to its answer on a plain link
   (an entitlement scope, not a second rule; PUB-6.9's ω-first order):
   * `nullify_not_retraction` — the target is CREDENTIAL-typed: retraction
     never edits the key table (PUB-6.10; the token reaches the owner of
     the home the record is filed in).
   * `nullify_not_revocation` (PUB-6.30) — the target is GRANT-typed
     (`1.1.0.1.0.1.0.3.90`, §The read predicate). The grant fold reads
     the audit view, so retraction is
     never a second revocation path — a share is withdrawn by REVOKING it
     (a superseding grant record naming the grant's address). The token
     reaches the owner of BOTH the record's home and the target.
   * `nullify_audit_view` (PUB-6.64) — the target is of a class whose
     honored state is read under the AUDIT view, so a landed retraction
     would drop the record
     from the active-view reads that serve it (`find_links_*`, `count_*`,
     `window_*`) while the record still counted: the succession pair —
     `successor-of` `1.1.0.1.0.1.0.3.59` and the delegator endorsement
     (`endorse`, `1.1.0.1.0.1.0.3.42`); the consumption marker
     (`1.1.0.1.0.1.0.3.91`) and the journal designation
     (`1.1.0.1.0.1.0.3.22`); the rail record (`1.1.0.1.0.1.0.3.60`);
     the steward's classification link (`1.1.0.1.0.1.0.3.61`) where the
     LINK's OWN HOME is published — draft-homed, it is an ordinary link
     and its owner's retraction lands; the `replaces` link a grant is
     deposited with (`1.1.0.1.0.1.0.3.12`, §The read predicate): its
     retraction would leave every active-view read of the pair naming the
     EMPTY state for a grant that named a revocation; and the registry's
     classes (§Registry under §Operations) — the binding
     (`1.1.0.1.0.1.0.3.55`), the takedown record (`1.1.0.1.0.1.0.3.57`)
     and the policy link (`1.1.0.1.0.1.0.3.58`), each with its subtype
     rows by prefix, and the registration's request rows, answer rows and
     approval link, each at its own address (`1.1.0.1.0.1.0.3.54.1.1`,
     `…3.54.1.2`, `…3.54.2.1`, `…3.54.2.2`, `…3.54.2.3`, `…3.54.4`) —
     the endpoint (`1.1.0.1.0.1.0.3.56`) OUTSIDE by the
     same test, read on the active view with its org's own retraction
     landing, and the registration's vouch (`1.1.0.1.0.1.0.3.54.3`)
     OUTSIDE with it, its own retraction its withdrawal; and the
     SUPERSESSION CLAIM — `assert_sup`'s and
     `edit_link`'s, typed the supersedes ghost tumbler
     `1.1.0.1.0.1.0.1.4` — where the claim's `new` (its `to`, one
     address) is homed in a PUBLISHED document and its `old` (its `from`)
     is the claim's owner's own: a CREDENTIAL-typed link whose SUBJECT —
     the one address its `to` denotes — is the account that owns the
     claim, wherever that credential is homed, or any other link owned by
     the account that owns the claim itself — or, where the claim is the
     one a publication deposits over two VERSION MEMBERS (`publish`'s
     `supersede`, §The publish shot and head-float, the deposits), a
     member of the claim's owner's own chain, the daughter the member
     took in. Its ground is not the view
     it is read on but what it records: a claim that its owner's public
     copy supersedes its owner's own original is a fact of a past act
     that no act legitimately retracts — among them a rotation's trail
     (AUTH-5.59 step 2) over the genesis enrollment that seeded its
     owner, which its registrar homed in the registrar's own doc 1, and
     a merged version's claim over the daughter it took in, the member
     standing for good as every version does —
     refused, the claim keeps the ACTIVE view's claim reads (`in_claims`,
     `out_claims`) exact, a published copy leaving that view by its own
     retraction alone. The second key is RES-207's shape on the claim's
     other end — the TYPE and `published(document_of(new))`, a version
     member being published as its chain is — and the
     third reads `old`'s own link: credential-typed, its subject is
     compared with the account that owns the claim; otherwise its owner
     is compared with the claim's owner — a version member having no
     link to read, its owner is its chain's, read by ω as any address's,
     so a published merge's claim is never retractable by its owner.
     Outside them the claim is an
     ordinary link, its owner's retraction landing — the one correction
     path for a wrong claim — both where its `new` is PRIVATE (a
     correction inside the owner's own notes) and where it was asserted
     over ANOTHER account's ordinary link, or over a credential naming
     another account: the claim's write gates ownership of its homes
     alone, so an agent may name its hirer's public link `old`, and the
     agent retracts that claim, or the hirer in a session as that agent,
     while the owner of that `old`, owning no part of the claim, answers
     `not_owner`. ONE code for the class list; a client splits
     the face by the target's type, which the owner can read. The classes
     are the members' list, never the boundary: the next audit-view class
     joins the list and inherits the code. The R20 edition claim
     (`…3.14`) is OUTSIDE by the same test — read under the ACTIVE view,
     so its owner's retraction clears the state its faces read and is
     admitted. The token reaches the owner of BOTH the record's home and
     the target.

**Credential deposits** — a write whose TYPE slot names a credential
type (§The claim ceremony and credentials) — run a stricter order:

* Ahead of any lock, the shape slots: `emit_not_make_link` (every
  credential-typed `emit`, unconditionally — the emit path's dedup
  could phantom-ack an act `key_set` never shows), `resolved_from`
  (a credential `make_link` whose `from` or `to` is the V-spec form or
  the I-span form — deposit slots are address-form — and every
  credential-typed `edit_link`), and `replaces_not_credential` (a credential-typed
  `make_link` carrying a `replaces` member: a credential deposit's
  `replaces` row is EMPTY by kind — the credential class's fold is a
  set — so the member names a state no credential record replaces, and
  the record's `sig`, made over the empty row, could cover no link it
  would deposit; PERMANENT, from every hand).
* Under the credential write lock, the identity fold's own verdict —
  a deposit the fold would record but never honor is refused up front
  with the fold's token: `malformed_shape`; `not_doc_one` (the home
  pin: a credential link homed in a document of its account other than
  doc 1); `no_holder`; `not_genesis_registry`; `not_holder_retirement`;
  `would_empty` (a retirement naming the whole enrolled set);
  `nothing_changed`; `already_claimed`; `claimant_keyless`;
  `claimant_not_top_level`; `unpublished` (the deposit's home is a DRAFT
  document — read off the journaled bit, ahead of the home pin and of the
  payload parse, so a draft-homed deposit answers it whatever its record
  says); and the payload joins
  `malformed_payload:<sub>` with `<sub>` one of `too_large`,
  `foreign_content`, `missing_value`, `not_utf8`, `bad_record`,
  `duplicate_key:<n>`, `empty` (`<n>` a 1-based ENTRY index into the
  record's `keys`/`fingerprints` array).
* Then the daemon's own slots, in order: ONE slot holding TWO tokens, in
  this order — `preview_key` FIRST (an enrollment record naming ANY key
  of the preview kind, `fndsa512-preview-ed25519`, on a daemon launched
  without `--allow-preview-keys` (§The claim ceremony and credentials) —
  EVERY enrollment record, a genesis included; the test reads the
  entry's `alg` and decodes nothing, so a preview key that also fails to
  decode answers this token; the face: "this is a PREVIEW key, and this
  board enrolls no preview keys — make a key with a released client and
  enroll that"), then `undecodable_key` (valid-hex key bytes ANY HALF of
  which does not decode — the Ed25519 half to no point, the post-quantum
  half to no key, the FN-DSA half's header byte among its checks — can
  never sign, no half carrying a signature alone; refused at enrollment
  rather than discovered at a handshake);
  `too_many_enrolled` (the enrolled-set cap, **16** — daemon policy,
  raisable without format consequence; the enroll arm only, the
  ceremony's genesis exempt from the SET's cap — and held to its own
  bound on ONE record: a genesis record naming more than **16** keys is
  refused this token too, since a signed `POST /session` walks the set
  it seeds in full); then ONE slot holding TWO tokens, in this
  order — `content_session` FIRST (ANY credential-typed deposit — an
  enrollment, a retirement or a claim — from a CONTENT-scoped session,
  §Sessions: whatever key opened the session and whether or not the act
  is an anchor act, so an anchor key's content session answers this and
  never the token behind it; the act needs a FULL session), and behind
  it `anchor_session_required` (an anchor retirement, or a post-genesis
  anchor-flagged enrollment, requires a session an ANCHOR key of that
  account established — a bare session never satisfies it. A genesis is
  exempt — the seeding hand records the initial set, flags included —
  EXCEPT AT A HANDOFF, which the daemon tells by ADDRESS and by nothing
  else: a genesis is measured at the nearest KEYED account above its
  address, the account whose keys open it. Beneath that account's agent
  space — a child of its first sub-account `X.1` — it is a HIRE's;
  beneath an AGENT — a keyed account itself standing at `P.1.n` beneath
  its own nearest keyed account `P` — a SPAWN's; into a direct child of
  a forked lineage's SEAT — the blocked-prefix list's binding-writing
  account where the operator's header names one that is not the
  claimant, that seat's own first sub-account apart — an ADMISSION's:
  each device-grade, committing from any signed session. ANYWHERE ELSE
  beneath a party's keys — that account's first sub-account ITSELF, the
  agents' home, included, wherever the fold honors the genesis at all: a
  bootstrap-delegated, top-level account's first sub-account takes none,
  the fold's own verdict above answering `not_genesis_registry` from
  every hand, an anchor session included, and standing ahead of this
  slot — it is that party's HANDOFF, and wherever the
  set that opens the account holds an anchor it requires a session an
  ANCHOR of THAT set established, a bare session never satisfying it;
  where that set holds no anchor the handoff stays device-grade. A
  top-level account's own genesis — the ceremony's, an invite's — has no
  keyed account above it and meets no gate here); and the two
  board-state arms again — claimed: `signed_session_required` for ANY
  bare-session deposit, genesis included, and then, still claimed, THE
  RECORD GRADE (signed ops, 2a; §The claim ceremony and credentials):
  `attestation_required` where the record carries no `sig`, and
  `attestation_invalid:<cause>` where it carries one that no key of the
  set that opens the record's home — the anchors alone where the act is
  anchor-grade — verifies over the `record` frame as of the deposit's
  base (`signature`, `not_enrolled_at_position`, `malformed`, above);
  unclaimed: `claim_first` for any deposit other than the ceremony's own
  genesis and claim. The tokens ahead of `content_session` stay ahead: a
  content session's retry of an act another session committed still
  answers the fold's own token (`nothing_changed`, `already_claimed`).
* Behind the unclaimed arm, the CLAIM's own admission — `claim_residue`
  (PUB-6.63, PUB-6.35 clause (b); AUTH RES-202; beside `claim_first` in
  the pre-claim tokens'
  convention): the claim deposit is admitted only where the top-level
  account space — the accounts delegated under the claimant's node —
  holds EXACTLY ONE principal above the genesis floor, the one this
  ceremony's own `delegate` minted, and is refused otherwise from every
  hand, bare and signed alike, the cure verbatim: "this board carries
  pre-claim residue — re-genesis before claiming." The residue is another
  hand's keyed partial (steps 1–4 by a stranger at an exposed port) or
  the operator's own abandoned partial beside its lost-state retry; the
  input is the same frontier `next_account_prefix` answers under the node
  (`1.0.1` on a board with no residue) — cardinality and never provenance
  (the latch, not the id's secrecy, is what makes the one counted
  principal claimable by its minter alone); the floor is what the
  daemon's own genesis seeded — no top-level account today, computed from
  the genesis rather than assumed. A refused claim commits nothing and
  the board stays unclaimed, claimable by nobody until re-genesis. The
  fold's own verdicts stand ahead of it: an `already_claimed`,
  `claimant_keyless` or `claimant_not_top_level` claim never reaches this
  token.

## Operations

Arguments named `…address` must be T4-valid addresses; `…tumbler` fields
(delegation prefixes, node addresses) are raw tumblers. The principal
behind a write always comes from the session — it never appears in a frame.

### Namespace

**`create_new_document`** — mint a fresh empty document in `account` (your
account: resolve it once via `principal_prefix`). → `ack_addr`. The example
carries the optional idempotency `id`:

<!-- wire: request create_new_document -->
```json
{"account":"1.0.1","id":"req-1","op":"create_new_document"}
```

The optional `published` field is the three-valued publication flag:
`true`, `false`, or absent (absent and `null` alike). The wire
default is **private**. Absent resolves at the substrate: your account's
**first** document is born **published** — it is your home page, where the
board keeps your name and your keys — and every later flagless document is
private. `true` publishes, `false` keeps it private. One refusal is pinned:
an explicit `published:false` on the **first** mint into an empty account is
refused `credential_refused:mint_home_public` (permanent) — the home is
public from birth; create it first, then everything else is private by
default.

An account's first mint also creates the account's MAILBOX,
`<account>.0.2`, private and empty, in the same commit: the ack names the
home, and `doc_metadata` dates both at the ack's `at`, which is the
commit's position — one record past where the home alone would put it.
No later mint creates one. So every account that holds a home page holds
its mailbox from the same position, and no client takes a step for it
(`create_well_known_document` below).

The address answered follows the account's own count. The home page is
document 1, and after it an account's documents are numbered from 64: a
second document stands at the account's address followed by `.0.64`, a
third at `.0.65`. Numbers 2–63 are reserved for well-known documents, in
every account. The account's first mint also creates its mailbox,
document 2; no mint by this op creates any other of them.

On a CLAIMED board a mint BORN PUBLISHED — an explicit `published:true`
into an account that already holds a document, or an account's first
mint from a SIGNED session, flagless or `published:true` — carries the
optional top-level `attest` member (signed ops; §Credential refusals, the entry
frame's rows): the entry signature over the frame whose `doc` is the
PARENT ACCOUNT the document lands in — `account` itself, so the
signature attests that this principal performed this kind of act on this
board against this parent and nothing else — `op` `create_new_document`
and `body` EMPTY: the member present and empty, `be32(0)`. No minted
address enters the frame, so a client signs before the commit; two such
mints by one principal sign identical bytes, which the design accepts. A
later reader derives the parent account by `effective_owner` over the
minted document and composes the same frame. On an account's first mint
the commit's `attest` signs the home's act alone: the mailbox the same
commit creates enters no frame, so the signature confirms nothing about
it. The account's first mint —
the home, flagless or `published:true` — is outside the publish class
and takes no `attest` from a BARE session alone (PUB-6.43's exemption;
the claim ceremony's own mint): from a SIGNED session it is
publish-class — refused `attestation_required` without the member,
admitted with it — so the home of an invited member, a hired agent or a
handoff recipient reads SIGNED under its own key, never as the
operator's unsigned word (PUB-8.21; RES-311).

**`delegate`** — carve `new_prefix` off your account (or node) and register
principal `new_id` as its owner, atomically. Obtain `new_prefix` from
`next_account_prefix`; only the owner of the parent may delegate under it. A
principal prefix names a delegation path, so it is capped at 64 components —
deeper is `too_deep`. → `ack_addr` (the minted account address). A
`new_prefix` that is not T4-valid is `not_valid`; one that is not
account-tier (its zero component must be exactly one) is
`not_account_tier`; one with a principal already registered strictly
under it, `not_top_down`.

`new_id` is bounded at the parse: a value above **2^53 − 1**
(`9007199254740991`) is refused as any malformed frame is — the
`unparseable` rejection, `malformed`, `permanent`; no code or token of its
own — and nothing commits. That is the largest integer a JSON number carries
exactly: past it every JavaScript-backed READER of the wire — the browser's
guest reader among them, which reads a principal as a JSON number — rounds,
and would show or link the WRONG account wherever it names one; the Rust
frontend reads the number exactly (the browser opens no session and signs
nothing). The bound is kept for the wire's JSON readers: an id such a reader
cannot say back is registered by no board. A client minting `new_id` at
random draws it inside the range — 53 random bits, never a full `u64`.

<!-- wire: request delegate -->
```json
{"new_id":2,"new_prefix":"1.0.2","op":"delegate"}
```

**`register_node`** — admit a provisioned node address (bootstrap
provisioning; the address is supplied, not minted). A node address names a
provisioning path, so it is capped at 32 components — deeper is `too_deep`.
→ `ack_addr`. An `addr` that is not T4-valid is `not_valid`; one that is
not a descendant of the bootstrap node `1` is
`not_descendant_of_bootstrap`.

It is THE REGISTRAR's ALONE (REG-2.1): the board admits a node from the
CLAIMANT account's own principal in a SIGNED session — under any key of
that account's set, from a full session or a content-scoped one — and
from no one else. Every other caller is refused ahead of the store, by
what it is, and nothing commits: a guest, `unauthenticated`; on an
UNCLAIMED board, `credential_refused:claim_first`, bare and signed
sessions alike; on a claimed board, a BARE session
`credential_refused:signed_session_required`, whatever its principal,
and a SIGNED session that is not the registrar's
`credential_refused:not_registrar` — another account's, principal `0`'s,
one of an account beneath the claimant's (§Credential refusals, the
registrar's gate). Each is permanent. The store's own codes — `too_deep`,
`not_valid`, `not_node`, `not_descendant_of_bootstrap`, and `not_fresh`
for a node already admitted — stand behind the gate: the registrar alone
is answered them. The op takes no `attest`.

<!-- wire: request register_node -->
```json
{"addr":"1.1","op":"register_node"}
```

**`fork`** — mint a fresh **empty** account-tier document in your own
account. Shares **no** content: the content-sharing fork is `version`.
→ `ack_addr`.

<!-- wire: request fork -->
```json
{"op":"fork"}
```

`fork` takes the same optional `published` flag as `create_new_document`
(`true` | `false` | absent), resolved the same way at the substrate
(the store's own resolution, the same as the create path's) — a
first fork into an empty account is refused `mint_home_first` before the
flag matters, and a later fork is private by default. A forked draft is
the sibling draft the version-chain refusals point you to (§The
version-chain refusals): edited in place, and versionless until it is
published as an edition of its own. On a CLAIMED board a fork born
published (`published:true`) carries the optional top-level `attest`
member exactly as a mint born published does (`create_new_document`
above): `doc` the principal's own account, `op` `fork`, `body` EMPTY.

**`stage`** — THE STAGING ACT, one board operation: mint a fresh
**private** account-tier document in your own account that holds
`from`'s whole content by identity, and record in the board's own state
where the draft began — its BASE, its SOURCE and the extent the copy
took — all in ONE commit. The draft stands whole or not at all: there is
no stop state between the mint and the copy, no resume at a later open,
and no record the client writes to say where the draft began. It is the
act of staging a change to a published document in a draft — `from` the
version member you stage the change to, or the document itself while
its chain is empty — and the act of starting an alternative of a draft
of yours from where it stands — `from` that draft. → `ack_addr` (the new
draft's address).

<!-- wire: request stage -->
```json
{"from":"1.0.1.0.1.1","op":"stage"}
```

`stage` mints as `fork` mints — a document of your own account, refused
`mint_home_first` into an empty one — and copies as `version` snapshots
(§Arrangement): `from`'s READING SURFACE, so a bare published document
with members stages its head, a version member itself, a draft itself;
the link subspace is not shared. `from` is a source argument, consulted
as `version`'s `d_src` is (§The read predicate): a document you may not
read is `withheld` naming it, an address naming no document
`source_not_registered`, and no ownership gate stands on it — a version
of another's published document, the bare document while its chain is
empty, and another draft of yours all pass. The draft is ALWAYS private,
whatever `from`'s state: a stage is never publish-class, takes no
`attest` (the member is an unknown field on it, as `published` is), is
admitted from a bare session on a claimed board as a private `fork` is,
and is the sibling draft the version-chain refusals point you to (§The
version-chain refusals).

THE RECORD is `doc_metadata`'s `base`, `base_copied` and `source` for the
draft (§The response envelope): for a member or a memberless published
document, `base` that surface itself and `base_copied` its whole content
count at the commit — what the copy took, measured, a memberless home's
genesis atom counted where it stands; for a draft of yours, `base` and
`base_copied` that draft's own recorded base and extent, inherited by
identity, with that draft as the `source`, and the merge marker the
draft carries inherited beside them with `at` THIS stage's position
(`doc_metadata`'s `merge`: the alternative holds the merged words, and
the position the marker was put on the alternative is its own mint's) —
a draft the board records no base for leaves the alternative unrecorded,
a free-standing draft of its own. THE BASE MOVES: at each `publish`
naming the draft as its rendering `draft` that is the draft's own
publication — every such `publish` but one setting `keep_base`
(§Arrangement, `publish`), which leaves the base and the marker standing
— the board moves the draft's
base to the member the shot minted and `base_copied` to that member's
whole count, keeping the source and clearing the marker, so a draft
staged from version 3 that publishes version 4 publishes version 5 next,
never a daughter of version 3; and at each `set_arrangement` naming a
`base` to record (§Arrangement), which moves it to the pair named and
sets or clears the marker with it. The record is the board's own fact,
read on every device and by every reader of the draft; the shot's own
`base` is still the request's statement (§Arrangement, `publish`), and
nothing compares the two.

**`create_well_known_document`** — CREATE ONE OF THE ACCOUNT'S WELL-KNOWN
DOCUMENTS: create the document at one of `account`'s four well-known
slots, the address `<account>.0.<slot>`. `slot` is REQUIRED, a number, and
names which:

| `slot` | the document | created |
|---|---|---|
| `2` | the account's MAILBOX — `1.0.1.0.2` for the account `1.0.1` | PRIVATE |
| `3` | the account's BIO | PUBLISHED |
| `4` | the account's LINK PAGE | PUBLISHED |
| `5` | the account's POLICY DOCUMENT | PUBLISHED |

The slot fixes the document's state, and no member of the request changes
it: a document is published or private from its creation on, so a public
page at a fixed address is created published. Each is created EMPTY — it
holds no content and no version — is the account OWNER's ALONE and is
created ONCE. → `ack_addr` (the document's address). The MAILBOX the board
creates itself: an account's first `create_new_document` creates it in
the same commit as the home page (§Namespace, `create_new_document`), so
on an account that holds its home a call at slot 2 is answered the
mailbox standing, `"committed": false`, as a second call is (below).

<!-- wire: request create_well_known_document -->
```json
{"account":"1.0.1","op":"create_well_known_document","slot":2}
```

A PUBLISHED slot's document takes its FIRST WORDS by an ordinary
publication, as an account's home page does: `stage` with `from` the
document gives a private draft whose recorded base is the document itself
(its chain holding no member yet), and a `publish` naming the document as
`doc` lands its first version, `<account>.0.<slot>.1` (§Arrangement);
every later version is the same act. Between its creation and that
publication the document is published and holds nothing: every reader is
answered its metadata, `published` and no `birth`, and an empty content.

ON A CLAIMED BOARD the creation at slot 3, 4 or 5 is PUBLISH-CLASS: it is
refused `credential_refused:signed_session_required` from a bare session,
and from a signed one it carries the `attest` member — the entry signature
(§Credential refusals) over the EMPTY body under this op's own token,
`create_well_known_document`, the frame's `account` the session's own and
its `doc` THE SLOT DOCUMENT's OWN ADDRESS, `<account>.0.<slot>`. That
address is a function of the request, so a client signs before the commit
with no round trip, and a frame signed for one slot verifies at no other:
it is never the parent account a mint signs over, and never framed under
`create_new_document`'s token. A second creation at a slot commits
nothing, so no second act signs those bytes to effect.

<!-- wire: request create_well_known_document attested -->
```json
{"account":"1.0.1","attest":{"alg":"mldsa65-ed25519","sig":"00"},"op":"create_well_known_document","slot":5}
```

(The example's `sig` is cut to one byte; the production row's is 6,746
hex.)

The creation at slot 2 is never publish-class: the mailbox is private, so
it is admitted from a bare session on a claimed board as `stage` is, and
signs nothing. The op is of the checked set at every slot, so an `attest`
sent at slot 2 is no unknown field: it is ADMITTED AND DROPPED — never
verified, never written, the commit's signature slot left empty — as on
any write outside the publish class. The op takes no `published` (an
unknown field on it, refused as on `stage`): the slot is the one input.

No creation moves a count: the account's next `create_new_document`
answers the number it would have answered.

A SECOND CALL at a slot — another device, the loser of a race, a re-send
with no `id` after an acknowledgment was lost — is answered `ack_addr`
with the SAME `addr` and commits nothing: no record, no feed row. It
carries `"committed": false`, which the creation's acknowledgment never
does (§The response envelope). Its `at` is the position the call was
JUDGED at, at or after the creation's, and not the creation's own: it
does not say where the document was created, and it is some other write's
position, never this call's. A re-send under the first request's `id` is
answered from the memo (§Correlation and idempotency): the first
acknowledgment whole, its `at` the creation's. The test is per slot: a
document standing at one slot answers nothing for another, which is
created as if the first were not there.

Its refusals, in the order a caller meets them: a request with no `slot`,
or with a `slot` that names none of the four — `1`, `6`, `63`, `64`, a
string — is `malformed`, the frame unparsed (`op: unparseable`), before
anything else is asked; a guest is `unauthenticated`; an `account` that is
the system account `1.1.0.1` is
`credential_refused:system_account_no_well_known`, whoever asks and at
every slot; the
owner of an account that holds no document is
`credential_refused:mint_home_first` at every slot — mint the home page
first (`create_new_document`), so the home page stays every account's
first document; on an unclaimed board every call past those is
`credential_refused:claim_first`; on a claimed board the owner's creation
at slot 3, 4 or 5 then meets the publish class's own three, as a mint
born published does — `credential_refused:signed_session_required` from a
bare session, `credential_refused:attestation_required` with no `attest`,
`credential_refused:attestation_invalid:signature` where the `attest`
does not verify over the slot's own frame; a caller who does not own
`account` is `not_owner`, and is told nothing of the account; and an
`account` that names no registered account is `not_an_account`, answered
to the one caller who owns the space it names (§Credential refusals, for
the tokens and their order).

MAIL NEEDS NO MAILBOX DOCUMENT. The address stands from the moment the
account does: a link may point at `<account>.0.2` while nothing is
minted there, so reaching a person, the search for their mail, a reply
and a thread all work for an account whose mailbox is not yet created.
The document is where its owner's own links about their mail are kept,
and the board creates it with the account's home page, in the same
commit. So `<account>.0.2` answers a stranger `withheld` for every
account that has a home page, and `doc_not_registered` only for one that
has none, which its home's own absence already shows. Slots 3, 4 and 5
differ: `<account>.0.3`, `.0.4` and `.0.5` name their places before
anything is created there, and answer `doc_not_registered` until it is.

**`next_account_prefix`** — the next delegable prefix under `parent`
(what `delegate` demands). → `maybe_addr` (`null` = ineligible parent, or a
next slot past the 64-component depth cap).

<!-- wire: request next_account_prefix -->
```json
{"op":"next_account_prefix","parent":"1"}
```

**`principal_prefix`** — any principal's account address (public,
immutable registry data). Pass your own principal number — the one echoed
at session open — to resolve your own account. The argument is named
`principal` on the wire (the envelope key `id` is the idempotency slot).
→ `maybe_addr` (`null` = unknown principal).

<!-- wire: request principal_prefix -->
```json
{"op":"principal_prefix","principal":2}
```

**`effective_owner`** — who owns `addr`: the LONGEST registered prefix
containing `addr`, and the principal seated at it, from one walk of the
board's principal list. The one argument is `addr` — any address, in this
board's own local form (the form `delegate` takes and `principal_prefix`
answers); it need NOT be allocated, and there is no document argument.
→ `effective_owner`: `{prefix, principal}`, both always present, carried
together, and `null` TOGETHER only where no registered principal's prefix
contains `addr` (an address not under this board's node `1`).

An account is **allocated** — a seat of its own — **iff `prefix` equals
the address you asked**, and that equality is the one test to make. Any
other `prefix` names the nearest seat ABOVE `addr`: an unallocated first
sub-account `X.1` answers `X`'s own prefix and `X`'s own principal, never
nothing, so a non-null answer alone says nothing about allocation. This is
how a client resumes when its `delegate` of `X.1` answers `not_authorized`
because the address is already a seat: read `effective_owner` of `X.1`,
and take `principal` only where `prefix` is `X.1` itself.

Public, immutable registry data, like `principal_prefix`: NO session is
needed and nothing is withheld — a guest and a bound principal are answered
byte-identically — and it is served on `/op-at` too, as of any committed
position (the seat above at a position before the `delegate` that
allocated `addr`, the new seat from that position on).

In the example `1.0.1.1` is NOT allocated: the answer (§The response
envelope's `effective_owner` example) names `1.0.1`, the seat above it, and
that seat's principal.

<!-- wire: request effective_owner -->
```json
{"addr":"1.0.1.1","op":"effective_owner"}
```

**`doc_metadata`** — the publication metadata a client needs to run
PUB-3.19's admission test itself, for each document of `docs`, a list of
addresses — a single document a list of one, up to 4,096 a request (the
wire's list cap): read at one position,
each answered in the request's order as a read of it alone answers it.
Of each: whether the document is published, its
owner account, the newest member of its chain (`head`), and its birth
version with that
version's birth content (`birth_extent`) — a client images one edition's
content over positions `1` through `birth_extent` of the birth version
to decide admission, and reads nothing else here. That extent is what
the edition was BORN with: a deposit the edition took while its birth
version was still the head lies past it and is no part of what a claim
is compared against, so a deposited edition still matches. `source` is
the address the document named was born sharing — the member or bare
document a `version` snapshotted into it, or a `stage` copied into it —
and `null` where neither minted it, served to whoever may read the
address named, with `source_copied` beside it, the positions of it the
copy took at the mint; a version member a `publish` shot minted answers
its shot terms, the recorded base of its shot (`shot_base`) among them,
with the stretches of that base its ispans replaced (`stretches`, `null`
for a shot that sent its whole arrangement) and the depth of its chain
of bases (`chain_depth`);
`base` and `base_copied` are the draft base the board
records for it — the member its next publication lands after and the
positions the copy took of it, recorded by `stage` and moved by every
`publish` naming the draft as its rendering `draft` without `keep_base`
and by every `set_arrangement` naming a `base` — `null` together where
it records none;
`own_count` is the address named's own content count, never floated —
for a published document with versions, the count of what it held
before version 1, which `image` and `compare` read with `own`;
`arranged_at` is the position the text a reader of the address named
reads last changed at, the one member that floats — for a published
document with versions, its newest version's — and the entry an edit
landing in that text is checked against (§Arrangement, the typed state),
`null` where the board keeps none;
`at`, `time` and `time_from` are the age of the address named — the
position of the commit that minted it, kept in the board's state, and
the daemon's testimony of when it committed (§The response envelope,
`doc_metadata`).
Each document is a document argument, judged in its own entry's place
(unreadable → `withheld`; unregistered → `doc_not_registered`), the list
answered whatever one entry's verdict — no document fails the list, and a
list past the cap is refused at the parse as every over-long wire list
is, `malformed` under the op `unparseable`, its `detail` naming `docs`; a
version member answers its DOCUMENT's state,
and its OWN age. An address named twice is answered twice, and an empty
list answers an empty `docs`. The frame names `docs` and nothing else: a
frame naming one `doc` is refused as any unknown field is.
→ `doc_metadata`.

<!-- wire: request doc_metadata -->
```json
{"docs":["1.0.1.0.1"],"op":"doc_metadata"}
```

<!-- wire: request doc_metadata -->
```json
{"docs":["1.0.1.0.1.1","1.0.1.0.64"],"op":"doc_metadata"}
```

### Identity reads

**`key_set`** — the credential table of `account`: who can sign for it,
now and historically. Principal-free — exempt from the read predicate
(§The read predicate; PUB-6.50: it reads credential records alone, born
published by law), so NO session is needed and a guest and a bound
principal are answered byte-identically; the no-session read is
deliberate — and served on `/op-at` too, as of any committed position
(the same
dispatcher; the identity table rides in the reconstructed world, folded by
the same replay in commit order, under the reconstruction budget like every
historical answer). A non-account address rejects with the code
`not_an_account` (`reorder`); a keyless account answers empty
lists; an `id` is accepted and ignored, as on every read. → `key_set`.

```json
{"account":"1.0.1","op":"key_set"}
```

### Arrangement (document editing)

Ownership: `insert`, `delete`, and `rearrange` require the session
principal to own `doc`; `copy`, `reinstate`, `edit` and `set_arrangement`
require owning the **destination** `doc` only — `copy`'s source spans
and the ispan origins of `reinstate` and `set_arrangement` may read any
content the principal may READ (transclusion is
unrestricted across the published docuverse and qualified for drafts: a
source you may not read is `withheld`, §The read predicate); `publish`
requires owning `doc`, and its ispans'
origins must be READABLE to the principal (§The publish shot and
head-float). A non-owner gets `not_owner` (permanent) with the document
in `site.addr`. `version` is deliberately un-owner-gated: forking a
foreign document into your own account IS the sanctioned "propose a
change" path. That sentence carries qualifications, none an
ownership gate: `mint_home_first` (a principal whose account holds no
documents must mint its home before `fork`/`version`); on a claimed
board, `signed_session_required` for a flagless `version` of a PUBLISHED
source from a bare session (§Credential refusals); and the
source consult — a `d_src` you may not read is `withheld` (§The read
predicate).

Publication: a PUBLISHED `doc` — or a version member of one, which
is judged as its document (PUB-2.15) — refuses the five in-place edits,
`edit` and `set_arrangement` `published_target` (§The version-chain refusals),
behind the ownership check and ahead of every shape check, from signed
sessions too. A draft is edited in place. The one thing a published
document admits
is the **declared deposit** below — and it advances by the **shot**,
`publish`. Once a shot has landed, a bare document address reads
as its trunk HEAD in every arrangement reader (head-float), and a
declared deposit into the chain lands in the head member's arrangement
(§The publish shot and head-float).

The typed state: each of the five in-place edits — `insert`, `delete`,
`copy`, `reinstate` and `rearrange` — and `edit` and `set_arrangement`
beside them carries `as_of`, REQUIRED: the
position of the document state the edit was typed against, the same
coordinate a read answers in its own `as_of` (§The response envelope:
every response names where it sits), so a writer passes back the `as_of`
of the read its text came from, raised by the `at` of each of its own
acks on the document. The board keeps, per document, the position its
content arrangement last changed at — a placement, a removal, a
rearrangement, an `edit` or a `set_arrangement` whatever it changed, a
shot, or a `version` or `stage` minting it — and
refuses a frame whose `as_of` is below it `arrangement_moved`
(§Rejection codes), behind `published_target` and ahead of every shape
check, so a frame typed against an older arrangement meets the one code
and never `out_of_bounds` for positions that were true when it was
typed. A frame typed against the current state lands exactly as it did
without the member. A frame without it is `malformed` (§The request
envelope). A link write homed in the document — `make_link` and its kin
— is not an arrangement change and never refuses the next edit.
`doc_metadata` serves the position as `arranged_at` (§The response
envelope), so a writer learns it before writing and a reader learns
whether the text changed since a position it holds: asked of the
address an edit names, it is the entry that edit is checked against —
for a declared deposit, the entry of the arrangement it lands in, which
for a deposit naming an older member is the head's, served for the bare
document.

The list cap: a document's arrangement is a list of ispans, and one list
holds at most 262,144 of them (M5's `MAX_LIST_ISPANS`). Every write here
that can grow a list is refused `too_many_ispans` (§Rejection codes) where
it would leave the list longer — `insert`, `copy`, `reinstate`, `edit`
and `set_arrangement` by what they place, `delete` and `rearrange` where
a cut falls inside an ispan and leaves it two, and `publish` of the member
it mints and of each draft it re-windows: permanent, `site.addr` the
document whose list it is, `detail` the count the write would have left
beside the cap, with nothing written. It is judged on the list as the
write would leave it, behind the write's own checks: last of all for the
five in-place edits, `edit` and `set_arrangement`; for `publish`, of the
member at the end of the shot's own table and of each draft at the end
of its re-window. A write that leaves the list at the cap exactly
lands, and so does every write that adds no ispan. The cap is on how
finely a list is cut and never on what a document holds: an ispan is one
stretch of positions standing on consecutive addresses, so a document of
any size in fewer, wider ispans is admitted.

**`insert`** — insert content into `doc` at V-position `at`; each element
of `values` is a §Content values write form. → `ack_addr` (the first
minted I-address). `content` and `gate` are defences (§Rejection codes):
M4's no-overwrite and M3's inc gate, which no well-formed request
against a healthy store reaches. `as_of` is the document state the
insert was typed against (above), REQUIRED; an insert typed against an
older arrangement — for a declared deposit, the arrangement it lands in
— is refused `arrangement_moved`. An insert that would leave the list
it lands in past the list cap (above) is `too_many_ispans`, naming the
document whose arrangement that is. This example inserts **eleven
single-byte values at eleven positions** — the string form is per-byte:

<!-- wire: request insert -->
```json
{"as_of":7,"at":{"ordinal":"1","subspace":"1"},"doc":"1.0.1.0.1","op":"insert","values":["hello, wire"]}
```

Granularity is said, never fallen into: the atom forms mint one composite
value whose interior is permanently unaddressable (§Content values). This
mixed example seats fourteen per-byte values, one composite, two raw
bytes, and one non-UTF-8 composite — eighteen positions:

<!-- wire: request insert -->
```json
{"as_of":7,"at":{"ordinal":"1","subspace":"1"},"doc":"1.0.1.0.1","op":"insert","values":["per-byte text ",{"atom":"one indivisible value"},{"hex":"c328"},{"atom_hex":"00ff"}]}
```

The optional top-level `attest` member — `{"alg": <an ALGS token>,
"sig": <hex>}` — is THE ENTRY SIGNATURE (signed ops): on a CLAIMED
board an `insert` that lands in the published world must carry one,
made by a hybrid key enrolled on the writer's account as of the write's
base over the entry frame `framed("skep-entry-v1", [alg, board,
account, doc, op, body])` — `board` the head document `H.1`'s
`(position, chain)` pair (§The other endpoints), `account` the writer's
account, `doc` the document's trunk, `op` `insert`, `body` the declared
type and the values placed with their count — and the daemon verifies it
BEFORE the transaction (§Credential refusals: `attestation_required`,
`attestation_invalid`) and writes it into that commit's marker slot. A
declared deposit of a credential kind is the one `insert` this does not
reach: its signature is the record's own `sig` member, verified at the
`make_link` that deposits it (§The claim ceremony and credentials).
Below the claim the member is dropped unread; a daemon that predates it
refuses it as an unknown field.

The optional `deposit` field is the **deposit declaration**
(PUB-2.59, PUB-9.13), and ITS VALUE IS THE RECORD CLASS's TYPE (PUB-2.11,
PUB-2.64): a type ADDRESS string, saying this insert is a record atom of
that deposit class — a credential record, say — landing at fresh
positions past the document's arranged extent. It is the type the
`make_link` naming the atom then carries (PUB-2.63): the declaration is
the claim, and that link is where the pair bears it out. ABSENT is the
one spelling of "not a deposit"; a present field must be an address, so
`true`, `false`, `null` and any other non-address are a parse fault
(`malformed`), never read as either arm. The write path keys on the
declaration AND TESTS THE TYPE IT NAMES: a published document admits an
`insert` if and only if it is declared, the declared type is one the
deposit class holds, AND the insert is deposit-shaped — `at` a content
position past every arranged one, disturbing no arrangement. The types
held are the classes that deposit an ATOM — the two credential
records, **enroll `1.1.0.1.0.1.0.3.1`** and **retire
`1.1.0.1.0.1.0.3.2`**, and the registry's parsed rows (§Registry: the
binding, the endpoint, the registration's deposit-carrying rows), each
by exact address (a subtype beneath one is no member, and neither is a
row one nests under); a class whose record is its typed link alone — the
grant, the edition claim, `successor-of`, `published-in-error`, the claim link —
deposits no atom and is never among them. An undeclared append on a
published head is an in-place edit and refuses `published_target`, and
so does an insert declared under any other type, wherever it lands, and
a declared insert at an arranged position or outside the content
subspace. A declared insert past the append boundary, under a type the
class holds, answers the arrangement's own `out_of_bounds`. The test is
of the TYPE alone — the daemon cannot tell a record from prose at the
`insert` — so bytes declared under a held type are admitted, a malformed
record of the class they name, honored for nothing (PUB-2.60). Into a
draft the declaration is inert, whatever it names. The canonical frame
carries the field only when the declaration is made, as the address it
named. This example deposits one enrollment record atom at the head's
second position:

<!-- wire: request insert -->
```json
{"as_of":7,"at":{"ordinal":"2","subspace":"1"},"deposit":"1.1.0.1.0.1.0.3.1","doc":"1.0.1.0.1","op":"insert","values":[{"atom":"one credential record"}]}
```

**`delete`** — remove `width` positions of `doc` starting at `p`. → `ack`.
A `p` whose ordinal names no arranged content position is `not_arranged`.
`as_of` is the document state the delete was typed against (the typed
state, above), REQUIRED; a delete typed against an older arrangement is
refused `arrangement_moved`. A removal that begins and ends inside one
ispan leaves that ispan two, and one that would leave `doc`'s list past the
list cap (above) is `too_many_ispans`.

<!-- wire: request delete -->
```json
{"as_of":7,"doc":"1.0.1.0.1","op":"delete","p":{"ordinal":"3","subspace":"1"},"width":"2"}
```

**`copy`** — transclude the given source spans into `doc` at `at` (shared
identity, not copied bytes). → `ack`. A net placement that is empty once
the specs are clipped is `empty_result`. `as_of` is the DESTINATION's
typed state (above), REQUIRED; a copy typed against an older arrangement
of `doc` is refused `arrangement_moved` — the sources are not judged for
it. A placement past `MAX_PLACED_ISPANS` (65,536 ispans, the specs resolved)
is `too_many_ispans`, split by its caller, and so, naming `doc`, is one
that would leave `doc`'s list past the list cap (above).

<!-- wire: request copy -->
```json
{"as_of":7,"at":{"ordinal":"6","subspace":"1"},"doc":"1.0.1.0.1","op":"copy","specs":[{"source":"1.0.1.0.64","span":{"start":"1.1","width":"0.5"}}]}
```

**`reinstate`** — place ispans of PERMANENT content I-addresses into `doc`
at V-position `at` (shared identity, not copied bytes): the write by
identity, `retrieve_i`'s twin as `copy` is `retrieve_v`'s. Each ispan is
`origin`, `i_start`, `width` — the form `publish`'s ispans take — and
names content positions some document minted, whether or not any
arrangement holds them now: an ispan a `delete` un-arranged is placed back
at its own addresses, so every link whose endset covers them (§Links
(writes): the recorded endset is the permanent I-spans) returns with
them, and `show_origin`, `compare` and `find_docs_containing` read the
identity they read before the removal. → `ack`. Owner-gated on `doc`,
and a DRAFT's act: a PUBLISHED `doc`, or a member of one, refuses
`published_target` as the other four in-place edits do (§The
version-chain refusals), and on a claimed board a bare session's into
an owned published document meets `signed_session_required` ahead of it
(§Credential refusals). It has no entry frame — nothing of its kind
lands in the published world — so an `attest` member on it is dropped
unread, as on `copy`. `as_of` is the DESTINATION's typed state (the
typed state, above), REQUIRED; a reinstate typed against an older
arrangement of `doc` is refused `arrangement_moved` — the origins are
not judged for it.

The reach is WIDE: `origin` may be any document the session principal
may READ — the source consult of §The read predicate, at the write door
ahead of the store as `copy`'s is, per DISTINCT origin in ispan order, the
first unreadable one `withheld` naming it (reorder, `site.addr` the
origin); `doc`'s own I-space needs no consult. So a removed window onto
another document's I-space is restored exactly, and a reader may place
by identity what `retrieve_i` already serves it.

In the store, behind the destination's own checks
(`not_content_subspace`; `out_of_bounds`, `1 ≤ at.ordinal ≤ n_C + 1`),
the ispans are judged in the order given, the FIRST defective ispan
deciding as `copy`'s first spec does: an ispan whose `i_start` is no
content element, or whose stated `origin` is not the document that
minted it, is `bad_ispan`; an unregistered `origin` is
`source_not_registered`; every address an ispan names must hold a value —
each is probed, not the ispan's start alone, an ispan being the client's
I-extent and no arrangement's — `dangling_source` otherwise; an empty
`ispans` is `empty_result`; and a placement that would leave `doc`'s list
past the list cap (above) is `too_many_ispans`, naming `doc`. The frame's
`ispans` is one list under the wire's list cap — 4,096 ispans, `malformed`
past it at the parse (§The request envelope) — so a reinstate of more
ispans is split by its caller at 4,096 a frame, and the store's budget on
one placement, `MAX_PLACED_ISPANS` = 65,536, stands past anything one
frame carries. The ispans are placed in the order given, I-adjacent ispans
of one origin coalescing as the arrangement holds them, and an ispan
already arranged elsewhere in `doc` is placed again, as `copy` places a
duplicate. A write: refused `write_at_history` on `/op-at`. On the
change feed its row carries `op: "reinstate"` and `docs` the
destination.

<!-- wire: request reinstate -->
```json
{"as_of":7,"at":{"ordinal":"3","subspace":"1"},"doc":"1.0.1.0.64","ispans":[{"i_start":"1.0.1.0.64.0.1.4","origin":"1.0.1.0.64","width":"5"}],"op":"reinstate"}
```

**`rearrange`** — pivot/swap `doc`'s content about the cut positions:
three or four content positions, strictly ascending, from 1 to one past
the end, each region running from its cut up to the next cut and not
including it. Three cuts `a < b < c` exchange the adjacent regions
`[a, b)` and `[b, c)` in place, so from `a` the content reads `[b, c)`
then `[a, b)`; four cuts `a < b < c < d` exchange the outer regions
`[a, b)` and `[c, d)` around `[b, c)`, which stays between them, so from
`a` it reads `[c, d)`, `[b, c)`, `[a, b)`; the content outside is
untouched, and every unit keeps its identity — over `abcde`, cuts 2, 4, 6
give `adebc` and cuts 1, 2, 3, 4 give `cbade`. → `ack`. Any other count
of cuts is `bad_cut_count`, cuts not strictly ascending `not_ascending`,
one outside the content subspace `not_content_subspace`, and cuts that
reach below position 1 or past the position one past the end
`out_of_bounds` — a `doc` whose content subspace is empty among them, the
one position it admits leaving no room for a second cut. `as_of` is the
document state the cuts were typed against (the typed state, above),
REQUIRED; a rearrange typed against an older arrangement is refused
`arrangement_moved`, ahead of the cut count's own check. A cut inside an
ispan leaves that ispan two, and a rearrange that would leave `doc`'s list
past the list cap (above) is `too_many_ispans`.

<!-- wire: request rearrange -->
```json
{"as_of":7,"cuts":[{"ordinal":"1","subspace":"1"},{"ordinal":"3","subspace":"1"},{"ordinal":"6","subspace":"1"}],"doc":"1.0.1.0.1","op":"rearrange"}
```

**`edit`** — make a list of positional changes to ONE draft in ONE
commit. `changes` is a list of `{"at", "width", "values"}`: `at` a
content V-position in `insert`'s form, `width` how many positions are
removed from it on, and `values` what is minted where they stood, each
element a §Content values write form — a removal alone where `values`
is `[]`, a placement before `at` alone where `width` is `"0"` (the
position one past the end among those it admits), a replacement where it
is neither. Every `at` is a position of the SAME state of the draft, the
one the frame is typed against (`as_of`, the typed state above,
REQUIRED): no change moves a position another names, so a caller sends
what it read and never shifts a later change by an earlier one. The
changes are ASCENDING AND APART — each `at` at or past `at + width` of
the change before it; two that touch are apart, and two placements at
one position stand in the frame's order. All of them land or none does:
one commit, one position, one row on the change feed, so a refused
change leaves nothing of its frame and no state stands between two
changes of one. → `ack_addr`, the FIRST I-address the frame minted — the
values of every change are minted in the frame's order from there, so a
change's first value stands at that address plus the values of the
changes before it — or `ack` where the frame mints nothing; either
carries `head_moved` where the frame names a `head` the trunk has moved
past (§The response envelope).

A DRAFT's act, owner-gated on `doc`: a PUBLISHED `doc`, or a member of
one, refuses `published_target` as the five in-place edits do, with no
deposit form — the one insert a published document admits stays
`insert`'s — and on a claimed board a bare session's into an owned
published document meets `signed_session_required` ahead of it
(§Credential refusals). It has no entry frame — nothing of its kind
lands in the published world — so `attest` on it is an unknown field,
as on `stage`. A frame typed against an older arrangement of `doc` is
refused `arrangement_moved` with NOTHING changed.

Its bounds, each the parse's, `malformed` before any store (§The
request envelope): `changes` holds at most 4,096 changes (the wire's
list cap); the values of ALL its changes together are at most 262,144
(2^18, `insert`'s number, summed over the frame); and changes out of
order or overlapping are refused there, naming the change in
`site.index`, since the frame's own numbers decide it.

Its refusals, in the order the board gives them, the first refusing with
nothing written: `doc_not_registered`, `not_owner`, `published_target`;
then, for a frame minting a cell, the media door's on its values, as on
`insert` (§Media: `unbound_cell`, `lease_lapsed`, `unknown_cell_schema`,
`index_rebuilding`), every value naming the kind judged in the frame's
order; then `arrangement_moved`; then the `head` pair's (below, as
`set_arrangement` states it); then `empty_result` for a frame of no
change; then each
change's shape, the FIRST defective change deciding and every one of
these naming it in `site.index`, its index in `changes`:
`not_content_subspace`; `not_ascending`, for a caller the parse did not
stand before; where the change removes, `not_arranged` (its `at` holds
no position of the draft) then `out_of_bounds` (its removal runs past
the end), as `delete` answers them; where it removes nothing,
`out_of_bounds` (its `at` outside the positions a placement admits), as
`insert` answers it, then `empty_result` where it places nothing either;
and last, naming no change, `too_many_ispans` where the changes together
would leave `doc`'s list past the list cap (above), `site.addr` the
draft.
A write: refused `write_at_history` on `/op-at`. Never held by the
shell's burst machine (an unholdable write, with `stage` and `publish`):
a frame the board received is applied whatever became of its
connection, and one sent again under its `id` in the same session is
answered the acknowledgment it was given (§The request envelope). Past a
restart no `id` is remembered, and the same frame is refused
`arrangement_moved`, typed before its own commit — no verdict on the
first sending, which the feed settles: the first row past `as_of` naming
`doc` is the frame's own where it is an `edit` under the sender's `key`
(§The change feed).

Of `set_arrangement`'s three optional members, below, it carries ONE:
`head`, with that name's checks — the version the caller composed
against, so the ack tells a head the trunk has moved past. `base` and
`merge` are a LANDING's terms, and a landing is `set_arrangement`'s
alone: an `edit` frame carrying either is refused at the parse —
`malformed` under `unparseable`, its `detail` naming the member as an
unknown field (§The request envelope) — with nothing written and no
row. So no `edit` row carries a landing, and a landing's readers, which
read `set_arrangement` rows, miss none. An EMPTY `changes` changes
nothing and is refused `empty_result`.

On the change feed its row carries `op: "edit"`, `docs` the draft, and
the two terms `base` and `merge`, both `null` — an `edit` names
neither (§The change feed). This example changes the draft `1.0.1.0.64`
as read at position 12 — `Hi ` placed at its start, its fourth and
fifth positions replaced by one character, and its ninth removed:

<!-- wire: request edit -->
```json
{"as_of":12,"changes":[{"at":{"ordinal":"1","subspace":"1"},"values":["Hi "],"width":"0"},{"at":{"ordinal":"4","subspace":"1"},"values":["é"],"width":"2"},{"at":{"ordinal":"9","subspace":"1"},"values":[],"width":"1"}],"doc":"1.0.1.0.64","op":"edit"}
```

**`set_arrangement`** — the SAME operation as `edit`, under the name a
merge's landing into a draft, its undo, a withdrawal and a restore are
sent by: one commit of a list of positional changes to one draft, typed
against one state of it, with `edit`'s bounds, its refusals in `edit`'s
order and its acks. Three things are this name's own: a landing's terms,
`base` and `merge` below, which no other frame carries, an EMPTY
`changes` beside either — it changes no position, records what the two
say, and moves the draft's typed state to its own position all the
same — and two more. Each change carries
`ispans` where `edit`'s carries `values` — `{"at", "width", "ispans"}`, each
ispan `origin`, `i_start`, `width`, the form `reinstate`'s take, placed by
identity as `reinstate` places them, in the order given, I-adjacent ispans
of one origin coalescing, an ispan placed twice placed twice — so it mints
nothing and answers `ack`; the ispans of ALL its changes together are at
most 65,536 — the store's own number for what one call places, so a
draft's whole arrangement, a landing's, an undo's or a restore's, rides
ONE frame and one commit up to it — `malformed` past it with the count,
never split across frames (`changes` itself keeps `edit`'s 4,096). And
its row on the change feed is
named `set_arrangement`, which is how a landing's readers find it
(§The change feed). The board composes no merge — what it places is
what it is sent.

A frame names what it CHANGES, never the draft's whole ispan list: a
landing that replaces one stretch of a draft of any size names that
stretch and its ispans. The whole arrangement is one change over all of
it — `at` position 1, `width` the draft's content count
(`doc_metadata`'s `own_count`), `ispans` the list — which a caller sends
where it holds no read of the draft at `as_of` to tell what differs. A
top-level `ispans` is no member of the frame.

Three optional members, each absent or `null` alike absent:

* `head` — `{"at": <address>, "extent": <nat>}`: the version the merge
  was composed on, and its content count AS READ at the compose — present
  on a merge's landing, absent on an undo and on a restore; the one of
  the three an `edit` frame may carry too, for its `head_moved` alone.
  The board checks it against the draft's chain — `source_not_registered`
  where `at` names no registered document, then `base_not_in_chain` where
  it lies off the chain the draft's recorded base lies in (or, for a fork,
  its source's document), then `extent` against `at`'s current count
  (`base_extent_too_large`) — and NEVER against the trunk's current head:
  a version published since the compose refuses nothing. The write lands,
  records what it was told, and the ack carries `head_moved`, the trunk's
  current head, where it is no longer `at` — LAND AND TELL — so the
  draft's next `publish` lands as the head's daughter (§The publish shot
  and head-float) unless the merge is composed again on the newer head.
  The extent as read is what the record beside it keeps, so a deposit the
  head took between the compose and the landing lies past it and is
  carried as the next shot's tail, never dropped. On a draft with neither
  chain `at` is checked for its registration ALONE —
  `source_not_registered` where it names no registered document, a
  document's existence being visible to every caller (PUB-1.14) — and
  nothing else of `head` is, `extent` included: nothing of it is
  recorded, and the board compares no count of a document the caller may
  not read (PUB-1.13), so naming another's draft as `head` tells nothing
  of it beyond its existence.
* `base` — `{"at": <address>, "extent": <nat>}`: THE BASE TO RECORD. A
  landing sends the head pair; an undo sends the base read at the
  position before the landing (§Reading history); a restore sends
  none. Present, the draft's recorded base moves to it in the same
  commit (`doc_metadata`'s `base` and `base_copied`), its `source` kept:
  the draft must have one — `no_base_to_record` otherwise — `at` must be
  registered (`source_not_registered`) and lie in the same chain
  (`base_not_in_chain`), and `extent` must not pass `at`'s current count
  (`base_extent_too_large`), as the head's must not. So the board never
  records a base no mint has made, nor more of a base than the base
  holds: a published document's count never falls, and the draft's next
  `publish`, naming `base` and carrying `base_copied` as its
  `base_extent`, meets neither code for it. Absent, NOTHING of the record
  moves, the marker included.
* `merge` — `{"sides": [addresses], "at": <position>}`: the merge the
  draft is to carry, its sides by address, possibly empty (the command's
  draft-side shape names no daughter); its head is the frame's `head`,
  so a `merge` carried without a `head` is `malformed`. Recorded ONLY
  where `base` is recorded, as the marker beside it (`doc_metadata`'s
  `merge`, with the head at its extent and the landing's position):
  present, the marker is set; absent beside a `base`, the marker is
  CLEARED — the undo's shape; beside no `base`, nothing is recorded and a
  marker that stood stands. `at`, optional, PUTS A MARKER BACK: absent
  (or `null`) the write is a landing and the board stamps the marker
  with this commit's position; present, the board records the marker
  with that position as it stood, only where the marker of these `sides`,
  the frame's `head` pair and that `at` is one the board put on this
  document — at a landing, or at the `stage` that minted it for an
  inherited marker — since a publication of the document last moved its
  base (a `publish` setting `keep_base` moves none), the one standing
  included. So a take-back of a merge and its undo leave the draft's
  marker exactly as it stood, its `at` the landing's, and no frame makes
  a marker's `at` a position where nothing landed: `at` without a `base`
  is `malformed`, and any other `at` is `marker_not_restorable`, nothing
  written. The write's feed row carries the `merge` whatever the board
  recorded, its `at` included (§The change feed), so a landing into a
  document with no recorded base is found by its row, and a merge put
  back reads as one, not as a new landing. Like every `set_arrangement`,
  one putting a marker back moves the draft's typed state to its own
  position.

THE FORK GATE. A document the board records no base for is one of two
things. A FORK — minted by `version` off a published surface, which
`doc_metadata` names as its immutable `source` — takes the landing only
where `head.at` IS that source: admitted, it gains no base and no marker;
where `head.at` is another member the frame is refused
`fork_base_moved`, `site.addr` the source, since a landing composed on
another head would make the recorded source false — the way out is a
fresh fork from the head, landed into. A FREE-STANDING draft — a
`create_new_document` or `fork` mint, an alternative of one — is
admitted where `head.at` names a registered document, its `extent`
unchecked, gaining no base and no marker, and refuses a `base`
`no_base_to_record`. A draft WITH a recorded base is the staged draft
the ruling is for: its base moves where `base` says.

The ispans' origins are consulted as `reinstate`'s are — per DISTINCT
origin in the changes' order, `withheld` naming the first unreadable
one, `doc`'s own I-space excepted, and only the origins of the ispans the
frame PLACES: an ispan of the draft's the frame leaves standing is no ispan
of the frame, and its origin is not asked — and judged in the store as
`reinstate` judges them. The order, whole: the destination's own
refusals first (`doc_not_registered`, `not_owner`, `published_target`),
then the origins' (`withheld`), then `arrangement_moved`, then the
head's (`source_not_registered` on every draft, then `base_not_in_chain`
and `base_extent_too_large` on a draft with a chain), the fork gate
(`fork_base_moved`), the base's (`no_base_to_record`,
`source_not_registered`, `base_not_in_chain`, `base_extent_too_large`),
the merge's position (`marker_not_restorable`), then `empty_result` and
each change's shape as `edit` states them, then per change and per ispan
in the order given the FIRST defective ispan deciding, naming its change
in `site.index` — `bad_ispan`, `source_not_registered`, `dangling_source`
(every address probed) — then `too_many_ispans` past `MAX_PLACED_ISPANS`,
the frame's own cap at the parse being the same number and ahead of it,
and last, naming no change, `too_many_ispans` where the changes together
would leave the draft's list past the list cap (above), `site.addr` the
draft. Every refusal writes
nothing. A write: refused
`write_at_history` on `/op-at`. On the change feed its row carries `op:
"set_arrangement"`, `docs` the draft, and the two terms `base` and
`merge` (§The change feed). Never held by the shell's burst machine
(an unholdable write, with `stage` and `publish`). This example lands a
merge composed on version 2 of `1.0.1.0.1`, read at six positions, into
the staged draft `1.0.1.0.64` with the daughter `1.0.1.0.1.1.1` as its
one side — the draft's third position replaced by two of the edition's
and two of the draft's own placed at its seventh — recording version 2
as the draft's base and the marker beside it:

<!-- wire: request set_arrangement -->
```json
{"as_of":12,"base":{"at":"1.0.1.0.1.2","extent":"6"},"changes":[{"at":{"ordinal":"3","subspace":"1"},"ispans":[{"i_start":"1.0.1.0.1.0.1.3","origin":"1.0.1.0.1","width":"2"}],"width":"1"},{"at":{"ordinal":"7","subspace":"1"},"ispans":[{"i_start":"1.0.1.0.64.0.1.1","origin":"1.0.1.0.64","width":"2"}],"width":"0"}],"doc":"1.0.1.0.64","head":{"at":"1.0.1.0.1.2","extent":"6"},"merge":{"sides":["1.0.1.0.1.1.1"]},"op":"set_arrangement"}
```

Say that landing committed at position 13 and the merge was taken out
at 14 — no change, the same base, no `merge`: the draft's words kept.
This frame puts it back: no change again, the base and the head, and
the marker's `sides` with the landing's position, so the draft's marker
stands again with `at` 13:

<!-- wire: request set_arrangement -->
```json
{"as_of":14,"base":{"at":"1.0.1.0.1.2","extent":"6"},"changes":[],"doc":"1.0.1.0.64","head":{"at":"1.0.1.0.1.2","extent":"6"},"merge":{"at":13,"sides":["1.0.1.0.1.1.1"]},"op":"set_arrangement"}
```

**`version`** — the content-sharing, copy-on-write fork of `d_src`.
→ `ack_addr` (the new version's address). A caller id that names no
principal is `not_a_principal`; a cross-owner `version` by a node-tier
principal is `node_tier_cross_owner` — an account-tier forker is
required.

<!-- wire: request version -->
```json
{"d_src":"1.0.1.0.1","op":"version"}
```

`version` takes the optional `published` flag (`true` | `false` | absent).
Absent means **inherit** `d_src`'s state: a version of a published document
is published, a version of a draft is a draft. `true` publishes, `false`
keeps the new version private. On a claimed board a bare session's `version`
that lands in the published world — an explicit `true`, or a flagless
version of a published source — is refused `signed_session_required`
(§Credential refusals), and a signed session's carries the optional
top-level `attest` member (signed ops; §Credential refusals, the entry
frame's rows): the entry signature over the frame whose `doc` is the
PARENT ACCOUNT the new member or the fresh document is minted under — the
acting principal's own account, at an owned and at a cross-owner `version`
alike, never the trunk of `d_src` — `op` `version` and `body` EMPTY
(`be32(0)`, the member present); `d_src` enters no row. A later reader
derives the account by `effective_owner` over the minted member or
document and composes the same frame.

Where you own `d_src`, the new version is a MEMBER of its chain —
`1.0.1.0.1.1`, `1.0.1.0.1.2`, … — and both the publish gate and the
store's refusals read the DOCUMENT a member projects to, never the
member's own bit (PUB-2.15): a write homed in `1.0.1.0.1.1` is judged
exactly as a write into `1.0.1.0.1`. The version chain is publication's
own (§The version-chain refusals): where you own `d_src` and it is
PRIVATE, `version` refuses `private_source_versionless` whatever the flag
— private documents are versionless; mint a sibling draft (`stage`,
`fork`, `create_new_document`) to hold the alternative, or publish by
minting a separate edition. Where you own `d_src` and it is PUBLISHED,
an explicit `published:false` refuses `private_version_of_published` —
every member of a published chain is published, so no member's journaled
bit ever differs from its document's, and the dump's `publication.drafts`
never lists one. Where you do not own `d_src`, `version` is refused by
neither rule: it mints a fresh document in your own account — the
source's state where the flag is absent, your flag where it is not —
gated and judged by its own bit.

`stage` (§Namespace) takes the same snapshot of `from`'s reading surface
as `version` takes — the whole content subspace by identity, the link
subspace not shared, a bare published document's head — into a document
minted PRIVATE in your own account whatever `from`'s state, so it is
refused by neither version-chain rule and lands in no chain; what it
adds is the board's record of the draft's base, which `version` keeps
none of.

**`publish`** — the SHOT: append the next member of `doc`'s
version chain, born published, in one commit, its arrangement the
client's own `ispans` — or, where the shot names `stretches`, its base
with those stretches replaced by the ispans (§The publish shot and
head-float). `base` is the
member the draft was staged from — `doc` itself where the draft was
staged before any version — with `base_extent` the number of content
positions the staged copy took, both present or neither (neither is
the birth version);
`stretches`, optional, is THE STRETCH LIST, by which a shot names its
CHANGE against its base and not its whole arrangement: a list of
`{"start", "width", "count"}`, three naturals as decimal strings —
`width` positions of the base from the 1-based `start` on are replaced
by the next `count` entries of `ispans`. The member is then the base
member with every stretch replaced, each position of the base no
stretch names standing where the base holds it, the base's positions
past `base_extent` among them, and `ispans` holds the ispans of the change
alone, stretch after stretch in V-order. A stretch of `width` `0`
places its ispans before `start` — at `base_extent + 1`, past the
positions the copy took — and one of `count` `0` only removes. The list
is held to the request by its own arithmetic, `malformed` before any
read with `site.index` the entry at fault: the entries are in the
base's coordinates, ascending and apart — each `start` at least `1` and
at or past `start + width` of the entry before it, so two may touch —
no `start` past `base_extent + 1`, no `start + width − 1` past
`base_extent`, and the `count`s sum to the length of `ispans`, each
stretch taking the next `count` ispans and together every one. A list
carried without `base` is `malformed`, and so is the EMPTY list: a shot
that sends its whole arrangement leaves the member out. Absent and
`null` alike are THE WHOLE FORM — `ispans` the member's whole
arrangement, the base's positions past `base_extent` carried after it —
which is the one stretch over the base's positions `1` through
`base_extent`, spelled by no list: the birth version's form, which has
no base, and that of a shot naming a base and sending everything. The
two forms mint ONE member from the same facts, and every index into
`ispans` counts the ispans the request carries under either: a kept
place's, a refusal's `site.index`, and the ordinals of a `links` entry's
member-position end, below. THE CAPS, each in its unit: `stretches` is
one wire list, at most 4,096 entries; `ispans` — the whole arrangement or
the change — is at most 65,536 ispans, the store's own number for what
one request places, `malformed` past it with the count and never split
(`places` and each `also_places` list ride it, no longer than `ispans`);
and the frame is the transport's 8 MiB whatever it lists.
`draft` names the RENDERING draft — the draft whose arrangement the
ispans render, the home of the kept places and of the records for its own
identity — whose ispans are re-inserted as fresh identity under `doc`'s
own I-space; `also`, optional, names THE FAMILY's OTHER DRAFTS (the
Nelson way, B3-S10): a list of addresses, the other private drafts of
the caller's own whose identity this shot re-mints beside the rendering
draft's — the staging draft and the alternatives made from it, never a
notes document — each judged by the board by registration and ω alone,
in the list's order. Each draft identity once per shot across every
named draft, every named draft the caller's own, and for each piece
re-inserted one correspondence record homed in the draft whose identity
the piece was, in the shot's one commit; an ispan a record of its own draft
already names is refused `already_published` (§The publish shot and
head-float, the correspondence records); each ispan is `origin`,
`i_start`, `width`. The shape of `also` is the codec's, refused ahead of
every store: `also` without `draft`, an entry that is the `draft`
itself, a repeated entry, or an entry that is no address is `malformed`
naming the member, `site.index` the entry where one is at fault. `also`
lies OUTSIDE the signed frame, as `draft` does: the body spells every
re-minted ispan by its values and names no draft, so a shot naming the
family's other drafts signs as the same shot naming none. `keep_base`,
optional, is a flag: `true` publishes the rendering draft's words
without being that draft's own publication — the merge's shot from the
head, whose member holds words the draft never had (skep #944) — and
leaves the draft's RECORDED BASE and its merge marker standing
(§Namespace, `stage`, THE BASE MOVES), as every `also` draft's stand;
nothing else changes: the draft's ispans are re-inserted, its
correspondence records homed in it and its kept places re-windowed as at
its own publication. Absent, `null` and `false` alike are the draft's own
publication, and the canonical form writes the flag only where it is
`true`. `keep_base` without `draft` is `malformed` naming the member, as
`also` without `draft` is. It lies OUTSIDE the signed frame, as `draft`
does: a shot keeping its draft's base signs as the same shot moving it.
`places`, optional, is the draft's KEPT PLACES (§The publish shot and
head-float, the kept places): a list parallel to `ispans`
by index, each entry a V-position as `reinstate`'s `at` is spelled —
for an ispan of the `draft`, or of a draft `also` names which the `draft`
holds by identity, the place it held in the `draft` when the client
composed the request, read off the draft's image (`image`) at the
confirmation; or, for a STRAY ispan — an ispan of `doc`'s own identity, or
of another published document's words the draft holds, the client
re-composed by reference to a correspondence record the caller may
read, wherever homed, the record's published words, where the draft
still arranges the record's draft words — the place those words hold —
or `null`; a shorter list is padded with `null`, and absent or
all-`null` is the shot as before, writing nothing of the draft. With a
place the commit re-windows the draft there, the published identity
replacing the draft's own words, and refuses the publication
`kept_place_moved` where the draft no longer arranges those words at
it, or `stray_place_unrecorded` where no record the caller may read
names a stray ispan's identity whole — a place beside an ordinary window
onto another document, which no record names, is refused so, never
silently kept. A place in a request naming no `draft`, one outside the
content subspace, or one past the ispans is `malformed`, `site.index` the
entry; a place stands beside any ispan, in a request naming a `draft`, at
either form. `also_places`, optional, is EACH `also` DRAFT's OWN KEPT
PLACES (§The publish shot and head-float, the kept places; skep #739):
a list of entries `{"draft": ⟨address⟩, "places": [⟨V-position⟩ |
null, …]}` — at most one entry per draft, each `draft` one `also`
names, each `places` parallel to `ispans` by index as the draft's own is
and no longer than `ispans`, a non-null entry the content V-position the
ispan held IN THAT DRAFT when the client composed the request, read off
that draft's image — a place beside an ispan of that draft's own identity,
or beside a stray ispan it arranges; a place beside an ispan of the
rendering `draft`'s or of another `also` draft's identity is
`malformed`, that draft alone being re-windowed at its ispan through its
own list. An entry whose list is all `null` is dropped, a shorter list
padded with `null`; absent, or every entry dropped, re-windows no
`also` draft. The commit re-windows each named draft at its own list
after the rendering draft, in `also`'s order, refusing the whole
publication `kept_place_moved` naming the draft (`site.addr`) and the
entry (`site.index`) where that draft no longer arranges the ispan's
words at its place. The shape is the codec's, refused `malformed` ahead
of every store: an entry naming a draft `also` does not name, a
repeated draft, an entry that is no object of `draft` and `places`, or
more entries than drafts `also` names, `site.index` the entry; a list
longer than `ispans`, a place that is no content V-position, or one
beside the rendering draft's or another `also` draft's ispan,
`site.index` the place within the entry's list. The canonical form
writes `also_places` only where some entry carries a place, those
entries in `also`'s order. The places lie OUTSIDE the signed frame, as
`draft` does — both lists: a shot with places in either signs as the
same shot without them. Owner-gated, and the publish class's input
from any session.
THE TARGET takes one of two forms: `doc`, the published document whose
chain the shot appends — the form above — or THE MINT FORM, `account`
with `mint: true` and no `doc` (§The publish shot and head-float, the
deposits): the commit mints a published EDITION under that parent
account, the shot its birth version; a frame naming both forms or
neither is `malformed`. `claim: true` rides either form and writes the
edition claim, `to` the `draft`, which is then required beside it
(`malformed` otherwise): at the mint form homed in the edition the
commit mints; at the document form homed in `doc`, where `doc` is an
edition holding no member yet, the claim landing in the same commit as
its first version — where a member already stands the publication is
refused `claim_refused` (`detail` `member_stands`, `site.addr` the
edition, nothing committed): the claim is a first version's alone, and
the shot without it is the act that exists. THE DEPOSITS, four
optional lists beside the shot, land in the shot's one commit (§The
publish shot and head-float, the deposits; the seven codes in §Rejection
codes): `links`, one entry per accepted link — `{home, ty, from, to,
old?}`, `home` the tag `member` (the member the commit mints) or a
published document of yours, `old` the private original the copy stands
for, whose supersession claim the commit writes in the original's home;
`retract`, link addresses of yours to retract from their homes — and
beside it THE PRIVATE RIDER `originals`, no deposit and no term of the
count, outside the signed preimage as `draft` is: one entry per
original of a mark of the formatting types this request's `retract`
list retracts, `{old, rest?}`, `old` the original's address — a private
link of yours whose own accept claim names a mark of `retract` as its
`new` — and `rest`, where one stands, the original's words NO COPY OF
IT HAS EVER COVERED, in the I-span form; the commit ends each original
at its own home beside the mark's retraction, writing first, over a
rest, a fresh mark of the original's type over exactly those words, so
the mark taken off is drawn nowhere after and the words never published
keep their formatting as the draft's own (§The publish shot and
head-float, the originals; refused `original_refused` by entry, §Rejection
codes);
`read_with`, published documents of yours the edition is newly read
with; and `supersede`, THE DAUGHTERS the member takes in (the merge
bridge lane; skep #805) — version members of `doc`'s own chain, a
merged version's sides, by address — each deposited as ONE SUPERSESSION
CLAIM in `assert_sup`'s shape, `old` the daughter and `new` THE MEMBER
THIS COMMIT MINTS, homed in `doc`'s trunk and signed in the body as the
edition claim is, so the daughter is marked superseded in the commit
that lands the member and `in_claims` at the daughter answers it; that
member is the trunk's next, a shot off a base the trunk moved past
being refused whole `supersede_refused` with `detail` `head_moved`; a
daughter a claim of yours already names is SKIPPED, never refused;
`supersede` is the document form's alone (a minted edition has no chain,
so every entry is `supersede_refused` there) and never lands beside the
edition claim, a first version having no daughter to take in. Each end of a `links` entry is the address form `{"addrs": […]}` —
the tags `member` and, at the mint form, `edition` admitted among the
addresses — the I-span form `{"spans": […]}`, or THE MEMBER-POSITION
FORM `{"member": [{"ordinal": "4", "width": "2"}, …]}`, spans of
positions inside `[1, placed]`, 1-based, COUNTED OVER THE SHOT's OWN
`ispans` in order — the member's own leading positions where the shot
names no `stretches`, and where it names them the positions of its
change, which stand in the member at its stretches' images
(`doc_metadata`'s `stretches`), an end on words the change does not
carry taking the I-span form — for an end on the
shot's own new words, which must be CANONICAL: the lowest such
positions holding each value, consecutive positions merged, else
`malformed` naming the spelling owed; `ty` takes the first two forms
over addresses alone. A V-spec is admitted in no entry. A `supersede`
entry is an address, the daughter's; whether it is a member of `doc`'s
chain is the plan's question, not the codec's. A refused entry
of any of the four lists is `malformed` with `site.index` the entry.
Absent, `null` and the empty list alike, each list is empty, and the
shot is the shot as before; the canonical form writes a list only where
it holds an entry.
On a CLAIMED board the shot carries the optional top-level `attest`
member (signed ops; the object `insert` describes): the entry signature
over the frame whose `doc` is the trunk document, `op` `publish` and
`body` THE COUNT, THE ISPANS THE CLIENT PLACED IN THE ADDRESS FORM, AND
THE BASE EXTENT (the design record's V, l6-A4 and D25 — the publish
signature binds its base extent, and the ispans are signed as the MEMBER
holds them): first `be64(placed)`, the number of positions the ispans
cover; then the ispans in V-order as SEGMENTS, each opening with one class
byte — `0x02` a VALUE STRETCH, the maximal ispan of consecutive positions
the commit COPIES IN (an ispan of `doc`'s own I-space placed by reference,
and an ispan of the staging `draft` re-inserted as fresh identity — at the
member, one origin, the document's own), spelled `be64(count)` then each
value `be32(len) ‖ bytes`; `0x01` a WINDOW, one ispan onto ANOTHER
document's I-space, which the commit keeps as a reference, spelled
`be32(len) ‖ its i_start's dotted decimal ‖ be64(width)` — two I-adjacent
windows in a row being ONE segment, as the member's arrangement merges
them; then THE BASE GROUP, one length-delimited group — EMPTY (`be32(0)`)
where the shot has no base, else the base MEMBER's address as an
address-form slot row of one element (`0x01 ‖ be64(1) ‖ be32(len) ‖ the
dotted decimal`, the form the `record` body's optional rows take) followed
by `be64(base_extent)`; then, ONLY for a shot that carries `stretches`,
THE STRETCH ROW: the token `stretches` length-delimited
(`be32(9) ‖ stretches`), `be64(n)`, then each of the `n` stretches in
the list's order as `be64(start) ‖ be64(width) ‖ be64(placed)` —
`placed` the positions its `count` of the ispans holds, the stretch in the
member's terms, as `doc_metadata` serves it. And A STRETCH BOUNDARY
CLOSES A SEGMENT: the open value stretch ends where a stretch's ispans
end, and no window is one segment across two stretches, so two
I-adjacent windows of two stretches are two segments, for the signer
and for a verifier reading the member stretch by stretch alike. A shot
carrying NO `stretches` spells no row and closes no segment: its body is
byte for byte what it was before the row existed — the birth version's,
and a whole-form shot's with its base — and the row is never empty, so
the two forms never spell one body. Then, for a publication carrying
deposits, THE
DEPOSIT ROWS (§The publish shot and head-float, the deposits), one
group per public deposit in the signed order — nothing for a request
carrying none, so a shot alone signs as before. So the signature binds
the base, member and
extent both, and with `stretches` the stretches of it the ispans replace
— a shot that names its change is signed AGAINST ITS BASE, its member's
whole arrangement attested by its own change and then by its base's,
back to a member born of a whole arrangement (THE CHAIN OF BASES,
`doc_metadata`'s `chain_depth`): `base` is no member of the frame, but a verifier READS it
as the board recorded it at the shot — `doc_metadata`'s `shot_base`
beside `base_extent`, never the minted member's address, which a draft
begun before version 1 and landed as its daughter `D.1.k` does not name
— and composes it INTO the preimage; the same signed
shot re-submitted naming another base, the trunk's current head say,
spells another group and is refused `attestation_invalid:signature`. A
window is signed by WHERE it quotes from and never by its bytes, so the
author attests a window it may no longer read; the origin's own entry
binds the bytes. The daemon composes the same body off its snapshot — the
values of the copied ispans read there, the windows spelled from the
request, the base as the request names it — and verifies before the
transaction; a reader holding the member later composes it again from
the member's ispans at the positions its shot placed and its
`doc_metadata` terms — `placed`, `base_extent`, `shot_base` and
`stretches` — with no request in hand (§Namespace, `doc_metadata`):
where `stretches` is `null` the ispans are the member's first `placed`
positions, and where it holds the list they are each stretch's `placed`
positions at its image — its `start` moved by what the stretches before
it placed and replaced — read image by image, an ispan the member holds
across two images spelled in each image's part and never joined. A REPLAYED shot verifies as it did and names a `base`
its own commit left no longer the head, so the store's rule mints that
base's DAUGHTER, never the trunk's next: the document's current text does
not move — where it re-inserts nothing from a draft; a replayed shot
that does meets the twin fence instead, refused `already_published`
with the member its words were published into, nothing minted (§The
publish shot and head-float, the correspondence records).
→ `ack_addr` (the member's address, at both forms). `content` and `gate`
are defences, as at `insert` (§Rejection codes). This example publishes
a draft staged off the second member: the edition's own three positions
by reference and the draft's two as fresh identity, with the draft's
ispan's kept place beside the ispans — `null` for the edition's own — so the
commit re-windows the draft at its ordinal 4; and beside the shot one
accepted link homed in the member, `from` the member's own fourth and
fifth positions (the draft's new words, by the member-position form)
and `to` another document, its private original named, one link
retracted with the private original it stands for ended by the rider,
and one read-with:

<!-- wire: request publish -->
```json
{"base":"1.0.1.0.1.2","base_extent":"3","doc":"1.0.1.0.1","draft":"1.0.1.0.69","ispans":[{"i_start":"1.0.1.0.1.0.1.1","origin":"1.0.1.0.1","width":"3"},{"i_start":"1.0.1.0.69.0.1.1","origin":"1.0.1.0.69","width":"2"}],"links":[{"from":{"member":[{"ordinal":"4","width":"2"}]},"home":"member","old":"1.0.1.0.69.0.2.1","to":{"addrs":["1.0.1.0.64"]},"ty":{"addrs":["1.1.0.1.0.1.0.3.13"]}}],"op":"publish","originals":[{"old":"1.0.1.0.69.0.2.2"}],"places":[null,{"ordinal":"4","subspace":"1"}],"read_with":["1.0.1.0.64"],"retract":["1.0.1.0.1.0.2.1"]}
```

A shot that names its CHANGE: off the third member, taken at five
positions, with the draft's one new word in place of its fourth — the
one ispan of the change, the draft's kept place beside it, and the
stretch of the base it replaces; the member is the base's five
positions with that one replaced, and no ispan the base holds is sent:

<!-- wire: request publish -->
```json
{"base":"1.0.1.0.1.3","base_extent":"5","doc":"1.0.1.0.1","draft":"1.0.1.0.69","ispans":[{"i_start":"1.0.1.0.69.0.1.3","origin":"1.0.1.0.69","width":"1"}],"op":"publish","places":[{"ordinal":"4","subspace":"1"}],"stretches":[{"count":"1","start":"4","width":"1"}]}
```

**`publish_cost`** — THE PRICE OF A PUBLICATION, asked before the act: a
read that carries a `publish`'s members — `doc`, or `mint` with
`account`; `claim`; `base` and `base_extent`; `draft`, `also` and
`keep_base`; `ispans`; `places` and `also_places`; `links`, `retract`,
`originals`, `read_with` and `supersede` — each parsed as `publish`
parses it, so a frame is priced exactly where it would be admitted, and
one the codec refuses as a `publish` is refused here the same,
`malformed`. It carries no `attest`: a price is signed by no one, and
the member is an unknown field here as on every read. It answers what
the daemon prices that `publish` at over the state the read pins (§The
publish shot and head-float, the in-lock reads' budget), by the function
its `publication_over_budget` refusal reads, so the figures are that
refusal's own — answered whether or not a budget is passed. It writes
nothing: no position moves and the change feed gains no row; it takes no
write permit and no lock, so the board may move between a price and the
`publish`, which the daemon prices again ahead of its own lock. The
drafts the frame names — `draft`, then each of `also`, in that order —
are document arguments: the answer is priced off the height of each
re-windowed draft's tree, so one you may not read
answers `withheld`, `site.addr` that
draft; and so, by derivation, is the home of each `originals` entry,
whose stored type the bytes are priced from. The `homes` are the
documents under the session's principal's seat that hold a link, counted
at your own read rights: a home you may not read counts nothing,
whatever it holds. A principal seated at an account reads every home
under it, so its count is all of them; the node's own principal, seated
above every account, is counted the homes it may read and no other; a
guest holds no account and is priced with none.
The price is taken at your own read rights, the ones a `publish` of the
same members would be committed at: a kept place beside an ispan of
published words counts the correspondence records you may read that name
them, and a record homed in a document you may not read counts for
nothing, in any figure. The named drafts' stored values are read for
`units`, by the count the store refuses a shot on, and nothing of a
shot past `position_budget` is read at all. A MINT FORM NAMING NO `draft`
is priced as a NEW DOCUMENT's publication is written: such a document is
published through a draft — the draft minted first, its publication then
minting the edition and naming the draft — and its frame, held before the
draft exists, cannot name it. So `staged_bytes` counts the draft at the
number the account's chain hands out next, in the slot a named draft's
address takes, and the edition at the number after it: the bytes the same
frame answers once the draft is minted there and named, a mint landing
between the price and that mint moving both numbers on. A `publish` sent
with no draft at all stages no more than this.
→ `publish_cost` (§The response envelope): `homes`, `entries`,
`rewindow`, `fence`, `by_reference`, `staged_bytes`, `units`, the
budgets `read_budget`, `entry_budget`,
`byte_budget`, `unit_budget` and `position_budget`, and `as_of`. A
client admits a request where `homes ×
entries + rewindow + fence + by_reference` is at most `read_budget`,
`homes × entries` at most `entry_budget` and
`staged_bytes`
at most `byte_budget`, `units` at most `unit_budget` and the distinct
positions its draft-native ispans name — which it counts itself — at most
`position_budget`, by the answer's own numbers, and keeps no copy of
any of the five budgets. This example prices the publication above:

<!-- wire: request publish_cost -->
```json
{"base":"1.0.1.0.1.2","base_extent":"3","doc":"1.0.1.0.1","draft":"1.0.1.0.69","ispans":[{"i_start":"1.0.1.0.1.0.1.1","origin":"1.0.1.0.1","width":"3"},{"i_start":"1.0.1.0.69.0.1.1","origin":"1.0.1.0.69","width":"2"}],"links":[{"from":{"member":[{"ordinal":"4","width":"2"}]},"home":"member","old":"1.0.1.0.69.0.2.1","to":{"addrs":["1.0.1.0.64"]},"ty":{"addrs":["1.1.0.1.0.1.0.3.13"]}}],"op":"publish_cost","originals":[{"old":"1.0.1.0.69.0.2.2"}],"places":[null,{"ordinal":"4","subspace":"1"}],"read_with":["1.0.1.0.64"],"retract":["1.0.1.0.1.0.2.1"]}
```

### Media — the reference cell and its door (lane A; the fence) and the upload (lane B)

A PICTURE is a document whose content is ONE REFERENCE CELL — a composite
value (`{"atom": "<str>"}`, §Value encodings) whose bytes are one JSON
object naming its kind (DOCTRINE D13): the cell's `type`, the `hash` of
the file's bytes and the file's `size`, and nothing else. What this
build carries is media's WRITE-PATH HALF, fenced before the first served
board (the media record's §The publication seam; STOP-2) — the daemon
PARSES the cell at every `insert` and every `publish`, by one parser
under one rule, and admits one only where its hash is a deposit of the
caller's own or a reference its own cells already make — THE UPLOAD: the
resumable PUT, the blob store under `blobs/` in the data dir (the files,
the partials, the upload records and the lease log), the gate's three
scopes, and the deposit read — and, beside them, THE CELL INDEX the base
and the pruner read, THE READINESS REFUSAL of its three readers, and THE
PRUNER's pass (each below) — and THE FETCH: `GET /blob?i=<address>` serves
a picture's whole file by the I-address of its cell, gated by the read's
own predicate, the file checked against the cell before its first byte
(below). A second cell kind rides beside the picture's: THE BLIND
DOCUMENT's cell, a commitment the board holds no byte of a file for, read
by the one classification the door and the fetch run for both (below).

**The cell's schema (v1).** ONE JSON object, three members in THIS
order, no whitespace, nothing else:

| member | JSON type | value |
| --- | --- | --- |
| `type` | string | the cell kind's address — INTERIM `1.1.0.1.0.1.0.3.89` (the pins below) |
| `hash` | string | BLAKE3's default hash of the file's bytes: 32 bytes, written as 64 LOWERCASE hexadecimal characters |
| `size` | number | the file's byte count: an integer, `0` to 2^53 − 1 |

The canonical form is exactly
`{"type":"1.1.0.1.0.1.0.3.89","hash":"<64 hex>","size":<count>}`, and
THE ONE RULE at every parser of a cell — the daemon's, the shell's, the
browser page's — is the record's own admission rule (§The claim ceremony
and credentials) applied to the cell: `parse(b)` answers a cell only
where `b == encode(parse(b))`. So a second `hash` member, a `size` as a
string, an `extent` member (the v1 cell carries none — the extent is
video-era), the members in any other order, uppercase hex, a hash of 63
or 65 characters, a space, a trailing byte — each is NO CELL, at every
parser alike, and a body past the cell's cap — 1024 bytes — is parsed by
no reader of a cell at all. The admitted and refused strings are ONE
VECTOR SET, `crates/skepd/tests/it/fixtures/media/cells.json`, which
every parser of the cell runs in its own gate; a parser is never derived
from another parser.

A value NAMES THE KIND when its `type` member is the kind's address,
whatever the rest of it holds — read by the parse within the cap and,
past it, by THE CANONICAL OPENING every schema's canonical form writes
first, `{"type":"<the kind's address>"`: the cap bounds the parse and
never the classification. A value naming the kind that is no v1 cell — a
second schema's form, a malformed one, the two-hash body, a body past the
cap that opens as the kind — is one the daemon HALTS on at a permanent
act, naming it (D13's carve-out), never one it admits as absent: admitted,
it would stand unbound the day a second schema is pinned, whatever cap a
later build pins. A value that does not name the kind — prose, a predicate
def, a record of another kind, a body past the cap that opens as no kind
— is an ordinary value and meets nothing here.

**The designation.** The cell's schema names its hash function
`blake3`, and the hash is FROZEN as an algorithm tag is: a change is a
second schema under the same kind, never an edit to this one. Where a
hash becomes a key — the blob store's `blobs/<designation>/<hex>`, the
lease, the index, from lane B — the designation and the hex are the key
together, so a second schema's hash of the same width is never read
under this one's rule.

**The blind document's cell (v1).** A SECOND KIND beside the picture's,
for a media document whose picture is kept on its OWNER's own machine: the
board holds a COMMITMENT to the file and never its bytes. ONE JSON object,
two members in THIS order, no whitespace, nothing else:

| member | JSON type | value |
| --- | --- | --- |
| `type` | string | the blind kind's address — INTERIM `1.1.0.1.0.1.0.3.88` (the pins below) |
| `commitment` | string | 32 bytes as 64 LOWERCASE hexadecimal characters — a keyed hash the owner's client computes, confirming nothing to a holder of a candidate file |

The blind cell carries NO `size` and NO `hash`: nothing in it names a file,
and nothing the board does for one reads a file, a lease or an index entry.
The canonical rule is the picture's — `parse(b)` answers a blind cell only
where `b == encode(parse(b))` — so a `size` member, a `hash` member, a
second `commitment`, the members reordered, uppercase hex, 63 or 65 hex
characters, a space, a trailing byte each is NO CELL, and a body past the
cap — the SAME 1024-byte cap, one for every media cell kind — is parsed by
no reader of a cell at all. The blind cell's own vector set,
`crates/skepd/tests/it/fixtures/media/blind-cells.json`, mirrors the
picture's and is run by every parser in its own gate.

ONE CLASSIFICATION reads both kinds: a value's `type` is read once, and the
named kind's own schema check follows — so two kinds cost one JSON tree,
under one cap. A value naming EITHER kind under no schema this build reads
is the halt below; a value naming neither kind is ordinary.

**The door.** ONE step of the write path, taken after the plain
sequence's admission — the mint class, the `replaces` fence, the
board-state gate and the write-path check (§Credential refusals) all
stand AHEAD of it — and before the store, on the locked snapshot the
commit will read, so the check that passed and the commit it guards are
one interval. It reads the op's values — an `insert`'s, and for a
`publish` the values of the staging draft's own ispans, the ones the shot
would re-insert as fresh identity, read only where the shot passes the
store's own admission through its source gate, the draft is readable to
the caller, and the re-insert is within the shot's two budgets, its
positions and its units, by the store's own count (`too_many_values`,
§The publish shot and head-float) — a shot past either, or one naming a
position that holds no value (`dangling_source`), meets no arm here and
is the store's to refuse, and a run of single bytes, which names no
kind, is passed whole — and answers
every value naming the kind, in this order:

| code | op | disposition | when |
| --- | --- | --- | --- |
| `published_target` | `insert` | permanent | `doc` is a PUBLISHED document (or a member of one) the caller owns, WHATEVER the insert's `deposit` declaration: the declared deposit is M5's one door at a published target and it judges the TYPE, not the atom, so this arm is what refuses a cell declared under a deposit class — ahead of both refusals below, and the same code M5 answers an undeclared insert |
| `credential_refused`, `detail` `unbound_cell` | `insert` into a draft; the owner's own `publish` | permanent | the value is a cell naming a hash this principal did not deposit under its own lease — THE BINDING's refusal (lane B), read off this principal's own lease record first and never off the file's presence: never deposited, lapsed past the horizon, another account's deposit of the same bytes, or a deposit whole on disk whose length the cell's `size` contradicts (the size check, at the same door); permanent for the request as sent — the act that exists is a PUT of the bytes, then the cell the PUT's answer spells |
| `credential_refused`, `detail` `unknown_cell_schema` | `insert` into a draft; the owner's own `publish` | permanent | the value names the kind and parses under no schema this board reads — D13's halt at a permanent act, so no second schema ever finds an unbound cell planted under this one; the same bytes are never admitted, and the act that exists is a cell in the form above |
| `credential_refused`, `detail` `lease_lapsed` | `insert` into a draft; the owner's own `publish` | permanent | the value is a cell naming a hash this principal DID deposit, and the deposit is gone: the lease lapsed within the horizon, or is live over a file that is not there or not whole — the binding's LAPSED arm, told apart from `unbound_cell` so a resume can be written against it; the act is a re-PUT of the bytes, which re-takes the lease. This build answers it too over a file whose size the store could not read, which is no absence — never admitted, and said on the operator stream — until the design gives a storage fault an answer of its own |
| `credential_refused`, `detail` `index_rebuilding` | `insert` into a draft; the owner's own `publish` | retry | THE REBUILD WINDOW: the cell index's rebuild at open has not completed, and the lease arm alone would have answered `unbound_cell` or `lease_lapsed` — a verdict the index arm, unread, may overturn; the readiness token re-used in the binding's position, during the walk alone, retry-class as the readiness refusal is: the same request may be admitted once the walk completes. A cell the lease arm admits in the rebuild window is admitted |

A cell naming a hash this principal holds a LIVE lease on, over a whole
file whose length the cell's `size` names, is ADMITTED: the insert commits
and the draft holds the cell. THE BINDING READS THE CELL INDEX FIRST: a
hash the requester's OWN cells already name is a REFERENCE, kept by no
lease — admitted where the file is on disk whole at the cell's `size`,
`unbound_cell` where the file is whole at the size those cells name and
this cell contradicts it (the size check), `lease_lapsed` where the file
is absent or not whole (the deposit is gone; the act is the PUT), and
where its size the store could not read (this build's answer to a storage
fault, said on the operator stream) — and only then the principal's own
lease. The index arm is read at the requester's OWN account's hashes and
never at the per-hash list of cells, so its answer and its time are the
same whether or not another account's cell names the hash. So the owner's
own `publish` of a draft holding an admitted cell is admitted after the
lease lapsed, the cell's file standing, and a re-PUT of a file the
account's cells name is charged nothing at its own scope. Until the
index's rebuild at open completes (THE READINESS REFUSAL, below) the
index arm is skipped and the lease arm alone ADMITS: the door is not one
of the index's readers and never waits; where that arm alone would
refuse, the door answers THE REBUILD WINDOW's state — `credential_refused`
with `detail` `index_rebuilding`, `disposition` `retry` — never a
permanent token, so the owner's shot of a draft whose lease lapsed, its
file whole, made during the walk, is answered retry-class and admitted
after the walk with no re-PUT.

THE KIND COLUMN: the arms above are read PER KIND. The picture's cell meets
every arm. THE BLIND DOCUMENT's cell meets `published_target` and
`not_owner` and the halt as the picture's does — a blind cell into a
published target is `published_target`, a reader's shot of a draft holding
one is `not_owner`, a malformed blind body is `unknown_cell_schema` — and
NEVER `unbound_cell` or `lease_lapsed`: it is ADMITTED into a draft and at
the owner's own shot with no deposit consulted, the board holding no byte of
a blind picture and there being no hash to bind. The same door, the same
order, one classification ahead of it.

The faces (PUB-6.7), the client's to render, the wire carrying the token:

* `unbound_cell` — "no deposit of yours here is this picture's cell as
  written: upload the file, then place the cell its answer spells." The
  face says that NO DEPOSIT OF THE PERSON's HERE IS THE CELL AS WRITTEN,
  and never that none was made: it is the answer too to a person who did
  deposit — past the horizon, or at an operator's honest nulls, a lease
  store the remediation discarded or a restore brought back older than its
  files. (P10's fence-only face, "this board takes no uploads", is RETIRED
  with the store at this arm: the face now names the deposit the cell
  lacks; on a board whose uploads are CLOSED the client keys the fence face
  off `/health`'s echo before this face speaks — THE UPLOAD SETTING,
  below.)
* `unknown_cell_schema` — "this value names a media cell — a picture's or a
  blind document's — in a form this board does not read." (The door's and
  the fetch's, one face for both kinds.)
* `lease_lapsed` — "this picture's deposit is gone: upload the file again."
* `index_rebuilding` — the readiness face, retried: "this board is still
  rebuilding its picture index after a start; try again shortly."

Everything the store and the gates ahead already answer stands, each
BEFORE this door: a stranger's `insert` into the owner's draft is
`not_owner`, an unregistered `doc` `doc_not_registered`, a bare
session's write into a published document on a claimed board
`signed_session_required`, an unsigned shot `attestation_required`, a
shot naming a draft the caller may not read `withheld`
(`attestation_invalid:withheld` where the base carries the ispan) — and
the door reads no value of a draft the caller may not read. A refused
write commits nothing. `copy` and `version` share identity and mint no
cell, so they take no arm. This example inserts a cell into a draft —
refused `unbound_cell` where the caller holds no lease on its hash:

<!-- wire: request insert -->
```json
{"as_of":7,"at":{"ordinal":"1","subspace":"1"},"doc":"1.0.1.0.64","op":"insert","values":[{"atom":"{\"type\":\"1.1.0.1.0.1.0.3.89\",\"hash\":\"af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262\",\"size\":5}"}]}
```

```json
{"code":"credential_refused","detail":"unbound_cell","disposition":"permanent","op":"insert","resp":"rejected"}
```

**The upload — the PUT** (media lane B; the media record's Op inventory
1, "THE RESUMABLE UPLOAD IS THE STANDARD SHAPE, STATED ONCE" — the tus
protocol's SHAPE, its creation, offset resume, expiration and
termination, and no byte of its wire). One path family, `/blob/upload`,
every method of it TOKEN-ACCEPTING (the session token resolved as `/op`
resolves it, the death signal carried the same) and CLASS-VARYING
(`Cache-Control: no-store`, `Vary: Skepd-Session`), every answer on it a
JSON body or a transport refusal — the family runs no `Op`, commits
nothing to the journal and takes no `Serial`:

| method & path | the act | answers |
| --- | --- | --- |
| `POST /blob/upload?length=<N>` | THE CREATION: admitted under the upload permit pool (THE PERMIT, below) — past it, `503 upload_busy`, retry-class, before any body byte, and NO upload is made; then `length` the upload's declared total in bytes, held against the per-file cap and the own scope BEFORE any body byte; then, before the partial and the record, THE STANDING-UPLOADS BOUND — the principal's standing uploads counted off its own records, a creation past the bound refused `507 deposit_refused` with `scope` `standing`, its `detail` naming the end of one of them as the act — and THE FLOOR read on NO declared length: the volume's free space already below the floor refuses the creation `scope` `floor`, an empty upload's and a creation-and-end loop's alike, so no record no scope counts is appended under the floor; the identifier minted and the record written. The body is optional: empty, the two-step shape; the first `K ≤ N` bytes, the standard's creation-with-upload, the identifier riding the `100 Continue` as `Upload-Id` where the client asked `Expect: 100-continue`, so it reaches the uploader before the first body byte and is persisted before the bytes that spend it | `200 {"expires":<unix ms>,"length":N,"offset":K,"upload":"<32 hex>"}` — the record, where the body stops short of `N`; the finish's answer where it reaches it |
| `PATCH /blob/upload/<id>?offset=<K>` | THE RESUME: admitted under the upload permit pool — past it, `503 upload_busy`, retry-class, before any body byte, the upload KEPT where it stood; then the bytes from `K`, which must be the record's offset; `K` plus the body's length at most `N`; the own scope on what the upload leaves past `K` BEFORE the body (refused there, the upload is kept) | the record where the body stops short; the finish's answer — `200 {"designation":"blake3","hash":"<64 hex>","size":N}` — where the offset reaches the length, after the file is durable, the lease synced and the record retired |
| `GET /blob/upload/<id>` | THE PROGRESS: the upload's record — the offset a resume continues from | `200 {"expires":…,"length":N,"offset":K,"upload":"<id>"}` |
| `DELETE /blob/upload/<id>` | THE TERMINATION: the upload ended, nothing kept | `204` |
| `GET /blob/upload` | THE DEPOSIT READ — no surface of its own (m-Q10): the requester's own standing deposits (hash, size, expiry, and `lapsed` where a live lease stands over a file that is not there or not whole, or whose size the store could not read — this build's answer to a storage fault, as at the door, said on the operator stream), its standing uploads (identifier, offset, length, expiry), its usage as two figures — the BASE, the cell index's number for its account (the distinct hashes its cells name, at their size), and its PENDING bytes (its live leases on hashes none of its cells names, and its uploads' bytes received) — the limits record's address as installed, and `per_account`, THE PER-ACCOUNT LIMIT IN FORCE in bytes whatever its source: the daemon's default where no record is installed, echoed as a written limit is, so a client reads the figure its own scope is held to before any refusal (R68); `null` only where a written record sets none; refused `503 index_rebuilding` until the index's rebuild at open completes | `200 {"base":<bytes>,"deposits":[…],"limits":null,"pending":<bytes>,"per_account":<bytes>,"uploads":[…]}` |

The seven clauses, as the wire keeps them: (1) THE IDENTIFIER — 128 bits
from the OS per upload, 32 lowercase hex, answered before any body byte
(the two-step's creation, or the interim `Upload-Id`), and answering to
the uploader alone: an identifier the requester's own records do not name
is `404 no_upload` whoever minted it, exactly as an expired one. (2) THE
PENDING QUOTA — the bytes received count in the uploader's pending bytes
beside its live leases, read off its own record. (3) ONE EXPIRY — fixed
from the last byte received, re-fixed by each byte and by nothing else; a
byte is received once it is durable in the partial, fsynced at the grain
below, the record's offset written after it, so the offset a resume
continues from, the `offset` the read answers and the byte the expiry is
fixed from are one figure. (4) REMOVED ON EXPIRY — past its expiry the
identifier answers `no_upload` and the bytes count nothing; the partial is
removed by the pruner's pass (below) and at the next open. A partial that
neither the pass nor the open can remove stays until one can, and its
upload answers `no_upload` all the same.
(5) A STREAM CLAIMS ITS UPLOAD FIRST — a request naming an upload another
stream holds is `409 upload_held` while it is held; a resume stating an
offset other than the record's is `409 upload_offset` carrying the
record's; a connection whose body stalls past the idle bound ends, its
upload kept. (6) REFUSED IS ENDED — a PUT refused AS THE BODY IS WRITTEN,
at its own scope, the venue's total or the floor, ends its upload and
keeps nothing (`507 deposit_refused` with `ended: true`, `scope` the one
that fired, `offset` the bytes it had taken — the venue total's priced
residue, ms4-E1); a refusal BEFORE a request's first body byte keeps the
upload (`ended: false`), resumable once there is room; its uploader may
end it. (7) FINISHED, THE LEASE TAKES OVER — the file renamed onto its
hash, the lease written and synced, the record retired, THEN the answer;
a finished upload whose `insert` never landed is kept by the lease until
its expiry. A finish cut BEFORE ITS RENAME — a failure there, a crash —
leaves the upload standing over its partial, cut back at the next open to
its record's offset, which the last byte received marked at the grain: an
ordinary resume at that offset finishes it, re-sending at most a grain,
and where the offset is already the length the progress read says so and
an EMPTY resume at it — `PATCH` with no body — finishes and binds, no byte
re-sent.

The family's refusals, each a transport refusal (no `Op` ran):

| status | error | when |
| --- | --- | --- |
| 400 | `malformed_blob` | the query, the identifier or the method's shape |
| 403 | `upload_refused` | `detail` `unauthenticated`, `claim_first`, `node_tier` or `uploads_closed` — the session-layer gate, then the upload setting (below), each before any body byte; `uploads_closed` at the creation and the resume alone, the upload kept where one stood |
| 404 | `no_upload` | an identifier the requester's own records do not name |
| 409 | `upload_held` | another stream holds the upload |
| 409 | `upload_offset` | the stated offset is not the record's; carries `offset` |
| 400 | `upload_length` | the request's bytes would pass the declared length |
| 413 | `payload_too_large` | the declared `length`, or a request's `Content-Length`, past the per-file cap |
| 507 | `deposit_refused` | the gate: `scope` — `own`, `venue`, `floor` or `standing` — `ended`, `offset`; at `standing` a `detail` naming the act |
| 500 | `blob_io` | the store refused I/O; the upload stands at its last durable point |
| 503 | `index_rebuilding` | the creation, the resume or the deposit read while the cell index is being rebuilt from the board after an open — retry-class, as `history_busy` is; the progress read, the termination and every other request are served meanwhile |
| 503 | `index_failed` | the creation, the resume or the deposit read after the cell index's rebuild at open DIED on its thread — the index FAILED for the life of the process, so the answer stands until a restart, the `detail` naming the state and that act, the operator's, and no act of the person's; the progress read, the termination and every other request are served meanwhile |
| 503 | `upload_busy` | the creation or the resume past the upload permit pool — every permit in use; retry-class, as `fetch_busy` and `history_busy` are, before any body byte: a creation makes no upload, a resume keeps its upload where it stood; the progress read, the deposit read, the termination and every other request are served meanwhile |

THE PERMIT — the fetch's step 5's twin (M-I5 (f): bounded by a pool, never
a queue; PATTERNS P29, P13): the creation and the resume, the two acts of
the family that take bytes and no other, are admitted at most the upload
permit pool at once, the permit taken after the session-layer gate, the
upload setting and the readiness — the cheaper refusals, which spend none
— and before the shape, the cap and every gate read, and held for the
request's whole life, the body's stream and the finish included. Past the
pool the answer is `503 upload_busy`, retry-class as `fetch_busy` and
`history_busy` are, before any body byte, any record and any partial: a
creation makes no upload and a resume keeps its upload where it stood; the
refusal names the retry and no headroom and no holder. The progress read,
the deposit read and the termination take no permit. What the pool bounds
is worker occupancy — an admitted stream holds its worker to its end, up
to the transfer bound, where a fetch's permit bounds the memory its whole
file takes — and it is counted into the daemon's worker minimum beside the
daemon's other pools and the per-document pool's waiting slots (the pins
below), so a daemon whose every pool is saturated still answers `/health`,
`/session` and the write path.

THE GATE's THREE SCOPES, in the order read — the requester's own record
first: THE OWN SCOPE, the principal's BASE plus its PENDING BYTES against
the per-account limit — the base the cell index's number for its account,
the pending bytes its live leases on hashes none of its cells names plus
its uploads' bytes received, so a hash a cell names moves from the pending
to the base and the scope is one number either way — refused on the
declared total before the body and re-checked as the body is written; THE
VENUE TOTAL, the sum of every account's own scope — every base, every
pending — record-derived and never the directory's bytes, enforced ONLY
as the body is written; THE FLOOR, the volume's free space held above the
floor below, read off the host and showing no figure — read AT THE
CREATION on no declared length, before the partial and the record
(`scope` `floor` AT THE CREATION, `ended: false`, no upload made), and per
chunk as the body is written, so every record, lease and retirement the
store appends descends from a creation or a body byte the floor admitted.
Beside the own scope, THE STANDING-UPLOADS BOUND: a principal holds at
most a pinned count of standing uploads (the pins below), counted off its
own records at the creation, a creation past it refused `scope` `standing`
before its partial and its record, its `detail` naming the end of one of
them as the act the person holds. The refusal names the scope and reports
no headroom. THE LIMITS RECORD — the per-account limit, the venue's total,
the lease interval, a per-file cap at or below the route's — is installed
by the serving layer as AUTH-4.70's list is; its kind, schema and channel
are AUTH's docket's (OWED). UNTIL A RECORD IS INSTALLED THE DAEMON's
DEFAULT STANDS, AND A PER-ACCOUNT LIMIT IS ALWAYS IN FORCE: the default
per-account limit is ONE EIGHTH OF THE VOLUME's CAPACITY, read once at the
daemon's start off the same read as the floor's, never below 256 MiB —
the floor alone on a host that answers no capacity; the venue total
unset; the lease interval below; the route's cap; no address. The deposit
read echoes the limit in force as `per_account`, whatever its source, and
the record's address or `null`; a written record overrides the default
whole; the startup log names the record in force, or the default and the
capacity it was read from.

**The upload setting.** A boundary setting of the daemon's, echoed as
`--local-trust` is: `--no-uploads` (`SKEPD_UPLOADS=false`) CLOSES the
upload family, and OPEN is the default, the default per-account limit in
force from start. `GET /health` echoes it as `media.uploads`, the `media`
object beside `auth` — `{"uploads": true}` — the setting's one read, which
a client makes BEFORE any face or statement that names an upload speaks: on a
closed board the faces that named an upload name the operator's pull
where they show a hole and elsewhere the acts that exist, or none. Where
CLOSED the creation and the resume answer `403 upload_refused` with
`detail` `uploads_closed` before any body byte, the upload kept where one
stood; the progress read, the termination, the deposit read, the door's
binding and the pruner's pass are served as before.

THE ORDER OF ONE FINISH (M-I5 (a)): the partial fsynced; where the name
already holds a file, that file LINKED ASIDE — a second name no hex
spells, `.retired-<hex>-<n>` in the same directory, so the rename below
frees no blocks; the partial RENAMED onto `blobs/<designation>/<hex>` —
REPLACE where the name exists, never a no-op, so a file holding the wrong
bytes under the right name is repaired by a re-PUT of the right ones —
that directory fsynced, `blobs/` itself where the designation directory
is new, THEN the lease appended and synced, THEN the record retired, THEN
the answer; under the credential lock's READ arm from the rename through
the lease's sync, and never `Serial`. THE ASIDE IS UNLINKED AFTER THE
ANSWER — the replaced instance's retirement is off the answer's path: the
transport unlinks it once the reply is written, the pruner's pass removes
one that step did not reach, and the next open removes every one a crash
left; nothing names an aside, so no reader of the directory sees it. NO
ANSWER OF THE UPLOAD SAYS WHETHER THE FILE WAS ALREADY HERE: the status,
the body and the completion are one whether or not the file existed, and
so is the time the answer takes — the time an answer takes is part of
what it says — and a resume is keyed to the identifier alone.

**The cell index.** ONE DERIVED INDEX SERVES THE BASE AND THE PRUNER's
REFERENCE TEST BOTH: per hash — the designation and the hex — the cells
naming it; per account — ω of the cell's document, the principal seated
at it — the DISTINCT hashes its cells name, each at its size, whose sum
is THE BASE: record-derived, replayable, one number on every open and
every mirror, a published picture's original and the cell its edition
re-inserts counting once, a transclusion counting nothing. Held in the
daemon's memory and in no store. ENTERED AT EVERY COMMIT THAT MINTS A
CELL, whichever op minted it — an `insert`'s values, the values a
`publish` re-inserts as fresh identity (`copy` and `version` mint none),
read off the last addresses of the document's own content chain by
stored piece, a run of single bytes skipped whole
— under the commit's own serialization guard, before it drops, off the
post-commit snapshot. REBUILT WHOLE AT EVERY OPEN from the world replayed
there — every value, a checkpoint's below the retained journal among them
— and never from the retained journal alone: a thread walks an immutable
snapshot of the content store while every other request is served, each
value put through a cheap prefix test (the canonical opening,
`{"type":"<the kind's address>"`) before any parse. THE COMPOSITION
CLAUSE: the walk's entries are ADDED INTO THE ONE COPY the commits since
the open have entered their own into, and never installed in its place —
an entry is idempotent per cell address, a cell being permanent, so a
cell committed during the walk is in the index when the walk completes
and its file outlives its lease. THE HALT MARK: a value naming the kind
that parses under no schema this build pins is entered as a halt mark —
its address and the fault — and counts in no base; the door refuses such
a value at its own insert, so one stands only on a board another build
wrote, and while it stands the pruner's unlink pass halts, naming it, and
never reads it as absent (DOCTRINE D13's carve-out, ms5-T4).

**The readiness refusal** (ms5-R, the narrow reading): the daemon is NOT
READY FOR THE INDEX's THREE READERS AND FOR NOTHING ELSE. Until the walk
at open completes, the blob upload's creation and resume (their own scope
reads the base) and the deposit read (its `base`) are answered `503
{"error":"index_rebuilding","detail":"…"}` — retry-class, as
`history_busy` answers past its permit pool — and the pruner's pass does
not start; the progress read and the termination, every text read and
write, `/changes`, the door's own binding arm — every other request — is
served throughout (PATTERNS P22: a derived structure's loss is a slower
answer, never an outage). The readiness is monotone: once ready, ready
for the life of the process. Where the walk at open DIED — its panic
caught, the index FAILED, a third state beside ready and not-ready,
said once on the operator stream and re-said by its standing line — the
three readers answer `503 {"error":"index_failed","detail":"…"}` for the
life of the process, the `detail` naming the state and the one act that
exists, a restart, the operator's, and nothing the person can do, so a
client that re-asks `503`s stops at this one; the door answers the lease
arm's own verdict as final — `lease_lapsed` where the deposit is gone, the
re-PUT that would cure it refused `index_failed` at the family,
`unbound_cell` where none was made — and the pruner runs no pass
(PATTERNS P10; P22's honest-null arm for a structure this build cannot
rebuild).

**The pruner.** THE PASS runs once the index is ready and then on a
cadence — one hour (the pin below) — and does, in order: (a) THE EXPIRED
PARTIALS — every upload record past its expiry and held by no stream is
retired and its partial removed, off the record's expiry and the hold,
reading no reference; (b) THE HALTS — a designation directory under
`blobs/` outside the set this build pins (`blake3` alone), or a halt mark
standing in the index, halts the unlink pass before its first unlink,
with one operator line naming the directory or the schema, the partials'
removal running regardless and the halt re-evaluated at the next pass;
(c) THE UNREFERENCED FILES — for each file at a hex name under the pinned
designation, UNDER THE CREDENTIAL LOCK's EXCLUSIVE ARM, ONE FILE PER
ACQUISITION: the index re-read (no cell names the hash, and no halt mark
stands), the lease log re-read (no key holds a live lease on it,
whoever deposited it), the file RENAMED ASIDE to `.retired-<hex>-<n>`,
the REPLACE's own aside name, the arm released — and the aside UNLINKED
AFTER, under no arm, where the file's blocks are freed. A file a cell
names or any live lease holds is KEPT (M-I5 (b): no housekeeping act
creates a hole; a crash between the rename and the unlink leaves an aside
the next open removes); the arm is held one re-read and one rename and
never across an unlink, so a retirement never queues behind a drain's
freeing (M-I5 (f)); a replace's aside the deferred step did not reach is
removed under the same arm at the pass's end. (d) THE COMPACTION — each
of the two logs, `uploads.log` and `leases.log`, rewritten to its current
records as open rewrites it, where its lines have passed the compaction
trigger (the pins below: a multiple of its current records, and never
under a minimum, so a small log is not rewritten per pass), under the
store's own lock on THAT log's appends alone and NO arm of the credential
lock: an append that arrives during the rewrite waits on that lock and
lands in the new file; a compaction that fails past its rename STOPS its
log — it takes no append until a compaction completes, the next pass's,
which rewrites a stopped log whatever its count — and the pass's line
names the stopped log. EACH STEP GOES ON PAST AN ENTRY IT CANNOT REMOVE
and leaves it for the next pass — an expired upload whose partial will not
go, its record standing expired; a file whose rename aside fails, at its
hex name; an aside whose unlink fails — and the pass's line names the
step, its first failure in the store's words and how many of the step's
acts failed (`— the first of {n} failures`); a listing that fails ends its
step, there being nothing left to walk. The pass never touches a partial
whose upload stands and reads no directory's bytes as a scope (M-I6: the
scopes stay record-derived).

**THE FETCH** (media lane D; the media record's Op inventory 3; the ruled
v1 cut — whole-file serving, the hash checked before the first byte):
`GET /blob?i=<address>`, with `HEAD /blob?i=<address>` for the head alone.
The one path beside the upload family, TOKEN-ACCEPTING (the session token
resolved as `/op` resolves it, the death signal carried the same) and
CLASS-VARYING; its answer the daemon's one streamed response. The query is
exactly `i=<address>`, the address dotted-decimal. The order, in full:

1. `i` names an ELEMENT position of some document, or `400 malformed_blob`.
2. THE GATE is the read by identity: `retrieve_i` of the one span `{i, 1}`,
   run as the presented session (the guest where none was). A rejection it
   answers rides M10's own envelope — the `{"resp":"rejected"}` document,
   the bytes `/op` would answer for the same read — under the HTTP status
   its class takes on this byte route: `403` for `withheld`, the one M10
   rejection the fetch's `{i, 1}` span reaches — the picture is one you may
   not read, named by its home. Nothing of a value you may not read is
   served (M-I2 (a): the fetch is gated by the same predicate as the read).
   An address the read holds no value at — unminted, or under a document
   the read minted nothing in — is `no_value` below, never a registration
   refusal: the gate is the read, which mints nothing.
3. THE VALUE at `i`, classified by the one classification (above):
   `404 no_value` where the document minted none; `404 not_a_cell` where it
   names no media kind; `404 unknown_cell_schema` where it names a media kind
   under no schema this build reads; `404 blind_cell` where it is a blind
   document's cell — its picture its owner's, no byte of it here, and no
   store asked; else the picture's cell, whose `hash` and `size` the file is
   held to.
4. THE WHOLE FILE, checked before its first byte: the store's file under the
   cell's hash, read whole, its length the cell's `size` and its BLAKE3 the
   cell's `hash`, or `404 blob_missing` (no file) / `404 blob_damaged` (the
   wrong length, or the wrong bytes under the right name) — each carrying
   `hash` and `size`, the cell's own, which the requester could read at the
   address already. One byte of a file the cell does not name is never
   served, nor one byte of this one before the check completes.
5. THE PERMIT: a fetch holds its whole file from the check to the last byte,
   so the route admits at most a POOL of answers at once — `503 fetch_busy`,
   retry-class as `history_busy` is, past the pool (M-I5 (f): bounded by a
   pool, never a queue). The pool is the route's memory bound, the per-file
   cap times the pool.

The admitted answer is `200` streaming the file: `Content-Type:
application/octet-stream` (the daemon reads no type off the bytes and
declares none it did not read; a page names the type from the cell's kind),
`Content-Length` the file's size, the two inert headers (§Cross-origin
access), and the body the file's bytes one chunk at a time. A `HEAD` is that
head and no body. The requester is RE-RESOLVED MID-STREAM (M-I2 (g)): between
chunks, at a byte interval or a time interval, whichever comes first, the
token is resolved against the head again and the gate re-run — a stream whose
requester died or whose gate now withholds is ended by a RESET, short of the
declared length, never a clean close (§Transport). A `HEAD`'s or a refusal's
body is JSON; only the `200` streams.

**INTERIM PINS** — the subsystem design's, carried by the build and each
confirmed at the media round (the board's sm-Q8):

* the cell kind's address, `1.1.0.1.0.1.0.3.89` — INTERIM, a TEST-ONLY
  address under the commons media range 3.80–3.89, which is unallocated;
  the allocation lands by one constant;
* the blind document's kind, `1.1.0.1.0.1.0.3.88` — INTERIM, TEST-ONLY,
  beside the picture's in the same range; and its `commitment`, 32 bytes as
  64 lowercase hex, the only member beside `type`;
* the designation, `blake3` — INTERIM in name, the hash itself ruled
  (BLAKE3-256, 32 bytes as 64 lowercase hex);
* the cell's cap, 1024 bytes — INTERIM; a canonical cell is under 140
  bytes, and the cap bounds the JSON tree a hostile body naming the kind
  can command before it is refused — one cap for every media cell kind;
* the four refusal tokens of the door — `unbound_cell`,
  `unknown_cell_schema` and `lease_lapsed`, PERMANENT for the request as
  sent, and `index_rebuilding` in the binding's position during the walk
  alone, RETRY — and the `unbound_cell` face's words;
* the fetch's spellings — the path `/blob?i=<address>`, its two methods
  (`GET`, `HEAD`), its query `i`, its seven refusal names with their
  statuses above, the content type `application/octet-stream`, and the two
  inert headers `X-Content-Type-Options: nosniff` and
  `Content-Security-Policy: sandbox`;
* the fetch pool, 2 — the most whole-file answers held at once, the memory
  bound the per-file cap times it (128 MiB); and the mid-stream re-check's
  two intervals, 1 MiB of bytes and 5 s on the media gate's clock,
  whichever comes first;
* the route's spellings — the family `/blob/upload`, its five method/path
  pairs, the queries `length` and `offset`, the interim header
  `Upload-Id`, the answers' members, and the eleven refusal names with
  their statuses above;
* the upload pool, 4 (`MAX_CONCURRENT_UPLOADS`) — the most creations and
  resumes streaming a body at once, a bound on worker occupancy and not
  memory (a stream holds one chunk, where a fetch holds its whole file);
  counted into the worker minimum, `MIN_WORKERS`, 23 — one more than the
  six pools' slots together, the write permit pool's 4
  (`MAX_CONCURRENT_WRITES`, §The model) and the per-document pool's
  ceiling and its waiting slots (`MAX_CONCURRENT_REGION_READS`,
  `MAX_REGION_READ_WAITERS`, §Link discovery reads) among them — and the
  default worker count, `DEFAULT_WORKERS`, 24, one above it;
* the per-file cap, 64 MiB — the route's own, a venue's below it; sized
  for v1's images (ms5-V1) and bounding disk and transfer, never memory;
* the chunk, 64 KiB — the streaming arm's one buffer per in-flight upload;
* the partial's fsync grain, 1 MiB — the most a dropped connection
  re-sends, against two fsyncs per grain;
* the identifier, 128 bits from the OS as 32 lowercase hex, and the
  partial's name, `.upload-<identifier>` in the target's own designation
  directory;
* the lease interval's default, seven days — the upload's expiry interval
  too; and the horizon, thirty days past a lease's expiry, within which a
  lapsed lease answers `lease_lapsed` and past which it answers as none;
* the idle bound, 30 s, and the transfer bound, 10 minutes, on a streamed
  body;
* the floor, 256 MiB of the volume's free space as its CONSTANT HALF, the
  floor IN FORCE the larger of that and twice the newest checkpoint's size
  plus one maximal segment (128 MiB, the journal's reader ceiling), re-read
  as each checkpoint lands — read once at the open off the start point's
  checkpoint, the base the open loaded the world from (never a skipped
  base's claimed size), named on the startup line beside the default limit
  — at the creation on no length and per chunk; a guarantee that the
  journal stays writable through its next checkpoint beside the cadence's
  byte bound (a quarter of the newest checkpoint and no less than 24 MiB,
  with one window of grace), which the daemon carries;
* the default per-account limit, one eighth of the volume's capacity read
  once at start and never below 256 MiB, the venue total unset; the
  deposit read's `per_account`; the limits record's install channel
  (AUTH-4.70), owed;
* the standing-uploads bound, 8 per principal, its scope token `standing`
  and its face's act;
* the upload setting, `--no-uploads` (`SKEPD_UPLOADS=false`), open by
  default; its `/health` echo, the `media` object `{"uploads": <bool>}`;
  and the creation's and the resume's refusal on a closed board,
  `upload_refused` with `detail` `uploads_closed`;
* the readiness token, `index_rebuilding`, 503, retry-class — the one
  refusal of the cell index's three readers — re-used at the door for the
  rebuild window's answer;
* the failed token, `index_failed`, 503 — the three readers' answer for
  the life of a process whose index walk at open died, its `detail` the
  state and the operator's act, a restart; the door emits no token for it,
  answering the lease arm's verdict as final; and the failed face, not
  retried: "this board's picture index did not build at this start;
  uploads and the deposit read wait for a restart" (DRAFT — the
  FRONTEND's reading face, in the lane's words);
* the pruner's cadence, one hour between passes, the first once the index
  is ready; the pinned designation set, `blake3` alone; the compaction
  trigger, four times a log's current records, and its minimum, 1,024
  lines;
* the aside name, `.retired-<hex>-<n>` in the designation directory — a
  replaced file's second name from the finish's link to the deferred
  unlink, and a pruned file's from the pass's rename to its unlink — never
  read by anything;
* the operator's tools' spellings — `skepd inventory --data-dir <dir> [--no-rehash]`
  and `skepd pull --data-dir <dir> [--hash <hex>] <file>` — and the
  inventory's object (below).

The set's second file, `crates/skepd/tests/it/fixtures/media/uploads.json`,
carries these pins, the refusals, and the seven clauses as vectors over the
wire — one set (PATTERNS P5), run by the daemon's suite and by a client's
implementation of the shape.

**The H1 rows** (the record's presence cells; the register M-I2 (e)): a
PUT of a file another account already holds answers byte-identically to a
PUT of a fresh file; the deposit read never lists another account's
deposit; an identifier another account's records name answers
`no_upload` as a never-minted one does; and the write door's answer to a
cell says nothing of whether another account deposited the file — a
stranger's cell over a deposited hash is `unbound_cell`, as over any
other, and over a hash another account's CELL names, that account's lease
lapsed, in the same time: the index arm is read at the requester's own
account's hashes and never at the per-hash list, and the timing row that
measures it is reported and never asserted; the door's answer to a blind
cell takes the same time with and without a file deposited under a lease
whose hex equals the commitment's, the binding never asked for the kind.
THE K2 RESIDUE: the time a PUT's answer takes at the common picture's
size carries the presence fact until the cause is found — the 1 MB gap
measured at +10.4 ms p50 and +64.0 ms p99 between a REPLACE and a create
— carried here as a named residue beside dedup's two, reported by the
timing row that measures it and never asserted.

**The operator's tools.** Two subcommands of the `skepd` binary, run over
a board DIRECTORY with no server — no port, no session, no `/health`, no
log line of the daemon's — and both the ORIGIN cell's: at a replica the
reference cells are foreign and their bytes a cache's, which neither
reads. Neither opens the store as the daemon does. `skepd inventory
--data-dir <dir> [--no-rehash]` — over a directory no daemon serves: a
stopped board, a backup, one moment's copy — opens the journal through
the engine's ordinary open (a directory a daemon serves is refused at the
kernel's exclusion lock; a torn tail is cut and a stray `checkpoint.tmp`
removed, as every open cuts and removes them, and nothing else of the
daemon's is written: no checkpoint, no commit, no head, no feed sidecar —
so the copy must be writable, and one the open cannot write, a read-only
mount or a directory or file without its write bit, is refused by name:
`the copy at <dir> is read-only: the inventory's open writes the kernel's
lock and may cut a torn tail; run it over a writable copy`),
rebuilds the cell index in memory from the replayed world as the daemon's
open does, reads the blob store's four stores AS THEY STAND — the logs'
torn tails cut in memory alone, nothing reconciled, compacted, swept,
synced or created — and prints ONE JSON object to stdout, its members in
sorted order: `holes`, every reference
cell (the picture kind's; a blind cell is never a hole) whose file is
absent at its hex (`fault` `absent`), present at a length other than the
cell's `size` (`length`), or present and re-hashing to another hash
(`hash` — one whole read per file, skipped by `--no-rehash`), each with
its `hash`, `size`, `designation` and the `cells` naming it; `accounts`,
per account its `principal`, its `account` address, its `base` (the
index's number) and its `pending` bytes (its live leases on hashes none
of its cells names plus its standing uploads' bytes received);
`unattributed`, the bytes no account's scope holds — a live lease's or a
standing upload's whose key spells no principal of this build; and
`venue_total`, their sum with the unattributed bytes — the gate's own
figure, under the gate's own pending rule, which the limits record is
written against; `standing_uploads` and `expired_uploads` by count;
`halts`, the halt marks, each with `at`, `kind` and `fault`;
`foreign_designations`; `orphan_partials` and `asides`; `references`,
`cells` and `values_walked`; `journal`, the `log_position`, the
`start_point`, the `skipped_checkpoints`, `stray_checkpoint_removed`
(the bytes of a half-written checkpoint the open removed, or `null`) and
`tail_cut` (the bytes of a torn tail the open cut off the last segment —
a count, `0` where the last committed marker ended the journal, since
every open runs the cut); and
`rehashed`. It writes nothing under `blobs/` and RECORDS NO READ
anywhere (D9).
`skepd pull --data-dir <dir> [--hash
<hex>] <file>` takes a FILE, hashes it (BLAKE3) and INSTALLS it at
`blobs/blake3/<hex>` as the PUT's order installs one — the temp file in
the designation directory, named as a partial is so an open that meets
it mid-pull removes it as an orphan, fsynced, renamed onto the hash name,
REPLACE where a file stands, which ends any hole, the directory fsynced —
ONLY WHERE A COMMITTED REFERENCE CELL NAMES THAT HASH: a restore, never a
deposit, writing no lease, no record, no journal entry and no log line of
the daemon's. Without `--hash` the board's journal is read as the
inventory reads it and a file no committed cell names is REFUSED with one
line; with `--hash <hex>` — the inventory's listing — the file is held to
that hash, a file whose bytes hash to another refused with nothing
installed, and the journal left unopened: the form that runs BESIDE A
SERVING DAEMON holding none of its gates, the daemon's fetch serving the
restored file at its next read. The subcommands' spellings and the
inventory's object are INTERIM pins.

What this build does NOT carry, by name: the floor's scaling with the
newest checkpoint and the cadence's byte bound beside it, owed; the
video-era `extent` member (ms5-D2); and any media kind past the two. The
door's armed set, the fetch's and the upload family's are each whole, so
no later addition moves one state's answer from one code to another
(PATTERNS P6).

### Registry — the rows, the bodies and the record grade

The REGISTRY is a skep board under the account law: a registrar's console
binds a prefix to a node account by a signed deposit into the registrar's
own doc 1, an org deposits its endpoint into its node account's doc 1
(REG-1.1, REG-1.9, REG-2.18), and a door's admission records — what an
applicant asks of it, what the registry answers, who speaks for the
applicant — are registry records of their own kind, kept apart from mail
(REG-4.67). What this build carries is the registry's STABLE CORE on the
daemon's side — the commons rows the registry allocates, the bodies the
daemon parses under one canonical rule, the record grade for registry
records at both of a deposit's positions, the audit-view refusal for the
registry's classes, and the seeding check the daemon runs ahead of every
genesis — the values of one crate, `skep-registry`, which a resolver
reads too. No resolve, no console, no scribe, no takedown and no fork
stands here.

**The rows** (REG-1.14, REG-1.15, REG-1.24 to REG-1.26; commons-map's
table of them): the registry's KINDS stand on the registry range's
ordinals — `3.54`–`3.59` as the list stands, each kind on a bare ordinal
of its own and no two on one — of the ghost document's type subspace
`1.1.0.1.0.1.0.3`, where the credential kinds sit at `3.1`–`3.3`, and
the SUBTYPE rows nest under their kinds by prefix (REG-1.20), each
subtype its own wire type at the type slot (REG-1.21). How many kinds and
rows there are is read off the one list and written as a tally in no
rule: the table below is that list, row for row. A kind that reads ONE
way carries its deposits on its bare ordinal; a kind that reads more than
one way carries NONE there, every reading a row under it; and the test
recurses to a row — a row that itself reads more than one way is a PARENT
ROW, its readings rows at a prefix under its own address and its own
address carrying no deposit, so a deposit rides a LEAF and never a row
with rows beneath it (REG-1.18). The registration's `request` and `reply`
are the parent rows: no record is typed either. The rows are PINS —
compiled addresses the daemon keys on, as the credential types are.
Nothing is ever minted AT a type's address — subspace 3 stays ghost — but
every board NAMES every type the build knows: at every open the daemon
writes into the registry document `1.1.0.1.0.1`, as the system account's
principal, one section per type as content of a published member (the
name alone on its first line, then the type's address, its purpose and
its endset shape) and one `defines` link, typed `1.1.0.1.0.1.0.3.50`, in
the document's link subspace 2, FROM that section TO the type's address —
all of them on a fresh board, the missing ones on an upgraded or
interrupted one, never two for a type that has one — so a guest resolves
`3.13` to `citation` by one lookup (§Link discovery reads), and a board
seeded before a row was added gains it at its next open and keeps its
others. The vocabulary is `skep-registry`'s one table: the rows here, the
credential kinds, the core set the seeding plan curates, `replaces`, the
designations, the grant and its consumption marker, the rail record, the
steward's classification and the two media cell kinds. A fresh board's
first commits are therefore the seed's (§The change feed), each
testifying `"system"`.

| Address | Row | Deposits |
| --- | --- | --- |
| `1.1.0.1.0.1.0.3.54` | the REGISTRATION — the kind, named `registration` | NONE on the bare ordinal (four readings) |
| `1.1.0.1.0.1.0.3.54.1` | the REQUEST — a PARENT ROW, named `request` | NONE on this row (its kinds are rows beneath it) |
| `1.1.0.1.0.1.0.3.54.1.1` | the request's FRESH kind, named `fresh` | on this row |
| `1.1.0.1.0.1.0.3.54.1.2` | the request's BOARD-CARRIES-ON kind, named `board-carries-on` | on this row |
| `1.1.0.1.0.1.0.3.54.2` | the REPLY — a PARENT ROW, named `reply` | NONE on this row (its answers are rows beneath it) |
| `1.1.0.1.0.1.0.3.54.2.1` | the APPROVED answer, named `approved` | on this row |
| `1.1.0.1.0.1.0.3.54.2.2` | the REFUSED answer, named `refused` | on this row |
| `1.1.0.1.0.1.0.3.54.2.3` | the DENIED answer, named `denied` | on this row |
| `1.1.0.1.0.1.0.3.54.3` | the VOUCH, named `vouch` | on this row |
| `1.1.0.1.0.1.0.3.54.4` | the APPROVAL, named `approval` | on this row — a LINK ALONE, no atom |
| `1.1.0.1.0.1.0.3.55` | the BINDING — the registration record | on the bare ordinal (one reading) |
| `1.1.0.1.0.1.0.3.56` | the ENDPOINT | on the bare ordinal (one reading); no subtype row |
| `1.1.0.1.0.1.0.3.57` | the TAKEDOWN RECORD — the kind | NONE on the bare ordinal (two readings) |
| `1.1.0.1.0.1.0.3.57.1` | the takedown record's own BASE reading | on this row |
| `1.1.0.1.0.1.0.3.57.2` | LIFTED | on this row |
| `1.1.0.1.0.1.0.3.58` | the POLICY LINK — the kind | NONE on the bare ordinal (five readings) |
| `1.1.0.1.0.1.0.3.58.1` | the policy link's OWN reading | on this row |
| `1.1.0.1.0.1.0.3.58.2` | the DISAVOWAL | on this row |
| `1.1.0.1.0.1.0.3.58.3` | an expulsion's GROUND RECORD | on this row |
| `1.1.0.1.0.1.0.3.58.4` | a succession's GROUND RECORD | on this row |
| `1.1.0.1.0.1.0.3.58.5` | the ORG-CHOSEN SUCCESSION POLICY | on this row |
| `1.1.0.1.0.1.0.3.59` | `successor-of` — the succession claim | on the bare ordinal (one reading) |

**The deposit class's members.** The set the insert door tests a
declared deposit's class type against (§The claim ceremony and
credentials; §Arrangement) holds, in order: enroll `1.1.0.1.0.1.0.3.1`,
retire `1.1.0.1.0.1.0.3.2`, the request's fresh kind
`1.1.0.1.0.1.0.3.54.1.1` and its board-carries-on kind
`1.1.0.1.0.1.0.3.54.1.2`, the approved answer `1.1.0.1.0.1.0.3.54.2.1`,
the refused answer `1.1.0.1.0.1.0.3.54.2.2`, the denied answer
`1.1.0.1.0.1.0.3.54.2.3`, the vouch `1.1.0.1.0.1.0.3.54.3`, the binding
`1.1.0.1.0.1.0.3.55` and the endpoint `1.1.0.1.0.1.0.3.56` — the
atom-bearing kinds whose records the daemon parses, each at its own
address by equality (REG-1.23). A declared `insert` under any other
registry row is refused `published_target` at the door: the five other
body-bearing rows, until their schemas are pinned; the rows that carry
no deposit at all — the bare ordinals of the kinds that read more than
one way and the registration's parent rows, request and reply, which are
never members however many members nest under them; and the link-alone
rows (`…3.54.4`, `…3.57.2`, `…3.58.1`, `…3.59`), which carry no body
ever.

**The bodies** (REG-1.86). The atom of a binding, an endpoint and each
deposit-carrying row of the registration kind is ONE JSON OBJECT naming
its own row in `type` — a row under a parent row naming THAT row and
never its parent, so no body is typed the parents' names — the row's own
members beside it in the row's order, `replaces` where the row carries
one, `sig` where signed, and NOTHING ELSE — under THE CANONICAL RULE,
the credential record's own admission rule applied to the flat object:
`parse(b)` answers a record only where `b == encode(parse(b))`. The
canonical form is `{"type":"<the row's string>"`, then the row's
members, then `replaces` where present, then `sig` where present, `}` —
no whitespace outside strings, the shortest JSON escapes and no others,
no byte after the brace. The members:

| row | `type` | members, in order |
| --- | --- | --- |
| the binding | `"binding"` | `prefix` — a string, the prefix in address form, dotted decimal; `replaces` — a string, the link's address of the binding this one replaces at that prefix, ABSENT on an allocation |
| the endpoint | `"endpoint"` | `origins` — an array of strings, AT LEAST ONE, the org's origins in its own order; `replaces` — a string, the link's address of the endpoint deposit this one replaces, ABSENT on the org's first |
| the request's fresh kind | `"fresh"` | `door` — a string, the door identifier, `realm:<64 lowercase hex> door:<address>`, with `fork:<address>` between the two on a forked lineage and one space between terms; `fresh` — 64 lowercase hex, the freshness value; `shape` — a string, the address of this body's own row by its ordinal path, `3.54.1.1`; `node` — a string, the node account's self-signed enrolment record; `board` — a string, the board root's; `signer` — 64 lowercase hex, the fingerprint of the key that signed; `signature` — hex of either case, the applicant's one signature over the frame `framed("skep-registration-v1", [door, fresh, shape, node, board])`, each field the UTF-8 bytes of the member of that name. No `replaces` |
| the request's board-carries-on kind | `"board-carries-on"` | the fresh kind's members less `board`, in the same order, `shape` this row's own, `3.54.1.2`, and the frame's `board` field left out as the member is |
| the approved answer | `"approved"` | `prefix` — an address; `node_address` — an address; `node_principal` — a JSON NUMBER, the account's principal id; `board_address` — an address, `board_principal` — a JSON number, and `board_origin` — a string: the three TOGETHER or not at all; `door_origin` — a string, optional; `collection_interval` — a string of decimal digits, whole seconds; `disposition` — `"retirement"` or `"retirement-and-teardown"`; `policy` — an address, the policy version cited. No `replaces` |
| the refused answer | `"refused"` | `fault` — `"not-this-door"`, `"freshness-spent"` or `"enrolment-not-honored"`, and no other member |
| the denied answer | `"denied"` | `policy` — an address, the policy version cited; `clause` — a string of decimal digits, the ground's position in that version, counted from 1 |
| the vouch | `"vouch"` | `fingerprints` — an array of strings, each 64 lowercase hex; `replaces` — a string, the link's address of the vouch this one follows, ABSENT on a first vouch |

The daemon checks the FORM of every member and never its admissibility:
`type` is the string of the row the link's type slot names, and a body
whose `type` is another row's — or a parent row's name — is no record of
the slot's row; NO member is a JSON number but a PRINCIPAL, the approved
answer's `node_principal` and `board_principal`, each an integer inside
the exactly-representable range, `0` to `2^53 − 1` (§`delegate`), in its
one decimal spelling — every count and interval is a string of decimal
digits, and a number at any other member, or a principal past the range,
refuses the body; an address member parses as an address in its one
spelling (no sign, no zero-padded component, the whole T4-valid);
`origins` is non-empty; a hex member is hex of its stated width and
case; a member that takes one of its row's stated values holds no other;
`sig`, where present, is a string. What a member's value MEANS is its
reader's: an origin's admissibility — https or a self-authenticating
origin, the host term with it (REG-3.34, REG-3.35) — is the resolver's
check; whether `replaces` names the deposit current at the record's
position is the reader's currency rule — a later record naming one that
is no longer current COMMITS and is inert at every reader (REG-1.10,
REG-2.24); and of a request the daemon reads no further than its form —
whether its `door` is this door's, its `fresh` unspent, its enrolments
honored, its `signer` a key every enrolment present enrols and its
`signature` good are the door's console's, as whether a vouch's
`fingerprints`, in whatever order they stand, key a request is
(REG-4.78, REG-4.84, REG-4.185). The two first examples, in canonical
form — 33 and 116 bytes:

```
{"type":"binding","prefix":"1.5"}
```

```
{"type":"endpoint","origins":["https://acme.example","https://acme.example.net","http://<acme's onion host>.onion"]}
```

The same two with a space after each colon and comma — the spelling a
specification prints them in — are what the parse REFUSES, as it refuses
a member twice, a member out of order, a `\/` escape and a trailing
newline: the admitted and refused bodies are ONE VECTOR SET in one
scheme — `crates/skep-registry/tests/vectors/records.json` for the
binding and the endpoint, `registration.json` beside it for the
registration's six — which every parser of the bodies runs in its own
gate; a parser is never derived from another parser.

**The door's policy document** (REG-4.131) is no record of these rows and
no deposit: the daemon reads no byte of it, and it carries no `sig`. Its
whole content is one object in the bodies' form, `type`
`"admission-policy"`, which a console, a sign-up page and a guest reader
read through `skep-registry`'s one parser, held to
`crates/skep-registry/tests/vectors/policy.json`: `admission`
(`"invitation-only"`, `"n-vouches"` or `"open"`); `vouches`, decimal
digits, present only with n-vouches; `approval`, the approval's hand —
`"officer"`, or `"auto"`, which its reader honors only where `admission`
is open, any other value opening no approval; `intake`, an array of
addresses; `intake_rate`, `intake_window`, `intake_per_device`,
`collection_interval`, `stale_request_interval` and
`transcription_interval`, each decimal digits; `contact`, a string;
`sponsors`, a string, at depth only; and `grounds`, an array of strings.

**The record grade for registry records** (signed ops; REG-1.86 (e)). A
registry record is signed and never hashed: above the claim its `sig`
member carries the hybrid signature blob in hex, as a credential record's
does, made by the writing hand's key over the entry frame under the
`record` grammar — `board` `H.1`'s pair, `account` the HOME's account (ω
over the home: the claimant's for a binding in the registrar's doc 1,
the node account's for an endpoint in its own, the writer's own for a
request, an answer or a vouch in its doc 1), `doc` the home, and the
`record` body's five rows: the link's type address, its target as stored
(the account bound, the request answered, or none), the `replaces` row
EMPTY (the member rides INSIDE the signed body where a kind carries one,
and no `replaces` link is written with them), the lineage row EMPTY, and
the SIG-LESS CANONICAL PROJECTION of the body. The record covers BOTH of
the deposit's positions: the atom's `insert`, declared under the row's
type, is exempt from the entry signature where it parses as a record of
that row, carries its `sig` and lands in a doc 1 — a record of the row
carrying none is refused at its `insert`, `record_sig_required` — and
its `make_link`, routed to THE REGISTRY SEQUENCE, is where the `sig` is
verified under THE SET THAT OPENS THE HOME'S ACCOUNT, at device grade (no
rule names an anchor grade for a registry record), and commits with its
marker slot EMPTY by route: the link's row on `/changes` carries neither
`key` nor `attest`, as a credential deposit's does, and the atom's row
carries `key`. The system account's doc 1 admits no registry record: a
registry-kind `insert` into it is refused `system_account_keyless` as a
credential-kind one is, and no atom can be read there for a link to
name. THE APPROVAL is a link alone and no record: a `make_link` typed
`…3.54.4`, from the genesis the approval wrote to the request answered,
takes the plain path at the entry grade, its row carrying `attest`.

**The registry sequence and its refusals.** A `make_link` whose type slot
names a member of the deposit class that is a registry row — the
binding, the endpoint, or a registration row that carries a deposit —
takes the registry sequence — chosen off the op's own type slot ahead of
any lock, after the credential route and before the plain one — under
the serialization lock and the credential lock's read arm, in this
order: above the claim only (`claim_first` on an unclaimed board) and
from a signed session (`signed_session_required`); the HOME PIN — the
home is a doc 1, else `not_doc_one`; THE FORM — an address-form
`make_link` carrying no `replaces` member, its `from` ONE atom in the
home's own space, its `to` EMPTY or ONE address and THE ROW'S: for a
binding a registered account on this board (a targetless binding being
the one spelling of "no account"), for an endpoint none, for a request of
either kind and for a vouch THE BOARD'S OWN BINDING-WRITING ACCOUNT, its
claimant, and no other, for an answer ONE address — the request's link's,
of which the board checks that it is one and no more, whether it names a
request being its reader's — else `registry_form`; THE RECORD VALUE — the
atom's bytes parsed by the row the slot names and under that row's cap,
else `malformed_record:<cause>` with the parser's cause joined
(`wrong_type`, `number`, `unknown_member`, `missing_member:board`,
`empty_origins`, `not_an_address:prefix`, `not_hex:fresh`,
`not_digits:clause`, `unknown_value:fault`, `not_strings:fingerprints`,
`not_a_number:node_principal`, `not_canonical`, `past_cap` and the
rest), the cause THE DAEMON's parser's own, so a client reads the
daemon's causes: two conforming parsers agree on what they ADMIT, the
cause another parser names for a refused body is its own, and the vector
set's causes are the daemon's (REG-1.86 (h)); A REQUEST'S SHAPE — the row
its link is typed is the row its signed `shape` names, by that row's
ordinal path, else `registry_form`, so a payload a transcribing hand
typed another row than the applicant signed is refused before any
approval (REG-4.104); NO `sig` → `attestation_required`; and THE TRIAL —
`attestation_invalid:<cause>` with the record grade's own causes
(`malformed`, `not_enrolled_at_position`, `signature`,
`board_unavailable`). Every refusal is the ordinary `rejected` shape
under ONE code of its own, `registry_refused`, with `detail` the token
and `disposition` the refusal's class — PERMANENT but for
`attestation_required` (REORDER) and `attestation_invalid`'s own classes
— so a client tells the registry's family from the credential's; the
tokens the two families share are spelled alike and never renamed:

| `detail` | disposition | when |
| --- | --- | --- |
| `claim_first` | permanent | the board is unclaimed |
| `signed_session_required` | permanent | a bare session |
| `not_doc_one` | permanent | the home is no doc 1 |
| `registry_form` | permanent | the shape, the `from`, the `to`, a `replaces` member on the link, or a request typed another row than its `shape` names |
| `malformed_record:<cause>` | permanent | the atom is no record of the slot's row under the canonical rule |
| `attestation_required` | reorder | the record carries no `sig` |
| `attestation_invalid:<cause>` | the cause's | the `sig` does not verify under the set that opens the home |

```json
{"code":"registry_refused","detail":"registry_form","disposition":"permanent","op":"make_link","resp":"rejected"}
```

A refused link commits nothing; the atom it would have named stays an
orphan no link names, which a reader renders undeterminable.

**The audit-view refusal** (REG-1.43, REG-1.44, REG-1.46). The write
path's `nullify_audit_view` class (§Credential refusals) holds the
registry's audit-view members and adds no code: the binding
`1.1.0.1.0.1.0.3.55`, the takedown record `1.1.0.1.0.1.0.3.57` and the
policy link `1.1.0.1.0.1.0.3.58`, each at its kind's address so every
subtype row under the last two is a member by prefix; `successor-of`
`1.1.0.1.0.1.0.3.59`; and THE REGISTRATION'S records read at their own
positions — a request of either kind, each of the three answers and the
approval link, each at ITS OWN address and never at a parent's or the
kind's: `…3.54.1.1`, `…3.54.1.2`, `…3.54.2.1`, `…3.54.2.2`, `…3.54.2.3`
and `…3.54.4`. A correction of one is a further answer, never a
retraction. The ENDPOINT is NOT a member: it is read on the active view
and its org's own `nullify` is EFFECTIVE — the deposit leaves the active
view and the one before it stands (REG-1.11). THE VOUCH is NOT a member
either: read on the active view, its voucher's own `nullify` lands and is
its withdrawal (REG-4.185).

**The seeding check** (REG-1.28 to REG-1.32). Ahead of every open — a
fresh data dir's genesis and a reopen alike — the daemon runs three arms
over the registry's rows and every other commons row the build holds
(the vocabulary's rows outside the registry's, the mail type, the
credential types, the engine's pins and the media cell kinds among
them): DISJOINTNESS at the subtree grain; COMPLETENESS against the kinds'
home, every kind and every subtype row the one list names having a row at
a prefix under the row it stands beneath — its kind's, or its parent
row's; and THE COUNT, each kind's row a bare ordinal of its own inside
the registry range and no two kinds on one ordinal, the kinds counted off
the list and against no written number. A refusal is a genesis that does
not complete — the daemon does not open, naming the arm — so a served
board never holds a registry row that collides with another row or a
subtype without a row.

**The body cap is a term of the format, per kind** (REG-1.86 (h)): 64
KiB, 65,536 bytes, for a registration REQUEST of either kind, and 16 KiB,
16,384 bytes, for every other body — the three answers, the vouch, the
binding and the endpoint — the `sig` member inside it, each figure a wire
constant frozen once a record is signed near it. A request carries one or
two whole enrolments, which is what its larger cap is for; a binding's
members are under a hundred bytes and an endpoint's a few hundred, and
the production row's `sig` is 6,746 bytes of hex on its own, so a signed
body of those is near seven kilobytes. A body past its row's cap is
refused before any parse, `malformed_record:past_cap`.

**The family's tokens are pinned** — confirmed as built: the two tokens'
spellings, `registry_form` and `malformed_record:<cause>`, and the
family's code `registry_refused`.

What this build does NOT carry, by name: the resolve from a root hint and
the prefix → binding index, which are a resolver's; the five other
body-bearing rows' schemas and their parse; the door's console, its
intake scribe and its sign-up page — the admitted homes, the freshness
set, the shape guard ahead of a request's bytes, the verification of a
request's own signature, the vouch's count and every approval; the
writing of a door's policy (its document, the door account's document 5,
is created by `create_well_known_document`, §Namespace, and holds nothing
until a policy is published into it); the takedown record and its lift
(the blocked-prefix list reads the version address a takedown record
would carry, and that record is not written here); the fork and the
realm. The checked set of the write-path check is UNCHANGED by it: the
eleven kinds, a registry deposit's two positions taking the record grade
in their place.

### Links (writes)

Ownership: every deposit into a home document's link subspace
requires the session principal to own that home — `make_link`/`emit`/
`nullify`/`assert_sup` their `home`, `edit_link` **both** `d_s` (the
successor's home) and `d_a` (the claim's home). `nullify` additionally
requires owning the **target** link itself (the account of the link's own
address): self-retraction only in v1. Whether a document's owner should be
able to retract foreign links that touch it (territorial moderation), or
retraction should be open with viewer-side filtering, is a genuine
governance question for the lattice — explicitly deferred, not decided by
omission. Failures are `not_owner` (permanent) with the failing home or
target in `site.addr`.

A version member is a home exactly as its document is: a link homed in
`1.0.1.0.1.2` sits in that member's own link subspace at
`1.0.1.0.1.2.0.2.n`, is found by its content at every version sharing it,
and satisfies a home slot naming the member alone or naming the document.

Readability (§The read predicate): a V-SPEC slot of `make_link`, or
of `edit_link`'s successor, that resolves a document the session
principal may not read is `withheld` naming it — address-form and I-span
slots are ungated (an I-span names positions as an address names one,
and nothing of their document is read at the write: THE READ CHECK,
under `make_link` below); and a link named by ADDRESS whose home the principal may not
read — `edit_link`'s `original`, `assert_sup`'s `old` and `new` — answers
exactly as an address no link occupies: `original_not_resident` and
`endpoint_not_resident` (reorder), never `withheld`, never `not_owner`.
Both consults run after the ownership check on the homes you write and
before the store reads anything. `nullify`'s `target` takes neither: its
ω-first order stands as above.

Credential deposits: a `make_link` whose `ty` names a credential
type address (§The claim ceremony and credentials) is a credential
DEPOSIT and runs the credential write sequence. Its `from` and `to`
must be the address form (`resolved_from` otherwise — a V-spec or an
I-span slot alike); a
credential-typed `emit` is always `emit_not_make_link`; a
credential-typed `edit_link` is always `resolved_from`; and a `nullify`
targeting a credential link is `nullify_not_retraction` — retraction
never edits the key table (§Credential refusals for all four, and for
the entitlement scope on the last).

The `nullify` class: the same write path recognizes two more
classes of target off its own type-recognition input — a GRANT-typed
link is refused `nullify_not_revocation` (a share is withdrawn by
revoking it, never by retracting its record), and a link of a class the
publication spec reads under the AUDIT view (the succession pair, the
consumption marker, the journal designation, the rail record, the
steward's classification link with a published home, the `replaces` link
a grant is deposited with, and the supersession claim whose `new` is
homed in a published document and whose `old` is its owner's own — a
credential naming the claim's owner as its subject, wherever it is
homed, any other link the claim's owner owns, or a version member of
the owner's own chain, the daughter a publication's `supersede` entry
named — a fact of a past act
that no act legitimately retracts; a claim whose `new` is private, or
whose `old` is another account's ordinary link or a credential naming
another account, stays retractable by its owner) is refused
`nullify_audit_view` — each to the record's owner alone, anyone else
answering plain `not_owner` (§Credential refusals, item 5). A `retract`
entry of a `publish` naming a link of any of the three classes is judged
by the same producer and refused `retract_refused` with the class as its
`detail` — audit_view, not_retraction, not_revocation — `site.index` the
entry (§The publish shot and head-float, the deposits), and so is an
entry of its `originals` rider, refused `original_refused` with the same
class token — the rider is admitted by the store on a claim of the
owner's alone, so the cell judges it as it judges the `nullify` of the
same link: a correspondence record homed in the draft, the audit-view
class, is never ended by it. And the
publish-class gate reads a `nullify` (PUB-6.43's row): a retraction
lands at its TARGET, so on a claimed board a bare session's `nullify`
whose record home OR target home is published is
`signed_session_required`, ahead of every class cell.

**`make_link`** — create an open link homed in `home`. Each of `from`,
`to`, `ty` takes **one of three forms** (no mixing within one slot):

* a **V-spec array** `[{"source": …, "span": …}, …]` — resolved against
  current arrangements; the recorded endset is the permanent I-spans;
* an **address form** `{"addrs": ["<address>", …]}` — the recorded endset
  is the NAMES verbatim, one unit subtree span per address, with **no
  resolution and no occupancy requirement**: matching is by address and the
  contents at the addresses are never examined, exactly as Literary
  Machines specifies for link types. Any T4-valid address may be named —
  a link, a document, or a *ghost* position that nothing will ever occupy;
* an **I-span form** `{"spans": [{"start": "<address>", "width": "<n>"},
  …]}` — `retrieve_i`'s I-span shape, each `width` positions from the
  content element address `start`; the recorded endset is THOSE SPANS
  verbatim, exactly what a V-spec slot over the same positions would have
  stored, with **no source, no resolution and no occupancy requirement**:
  it is the address form widened to an ispan, and like it is ungated (§The
  read predicate) and reads nothing of the document the spans name — not
  its registration, not its arrangement, not a byte — so a ghost position
  past a frontier, or of a document no one minted, is a valid name here
  too. The one shape every span must have is THE CONTENT CLAUSE: its
  `start` a CONTENT-subspace element position (`…·0·1·<ordinal>`) and its
  `width` at least 1, which keeps the form off every address a classifier
  reads — a subspace-3 type address, a credential type's or the
  `replaces` class's, has a unit span of the same two-tumbler shape, and
  a slot spelling one here would pass the credential and registry
  classifiers, which read the address form alone. A span whose `start` is
  any other level or subspace is `not_content_subspace`, `site.slot` the
  slot in declared order and `site.index` the span (§Rejection codes); a
  zero `width` does not parse (`malformed`, as a zero-width V-span does
  not); more than `MAX_SLOT_SPANS` spans is `slot_too_large`. Every verdict
  is arithmetic on the request's own bytes. The five reserved ghost
  tumblers are content positions and pass the clause; the two with a sole
  writer are refused by the fences below in this form as in the address
  form (`retraction_class`, `dc_violation`). The form is what an
  accepted link's re-made ends are written in at a publication (the
  link-sets design): the original's own I-spans, cut in I-space, never
  re-projected.

  THE READ CHECK (the link-sets ruling W6 (a)): writing a link that names
  I-spans you cannot read tells you NOTHING of them — no answer, refusal,
  timing or stored byte differs by what those positions hold or who may
  read them. The door consults no source for the form; the plain path's
  admission and the signed frame's slot row are composed from the
  request's spans alone; the store's one check is the content clause, by
  the span's bytes; the ack, `read_link` and `follow_link` answer the
  spans as given; and a read of the document you then make (`project`,
  `discoverable_from`, `retrieve_i`, `image`) is `withheld` naming it
  exactly as it would be with no link written. What the form does
  disclose is the writer's own: a public link naming a draft's I-span
  tells every reader of the home that the draft exists and where in its
  I-space the end lies — the disclosure the address form already makes
  (PUB-6.15). The daemon's `ispan_slot` suite holds every channel.

The declared slot order — here and in `edit_link`'s successor — is
`from`, `to`, `ty`: the same positional order links read back in
(slot 1 = FROM, 2 = TO, 3 = TYPE). A pin or diagnostic that speaks of a
link write's slots "in declared order" means this order.

The slots are glossed by ORDINAL and ROLE (the commons map's standing rule
THE ENDSETS, BY ROLE — F5; the one-sided link record's decision 5 (a)).
The keys `from`/`to`/`ty` and their order stay as every signed row seals
them; the gloss says what each slot holds: slot 1 (`from`) holds what a
link brings of its own — its text or atom, or the account or prefix that
speaks; slot 2 (`to`) holds what it is about. A link with one side
empties the slot it has no content for — a one-sided link leaves empty
the slot it has no content for: a MARK — formatting, a designation, a
lifted takedown, a policy link — has an empty `from` and its matter in
`to`; a SAYING with no subject — an endpoint, a targetless binding — has
an empty `to`. The claim `3.3` stands as built (`from` the claimant, `to`
empty), the rule's one named exception. A reader of marks tests the SHAPE
— one side and the type — and takes the matter from the side that holds
it; each registry section's `endsets` line says its type's shape in the
same words (§Registry).

The type slot must be nonempty **as given** (an empty `addrs` list or
`spans` list, like a V-spec set resolving to nothing, rejects
`empty_type_resolution`); `from`/`to` may be empty in any form.

The optional **`replaces`** member (PUB-5.15) names the record whose STATE
this link replaces — an address. Present, ONE transaction deposits the
link and then, at the next address of `home`'s link subspace, a second
link: typed `replaces` (`1.1.0.1.0.1.0.3.12`), `from` the first link's
address, `to` the address named; the ack is still the FIRST link's
address, the second `read_link`-reachable and born unseated. Absent — the
field not sent — is the EMPTY state, and the one link is deposited as
ever; an explicit `null` is unparseable. The member NAMES a state and is
never checked: at the grants class it is how a share that follows a
withdrawal names the revocation it follows, and the grant fold decides
what that honors (§The read predicate). The `replaces` type has this ONE
writer: a `make_link` whose own `ty` is it, an `emit` of it and an
`edit_link` successor typed it refuse `replaces_not_standalone`
(§Credential refusals).

On a CLAIMED board a link write
into a published home carries the optional top-level `attest` member
(signed ops; the object `insert` describes; §Credential refusals, the
entry frame's rows): the entry signature over the frame whose `doc` is
`home`, `op` `make_link` and `body` the type slot, the `from` slot and
the `to` slot, each a SLOT ROW — the slot AS THE STORE WILL HOLD IT, its
spans verbatim under `0x03`: an address-form slot's one unit span per
name, an I-span slot's spans as given, a V-spec slot's I-extents, which
the client resolves through
`image` over each source before signing, against the base the
transaction will take (a resolution the base has since moved is refused
`attestation_invalid:signature`: re-compose and re-sign); the EMPTY slot
`0x03 ‖ be64(0)` — and then the `replaces` row: ONE length-delimited
group, EMPTY (`be32(0)`) where the member is absent, else the named
address as an address-list row of one element, delimited. So the member
a signature covers is the one deposited, a member-less body is never the
three slots alone, and a later reader composes every row from the stored
link alone — `read_link` or `find_links`, which serve the resolved endset
verbatim — so the served `attest` tells a reader nothing about a private
source's V-positions. A credential-typed
`make_link` (the enroll, retire and claim kinds) takes the credential
path and carries no `attest` — the record's own `sig` covers it, and
above the claim the daemon verifies that `sig` at this very deposit
(§The claim ceremony and credentials) — and no `replaces` member
(`replaces_not_credential`, §Credential refusals).
→ `ack_addr` (the link's address). A `ty` that resolves into the
retraction class is `retraction_class` — retraction writes only through
`nullify`. The seat step's `not_link_address`, `not_home_link` and
`already_seated`, and M3's `gate`, are defences on the link the
transaction just minted, never a well-formed request's refusal
(§Rejection codes). The seat's one refusal a well-formed request can
meet is the list cap's: `home`'s link list is a list of ispans too, an ispan
ending wherever a link that is not seated — a `nullify`'s retraction, an
`assert_sup`'s claim, an `emit`'s tuple — was minted in `home` between
two seated ones, and a seat that would leave it longer than 262,144 ispans
(M5's `MAX_LIST_ISPANS`) is `too_many_ispans`, naming `home` (§Rejection
codes).

<!-- wire: request make_link -->
```json
{"from":[{"source":"1.0.1.0.1","span":{"start":"1.1","width":"0.5"}}],"home":"1.0.1.0.1","op":"make_link","to":[{"source":"1.0.1.0.64","span":{"start":"1.1","width":"0.6"}}],"ty":[{"source":"1.0.1.0.65","span":{"start":"1.1","width":"0.1"}}]}
```

Typing by pure name: the `ty` below names position `3.6.1` of document
`1.0.1.0.65`'s (never-occupied) subspace 3 — a ghost. Every link naming the
same address is typed identically, and because names nest by tumbler
prefix, one `find_links_ftt` filter over the name — or over the `…3.6`
prefix's subtree — finds every link so typed. The `to` here is a
link-to-link reference: an address-form endset may name a link like any
other address.

<!-- wire: request make_link -->
```json
{"from":[{"source":"1.0.1.0.1","span":{"start":"1.1","width":"0.5"}}],"home":"1.0.1.0.1","op":"make_link","to":{"addrs":["1.0.1.0.1.0.2.1"]},"ty":{"addrs":["1.0.1.0.65.0.3.6.1"]}}
```

THE I-SPAN FORM: the `from` names five content positions of `1.0.1.0.64`
by their I-addresses — the span `retrieve_i` would read — and is stored
as that one span, whatever `1.0.1.0.64` arranges, holds or is readable as;
the empty `to` is the form's empty slot; the type is a ghost name.

<!-- wire: request make_link -->
```json
{"from":{"spans":[{"start":"1.0.1.0.64.0.1.1","width":"5"}]},"home":"1.0.1.0.1","op":"make_link","to":{"spans":[]},"ty":{"addrs":["1.0.1.0.65.0.3.6.1"]}}
```

A RE-SHARE (§The read predicate): account `1.0.1` shares its draft
`1.0.1.0.64` with account `1.0.2` again after revoking an earlier share,
its `replaces` naming that revocation — the record at `1.0.1.0.1.0.2.9`
in its doc 1 — and so honored where the revocation is still that key's
latest record. Replayed after a later revocation, the same request is
honored for nothing.

<!-- wire: request make_link -->
```json
{"from":{"addrs":["1.0.1.0.64"]},"home":"1.0.1.0.1","op":"make_link","replaces":"1.0.1.0.1.0.2.9","to":{"addrs":["1.0.2"]},"ty":{"addrs":["1.1.0.1.0.1.0.3.90"]}}
```

**`emit`** — gated typed-relation emission: a managed tuple of type `ty`
(the type key as an endset, usually unit subtree spans of type addresses)
from `from` to the `to` addresses, homed in `home`. Idempotent within a
type class AT THE CALLER'S VISIBILITY CLASS (PUB-6.25, PUB-6.26):
re-emitting an existing tuple acks the EARLIEST incumbent the caller's
class can read — an incumbent homed in a document the caller may not
read is invisible to the gate, so the re-emit mints afresh, and
value-identical tuples may coexist across the visibility boundary.
→ `ack_addr`. A `ty` that resolves into the retraction class is
`retraction_class` — retraction writes only through `nullify`. The
example retires `1.0.1.0.64` under the shipped Retired
class at its reserved ghost tumbler `1.1.0.1.0.1.0.1.3`: Unary, so `to`
is empty. On a CLAIMED board an `emit` into a published home carries the
optional top-level `attest` member (signed ops): the entry signature over
the frame whose `doc` is `home`, `op` `emit` and `body` the `make_link`
body's four rows over the tuple THE STORE DEPOSITS — the type slot row
`ty`'s spans verbatim, the `from` slot row the one address's unit span,
the `to` slot row one unit span per address and EMPTY (`0x03 ‖ be64(0)`)
at a Unary class, the `replaces` row EMPTY (an `emit` carries no member)
— so a reader composes it from `read_link` alone. A re-emit that acks an
incumbent commits nothing, fills no slot and says so: its `ack_addr`
carries `"committed": false`, its `at` the position the call was judged
at (§The response envelope).

The five reserved type addresses are GHOST TUMBLERS — compiled format
constants at `1.1.0.1.0.1.0.1.x` for x = 1..5 (pred_def, pred_stable,
retired, supersedes, retraction): content positions 1–5 of doc 1 of
account 1 of the registry node `1.1`, T4-valid names at which nothing
exists and nothing is ever minted, so a reserved name can never equal an
allocated address. A type is a number: the daemon's semantics for the
five shipped classes are compiled in; every other type means what its
interpreting client says it means, and no document is semantically
authoritative for a type.

<!-- wire: request emit -->
```json
{"from":"1.0.1.0.64","home":"1.0.1.0.1","op":"emit","to":[],"ty":[{"start":"1.1.0.1.0.1.0.1.3","width":"0.0.0.0.0.0.0.0.1"}]}
```

**`nullify`** — the sole retraction path: retract `target` (a link) from
the active view, by a retraction homed in `home`. → `ack_addr` (the
retraction's address). Retraction lands at its target: on a claimed
board a bare session's `nullify` whose `home` or whose target's home is
published is `signed_session_required`, and a target that is
credential-typed, grant-typed, or of an audit-view class is refused to
its owner with the class's token — retraction is not how those records
end (§Links (writes) above; §Credential refusals, item 5). A signed
session's carries the optional top-level `attest` member (signed ops),
judged by the write-path check AHEAD of the class tokens: the entry
signature over the frame whose `doc` is `home`, `op` `nullify` and
`body` the `make_link` body's four rows over the retraction the store
deposits — the type slot row the retraction class's one unit span, its
reserved ghost tumbler `1.1.0.1.0.1.0.1.5`; the `from` slot row `home`'s
unit span; the `to` slot row `target`'s; the `replaces` row EMPTY. A
re-retraction that acks the incumbent commits nothing, fills no slot and
says so: its `ack_addr` carries `"committed": false`, its `at` the
position the call was judged at (§The response envelope).
On the change feed a retraction homed in a draft against a public link —
the straddle below — serves its `attest` to the classes that read its
home and withholds it from the rest (§The change feed).

<!-- wire: request nullify -->
```json
{"home":"1.0.1.0.1","op":"nullify","target":"1.0.1.0.1.0.2.1"}
```

**`assert_sup`** — record "`old` is superseded by `new`". → `ack_addr`
(the claim's address). `old` and `new` are resident LINKS (the resident
rule, above): a claim over two VERSION MEMBERS — a daughter superseded
by the member a publication mints — has one writer, `publish`'s
`supersede` entry, deposited in the shot's own commit (§The publish
shot and head-float, the deposits), and a member named here answers
`endpoint_not_resident` as any address no link occupies does. On a CLAIMED board, into a published home, it
carries the optional top-level `attest` member (signed ops): the entry
signature over the frame whose `doc` is `home`, `op` `assert_sup` and
`body` the `make_link` body's four rows over the claim the store deposits
— the type slot row the supersedes class's one unit span, its reserved
ghost tumbler `1.1.0.1.0.1.0.1.4`; the `from` slot row `old`'s unit span;
the `to` slot row `new`'s; the `replaces` row EMPTY. Idempotent AT THE
CALLER'S VISIBILITY CLASS, as `emit` is (PUB-6.25, PUB-6.26), over
`old` and `new` from ANY home: a re-assert acks the EARLIEST incumbent
claim the caller's class can read, commits nothing, fills no slot and
says so — its `ack_addr` carries `"committed": false`, its `at` the
position the call was judged at (§The response envelope) — and a claim
homed where the caller may not read is invisible to the gate, so the
call mints a claim of its own beside it.

<!-- wire: request assert_sup -->
```json
{"home":"1.0.1.0.1","new":"1.0.1.0.1.0.2.2","old":"1.0.1.0.1.0.2.1","op":"assert_sup"}
```

**`edit_link`** — one composite: create a successor of link `original`
(its `from` and `to` each a content V-spec array or the I-span form
`{"spans": [i-spans…]}` of `make_link` — the address form is refused on
them, `ill_formed_successor` naming the slot, and never parses there;
the type slot one of `{"addrs": [addresses…]}` — the identical encoding
of `make_link`'s address form — `{"resolve": [v-specs…]}` or
`{"spans": [i-spans…]}`), homed in `d_s`, plus the
supersession claim homed in `d_a`. → `ack_edit`. An I-span end takes the
content clause and the read check exactly as `make_link`'s does
(`not_content_subspace` by `site.slot` and `site.index`). On a CLAIMED board,
where either home is published, it carries the optional top-level
`attest` member (signed ops): the entry signature over the frame whose
`doc` is THE PAIR'S ROW — `d_s` then `d_a`, the op's own order, as an
address-list row of two (§Credential refusals, the entry frame's rows) —
`op` `edit_link` and `body` FIVE rows: the successor as a `make_link`
body — its type, `from` and `to` slot rows AS STORED, an I-span slot's
spans as given and the I-extents its
V-specs resolve to (resolved by the client through `image` before
signing) and its type as named or resolved, then the `replaces` row EMPTY
(a successor typed `replaces` is refused) — and THE FIFTH ROW, the
claim's `from` slot row: `original`'s one unit span. The claim's `to`
(the successor's address, minted inside the transaction) and its type
(the supersedes constant) are no rows. A reader composes the five rows
from `read_link` at the successor and at the claim, the two homes off
the two links' own addresses.

<!-- wire: request edit_link -->
```json
{"d_a":"1.0.1.0.1","d_s":"1.0.1.0.64","op":"edit_link","original":"1.0.1.0.1.0.2.1","successor":{"from":[{"source":"1.0.1.0.64","span":{"start":"1.1","width":"0.5"}}],"to":[{"source":"1.0.1.0.64","span":{"start":"1.6","width":"0.2"}}],"ty":{"addrs":["1.0.1.0.65.0.2.1"]}}}
```

### Links (raw reads)

**`read_link`** — the link value at each address of `links`, a list of
link addresses — a single link a list of one, up to 4,096 a request (the
wire's list cap) — verbatim, with the
link's age: the position of the commit that minted it, kept in the
board's state and answered at any age, and the daemon's testimony of when
that position committed — the `/changes` row's own `time` where the feed
holds the row, the hour record's where it does not — and with the link's
STATE, `retracted_at`: the position of its earliest retraction, `null`
while it stands (§The response
envelope, `link_value`). The state is the board's own, the tombstone a
`publish` judges a `retract` entry by: ask "is this link retracted
already" of this member, never of a `find_links_ftt` over the retraction
type, which a look-alike link answers for every link it is aimed at and
which misses a retraction that was itself retracted. Read at one position, each address answered in
the request's order as a read of it alone answers it: a link you may not
read, and an address no link holds, answer `link: null` in their places,
their age and their `retracted_at` `null` with it — a retracted link you
may not read is one absence with an address no link holds, and
PUB-6.47's bound stands: of a retraction homed where you may not read,
its position crosses on the entry of a link you may read, and its
address, its home and its bytes never do
(§The read predicate), and no entry fails the list. An address named twice
is answered twice, and an empty list answers an empty `links`. THE LIST'S
BUDGET IS WHAT A CLIENT READS: a list whose answer would weigh more than
8,454,144 bytes, head and body — the most this protocol's own client
reads of one answer — is refused whole, never truncated and with no
cursor (`too_many_items`, §Rejection codes), the entries weighed as they
are built and the list refused at the entry that would pass the budget,
each entry's `time` counted with it; so a list the daemon answers is one
a client reads whole. What a list weighs turns on its links' spans and
on how deep their addresses lie — of links of 4,096 spans apiece,
thirty-two fit at eight components, about thirty at ten, about ten at
forty and one at 256 — and is not known before it is read: a reader refused sends the list again as
its two halves, down to a list of one. Beside the budget stands a bound
on the work: a list
whose link values would carry more than `MAX_DELIVERY_ITEMS` = 131072
spans in all — every slot's spans of every link answered, an absent one
counting none — is refused the same way before any value is built. One
link alone can pass the budget, where its slots hold thousands of spans
at very deep addresses: read such a link a slot at a time with
`follow_link`. A list past the cap is refused at the parse as every over-long
wire list is, `malformed` under the op `unparseable`, its `detail` naming
`links`. The frame names `links` and nothing
else: a frame naming one `a` is refused as any unknown field is.
→ `link_value`.

<!-- wire: request read_link -->
```json
{"links":["1.0.1.0.1.0.2.1"],"op":"read_link"}
```

<!-- wire: request read_link -->
```json
{"links":["1.0.1.0.1.0.2.1","1.0.1.0.1.0.2.2"],"op":"read_link"}
```

**`follow_link`** — the coverage of slot `slot` of link `a` (1 = FROM,
2 = TO, 3 = TYPE). → `follow`.

<!-- wire: request follow_link -->
```json
{"a":"1.0.1.0.1.0.2.1","op":"follow_link","slot":2}
```

### Content & provenance reads

**`retrieve_v`** — deliver the content of the given (doc, span) specs, in
submitted order. → `delivery`. A delivery past `MAX_DELIVERY_ITEMS` =
131072 items is refused whole, never truncated (`too_many_items`,
§Rejection codes).

<!-- wire: request retrieve_v -->
```json
{"op":"retrieve_v","specs":[{"doc":"1.0.1.0.1","span":{"start":"1.1","width":"0.11"}}]}
```

**`retrieve_i`** — THE READ BY IDENTITY (AUTH-6.38–6.40): deliver the
values at the I-ADDRESSES the `spans` name, each `{start, width}` an ispan of
`width` content positions from the element address `start`, in span order.
`start` is a T4-valid ELEMENT address of a document's content subspace and
`width` a natural; a span whose `start` is any other level is
`not_content_subspace` and an empty `width` is `empty_width`, each by index
(§Rejection codes). → `i_delivery`, one item per stretch of the positions
— a run of single-byte values, a composite value, or a run where the
document minted none (positions never minted, or link positions), `null`
— each with its first address and its width. The read is gated by the SAME predicate the
arrangement reads take (§The read predicate): each span's document is
DERIVED from its `start` and consulted before the read, so a span into a
document you may not read is `withheld` naming that document, and nothing
of a value you may not read is delivered. A read of more than
`MAX_DELIVERY_ITEMS` = 131072 positions — the spans' widths, summed — is
refused whole (`too_many_items`), whatever its items would number.

<!-- wire: request retrieve_i -->
```json
{"op":"retrieve_i","spans":[{"start":"1.0.1.0.1.0.1.1","width":"5"}]}
```

**`content_frontier`** — the next unminted content ordinal under `doc` —
its mint count plus one, the home's content chain peeked and not advanced
(AUTH-6.38). `doc` is a document argument: unreadable is `withheld`,
unregistered is `doc_not_registered`. → `frontier`. Every value `doc` ever
minted — arranged, deleted, or never placed — lies below the frontier, so
the read says how many it minted and nothing of what they hold.

<!-- wire: request content_frontier -->
```json
{"doc":"1.0.1.0.1","op":"content_frontier"}
```

**`retrieve_doc_v_span`** — the single V-span covering `doc`'s
arrangement. → `span_set`.

<!-- wire: request retrieve_doc_v_span -->
```json
{"doc":"1.0.1.0.1","op":"retrieve_doc_v_span"}
```

**`retrieve_doc_v_span_set`** — `doc`'s exact per-subspace extents: one
span per occupied subspace (`[S,1]` with width = that subspace's position
count; content before links), empty for a registered-empty document.
→ `span_set`.

<!-- wire: request retrieve_doc_v_span_set -->
```json
{"doc":"1.0.1.0.1","op":"retrieve_doc_v_span_set"}
```

**`line_numbers`** — THE LINE READ: `doc`'s line numbers, and no text.
Three questions of one document's content, any of them alone: the line
each of `positions` lies on, the position each of `lines` starts at, and
the document's line count, which is always answered. `positions` is a
list of content V-positions, each in `insert`'s `at` form, and `lines` a
list of naturals; each is optional — absent, `null` and `[]` are one
request — and each is ONE WIRE LIST, held to the codec's wire-list cap,
`MAX_SLOT_SPANS` = 4096 entries, and refused past it at the parse as
every over-long list is, `malformed` under the op `unparseable`.
→ `line_numbers`, one item for each entry, in request order.

THE RULE. A LINE BREAK is a content position whose value is the single
byte `0x0A`: one byte of a per-byte run. Nothing else is one — not `\r`,
not U+2028, and never an atom, whatever its bytes: an atom is one
position, and holds no line break. Line 1 starts at position 1, and line
N one position past line break N − 1. Text after the last line break is a
line, and a document that ENDS in a line break has NO empty last line: its
line count is its line breaks, where any other non-empty document's is
its line breaks plus one. An empty document has no line, and the link
subspace has none.

A position is answered from 1 to ONE PAST THE END — the position an
insert at the end would land on, which is on the line after the last
where the document ends in a line break, on the last line where it does
not, and on line 1 of an empty document. Any other position is REFUSED,
never clipped: one outside the content subspace is `not_content_subspace`,
and one at ordinal 0 or further past the end is `range_not_present`, each
with `site.index` its place in `positions`, the first faulty one in
request order speaking (§Rejection codes). A line faults nothing: line 0,
and every line past the count, is answered `null` in its place.

`doc` is a document argument — unreadable is `withheld`, unregistered is
`doc_not_registered` — and a bare published address answers its trunk
head, as `retrieve_v` does (§The publish shot and head-float). THE NUMBERS
ARE MASKED AS A DELIVERY IS (§The read predicate): an ispan whose origin you
may not read counts NO line break — its width is already yours to see,
and numbering lines through it would say where each line break inside it
falls — so every number is the one you would count in the delivery
`retrieve_v` serves you, and each carries `masked`, `true` where such an
ispan lies at or before what it numbers: at or before the position asked,
at or before the position a line starts at, and anywhere in the document
for the count. A position inside such an ispan is on the line the ispan starts
on. A line number is therefore YOUR VIEW and never a name: hand another
reader a position with its `as_of`, or a permanent address.

The read moves no text and walks the document's ispans ONCE, whatever its
two lists hold; a document of more content ispans than the walk budget is
refused whole (`too_many_items`, §Rejection codes). Served on `/op-at` as
every read is, numbering the document as it stood (§Reading history).

<!-- wire: request line_numbers -->
```json
{"doc":"1.0.1.0.1","lines":["2","9"],"op":"line_numbers","positions":[{"ordinal":"3","subspace":"1"}]}
```

**`show_origin`** — the origin documents of the positions in `span` of
`doc`. → `addrs`.

<!-- wire: request show_origin -->
```json
{"doc":"1.0.1.0.1","op":"show_origin","span":{"start":"1.1","width":"0.5"}}
```

**`show_deletions`** — the deletions between two versions, both
directions. → `deletions`.

<!-- wire: request show_deletions -->
```json
{"d_a":"1.0.1.0.1","d_b":"1.0.1.0.64","op":"show_deletions"}
```

**`compare`** — the shared-content correspondence between two region sets.
→ `compare`; or, where an operand resolves more than
`MAX_COMPARE_OPERAND_BLOCKS` = 4096 ispans, `compare_page`: one page of
each operand joined, and `next`, where the rest begins. NEVER REFUSED
FOR THE ISPANS ITS OPERANDS RESOLVE: two operands of R₁ and R₂ ispans
are read whole in ⌈R₁ ÷ 4096⌉ × ⌈R₂ ÷ 4096⌉ frames, each answered.

<!-- wire: request compare -->
```json
{"op":"compare","rho1":[{"doc":"1.0.1.0.1","spans":[{"start":"1.1","width":"0.5"}]}],"rho2":[{"doc":"1.0.1.0.64","spans":[{"start":"1.1","width":"0.5"}]}]}
```

A region may carry `own: true`: it reads the arrangement of the
document it names, never that document's head (§The publish shot and
head-float). For a published document with versions that is the
arrangement it held before version 1; on every other document it reads
as the region without the member reads. The member rides each region on
its own, so one operand can read a base as named beside regions that
float; absent, `null` and `false` alike leave it unset, and the canonical
form carries it only where set. A pair's foot names the region's document
either way, so a client asking for one document both ways puts the two
regions in different operands, where the slot tells them apart, or in
different requests. Every region's document is checked by the read
predicate whichever arrangement it reads. Here the first document's own
arrangement is compared with a draft's:

<!-- wire: request compare -->
```json
{"op":"compare","rho1":[{"doc":"1.0.1.0.1","own":true,"spans":[{"start":"1.1","width":"0.3"}]}],"rho2":[{"doc":"1.0.1.0.64","spans":[{"start":"1.1","width":"0.3"}]}]}
```

THE PAGES. Each operand is read in its own order — its regions as sent,
each region's spans in order, each span's ispans in V-order — 4096
ispans a page, EVERY ISPAN WHOLE. One frame joins one page of `rho1`
against one page of `rho2`, and the frames walk the grid of them: every
page of `rho2` against a page of `rho1`, then `rho2` from its start
against the next page of `rho1`. An operand within one page is read
whole at every frame, and two operands within one are the one frame,
answered `compare`. THE CONTINUATION is the SAME FRAME — both operands
as first sent, the reader cutting nothing — with the page's `next` sent
back whole as `cur` (§Value encodings, **Go-ons**): one go-on an
operand, its `at` the place in the operand its next page begins at. It
answers the next page: `compare_page` again, or `compare`, the last.

<!-- wire: request compare -->
```json
{"cur":{"rho1":{"arranged_at":7,"at":"1","surface":"1.0.1.0.1"},"rho2":{"arranged_at":8,"at":"4097","surface":"1.0.1.0.64"}},"op":"compare","rho1":[{"doc":"1.0.1.0.1","spans":[{"start":"1.1","width":"0.5000"}]}],"rho2":[{"doc":"1.0.1.0.64","spans":[{"start":"1.1","width":"0.5000"}]}]}
```

THE PAGES ARE THE REPORT. No pair is answered on two pages, a frame
being one cell of the grid, and each page's pairs stand in the report's
own order (§The response envelope, **`compare`**), which orders pairs
by their five members. So a reader that wants the report takes every
page's pairs together and sorts them by that order: the listing is the
one a single answer of the same operands would carry, whatever pages it
was read in.

A PAGE SET IS ONE STATE. Each region is read from the arrangement its
readers see, or the one it names under `own`, settled at each frame, and
a continuation is answered only while EVERY arrangement its operands
read stands as the first page read it: each go-on carries the latest
`arranged_at` among its operand's arrangements, and a draft written
since, a deposit on a member an operand reads, or a version landed that
a region's readers now float to moves it. The continuation is then
refused `page_moved` — `site.addr` the document named by the first
region found changed, `permanent` — with NOTHING answered, and the
reader begins again from its first frame; one that keeps meeting it
reads at one position (§Reading history), where no state moves. That is
stricter than `image`, which answers a published document's
continuation across a landing: a compare reads many arrangements under
one go-on an operand, so it holds them all still. A `cur` whose go-on
names no place in its operand — `at` zero, or past the positions its
spans name — or whose `surface` is not the arrangement read at that
place, is `bad_region`.

TWO REFUSALS FOR SIZE REMAIN (§Rejection codes). `too_many_blocks`: an
operand that NAMES more than 4096 spans, refused before a span is
walked. `too_many_pairs`: a frame whose two pages report more than
`MAX_COMPARE_PAIRS` = 65536 pairs — the first frame's or a later one's,
the read ending there. A fan-out is the content's own repetition — one
passage each operand holds many times over — and no page of ispans
divides it; the reader asks narrower operands.

**`find_docs_containing`** — the documents whose arrangements contain the
given regions' content. Its regions read the address named and carry no
`own`: the member is refused as an unknown field. → `addrs`.

<!-- wire: request find_docs_containing -->
```json
{"op":"find_docs_containing","regions":[{"doc":"1.0.1.0.1","spans":[{"start":"1.1","width":"0.5"}]}]}
```

### Link discovery reads

`region` arguments are arrays of depth-2 content V-spans in `d`.

**`image`** — the V→I image of the region (which permanent addresses sit
at those positions). → `ispans`; or, where the region resolves more than
`MAX_IMAGE_ISPANS` = 4096 ispans, `image_page`: the first 4096, each whole,
and `next`, where the rest begins. NEVER REFUSED FOR THE ISPANS IT
RESOLVES: a document in R ispans is read whole in ⌈R ÷ 4096⌉ frames, each
answered.

<!-- wire: request image -->
```json
{"d":"1.0.1.0.1","op":"image","region":[{"start":"1.1","width":"0.5"}]}
```

THE CONTINUATION is the same frame with the rest of the region and the
page's `next` sent back whole as `cur` (§Value encodings, **Go-ons**):
`region`'s first span begins at `cur.at` — the rest of the span the page
stopped in — and any spans after that one follow, as they stood. It
answers the next page: `image_page` again, or `ispans`, the last.

<!-- wire: request image -->
```json
{"cur":{"arranged_at":7,"at":"4097","surface":"1.0.1.0.1"},"d":"1.0.1.0.1","op":"image","region":[{"start":"1.4097","width":"0.904"}]}
```

A PAGE SET IS ONE STATE, whoever reads it. The continuation is read from
`cur.surface`, not from wherever `d`'s readers float by then: for a bare
published `d` the pages after the first come from the version the first
floated to, whatever has been published since, a version's content
never moving under a reader (a deposit lands past its end); a
continuation of a version named itself, and one under `own`, are
answered across a landing likewise. Where `cur.surface` is a draft or a
private document, it is answered only while that document's
`arranged_at` is still `cur.arranged_at`; written since, the
continuation is refused `page_moved` — `site.addr` the document,
`permanent`: the same continuation is never answered — with NOTHING
answered, and the reader begins again from its first page:

<!-- wire: response rejected_page_moved -->
```json
{"code":"page_moved","disposition":"permanent","op":"image","resp":"rejected","site":{"addr":"1.0.1.0.64"}}
```

A reader that
keeps meeting it reads at one position instead (§Reading history), where
a state does not move. `cur.surface` is `d` itself or, for a read that
floats, a version of the bare published `d`'s own chain — the only
arrangements a first page of this read is answered from; any other, and
a `region` that does not begin at `cur.at`, is `bad_region`. `d` is the
one document consulted (§The read predicate): a version reads as its
document does.

A region of several spans is paged in region order: the page ends where
the budget does, `next.at` an ordinal of the span the first ispan not
answered belongs to — that span's own start where the page ended with
the span before it — and the continuation's region is the rest of that
span and the spans after it. Which span that is, a reader finds as it
tells any several-span answer's ispans apart, by their widths; one that
cannot — spans that overlap, or one reaching past the document's end —
asks one span a frame.

With `own: true` the region resolves through `d`'s own arrangement,
never its head (§The publish shot and head-float): for a published
document with versions, the arrangement it held before version 1, which
`doc_metadata`'s `own_count` counts; on every other document the answer
is the one without the member. The refusals, their order and the
pages are the same, over the arrangement read, and `d` is
checked by the read predicate as it is without the member. Absent,
`null` and `false` alike leave it unset, and the canonical form carries
it only where set:

<!-- wire: request image -->
```json
{"d":"1.0.1.0.1","op":"image","own":true,"region":[{"start":"1.1","width":"0.3"}]}
```

**`find_links_v`** — the active links whose endsets touch the region.
→ `addrs`.

<!-- wire: request find_links_v -->
```json
{"d":"1.0.1.0.1","op":"find_links_v","region":[{"start":"1.1","width":"0.5"}]}
```

**`find_links_ftt`** — four-set descriptor query. → `addrs`. THE ANSWER
IS BOUNDED: a query whose answer would hold more than 65,536 links is
refused whole (`too_many_items`, §Rejection codes), never cut short — the
links counted before the answer is built, so a refused query costs the
daemon a count and no answer, and the links of homes you may not read
are never counted, the refusal telling nothing of them. Page such a set
with `window_ftt`, below: its pages are the same links in the same
order, 4,096 a page at most, and its `"values": true` form answers the
links themselves.

<!-- wire: request find_links_ftt -->
```json
{"op":"find_links_ftt","q":{"from":[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}],"home":"any","to":"any","ty":"empty"}}
```

**The class-scan bound** (PUB-8.36, PUB-8.37; the home-index record's D3
and D4). THE COST AS BUILT: the link store's
coverage index is grouped by HOME and carries a directory of the homes a
query could meet, so every link read — `find_links_ftt`, `count_ftt` and
`window_ftt` in every shape, the region family, `retrieve_endsets` and
`delete_orphans` — is served home by home. The homes some link of which
could meet the query are named without visiting a link: off the
directory for a `from` or `to` constraint and a region's spans, off the
typed slices for `ty`, off the store's own key order for a `home` slot
and for the all-`"any"` query; the read predicate is asked of each ONCE,
ahead of its links; and an admitted home's links alone are read — stabbed
within the home for a link slot or a region, a `home` slot beside a link
slot included, and read as one key range for a `home` slot alone. Where
two link slots are constrained, the one naming fewer homes drives, found
by a bounded walk of the directory. So a read's cost is its candidate homes
and the readable homes' links, and an unreadable home's links are never
read, whatever the board or the class holds: a `home` slot naming a
document or a version member reads that home's links alone — its hits on
a link slot constrained beside, never its whole chain — one whose span
holds more than one document's homes still walks every home between the
span's start and its reach, one test apiece — an account's or the node's
span every home under it, and so a span that starts at a document, at a
member or at a position inside one and reaches across the document's
siblings — and a `ty`-only or all-`"any"` four-set still walks every home of the
class or the board, one test apiece. A window pays for the links it
returns and the homes it passes, its cursor naming the home it resumes
in. The residual an answer's timing carries is the count of homes the
reader may not read that hold a filing in the query's blocks — the
directory groups a content axis by blocks of sixty-four positions — at
one directory step and one predicate test each: draft existence under
the queried span and nothing finer (PUB-7.18).

The bound counts the SHAPE of a request alone, by two pools. THE CLASS
POOL bounds the CLASS SCANS — a `find_links_ftt`, `count_ftt` or
`window_ftt` whose four-set still walks every home of a class or of the
board: `ty` constrained and `home`, `from` and `to` all `"any"` (the
design's directory shape, `{ty: T_grant, home/from/to: any}`, PUB-6.54,
and its siblings, PUB-6.55, PUB-6.56; a `ty` of `"empty"` is the same
shape, answered off its own slots); the all-`"any"` four-set, the whole
store, that shape's superset; and a four-set whose `home` slot holds a
span that DOES NOT LIE INSIDE ONE DOCUMENT, which walks every home
between the span's start and its reach whatever its other slots hold,
since the `home` slot drives wherever it is constrained. A `home` span is
judged by its START AND ITS REACH, never by its start alone: it lies
inside one document where its start is at or under a document — the
document, a version member of it, or any position beneath either — and
its reach is no further than the end of that document's subtree, its
members included. So a span at an ACCOUNT or the NODE is a class scan,
its start under no document; so is one that starts at a document, at a
member or at a link or content position and reaches across the
document's siblings; and so is one whose start is no address at all. A
class scan is a SHAPE, not a type list: any class queried that way is
one, and the cursor and `n` of a `window_ftt` narrow the page, never the
population. `/op` admits at most
**`MAX_CONCURRENT_CLASS_SCANS` = 2** class scans at once, across
`find_links_ftt`, `count_ftt` and `window_ftt` alike, across every type
class, and across every session and the guest — one pool for the board,
no per-principal quota. THE PER-DOCUMENT POOL bounds the REGION READS —
`find_links_v`, `count_v`, `window_v`, `count_v_by_home`,
`find_links_v_history`, `retrieve_endsets` and `delete_orphans`, each of
whose frames names the
document `d` whose spans it walks, and each of which costs the homes
touching that page and their readable links: a flooded PUBLIC page costs
its population, which satisfies the request, so the read is sized by its
page (the count by home's budget bounds its share of that population, the
retracted-links read's window bounds its share of the audit population;
each one's directory walk is still the page's). It is keyed by
`d`: at most **`MAX_REGION_READS_PER_DOCUMENT` = 2** region reads of one
document at once, inside a ceiling of
**`MAX_CONCURRENT_REGION_READS` = 6** region reads across every document,
so one page's readers contend among themselves — the readers of a flooded
page never refuse a read of any other page, which has its own two — and
the pools cannot multiply past the workers, the ceiling and the waiting
slots below being the terms the worker minimum counts. Every other link
read takes NO permit: a four-set constraining a `from` or a `to`, with or
without `ty` — the narrowest-slot pins bound it, the constraint naming
fewer homes driving — or a `home` whose every span lies inside one
document — a document's unit span, which reads its chain and its
members', a member's, which reads one chain, a span beneath a document,
which names no home; `in_claims` and `out_claims`, answered off the
index at the key's own span; `edition_claims`; and `image`, `project`,
`discoverable_from`, `read_link` and `follow_link`, which walk no link
store.

A read that finds no permit in the pool it draws on is refused with

```json
{"detail":"all class-scan permits are in use; retry shortly","error":"scan_busy","op":"find_links_ftt"}
```

at `503` — a retry-class refusal, its `op` naming the refused frame, its
`detail` one fixed sentence naming the bound that refused: `all
class-scan permits are in use; retry shortly` for the class pool, as
above; `all region-read permits of this document are in use; retry
shortly` for a document holding its width; and `all region-read permits
across every document are in use; retry shortly` for the ceiling. A class
scan that finds every class-scan permit in use is refused AT ONCE, and so
is a region read whose document has room but whose board holds its six.
A region read whose document holds its two region reads WAITS first,
holding its worker: **`REGION_READ_WAIT` = 2 ms** at most, in one of
**`MAX_REGION_READ_WAITERS` = 2** waiting slots across the board,
admitted the moment one of its document's permits returns, and refused
where its document still holds its width when the wait ends, or where it
finds every waiting slot taken. The wait is a bound and never a queue: no
order is kept among the waiting reads, a flooded page — whose permits come
free only as its long answers end — refuses its reader after the wait as
before it, and past the wait the client is the one that waits. A refused
read costs the parse and, at its document's width, at most the wait; an
admitted read holds its permit for the WHOLE answer and returns it on
every exit, an answer the read predicate filtered to empty or a rejection
included. This is a CONCURRENCY bound and NOT a rate statement (PUB-8.37):
a refused read may be reissued at once, and an admitted read's answer is
byte-for-byte what the same frame answers unbounded — the bound admits or
refuses a request and never alters an answer, and the stores are not told
a query is bounded. The
pool is DISJOINT from the reconstruction pool (§Reading history, whose
width `MAX_CONCURRENT_RECONSTRUCTIONS` states beside `history_busy`), and
the two pools here are disjoint from each other: a scan spends no
reconstruction permit, a reconstruction spends no scan permit, and a
region read spends no class permit, so history panes and mirror
bootstraps are never starved by directory scans, nor the reverse, nor a
directory by a flooded page. `/op-at` takes no permit of either pool: a
historical read is bounded by the reconstruction permit its whole answer
already holds. The five figures — the three counts, the wait and the
waiting slots — are daemon constants this document names; raising one is
a configuration question, not a change to this contract.

**The name of a type** (the link-type registry, §Registry). Every type
the build knows has one `defines` link in the registry document
`1.1.0.1.0.1`, typed `1.1.0.1.0.1.0.3.50` — `defines`, the meta-type, the
first type seeded and the type of its own definition — FROM the type's
section in that document's latest member TO the type's address. A client
resolves a type `T` by one `find_links_ftt` constrained in THREE slots —
the registry document's unit span in `home`, the type's unit span in `to`
and the meta-type's in `ty`, `from` `"any"` — served from the registry
document's own links and no class scan, a document's unit span lying
inside one document, then reads the
answered link's `from` span: `project` the link's slot 1 into
`1.1.0.1.0.1` and `retrieve_v` the span there, or `read_link` and
`retrieve_i` the I-span as stored; the first line of the text is the name
(§A first board shows the exchange). A unit span is the address as `start`
and a width of as many components, zeros then `1`; a type's span covers
its subtypes' (L10: hierarchy is prefix), so the answer for a type with
subtypes carries their links too, and the client keeps the link whose
stored `to` is `T`'s own span AND whose home is the registry document —
the home of every `defines` link the daemon writes, which the lookup's
`home` slot holds every answered link to. THE HOME IS NAMED BECAUSE
`defines` HAS NO SOLE WRITER: any account may deposit a link of the
meta-type aimed at a type, homed in a document of its own, and a lookup
with `home` `"any"` answers that look-alike beside the registry's link,
its `to` the same span; the registry document's links are the system's
own, and no other account's link is homed there. Both reads answer a
guest. The lookup for `3.13`:

<!-- wire: request find_links_ftt -->
```json
{"op":"find_links_ftt","q":{"from":"any","home":[{"start":"1.1.0.1.0.1","width":"0.0.0.0.0.1"}],"to":[{"start":"1.1.0.1.0.1.0.3.13","width":"0.0.0.0.0.0.0.0.1"}],"ty":[{"start":"1.1.0.1.0.1.0.3.50","width":"0.0.0.0.0.0.0.0.1"}]}}
```

Routed, not yet in the protocol: a POSITION FENCE on this query —
answer only records committed past a caller-supplied position, so a
polling consumer fetches only what is new to it — is reserved as a
later delta. Its composition note is pinned with it: a fenced
read must be composed with a client-held honored set, held whole from
unfenced reads, since a record LEAVING that set appears in no fenced
answer — without the held set the departure face is underivable. No
fence field exists today (an unknown field is a parse failure, as
everywhere).

**`count_v`** / **`count_ftt`** — the census forms of the two queries.
→ `count`. `count_ftt` takes the class-scan bound above exactly as
`find_links_ftt` does: a `ty`-only (or all-`"any"`) four-set is a class
scan. `count_v` draws on the per-document pool as `find_links_v` does.

<!-- wire: request count_v -->
```json
{"d":"1.0.1.0.1","op":"count_v","region":[{"start":"1.1","width":"0.5"}]}
```

<!-- wire: request count_ftt -->
```json
{"op":"count_ftt","q":{"from":"any","home":"any","to":"any","ty":"any"}}
```

**`window_v`** / **`window_ftt`** — the windowed forms: up to `n`
addresses past cursor `cur`. → `page`. `window_ftt` takes the class-scan
bound above too — the cursor narrows the page, never the population, so
a `ty`-only (or all-`"any"`) four-set is a class scan whatever `cur` and
`n` say; `window_v` draws on the per-document pool as `find_links_v`
does. WHAT A PAGE COSTS the daemon is the homes it passes and its own
links: each home it reads is read from the cursor on and no further than
the page holds, never whole — `window_ftt`'s homes, `window_v`'s and
`find_links_v_history`'s alike — so a listing of one home by pages asks
of the daemon in all what one find of that home does, whatever the home
holds; where a link slot is constrained beside the home a `window_ftt`
page still looks at every hit of the home on that slot, and keeps its
own. THE REGION IS STILL BOUNDED: `window_v` resolves its region as
`find_links_v` does and is refused as it is where the region resolves
past 4,096 ispans (`too_much_coverage`, §Rejection codes) — paging
divides the answer, never the region, so a reader of a wide region asks
it in parts.

THE MEMBER `values`. `"values": true` on either frame asks for the links
themselves and answers `link_value_page`, a row a link, in place of
`page` (§The response envelope, `link_value_page`, which states what a
page of rows promises): the same links in the same order as the plain
frame answers, under the same reader, each row what `read_link` of its
address answers at the page's position. The member changes what is
answered and nothing of what is asked: the four-set or the region, the
cursor and `n` mean what they mean without it, the frame draws on the
pool its own shape names — a `ty`-only four-set is a class scan with it
as without — and a pass of pages is read one state at a time, as the
plain window's is: read it on `/op-at` for one position throughout. A
page holds at most 4,096 rows whatever `n` says, and ends before the row
that would take its answer past what a client reads. Absent, `null` and
`false` alike leave the member unset, the answer then `page` exactly as
before, and the canonical form carries it only where set.

<!-- wire: request window_v -->
```json
{"cur":null,"d":"1.0.1.0.1","n":16,"op":"window_v","region":[{"start":"1.1","width":"0.5"}]}
```

<!-- wire: request window_ftt -->
```json
{"cur":"1.0.1.0.1.0.2.1","n":16,"op":"window_ftt","q":{"from":"any","home":"any","to":"any","ty":"any"}}
```

Asked `"values": true`, the same two frames answer the links themselves,
a row a link (→ `link_value_page`):

<!-- wire: request window_v -->
```json
{"cur":null,"d":"1.0.1.0.1","n":16,"op":"window_v","region":[{"start":"1.1","width":"0.5"}],"values":true}
```

<!-- wire: request window_ftt -->
```json
{"cur":null,"n":4096,"op":"window_ftt","q":{"from":"any","home":[{"start":"1.0.1.0.1","width":"0.0.0.0.1"}],"to":"any","ty":"any"},"values":true}
```

**`count_v_by_home`** — THE COUNT BY HOME THAT LIFTS NO LINK: per readable
home holding an active link that touches the region, in ascending address
order, how many DISTINCT links it has there — a link touching at two slots
counted once — counted without lifting one; the homes `except` names are
passed unasked, unstabbed and uncounted, the sets a page already reads by
home; and the walk stops at the home whose count brings the rows' sum to
the budget `n`, counting that home whole. → `homes`: one row `{home, n}`
per home counted, and `exhausted` — `true` where the walk ended under `n`,
so the rows are every readable home not excepted and their sum is the
exact count of the links in sets not applied; `false` where the sum
reached `n`, so more may follow (a corner draws "+⟨sum⟩⁺"). `n` is the
request's, as `window_v`'s is, `0` read as `1`; `except` is one wire list
of home addresses, absent or `null` read as none, held to the codec's
wire-list cap — as many entries as a slot may hold spans, the
`MAX_SLOT_SPANS` that `slot_too_large` names (§Rejection codes) — and
refused past it at the parse as every over-long list is, `malformed`
under the op `unparseable`, the cap named in `detail`. `d` is a document argument (unreadable → `withheld`); a home in
`except` is never consulted and never answers anything. It draws on the
per-document pool as `find_links_v` does, and COSTS the homes ahead of its
budget: the directory's steps and a test per candidate home, and for each
admitted, unexcepted home its stab and sort — bounded by `n` hits plus one
home's share, never by a flooded page's whole population, which `count_v`
pays in full. With no budget to spare and nothing excepted, the rows' sum
is `count_v`'s answer to the same reader.

<!-- wire: request count_v_by_home -->
```json
{"d":"1.0.1.0.1","except":["1.0.1.0.64"],"n":64,"op":"count_v_by_home","region":[{"start":"1.1","width":"0.5"}]}
```

**`find_links_v_history`** — THE RETRACTED-LINKS READ: every link ever
made whose endsets touch the region, active or RETRACTED — THE AUDIT VIEW,
where every other region read answers the active one — windowed over homes
as `window_v` is, up to `n` rows strictly past the cursor `cur` in
ascending address order, `n` the request's and `0` read as `1`, the cursor
a link address and every address a legal cursor. → `links`: one row
`{a, at, retracted_at}` per link — `at` the position of the commit that
minted it, `retracted_at` the position of its earliest retraction, `null`
where it is active — with `next` and `exhausted` as a `page`'s. Its input
is the "as published" switch's: a reader at version k asks it once over
the version's whole extent and keeps, by position alone, the links made
before the version's tenure ended and not retracted before it — a link
retracted AFTER the tenure shows, one retracted before it is off — so the
switch's retracted half is one live read of the present board at any age,
and `/op-at` stays the forensic replay (§Reading history). THE EARLIEST
RETRACTION DECIDES: a link may be retracted more than once — a second
home's `nullify` of one target mints a distinct retraction record, and a
publication's `retract` entry another — and `retracted_at` is the LEAST
position among every record that retracted it, whatever home each sits
in, since "not retracted before that point" is a fact of the world and
not of a home. Positions only, no time: how old a link or its retraction
is stays `read_link`'s `time` at the act. `null` where a position predates
the position map — a link, or every retraction of a link, a build before
the map minted — as `read_link`'s `at` is `null` for such a link; a row
so served cannot be told from an active one. THE MASK is at each LINK's
home (§The read predicate): a link homed where you may not read is
neither a row nor paid for, retracted or not; a retraction homed where you
may not read — a draft-homed `nullify` of a public link, which the write
admits — still shows ON THE LINK'S ROW as its position, class-invariant as
every position is and as the change feed's straddle already shows it
(§The change feed), and this read serves NO retraction's address at all:
PUB-6.47's bound restated — what crosses of such a retraction is its
commit position and never its home, its record or a byte of it, the
record itself findable by `read_link` only where you may read its home.
`d` is a document argument (unreadable → `withheld`). It draws on the
per-document pool as `find_links_v` does, and COSTS the region family's
walk over the audit slice: the directory's steps and a test per candidate
home, and per admitted home its stab under the audit view — the home's
links ever made on the region, A POPULATION THAT ONLY GROWS, since a
retraction removes nothing from it — the window no further than the home
that fills its `n`, plus two position lookups per row, the link's and its
retractions'; so a window is bounded by `n` rows and the homes it passes,
never by the audit population, and a pass over a crowded passage costs
every link ever made on it. The active rows of its answer — those with no
`retracted_at` — are `find_links_v`'s answer to the same reader.

<!-- wire: request find_links_v_history -->
```json
{"cur":null,"d":"1.0.1.0.1","n":16,"op":"find_links_v_history","region":[{"start":"1.1","width":"0.5"}]}
```

**`retrieve_endsets`** — the endset fragments of active links falling in
the region, per slot. → `endsets`. It draws on the per-document pool as
`find_links_v` does.

<!-- wire: request retrieve_endsets -->
```json
{"d":"1.0.1.0.1","op":"retrieve_endsets","region":[{"start":"1.1","width":"0.5"}]}
```

**`project`** — the I→V projection of link `a`'s slot `slot` into document
`d` (where that endset content sits in `d` now), over the content
positions `region` names. → `span_set`; or, where the region resolves
more ispans than one page joins against the slot, `project_page`: the
footprint among the page's ispans, and `next`, where the rest begins.
NEVER REFUSED FOR THE ISPANS ITS REGION RESOLVES. `region` is REQUIRED:
content V-spans of `d`, as `image`'s, and a region from the first
position reaching past the last asks the whole content, a span being
clipped to what `d` arranges.

<!-- wire: request project -->
```json
{"a":"1.0.1.0.1.0.2.1","d":"1.0.1.0.64","op":"project","region":[{"start":"1.1","width":"0.5"}],"slot":2}
```

A PAGE is the ispans whose join with the slot stays inside the answer
budget: at most `MAX_IMAGE_ISPANS` = 4096 of them, and at most
⌊`MAX_ANSWER_SPANS` ÷ S⌋ where the slot holds S spans — 65536 ÷ S, so
4096 ispans a page up to a slot of sixteen spans and 16 at a slot of
4096 — EVERY ISPAN WHOLE. THE CONTINUATION is `image`'s (above): the
same frame with the rest of the region, its first span beginning at
`cur.at`, and the page's `next` sent back whole as `cur`. It answers
the next page: `project_page` again, or `span_set`, the last. The
pages' sets together are the slot's footprint in the region; where it
runs across a page's end the two pages hold two spans that abut, which
a reader joins.

<!-- wire: request project -->
```json
{"a":"1.0.1.0.1.0.2.1","cur":{"arranged_at":7,"at":"4097","surface":"1.0.1.0.64"},"d":"1.0.1.0.64","op":"project","region":[{"start":"1.4097","width":"0.904"}],"slot":2}
```

A PAGE SET IS ONE STATE, held as an image's is: the continuation is read
from `cur.surface`, answered across a landing where that is a published
document's member, and where it is a draft or a private document only
while its `arranged_at` is still `cur.arranged_at` — written since, the
continuation is refused `page_moved`, NOTHING answered, and the reader
begins again from its first page, or reads at one position (§Reading
history). Another `cur.surface`, and a `region` that does not begin at
`cur.at`, is `bad_region`. The link is consulted at every page, after
the document: an `a` that names no link the reader may read answers a
continuation `not_a_link` as it answers a first page. A slot of no span
projects nothing and answers the empty `span_set` at once.

**`discoverable_from`** — is link `a` arrangement-reachable AND active
from `d`, over the positions `region` names? → `bool`; or, where the
region resolves more ispans than one page tests and the page found no
touch, `discoverable_from_page`: `next` alone, where the rest begins.
NEVER REFUSED FOR THE ISPANS ITS REGION RESOLVES. `region` is REQUIRED:
content V-spans of `d` and then LINK V-spans of it (subspace `2`), each
the shape `image`'s region carries in its own subspace — link spans
after content spans, a content span after a link span refused
`bad_region`. A link reaches a document through either subspace, so the
whole question is a region of both: the content from its first position
and the link positions from theirs, each reaching past the last, a span
being clipped to what `d` arranges.

<!-- wire: request discoverable_from -->
```json
{"a":"1.0.1.0.1.0.2.1","d":"1.0.1.0.1","op":"discoverable_from","region":[{"start":"1.1","width":"0.5"},{"start":"2.1","width":"0.1"}]}
```

THE READ STOPS AT ITS FIRST TOUCH. A page tests the link's every span
against its ispans: at most `MAX_IMAGE_ISPANS` = 4096 of them, and at
most ⌊`MAX_IMAGE_ISPANS`² ÷ S⌋ where the link's slots hold S spans in
all, every ispan whole. A page that finds a touch answers `bool` `true`,
whatever the region still holds. A page that finds none and has read
the region's last ispan answers `bool` `false` — the read's one
`false`. A page that finds none with more to read answers
`discoverable_from_page`. A retracted link, and a link of no span,
answer `bool` `false` at the first frame with no ispan read.

A region one page holds is ONE page, both subspaces together; one it
cannot is read a subspace at a time. The page of a region that opens
with a content span ends among its content ispans or with the last of
them, never inside a link span, and past the content its `next.at` is
the first link span's own START. So `next.at` names the link span where
it is that span's start, and otherwise the content span it lies in — a
reader of the whole surface, whose two spans both open at ordinal 1,
reads `at` 1 as the link span and any other as the content's — and a
page that opens with a link span ends inside it. A reader whose link
span opens at an ordinal a content span of its region also holds past
its start, or opens at behind another, cannot tell the two, and asks one
subspace a frame. THE CONTINUATION is `image`'s: the
rest of the region — the rest of the span `next.at` names, then the
spans after it — with the page's `next` sent back whole as `cur`.

<!-- wire: request discoverable_from -->
```json
{"a":"1.0.1.0.1.0.2.1","cur":{"arranged_at":7,"at":"4097","surface":"1.0.1.0.1"},"d":"1.0.1.0.1","op":"discoverable_from","region":[{"start":"1.4097","width":"0.904"},{"start":"2.1","width":"0.1"}]}
```

A PAGE SET IS ONE STATE, held as `project`'s is, by the same two
refusals. The position a go-on carries is the CONTENT arrangement's: a
link seated in `d` between two pages lands past the last link position,
moves none already read, and is read where the region reaches it.

**`delete_orphans`** — preview: which links would the delete of `width`
positions at `p` in `d` orphan? Nothing is written. → `orphans`. It draws
on the per-document pool above as `find_links_v` does, keyed by `d`.
ONE ANSWER, never a page: the link index is asked about the REMOVED
stretch alone, and each link found there is tested against what `d`
keeps, so the preview's work follows the stretch and the links it
touches. It is refused `image_too_large` only where `d`'s ispans as the
range splits them pass `MAX_PLACED_ISPANS` = 65536 (§Rejection codes).

<!-- wire: request delete_orphans -->
```json
{"d":"1.0.1.0.1","op":"delete_orphans","p":{"ordinal":"3","subspace":"1"},"width":"2"}
```

**`in_claims`** / **`out_claims`** — supersession lineage: claims whose
`old` is `y` / whose `new` is `x`, under the given view. → `claims`. The
key is a link, or a VERSION MEMBER: `in_claims{y: a daughter}` answers
the claims publications deposited over it (`publish`'s `supersede`,
§The publish shot and head-float, the deposits), each `new` the member
that took it in and each `home` the document's trunk, and
`out_claims{x: a member}` the daughters it took in; a key that is
neither a resident link nor a registered member answers `[]`, the
answer for an address no claim can conform to.

<!-- wire: request in_claims -->
```json
{"op":"in_claims","view":"active","y":"1.0.1.0.1.0.2.1"}
```

<!-- wire: request out_claims -->
```json
{"op":"out_claims","view":"audit","x":"1.0.1.0.1.0.2.2"}
```

**`edition_claims`** — the audit-view edition-claim lookup
(PUB-8.46): every admitted, unsuperseded claim of the
edition class (`ty` under `1.1.0.1.0.1.0.3.14`, its descriptive subtypes
included) whose `to` slot denotes `target` — the document or a version
of it — WHETHER OR NOT RETRACTED, each with its home (the edition) and
its `active` flag. `target` is a document argument (unreadable →
`withheld`); rows are then filtered to those whose home you may read
(§The read predicate), so a draft edition's claim is invisible to a
stranger. Retraction is by the home's `nullify` of the claim; supersession
is by `assert_sup` in the managed class, which drops the superseded claim
from this answer. → `edition_claims`.

<!-- wire: request edition_claims -->
```json
{"op":"edition_claims","target":"1.0.1.0.1"}
```

### Grants

**`universal_grants`** — the any-principal discovery read (PUB-8.47): the
grant fold's LIVE universal set — every content prefix an admitted,
unrevoked grant with an EMPTY `to` names, a document or an account
(§The read predicate) — with the issuers who granted it, one row per
prefix in prefix order, each issuer list in address order. It takes no
argument: the set is a board population, not yours, and every bound
principal — a bare session or a signed one, the issuer or a stranger — is
answered the same rows. It is empty for a guest (`rows: []`, an answer and
never a rejection): a grant reaches principals alone, and this read hands
a guest nothing a guest could read.

Here the served prefix is the covered one, never the stored prefix: a row
is the fold's index entry narrowed to what the fold ANSWERS from — the
`from` prefix as deposited where it is the prefix the registry's
`effective_owner` answers the issuer for, or the issuer's own account where
the `from` is wider — so every issuer listed owns the prefix beside it. A
record whose `from` names a document under someone else's account is
admitted, stands in the fold (`/dump`'s `grants` section lists it) and is
NO row here: the two are disjoint. An agent `X.1`'s grant whose `from` is
its hirer's account `X` is served at `X.1`, the agent's own space, grouped
with every other share served there. A hirer's grant whose `from` lies
under its registered sub-account `X.1` is NO row: `X.1`'s documents are
`X.1`'s (§Namespace, `effective_owner`). What you are handed is
therefore the set the daemon's own read predicate answers from, never a
superset to render as a face; it decides what a client may DISPLAY — the
arrival face, the any-principal arm, a back-fill — and nothing about what
is served, the change feed applying the same live set itself (§The change
feed). Revocation is immediate: a withdrawn grant's row is gone at the next
read. It is served on `/op-at` too, as of any committed position — present
at a position before the revocation, gone from it on — bound or guest
exactly as `/op` answers. Its cost is the live set's own size plus one
registry walk per stored row (`effective_owner`), never a scan of the
grants class. → `universal_grants`.

<!-- wire: request universal_grants -->
```json
{"op":"universal_grants"}
```

## Reading history

Every response names where it sits in the one committed log — `at` on a
write acknowledgment, `as_of` on a read. Those numbers are **positions**:
durable coordinates of committed states, stable across daemon restarts.
`0` is the empty genesis state. A client that keeps the positions from its
own history can ask for any read to be answered as of any of them; a past
STATE comes from the substrate's journal itself, never from a client-side
reconstruction, and is bounded by the journal's retention (below), while
the record of EVENTS — what changed at each position, when and by whose
hand — is the change feed's (§The change feed), kept whole from genesis
whatever the journal reclaims.

**`POST /op-at`** — body `{"at": <position>, "frame": {…}}`, where `frame`
is an ordinary `/op` frame (§Operations, same codec; the session token is
honored exactly as on `/op`, so present one to read as its principal —
without one the read runs as the guest). The answer is the ordinary
response document for that operation, its `as_of` reporting `at`:

<!-- wire: op_at retrieve_v -->
```json
{"at":9,"frame":{"op":"retrieve_v","specs":[{"doc":"1.0.1.0.1","span":{"start":"1.1","width":"0.5"}}]}}
```

Rules:

* **Read operations only.** History is not a place you can act. A write
  frame is refused at the transport before anything runs:

  <!-- wire: error write_at_history -->
  ```json
  {"error":"write_at_history"}
  ```

* `at` must be a position you were given — a value some response's
  `at`/`as_of` carried, or `0`. A number beyond the committed head:

  <!-- wire: error beyond_head -->
  ```json
  {"error":"beyond_head","head":12}
  ```

  A number that falls *between* positions (inside a multi-record commit —
  such numbers never appear in responses):

  <!-- wire: error not_a_position -->
  ```json
  {"error":"not_a_position","nearest":7}
  ```

  `nearest` is the greatest position at or below the number you sent.

* **Rejections are history too.** A read that would have been rejected at
  that position is rejected the same way now: asking about a document at a
  position before its creation gets that position's own
  `doc_not_registered`. Read the rejection's `disposition` as describing
  that frozen state — a `reorder` cannot resolve by waiting; reissue at a
  later position instead.

* **A draft's earlier arrangement and base read here.** `image` and
  `doc_metadata` of a draft at a position answer the arrangement, the
  `base`, `base_copied` and `merge` the draft held THEN — at the position
  before a `set_arrangement` landed, which is the `nearest` the board
  answers for its ack's `at` − 1 (a landing is one commit of two or three
  records, so `at` − 1 lies inside it and is `not_a_position`), the
  arrangement and base it replaced, `merge` null where none stood — which
  is what an undo of a landing sends back in one `set_arrangement`
  (§Arrangement). A marker inherited at a `stage` names the stage's own
  position, so reading before it the same way meets the draft's own
  `doc_not_registered`: there is nothing of the alternative's to take
  back.

* **The reader's class is the presented session's; the predicate is the
  HEAD's**. The content is the position's, but the sets that
  decide what you may read — publication and grants (§The read
  predicate) — are the CURRENT head's, never the position's: a grant made
  after the position opens the draft at every position it exists at, and
  a revocation closes it everywhere. A document argument you may not read
  at the head answers `withheld` before anything is rebuilt — ahead of
  `history_busy`, `history_reclaimed` and the position's own
  `doc_not_registered` — and consumes no reconstruction slot. A masked
  `withheld` is a reorder that CAN resolve by waiting: for a grant.

* **A `doc_metadata` list is judged one entry a document, the head's check
  first.** Each document the head's sets refuse you answers `withheld` in
  its own entry's place, before anything is rebuilt; a list every
  document of which is so answered — an empty one among them — is
  answered at once, `as_of` the `at` you asked, and consumes no
  reconstruction slot. Otherwise the position is rebuilt ONCE for the
  whole list, and each document is answered as a read of it alone at that
  position answers — a refused one `withheld` again, one created after
  the position that position's own `doc_not_registered`. Where the
  rebuild is refused for its load — every slot in use, or the position
  reclaimed — the list is answered all the same, `200`, `as_of` the `at`
  you asked: each `withheld` entry stands, and each document the position
  was needed for answers that refusal in its place, its name under `code`
  with the members the refusal carries beside its name and no
  `disposition` — never the `{"error": …}` body, and no status of its
  own — so retry those entries as the refusal says:

  <!-- wire: response doc_metadata_busy -->
  ```json
  {"as_of":9,"docs":[{"code":"withheld","disposition":"reorder","site":{"addr":"1.0.1.0.64"}},{"code":"history_busy","detail":"all reconstruction permits are in use; retry shortly"}],"resp":"doc_metadata"}
  ```

  <!-- wire: response doc_metadata_reclaimed -->
  ```json
  {"as_of":9,"docs":[{"code":"withheld","disposition":"reorder","site":{"addr":"1.0.1.0.64"}},{"code":"history_reclaimed","floor":2048}],"resp":"doc_metadata"}
  ```

  `floor` rides where the refusal names one. Every other refusal of the
  rebuild — `beyond_head`, `not_a_position`, `no_journal`,
  `history_io`, `history_corrupt` — is the position's or the journal's
  verdict, and refuses the whole request as it refuses any other read.

* Envelope faults (missing or non-integer `at`, missing `frame`, unknown
  fields) are `400 {"error": "malformed_op_at", "detail": …}`. An
  unparseable `frame` is answered exactly as `/op` answers it: `200` with
  the `unparseable` rejection. An `id` inside the frame is accepted and
  ignored — reads are never memoized (§Correlation and idempotency).

**Determinism.** The same `at` with the same frame, read at the same
class, yields a byte-identical response body — across repeats and across
daemon restarts (sessions are uptime-scoped; the same principal under a
fresh token is the same class). A freshly started daemon answers
positions committed long before it started. `/op-at` at the current head
is byte-identical to the same frame on `/op`.

**A paged read is one reconstruction.** A read at a position that
answers a short page — an `image`'s `image_page`, a `project`'s
`project_page`, a `discoverable_from`'s `discoverable_from_page` (§Link
discovery reads) or a `compare`'s `compare_page` (§Content & provenance
reads) — keeps the state it was
answered from, and its slot of the pool below, for the continuation: the
frame that sends that page's `next` back as `cur` — of the SAME READ,
at the same `at`, under the same reader — is
answered from the kept state, and so on to the last page. The same read
is the same question, its page apart: an `image` of the same `d` with
the same `own`; a `project` of the same `a`, `slot` and `d`; a
`discoverable_from` of the same `a` and `d`; a `compare` of the same two
operands, as first sent. It rebuilds
nothing and asks no slot, so it is never refused `history_busy`. An
image of a document in R ispans read whole at a position is therefore ONE
reconstruction and ⌈R ÷ 4096⌉ frames, and holds one of the pool's slots
from its first page to its last; a compare of two operands past a page
is one reconstruction for every frame of its grid. Each page's `as_of` is `at`, and each is
byte-identical to the page a reconstruction of its own answers, the state
being the position's either way: a continuation that joins no kept read —
another position, another document, another reader, a `next` no kept
read handed back, or a read let go — is rebuilt as every other
historical read is, and answered the same page. The kept state is let go
when the read ends — its last page, whose `resp` is the read's whole
answer (`ispans`, `span_set`, `bool`, `compare`), or a rejection
the read itself answers; `withheld`, decided ahead of the read (§The read predicate),
reaches no kept state — when its reader sends that read's first page
again, and when no page has been asked of it for
**`KEPT_READ_IDLE` = 10 s**: the next historical request lets an idle
read go before it asks for a slot, so a reader that stopped mid-read
holds none past that. A past state does not move, so a read at
a position meets no `page_moved`; a reader refused it at the head a few
times over reads here, at its first page's `as_of`. The predicate is
each frame's own, the head's as it then stands.

**Cost and retention.** Each historical read rebuilds the state at `at` by
folding the journal forward from the nearest retained checkpoint at or
below it — held in memory where the daemon wrote or started from it, and
otherwise read from disk — per request, with no answer kept, a paged
read's reconstruction aside (above). This is an
observation surface, not a
serving path: fine for history panes and diff tooling, wrong for a hot
loop — and never the "as published" switch, whose retracted half is the
live `find_links_v_history` read of the present board (§Link discovery
reads), `/op-at` staying the forensic replay of a past state. Reconstruction is bounded: at most
**`MAX_CONCURRENT_RECONSTRUCTIONS` = 2** run concurrently — the pool's
width, a daemon constant this document names as it names the class-scan
pool's (§Link discovery reads) — and a
call that finds every slot taken is refused at once with
`503 {"error": "history_busy"}` — a retry-class refusal, never a queue —
so historical reads cannot pin the whole worker pool. Live reads (`/op`,
plain `GET /dump`) never take a reconstruction permit; the one bound on
`/op` is the class-scan pool (§Link discovery reads), a SEPARATE
pool of the same shape — a scan spends no reconstruction permit and a
reconstruction spends no scan permit, so neither surface can starve the
other, and a historical class scan (`/op-at` over a `ty`-only four-set)
is bounded by the reconstruction permit alone. Retention is exactly what
the journal already provides: the daemon
retains recent checkpoints and reclaims journal segments below the oldest
retained one, so a sufficiently old position can stop being derivable —
how many it retains, how often it checkpoints and whether it reclaims at
all are the operator's settings (`--retain-checkpoints`,
`--checkpoint-every`, `--reclaim-journal`; RUNBOOK §3), and a board run
under `--reclaim-journal never` keeps its journal whole and answers every
position. Asking for one the journal has reclaimed:

<!-- wire: error history_reclaimed -->
```json
{"error":"history_reclaimed","floor":2048}
```

`floor` (when known) is the oldest position still answerable. Nothing in
this surface extends retention.

**`GET /dump?at=<position>`** (only in `observe` builds) — the
deterministic world dump (§The other endpoints) of the state at that
position, AT THE PRESENTED TOKEN'S CLASS. Two worlds ride it
(PUB-6.48, as on `/op-at`): the STATE dumped is the position's — its
content, arrangements, links, and its as-of-N publication slice — and
the PREDICATE it is filtered through is the HEAD's, so a grant committed
after `at` opens a draft's sections at `/dump?at=N` exactly as it
satisfies a read there. Two calls with equal `at` at one class are
byte-equal; `at` = the current head is byte-equal to plain `GET /dump`
at that class. Position errors are `/op-at`'s, the reconstruction bound
included (`503 history_busy`); a malformed query is `400 {"error":
"malformed_at", "detail": …}`.

**`GET /chain?at=<position>`** — the commit chain's value AS OF that
position: `200 {"at": N, "chain": "<64 lowercase hex>"}`, the value
`/health` serves as `chain_head` for the head (§The other endpoints), at
any committed position, RECOMPUTED by the kernel off its own journal
under the verification a historical read runs — every link from the
checkpoint it selects at or below `at` to the journal's END, so a
position below the newest checkpoint verifies the whole surviving
journal from the base it selects — that base loaded, as a historical
read loads it, and no world folded from it.
Token-blind and class-invariant like `/health`: every link's preimage
carries a per-transaction SALT — thirty-two random bytes stored in the
commit marker (`SKJ4`) and served by no route — so a served chain value
confirms no guess at a transaction's bytes, even to a reader holding the
value before it and able to enumerate the transaction's candidates, and
`/health` already serves the head's value to everyone. Every link's
preimage also carries, last, a SHA-256 digest of the marker's SIGNATURE
SLOT exactly as the marker holds it — the tag, the blob's length prefix,
the blob; the empty slot's nine bytes at an unsigned transaction — so an
entry signature stripped from a committed marker, or altered in it, is a
chain break at that transaction: the board does not open, its history
reads refuse, and any saved pair contradicts it (signed ops; the design
record's r6-2c). At the current head it equals `chain_head` beside
`log_position`, at a retained checkpoint's own position it is that
checkpoint's header value, and at `0` it is the genesis seed. Position
errors are `/op-at`'s — `beyond_head`, `not_a_position`,
`history_reclaimed`, the reconstruction bound `503 history_busy` (it
rides the same permit pool, conservatively: the scan reads what a
reconstruction reads), `history_io` / `history_corrupt` — and a malformed
or ABSENT query is `400 {"error": "malformed_at", "detail": …}`. What it
is for: any `(position, chain)` pair a client holds — a `/health` reading
it saved, a published head's own members, a pair another peer relayed —
is checkable against the board's recomputation while the position is
above the reclaim floor. A journal re-chained after the fact — a
signature stripped and every later link re-chained included — answers
the forged value here, which the saved pair contradicts, where a stored
head record the forger left untouched still re-reads byte-equal; a tail
cut answers `beyond_head` or a different value. Below the floor nothing
answers, and the answer is the serving daemon's word, as every answer
here is.

The I-ADDRESSED value read lands here: `retrieve_i` (the read by identity)
and `content_frontier` (the home's mint frontier) are reads like any other,
so `/op-at` answers each as of a committed position — the frontier at N plus
the values under it, a fact no arrangement-addressed read composes (an
address minted and later un-arranged answers like one never minted). Their
consumers are the mirror fold and realm verification, and the blob fetch's
own gate (§Media). The live forms are on `/op` (§Content & provenance
reads).

## The commit stream

**`GET /events`** answers `200 Content-Type: text/event-stream` and never
ends on its own: it is the daemon's push channel for log movement, so
clients stop polling `/health`. No session is needed — the stream carries
positions alone, nothing the read predicate gates — but the route is
token-accepting (§Sessions): a dead
or unknown token presented here meets `Skepd-Session: closed` on the
stream's own head, written once, at open. On connect the daemon
immediately sends one event
carrying the current committed head; thereafter it sends an event whenever
the head advances. Every event has this framing (`data` is compact JSON,
the position alone):

<!-- wire: sse commit_event -->
```
event: commit
data: {"log_position":460}
```

A worked exchange on a board the registry seed and the claim ceremony
have left at 459 (§The change feed) — connect, receive the initial head
(459), then a write elsewhere commits at 460:

```
GET /events HTTP/1.1
Host: 127.0.0.1:8642

HTTP/1.1 200 OK
Access-Control-Allow-Origin: *
Access-Control-Expose-Headers: Skepd-Session
Connection: close
Content-Type: text/event-stream
Cache-Control: no-cache

event: commit
data: {"log_position":459}

:ka

event: commit
data: {"log_position":460}
```

Rules:

* **Coalescing is expected.** Under load, several commits may collapse
  into one event: the promise is a strictly increasing sequence of
  positions whose last value converges on the true head — not one event
  per commit. A commit is reflected promptly (the daemon notifies on the
  write path rather than polling — well inside 250 ms). Coalescing is
  also the stream's stated wake-rate mitigation: every subscriber wakes
  on every event, board-wide, so a daemon may deliberately coalesce a
  burst to one wake per quiet interval rather than one per commit — an
  allowance this contract already grants (promptness as stated above),
  not a mechanism the current daemon adds.
* **No payload beyond the position in v1**: no op kinds, no document
  addresses, no per-document filtering. React to movement by re-querying
  what you care about — reads are cheap, and answer at your session's
  class.
* **Keepalive.** After 15 seconds of silence the daemon writes the comment
  line `:ka` (followed by a blank line). Treat a stream silent well past
  that as dead, and reconnect.
* **Client guidance:** on `commit`, re-read; on reconnect, treat the
  initial event as potentially having skipped history.
* The stream ends when the daemon shuts down — subscribers see a clean
  connection close. Reconnect on close.

## The change feed

**`GET /changes?since=N`** answers the committed **write** positions in
`(N, head]`, oldest first — what changed, where, and when — so clients
refresh what they display instead of re-walking the world on every
`/events` tick: standing queries become delta scans, and a document-history
view takes its revision positions from the substrate rather than
reconstructing them client-side.

Each entry:

* `at` — the committed position (the same coordinate `/op-at` accepts).
* `op` — the snake_case op kind of the write, or `null` (below).
* `docs` — the document(s) whose state that commit touched, or `null`:
  the write's target doc for
  `insert`/`delete`/`copy`/`reinstate`/`rearrange`/`edit`/`set_arrangement`;
  a link write names its **home** (`edit_link` both its homes, successor's first;
  `nullify` — PUB-6.46 — its home AND the target link's home, a
  SET with each document named once, so a same-home retraction carries
  one name); the **minted** document for
  `create_new_document`/`fork`/`version`/`stage`/`create_well_known_document`
  — an account's first `create_new_document` or `fork` naming the home
  FIRST, then the MAILBOX its commit created, `[home, mailbox]`, which a
  reader who cannot read the mailbox sees reduced to `[home]` —
  and for `publish` the minted MEMBER (`1.0.1.0.1.2`, whose
  trunk is the document it advances) FIRST, then, at the mint form, the
  EDITION it was minted under, then the RENDERING draft, ALWAYS, whether
  the shot minted a correspondence record in it, re-windowed it at a kept
  place the request sent, or wrote nothing in it — a shot that only removes
  or reorders published words names it too, so a draft's newest
  publication row names the member it made (B3-S10), the draft's recorded
  base where the shot moved it and not where the shot set `keep_base`
  (§Arrangement, `publish`) — then each other
  draft `also` named that the commit WROTE: where the shot minted a
  correspondence record in it, or re-windowed it at a place its
  `also_places` entry carries (minting nothing in it), in the request's
  order, so a draft whose arrangement the commit moved is on the row and
  an `also` draft written alone never stands where the rendering draft
  does:
  "the drafts the shot named, the rendering draft first among them"
  (B3-S10), `[member, D, A, …]`, the
  member first by rule, the order a mirror reads the member by (§The
  publish shot and head-float) — then every other home the commit's
  deposits touched, in address order, each once: a links entry's home
  named by address, the private home of an original whose claim landed,
  a retracted link's home, the private home of an original the
  `originals` rider ended, a set the read-with landed in — never a home
  whose entry the plan skipped (§The publish shot and head-float, the
  deposits); reduced to the documents the reader may read, the member
  alone for a reader who can read none of the rest; `delegate` and `register_node`
  touch no document and carry `[]`. A declared deposit into a
  published chain names the address the `insert` was written to,
  though the arrangement it lands in is the chain's head member (§The
  publish shot and head-float) — a client refreshing the head re-reads
  the bare address, which floats. The list you see is REDUCED to the
  documents you may read (below).
* `key` — the write's AUTH testimony (AUTH-6.15), PRESENT IFF THE ENTRY IS
  UNSIGNED, with four values: the 64-hex fingerprint of the enrolled key
  whose signed session committed it; `"bare"` for a bare-session write;
  `"system"` for a write the board's own daemon makes in-process with no
  session, as the system account's principal — its three producers' writes,
  the published head document's writer's, the time writer's and the registry
  seed's, on `H`, the time document `T`, the registry document `1.1.0.1.0.1`
  and the staging draft they share, and no session's write, whichever
  principal the session binds (§The other endpoints, §Registry, PUB-6.65);
  `null` ONLY for lost metadata (a bare entry, or a
  record written before testimony existed) — never for a bare write, and
  never invented. ABSENT, never null, on a row whose entry carries a
  signature — in its marker slot (the row then carries `attest`, below) or
  in its record's own `sig` member (a credential record deposit's LINK
  row, the `make_link` naming the atom, where the record grade judged the
  `sig`; §The claim ceremony and credentials) — on every feed, the
  origin's own included: a signed entry has one authority for its hand,
  its own signature, and the daemon asserts no second beside it. PRESENT
  on the deposit's ATOM row, the `insert`: the daemon's testimony of the
  writing session, the one asserted hand an orphan atom keeps when every
  link naming it is refused. Served on every other row too — draft writes,
  `delegate`, `register_node`, the claim ceremony's own rows and the
  daemon's own `system` rows. Forward rule, pinned now: on a feed served by
  a daemon that did not itself commit the entry (a future mirror), the
  field is ABSENT on unsigned rows too — a consumer written to the four
  values must not treat absence as a protocol violation (AUTH-6.16).
* `time` — the commit's wall-clock unix milliseconds, or `null` (below).
  It is THE EXACT SOURCE of a position's time: `read_link`'s and
  `doc_metadata`'s `time` answer this row's value, by position, for the
  commit that minted the address (`time_from: "feed"`), and fall back on
  the hourly time document only where this row is gone (§The other
  endpoints).
* `attest` — the entry's signature as its commit marker holds it (signed
  ops): `{"alg": <an ALGS token>, "sig": <hex>}`, byte-equal to the `attest`
  the request presented (§Operations) — `alg` the token the request took,
  `sig` the blob as hex — on a row whose entry's marker slot is filled;
  `null` ONLY where the daemon recorded the marker filled and its store of
  slots (`feed-attest.log`, below) cannot answer — LOST, which a reader
  renders undeterminable and never as unsigned; ABSENT on every other row:
  an unsigned entry, a credential record deposit's two rows (the deposit's
  slot is empty; its signature is the record's own `sig`, fetched with the
  atom), the ceremony's rows, the daemon's own `system` rows — and ABSENT
  on a row whose `docs` your class REDUCES (the straddle renderings
  above), the third absence: there the entry may well be signed, and its
  verdict is undeterminable from your feed alone — save a `publish` row
  reduced from `[member, D]` to `[member]`, and a `create_new_document`
  or `fork` row reduced from `[home, mailbox]` to `[home]`, which KEEP
  their `attest`: THE EXEMPTION, a row keeping its signature where THE
  PREIMAGE NAMES NO MEMBER THE REDUCTION WITHHOLDS — the shot signs the
  member's ispans by value and the base, never the draft, so a reader of
  the member composes the body from public reads alone and the signature
  confirms nothing about the draft; a home's mint signs its parent
  account over an empty body, never the mailbox its commit creates, so a
  reader of the home composes the frame from the home's
  `effective_owner` alone and the signature confirms nothing about the
  mailbox. On the
  origin's own feed an absent `attest` above the claim on a row served
  WHOLE is a verdict — the entry is unsigned — so a party re-serving this
  feed carries the member as it received it and never drops it. On a bare
  entry the member is served wherever the store holds the slot: the slot
  is the journal's own fact, and the null testimony beside it stays lost.
* `new_prefix`, `new_id` — on a `delegate` row (AUTH-6.36): the minted
  account address in the board's local form — the `ack_addr` the op
  answered — and the principal id it seated, a JSON number in the wire's
  exactly-representable range (at most 2^53 − 1, held at the parse). A
  feed-only mirror builds the board's principal list Π from these rows
  alone, never from the node registry; `effective_owner` (§Operations)
  stays the board's own authority for ω. On a bare row, the JOURNAL's
  answer (below); absent on every other op's row.
* `link` — on a `make_link` row: the link the op minted, the `ack_addr` it
  answered. For a replacing grant (§Links (writes), `replaces`) this
  is the RECORD's address; its `replaces` link sits at the next address in
  the same home, read by adjacency. The claim link's row therefore names
  the claim link's address, which is how a reader maps the link
  `find_links` answers to its commit position. On a bare row, the
  journal's answer (below); absent on every other op's row — `emit`'s,
  `assert_sup`'s and `edit_link`'s, each of which mints a link too: a
  reader finds a supersession claim by `in_claims` or `out_claims`
  (§Link discovery reads).
* `placed`, `base_extent`, `base` — on a `publish` row: the shot's three
  client terms exactly as `doc_metadata` serves them for the minted member
  (§Operations), its `base` there `shot_base` — `placed` the count of
  positions the client placed (the sum of the shot's ispans' widths, the
  count its signed body leads with), a decimal string; `base_extent` the
  extent of the base the staged copy took, a decimal string; and `base`
  the member or memberless document the shot was made against, as the
  board recorded it, an address — the two `null` in the birth shape (the
  shot carried no `base`; the absence is the birth bit), and `base`
  `null` too on a row written before the board recorded it. The base and
  its extent are the signed base group, so these three are what a
  verifier composing the entry frame of a shot that named no `stretches`
  still needs from the feed alone. A shot that named its stretches signs
  them too, in the stretch row, and THE ROW CARRIES NEITHER THE LIST NOR
  THE DEPTH: 4,096 entries would pass a row's 8 KiB bound, so a verifier
  reads `stretches` off the minted member's `doc_metadata`, where
  `chain_depth` stands beside it — and that read is what tells the two
  forms apart, `stretches` being `null` there for a shot that named
  none. On
  a bare row, the journal's answer (below); absent on every other op's
  row but `base` on an `edit`'s and a `set_arrangement`'s.
* `base`, `merge` — on an `edit` row and a `set_arrangement` row
  (§Arrangement), the one operation's two names, a row named as its frame
  was: an `edit` row is a list of changes that mint, a text edit's
  among them, and a `set_arrangement` row a landing, a take-back or a
  restore, whose changes place ispans by identity. A call of several changes
  is ONE row, at its one commit. `base` is the base
  the write recorded, an address, or `null` where it recorded none; and
  the request's `merge` beside its `head`, `{"sides": [addresses], "head":
  <address>}`, present on EVERY landing whether or not the board recorded
  a marker of it, with `"at": <position>` beside them where the write
  put a marker back (§Arrangement, `merge.at`), or `null` where the
  request named no `merge` — an undo, a withdrawal, a plain
  re-arrangement. So a reader tells a merge's LANDING (`merge` present,
  no `at` in it) from a merge PUT BACK (`merge.at` the landing's
  position) from an UNDO or a withdrawal on a draft with a recorded base
  (`merge` null, `base` present) from a plain re-arrangement (both null)
  without reading the draft, and finds the
  latest landing on a document the board records no base for by its row,
  the one place the board keeps that landing's position; an undo on such
  a document names neither and reads as a plain re-arrangement does. Both
  present on every `edit` row and every `set_arrangement` row, each the
  request's own term — both `null` on a text edit's, which names neither;
  a landing's readers key on the `set_arrangement` name, so a merge is
  landed, taken back and restored under that name and never under
  `edit`; on
  a bare row both `null`, the journal naming neither (below); absent on
  every other op's row but `base` on a `publish`'s.

A client MUST ignore an entry member it does not know, and a member of
the page object likewise: an entry gains members by later deltas (the
eight above joined the original five under this rule), and a consumer
written to today's thirteen must not treat a fourteenth as a protocol
violation.

Only writes appear: reads are not in the journal and never enter the feed.
Rejected operations committed nothing and never appear. An idempotent
retry re-acknowledges the original commit — one entry per commit, ever.

**The feed is class-gated** (PUB-6.44–6.47).
The route accepts `Skepd-Session` like every read (an absent or dead token
is the GUEST), and every entry is classified over its `docs` — the target
for arrangement writes, the HOME for link writes, the MINTED document for
mints — never over sources read, against the read predicate (§The read
predicate) at the presented token's class, off the one head snapshot the
page is answered from:

* an entry whose `docs` is non-empty and none of them readable to you is
  MASKED — OMITTED from the page, never present with nulled fields (null
  is reserved for lost metadata, below); otherwise it is shown with
  `docs` REDUCED to the ones you may read, in the record's own order;
* `[]`-docs entries (`delegate`, `register_node`) are never masked;
* `limit`, `last` and `more` are computed over the VISIBLE stream: a
  page is never short of `limit` before the head, paging cannot stall on
  a masked ispan, and `last` is a visible position or your `since` echoed;
* a bare entry (lost testimony) classifies FROM THE JOURNAL — the daemon
  reconstructs the documents the commit touched (the drafts it minted,
  the homes of the links it deposited, the drafts whose arrangement it
  moved) and masks it exactly as it would the record — so a lost sidecar
  never unmasks a draft write; its testimony fields, `docs`, `key` and
  `time`, still read `null`. THE OP'S TERMS ARE THE JOURNAL'S TOO (signed
  ops, round 7): a bare row carries what the journal's own records
  answer, exactly as the recorded row would have — a `delegate`'s
  `new_prefix` and `new_id` with `op: "delegate"` (a principal seated),
  a `publish`'s `placed`, `base_extent` and `base` with `op: "publish"` (a member
  minted with its placing record; a member minted without one is a
  `version`), a replacing `make_link`'s `link` with its `op`, a `nullify`
  by its `op` alone, and `link` for the one link any other link write
  deposited, its `op` left `null` (a plain `make_link`, an `assert_sup`
  and an `emit` deposit one link alike, so a bare `emit` or `assert_sup`
  row carries a `link` its recorded row does not). A member the journal
  rules out is ABSENT as on the recorded row; one it cannot decide — the
  op of an arrangement write or a document mint, and with it a
  `set_arrangement` row's `base` and `merge`, a `delegate` under a
  node `register_node` admitted that no walk from the board's own nodes
  reaches, a `publish` under such a node — stays `null`. So a feed-only mirror's Π is whole across a bare
  span; where it is not — a bare span whose rows name no `delegate` where
  one was committed — Π is UNDETERMINABLE for every entry under it, and
  so is every verdict ω composes there: the mirror's rule, stated here and
  built nowhere;
* the two STRADDLE renderings, accepted residues (PUB-6.47): a
  draft-homed `nullify` of a public link in `T` is a `[D, T]` entry a
  guest sees as `{"op":"nullify","docs":["T"]}` — never omitted, and
  indistinguishable from a same-home retraction, which reduces to `[T]`
  identically; an `edit_link` with `d_s` public and `d_a` a draft
  reduces to `[P]` under `op: "edit_link"`. From either a guest learns
  that a draft-homed record EXISTS — its type, its target or public
  `new`, its commit position — never its home, `old`, or a byte; and
  NEVER ITS SIGNATURE: a row whose `docs` your class REDUCES carries no
  `attest` member — ABSENT, not `null` — the entry's signature being a
  function of the home the row withholds, which served would confirm a
  guess at that home; the row carries no `key` either, so its verdict is
  undeterminable from your feed, and whole on the owner's. The reduced
  rows that keep their `attest` are a `publish`'s whose reduction dropped
  the staging draft alone, and a `create_new_document`'s or a `fork`'s
  whose reduction dropped the mailbox alone (the `attest` member above):
  their preimage names no member the reduction withholds.

A principal's page is its SUPPLEMENT merged over the published stream:
its own account's draft writes, its ancestor accounts' and its
descendant accounts' — every owner account beneath its own (the subtree
clause runs both ways, PUB-7.24; principal 0, seated at the node, has
neither) — those of the drafts a grant to it names, and — for
every bound principal, never the guest — the drafts under a live
ANY-PRINCIPAL grant, derived at serve from the grant fold, so a
revocation leaves the next page with no restart. Each position appears
once.

**Timestamps are transport metadata, never substrate state.** They are the
daemon's testimony about when *it* committed each transaction — two
daemons replaying one journal still converge on byte-identical worlds,
and times ride beside the world, not in it. A position whose testimony
was lost answers `null`, never an invented value.

**Paging.** `limit` (default 256, maximum 4096; out-of-range values are
refused, not clamped) caps the page, and THE PAGE BYTE BUDGET caps its
bytes (signed ops, round 7; SO-I9): a page whose entries would marshal
past 2 MiB — 256 rows, the default page, × 8 KiB, the bound on a row the
wire admits, an attested row under tag 1 being ~6.9 KB of `sig` hex — is
REFUSED whole, `400 {"error": "malformed_changes", "budget": 2097152,
"fits": N, "detail": …}`, `fits` the largest `limit` whose page from the
same `since` fits the budget: re-ask with `limit=N` and the page is served
whole. Never a page shorter than `limit` before the head. The default
page of attested rows always fits; a reader of a signed feed pages at or
below ~300 rows. The response carries `last` — the
final entry's position, or your `since` echoed when the page is empty —
and `more`; pass `last` as the next request's `since` to page. `since` is
a fence, not necessarily a position: any number works, and `since ≥ head`
answers the empty page. Determinism is PER CLASS (§Determinism, PUB-8.26):
the same `(since, limit, under, drafts)` against the same journal, at the
same head publication and grant state and the same class, answers
byte-identically, across repeats and restarts.

**Narrowings** (PUB-7.31, PUB-7.35). `under=<address-or-prefix>` —
a dotted-decimal tumbler, an account prefix or a document — narrows the
feed to the entries whose REDUCED `docs` name a document at or under it,
masked exactly as the plain feed is: for a draft you cannot read the
page is empty, `last` your fence. Two residues of lost testimony
(PUB-7.21), each silent incompleteness, never a wrong answer: a bare
entry re-derived from the journal for an arrangement write or a mint
into a PUBLISHED document names no document — the journal enumerates
the drafts and link homes a commit touched, never a published document
an arrangement write or a mint touched, save the home an account's first
mint created beside its mailbox, which it names first as the recorded
row does — and so is absent from the plain `under=` narrowing; and a bare `publish` entry whose shot wrote
nothing in its rendering draft is absent from that draft's `under=` and
`drafts=true` pages, the journal witnessing no write there. The plain
feed stays complete.
`drafts=true` narrows to the entries
whose reduced `docs` name a DRAFT you may read — your supplement alone,
empty for a guest by construction, the live universally-granted history
included and the revoked never. An account's first-mint row names its
mailbox, a draft, so the account holder's `drafts=true` page carries it,
the published home named first beside it. The two compose. Their consumers are the
client's own rules, stated once here: RESUME-BY-READ (PUB-8.32) —
`/changes?under=<own prefix>` from your last known position BEFORE any
re-mint, a minting op having no cross-restart memo; and the widening
triggers (PUB-7.36–7.38) — a grant naming you (or ANY-PRINCIPAL)
committed after your `since`, or a change of your own class (sign-in,
principal switch, session death), is your trigger to fetch
`drafts=true` per range the wider class adds (`under=` your own,
ancestor and descendant account prefixes — a descendant's lies under
your own, so your own prefix covers them all — and each grant's
prefix), from your own
last-held position per range and from the floor only where the range is
new to you, deduplicating by position with the wider rendering winning
(a straddle held as `[T]` re-arrives as `[D, T]`). Fetched entries are
history — place them by position, never surface them as new activity.

The examples below are produced by this flow on a fresh board, asserted
against live daemon bytes (the `time` values are illustrative — the one
normalized field). A fresh board's first commits are the link-type
registry's seed (§Registry), the board's own daemon's at its first open:
the one insert of every type's section into the system account's
staging draft at 3 — a write into that account's private draft, masked
at every class but the system's — then the publish of the
member that holds the sections into `1.1.0.1.0.1` at 10 (seven records:
the shot's four and its correspondence record's three, the record homed
in the staging draft — the row's `docs` the member alone to every class
but the system's, which sees the draft beside it) and one `defines`
link per type, three records apart, to 436, each a public entry with
`key: "system"`, so a fresh board stands at 436 before any client writes.
The claim ceremony's five commits follow (§A first board): positions 438,
440, 443, 446, 449 — the delegate, the home mint (two records: the home
and the mailbox the account's first mint creates beside it), the record
insert, the genesis link, the claim link — and the claim's own step then
writes the board's first head `H.1` (§The other endpoints, the published
head document): the head record's insert into the staging draft at 452 —
the draft stands from genesis, so the claim's head mints none — and the
publish into `H` at 459, seven records with its correspondence record,
the publish a public entry with `key: "system"`,
the insert masked at every class but the system's. The flow behind the
examples then runs on that base, from bare sessions (CLAIMED-PERMISSIVE,
so every `key` reads `"bare"`, and no entry is signed, so no row carries
`attest`): `delegate` commits at position 461 — its row carrying the
minted pair —, the home mint at 463 — its row naming the home and then
the mailbox its commit created —, a second — private — document at 464
(the account's doc 1 is born published, where bare writes are gated by
design, so the flow's content goes to a draft document), a two-byte
`insert` at 467 (one range mint, one stretch, one placement), `make_link`
at 470 — its row carrying the minted link's address. The feed past the
seed, the ceremony and its head, `GET /changes?since=459`, read AS
PRINCIPAL 1 — the owner of the private documents, whose class sees every
one of these:

<!-- wire: changes feed -->
```json
{"changes":[{"at":461,"docs":[],"key":"bare","new_id":1,"new_prefix":"1.0.2","op":"delegate","time":1786838400000},{"at":463,"docs":["1.0.2.0.1","1.0.2.0.2"],"key":"bare","op":"create_new_document","time":1786838400012},{"at":464,"docs":["1.0.2.0.64"],"key":"bare","op":"create_new_document","time":1786838400021},{"at":467,"docs":["1.0.2.0.64"],"key":"bare","op":"insert","time":1786838400033},{"at":470,"docs":["1.0.2.0.64"],"key":"bare","link":"1.0.2.0.64.0.2.1","op":"make_link","time":1786838400047}],"last":470,"more":false}
```

The first page of the same feed, `GET /changes?since=459&limit=2`:

<!-- wire: changes feed_page -->
```json
{"changes":[{"at":461,"docs":[],"key":"bare","new_id":1,"new_prefix":"1.0.2","op":"delegate","time":1786838400000},{"at":463,"docs":["1.0.2.0.1","1.0.2.0.2"],"key":"bare","op":"create_new_document","time":1786838400012}],"last":463,"more":true}
```

The same feed read as the GUEST (no token): the home mint's row is
served reduced to the home, the private mailbox withheld, and the private
document's mint, insert and link are masked — omitted, with `last` the
last visible position and `more` false, since nothing visible remains:

<!-- wire: changes feed_guest -->
```json
{"changes":[{"at":461,"docs":[],"key":"bare","new_id":1,"new_prefix":"1.0.2","op":"delegate","time":1786838400000},{"at":463,"docs":["1.0.2.0.1"],"key":"bare","op":"create_new_document","time":1786838400012}],"last":463,"more":false}
```

A SIGNED entry's row, for contrast — a grant link deposited into the
claimant's published doc 1 from a signed session on a claimed board, its
`attest` the request's own, byte for byte, and no `key` (illustrative:
the blob is 6,746 hex characters under `mldsa65-ed25519`, elided here,
and the position and time are a board's own; the change-feed suite
asserts the row's members against live daemon bytes):

```json
{"at":21,"attest":{"alg":"mldsa65-ed25519","sig":"<6746 hex>"},"docs":["1.0.1.0.1"],"link":"1.0.1.0.1.0.2.3","op":"make_link","time":1786838400052}
```

**Bare entries.** A position whose metadata the daemon never observed — a
data dir written before this feature existed, or a record lost to a crash
— still appears, reconstructed from the journal itself, with every
metadata field `null` — the op's own terms included, its op being unknown
— (and masked at your class from what the journal shows it touched); its
`attest` is served where the store still holds the slot, and is otherwise
absent. A pre-feature data dir holding three writes (a delegate at 2, an
account's first mint at 4 — the home and the mailbox its commit creates —
and an insert at 7 — written by the engine directly, before any daemon;
each with the published home first among what it touched, so every class
sees them), then
opened by this daemon, whose open seeds the link-type registry above them
(§Registry): the first page of three, `GET /changes?since=0&limit=3`,
byte-exact, `more` true for the seed's rows past it:

<!-- wire: changes bare -->
```json
{"changes":[{"at":2,"docs":null,"key":null,"new_id":1,"new_prefix":"1.0.1","op":"delegate","time":null},{"at":4,"base":null,"base_extent":null,"docs":null,"key":null,"link":null,"merge":null,"new_id":null,"new_prefix":null,"op":null,"placed":null,"time":null},{"at":7,"base":null,"base_extent":null,"docs":null,"key":null,"link":null,"merge":null,"new_id":null,"new_prefix":null,"op":null,"placed":null,"time":null}],"last":7,"more":true}
```

**Retention.** The feed is kept whole from genesis: the daemon's
`commits.log` sidecar and its four derived files are never compacted to
the journal's reclaim floor, so every position that ever had an entry —
its time, its hand, its op, its documents, its link address and its
publish terms — answers at any age, and `GET /changes?since=0` reads a
board's whole record of events from its first commit however many
checkpoints have landed. The journal's reclamation bounds the board's
STATES alone: `/op-at` below the floor answers `410 history_reclaimed` as
§Reading history says, while `/changes` at the same positions serves
their rows. The daemon holds a window of the newest positions' entries in
memory (`FEED_RESIDENT_WINDOW` = 2,048 positions, a daemon constant) and
reads the rest from its files by position, so a page's bytes never depend
on which side of the window its positions lie, and the files grow by
about one line per file per commit for the life of the board (RUNBOOK §1
gives the figure to size a volume by). `410 {"error":
"history_reclaimed", "floor": F?}` is answered on `/changes` for one
condition alone: a `since` below the first line the feed's files hold —
a hole an earlier build's compaction left, which this build keeps as it
found it, or a region a lost or torn `commits.log` left that the journal
could not re-cover (Rebuilding, below) — `F` the first position held,
the same for every class (positions are class-invariant); never for a
position the journal has reclaimed but the feed still holds. A page below
the window whose files the OS will not read is `500 {"error":
"history_io", "detail": …}`, the history surface's own refusal for a
record it cannot read. A malformed query (missing `since`, a non-integer,
an out-of-range `limit`, an `under` that is not a dotted-decimal tumbler,
a `drafts` that is neither `true` nor `false`, a repeated or unknown
parameter) is `400 {"error": "malformed_changes", "detail": …}` — as is
a `limit` whose page would pass the byte budget (Paging, above), that
body carrying `budget` and `fits`.

**Rebuilding.** A lost or torn `commits.log` is re-covered behind the
listener: the open records the positions the file does not cover and
serves, and a thread of the daemon's reconstructs them from the journal
while reads are served and writes admitted, landing them by ONE rewrite of
the file. A lost or cut `feed-index.log` is made good the same way: the
bare positions it no longer classifies — each one a world reconstruction —
are recorded as pending and the open serves at once; the same thread
classifies them from the journal and lands each as it is sorted, so a
restart part-way keeps the progress and sorts the rest. Until a position
lands, a page whose rows would reach it — the uncovered region, or an
unsorted position — is `503 {"error": "feed_rebuilding", "detail": …}` —
retry-class, as `history_busy` is: the page may be perfectly good and the
walk momentarily unfinished — and not only a page whose `since` lies at
such a position: one starting below it that would reach it is refused
too, so no position is skipped in silence. Served instead, a page over an
unsorted position would skip it, or, read off the index files that stood,
carry rows a class may not see — an issuer's draft stream taken whole, a
straddling row's `attest` — which is why the refusal is the one answer.
Pages above and below the region serve meanwhile, and the sorted positions
on either side of an unsorted one, a page served below answering `more:
true`; `/events` is untouched, announcing every commit as ever; the landed
positions are bare entries, as above. Where the walk's thread dies, the
region stays uncovered, and the set unsorted, for the life of the process:
the refusal keeps its token, and its `detail` says the walk ended and
names the restart, before which no retry succeeds.

**The feed's files.** Beside `commits.log` the daemon keeps four derived
sidecars in the data dir — `feed-index.log` (document → positions),
`feed-offsets.log` (position → byte offset into `commits.log`),
`feed-masked.log` (the positions masked at commit) and `feed-streams.log`
(position → the owner accounts whose drafts it names) — appended at
commit outside the journal transaction, tail-checked against the head at
open and rebuilt from `commits.log` and the journal on loss. The five are
KEPT WHOLE from genesis (Retention, above): no line is dropped for the
journal's reclamation, and the one rewrite any of them takes — the walk's
landing after a lost or torn `commits.log` (Rebuilding, above) — writes
every line the file held and adds the landed ones; a rewrite that fails
past its rename there STOPS that file for the uptime, said once on the
operator stream, the next open re-deriving it, and fails no write. The
four persist nothing about the world and decide nothing about what you
may see: an entry's class is the read predicate's, re-applied per
rendered entry. A fifth file in their shape has a class of its own:
`feed-attest.log`, THE ATTEST STORE (position → the marker slot's `alg`
tag and `sig` hex, one line per attested commit), appended at commit from
the very value the write-path check admitted and rebuilt from the
journal's markers above the reclaim floor. Below the floor the
checkpoint holds no marker, so a line there is an entry signature's only
copy at the origin, primary state and not a projection, backed up with
the board directory as `blobs/` is — the class the other five now share,
the attest store having been the first kept — and a row below the floor
takes its `attest` off that line; a line lost there is served as
`attest: null`. `commits.log` records only THAT an entry was signed and
by which carrier, never the signature itself; a bare line of it carries
the journal's answer for its row under one `journal` member, written by
the open that reconstructed the position, so the reconstruction is paid
once.

**Residues, named** (PUB-6.52): `/events` and `/health`'s `head_time`
move on masked commits too — board-wide draft-write cardinality and
timing, never which document — positions being durable coordinates that
are never renumbered per class; and the two straddle renderings above.

## The other endpoints

**`GET /health`** → `200` with `ok`, `log_position`, `head_time`,
`chain_head`, `conditions`, the `auth` object and the `media` and
`writes` objects. Token-blind, and
class-invariant (§Cross-origin access: it carries neither cache header —
the one answer for every requester). `head_time` is the newest recorded
commit's wall-clock unix milliseconds (§The change feed's timestamp
scope: transport metadata) — `null` on a fresh world or when the head
position's record is bare. `chain_head` is the commit chain's value at
the COMMITTED HEAD: a string of 64 lowercase hex characters, the 32-byte
SHA-256 link
the kernel's journal computes at every commit over the previous link and
that transaction's canonical record frames and marker fields — its salt,
and a digest of its signature slot (§Reading history, `/chain`) — from a
genesis seed of thirty-two zero bytes. It is the kernel's value, served
as the journal holds it and never recomputed by the daemon; and it is
the chain OF THE `log_position` BESIDE IT — the two are read off ONE
kernel snapshot (the root carries the position and the chain together),
so the pair names one committed state: the value the
published head is to carry — not yet in the protocol — and what a peer
holding an older head will check a newer history extends. A fresh world
answers the seed, sixty-four `0`s at `log_position` 0 — never `null`; a
kernel running in-memory would answer the seed at every position, there
being no frames to hash, but this daemon always journals, its test
harness included. `head_time` and `auth` are separate reads under no
lock, so either may straddle one in-flight commit against the pair — a
`head_time` one position behind, or a claim visible in one field before
the other — and every such reading corrects itself on the next probe.
The forward rule the change feed states for its own members (§The change
feed: "a client MUST ignore an entry member it does not know … a consumer
written to today's members must not treat a later one as a protocol
violation") holds here too: a consumer written to these eight members
must not treat a ninth as a violation. A claimed board configured with
one origin answers, illustratively:

```json
{"auth":{"claimant":"1.0.1","local_trust":true,"origins":["http://127.0.0.1:8642","http://[::1]:8642","http://localhost:8642","https://board.example"],"signed_origins":["https://board.example"]},"chain_head":"a65b74b44f6e7c4338342b8a6a8760b6d73e753b57492fc43b3ab2599f7b75b7","conditions":[],"head_time":1786838400047,"log_position":24,"media":{"uploads":true},"ok":true,"writes":{"halted":false}}
```

`auth.claimant` is the claiming account's address, `null` while
unclaimed; `auth.local_trust` echoes the flag; and TWO origin lists ride
side by side, each published VERBATIM from its own arm's rule so a
refused handshake is diagnosable from the list its arm actually
consulted: `origins` is the BARE arm's set (configured ∪ the three
loopback defaults, in every mode), `signed_origins` the SIGNED arm's
(configured alone once claimed; the bare set before) — the two differ
exactly on a claimed board. There is deliberately NO `mode` field:
derive the mode from the `(claimant, local_trust)` pair (§Identity).
`media` is the media resource's settings as the daemon was launched with,
daemon config like `auth.local_trust` and never board state:
`media.uploads` echoes the upload setting (§Media, THE UPLOAD SETTING —
`--no-uploads` closes the upload family), the one read a client makes
before any face that names an upload speaks. `writes` is an object with
one boolean, `halted`: whether the daemon refuses every write until a
restart — the write path's halt, where an entry signature's line could
not be made durable, or the kernel's poison, where a commit's repair
could not complete — while reads serve; `writes.halted` is `false` on a
healthy board, `true` for the rest of the uptime once either halt stands
(every write then answers `poisoned` at the `halt` disposition, §Rejection
codes), and `ok` stays `true` throughout, since the daemon is serving.
`conditions` is an array, EMPTY on a healthy board, else one object per
system producer whose last shot was refused — the board's own writers,
which shoot from the system account's staging draft with no person and
no face (§The publish shot and head-float, the correspondence records):
the published head's writer, the time writer and the registry seed —
echoed here as the write halt is, so a client reading `H` or the
vocabulary derives "stale" from the echo and never from silence. Each
object carries `producer` (`head`, `time` or `registry`), `act` (the op
of the producer's commit the refusal met, as this document names the
op: `insert`, `publish` or `make_link`), `code`
(the refusal's code as §Rejection codes spells it) and `detail` (its
detail, `null` where none rides), `position` (the committed position
the refused shot was to stand above — the position the head or the time
record would have named) and `attempts` (the attempts refused since the
producer last landed, the ones its once-per-cause line on the operator
stream kept unsaid among them); a consumer ignores an object member it
does not know, as the forward rule says. The object is read off the
producer's own memo and clears when that producer NEXT LANDS: the head
writer's at the write whose turn lands a head, the time writer's at its
next record, the registry seed's at the next open, which seeds the rows
it lacks. A refusal is not a halt: `writes.halted` stands beside it as
before, and a halted board's producers show here refused `poisoned`. A
refused head writer answers, illustratively,
`{"act":"insert","attempts":3,"code":"durability","detail":"the volume is full","position":42,"producer":"head"}`
in the array, and the operator stream's standing line carries the same
fact as its clause.
The operator stream names each halt's cause and the act.

The hosted image (the repository's `Dockerfile`; `README.md`, Running the
hosted image) bakes `SKEPD_LOCAL_TRUST=false` (AUTH-4.57 pin (i)) and
`SKEPD_BIND=0.0.0.0`, runs the daemon as a user of its own over a data
directory the daemon itself creates `0700`/`0600`, is CLAIMED on a
loopback-bound first ispan before the override is set (AUTH-4.57 (a)) with
the origin the run command's, and is routed to by its proxy only while
this endpoint answers `auth.claimant != null` and `auth.local_trust ==
false` (AUTH-4.57 (d)).

**The published head document** — `1.1.0.1.0.2`, the version-chain document
`H` (PUB-6.65). The board's OWN daemon writes `H` as
a NEW PUBLISHED VERSION of itself on the write path's cadence, a `skep-head`
record: ONE JSON object whose members are, in this order and no other, `type`
(`"skep-head"`), `format` (the journal stamp the `chain` was computed under,
`"SKJ4"` today), `position`, `chain` (64 lowercase hex), `base` (the newest
retained checkpoint at or below `position` — `seq`, `chain`, `body_hash` — or
`null` before the first) and `prev` (the previous head's `position` and
`chain`, or `null` at the first). No timestamp (two heads of one board at one
position are byte-identical) and no `sig` — the head is UNSIGNED. THE CLAIM
WRITES `H.1`: the board's first head is committed by the daemon in the claim's
own serialized step, right after the claim link and before any later write is
admitted, naming the claim's own position — so a claimed board has the board
term every attested write's entry frame names (§Sessions,
`attestation_invalid`) from the claim's step, or, after a refused `H.1`,
from the next write's turn or the daemon's own try, whichever comes
first: where the head writer's driver refuses it the claim stands and the
head is OWED; the daemon tries it again with no write sent — the first try
5 s after the refusal, each refused try doubling the wait, never more than a
minute apart — under the write path's own serialization, so it is ordered
against every write; an attested write that comes before the head answers
`attestation_invalid:board_unavailable`, that write's own turn writes `H.1`
(the "claimed, no head" test runs at every turn of the write path, a refused
write's included, ahead of the cadence's triggers) and its retry is admitted
— and a daemon that opens a claimed board whose journal
holds no head (a crash between the claim and its head) writes `H.1` before it
serves; where the cadence below already wrote a head before or at the claim,
the claim writes none. Every later head is written when 64 commits that are
not the writer's own have landed since the last head, OR the newest retained
checkpoint moved, OR an hour has passed and the position moved — never on a
peer's request, never twice for one position.
`/health` is the LIVE pair (this instant, no address, uncopyable); `H` is the
DURABLE record — addressable, guest-readable (`retrieve_v` on the bare `H`,
no token, floats to the latest head; `H.k`, the k-th version member, is pinned
forever), versioned and mirror-carried, and it survives reclamation as
checkpoint state. It is what a peer holding an older head re-reads to check a
newer history EXTENDS it: re-read `H.k` byte-equal and the board still stands
by that `chain` at that `position`; different, gone, or superseded by an older
newest head, and it does not. And a saved pair — a head's own `(position,
chain)`, or a `/health` reading — is checked against the board's
RECOMPUTATION at `GET /chain?at=<position>` (§Reading history), which a
re-chained journal cannot pass while the byte compare of an untouched
`H.k` still does. Each head shows on `/changes` as one public `publish` entry
with `key: "system"`; the staging draft the record is composed in is a private
document of the system account, masked at every class but the system's.

**The time document** — `1.1.0.1.0.4`, the version-chain document `T`,
doc 4 of the system account, beside `H`. The board's OWN daemon writes `T`
as a NEW PUBLISHED VERSION of itself on the write path's cadence, a
`skep-time` record: ONE JSON object whose members are, in this order and
no other, `type` (`"skep-time"`), `position` (the committed head at the
write, read before the record's own write opens) and `time` (the
daemon's clock at the write, unix milliseconds, never below the record
before it). No `sig`. It is the sparse TIME ANCHOR: written when an hour
has passed since the last record AND the position moved — never on a
peer's request, never while the position stands still, never twice for
one position, and never at the open, so a board younger than an hour
holds none — through the same staging draft and the same door as the
head, as a published member of `T`, so it survives reclamation as
checkpoint state and a lost or torn `commits.log` alike. The head record
is UNTOUCHED by it: `H.k` carries no timestamp, so two heads of one board
at one position stay byte-identical. What the anchor is for: the
`/changes` row's `time` is the EXACT source of a position's time, and
where that row is gone — the feed lost below the walk's re-covered
window — a read of a link's or a member's age (`read_link`'s and
`doc_metadata`'s `time`, `time_from: "anchor"`) answers the newest record
at or below the position, so every address minted after the first record
is dated forever, to the hour. `T` is seeded at genesis, published and
guest-readable, and holds no record until the first is written
(`retrieve_v` on the bare `T` floats to the latest record, and delivers
nothing before the first; `T.k` is pinned); each record shows on
`/changes` as one public `publish` entry with `key: "system"`, its insert
into the staging draft masked at every class but the system's.

**`GET /`** (only in builds with the `client` feature — **default-off**
by ruling (AUTH-4.57(e); R89, the client rule): a board-served page is
never an acting client — it is the GUEST READER, which generates no
key, opens no session and runs no ceremony; the acting client is the
holder's own installed frontend. So the safe failure is a notebook build
that forgot the flag serving no page, never a hosted image serving a
page by omission; notebook packagings opt in deliberately) → `200
text/html`: the embedded reader, one self-contained HTML file embedded
in the binary at build. It presents no token on any route it dials, so
it reads the published world as the guest — read frames to `POST /op`
and `POST /op-at`, the head off `GET /health` and `GET /events` — and
acts on nothing. There are no other static routes and no asset pipeline
— the reader is one file by design. Without the feature, `/` is an
unknown path (the usual 404 shape).

**`GET /dump`** (only in builds with the `observe` feature; absent
otherwise, so a plain build answers 404) → `200 text/plain`: the engine's
deterministic world dump — format **`skep-world-dump v5`**, the banner
the code emits — AT THE PRESENTED TOKEN'S CLASS. The hints section
carries `publication.drafts` (PUB-8.29/PUB-8.30), and the root a
`publication` SECTION — the authoritative draft slice, address-sorted,
the state the hint is a derived index over
— and a `grants` SECTION — the grant fold's operative set, each grant by
its link address with its home, issuer, content-prefix and grantee.
The dump is PER-CLASS: the GUEST (an absent, unparseable, unknown or
dead token) sees the published world alone — its `publication` slice
renders empty, and no draft's content lines, arrangement, link or hint
appears; a session principal additionally sees every draft its class
reads (its own subtree, and those a grant opens to it). A supersession
edge in `hints.supersession` is kept only where a CLAIM asserting it is
homed in a document the class reads (PUB-6.13, PUB-6.22): a
draft-homed `assert_sup` over two public links leaves the guest's dump
entirely, as it leaves `in_claims`. The identity
section (M3) and the `grants` section are kept whole for every class.
Byte-comparable across processes AND across equal classes for run
reconstruction: two dumps of equal worlds at one class are byte-equal.
As built the dump carries NO dedicated identity section: the identity
table is DERIVED state — a pure function of the credential deposits,
which are ordinary links already in the dump's links slice — so
byte-equal dumps imply equal identity tables, and `key_set` (not the
dump) is the identity read surface. `GET /dump?at=N` serves a historical
position at the head's class (§Reading history). The route is
token-accepting (the death signal rides it), and the dump is filtered at
the presented token's class.

## A first board, end to end

A fresh board is UNCLAIMED, and an unclaimed daemon admits only the
opening below — every other write refuses `claim_first` (§Credential
refusals); reads are open throughout. The claim ceremony, entirely in
ordinary wire ops:

```
POST /session          {"principal": 0}                # bootstrap, bare
POST /op   (session)   {"op": "next_account_prefix", "parent": "1"}
POST /op   (session)   {"op": "delegate", "new_prefix": <that>, "new_id": 900}
POST /session          {"principal": 900}              # the owner, bare
POST /op   (session)   {"op": "create_new_document", "account": <account>}    # doc 1 — the home mint, and the mailbox <account>.0.2 in its commit
```

Compose the enrollment record (§The claim ceremony and credentials) and
seat it in doc 1 as ONE composite value — one position, so one address
names the whole record:

```
POST /op   (session)   {"op": "insert", "doc": <doc 1>, "at": {"subspace": "1", "ordinal": "1"},
                        "deposit": "1.1.0.1.0.1.0.3.1",                 # T_enroll — the record's class type
                        "values": [{"atom": "{\"type\":\"skep-enroll\",\"keys\":[{\"alg\":\"mldsa65-ed25519\",\"key\":\"<3968 hex>\",\"anchor\":true,\"label\":\"paper\"},{\"alg\":\"mldsa65-ed25519\",\"key\":\"<3968 hex>\",\"anchor\":false,\"label\":\"notebook\"}]}"}]}
```

The insert is DECLARED under the record's class type (`"deposit":
"1.1.0.1.0.1.0.3.1"`, T_enroll; §Arrangement): doc 1 is born published,
and a record atom declared under a type the deposit class holds is the
write a published document admits — an undeclared insert into it, or one
declared under any other type, is the in-place edit the store refuses
`published_target`. The store's test is session-blind, so this bare
pre-claim insert is admitted on it. The `make_link` below carries the
SAME type (PUB-2.63).

Deposit it — the genesis enrollment, then (from a signed session,
proving custody before the flip) the claim:

```
POST /op   (session)   {"op": "make_link", "home": <doc 1>,
                        "from": {"addrs": ["<doc 1>.0.1.1"]},           # the record atom's position
                        "to":   {"addrs": ["<account>"]},
                        "ty":   {"addrs": ["1.1.0.1.0.1.0.3.1"]}}       # T_enroll
GET  /challenge?principal=900
POST /session          {"principal": 900, "nonce": <that>, "origin": <a configured origin>, "sig": <6746 hex — the hybrid blob, both halves>}
POST /op   (signed)    {"op": "make_link", "home": <doc 1>,
                        "from": {"addrs": ["<account>"]}, "to": {"addrs": []},
                        "ty":   {"addrs": ["1.1.0.1.0.1.0.3.3"]}}       # T_claim — the board flips claimed
```

And the board names its link types to anyone, from its first open
(§Registry; §Link discovery reads) — a guest, no session:

```
POST /op               {"op": "find_links_ftt", "q": {"from": "any",
                        "home": [{"start": "1.1.0.1.0.1", "width": "0.0.0.0.0.1"}],  # the registry document's own links
                        "to": [{"start": "1.1.0.1.0.1.0.3.13", "width": "0.0.0.0.0.0.0.0.1"}],
                        "ty": [{"start": "1.1.0.1.0.1.0.3.50", "width": "0.0.0.0.0.0.0.0.1"}]}}
                                                                  # → {"addrs": ["1.1.0.1.0.1.0.2.<k>"]}: citation's one defines link
POST /op               {"op": "project", "a": "1.1.0.1.0.1.0.2.<k>", "slot": 1, "d": "1.1.0.1.0.1",
                        "region": [{"start": "1.1", "width": "0.<any width past the document's end>"}]}
                                                                  # → its from span in the registry document's latest member
POST /op               {"op": "retrieve_v", "specs": [{"doc": "1.1.0.1.0.1", "span": <that>}]}
                                                                  # → the section: "citation" on its first line
```

Then ordinary work — remembering that doc 1 is born published, so on
the claimed board its content takes a signed session; a bare session
(CLAIMED-PERMISSIVE) writes drafts:

```
POST /op   (session)   {"op": "create_new_document", "account": <account>}    # a draft document
POST /op   (session)   {"op": "insert", "doc": <doc>, "at": {"subspace": "1", "ordinal": "1"}, "values": ["hello"]}
POST /op               {"op": "retrieve_v", "specs": [{"doc": <doc>, "span": {"start": "1.1", "width": "0.5"}}]}
```

The insert seats five single-byte values at positions 1..=5 (§Content
values), which is exactly why the retrieve's width is `"0.5"` and the
delivery is `[{"content": "hello"}]`.
