# skepd wire protocol

Each fenced JSON example marked with a `<!-- wire: … -->` comment is
checked by `skep/crates/skepd/tests/it/wire_doc.rs`. An example that
drifts from the daemon fails the build.

Undecided: today the suite compares each marked example as a JSON value,
so its key order and spacing go unchecked. The change-feed examples are
compared with a live daemon's pages in `tests/it/changes.rs`, each
`time` set aside. The commit-stream event example is checked for its
framing alone. This may change.
<!-- design: asked DAEMON grammar B1 -->

`skep/crates/skep-signature/tests/it/wire_doc.rs` checks the
keygen-from-seed rule (§The claim ceremony and credentials) against the
code. It checks the formula, recomputed from RFC 5869, the key and blob
layout, and the two vectors. It checks the signing rule beside it too, and
runs `skep/crates/skep-signature/examples/check_entry.rs` over the worked
entry. That program uses no crate of skep's, and reads this document alone.

## The model

A client talks to `skepd` over HTTP. The subsections below give the
routes first, then the transport, identity, sessions and status codes.

Two members of an answer on `/op` or `/op-at` name a committed position:

- `at`, on a write's acknowledgment (`ack`, `ack_addr`, `ack_edit`): the
  position the write committed at;
- `as_of`, on a read's answer: the position the read was answered at.

A refusal carries neither.

The write permit pool lets at most `MAX_CONCURRENT_WRITES` (4) writes on
`/op` run at once. A write that finds every permit in use is refused
`503 write_busy`, retry-class, and nothing is committed (§HTTP status
codes).

The question what a landing would make is answered one at a time, by a
pool of its own, `MAX_CONCURRENT_LANDING_PREVIEWS` (1). A second is
refused `503 landing_busy`, retry-class (§Landings). The landing itself is
a write, and takes one of the write permits.

### Endpoints

| Method & path    | Purpose                                                    |
|------------------|------------------------------------------------------------|
| `POST /session`  | Bind a principal, bare or signed over a challenge. Returns an opaque session token. |
| `GET /challenge` | Issue a signed-handshake nonce for a principal (§Sessions). |
| `POST /session/close` | End the presented session; `204` (§Sessions). |
| `POST /op`       | One operation frame in, one response document out.         |
| `POST /op-at`    | One **read** frame answered as of a committed position (§Reading history). |
| `GET /health`    | Liveness, current log position, and the head commit's time. |
| `GET /chain`     | The commit chain's value as of a committed position, `?at=N` (§Reading history). |
| `GET /kept`      | Whether the board refuses to take back a published link of a type, `?type=T` (§The other endpoints). |
| `GET /events`    | Server-sent stream of committed positions (§The commit stream). |
| `GET /changes`   | The pull delta feed of committed writes, masked at the presented token's class (§The change feed). |
| `POST /blob/upload` | Create a blob upload, the PUT, declaring its length, with or without its first bytes. `GET` on the same path is the deposit read (§Media). |
| `PATCH /blob/upload/<id>` | Resume an upload from its offset; `GET` its progress; `DELETE` ends it (§Media). |
| `GET /blob?i=<address>` | THE FETCH: a picture's whole file, by the I-address of its cell. `HEAD` answers the head alone (§Media). |
| `GET /`          | The embedded GUEST READER, one self-contained HTML file (only in `client` builds; §The other endpoints). |
| `GET /dump`      | Deterministic world dump; `?at=N` for a committed position (only in `observe` builds). |

Every path above also answers `OPTIONS`, the preflight (§Cross-origin
access). Its `Access-Control-Allow-Methods` is:

- `GET, POST, OPTIONS` by default;
- `GET, POST, PATCH, DELETE, OPTIONS` on the blob upload's family;
- `GET, HEAD, OPTIONS` on the blob fetch's `/blob`.

Any other path answers `404 no_such_endpoint`.

### Transport

Each connection carries one request and one answer. A client opens a
new connection for each call.

Every final answer opens with three universal headers:
`Connection: close`, `Access-Control-Allow-Origin: *` and
`Access-Control-Expose-Headers: Skepd-Session` (§Cross-origin access).
That holds for every status and every route, refusals included, and for
the head of each streamed answer. Undecided: today the interim
`100 Continue` carries none of the three. This may change.
<!-- design: asked DAEMON transport B1 -->

Two answers are streamed. `GET /events` is one unbounded body (§The
commit stream). An admitted `GET /blob?i=` writes a whole file, its
`Content-Length` the file's size. A fetch cut mid-stream ends short of
that length (§Media, THE FETCH).

HTTP/1.0 and 1.1 are accepted. A request body rides `Content-Length`;
with none, the body is empty. A request that carries `Transfer-Encoding`
is refused `400 malformed_http`. `Expect: 100-continue` is honored.

Each route caps its request body:

- **8 MiB** on the frame routes (`/op`, `/op-at`);
- **64 MiB** on the blob upload's two body-carrying methods
  (`POST /blob/upload`, `PATCH /blob/upload/<id>`);
- **16 KiB** everywhere else, the family's other methods included.

A request whose declared `Content-Length` passes its route's cap is
refused `413 payload_too_large` before any body byte is read.

The two streamed bodies are the upload's in and the fetch's out. Each
runs under an idle bound of 30 s, renewed by any byte, and a transfer
bound of 10 minutes (§Media). Every other exchange runs under the
transport's three deadlines, 30 s each:

- a read deadline on each socket call, renewed by any byte;
- a write deadline on each socket call, renewed by any byte;
- a transfer deadline, one for the request in (head and body) and one
  for the answer out.

A request that stalls past its read deadline, or is not delivered within
its transfer deadline, is refused `400 malformed_http`. An answer that
stalls, or is not taken within its transfer deadline, is dropped.
`GET /events`, once open, is written under the write deadline for each
event, and under no transfer deadline.

The request head (the request line and the headers) is capped at
**64 KiB**. A longer one is refused `400 malformed_http` with the detail
`request head exceeds the 65536-byte cap`, before the body is read.
Undecided: today the cap is checked before each read of up to 4,096
bytes. A head whose end arrives in the read that crosses the cap is
served. This may change.
<!-- design: asked DAEMON transport B4 -->

The largest answer a client must accept is its route's:

- `GET /blob?i=` streams one file of up to **64 MiB**, the per-file cap.
- A `GET /changes` page carries at most **2 MiB** of entries, the page
  byte budget (§The change feed).
- A `read_link` list and a page of link values are bounded at 8,454,144
  bytes, head and body (§Links (raw reads), §The response envelope).

A frame answer on `/op` or `/op-at` is bounded by the read that makes
it:

- a delivery, by position or by identity, at `MAX_DELIVERY_ITEMS` =
  131072 items, and at 8,454,144 bytes, head and body (§Content &
  provenance reads);
- an endset or projection answer, at `MAX_ANSWER_SPANS` = 65536 spans;
- a compare report, at
`MAX_COMPARE_PAIRS` = 65536 pairs (§Rejection codes). The pair budget
is today's figure, and is set to change.
  <!-- design: asked DAEMON read-ops D3 -->

### Identity — modes, principals, credentials

A **principal** is a small integer naming an actor. Principal `0` is the
bootstrap principal, which owns the root of the namespace. Any other
principal is minted by a `delegate` operation before its writes are
accepted.

A **credential** is a public key enrolled for an account. It is one key
over one raw value: the post-quantum key, then the Ed25519 key. Its kind
is one of the two `ALGS` tokens (§The claim ceremony and credentials):

- `mldsa65-ed25519`: ML-DSA-65 + Ed25519, 1,984 raw bytes, the production
  kind;
- `fndsa512-preview-ed25519`: FN-DSA-512 + Ed25519, 929 raw bytes, a
  preview.

A key rides the wire as lowercase hex of the raw key: 3,968 and 1,858 hex.
A key is named by its **fingerprint**: 64 lowercase hex of
`SHA-256("skep-key-v1" ‖ be32-framed alg token ‖ be32-framed raw key)`.
Every identity surface below emits that flat form.

The board is always in one of three MODES. There is no `mode` member: a
client derives the mode from `GET /health`'s `auth.claimant` and
`auth.local_trust`.

- **UNCLAIMED**: no claimant yet. Only the claim ceremony's writes are
  admitted; every other write answers `claim_first`. The claim answers
  `claim_residue` over a second top-level principal (§Credential
  refusals). Reads are open throughout.
- **CLAIMED-PERMISSIVE**: claimed, with `--local-trust` on (the default).
  A bare session still binds, as any principal. A bare session's
  credential deposit, its write into the published world and its
  `register_node` answer `signed_session_required`.
- **ENFORCING**: claimed, with `--local-trust` off. A bare session is
  refused; only signed sessions write.

In either claimed mode, `register_node` is admitted only from the board's
REGISTRAR: the claimant account's own principal, in a signed session. A
signed session of anyone else is refused `not_registrar` (§Credential
refusals, the registrar's gate).

The daemon listens on `--bind`, default `127.0.0.1`. A bare session binds
only from a loopback peer, read off the socket whatever the bind address
(§Sessions).

**Ownership**: attribution gates. A write into a document's content or its
links is accepted only from the document's owner. The owner is the
principal whose account is exactly the document's account: the nearest
registered account prefix of its address. A parent account does not own a
sub-account's documents, and a sub-account does not own its parent's. Any
other writer is refused `not_owner`, with the failing address in
`site.addr`.

### The read predicate

**Reads are class-gated.** Every read answers through one predicate,
`readable(doc, principal) =
published(doc) ∨ principal ∈ owner_subtree(doc) ∨ grant_exists(doc,
principal)`. It is judged against the one committed state the read is
answered from.

- A guest (no token, or a dead one) reads published documents alone.
- A session's principal also reads every document of its own account,
  and of the accounts above it and beneath it.
- The node's principal 0 reads no draft through the accounts beneath
  it. Only a grant opens one to it.
- A grant opens a document to the principal it names. It opens nothing
  to a guest.

A grant is a `make_link` in the owner's doc 1:

- `ty` is the grants class, `1.1.0.1.0.1.0.3.90`;
- `from` is the content prefix: a document, or an account, which covers
  every document under it, those minted later included;
- `to` is the grantee account, or empty for every bound principal.

A revocation is a later grant whose `from` names the earlier grant's own
address. A re-share is a grant whose `replaces` names the revocation it
follows (§Links (writes), `make_link`).

Each of these slots names its one address alone and once. A link whose
`ty`, `from` or `to` gives one address twice is no grant and no
revocation: it opens nothing and takes nothing back. The `to` of a
revocation is never read, whatever it holds.

`issued_grants` answers which grants an account wrote and what each of
them is now (§Grants).

How a masked read answers:

- **A document argument you may not read is refused `withheld`**
  (§Rejections). Its `disposition` is `reorder`, and `site.addr` names
  the document. It never carries a `detail`.
- Every document argument of a read is consulted before the read runs,
  in declaration order. The first you may not read is the one named.
- A `doc_metadata` list is judged one entry at a time instead
  (§Namespace).
- An address no mint produced is never masked. It answers the store's
  own `doc_not_registered`.
- **A result set is filtered.** These reads answer only the links whose
  home you may read, and the documents you may read. They are
  `find_links_v`, `find_links_ftt`, `count_v`, `count_ftt`, `window_v`,
  `window_ftt`, `count_v_by_home`, `find_links_v_history`,
  `retrieve_endsets`, `find_docs_containing` and `delete_orphans`. Counts
  and pages are taken over what you may read.
- **A link address you may not read is absent**, as an address no link
  holds:
  - `read_link` answers `link: null` in its entry;
  - `follow_link` answers `{"err": "invalid"}`;
  - `project` and `discoverable_from` answer `not_a_link`. They consult
    the document first.
- **A delivery masks per ispan.** An ispan you may not read is delivered
  as a `withheld` item at its own position (§Value encodings). Extents
  are never shrunk.
- **A line read masks per ispan too** (§Content & provenance reads,
  `line_numbers`).
- The namespace reads (`next_account_prefix`, `principal_prefix`,
  `effective_owner`), `key_set` (§Identity reads) and `issued_grants`
  (§Grants) consult nothing. They answer a guest and a bound principal
  alike.
- `in_claims` and `out_claims` leave out a claim homed in a document you
  may not read. Their `y` or `x` is never consulted.

**Writes that read a source take the same predicate.** These sources are
consulted at the write door, before any content of a source is read:

- `copy`'s `specs[].source`;
- the origins of the ispans that `reinstate`, `set_arrangement` and
  `edit` place, the destination's own excepted;
- `version`'s `d_src`;
- `stage`'s `from`;
- every V-SPEC slot of `make_link` and of `edit_link`'s successor.

A source you may not read is refused `withheld`:

- Its `disposition` is `reorder`, and it never carries a `detail`.
- `site.addr` names the FIRST unreadable source, in the order the
  request states them. A link write's slots go `from`, `to`, `ty`, specs
  by index within a slot.
- An address-form or I-span slot (§Links (writes)) is not consulted.
- The destination's own refusals come first: `not_owner`, the
  credential refusals (§Credential refusals) and `published_target`. So a
  `copy` from a source you may not read into a published document you
  own answers `published_target`.
- An unregistered source answers its write's own refusal, never
  `withheld`. That is `source_not_registered`, or `ill_formed_spec` for
  a `make_link` V-spec.

In a link write, a link homed where you may not read answers as an
address no link holds (§Links (writes)). An `edit_link`'s `original`
answers `original_not_resident`. An `assert_sup`'s `old` or `new`
answers `endpoint_not_resident`.

### Cross-origin access — a scope decision

Two of the universal headers every final answer carries (§Transport)
are cross-origin: `Access-Control-Allow-Origin: *` and
`Access-Control-Expose-Headers: Skepd-Session`.

The CLASS-VARYING routes carry two more on every answer they give,
refusals included: `Cache-Control: no-store` and `Vary: Skepd-Session`.
They are `POST /op`, `POST /op-at`, `GET /changes` and `GET /dump`, the
blob upload's family and the blob fetch `GET /blob?i=`. Undecided: today
four answers made outside the routes carry neither: the refusal of a
request's method, of its form or of its size, and the answer in place of
a handler that failed. This may change.
<!-- design: asked PUB door B2 -->

The fetch's admitted answer carries two more still:
`X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox`
(§Media, THE FETCH). `GET /events` carries its own
`Cache-Control: no-cache` (§The commit stream), and `GET /kept` its own
`Cache-Control: no-store` (§The other endpoints).

`OPTIONS` on any known path answers the preflight, the session endpoints
included:

```
OPTIONS /op
→ 204
Access-Control-Allow-Origin: *
Access-Control-Expose-Headers: Skepd-Session
Access-Control-Allow-Methods: GET, POST, OPTIONS
Access-Control-Allow-Headers: Content-Type, Skepd-Session
Access-Control-Max-Age: 86400
```

On the blob upload's family and the blob fetch, the preflight names their
own methods (§Endpoints). `OPTIONS` on an unknown path is the ordinary
`404 no_such_endpoint`.

### Sessions

The token is **32 lowercase hex**. Send it on each call as the header:

```
Skepd-Session: 9f3a6c21d4b8e07a5c1b2d4e6f708192
```

A header value that is not exactly 32 lowercase hex is no token: the
request runs as a guest, and no signal is sent.

**`POST /session`** accepts exactly three body forms. Any other body is
refused `400 malformed_session_request` with a `detail`, and the nonce
survives. Such bodies include:

- a body with an unknown field;
- a signed body missing a member;
- a body with a malformed value;
- a `scope` that is not exactly `"content"`, or that rides a bare body.

*Bare*: `{"principal": 2}`. It is honored only when all three hold:

- the board is not ENFORCING (§Identity);
- the peer is loopback;
- the request has no `Origin` header, or one in the **bare origin set**
  (§The claim ceremony and credentials).

Otherwise it answers the one 401 below.

*Signed*: `{"principal": 2, "nonce": "<64 hex>", "origin":
"<origin>", "sig": "<6746 or 1460 hex>"}`.

- `origin` is canonical: lowercase `scheme://host[:port]`, no path, no
  trailing slash, the scheme's default port omitted.
- `nonce` is 64 lowercase hex.
- `sig` is the hybrid signature blob in hex, of either case: the
  post-quantum signature then the Ed25519 signature, both over the
  signed bytes below.
- `sig` is **6,746 hex (3,373 bytes)** for an `mldsa65-ed25519` key, and
  **1,460 hex (730 bytes)** for an `fndsa512-preview-ed25519` key.
- A `sig` of any other width is the 400 above, and the nonce survives.

*Scoped signed*: `{"principal": 2, "nonce": "<64 hex>", "origin":
"<origin>", "scope": "content", "sig": "<6746 or 1460 hex>"}`. It is the
signed form with one more field, `scope`, whose one value is the JSON
string `"content"`. It opens a **content-scoped session**, whose
credential-typed deposits answer `credential_refused` with
`content_session` (§Credential refusals). A signed body without `scope`
opens a full session.

The signed handshake starts at the challenge:

```
GET /challenge?principal=7
→ 200
{"nonce":"<64 lowercase hex>","principal":7,"ttl_ms":60000}
```

A nonce is issued for any principal. It lives 60 seconds (`ttl_ms`) and
is **single-use**; a 400 leaves it unspent. At most 4096 nonces are live
at once; past that, the oldest is evicted. A malformed query is refused
`400 malformed_challenge`.

An unscoped body signs the v1 layout

```
"skep-session-v1" ‖ be32(|origin|)‖origin ‖ be32(|nonce|)‖nonce ‖ be32(|principal|)‖principal
```

and a scoped body the v2 layout, the same three fields and then the
scope:

```
"skep-session-v2" ‖ be32(|origin|)‖origin ‖ be32(|nonce|)‖nonce ‖ be32(|principal|)‖principal ‖ be32(|scope|)‖scope
```

Each layout is over the body's own strings:

- `principal` as shortest ASCII decimal;
- `scope` as the body's own `content` bytes;
- `be32` as the 4-byte big-endian byte length.

A signature over the other layout fails as any bad signature does: the
one 401 below.

**Every handshake failure of the credential, bare or signed, answers one
transport error.** It is permanent, the same bytes for every cause, with
no `detail`:

```
→ 401
{"error":"session_rejected"}
```

**The one exception, by status.** A signed body naming a principal whose
own account sits at or under a prefix the operator has blocked answers

```
→ 403
{"error":"prefix_blocked","record":"1.0.1.0.69.1"}
```

`record` is the version address of the takedown record the covering
entry cites, in the registry's global form. Where more than one prefix
covers, the entry is the longest prefix's. The nonce is spent, and the
403 stands until the operator lifts the entry.

Success answers the token, with `principal` echoed:

```
→ 200
{"principal":7,"session":"9f3a6c21d4b8e07a5c1b2d4e6f708192"}
```

**`POST /session/close`** (token in `Skepd-Session`) → `204`. Closing a
live session sends no signal; an unknown or already-dead token answers
`204` **with** the death signal below.

**The death signal.** A token-accepting route presented an unknown
token, or a token whose session has ended, answers with the header
`Skepd-Session: closed`. The token-accepting routes are:

- `POST /op`, `POST /op-at`, `GET /changes`, `GET /dump` and
  `POST /session/close`;
- `GET /events`, the header written once, on the stream's head;
- the blob upload's family and the blob fetch `GET /blob?i=`.

`GET /health`, `GET /chain`, `GET /challenge`, `POST /session` and
`GET /` are token-blind.

A request with **no token** runs as a guest. A read answers at GUEST
class (§The read predicate). A write is rejected `unauthenticated`
(§Credential refusals).

### The claim ceremony and credentials

Credential state is written through the ordinary link surface; no write op
of its own exists. A **credential deposit** is a `make_link` whose type
slot names one of three reserved credential type addresses:

| Kind | Type address | Deposit shape |
|------|--------------|---------------|
| enroll | `1.1.0.1.0.1.0.3.1` | `from` = the record's positions; `to` = the subject account (one address); homed in the subject's **doc 1**, or its delegator's at the first seeding |
| retire | `1.1.0.1.0.1.0.3.2` | the same shape, homed in the subject's OWN doc 1 only |
| claim | `1.1.0.1.0.1.0.3.3` | `from` = the claiming account (one address); `to` = `[]`; no payload; homed in that account's doc 1 |

Deposit slots are **address-form only** (`{"addrs": […]}`):

- a credential `make_link` with a V-spec `from` or `to` refuses
  `resolved_from`;
- a credential-typed `emit` always refuses `emit_not_make_link`;
- a credential-typed `edit_link` always refuses `resolved_from`.

A credential link homed in any document of its account other than doc 1
refuses `not_doc_one` (§Credential refusals). The deposit class the insert
door tests a declared deposit against holds enroll and retire, beside the
registry's rows. Its members are listed at §Registry under §Operations.

The records themselves are plain content. Write the record's bytes into
the home document first, as ONE atom, so one address names the whole
record. Then deposit a link whose `from` names those positions: the record
is their bytes, in endset order. Every named position must be in the
home's own space and occupied. A record is ONE JSON OBJECT of at most
128 KiB (`MAX_RECORD_BYTES`), admitted only in its canonical encoding:

```
{"type":"skep-enroll","keys":[{"alg":"mldsa65-ed25519","key":"<3968 hex public key>","anchor":true,"label":"<label>"},{"alg":"mldsa65-ed25519","key":"<3968 hex public key>","anchor":false}]}
```

```
{"type":"skep-retire","fingerprints":["<64 hex fingerprint>"]}
```

- `type` is the record kind, byte-exact, and agrees with the link's type
  slot.
- `keys` (or `fingerprints`) is a non-empty array, in the record's own
  order.
- Each key entry is `{alg, key, anchor, label?}`, in that member order.
- `anchor` is a REQUIRED boolean marking an anchor key.
- `label` is OPTIONAL: present only where a label exists, never empty,
  never holding a newline, and at most 128 bytes of UTF-8. A longer label
  is `bad_record`, as any other grammar fault is.
- `sig` is optional and canonically LAST: THE RECORD'S OWN SIGNATURE (the
  record grade, below).
- `alg` is an `ALGS` token, matched as bytes, lowercase. A record naming
  any other token is `bad_record`; there is no classical `ed25519` token.

The `ALGS` tokens are two HYBRID kinds. Each is ONE entry over ONE raw
value, the post-quantum public key THEN the Ed25519 public key, with one
fingerprint and one label:

- `mldsa65-ed25519`: ML-DSA-65 + Ed25519, 1,952 + 32 = 1,984 bytes,
  3,968 hex. The PRODUCTION kind, marker tag `1`.
- `fndsa512-preview-ed25519`: FN-DSA-512 + Ed25519 under `fn-dsa` 0.4.0's
  pre-standard format, 897 + 32 = 929 bytes, 1,858 hex. A PREVIEW, marker
  tag `3`. The daemon refuses its ENROLLMENT unless launched with
  `--allow-preview-keys` (§Credential refusals, `preview_key`).

Tag `2`'s token, `fndsa512-ed25519`, is RESERVED for the final FIPS 206 +
Ed25519, and has no kind.

The canonical encoding is:

- members in schema order;
- no whitespace outside strings;
- lowercase hex;
- the shortest JSON escapes, and no others;
- no byte after the closing brace.

A record is admitted only where its bytes are that encoding of every
member it carries, `sig` included. The daemon refuses an unparseable or
non-canonical record up front as `malformed_payload:<sub>` (§Credential
refusals).

**The record's own signature: the record grade.** ABOVE THE CLAIM on a
claimed board, an enrolment or retirement record carries its own signature
in `sig`. It is the hybrid signature blob in hex, as `attest` carries one:
the post-quantum signature, then the Ed25519 signature. It is 6,746 hex
under tag `1` and 1,460 under tag `3`. The record names no `alg`. The
daemon tries each candidate key whose row's blob has the `sig`'s width,
under that key's own row. The WRITING HAND's key makes it over the entry
frame under the `record` grammar,
`framed("skep-entry-v1", [alg, board, account, doc, "record", body])`:

- `alg` is the signing key's token.
- `board` is the head document `H.1`'s `(position, chain)` pair, as the
  forty bytes that the entry frame's `board` row gives (§Credential
  refusals).
- `account` is the HOME's account: the delegator's for a genesis, the
  subject's for a holder act, never the acting session's.
- `doc` is the home.
- `op` is the token `record`, a grammar token that no wire op spells.
- `body` is FIVE rows, in this order:
  1. the link's TYPE address, as an address-form slot row of one element;
  2. the link's `to` slot, as an address-form slot row: the subject
     account, EMPTY at a targetless kind;
  3. the `replaces` row: one length-delimited group, EMPTY, since a
     credential deposit carries no `replaces` member;
  4. the LINEAGE row: the same form, EMPTY;
  5. the SIG-LESS CANONICAL RECORD, the record with its `sig` member
     removed, as one length-delimited element.

`from` is no row. The hand signs at THE GRADE THE ACT NEEDS. At an
anchor-grade act it is an ANCHOR of the set that opens the home's account;
otherwise it is any enrolled key of that set. The anchor-grade acts are
the `anchor_session_required` cases (§Credential refusals).

The client inserts the atom, then deposits the `make_link` naming it.
Neither carries `attest`. The daemon VERIFIES the record's `sig` at that
`make_link`. It composes the frame from the stored atom and the link's own
slots and address. The candidates are the enrolled keys of the set that
opens the home's account, as of the link's base. At an anchor-grade act,
only its anchors are candidates. A record with no `sig` answers
`attestation_required`, and one no candidate verifies answers
`attestation_invalid:<cause>` (§Credential refusals). At or below the
claim no record is checked. The ceremony's own genesis record carries no
`sig`, and the claim deposit carries no record.

**The keygen-from-seed rule** each tag names. ONE 32-byte seed, the paper
backup's 64 hex, derives both halves of a key. Each half's own 32 bytes
are

```
half_seed = HKDF-SHA-256(salt = "skep-kdf-v1", IKM = seed,
                         info = <alg token> ‖ 0x00 ‖ <half label>, L = 32)
```

with the half labels `ed25519` for the Ed25519 half and, for the
post-quantum half, `ml-dsa-65` under tag `1` and `fn-dsa-512` under
tag `3`. The Ed25519 half's 32 bytes are its private key. The ML-DSA-65
half's are FIPS 204's ξ, its keygen `ML-DSA.KeyGen_internal(ξ)`. The
FN-DSA-512 half's are the one 32-byte draw `fn-dsa` 0.4.0's keygen makes,
and nothing else. The raw public key is the post-quantum key THEN the
Ed25519 key's 32 bytes; a signature blob is the post-quantum signature
THEN the Ed25519 signature's 64 bytes, both over the same bytes, two
fixed-width fields with no length prefix. The vectors: the seed
`000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
derives, under tag `1` (`mldsa65-ed25519`), the key whose fingerprint is
`8c7d0b0e21969ffa5039ccebce2c857614740c3be9498ab8c697bc9320c30623`, and
under tag `3` (`fndsa512-preview-ed25519`), the key whose fingerprint is
`d38e5be29f0c62fe1a51cb09d00250ea18bfd2ba799536c0596077d1d1d65fca`.

**The signing rule** each tag names. A signature is two signatures over the
same bytes, one by each half of one key. It is good only where BOTH pass.
One half's pass alone is no signature.

The bytes are the framed bytes themselves, whole: the entry frame for an
`attest` or a record's `sig` (§Credential refusals), and the session's
layout for a session's `sig` (§Sessions). Each half is handed those bytes,
and nothing before them, behind them or in their place. No hash of them is
signed.

| | tag `1`, `mldsa65-ed25519` | tag `3`, `fndsa512-preview-ed25519` |
|---|---|---|
| the key, cut | the first 1,952 bytes are the ML-DSA-65 key, the last 32 the Ed25519 key | the first 897 bytes are the FN-DSA-512 key, the last 32 the Ed25519 key |
| the signature, cut | the first 3,309 bytes are the ML-DSA-65 signature, the last 64 the Ed25519 signature | the first 666 bytes are the FN-DSA-512 signature, the last 64 the Ed25519 signature |
| the post-quantum half | FIPS 204's `ML-DSA.Sign` and `ML-DSA.Verify`, the context the EMPTY string; never HashML-DSA, and never the internal functions, which take no context | `fn-dsa` 0.4.0's, with no context (`DOMAIN_NONE`) and the message unhashed (`HASH_ID_RAW`) |
| the Ed25519 half | plain Ed25519, RFC 8032 section 5.1, which takes no context; never Ed25519ctx, not with an empty context either, and never Ed25519ph | the same |

To check a signature, cut the key and the signature, and hand each half's
library its key, the framed bytes and its signature. Under tag `1` two
ordinary libraries do it, one for ML-DSA-65 and one for Ed25519.

- Skep's signer makes tag `1`'s ML-DSA-65 half by FIPS 204's deterministic
  variant, so one key signs the same bytes alike each time. A signature
  made by the standard's other variant verifies too.
- Under tag `3` each signature draws fresh bytes, so no two are alike.
- A signer verifies each signature it makes before it sends it. It sends
  none that fails, and does not sign again.

**Where the Ed25519 verify differs from RFC 8032's**, under both tags:

- It is STRICTER on the equation. It takes `[S]B = R + [k]A`, and refuses a
  signature that passes only once both sides are multiplied by 8, which
  section 5.1.7 allows.
- It is STRICTER on small order. It refuses a signature whose `R` is a
  point of small order, and each signature under a key half that is one.
- It is LOOSER on the key half's encoding. It decodes one written in a
  second encoding, which section 5.1.3 refuses. The bytes hashed are the
  key half's as they were sent.

It refuses an `S` that is not below the group order, and an `R` in a second
encoding, as RFC 8032 does. Tag `1`'s ML-DSA-65 verify is FIPS 204's,
neither stricter nor looser. No final standard states tag `3`'s FN-DSA-512
half: its rule is what `fn-dsa` 0.4.0 accepts.

**Tag `1` is NOT the signature of RFC 10073.** That standard's
`id-MLDSA65-Ed25519-SHA512` has the same two algorithms, in the same order,
with a key and a signature of the same lengths. It signs other bytes. There
both halves sign a fixed prefix, the pair's label, a context with its
length and the SHA-512 of the message, and the ML-DSA-65 half takes the
label as its context. Here both halves sign the framed bytes, and the
ML-DSA-65 half's context is empty. So a program for RFC 10073 calls a good
signature of skep's INVALID, and skep refuses one made by that standard.
Nothing in the key or the signature shows which of the two it is.

**A tag's rule may still change in place**, tag `1`'s and tag `3`'s alike:
what it signs, what it verifies and what key a seed derives. That ends with
the first board that is to be kept. A signature made before such a change
may fail after it, and a paper seed may give another key. So do not claim a
board that you mean to keep while this paragraph stands.

**One worked entry** under tag `1`, to try a checker on. It is a grant, a
`make_link` from account `1.0.2` homed in its published doc 1, on a board
made for this page. Its key is the one that the seed above derives under
tag `1`. The row, as `GET /changes` serves it (§The change feed):

<!-- wire: worked row -->
```json
{"at":517,"attest":{"alg":"mldsa65-ed25519","sig":"d1fdf35d26d126d834b2e018e580efdf392fc08f813021593f2d707c70bc0c8c247e8acc129fbd83301a7580f3f9648d77cbcc1989d4ec2cf4278dea7811f689dd0dddcab23d215ec73706b5d62d3ae76cc84fabbaab29a789bf83b946bfa3133749a61462635f47c26d6bf5cae05c401ac2809dc3ed301f7a4a8bb747794d75bb21643a5068afe5613345e09ed3235331cec523d7962876b27d000f758f4a9cf925eafcde2e29fdef8de5c0930841ffed39b09a084ebe91acde4342ec3c7c74f8051830e9cb2dd353cf40be79852b4d1869c3b614395ccf5895cb5181aa7583ccf8c86a346119eba19ca0eb4988d6a9c80be4668f1bfea83cbc0c6edc537e15a68076711f296ab86fd84612c50fc43ea40f54022ab13ca1e8af3dde5b39d0fdfec109ba8957f774dc7d1799b682b00047c5b38dd30e6df0575cbd481c1e895c33baaf6af2cd781386b3648851478ab381b5ac09075d1d22b5aa655194c26891594912432db07ec104b9e20705a4c10ea68ad59b8f55746e3a73f5928c080c1491727790424bc2f7e17def633d9d85e754f9e68e04ef07e57f66aed4e742956a089fbd33ecddce3d1530460b61ced9cd2f6781f4fe2ef0d43072607e2485f8f5ad26e83f4fa935787c2992c1b5cf7a36bc1c03585900d549ab1e21bb2d23364acdfe3baa1ac845b46a639e50490505dc0f428d5ec55aa893cf5d32fdd606c4d97618e3c800fd9dd59cd46f86486091ab07612ff5388ac0c23cc901f0e118c7a56a081f12ec16b03351465cbc574ee05e2a342ee779158d47b5bd42618d5dc39db478ff064b7c49d4796311309d806953fa39c89bee1ee68f730eb889f1b70fd49418ffcc3151fd07ef4c7bbb1f5b285a4cf7b2467725607e9428c112b924467c8f742b79ba44c60b69f600585f0d06a5de78c8bb5e1f0c16235c2a44da966debe81f6dc8d9de5c7062f2cc9d8ae389682de40748d3edbf4bd3e2035ace204ea0ea4cf9ce281ecbf8cb1b08535383c33776da8614cad603665076d9ce8b547cf5871c5ba105bc969d1697fd60dd293f5126b4ce60b4b842ad09e4af606004d8b50982304f9005bb131fef1a466fb4ce5e69651f8bc64b2822ccdaadb355b23be8e06f72642953a66c73d94df644661cd77d527ed31eeb188aee7aeb033cb4bce44a28825d972d2f2e8a7bafe20db30e6132f9bf893cd9d623201c6cd48ca6a1f5077c1d5b9671a8775e3d9e31a81717b04478199211dca87318c95b9d786a022c5232ac99c4c595a1efb813265cfde1ef07bf5d2248f54adc8b307c1728a2c2603d91afd2cf21881ed80fca6afb79f3dd2bb54fd783bfcefc4542c8f24be6f5650cc056513dce71d87ed2bbf970edd6210ce0ad8f9c0a56e99d2e316dff1bd5f4aa08c0288abb3da8ca79491c1e8047c46ce0384234ded84025f89f1db37dcfa9ba622c36ec48a43e5d72bfd2c6a0aa348e763dba09242dafcfd23983c6ad44223de4e6aeff0e56edb2c33b20d7ac6cc09b0705dcd33d065f060375b3edcc4bd4fdc668deb18c7275b7be894bbe3660dd2803075303a27ec6e84b31e3ec2d692ad2a93365656507124c4a34104ad0d50c8b32e76c660080a01982f354aaeda59d0e0848a2b7d2e571a2887454b8b93b5c73775c775c5d8b1966a7f2ca3cca496c0e9ed42bff6d713099618309de1f393aa16ef0006c825f4ea55434aff060be7a5631be87a4c611fd371525134bf252b68d90ed9e0de817b2b038a2e526fae8fdf715795d0d7adf7f892ef62ba57f24602387d002f3ca539f92c1f7315b487602f324f84bfd6929bb99c3d62710901244fdbdadb86fae6e100e81d7d80db2c737cbd0f9485bb391bc6503142a2db14c80e6885128d52823935e2bbdaea2bd8a3f39da0b15364f036da9d92f1078d35c5286b2b4f4b9ad758f3aec7d1db3f79d6b332dcf65fa663af01c28daeec5c18f37580d545de5ababc3c254aa729de3e79fb64a050634a2104e3ff312fb64eef268dcc8fecca9eec58842b5f1b64373bccbad3cd042744464b73873be2d1b6b98b9efcb85f8f09d4603e264f96b119469f39b0bc7f1676cf73b7d70de54592f6db576187b1472561071d03b7e730328955df9cf344393fd339d99788cdcddff8140657006c05048d9f1be7eaae2c6bc462955d1a58c15ef1b25fa2802945da42d8c55b340ef62cba8f6bc5d1232e29f9c75a77128334c87d756f70b0b8dee22a0947c39693876ebc456faac96ae765ae9bcd0de66700a85cd949dcf093a63ab1f9a2d2c88aed9205224b7f3f793169601089f24d437c85eafb0245b0cd6f1b48264096a01e93a0aaee65c2e495364a95806ddfaf1399f5b70af1c109f9594a64b98b896c6d5168b7c50173d1f5962517b02dce3acd9b2494627d525fc6ed51e7f31d55895e2df23f8559dc2c3dad386b00b07ea701d854be67859de4524e93116bdc0eaf84a526695894110aff4fa8bfe01837e3d7f99f067b0acb057cc6f9b98e221fcb5dd82788c6f94bfb676dd35d948a46ee11265b6c04c7045a2eeece14a21428935fff717b1c622732b250a21b82b4c040e5a99ef3d843e877df627c05c56b75e019780e6a065ad3148085d8c12eb5e4b793edd12f3af9b6ff005b8feb289c695ecf201c28c27a46fe3cfef65715cb6bdbf0d5f4631d4852d792aafb58e5b563bc6c51f4458376367747ca9cbdde342bc55b28e1d7a78f2a8a0dc61e9dfbfa38395a36239b0c3044b4d31a23b82798c4322cadc4a2b6864b39bc884af79e8fc18ce6ddd38c349daf20bef9c9f80e2c7c8a75f11cf308da4a833ad2b75f81dd21a58fa2ada2fd669508db678cf9d0a087fc2d8f7cbad7d7f627c5f54258f8341ad56c41b3da0996e00254702253116cfdb335d3edf53be4915051b0f74b4ed1957d6b16002add89b033fe43c9506683dcceebf2d35438627caedf934046b7f7ed825c12ddf2ae0d3e42af934eeac4cc0b356cbe265dc4da806d83478b7b3edaa1d64a393f0125f21e2eb506e658c8b0ace25cf93423e158f3cf507cca4e8f94272f44e814164fbf7f19c269bdb1c42c86f6f7497666047ccf379fa763c30633427c2024fdf0437ea462f1577f277ca84e30fba2862b634f718a975082a2f26ee47373792e02ab5925a902acc9eea3836b7a941d36deac1d3df1cefe0667d724b8319de2ff9237e10f08a54c87653cb148a74141374bc662052178e4ac46d6808d5fd7aefa60542e88b11f7dbed1b9d5d53bc06da6f71f140dcb3c0a7faa4e2aa616fc39118eab3a2aba4535b1341fa43b98e3fe8118f7b28b98db744035b089d96db2ea8d632cdbd0e3b164fde46c82c95af94f7f51e02ee30ed7bb171bc06beaf5e4cc1b3b7a8f6375f69efa6a00939704f600ae5c1e0fd10550e8844ead8cc449b211f53e6382929b4e84b32f2f40e9fbe2a6208c4719219d508b586e268a4974a5d83006bf41548c4762f3a90c116ef4446f83356b487c256628da5b825c3d6cca416c4654262b1850f54fc9e6269e36f794f1f87dbba013b00e7c84a81224a2f091aa1d417795a88167514fa62b57641f763ee334d6e888f5925551636d051e1e068feffc4d7b459bb852742d6ecf4883264ba8ef13a3501cabf118a738aaa5b6fe697a1d143e76b9eba43caba04beb120d76e9dc15a66148c0b19da4bdcecce97026d18583cb08a09b3ee6c239cc4cfb91f3fbbf7f6d35686f57eb627cc0770d3cc8d973e3c95604beaeb8ede24cb3a3443d2717dccbd7cf374dba6e4a7875bdab1cf8e941d8faf5f824073fbd9098e8bf571080af8f6cd8f138ee75c23e5bd3767ebcdc7dfcd4335ea80d860b1d2aa843f59e61c705ac7aaab5012465adadff7b8d4d36d0e8884b6bef1127d8238a1c4be59c4571719abdfbbd5725758d45c799e98f8673a63aec329832e1d42d3b568284f9d627e3ff9a70e279552de93a6ab920ce142f54e552f050fd403dd2f5095d2b2c378e5801471972e0ce4db37effe5261b3d03d1aaee2cb319726239a5cfc943e6490d407141ad4aaa7820867667b6d495bd908e29b678651d0c2c42f6af965889c617733964cebc29a51ddac2c448534f61dea9f58ddbe928d2f5040ba67ef5a6f90dbe310a2bda713dd343c81704527ed09d9d09640c427c62583ec1781f50b412edb1daf95c2b680ae6365de25efb1898071e8045a61e71d2b9476a70c1f45711b6c52dcc2a0b6c9f19306454d4836bd78ef58c5d4b1030d7f93fce22f6e29909d9ff5871664361fac1acb71f68ce76fdda704d34a449d789c142d181704ea520f7480a8258fc224bde81403ade36afc21d71047be86fc402b479aa91b48b20dd066416d4ded11e537e5a06d56bc9874db9697f22eae475bdc88f54616012a44b4fd8cc647ebe8e7ccbc4b287108042760acfbd674e16ca6c4019c930d58c7675936309bd6aeb54b37ed1f12c8faaa82ce9e53f4dd5a022bd4a14b4d9a7b9b28ded277b0552d595ad5a78080d8ccf6a6616627604ee7aeedc5898bf481ee9a6bf517747bdb3811435b80cb0a6203e2ea1aec44ad44976905810c2dcfcf87df505dd0b9bc4ab44d88dd000a243df10306080d3e8a91c7de449aa0d4598dc8d0d2e9f5070c37597e949be324859cf4000000000000000000000000000000000000050e12192125eeb842e4c35fbbc6ee57aac8e0f7f6253678ef8fe308553937b8c9d5e71f457156f425b7a2489cf8ff2f2e737b7bb7ef82435bd0c60ff4714ce560974806f706"},"docs":["1.0.2.0.1"],"link":"1.0.2.0.1.0.2.1","op":"make_link","time":1798719526306}
```

What is put together to check it, as JSON. `board` is the pair that `H.1`
records (§The other endpoints). `account`, `doc` and `op` are the frame's
own. `body` holds the link's three slots as the store holds them, each span
its start and its width, and `replaces`, which the write did not name.
`frame` is the framed bytes and `key` the account's key, both in hex:

<!-- wire: worked parts -->
```json
{"account":"1.0.2","alg":"mldsa65-ed25519","board":{"chain":"01e12fd991fb2bb04770b009636f3c77a65cdf31e4c19d0c554d27bce3c4734a","position":494},"body":{"from":[{"start":"1.0.2","width":"0.0.1"}],"replaces":null,"to":[],"ty":[{"start":"1.1.0.1.0.1.0.3.90","width":"0.0.0.0.0.0.0.0.1"}]},"doc":"1.0.2.0.1","frame":"736b65702d656e7472792d76310000000f6d6c64736136352d656432353531390000002800000000000001ee01e12fd991fb2bb04770b009636f3c77a65cdf31e4c19d0c554d27bce3c4734a00000005312e302e3200000009312e302e322e302e31000000096d616b655f6c696e6b0000005c03000000000000000100000012312e312e302e312e302e312e302e332e393000000011302e302e302e302e302e302e302e302e3103000000000000000100000005312e302e3200000005302e302e3103000000000000000000000000","key":"fe8d7c3df33d5c90e5637b26c0bce2e32953eeff24902f63eedb2bb119430ea3d5d96bc7a7392453a8ce80b96dfd4d701096faf0d31d2a7e705a61ffdb938c00440f17d70aa51ed549ed4f04a06b897bfa3a7e67a26593fc36b61e4719af6de1b7d79d7bf6ee8f114dd8e69f361b912288e4e7edc23a4b989a4458e2d20a5872aabd6c578b3087c56a0f2552d61d1fc1da373e50beb51fcfd05821b8d7b89873e88192c578e0a12b60081ddd0ca9776a146bda00b52de3022f69254a20abd74ea4e0ddd3691ec071567f5a91ec5fba115dcfaf2646f1a4b1ee3af2ff21819b3f93a3b99c90db0df18101636cf93af0f237fbad1183272527357d52db5de0bf49249a492327ca7915c107037d8b1827f02e88064b6b52456f78bd59118303ea0b6d94f8eec4d995a336efbf50a0ba5c95ef61f2d6fe04c5358d4e19645226ff60cd2bb51d88ab80a02c1787f4d20ad07a71c86b63eb17ae4490bcd5bef66c6fc2fc6999f336832b94cbbfd932925cdf062dbf95811f101c9e7a02efd33910fd4dd92ce59f7f000212484a39857690e3b3a2399d8c053183570ba48d5f7f704407358069c12e49442042c8dc4853626efd7abfe0053921fa11b9b3dbbd8655f098453ff1b4864a3580895b785e0f8fbba71dbcea6b588407ba1a25ab025ef2c50e07952b1e0bc6cfd0a2191dba4fb654e18bb03bbe9692d536c77162eac6283bc2370f5ecda29dcf8be859cb97af1d9cdb6194662c70ab1942f8954cb7f73e5fa2e6a5873d379fb424749a1609a830f19eb8c0bf8b937e65944114e354cf86677f325ea126aaf670aa3bb74a65151afe182d3f674988cdb19d5550b06ef2b789fb97d5b476954eacbdbe2bdfbf9dd5ee1951ea1272e99bb639aeb045ce56b5023b028daf9a1f447a5594781e77be28bf29dae11f79174152923d67d54bf136298783451421b39e582e87a7541c402097d987c24785b060b9f4e151074515379b8755b22a87773844857581d6b43ba5493410a1cac7a384c50fb3c5c278219dd9200cd9dd2736142b2bd97f8b96eb1bb6051d62f0ba33572e98d702fc456d5afc5fd95bba57f51c785456a27c7a384085cdb314069c82118a279c8475372d5bacae0226ce4c72d23b8abe2ba2e6187c1f3d3e76fdcb5668cdd3d657500a0876f9b214ee67d5d964461a3b5eeae66ae70b75af9d92712c15e29d331c2aea0f71e0611b3a33560a17bd9ae59fa5a6eb8da1eae4e3caa07ad67e2b926860eb0c1d73af43f6bb0a7de02c7e91acaaed4c683842b286b3e7ec7a54c27c9cd940fdb02fe7d3d0fe5afc230b64ab814a176f676570e6c7ad6f83c4de955617c63e3697eed27f8b8fb601f8607eb634d91e2e424b97d9c7fdfa0ed94b87a9ed8b6f862a7e1b59a9d48f10ab3ebada1d367effeea1c51a650237fd43c21ae7c8ac8bbf9421144cab31de807c313aed15a5bfe4ed1aa9a004baa5d387561ee4f8628f4ab4de8b989a0590fc8b3b2522addb2c3c16df43572db2ee523390238ab57b8108368e5ef7eb475c5d56fc0b91d268cee279304c758ccb7637f87f899004fca2e37f36cf34098f1ce1d20386d80a60054cedf619922f66b030fb84873be7ad727ebce336275ad25169cae750e2e7cb71229cb3ab2022193a99062aa9c57053f181e993336236cbea7edc3325b070ca6925c822964e1ee55a30b64ab104efca66e814ef968f6ee21d7b9ae105c6157d3c3a1b816e9db885e648b193a3420522f01511da5ebeb9bca57f4c89f6b12f513e0c4bde391d6b82ad6c83ffd9acea7a0ceaf8eab2a8a252392ac127c32f1bc4024a1e5e11459bc4e79309d3beed89b3611bc559d0b2e8958043331c1e5c7c39899a64d53d4cd419ddc7abfff6b21ee94ceb0fcc8ffa9017190cbc50a00ed422886a478d00311524ac4991e6c1dbc33baa296e89c628508bdb568d61906e815f8dcfc5e4236334a2fb6d5e3d2322ff1e710367a9ef912f3bd8887dd049a01a77fb47730cd2f73dd42ef82affbb58bc2a4ea20dfbe10fc4ad9a9521da88519df789a09778a9ae9294ff9ad072b3457827fcbcce61bfd412408de9a8c2c9cfe84502948c0fa1269e773355271ce5110b409e1a6a7109a7ee0df3819fb57c10e0dc7e40f812db1fbfff1d92676753564b732fe6f7a18183ac329de6e45ef5fb443c2064d20fb47cdad3ccd48eb74b2c8321096a3a92aff1c5f0c043e785a9c7320166bdc1272b5cd59fa3f0dab9ec2c582f8c9dd10f5543cdea1abcb121e4abe6a9113dc675a7d33e82052a4ba7b6575a6a2f799a6b396d3eb8758afd9afc737cd2f5359d718253e0aac53db3ca4763dfc05704834b070ed3addf6f0caa4082dc48a694471ab7438d24c49ccd55847fd79d0a1abee21a769e8a4ea5e74c4d51fe32fb3ef999fe4d666c43ce685584b058689444a57b9e2e214418b2b930c5696b1876f30cfa3e3369b067db12ecb7483cf51538b9d0e492de2d1c987f4e8bf64444e6f35db2a77c5a652f3bdc0ea3e144c7f9796522fab4a6698d391f44adc93506ec308fcc4976bceef76d97c69c210b5fa44c5db27bfd5275d0ac40d7272a354673b8eb8e0cfb3d6dc23ec34734621633755186f2bd2808c6776d7161c37c938cb5678beb6948f61f29bf7005dfee0c51302577babd7f042c6aa026978c5c8a85c8cc362875efb08e4b262d2707a89f57c56ad8e34769beaa8fdf48fb98b14561fd7e264a00e196b342828bf2c0493ccddd3850e18fec0333cde130ef18d50c82b73e56a895912f384d41963e046ef86f160e423f4e","op":"make_link"}
```

- The frame's members are those of §Credential refusals, and its `body` is
  `make_link`'s (§Links (writes)): the `ty` row, the `from` row, the `to`
  row, then the `replaces` row.
- The signature is the row's `attest.sig`. Both halves pass over `frame`
  under `key`: the ML-DSA-65 half and the Ed25519 half.
- With any member of the frame, the key or the signature altered, it does
  not pass.
- The row's `at`, `link` and `time` are under no signature. The board says
  them.

**The ceremony** is the unclaimed board's one admitted write sequence,
worked end to end in §A first board:

1. `delegate` from principal 0;
2. the home mint, `create_new_document`, which becomes doc 1;
3. the record's `insert` into doc 1, declared under the enroll type
   (`deposit: "1.1.0.1.0.1.0.3.1"`, §Arrangement);
4. the genesis enroll deposit, its `ty` that same type;
5. the claim deposit.

The claim deposit flips the board claimed, for good. It is admitted from a
bare session too. Its refusals are at §Credential refusals:
`claim_residue`, `already_claimed`, `claimant_keyless` and
`claimant_not_top_level`.

**Origins.** Origins are configured at launch (`--origin`, repeatable).
Two sets derive from them, and `GET /health` publishes both (§The other
endpoints):

- the **bare set**: the configured origins and the three loopback defaults
  of the bound port, `http://127.0.0.1:P`, `http://[::1]:P` and
  `http://localhost:P`, in every mode;
- the **signed set**: the bare set while unclaimed, and **the configured
  origins alone** once claimed.

A board claimed with NO `--origin` has an empty signed set. **Every signed
session is refused** (the one 401) until the daemon is relaunched with an
origin.

**The preview-key setting.** `--allow-preview-keys` is off by default.
With it the daemon admits the ENROLLMENT of `fndsa512-preview-ed25519`
keys. Without it, every enrollment record naming one, a genesis included,
is refused `preview_key` (§Credential refusals). An already-enrolled
preview key still opens sessions and signs entries.

**The node prefix.** `--node-prefix 1.N` (env `SKEPD_NODE_PREFIX`),
optional, names the board's full node prefix in the registry. It is a node
address under the root `1`, such as an org's `1.3` or a subnode's `1.3.2`.
It is never the root itself, and never under another first component. The
blocked-prefix list's off-board test (§Sessions) runs against this prefix.
With none supplied, that test is off and every operator reads as on-board.
A daemon started at `1.1` is the REGISTRY ROOT, the registry's own board.
It starts only under `--reclaim-journal never`. Under any other word the
start is refused before anything is served.

### Correlation and idempotency

The answer to a `POST /op` is the response to that frame, and nothing
else rides in it. No answer echoes a request id.

The optional envelope field `"id"` is a per-session idempotency key: any
string.

A repeat of a committed write under the same `id`, on the same session,
is answered the original acknowledgment, whole. Nothing runs again. An
`ack_addr` that said `"committed": false` says it again.

Undecided: today the memo matches a repeat by its session, its `id` and
its operation's kind alone. A different request of the same kind under a
used `id` is answered the first one's acknowledgment. This may change.
<!-- design: asked PUB resume B1 -->

A read or a refusal is never memoized, so its repeat runs again. A
`reorder` or `retry` reissue runs again too. The memo is lost at a
daemon restart and when its session ends.

A write answered `500 internal_panic` may have committed with no memo,
so its repeat may run again (§HTTP status codes). After a `500`, read
the board before any re-send: the memo alone cannot tell. A `publish`
under `require_head` that landed does not land twice. Its repeat is
refused `head_moved`, or `already_published` where it re-inserts a
draft's words.

A credential deposit (§The claim ceremony and credentials) has a memo of
its own, matched by its session and its `id` alone.

A repeat under the `id` of a frame still waiting at the serialization
lock waits for it. It is then answered from the memo, or judged afresh
where the first was refused.

### HTTP status codes

`POST /op` and `POST /op-at` return **`200` whenever an operation
answered, every rejection included**. Clients dispatch on the answer's
`resp` field. A success is `200`, or `204` with no body. Every other
status is a transport refusal, with a body of the shape
`{"error": "<name>", "detail": "…"?}` and any member its row names. The
one exception is the blob fetch's gate, whose refusal is the operation's
own rejection document (§Media, THE FETCH):

| Status | `error`                     | When                                    |
|--------|-----------------------------|-----------------------------------------|
| 400    | `malformed_session_request` | `POST /session` body is none of the three session forms (§Sessions); the nonce survives |
| 400    | `malformed_challenge`       | the `/challenge` query isn't `principal=<non-negative integer>` |
| 401    | `session_rejected`          | the `POST /session` handshake refused for its credential, bare or signed; no `detail` (§Sessions) |
| 403    | `prefix_blocked`            | a signed `POST /session` names a principal whose own account sits at or under a blocked prefix. It carries `record`, the takedown record's version address, and no `detail`. The nonce is spent. Permanent until a lift (§Sessions) |
| 400    | `malformed_op_at`           | `POST /op-at` body isn't `{"at": n, "frame": {…}}` |
| 400    | `write_at_history`          | the `/op-at` frame is a write operation |
| 400    | `head_only`                 | the `/op-at` frame is `land_preview`, which speaks of the board as it is now (§Landings) |
| 400    | `beyond_head`               | the position exceeds the committed head (carries `head`) |
| 400    | `not_a_position`            | the number is not a committed position (carries `nearest`) |
| 400    | `malformed_at`              | the `/dump` or `/chain` query isn't `at=<position>` (`/chain` requires it) |
| 400    | `malformed_kept`            | the `/kept` query isn't `type=<address>` |
| 400    | `malformed_changes`         | the `/changes` query isn't `since=<position>` with an optional in-range `limit`, an optional dotted-decimal `under`, and an optional `drafts=true|false`. Or its `limit` names a page that would pass the page byte budget; it carries `budget` and `fits` (§The change feed) |
| 400    | `malformed_http`            | the request is not the HTTP subset skepd speaks (bad head, chunked body, a body cut short), or is not delivered within its deadlines (§Transport) |
| 404    | `no_such_endpoint`          | unknown path (including `/dump` on a build without `observe` and `/` on a build without `client`) |
| 405    | `method_not_allowed`        | known path, wrong method; on the blob upload's family, only after its session gate (`upload_refused`) and its check of the identifier's shape (`malformed_blob`) |
| 413    | `payload_too_large`         | the declared `Content-Length` exceeds the route's request-body cap (§Transport). The caps are 8 MiB on the frame routes, 64 MiB on the blob upload's body-carrying methods and 16 KiB everywhere else. Or a blob upload's declared `length` exceeds the per-file cap (§Media) |
| 400    | `malformed_blob`            | a blob upload request's query or identifier, or the blob fetch's query, is not the documented shape (§Media). The shapes are `length=<bytes>` at the creation, `offset=<bytes>` at a resume, 32 lowercase hex in the path, and `i=<address>` at the fetch. The fetch's `i` names an element position |
| 403    | `upload_refused`            | the blob upload's session-layer gate, before any body byte. `detail` is `unauthenticated` (no live session), `claim_first` (the board is unclaimed) or `node_tier` (principal 0 of a node, which owns no documents). At the creation or a resume, a closed upload setting answers `detail` `uploads_closed`, also before any body byte (§Media). Undecided: today a finish whose session died while its body streamed is refused so, `unauthenticated`, after its body, with the death signal. This may change. <!-- design: asked DAEMON media-ops B1 --> <!-- design: asked DAEMON media-ops D3 --> |
| 404    | `no_upload`                 | the identifier names no upload of the requester's own: expired, ended, another's or never minted, each the one answer (§Media) |
| 409    | `upload_held`               | another stream holds the upload; retry once that connection ends (§Media) |
| 409    | `upload_offset`             | a resume stated an offset other than the record's; carries `offset`, the record's (§Media) |
| 400    | `upload_length`             | the request's bytes would pass the upload's declared length; nothing taken (§Media) |
| 507    | `deposit_refused`           | the media gate refused the deposit. `scope` names `own`, `venue`, `floor` or `standing`. `ended` says whether the upload was ended (refused as the body was written) or kept (refused before it). `offset` is the bytes received (§Media) |
| 500    | `blob_io`                   | the blob store refused I/O. At the upload, the upload stands at its last durable point. At the fetch, the file could not be read, for any cause but its absence (§Media). <!-- design: asked DAEMON media-ops D2 --> |
| 503    | `index_rebuilding`          | the cell index is still being rebuilt after an open. This request is one of its three readers: the blob upload's creation or resume, or the deposit read. Retry shortly (§Media) |
| 503    | `index_failed`              | the cell index's rebuild after an open failed. This request is one of its three readers: the blob upload's creation or resume, or the deposit read. The refusal stands for the life of the process. `detail` names the act, a restart (§Media) |
| 503    | `feed_rebuilding`           | a `/changes` page would reach a position the daemon is still recovering after an open. That is a position a lost or torn `commits.log` left uncovered, or one a lost or cut `feed-index.log` left unclassified. Pages below and above it serve, and `/events` is untouched. Retry shortly, as for `history_busy`. Where the recovery's thread has died, `detail` says so, and those positions are refused until a restart (§The change feed) |
| 404    | `no_value`                  | the blob fetch's `i` names an element position the document never minted (§Media, THE FETCH) |
| 404    | `not_a_cell`                | the fetch's `i` holds a value naming no media cell, such as prose, a def or a record of another kind (§Media, THE FETCH) |
| 404    | `unknown_cell_schema`       | the fetch's `i` holds a value naming a media kind under no schema this board reads (§Media, THE FETCH) |
| 404    | `blind_cell`                | the fetch's `i` holds a BLIND document's cell, whose file this board does not hold (§Media, THE FETCH) |
| 404    | `blob_missing`              | the fetch's cell names a hash the store has no file for; carries `hash` and `size`, the cell's (§Media, THE FETCH) |
| 404    | `blob_damaged`              | the fetch's file is not the deposit the cell names: the wrong length, or the wrong bytes under the right name. It carries `hash` and `size` (§Media, THE FETCH) |
| 503    | `fetch_busy`                | all fetch permits are in use; retry shortly (§Media, THE FETCH) |
| 503    | `upload_busy`               | all upload permits are in use: a blob upload's creation or resume past the upload pool, before any body byte. Retry shortly (§Media, **The order.**, step 4) |
| 410    | `history_reclaimed`         | the position (`/op-at`) predates the journal's retained history, or the `since` (`/changes`) lies below the lowest the change feed can answer (§The change feed). It carries `floor`, the oldest position still answerable, when there is one. Never for an `/op-at` `doc_metadata` list, whose entries carry the code instead (§Reading history) |
| 503    | `history_busy`              | all historical-reconstruction permits (`/op-at`, `/dump?at`, `/chain?at`) are in use; retry shortly. Never for an `/op-at` `doc_metadata` list, whose entries carry the code instead (§Reading history) |
| 503    | `scan_busy`                 | the class-scan bound refused the read (§Link discovery reads). A `find_links_ftt`/`count_ftt`/`window_ftt` on `/op` whose four-set is a class scan found every class-scan permit in use. A class scan is `ty` alone, all-`"any"`, or a `home` span that does not lie inside one document. Or a `find_links_v`/`count_v`/`window_v`/`count_v_by_home`/`find_links_v_history`/`retrieve_endsets`/`delete_orphans` found its document still holding its two region reads after a bounded wait (2 ms at most). Or it found its board holding its six. `detail` names the bound that refused (the class pool, the document's width or the ceiling) in one fixed sentence each. It carries `op`; retry shortly. <!-- design: asked DAEMON read-ops D4 --> |
| 503    | `write_busy`                | all write permits are in use: a write on `/op` past the write permit pool, before it takes any lock, nothing committed (§The model). It carries `op`; retry shortly |
| 503    | `landing_busy`              | another `land_preview` is being answered (§Landings). Nothing was worked out. It carries `op`; retry shortly |
| 500    | `internal_panic`            | a handler failed; the daemon stays up. On `POST /op` the write may or may not have committed (§The change feed, §Correlation and idempotency) |
| 500    | `history_io` / `history_corrupt` | reading the journal for a historical position failed (`history_io`) or found at-rest corruption (`history_corrupt`). A history read's `history_io` carries one fixed `detail` that names nothing on the daemon's host. Undecided: today a `/changes` page that cannot read the feed's files answers with the system's own words in its `detail`. This may change. <!-- design: asked PUB feed B18 --> |
| 500    | `no_journal`                | the daemon runs without a journal (in-memory mode); history is unavailable |

### Determinism

The daemon writes every answer canonically: object keys in sorted order,
and no whitespace between tokens. Two writings of one answer are
byte-identical.

A frame is read whatever the order of its members, and in the lenient
forms §Value encodings names. The daemon always writes the canonical
forms.

A positioned read answers the same bytes across repeats and restarts of
one build of the daemon:

- `POST /op-at`, for the same `at` and the same frame;
- `GET /dump?at`, for the same `at`;
- `GET /changes`, for the same `since`, `limit`, `under` and `drafts`.

`POST /op-at`, `GET /dump` and `GET /changes` depend on the reader's
class too: the head's publication state, its grant state and the
presented token's principal. The class is judged at the head, at a past
position too (§Reading history). Two readers of one class get the same
bytes, and a guest's answer differs from an owner's.

Another build of the daemon may spell a standing composite value in its
other form (§Content values). The value is the same.

Two things stand outside this:

- a busy pool's refusal, `history_busy`, whole or in its place in a
  list;
- the time an answer gives for a commit, `time`, with `time_from`, the
  word on where it was read. The board tells it as it can when it
  answers (§Links (raw reads)).

Below the journal's floor, `/op-at` and `/dump?at` answer
`410 history_reclaimed`, never different bytes. The change feed is kept
whole from genesis: a position the journal has reclaimed still answers
its row on `/changes` (§The change feed).
<!-- design: asked DAEMON positions D3 -->

## Value encodings

**Tumblers and addresses** are dotted-decimal strings, such as
`"1.1.0.1.0.2"`. Each component is a decimal natural, zeros explicit.
The daemon writes no leading zeros. A tumbler carries at most 256
components.

Undecided: today a component sent with leading zeros is read as its
value, so `"1.01"` names `1.1`. This may change.
<!-- design: asked SIGNED-OPS replay D15 -->

Where a member is documented as an address, a tumbler that is no address
fails the parse.

**Naturals** ride as decimal **strings**: `"width": "3"`. A non-negative
JSON integer is read too, and the daemon always writes the string.
Naturals are widths, ordinals, subspaces, content counts and line
numbers. The line read's count `n`, a frontier's `next` and an identity
item's `width` are naturals too. A natural carries at most 4,096 digits,
a tumbler's component among them.

A value past either cap fails the parse. In a frame, the `unparseable`
rejection answers, its `detail` naming the cap. In a query, the route's
own `400` refusal answers.

**Machine-bounded integers** are plain JSON numbers, each within a
`u64`:

- log positions: `as_of`, an acknowledgment's `at`, `arranged_at`,
  `retracted_at` and the like;
- times in milliseconds;
- `slot`, `index` and `region` within a request;
- a window's `n`, and the counts of links and homes that `count` and
  `homes` answer;
- a content read's `longest_value`, and a `long_value` item's `bytes`
  (§Content values);
- `budget` and `fits` within a refused delivery's `site` (§Rejections).
  `fits` is 2^53 − 1 at most;
- `chain_depth`, and the figures `publish_cost` answers;
- principal ids.

`delegate` refuses a `new_id` above 2^53 − 1 at the parse (§Namespace).

**Spans** are `{"start": "<tumbler>", "width": "<tumbler>"}`, half-open
intervals of the tumbler order. A span of zero width fails the parse. A
depth-2 content V-span of five elements from ordinal 1 is
`{"start": "1.1", "width": "0.5"}`.

**Span sets and endsets** are JSON arrays of spans, in the order sent.

**V-positions** are `{"subspace": "<nat>", "ordinal": "<nat>"}`.
Subspace `1` holds content and `2` links; ordinals count from 1.

**V-specs** are `{"source": "<address>", "span": {…}}`. **Specs** for
`retrieve_v` are `{"doc": "<address>", "span": {…}}`. **Regions** are
`{"doc": "<address>", "spans": [{…}, …]}`.

**Content values** carry granularity explicitly. Each element of an
`insert`'s or an `edit`'s `values` array is one of four *write forms*:

- `"str"`: one single-byte value per UTF-8 byte of the string. `"hello"`
  is five values at five positions; a two-byte character like `é` is
  two.
- `{"hex": "<hex>"}`: one single-byte value per byte of the payload.
- `{"atom": "<str>"}`: one composite value holding the string's UTF-8
  bytes, at one position.
- `{"atom_hex": "<hex>"}`: one composite value of those raw bytes, at
  one position.

The forms may mix, and concatenate in order. `""` and `{"hex": ""}` add
no value. An `insert` whose values total none is refused
`empty_content`.

`{"atom": ""}` and `{"atom_hex": ""}` fail the parse. A one-byte atom is
the same write as its per-byte form, and is written back in that form.
Hex is written lowercase; uppercase is read too.

The *read form*, the items of a `delivery`:

- A **maximal run of consecutive single-byte values** is one item:
  `{"content": "<str>"}` where the whole run is UTF-8, else
  `{"hex": "<hex>"}`. It spans one position per byte.
- A **composite value** is an item of its own, at one position, in the
  shorter of two forms:
  - `{"atom": "<str>"}` where its bytes are UTF-8 and the JSON string
    that spells them is no longer than their hex;
  - else `{"atom_hex": "<hex>"}`. Its bytes may be UTF-8 all the same.

  The string is spelled in JSON's shortest escapes. Those are two
  characters for `"`, for `\` and for each of the bytes 08, 09, 0A, 0C
  and 0D (hex), six for any other byte below 20 (hex), and one for every
  other byte.
- A **composite value given by its length** is
  `{"long_value": {"bytes": n, "width": "1"}}`, at its one position. The
  read asked for no value so long (`longest_value`, §Content &
  provenance reads). `bytes` is the value's length.
- A **link position** is `{"ref": "<address>"}`.
- A **withheld ispan** is
  `{"withheld": {"origin": "<address>", "width": "<nat>"}}`: an ispan
  the reader may not read, at its own position. `origin` is the ispan's
  origin document and `width` its position count. Each withheld ispan is
  one item, even two from one origin. Only `retrieve_v` emits it.

Later kinds of item may be added. Keep an item of a kind you do not know
in its place, and read the items after it. It holds as many positions as
the `width` inside its kind says, as a withheld ispan does, and one
where its kind carries none.

A read naming a document the reader may not read at all is refused
`withheld` (§Rejections).

Count positions, not items: `{"content": "hello"}` spans five positions,
and `{"atom": "hello"}` spans one.

A canonical request joins values the same way. A maximal per-byte run is
one bare string, or one `{"hex"}` where it is not UTF-8. A composite
value takes the form it is read back in, the shorter of its two.

**Views** are `"audit"`, `"active"` or `"default"`. `"audit"` shows
everything ever created, and `"active"` what is not retracted.

**Slot constraints** (in four-set queries) are `"any"`, `"empty"`, or a
non-empty span array. `"any"` leaves the slot open. `"empty"` matches
nothing, so the query answers nothing. An empty array is read as
`"empty"`.

**Four-set descriptors** are
`{"home": <slot>, "from": <slot>, "to": <slot>, "ty": <slot>}`. A
four-set missing any of the four fails the parse.

**Cursors** (windowed enumeration) are `null` (start) or a link address,
resumed strictly past. An absent `cur` field means `null`. The board
keeps no iterator.

**Go-ons** (a paged read) are
`{"at": <nat>, "surface": <address>, "arranged_at": <position or null>}`:

- `at` is where the next page begins: the ordinal of the first position
  not read, in the span the page stopped in;
- `surface` is the arrangement the page was answered from. It is the
  address the read named, or the trunk head a bare published document's
  readers floated to at the first page;
- `arranged_at` is that arrangement's position as the page read it
  (`doc_metadata`'s member of that name), `null` where the board keeps
  none.

A short page hands a go-on back as `next`. The continuation sends it
back whole under `cur`. An absent or `null` `cur` asks for the first
page. A continuation is read from `surface`, wherever the document's
readers float by then.

A continuation over a draft or a private document is refused
`page_moved` once its `arranged_at` has moved (§Rejection codes).
Nothing is answered. A continuation over a published document or a
version is answered whatever has landed since.

Three reads of one document page so (§Link discovery reads). Each
answers a short page under a `resp` of its own, beside the `resp` it
answers whole:

- `image`: `image_page`;
- `project`: `project_page`;
- `discoverable_from`: `discoverable_from_page`.

`compare` pages over two operands (§Content & provenance reads). Its
short page, `compare_page`, hands back one go-on an operand,
`{"rho1": <go-on>, "rho2": <go-on>}`, sent back whole under `cur`. There
`at` is a place in the operand: the positions its spans name, end to end
in the order sent, counted from 1. `surface` is the arrangement read at
that place. `arranged_at` is the latest position among the arrangements
the operand reads.

A compare continuation is refused `page_moved` once any arrangement an
operand reads has moved, a published one's among them.

**Windows** are
`{"batch": [addresses…], "exhausted": bool, "next": cursor}`. `batch` is
in ascending address order. `exhausted` is `true` where the batch is
shorter than `n`: the last page. A window asked `"values": true` answers
`link_value_page` instead (§The response envelope).

**Links** (read back raw) are `{"slots": [<endset>, …]}`, numbered from
1 on the wire: slot 1 = FROM, slot 2 = TO, slot 3 = TYPE.

**Ispans** (V→I images) are
`{"i_start": "<address>", "width": "<nat>"}`: `width` consecutive
I-addresses from `i_start` on.

## The request envelope

A frame is a single JSON object:

```
{"op": "<name>", "id": "<idempotency key>"?, …operation arguments…}
```

`op` is the snake_case operation name. An unknown `op`, and an unknown
or misspelled field, fail the parse. A frame that fails to parse still
gets exactly one response: the `unparseable` rejection (§Rejections).

## The response envelope

Every response is a single JSON object tagged by `resp`. The shapes,
each with its tested example:

**`ack`** — answers `delete`, `copy`, `reinstate` and `rearrange`, and
an `edit` or a `set_arrangement` that minted nothing. `at` is the
position it committed at.

<!-- wire: response ack -->
```json
{"at":7,"resp":"ack"}
```

An `edit` or a `set_arrangement` that named a `head` the trunk has since
moved past carries `head_moved`, the trunk's current head (§Arrangement,
`edit`). The member is absent on every other `ack`:

<!-- wire: response ack_head_moved -->
```json
{"at":14,"head_moved":"1.0.1.0.1.3","resp":"ack"}
```

**`ack_addr`** — a write that minted, or found, an address. `addr` is:

- for `insert`, the start address;
- for an `edit` that minted, the first address minted;
- for `publish`, the member;
- for `create_new_document`, `version`, `fork`, `stage`, `make_link`,
  `emit`, `nullify`, `assert_sup`, `create_well_known_document`,
  `delegate` and `register_node`, the address minted or found.

An `edit` answers `ack` or `ack_addr`, never `ack_edit`.

<!-- wire: response ack_addr -->
```json
{"addr":"1.0.1.0.1.0.1.1","at":7,"resp":"ack_addr"}
```

An `edit` that minted and named a `head` the trunk has since moved past
carries `head_moved` beside the address. The member is absent on every
other `ack_addr`:

<!-- wire: response ack_addr_head_moved -->
```json
{"addr":"1.0.1.0.64.0.1.3","at":14,"head_moved":"1.0.1.0.1.3","resp":"ack_addr"}
```

A write that found its work done carries `committed`, `false`:

- an `emit`, `nullify` or `assert_sup` that found the incumbent it
  deduplicates against (§Links (writes));
- a `create_well_known_document` that found its slot's document standing
  (§Namespace).

Nothing committed. `addr` is the address that stands. `at` is the
position the call was judged at: the board's head then, where another
write committed. The `/changes` row at that `at` is the other write's.
The member is absent on every `ack_addr` that committed:

<!-- wire: response ack_addr_committed_nothing -->
```json
{"addr":"1.0.1.0.2","at":9,"committed":false,"resp":"ack_addr"}
```

**`ack_edit`** — edit_link: `successor` is the successor link, and
`claim` its supersession claim.

<!-- wire: response ack_edit -->
```json
{"at":7,"claim":"1.0.1.0.1.0.2.3","resp":"ack_edit","successor":"1.0.1.0.1.0.2.2"}
```

**`delivery`** — retrieve_v: `items` in the order the specs were sent.
Each is a `content`, `hex`, `atom`, `atom_hex`, `ref`, `withheld` or
`long_value` item (§Content values). This example delivers five per-byte
positions and one link position:

<!-- wire: response delivery -->
```json
{"as_of":9,"items":[{"content":"hello"},{"ref":"1.0.1.0.1.0.2.1"}],"resp":"delivery"}
```

Two per-byte positions, then one composite value. The atom is never
joined to the run beside it:

<!-- wire: response delivery_atom -->
```json
{"as_of":9,"items":[{"content":"hi"},{"atom":"chunk"}],"resp":"delivery"}
```

One readable per-byte position, then an ispan the reader may not read,
as a withheld item at its own position:

<!-- wire: response delivery_withheld -->
```json
{"as_of":9,"items":[{"content":"a"},{"withheld":{"origin":"1.0.1.0.64","width":"3"}}],"resp":"delivery"}
```

One composite value of 4,000,000 bytes between two per-byte positions,
answered by its length to a read whose `longest_value` is less:

<!-- wire: response delivery_long_value -->
```json
{"as_of":9,"items":[{"content":"a"},{"long_value":{"bytes":4000000,"width":"1"}},{"content":"b"}],"resp":"delivery"}
```

**`i_delivery`** — retrieve_i, the read by identity. `items` holds one
item for each stretch of the positions asked, in span order:

- `at` is the stretch's first I-address;
- `width` is its positions, a natural;
- `value` renders the stretch at `delivery`'s granularity (§Content
  values). It is `null` where the positions hold no value: never minted,
  or link positions.

A run of single bytes is one item, whichever stored values hold them. A
composite value is an item one position wide. No item runs from one span
of the request into the next, and the widths sum to the positions asked.
Position `k` of an item stands at `at` with `k` added to its last
component. This example answers two per-byte values, a composite value
and three positions holding nothing:

<!-- wire: response i_delivery -->
```json
{"as_of":9,"items":[{"at":"1.0.1.0.1.0.1.1","value":{"content":"hi"},"width":"2"},{"at":"1.0.1.0.1.0.1.3","value":{"atom":"chunk"},"width":"1"},{"at":"1.0.1.0.1.0.1.4","value":null,"width":"3"}],"resp":"i_delivery"}
```

A composite value given by its length is the item's `value`:

<!-- wire: response i_delivery_long_value -->
```json
{"as_of":9,"items":[{"at":"1.0.1.0.1.0.1.3","value":{"long_value":{"bytes":4000000,"width":"1"}},"width":"1"}],"resp":"i_delivery"}
```

**`frontier`** — content_frontier: `next` is the next unminted content
ordinal under the document, its mint count plus one. It is a natural.

<!-- wire: response frontier -->
```json
{"as_of":9,"next":"5","resp":"frontier"}
```

**`line_numbers`** — line_numbers (§Content & provenance reads). Each
number is a natural, beside a `masked` flag:

- `positions` holds one `{line, masked}` for each position asked;
- `lines` holds one `{start, masked}` for each line asked, `start` the
  V-position the line begins at. It holds `null` in the line's place
  where the number names no line;
- `count` is `{n, masked}`, the document's line count, always present.

Both lists are in request order, and a repeated entry is answered each
time. `masked` is `true` where an ispan you may not read lies at or
before what the number numbers. That ispan's line breaks are then
counted nowhere. This example asks position 3 and lines 2 and 9 of a
document holding `a`, a line break, `b`, a line break:

<!-- wire: response line_numbers -->
```json
{"as_of":9,"count":{"masked":false,"n":"2"},"lines":[{"masked":false,"start":{"ordinal":"3","subspace":"1"}},null],"positions":[{"line":"2","masked":false}],"resp":"line_numbers"}
```

The same request from a reader who may not read the ispan at the
document's first position. That ispan holds no line break, so the
numbers agree. It lies before each of them, so each is flagged:

<!-- wire: response line_numbers_masked -->
```json
{"as_of":9,"count":{"masked":true,"n":"2"},"lines":[{"masked":true,"start":{"ordinal":"3","subspace":"1"}},null],"positions":[{"line":"2","masked":true}],"resp":"line_numbers"}
```

**`span_set`** — retrieve_doc_v_span / retrieve_doc_v_span_set /
project, and the last page of a projection read in pages.

<!-- wire: response span_set -->
```json
{"as_of":9,"resp":"span_set","set":[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}]}
```

**`project_page`** — project, cut short: the region resolves more ispans
than one page joins against the slot. `set` is the slot's footprint
among the ispans the page read, in the whole projection's form. A page
ends at an ispan's reach, never inside one. `next` is the go-on (§Value
encodings, **Go-ons**): its `at` is the content ordinal of the first
ispan not read. Only `resp` tells a page from the whole projection,
`span_set`.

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

**`maybe_addr`** — next_account_prefix / principal_prefix. `addr` is
always present; `null` means absent or ineligible, not an error.

<!-- wire: response maybe_addr -->
```json
{"addr":"1.0.2","as_of":9,"resp":"maybe_addr"}
```

<!-- wire: response maybe_addr_none -->
```json
{"addr":null,"as_of":9,"resp":"maybe_addr"}
```

**`effective_owner`** — effective_owner (§Namespace): who owns the
address asked. `prefix` is the longest registered prefix containing it,
and `principal` the principal seated there. Both are always present, and
`null` together only where no registered principal's prefix contains the
address. The address is an allocated seat exactly where `prefix` equals
it.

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

**`link_value_page`** — window_v / window_ftt asked `"values": true`:
one page of the links themselves. `links` holds one row a link, in
ascending address order strictly past the cursor:

- `a` is the link's address;
- `link` is the link as a `link_value` entry carries it, every slot
  whole;
- `at` is the position of the commit that minted it, as `read_link`'s
  `at` is. It is `null` for a link a build before the position map
  minted.

`next` and `exhausted` stand beside the rows, as a `page`'s window
carries them, the cursor a link address. A row is what `read_link` of
its address answers you at this `as_of`, less `time`, `time_from` and
`retracted_at`. A row's `link` is never `null`: a link homed where you
may not read is no row. Every member but `as_of` is taken over the rows
you may read.

The rows are a prefix of the batch the plain window answers the same
frame. A page holds at most 4,096 rows (`MAX_PAGE_ROWS`), whatever `n`
says. It ends before the row that would take the answer past 8,454,144
bytes (`MAX_ANSWER_BYTES`), head and body, or its rows past 65,536 spans
(`MAX_ANSWER_SPANS`) in all. A bound ends a page; it
never refuses it, and never clips a slot.

`exhausted` is `true` only where the read ran out of links. It is
`false` wherever a bound ended the page, which then carries at least one
row. Its `next` is then the last row, and the next page begins with the
row the bound stopped at. A page shorter than `n` is the last only where
it says so.

A page is refused `too_many_items` where its first row weighs more than
an answer may. A `read_link` of that link is refused so too. Step past
it with the plain window, and read it a slot at a time with
`follow_link`. This example's page of one row is the last:

<!-- wire: response link_value_page -->
```json
{"as_of":9,"exhausted":true,"links":[{"a":"1.0.1.0.1.0.2.1","at":7,"link":{"slots":[[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}],[{"start":"1.0.1.0.64.0.1.1","width":"0.0.0.0.0.0.0.6"}],[{"start":"1.0.1.0.65.0.1.1","width":"0.0.0.0.0.0.0.1"}]]}}],"next":"1.0.1.0.1.0.2.1","resp":"link_value_page"}
```

**`homes`** — count_v_by_home: one row per home holding a link that
touches the region, in ascending address order. `home` is the home, and
`n` how many of its distinct active links touch the region. `exhausted`
is `true` where the walk ended under the budget (§Link discovery reads):
the rows are every readable home the request did not except. It is
`false` where the rows' sum reached the budget. The home that filled it
is counted whole, and more homes may stand past it. This example counts
two homes and ends under its budget:

<!-- wire: response homes -->
```json
{"as_of":9,"exhausted":true,"homes":[{"home":"1.0.1.0.1","n":2},{"home":"1.0.1.0.64","n":1}],"resp":"homes"}
```

**`links`** — find_links_v_history: one window of the retracted-links
read. `links` holds one row per link, in ascending address order
strictly past the cursor:

- `a` is the link;
- `at` is the position of the commit that minted it, as `read_link`'s
  `at` is, `null` for a link a build before the position map minted;
- `retracted_at` is the position of its earliest retraction across every
  home, `null` where the link is active.

`next` and `exhausted` are as a `page`'s window carries them, the cursor
a link address. A row carries no time. It never carries a retraction's
address. A link retracted in a draft you may not read shows its
retraction's position, and nothing of its home (§Link discovery reads).
This example's window of two is full: an active link beside one
retracted at position 8:

<!-- wire: response links -->
```json
{"as_of":9,"exhausted":false,"links":[{"a":"1.0.1.0.1.0.2.1","at":5,"retracted_at":null},{"a":"1.0.1.0.1.0.2.2","at":6,"retracted_at":8}],"next":"1.0.1.0.1.0.2.2","resp":"links"}
```

**`endsets`** — retrieve_endsets: `pairs` holds `(slot, endset)` pairs.

<!-- wire: response endsets -->
```json
{"as_of":9,"pairs":[{"endset":[{"start":"1.1","width":"0.5"}],"slot":1}],"resp":"endsets"}
```

**`ispans`** — image: the V→I image of the region, its ispans in
position order. It is never a set: an ispan the document places twice
appears twice, at each place. It is the whole image, always: at most
`MAX_IMAGE_ISPANS` = 4096 ispans. Also the last page of an image read in
pages.

<!-- wire: response ispans -->
```json
{"as_of":9,"ispans":[{"i_start":"1.0.1.0.1.0.1.1","width":"5"}],"resp":"ispans"}
```

**`image_page`** — image, cut short: the region resolves more than
`MAX_IMAGE_ISPANS` ispans. `ispans` holds the first `MAX_IMAGE_ISPANS`
of them, each `{"i_start", "width"}` in the whole image's form, its
V-position given by the order. A page ends at an ispan's reach, never
inside one. `next` is the go-on (§Value encodings, **Go-ons**): its `at`
is the ordinal of the first ispan not answered. Only `resp` tells a page
from the whole image, `ispans`.

<!-- wire: response image_page -->
```json
{"as_of":9,"ispans":[{"i_start":"1.0.1.0.1.0.1.1","width":"5"}],"next":{"arranged_at":7,"at":"6","surface":"1.0.1.0.1"},"resp":"image_page"}
```

**`bool`** — discoverable_from: `val` is the read's answer. It is `true`
from the page that finds a touch, and `false` from the page that reads
the region's last ispan and finds none.

<!-- wire: response bool -->
```json
{"as_of":9,"resp":"bool","val":true}
```

**`discoverable_from_page`** — discoverable_from, cut short: the page
found no touch, and the region holds more. It carries no `val`, only
`next`, the go-on (§Value encodings, **Go-ons**). Its `at` is the
ordinal of the first ispan not read, in the content or link span the
rest begins in (§Link discovery reads).

<!-- wire: response discoverable_from_page -->
```json
{"as_of":9,"next":{"arranged_at":7,"at":"4097","surface":"1.0.1.0.1"},"resp":"discoverable_from_page"}
```

**`link_value`** — read_link: `links`, one entry an address the request
listed, in its order. An address named twice is answered twice. `as_of`
is the one position the list was read at. Every address is answered in
its place, and none fails the list. Each entry carries five members,
always present:

- `link` is the link, or `null` where no link resides at that address. A
  link homed where you may not read is the same `null` (§The read
  predicate).
- `at` is the position of the commit that minted the link, the `at` its
  `/changes` row carries. On `/op-at`, the address answers `link: null`
  at `at − 1`, and the link at `at`.
- `time` is the daemon's testimony of when that position committed, in
  unix milliseconds.
- `time_from` names the testimony. It is `"feed"` where the change feed
  holds the row for `at`: the row's own `time`, exact to the minute
  (§The change feed). Else it is `"anchor"`: the `time` of the newest
  hourly `skep-time` record at or below `at`, exact to the hour (§The
  other endpoints).
- `retracted_at` is the position of the link's earliest retraction, over
  every home, or `null` for a link that stands.

`time` and `time_from` are `null` together where neither testimony holds
a reading: a board younger than an hour whose feed line is gone. `at` is
`null` too for a link a build before the position map minted. All five
are `null` where `link` is.

`retracted_at` is the board's word on whether a link is retracted: a
`publish` judges a `retract` entry's target by it. It is answered even
where the retraction is homed in a document you may not read. Its home
and its record are not, and no time is answered for it.

Undecided: today `read_link` answers, for a link at any age, the
position it was minted at and when that position committed. This may
change.
<!-- design: asked PUB journal B1 -->

The example's link was minted at 7, its row still in the feed, and
stands, read as a list of one:

<!-- wire: response link_value -->
```json
{"as_of":9,"links":[{"at":7,"link":{"slots":[[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}],[{"start":"1.0.1.0.64.0.1.1","width":"0.0.0.0.0.0.0.6"}],[{"start":"1.0.1.0.65.0.1.1","width":"0.0.0.0.0.0.0.1"}]]},"retracted_at":null,"time":1786838400047,"time_from":"feed"}],"resp":"link_value"}
```

<!-- wire: response link_value_null -->
```json
{"as_of":9,"links":[{"at":null,"link":null,"retracted_at":null,"time":null,"time_from":null}],"resp":"link_value"}
```

A list of two: the link above, read after its retraction at 8, and an
address holding no link you may read:

<!-- wire: response link_value_two -->
```json
{"as_of":9,"links":[{"at":7,"link":{"slots":[[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}],[{"start":"1.0.1.0.64.0.1.1","width":"0.0.0.0.0.0.0.6"}],[{"start":"1.0.1.0.65.0.1.1","width":"0.0.0.0.0.0.0.1"}]]},"retracted_at":8,"time":1786838400047,"time_from":"feed"},{"at":null,"link":null,"retracted_at":null,"time":null,"time_from":null}],"resp":"link_value"}
```

**`follow`** — follow_link. The result rides in band:
`{"ok": [spans…]}`, possibly empty, or `{"err": "invalid"}` where the
link or the slot is not there.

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

**`compare`** — compare: correspondences. Each pair names a shared ispan
of `width` positions at `u1` in `d1` and `u2` in `d2`. The pairs are in
one order: by `d1`, `u1`, `d2`, `u2`, then `width`. Addresses sort in
tumbler order, and a position by its subspace, then its ordinal. Two
pairs the order does not separate are the same pair. Also the last page
of a compare read in pages.

<!-- wire: response compare -->
```json
{"as_of":9,"pairs":[{"d1":"1.0.1.0.1","d2":"1.0.1.0.64","u1":{"ordinal":"1","subspace":"1"},"u2":{"ordinal":"3","subspace":"1"},"width":"5"}],"resp":"compare"}
```

**`compare_page`** — compare, cut short: an operand resolves more than
`MAX_COMPARE_OPERAND_BLOCKS` = 4096 ispans. `pairs` holds one page of
each operand joined, in the whole report's form and order. `next` is one
go-on an operand (§Value encodings, **Go-ons**). Only `resp` tells a
page from the whole report, `compare`.

<!-- wire: response compare_page -->
```json
{"as_of":9,"next":{"rho1":{"arranged_at":7,"at":"1","surface":"1.0.1.0.1"},"rho2":{"arranged_at":8,"at":"4097","surface":"1.0.1.0.64"}},"pairs":[{"d1":"1.0.1.0.1","d2":"1.0.1.0.64","u1":{"ordinal":"1","subspace":"1"},"u2":{"ordinal":"3","subspace":"1"},"width":"5"}],"resp":"compare_page"}
```

**`orphans`** — delete_orphans: the links the proposed delete would
orphan in that document. It is a preview: nothing is written.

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
document the request listed, in its order. An address named twice is
answered twice. `as_of` is the one position the list was read at. No
entry fails the list.

A document read answers its metadata, below. A document refused answers,
in its place, the refusal a read of it alone answers, less `resp` and
`op`. That is its `code`, its `disposition`, and `site` and `detail`
where the refusal carries them:

- `withheld` for a document you may not read (`reorder`, `site.addr` the
  document, no `detail`);
- `doc_not_registered` for an address no document holds.

The metadata's members are each always present:

- `doc` is the trunk document the address named projects to. A version
  member answers its document's state.
- `head` is the newest member of that document's chain, `D.k` of the
  greatest `k`. It is the same whichever of its addresses is named. It
  is `null` while the chain holds no member. On `/op-at`, it is the head
  as it stood at the position.
- `published` is the publication bit, and `owner` the owner account.
- `birth` is the birth version `D.1`, and `birth_extent` the content it
  was minted with, a natural frozen at the mint. A deposit is no part of
  it. Both are `null` until the document has a chain member.
- `placed`, `base_extent`, `shot_base` and `stretches` are the shot
  terms of the address named. `placed` is the content positions the
  shot's client ispans covered. `base_extent` is the base's positions
  the staged copy took. `shot_base` is the shot's base, as the board
  recorded it.
- `stretches` is `null` for a member whose shot named none. Else it is a
  list of `{"start", "width", "placed"}`, decimal strings, one per
  stretch the request named, in its order. `width` positions of the base
  from `start` on were replaced by `placed` positions of the shot.
- `chain_depth` is a number: `0` for a member of a shot that named no
  `stretches`, else one more than its base's. A base no shot minted
  counts `0`.

Undecided: today a base a `version` minted counts `0`, so the depth
stops there. This may change.
<!-- design: asked SIGNED-OPS publish-body D2 -->

`base_extent` and `shot_base` are `null` together for a member the birth
shape minted, and there `placed` is the birth extent.

Undecided: today all five are `null` where the address named carries no
shot terms. Those are the trunk document, any member an owned `version`
minted, and a member minted before the record carried them. This may
change.
<!-- design: asked LINK-SETS as-published N6 -->

- `source` is the address whose arrangement a `version` snapshotted, or
  a `stage` copied, into the address named, one hop back. It is `null`
  where neither minted it: the trunk document, a member a `publish` shot
  minted, a document `create_new_document` or `fork` minted. It is
  answered to every reader of the address named, whether or not they may
  read the source.
- `source_copied` is the source's content positions the copy took, a
  natural, never moved. It is `null` exactly where `source` is.
- `base` is the draft base: the member, or memberless document, the
  draft's next publication lands after, as the board records it.
  `base_copied` is the content positions the copy took of it, a natural.
  Both are `null` where the board records no base.
- `merge` is the merge the draft carries, or `null`:
  `{"sides": [addresses], "head": <address>, "head_copied": <nat>, "at": <position>}`.
  `sides` are the sides merged, possibly empty. `head` is the version
  the merge was composed on, and `head_copied` its content count as
  read. `at` is the position of the commit that first put the marker on
  this document.
- `own_count` is the content count of the address named's own
  arrangement, a natural, never floated to a head. For a bare published
  document with a chain member, it counts the arrangement held before
  its first version.
- `arranged_at` is the position the text a reader of the address reads
  last changed at, a number. A link write homed in the document never
  moves it. A client holding a position `p` reads `arranged_at > p` as
  that text having changed since `p`. It is the one member of this entry
  that floats: a bare published document with a chain member answers its
  trunk head's. It is `null` where the board keeps no entry, and then no
  frame is refused for its typed state.
- `at`, `time` and `time_from` are the age of the address named, as
  `link_value` carries a link's. `at` is the address's own mint
  position, and `/op-at` at `at − 1` answers the address
  `doc_not_registered`. The system account's four seeded documents
  answer `at: 0`, with no time.

What moves `base` and `base_copied`:

- the `stage` that minted the draft records them;
- the draft's own `publish` moves them to the member it minted and that
  member's whole count, but a `publish` setting `keep_base` moves
  neither;
- a draft whose first publication minted its edition takes that
  edition's first member as its base;
- a `set_arrangement` naming a `base` moves them to the pair the frame
  named.

What moves `merge`:

- a `set_arrangement` naming a `base` sets it where the frame carries
  `merge`, and clears it where it does not;
- one whose `merge` names the marker's `at` puts it back as it stood;
- a `stage` of a marked draft inherits it, with `at` the stage's own
  position;
- the `publish` that moves the base clears it;
- every other write leaves it, a `publish` setting `keep_base` among
  them.

The board checks only that `head` is a registered member of the draft's
chain.

`arranged_at` is the entry the typed state is checked against
(§Arrangement, the typed state). A frame whose `as_of` is below it is
refused `arrangement_moved`, its `site.current` this entry. A deposit
naming an older member is checked against the head's entry, which the
bare document answers.

Each example below is a list of one. This one is asked of the birth
version `1.0.1.0.1.1`. A shot placing five positions minted it from the
memberless document, taken at three, which is its `shot_base`. As a shot
member, its `source` is `null`, and the board records no base for it.
Its own arrangement is the five positions the shot placed. The shot was
at 7, both its `at` and its `arranged_at`, and its row is still in the
feed:

<!-- wire: response doc_metadata -->
```json
{"as_of":9,"docs":[{"arranged_at":7,"at":7,"base":null,"base_copied":null,"base_extent":"3","birth":"1.0.1.0.1.1","birth_extent":"5","chain_depth":0,"doc":"1.0.1.0.1","head":"1.0.1.0.1.1","merge":null,"own_count":"5","owner":"1.0.1","placed":"5","published":true,"shot_base":"1.0.1.0.1","source":null,"source_copied":null,"stretches":null,"time":1786838400047,"time_from":"feed"}],"resp":"doc_metadata"}
```

The trunk's second member, asked by its own address after a shot at 12
that named its change against the birth version. The shot replaced the
base's fourth position by two of its own, so `placed` is 2 and
`stretches` says where they stand. `base_extent` is the five positions
the copy took, and `shot_base` the birth version. The member is one deep
in its chain of bases, its base a whole arrangement's. It holds six
positions, the base's five with the one replaced by two:

<!-- wire: response doc_metadata_change -->
```json
{"as_of":13,"docs":[{"arranged_at":12,"at":12,"base":null,"base_copied":null,"base_extent":"5","birth":"1.0.1.0.1.1","birth_extent":"5","chain_depth":1,"doc":"1.0.1.0.1","head":"1.0.1.0.1.2","merge":null,"own_count":"6","owner":"1.0.1","placed":"2","published":true,"shot_base":"1.0.1.0.1.1","source":null,"source_copied":null,"stretches":[{"placed":"2","start":"4","width":"1"}],"time":1786838400061,"time_from":"feed"}],"resp":"doc_metadata"}
```

A private draft the staging act minted at 8 off that birth version.
`source` is the member copied, and `source_copied` the five positions
the copy took. `base` is that member and `base_copied` the same five, so
a `publish` off it carries `base_extent` 5. Its own count is the same
five. That stage last changed its arrangement, so `arranged_at` is 8
too. Its feed line is gone, so the hour's anchor dates it:

<!-- wire: response doc_metadata_unborn -->
```json
{"as_of":9,"docs":[{"arranged_at":8,"at":8,"base":"1.0.1.0.1.1","base_copied":"5","base_extent":null,"birth":null,"birth_extent":null,"chain_depth":null,"doc":"1.0.1.0.64","head":null,"merge":null,"own_count":"5","owner":"1.0.1","placed":null,"published":false,"shot_base":null,"source":"1.0.1.0.1.1","source_copied":"5","stretches":null,"time":1786838400052,"time_from":"anchor"}],"resp":"doc_metadata"}
```

A cross-owner fork: a private document of another account, minted by
`version` off `1.0.1.0.1` while `1.0.1.0.1.1` headed its chain. It was
born sharing that member, which is its `source`. The five positions its
copy took are its `source_copied` and its own count. Its own chain has
no member, no shot minted it, and no staging act recorded a base for it.
A build before the position map minted it, before the arranged-at
positions too, so neither its age nor its `arranged_at` is known:

<!-- wire: response doc_metadata_fork -->
```json
{"as_of":9,"docs":[{"arranged_at":null,"at":null,"base":null,"base_copied":null,"base_extent":null,"birth":null,"birth_extent":null,"chain_depth":null,"doc":"1.0.2.0.1","head":null,"merge":null,"own_count":"5","owner":"1.0.2","placed":null,"published":false,"shot_base":null,"source":"1.0.1.0.1.1","source_copied":"5","stretches":null,"time":null,"time_from":null}],"resp":"doc_metadata"}
```

The staged draft above after a merge's landing. A `set_arrangement` at
14 was composed on version 2, read at six positions, with the daughter
`1.0.1.0.1.1.1` as its one side. It moved the draft's base to that
version and put the marker beside it. The draft stands behind nothing
until version 3 is published, when the landing's ack tells it (`ack`'s
`head_moved`). The marker ends at the draft's next `publish`. Its
`source_copied` is still the five its stage copied, beside the six the
landing moved `base_copied` to. The landing left it holding seven
positions, its `own_count`. The landing is the last change to its
arrangement: its `arranged_at` is 14, beside the `at` 8 of its mint:

<!-- wire: response doc_metadata_marked -->
```json
{"as_of":15,"docs":[{"arranged_at":14,"at":8,"base":"1.0.1.0.1.2","base_copied":"6","base_extent":null,"birth":null,"birth_extent":null,"chain_depth":null,"doc":"1.0.1.0.64","head":null,"merge":{"at":14,"head":"1.0.1.0.1.2","head_copied":"6","sides":["1.0.1.0.1.1.1"]},"own_count":"7","owner":"1.0.1","placed":null,"published":false,"shot_base":null,"source":"1.0.1.0.1.1","source_copied":"5","stretches":null,"time":1786838400052,"time_from":"anchor"}],"resp":"doc_metadata"}
```

A list of two: the birth version above, and the staged draft
`1.0.1.0.64` refused in its place. The reader may not read the draft:

<!-- wire: response doc_metadata_withheld -->
```json
{"as_of":9,"docs":[{"arranged_at":7,"at":7,"base":null,"base_copied":null,"base_extent":"3","birth":"1.0.1.0.1.1","birth_extent":"5","chain_depth":0,"doc":"1.0.1.0.1","head":"1.0.1.0.1.1","merge":null,"own_count":"5","owner":"1.0.1","placed":"5","published":true,"shot_base":"1.0.1.0.1","source":null,"source_copied":null,"stretches":null,"time":1786838400047,"time_from":"feed"},{"code":"withheld","disposition":"reorder","site":{"addr":"1.0.1.0.64"}}],"resp":"doc_metadata"}
```

**`edition_claims`** — edition_claims (§Link discovery reads): the
audit-view edition-claim lookup over `target`. `claims` holds one row a
claim:

- `claim` is the link's address;
- `home` is the edition it is homed in;
- `to` is its `to` endset;
- `active` is `false` where the home has retracted it. The row is listed
  either way.

Only rows whose home you may read are returned.

Undecided: today a row is any unsuperseded claim of the edition class
whose `to` overlaps `target`'s subtree. A claim naming `target`'s
account or node is a row too. The board tests only a claim's class,
never its home. This may change.
<!-- design: asked PUB edition-claim B1 -->

<!-- wire: response edition_claims -->
```json
{"as_of":9,"claims":[{"active":true,"claim":"1.0.1.0.67.0.2.1","home":"1.0.1.0.67","to":[{"start":"1.0.1.0.1","width":"0.0.0.0.1"}]}],"resp":"edition_claims"}
```

**`universal_grants`** — universal_grants (§Grants): one page of the grant
fold's live any-principal set. `rows` is always present: one row per
covered content prefix, a document or an account, in ascending address
order, all past the cursor. A row's `issuers` granted it to every
principal: a list of exactly one account, the owner of the prefix. A guest gets
`[]` under the same tag, in one page that is the last: an answer, never a
rejection.

`exhausted` is `true` on the last page alone. Where it is `false`, ask for
the next page with `next` as `cur`, spelled as it came. A page that is not
the last may hold fewer rows than were asked, or none. `next` is the last
address that the page looked at: its last row's `prefix`, or a later
address that is no row. Where it looked at none, it is the cursor that was
asked, or `null`. A `prefix` and a `next` may each be as long as an
address can be, 256 numbers of 4,096 digits, which is about 1 MB.

<!-- wire: response universal_grants -->
```json
{"as_of":9,"exhausted":true,"next":"1.0.1.0.64","resp":"universal_grants","rows":[{"issuers":["1.0.1"],"prefix":"1.0.1.0.64"}]}
```

A page that found no row among the addresses it looked at, and is not the
last:

<!-- wire: response universal_grants_more -->
```json
{"as_of":9,"exhausted":false,"next":"1.0.9.0.4160","resp":"universal_grants","rows":[]}
```

A guest's, and a board's on which nothing is shared with every principal:

<!-- wire: response universal_grants_empty -->
```json
{"as_of":9,"exhausted":true,"next":null,"resp":"universal_grants","rows":[]}
```

**`issued_grants`** — issued_grants (§Grants): one page of what an
account has shared. `rows` holds one row a grant that the account wrote,
in ascending address order, which is the order they were written in, all
past the cursor. Every member of a row is always there:

- `at` is the grant's own address. A revocation names it in its `from`;
- `prefix` is the document or the account that the grant names;
- `opens` is `null` where the account owns what `prefix` names. Where
  `prefix` is an account above the one that wrote the grant, `opens` is
  the writer's own account: the grant reaches that account's documents
  and no others;
- `grantee` is the one account that the grant is to. `null` is every
  account on the board, and never a guest;
- `replaces` is the revocation that the grant was written over, or `null`
  where it names none;
- `state` is `stands`, `taken_back` or `counts_for_nothing`;
- `taken_back_by` is the revocation that ended the grant, where `state` is
  `taken_back`. It is `null` in the other two.

The states:

- `stands`: the grantee reads what the grant opens;
- `taken_back`: it stood once, and opens nothing now;
- `counts_for_nothing`: it opens nothing, and a revocation of it would
  change nothing. It repeats a grant that stood when it was written, or
  names in `replaces` another state than the one that held then, or its
  account owns nothing of what `prefix` names.

A row tells of a document its address alone. It does not say whether a
document stands there, nor whether it is published.

`exhausted` is `true` on the last page alone. Where it is `false`, ask for
the next page with `next` as `cur`. A page that is not the last may hold
fewer rows than were asked, or none. `next` is the last link that the page
looked at, which may be no grant. Where it looked at none, it is the
cursor that was asked, or `null`.

<!-- wire: response issued_grants -->
```json
{"as_of":9,"exhausted":true,"next":"1.0.1.0.1.0.2.5","resp":"issued_grants","rows":[{"at":"1.0.1.0.1.0.2.1","grantee":"1.0.7","opens":null,"prefix":"1.0.1.0.64","replaces":null,"state":"taken_back","taken_back_by":"1.0.1.0.1.0.2.2"},{"at":"1.0.1.0.1.0.2.3","grantee":"1.0.7","opens":null,"prefix":"1.0.1.0.64","replaces":"1.0.1.0.1.0.2.2","state":"stands","taken_back_by":null},{"at":"1.0.1.0.1.0.2.5","grantee":null,"opens":null,"prefix":"1.0.9.0.64","replaces":null,"state":"counts_for_nothing","taken_back_by":null}]}
```

A grant that `1.0.1.1` wrote over the account above it:

<!-- wire: response issued_grants_wider -->
```json
{"as_of":9,"exhausted":true,"next":"1.0.1.1.0.1.0.2.1","resp":"issued_grants","rows":[{"at":"1.0.1.1.0.1.0.2.1","grantee":"1.0.7","opens":"1.0.1.1","prefix":"1.0.1","replaces":null,"state":"stands","taken_back_by":null}]}
```

A page that found no grant among the links it looked at, and is not the
last:

<!-- wire: response issued_grants_more -->
```json
{"as_of":9,"exhausted":false,"next":"1.0.1.0.1.0.2.4100","resp":"issued_grants","rows":[]}
```

An account that has shared nothing:

<!-- wire: response issued_grants_empty -->
```json
{"as_of":9,"exhausted":true,"next":null,"resp":"issued_grants","rows":[]}
```

**`publish_cost`** — publish_cost (§Arrangement): the price of a
publication, before it is sent. Six figures are those a `publish` is
refused `publication_over_budget` on (§The publish shot and head-float,
the in-lock reads' budget):

- `homes`: your link-holding homes;
- `entries`: the `links`, `originals`, `read_with` and `supersede`
  entries, summed;
- `rewindow`: per draft the commit re-windows, a bound on what it reads
  at its places;
- `fence`: one per re-inserted ispan;
- `by_reference`: one per ispan placed by reference, each ispan the shot
  does not re-insert;
- `staged_bytes`: the bytes the commit would stage.

Three budgets hold them:

- `read_budget` holds
  `homes × entries + rewindow + fence + by_reference`;
- `entry_budget` holds `homes × entries` alone, inside the reads'
  budget: a request may pass it with reads to spare;
- `byte_budget` holds `staged_bytes`.

Beside them is the re-insert the store refuses `too_many_values` on:

- `units`: the units the shot's draft-native ispans would be staged as,
  each an atom or a whole run of single bytes, two records each;
- `unit_budget`, which holds `units`;
- `position_budget`, which holds the distinct positions those ispans
  name. A client counts them itself, a position two ispans name counted
  once.

`units` is the count as far as the store would take it:

- `0` for a shot naming no draft, and for one past `position_budget`;
- `unit_budget` plus one where the units pass it;
- where a position holds no value, the units ahead of the first such
  position.

A stray place counts only records you may read, so no figure moves with
what a document you may not read holds.

Each figure is a JSON integer. The answer has one shape inside the
budgets and past them. The read never answers `publication_over_budget`
or `too_many_values`.

<!-- wire: response publish_cost -->
```json
{"as_of":9,"by_reference":2554,"byte_budget":67108864,"entries":4,"entry_budget":65536,"fence":1613,"homes":3,"position_budget":1048576,"read_budget":708608,"resp":"publish_cost","rewindow":150261,"staged_bytes":2471033,"unit_budget":131072,"units":1613}
```

**`land_preview`** — land_preview (§Landings): what a landing would
make, with every address that it would get. The addresses hold for the
position `as_of` alone:

<!-- wire: response land_preview -->
```json
{"as_of":40,"documents":[{"doc":"1.0.1.0.70","part":0},{"doc":"1.0.1.0.71","part":1}],"draft":{"doc":"1.0.1.0.69","links":1},"links":[{"a":"1.0.1.0.64.0.2.5","from":[{"start":"1.0.1.0.64.0.2.4","width":"0.0.0.0.0.0.0.1"}],"home":"1.0.1.0.64","part":5,"to":[{"start":"1.0.1.0.64.0.2.2","width":"0.0.0.0.0.0.0.1"}],"ty":[{"start":"1.1.0.1.0.1.0.3.12","width":"0.0.0.0.0.0.0.0.1"}]}],"record":{"doc":"1.0.1.0.70","part":0,"version":"1.0.1.0.70.1","words":[{"i_start":"1.0.1.0.70.0.1.1","items":[{"content":"landed"}],"width":"6"}]},"resp":"land_preview","versions":[{"base":"1.0.1.0.65.3","changes":[{"at":"3","ispans":[{"i_start":"1.0.1.0.65.0.1.3","width":"1"},{"i_start":"1.0.1.0.68.0.1.1","width":"2"},{"i_start":"1.0.1.0.65.0.1.6","width":"1"}]}],"doc":"1.0.1.0.65","extent":"12","part":3,"version":"1.0.1.0.65.4"}]}
```

**`key_set`** — key_set: an account's credential table (§Identity
reads). `enrolled` and `retired` entries are in fingerprint order.
`anchor` on each entry is the flag the fingerprint was enrolled under,
retired entries included. A keyless account answers two empty arrays.
The example is illustrative: the daemon's auth suite checks this shape
against live answers.

```json
{"as_of":9,"enrolled":[{"alg":"mldsa65-ed25519","anchor":true,"fingerprint":"abababababababababababababababababababababababababababababababab","key":"<3968 hex — the ML-DSA-65 public key then the Ed25519 public key>"}],"resp":"key_set","retired":[{"anchor":false,"fingerprint":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"}]}
```

## Rejections

Every failure of a parsed operation, and every unparseable frame, is
answered in the `rejected` shape.

<!-- wire: response rejected -->
```json
{"code":"unauthenticated","disposition":"permanent","op":"insert","resp":"rejected"}
```

Fields:

* `op` — the snake_case operation name the rejection answers, or
  `"unparseable"` where the frame never became an operation.
* `code` — the cause, on which a client dispatches (§Rejection codes).
* `disposition` — an advisory retry hint:
  * `"permanent"`: reissuing the same request cannot succeed. After
    `not_next_form` or `not_fresh`, re-derive a prefix with
    `next_account_prefix` and send a different request;
  * `"reorder"`: a future committed state may satisfy it, such as a
    document not registered yet;
  * `"retry"`: the operation did nothing, and a reissue may succeed.
    Where the volume is full (`durability`), no reissue succeeds until
    the operator frees room;
  * `"halt"`: the board has stopped accepting writes, its kernel halted
    or the attest store failed (`poisoned`, §Rejection codes). Reads
    still work.
* `site` — optional fault localization, present only where the store
  reported one:
  `{"operand": "first"|"second"?, "region": n?, "slot": n?, "index": n?, "fault": "<span fault>"?, "addr": "<address>"?, "as_of": n?, "current": n?, "budget": n?, "fits": n?}`.
  * `index` and `fault` place a malformed span in a multi-span request.
    Span faults are `not_ordinal_level`, `not_level_uniform`,
    `start_not_zero_free` and `start_too_shallow`.
  * `operand` and `region` place a compare's input.
  * `slot` places an `edit_link` successor's fault in one of its three
    slots, numbered as read back (`1` = from, `2` = to, `3` = ty). The
    `index` beside it counts within that slot.
  * `addr` names the document at fault in a multi-document lookup. On
    `not_owner`, it is the document, or target link, that failed the
    ownership check. On `withheld`, it is the document a read may not
    read, the first in declaration order. For a `publish` shot, it is
    the origin the shot may not read.
  * On `kept_place_moved` and `stray_place_unrecorded`, `addr` names the
    draft re-windowed at the place `index` names. That is the rendering
    `draft`, or a draft `also` names whose `also_places` entry carries
    the place (§The publish shot and head-float, the kept places).
  * On `head_moved`, `addr` names the trunk's head. It is the site's one
    field (§The publish shot and head-float).
  * `as_of` and `current` ride `arrangement_moved` alone. `as_of` echoes
    the state the edit named. `current` is the position the arrangement
    last changed at (§Arrangement, the typed state). It is
    `doc_metadata`'s `arranged_at` of the address the edit names, or of
    the bare document for a deposit naming an older member.
  * `budget` and `fits` ride a delivery's `too_many_items` alone, a
    `retrieve_v`'s or a `retrieve_i`'s, always together. `budget` is the
    figure of the bound the read passed. `fits` is how many of the
    positions asked that bound lets by (§Content & provenance reads,
    **Reading in parts.**).
* `detail` — an optional message, always present on `unparseable`, where
  it says what failed to parse. On `credential_refused` it is a machine
  token, one a refusal, such as `signed_session_required`. It is the one
  place a client dispatches on `detail` (§Credential refusals).
  `withheld` never carries `detail`: its diagnosis is `code` and
  `site.addr` alone.

<!-- wire: response rejected_site -->
```json
{"code":"malformed_span","disposition":"permanent","op":"retrieve_v","resp":"rejected","site":{"fault":"not_ordinal_level","index":1}}
```

A delivery past the bytes an answer may take, of which the first two
positions fit:

<!-- wire: response rejected_delivery -->
```json
{"code":"too_many_items","disposition":"permanent","op":"retrieve_v","resp":"rejected","site":{"budget":8454144,"fits":2}}
```

An unparseable frame (unknown op, bad JSON, unknown field, malformed
address…) is answered on the same channel:

<!-- wire: response rejected_unparseable -->
```json
{"code":"malformed","detail":"unknown op 'frobnicate'","disposition":"permanent","op":"unparseable","resp":"rejected"}
```

### Rejection codes

Transport and lifecycle:

- `unauthenticated`: a write with no live session (§Sessions).
- `malformed`: a frame that does not parse.
- `durability`: the commit's durability barrier failed, and the operation
  did nothing. Disposition retry. Where the cause is a FULL VOLUME, the
  same request fails the same way until the operator frees room, and no
  retry succeeds before it.
- `txn_unencodable`: a record the operation staged cannot be encoded into
  a journal frame. Permanent: the same request stages the same record.
- `txn_over_budget`: the request's records all encode, but the transaction
  exceeds the kernel's per-transaction byte budget. Permanent: split the
  request.
- `poisoned`: the board has stopped accepting writes. The kernel halted
  its write paths, or the attest store (§The change feed) failed to write
  a signature's line. Disposition halt: every write is refused until a
  restart. The write at which the board halted can stand after that
  restart, so this answer does not say that nothing was written: read
  what stands before the write is sent again. Reads are served
  throughout.

  The write at which the board halted is answered so too, and the answer
  does not say whether it was yours. That write may stand after the next
  start, or not. No read before then settles it: the board serves the state
  before it until it is started again. So `poisoned` is no proof that your
  write is not in. Read once the board has been started again, and send
  nothing in its place before.

  Undecided: today a write repeated after its acknowledgement was lost can
  get that acknowledgement from a memo, ahead of the halt. A repeat that
  no memo answers first meets the halt. This may change.
  <!-- design: asked OPS failure-modes B7 -->

Credentials: `credential_refused`. It always carries one machine `detail`
token. It is `permanent` at every token but the two attestation tokens,
which carry their own classes (§Credential refusals below).

Media: the write door answers a value naming a media cell's kind (§Media
under §Operations).

- At a published target it answers `published_target`, whatever the
  insert's declaration.
- At a shot that re-inserts one from a draft the caller does not own, the
  answer is `not_owner`, naming the draft.
- In a draft, and at the owner's own shot, a picture's cell is admitted
  where its hash is one of two. One is a hash the caller's own cells
  already name. The other is a hash it deposited under its own live
  lease. Either way, the file is whole at the cell's size.
  <!-- design: asked DAEMON media-ops D4 -->
- Else the door answers `credential_refused` with one of its four tokens.
  Three are `permanent`: unbound cell, unknown cell schema and lease
  lapsed. Index rebuilding is retry-class.

The registry: registry refused answers a link write typed the registry's
binding, its endpoint or a registration row that carries a deposit, and
one typed the owner's line past the check for secrets.
§Registry under §Operations spells it and tables its tokens.

Registration/residence:

- `home_not_registered`: a write's home is not a registered document.
- `doc_not_registered`: a document the request names is not a registered
  document.
- `source_not_registered`: a source the write names is not a registered
  document. The source is one of:
  - a copy spec's source, or a version's source;
  - a shot's base, its ispan origin, or a draft it names: the rendering
    draft, or another of the family's drafts;
  - a reinstate's ispan origin;
  - a set_arrangement's head, on every draft, or the base it names to
    record, asked ahead of the chain;
  - the origin of an ispan one of a set_arrangement's changes places.
    `site.index` names that change.
- `parent_not_registered`: a delegated prefix's parent is not
  registered.
- `not_registered`: an emit's type names no registered coverage class.
- `original_not_resident`: the link an edit supersedes is not resident.
- `endpoint_not_resident`: a supersession claim's old or new link is not
  resident.

Namespace/authority:

- `not_owner`: the caller is not the effective owner the write requires.
- `not_an_account`: a document mint's target is not a registered
  account, or a read of what an account has shared names none.
- `system_account_no_well_known`: a well-known creation names the system
  account. Permanent. The daemon's door answers
  `credential_refused:system_account_no_well_known` first (§Credential
  refusals). So no request through the daemon meets this code.
- `gate`: an op that mints an address met the store's increment gate, a
  corrupted frontier. No well-formed request against a healthy store
  reaches it. Its `detail` is fixed, and names an operator condition.
- `delegator_unknown`: the delegating caller names no principal.
- `duplicate_id`: a principal already carries the delegation's new id.
- `not_ancestor`: the caller's prefix is not a strict ancestor of the
  new prefix.
- `not_authorized`: the caller is not the effective owner of the new
  prefix.
- `not_account_tier`: a delegated prefix is not account-tier. Its zero
  components must be exactly one.
- `not_top_down`: a principal already sits strictly under the new
  prefix.
- `not_next_form`: a delegated prefix is not the next one under its
  parent.
- `not_valid`: a delegated prefix, or a node address to admit, is not
  T4-valid.
- `not_node`: a node address to admit is not node-level.
- `too_deep`: a delegated prefix, or a node address to admit, has too
  many components.
- `not_descendant_of_bootstrap`: a node address to admit is not under
  the bootstrap node, 1.
- `not_fresh`: the delegated prefix, or the node to admit, is already
  allocated.

Arrangement (§Arrangement (document editing)):

- `empty_content`: an insert's values list is empty.
- `content`: the content store refused a write of an insert's, an
  edit's or a shot's values.
- `empty_source`: a copy spec's source arranges no content.
- `not_ordinal_vspan`: a copy spec's span is not an ordinal V-span.
- `dangling_source`: an address that a placed ispan names holds no
  value. A copy, a reinstate, a set_arrangement and a shot answer it. A
  set_arrangement names the change in `site.index`.
- `empty_result`: the write would change nothing.
  - A copy places nothing once its specs are clipped.
  - A reinstate's ispans list is empty.
  - An edit or a set_arrangement holds no change and names neither a
    base nor a merge. It names no site.
  - A change of an edit or a set_arrangement removes nothing and places
    nothing. `site.index` names the change.
- `not_arranged`: a delete's position names no arranged content
  position. In an edit or a set_arrangement, a change that removes
  starts at no arranged position. `site.index` names the change.
- `out_of_bounds`: a position or range the write names lies outside the
  document's content. In an edit or a set_arrangement, `site.index`
  names the change.
- `arrangement_moved`: the frame's as_of is below the position the
  document's arrangement last changed at. Insert, delete, copy,
  reinstate, rearrange, edit and set_arrangement answer it. It carries
  `site.as_of`, the as_of sent, and `site.current`, that change's
  position. Read the document again and type a new frame.
- `empty_width`: a delete's width is zero.
- `bad_cut_count`: a rearrange holds neither three cuts nor four.
- `not_ascending`: a rearrange's cuts are not strictly ascending.
- `empty_content_subspace`: a rearrange's document arranges no content.
  An empty document meets `out_of_bounds` first, so no request reaches
  it.
- `not_content_subspace`: a position the write names is not in the
  content subspace. A copy answers it for a spec's span too. In an edit
  or a set_arrangement, `site.index` names the change.
- `not_a_principal`: a version's caller names no principal.
- `node_tier_cross_owner`: a node-tier caller asks a version of a
  document it does not own.
- `published_target`, `private_version_of_published` and
  `private_source_versionless`: see §The version-chain refusals below.
- `withheld`: the caller may not read a document the request reads. It
  carries `site.addr`, the document, and never a `detail`. It answers
  for:
  - a copy's source;
  - an origin of the ispans a reinstate, a set_arrangement or a shot
    places;
  - a version's d_src;
  - a read's document argument (§The read predicate).
- `bad_ispan`: an ispan that a reinstate, a set_arrangement or a shot
  places is no content ispan of its stated origin. A set_arrangement
  names the change in `site.index`.
- `base_not_in_chain`: a base or a head lies off the draft's chain. It
  is a shot's base, an edit's or a set_arrangement's head, or a
  set_arrangement's base to record. The chain is the one the draft's
  recorded base lies in. A fork's is its source's.
- `base_superseded`: a shot names no base, and its document already has
  a member.
- `base_extent_too_large`: a base's or a head's extent passes its
  member's current count. It is a shot's base, an edit's or a
  set_arrangement's head on a draft with a chain, or a
  set_arrangement's base to record.
- `fork_base_moved`: an edit or a set_arrangement into a fork carries a
  head that is not the fork's source. A fork is a document with no
  recorded base whose source is a published surface. `site.addr` names
  the source.
- `no_base_to_record`: a set_arrangement names a base to record, and
  the board records no base for the document.
- `marker_not_restorable`: a set_arrangement's merge names a position
  where the board put no marker since a publication last moved the
  document's base.
- `not_home_link`: a make-link's seat step finds the link it seats is
  not the home's own.
- `already_seated`: the seat step finds the link seated already.
- `not_link_address`: the seat step finds the link's address is not a
  full element position in the home's link subspace.

Publication (§The publish shot and head-float):

- `already_published`: a draft-native ispan of the shot overlaps a span
  that a correspondence record homed in its draft names as its
  from-span. `site.addr` names the member those words were published
  into.
- `kept_place_moved`: a re-windowed draft no longer arranges an ispan's
  draft words at the kept place sent for it. `site.index` names the
  ispans entry and `site.addr` the draft.
- `stray_place_unrecorded`: a kept place stands beside an ispan of
  published identity. No correspondence record the caller may read
  names that identity whole as its to-span. `site.index` names the
  ispans entry and `site.addr` the draft.
- The deposits' codes carry `site.index`, the entry's place in its own
  list:
  - `link_home_refused`: a links entry's home is neither the tag member
    nor a published document of yours. A home of another's answers
    `not_owner` instead.
  - `old_refused`: a links entry's original is refused. `detail` names
    the cause: absent, public, retracted, not_owner, whole_work or
    superseded.
  - `duplicate_original`: a second links entry names one original.
    `site.index` names the second.
  - `read_with_in_links`: a links entry's stored type is the read-with
    type, which only the read-with list deposits.
  - `record_in_links`: a links entry's type slot names a record's type,
    which only a write of its own links. `site.addr` names the type.
  - `retract_refused`: a retract entry is refused. `detail` names the
    cause: absent, not_owner, not_published, audit_view, not_retraction
    or not_revocation.
  - `original_refused`: an entry of the originals rider is refused.
    `detail` names the cause: absent, not_owner, public, duplicate,
    not_content_span, too_large, fenced_type, rest_outside, unclaimed,
    audit_view, not_retraction or not_revocation.
  - `read_with_refused`: a read-with entry is refused. `detail` names
    the cause: not_registered, not_document, not_owner or not_published.
  - `supersede_refused`: a supersede entry is refused. `detail` names
    the cause: head_moved, not_member, base or duplicate. At head_moved
    the list is refused whole, with `site.index` 0 and `site.addr` the
    trunk's head.
- `claim_refused`: the document form carries claim: true, and doc
  already holds a member. `site.addr` names the edition. `detail` is
  member_stands.
- `head_moved`: the shot carries require_head: true, a member stands,
  and the shot's base is not the trunk's head. The whole publication is
  refused and nothing is committed. `site.addr` names the trunk's head.
  The site names no entry, and no `detail` rides.
- `publication_over_budget`: the shot's price passes one of three
  bounds. It names no site. `detail` names each bound passed, with its
  figures.
  - The reads its one commit makes pass `MAX_PUBLICATION_READS` =
    708608.
  - The home count times the entries passes
    `MAX_PUBLICATION_ENTRY_READS` = 65536.
  - The bytes its commit would stage pass the kernel's
    `MAX_TXN_BYTES` = 67108864.

Budgets:

- `too_many_ispans` answers two budgets. One that names a site is the
  list's. One that names none is the placement's.
  - The placement: a copy or a shot places more than
    `MAX_PLACED_ISPANS` = 65536 ispans. It carries no site and no
    `detail`.
  - The list: the write would leave a document's ispan list longer than
    `MAX_LIST_ISPANS` = 262144 ispans. `site.addr` names the document
    whose list it is. `detail` gives the count the write would have
    left, beside the cap. The same content in fewer, wider ispans is
    admitted.
- `too_many_values`: a shot's re-insert passes one of two budgets. The
  rejection does not say which.
  - Its draft-native ispans name more than `MAX_REINSERTED_VALUES` =
    1048576 distinct positions.
  - Those positions come to more than `MAX_REINSERTED_UNITS` = 131072
    units.

All are permanent but `withheld`, which answers reorder.

Links (§Links (writes)):

- `ill_formed_spec`: a V-spec's span is not a content V-span, or a
  make-link's V-spec names a source that is not registered. In an
  edit-link successor, `site.slot` names the slot and `site.index` the
  spec.
- `source_not_registered`: an edit-link successor's V-spec names a
  source that is not registered. `site.slot` names the slot and
  `site.index` the spec. A make-link's V-spec of an unregistered source
  answers `ill_formed_spec` instead.
  <!-- design: asked DAEMON link-ops D3 -->
- `empty_type_resolution`: a make-link's type slot is empty as given.
- `shape_violation`: an emit's tuple does not fit its class's registered
  shape.
- `non_address_denoting_type`: an emit's type holds a span that is not
  one address's unit span.
- `retraction_class`: a make-link's or an emit's type is in the
  retraction class.
- `bad_target`: a nullify's target is neither a link nor the address its
  own retraction will take.
- `self_supersession`: an assert-sup names one link as both old and new.
- `ill_formed_successor`: an edit-link successor's type slot is empty,
  or one of its spans has a start and a width of different lengths.
- `dc_violation`: a make-link's or an emit's type is in the supersession
  class. It also answers an edit-link successor typed in the retraction
  class, or in the supersession class unless it claims one link over
  another.
- `not_content_subspace`: a span in the I-span form, in a make-link slot
  or an edit-link successor's, does not start at a content-subspace
  element position. `site.slot` names the slot (FROM 1, TO 2, TYPE 3)
  and `site.index` the span.
- `slot_too_large`: a slot holds more than `MAX_SLOT_SPANS` = 4096
  spans, in any form. It covers a make-link's three slots, an emit's TO
  and TYPE slots, and an edit-link successor's slots, where `site.slot`
  names the slot.

All are permanent but `bad_target` and `source_not_registered`, which
answer reorder.

Content and provenance reads (§Content & provenance reads):

- `no_such_subspace`: a show-origin span starts in neither the content
  nor the link subspace.
- `empty_subspace`: a show-origin span starts in a subspace that holds
  no position.
- `depth_incompatible`: a show-origin span is not of depth 2.
- `range_not_present`: a show-origin span names a position its document
  does not hold.
  - It also answers a line read's listed position at ordinal 0, or more
    than one past its document's end. Its `site.index` is the position's
    place in the request's list.
  - A listed position outside the content subspace answers
    `not_content_subspace`, with `site.index` too.
- `malformed_span`: a span the read names is not well formed.
- `too_many_blocks`: a compare operand names more than
  `MAX_COMPARE_OPERAND_BLOCKS` = 4096 spans. It is refused before a span
  is walked. No operand is refused for the ispans its spans resolve.
- `too_many_pairs`: one answer of a compare, or one page of it, would
  hold more than `MAX_COMPARE_PAIRS` = 65536 pairs.
  <!-- design: asked DAEMON read-ops D3 -->
- `too_much_coverage`: a find-docs-containing request passes
  `MAX_FIND_COVERAGE_SPANS` = 4096 on either of two counts:
  - the region spans it hands the arrangement;
  - the coverage spans they produce.
- `too_many_items`: a read passes one of these bounds:
  - a retrieve-v delivery of more than `MAX_DELIVERY_ITEMS` = 131072
    items, one per delivered position and one per withheld ispan;
  - a read by identity whose spans' widths, summed, pass that number;
  - a delivery of either read that would weigh more than
    `MAX_ANSWER_BYTES` = 8454144 bytes, head and body. Its first
    position is answered whatever it weighs. At this bound and the two
    above, the refusal says which was passed and how much of the read
    fits it (§Rejections; §Content & provenance reads);
  - a read-link list whose links would carry more than that number of
    spans in all. An absent link counts none;
  - a read-link list whose answer would weigh more than
    `MAX_ANSWER_BYTES` = 8454144 bytes, head and body (§Links (raw reads));
  - a find by four-set whose answer would hold more than
    `MAX_FOUND_LINKS` = 65536 links;
  - a window's page of values whose first row alone would weigh more
    than an answer may (§Link discovery reads);
  - a line read of a document that holds more than
    `MAX_COMPARE_OPERAND_BLOCKS`² = 16777216 content ispans;
  - a universal-grants read that names no page, where one page does not
    hold all that it asks for (§Grants).

All are permanent.

Link discovery reads (§Link discovery reads):

- `not_a_link`: the link a project or discoverable-from read names is no
  link you may read.
- `bad_region`, any of:
  - a continuation of the image, project or discoverable-from read names
    an arrangement that is neither its document's own nor a version its
    readers floated to;
  - such a continuation's region does not begin where its go-on says;
  - a discoverable-from region names a content span after a link span;
  - a compare continuation's go-on names no place in its operand, or an
    arrangement other than the one read there.
- `page_moved`: a continuation of the image, project, discoverable-from
  or compare read finds that the state its first page read has moved.
  - For the image, project and discoverable-from reads, that is a draft
    or a private document written since.
  - For a compare, it is any arrangement an operand reads, a published
    one's among them.
  - Nothing is answered, and `site.addr` names the document. The read is
    begun again from its first page.
- `image_too_large`: a read passes the ispan budget its work is held to:
  - a region read (find-links-v, count-v, window-v, count-v-by-home,
    find-links-v-history, retrieve-endsets) whose spans resolve more than
    `MAX_IMAGE_ISPANS` = 4096 ispans, summed across its spans. The image,
    project and discoverable-from reads are never refused so: they end a
    page instead;
  - a delete-orphans preview of a document whose ispans, as the range
    splits them, pass `MAX_PLACED_ISPANS` = 65536 (`too_many_ispans`,
    above);
  - a project read's slot of more than `MAX_ANSWER_SPANS` = 65536
    spans;
  - a discoverable-from read's link of more than `MAX_IMAGE_ISPANS`² =
    16777216 spans over its slots.

  No link the store admits reaches the last two: `slot_too_large` holds
  a slot to `MAX_SLOT_SPANS` spans.
- `endsets_too_large`: a retrieve-endsets answer would carry more than
  `MAX_ANSWER_SPANS` = 65536 spans. A page of the project read is held to
  the same number, and is never refused for it.

All are permanent.

### The version-chain refusals

The three codes, the ops that answer them, and when:

| code | op | when |
| --- | --- | --- |
| `published_target` | `insert`, `copy`, `reinstate`, `delete`, `rearrange`, `edit`, `set_arrangement` | `doc` is a published document or a member of one, and the write is no declared deposit (§Arrangement, `insert`) |
| `private_version_of_published` | `version` | you own `d_src`, it is published, and the frame sends `published:false` |
| `private_source_versionless` | `version`, `publish` | you own `d_src`, or the shot's `doc`, and it is private, whatever the flag |

All three are permanent and carry no `detail` and no `site`.

On a claimed board, a bare session's write into a published document
meets `credential_refused:signed_session_required` first (§Credential
refusals).

### The publish shot and head-float

This section gives what a `publish` (§Arrangement) lands, its deposits,
its price and its refusals. It ends with how a published document's
reads float to its head.

**Destination**. The shot mints the next member of the chain its `base`
anchors:

- A base that is still the trunk's head mints the trunk's next member:
  `1.0.1.0.1.2` after `1.0.1.0.1.1`.
- A base the trunk has moved past mints the base's daughter, in the
  nested form: `1.0.1.0.1.1.1`. That holds for a shot without
  `require_head`.
- While the chain is empty, `base` = `doc` and `base` absent both mint
  the first member, `.1`.
- Once a member stands, `base` = `doc` mints the first member's
  daughter, `1.0.1.0.1.1.1`, for a shot without `require_head`.
  `doc_metadata`'s `shot_base` then records `doc` as its base.
- Once a member stands, `base` absent is refused `base_superseded`.
- A shot carrying `supersede` off a base other than the head is refused
  `supersede_refused`, `detail` `head_moved` (the deposits, below).
- A shot carrying `require_head: true` mints the trunk's next member or
  nothing. Off a base other than the head it is refused `head_moved`,
  `site.addr` the head. `base` = `doc` is such a base once a member
  stands.
- A member address given as `doc` publishes into its document.

**The correspondence records**. For each piece of draft words a shot
re-inserts, its commit writes one record. The record is homed in the
named draft the piece came from. It is a link typed the correspondence
class `1.1.0.1.0.1.0.3.102.1`:

- `from` is the piece's draft-native I-span;
- `to` is the member's I-span the piece became, of the same width.

A draft's readers read its records as they read any link of it:
`read_link`, or `find_links_ftt` with `home` the draft and `ty` the
class. Each row is kept by the stored type slot's exact test. The parent
`counterpart` is an ordinary type.

**The twin fence**. A later shot is refused `already_published` where a
draft-native ispan overlaps the `from` of a record homed in its own
draft. Any overlap counts. It is permanent and commits nothing.
`site.addr` is the member the record's `to` lies in. To publish such
words, send the ispan by reference to the record's `to`, at the ispan's
offset into the record's `from`.

The board's own
producers — the published head document's writer, the time writer and
the registry seed — shoot from the system account's staging draft and
mint their records there (§The other endpoints; §Registry; §The change
feed's positions), each ispan fresh, so the fence never meets them.

**The kept places**. `places` and `also_places` (§Arrangement,
`publish`) carry a V-position per ispan: for the rendering draft, and
for each `also` draft. With a place, the commit re-windows that draft
there, onto the member's ispan. Their refusals are `kept_place_moved`
and `stray_place_unrecorded` (the table, below).
The board's own producers send none.

**The deposits**. Beside its shot, a publication may carry the links it
accepts and the retractions it makes. It may also carry the read-withs it
declares, the daughters it supersedes and the edition claim
(§Arrangement, `publish`).
Each lands in the shot's commit as a link:

- A copy is homed where its `links` entry says, typed as given, its ends
  as stored. A tag resolves to the address the commit mints. A
  member-position end resolves to the I-spans the shot's ispans hold at
  those positions.
- Where the entry names an `old`, the original takes a supersession
  claim beside the copy, in the original's home.
- A retraction is `nullify`'s tuple at the target's home.
- A read-with is typed `3.71`, `from` the edition and `to` the set,
  homed in the set.
- A supersession claim is `assert_sup`'s tuple, typed the supersedes
  class `1.1.0.1.0.1.0.1.4`. Its `from` is the daughter's unit span and
  its `to` the unit span of the member this commit mints. It is homed in
  `doc`'s trunk. Its `nullify` is refused `nullify_audit_view`
  (§Credential refusals, item 5).
- An `originals` entry ends its original at the original's own home.
  Over a `rest`, a fresh mark of the original's type comes first. Then
  comes the original's retraction, `nullify`'s tuple.
- The edition claim (`claim: true`) is typed `3.14`, `from` the edition
  and `to` the `draft`. It is homed in the edition: the one the mint
  form mints, or `doc` at the document form.

Undecided: today the claim runs from the edition's own address, one span
over the whole document, to the rendering `draft` alone. This may change.
<!-- design: asked PUB edition-claim B5 -->
<!-- design: asked PUB edition-claim D1 -->

Where `doc` already holds a member, a claim is refused `claim_refused`,
permanent, `detail` `member_stands`, `site.addr` the edition. Nothing is
committed.

**The deposits' refusals**. Each is permanent and commits nothing. Each
answers with `site.index` the entry in its own list, unless it says
otherwise.

A `links` entry:

- `record_in_links`: its type slot names a record's type (**No record
  comes in by a publication**, below). `site.addr` is that type.
- `link_home_refused`: its `home` is neither the tag `member` nor a
  registered, published trunk document of yours. A home of another's
  answers `not_owner`, naming it.
- Its slots take `make_link`'s checks: `not_content_subspace`,
  `slot_too_large`, `empty_type_resolution`, `retraction_class` and
  `dc_violation`. The two commons fences answer `credential_refused`
  with their own tokens, as at `make_link`.
- `read_with_in_links`: its type names the read-with.
- `duplicate_original`: a second entry names the same `old`.
- `old_refused`, with the cause as `detail`:
  - `absent`: no link stands at `old`;
  - `not_owner`: `old` is not yours;
  - `public`: `old` is homed in a published document;
  - `retracted`: `old` is retracted;
  - `whole_work`: `old` reaches the shot's words through a whole-work
    end alone, a unit span at a document's address or an account's;
  - `superseded`: an active claim of yours names `old` and a public copy
    of it, homed in a published document of yours. The copy's ends cover
    every published content span of the entry, but those the base
    arranges over its positions 1..`base_extent`. An entry with an end on
    the shot's own new words is never so refused;
  - `superseded` too: `old` revises another link. A claim of yours so
    supersedes that original over the entry's published content spans,
    whatever new words the entry holds.

<!-- design: asked LINK-SETS one-commit C1 -->

Undecided: today a revision is refused only where the copy of the link it
revises covers the entry's published words. This may change.
<!-- design: asked PUB publication D6 -->

A `retract` entry:

- `retract_refused`, with the cause as `detail`: `absent`, `not_owner`
  or `not_published`, the target not homed in a published document of
  yours. A target whose class `nullify` refuses to retract answers that
  class's token: `audit_view`, `not_retraction` or `not_revocation`
  (§Links (writes)).
- A target already retracted is skipped. The entry commits nothing.

An `originals` entry:

- `original_refused`, with the cause as `detail`:
  - `absent`, `not_owner` or `public`: the original is no link of yours
    homed in a private document;
  - `duplicate`: a second entry names the same original;
  - `not_content_span` or `too_large`: a `rest` span is no content
    I-span, or the rest passes the slot budget;
  - `fenced_type`: the original's type is a class the open surface never
    writes, the retraction, supersession, `replaces` or correspondence
    class;
  - `rest_outside`: a `rest` span lies within no content span of the
    original's ends;
  - `unclaimed`: no active claim of yours names the original as `old`
    and a mark of this request's `retract` list, as sent, as `new`;
  - `audit_view`, `not_retraction` or `not_revocation`: the original's
    class, as `retract_refused` carries it.
- An original already retracted is skipped.

A `read_with` entry:

- `read_with_refused`, with the cause as `detail`: `not_registered`,
  `not_document`, `not_owner` or `not_published`. The set must be a
  registered trunk document of yours, published.
- A read-with from the edition to the set, already standing in a
  published home of yours, is skipped.

A `supersede` entry:

- `supersede_refused`, with the cause as `detail`:
  - `head_moved`: a member stands and the base is not the trunk's head.
    The list is refused whole, `site.index` 0 and `site.addr` the trunk's
    head;
  - `not_member`: the entry is no registered version member of `doc`'s
    own chain. Every entry at the mint form answers so;
  - `base`: the entry is the shot's base;
  - `duplicate`: a second entry names the same daughter.
- A daughter an active claim of yours already names as its `old` is
  skipped.

**No record comes in by a publication.** Twelve types are a record's: the
board judges the record where its link is written. Such a link is sent by
itself, as a `make_link`. A `links` entry whose type slot names one of
them is refused `record_in_links`, and the whole publication with it:

| Type | What the link does | How it is sent |
| --- | --- | --- |
| `1.1.0.1.0.1.0.3.1` | lets a key into an account | §The claim ceremony and credentials |
| `1.1.0.1.0.1.0.3.2` | takes a key out | the same |
| `1.1.0.1.0.1.0.3.3` | claims the board | the same |
| `1.1.0.1.0.1.0.3.55` | a registry's binding | §Registry, the registry sequence |
| `1.1.0.1.0.1.0.3.56` | an endpoint | the same |
| `1.1.0.1.0.1.0.3.54.1.1`, `1.1.0.1.0.1.0.3.54.1.2` | a registration's request | the same |
| `1.1.0.1.0.1.0.3.54.2.1`, `1.1.0.1.0.1.0.3.54.2.2`, `1.1.0.1.0.1.0.3.54.2.3` | its answer | the same |
| `1.1.0.1.0.1.0.3.54.3` | a vouch | the same |
| `1.1.0.1.0.1.0.3.64` | the owner's line past the check for secrets | the same |

- The type is refused alone, named twice, and beside any other type.
- It is refused at either form, in every home and from every session, one
  that a paper key opened among them. It is refused though the record is
  sound and signed.
- A guest is answered `unauthenticated`, as at every write.
- `site.index` is the entry, the first at fault. `site.addr` is the type,
  the first of them that the slot names.
- It is answered ahead of every other refusal of a parsed `publish`, on
  claimed and unclaimed boards alike, with no look at the board. So it
  tells nothing of `doc`. The same request is always refused.
- To go on, take the entry out and send the publication. Then send the
  record's link by itself, from a session that may.
- A type above one of these or beneath it is no record's, as `…3.54` and
  `…3.54.1`. Nor is the approval `…3.54.4`, a link alone. Each is taken.
- The words of a record may be published. An entry of another type may
  lead from a record, or to one.

```json
{"code":"record_in_links","disposition":"permanent","op":"publish","resp":"rejected","site":{"addr":"1.1.0.1.0.1.0.3.1","index":2}}
```

**The race at a supersession claim.** Where the head moved under a shot
carrying `supersede`, the request is refused whole: `supersede_refused`,
`detail` `head_moved`. A signed request is answered so with its
signature unchecked, never `attestation_invalid`.

**The race under `require_head`.** Where the head moved under a shot
carrying `require_head: true`, the request is refused whole:
`head_moved`, `site.addr` the trunk's head. It is refused so ahead of
every entry that the store judges, a `supersede` entry among them. The
daemon judges these entries first, and they answer ahead of it:

- a `links` entry typed a record, `record_in_links`;
- one typed in the `replaces` or the correspondence class
  (§Credential refusals);
- a `retract` or an `originals` entry whose target's class may not be
  retracted: `audit_view`, `not_retraction` or `not_revocation`.

A signed
request is answered so with its signature unchecked, never
`attestation_invalid`.

**The deposits in the signed body**. Each public deposit adds one group
to `publish`'s signed body, behind the shot's rows (§Arrangement,
`publish`). The groups stand home by home: the member first, then a
minted edition, then every other home in address order. Inside a home
they stand as the edition claim, the copies, the retractions, the
read-withs and the supersession claims, each list in its order. A group
holds:

- the home, one length-delimited element: the tag `member` or `edition`
  where the commit mints the home, else its address;
- the kind, one byte: `0x01` the edition claim, `0x02` a copy, `0x03` a
  retraction, `0x04` a read-with, `0x05` a supersession claim;
- the four rows the deposit's own act signs: the type, `from` and `to`
  slots, as the store will hold them in the `0x03` slot row. Then the
  `replaces` row, EMPTY.

A tag stands as its token where a span's start goes, with the EMPTY
element where its width goes. A member-position end is the `0x04` row
`be64(n) ‖ (be64(ordinal) ‖ be64(width))*`, as the request spells it. A
supersession claim's group is the trunk's address delimited, then
`0x05`. Then come the supersedes class's one unit span, the daughter's
unit span, `to` ONE TAG ELEMENT, `member`, and the EMPTY row.

- A skipped entry has no group.
- The private claims and the `originals` rider are in no group.
- A request carrying no deposit signs the shot's body alone.
- A signature over a body missing a deposit's rows, or naming a skipped
  one, is `attestation_invalid:signature`.

**The in-lock reads' budget**. A publication is priced off a lock-free
snapshot of the head, before the daemon takes its lock. Its reads come
to five figures, as `publish_cost` answers them (§Arrangement):

- `homes`: the documents under your principal's seat that hold a link
  and that you may read;
- `entries`: the `links`, `originals`, `read_with` and `supersede`
  entries;
- `rewindow`: per draft the commit re-windows, a bound on what the
  commit reads at its places;
- `fence`: one per re-inserted ispan;
- `by_reference`: one per ispan placed by reference, each looked up once
  at most. The walk under a lookup is priced by no term.

A draft is re-windowed where `places`, or its `also_places` entry,
carries a place. The check descends to each kept place that stands
apart from the one before it. It steps along the list to one that opens
where the one before it ends, reading no ispan between two.
With `E` the ispans the
draft's lists carry a place at, `P` their pieces, `A` the places that do
not open where the place before them, in the request's order, ends, and
`L` the height of the draft's ispan-list's tree and one — a level for
every eight to sixteen times the ispans — the commit that lands takes at
most `3 × E + 5 × P + ⌈P ÷ 7⌉ + A × (2 × L + 15) + (A − 1) × (4 × L + 46) + 5 × L + 63`
steps (`17 × (A + 1)` in place of the kept stretches' last two terms where
the draft's list is one leaf, sixteen ispans or fewer), and the commit
that refuses, a place having moved, `E × (2 × L + 18) + 3 × P + ⌈(P + E)
÷ 7⌉` for its check alone, every place found by a descent; the term is
the greater. The charge is within four times what the commit takes in a
draft past one leaf. A piece is an ispan's share of the pairing. A stray
ispan has a piece per record covering it that you may read.

The budgets:

- `homes × entries + rewindow + fence + by_reference` is held to
  `MAX_PUBLICATION_READS` = 708608 (173 × `MAX_SLOT_SPANS`);
- `homes × entries` is held besides to `MAX_PUBLICATION_ENTRY_READS` =
  65536 (16 × `MAX_SLOT_SPANS`).

The figure 173 is sixteen times 32 2/7 over three, rounded up: 172.2, so
173. A first publication placed ispan for ispan is charged `2 × L + 21`
steps and two sevenths an ispan. With its fence stab that is 32 2/7 at
five levels. Five levels is the tallest a draft of 21,845 ispans stands,
and what one typed in order does.
What the entries' budget admits: 4096 entries over 16 link-holding
homes, 1024 over 64, 16384 — four lists at their cap — over 4.
What the reads admit beside them: one typed word — one placed ispan —
in a draft of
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
the one budget.

**The staged bytes**. Beside the reads, the price counts the bytes the
commit would stage. They come from a worst-case table off the request.
Each ispan is priced at the bytes of the addresses it is journaled with.
The table counts:

- per draft-native ispan, its placement and its correspondence record.
  Per piece the pairing cuts it into, the words placed as fresh identity
  and the record in the draft;
- its values BY THE UNIT: an atom, or a whole run of single bytes, each
  priced one fixed figure and its own bytes;
- per re-windowed draft, its one record of kept places; per kept place,
  that record's change per piece;
- per `links` entry, its copy at the spans its slots spell, and its
  claim. An address is its unit span, and an I-span is itself. A
  member-position span is up to the fewer of its width, the request's
  ispans and one slot's 4096 spans;
- a retraction per `retract` entry, a read-with per `read_with` entry
  and a claim per `supersede` entry;
- per `originals` entry, a retraction. With a `rest`, a fresh mark at
  the rest's spans and the original's stored type;
- the shot's own records: its placing record, with an ispan's bytes per
  ispan the request places and one entry per stretch of `stretches`.
  The member's own address counts in its mint and in that record;
- at the mint form, the edition's mint and claim.

An ispan placed by reference is priced at its own start and width, as
the request spells them. A daughter's address is a component longer than
a trunk member's, and is priced so. A member-position end of more spans
than a slot holds is refused `slot_too_large`.

The bytes are held to the kernel's transaction budget, `MAX_TXN_BYTES` =
67108864 (64 MiB). The price bounds what the kernel charges, so the
kernel's own `txn_over_budget` is met only by a bug or a race.

A request past any of the three budgets is refused
`publication_over_budget`: permanent, no `site`. Its `detail` names each
bound passed, with its figures. The figures are the entries' reads and
budget; the five read terms, their total and budget; and the bytes and
the transaction budget. A refused request takes no write permit and
commits nothing.
`publish_cost` (§Arrangement) answers the same figures and budgets
before the act. A request whose `links` name an `old` also reads its
base's ispans off the same snapshot. That read is no term of the price.

**The position-fenced read**.
No read serves a home's link frontier by itself: `read_link`
past the frontier answers `link_value` with a null `link` and a null `at`,
exactly as an address in a home the reader may not read does, so a
reader of a home it may read finds the frontier by a galloping probe —
ordinals 1, 2, 4, 8, … until the null, then a binary search between
the last link and the first null — `O(log n)` `read_link`s more; a
retracted link still answers its value and its `at`, so the ispan has no
hole.

**Head-float**. Every arrangement reader of a bare document address
answers the document's trunk head, the latest trunk member. These reads
float: `retrieve_v`, `line_numbers`, `retrieve_doc_v_span`,
`retrieve_doc_v_span_set`, `show_origin`, `compare`, the region family
(`image`, `find_links_v`, `count_v`, `window_v`, `count_v_by_home`,
`find_links_v_history`, `retrieve_endsets`), `project` and
`discoverable_from`. A projection's V-coordinates are the head's, as
`image`'s are. `version` of a bare address shares the head's
arrangement. `doc_metadata`'s `arranged_at` is the head's entry; its
`own_count` does not float.

`own: true` reads a published document's pre-chain arrangement.
`image` with
`own: true`, and a `compare` region with `own: true`, read it
un-floated; `doc_metadata`'s `own_count` is its count, `"0"` on most
documents, so a client reads it only where that count is above `0`.

Undecided: today the pre-chain arrangement is kept once a member stands,
and `own: true` reads it. This may change.
<!-- design: asked PUB version-chain B3 -->

**The deposit cell**. A declared deposit into a
published chain — `insert` with `deposit` naming a deposit-class type
(§Arrangement), named by the bare address, by the head, or by a pinned
older member — lands in the HEAD member's arrangement and nowhere else,
judged fresh against the head's extent; the atom's identity is minted under the chain of the address
named (`1.0.1.0.1.0.1.4` for the bare address, `1.0.1.0.1.1.0.1.1` for
the member).

Undecided: today the atom is minted under the chain of the address
named, not the member it lands in. This may change.
<!-- design: asked PUB version-chain B5 -->

**The source gate**. An ispan whose origin you may not read is refused
`withheld`. `site.addr` names the first such origin's document, with no
`detail`. An ispan of `doc`'s own I-space, or one the base already
arranges, takes no consult.

The shot's refusals. Each commits nothing.

| code | disposition | `site` | when |
| --- | --- | --- | --- |
| `publication_over_budget` | permanent | — | the in-lock reads are priced past `MAX_PUBLICATION_READS`, their `homes × entries` past `MAX_PUBLICATION_ENTRY_READS`, or the staged bytes past `MAX_TXN_BYTES` (the in-lock reads' budget, above). `detail` names each bound passed, with its figures |
| `doc_not_registered` | reorder | — | `doc` is not registered; at the mint form, `account` is no registered account |
| `not_owner` | permanent | `addr` = `doc` | the session principal does not own `doc` |
| `source_not_registered` | reorder | — | `base`, a named draft, or an ispan's `origin` is not registered |
| `not_owner` | permanent | `addr` = the named draft at fault | the session principal does not own a draft the shot names: `draft`, or one in `also` |
| `bad_ispan` | permanent | — | an ispan's `origin` is not the document that minted its `i_start`, or `i_start` is not a content element |
| `private_source_versionless` | permanent | — | `doc` is private: a private document has no chain |
| `base_not_in_chain` | permanent | — | `base` is a document, or a member, outside `doc`'s chain; or the mint form names a `base` |
| `base_superseded` | permanent | — | the shot names no base and `doc` already has a member |
| `base_extent_too_large` | permanent | — | `base_extent` exceeds the base's arranged content count |
| `withheld` | reorder | `addr` = the origin's document | an ispan's origin is not readable to the session principal |
| `already_published` | permanent | `addr` = the member the words were published into | a draft-native ispan overlaps the `from` of a correspondence record homed in its own draft (the twin fence, above) |
| `too_many_values` | permanent | — | the distinct positions the draft-native ispans name exceed `MAX_REINSERTED_VALUES` = 1048576 positions. A position two ispans name counts once |
| `too_many_values` | permanent | — | the units those positions come to exceed `MAX_REINSERTED_UNITS` = 131072 units. A unit is a value that is not one byte, or a whole run of one-byte values the shot mints together. The count stops at the first unit past the budget, or at the first position holding no value. Neither row carries a `detail`, so the wire does not tell them apart |
| `dangling_source` | permanent | — | an address an ispan names holds no value |
| `too_many_ispans` | permanent | — | the placement exceeds the arrangement's ispan budget |
| `too_many_ispans` | permanent | `addr` = the document whose list it is | an ispan list would pass `MAX_LIST_ISPANS` = 262144 ispans (§Rejection codes): the member's, `addr` = `doc`; a re-windowed draft's, `addr` that draft; or a home's link list, `addr` the home. `detail` gives the count beside the cap. Its `site` tells it from the row above |
| `kept_place_moved` | permanent | `index` = the `ispans` entry, `addr` = the draft | the draft `addr` names, the rendering `draft` or an `also` draft, no longer arranges the entry's words at the kept place its list carries (the kept places, above) |
| `stray_place_unrecorded` | permanent | `index` = the `ispans` entry, `addr` = the draft | a kept place in the draft `addr` names stands beside an ispan of published words the shot does not mint, and no correspondence record you may read names those words whole as its `to` |
| `not_owner` | permanent | `addr` = the account | the mint form's parent account is not the session principal's |
| `claim_refused` | permanent | `addr` = the edition | the document form carries `claim: true` and `doc` already holds a member; `detail` is `member_stands` |
| `head_moved` | permanent | `addr` = the trunk's head | the shot carries `require_head: true`, a member stands, and `base` is not the trunk's head |
| `link_home_refused`, `old_refused`, `duplicate_original`, `read_with_in_links`, `retract_refused`, `read_with_refused` | permanent | `index` = the entry in its own list | a deposit's entry is refused (the deposits' refusals, above); `old_refused`, `retract_refused` and `read_with_refused` carry the cause as `detail` |
| `record_in_links` | permanent | `index` = the entry in `links`, `addr` = the record's type | a `links` entry's type slot names a record's type (no record comes in by a publication, above) |
| `supersede_refused` | permanent | `index` = the entry in `supersede`; at `head_moved`, `index` = 0 and `addr` = the trunk's head | a `supersede` entry is refused, the cause as `detail`: `head_moved`, `not_member`, `base` or `duplicate` |
| `original_refused` | permanent | `index` = the entry in `originals` | an entry of the private rider is refused, the cause as `detail`: `absent`, `not_owner`, `public`, `duplicate`, `not_content_span`, `too_large`, `fenced_type`, `rest_outside`, `unclaimed`; or the original's class: `audit_view`, `not_retraction`, `not_revocation` |

Undecided: today a published document may be named as the `draft`. With
a place in it, the publication is refused `published_target`, ahead of
every entry's check. With no place, the shot lands. This may change.
<!-- design: asked PUB publication B1 -->

The daemon refuses a shot too, ahead of the store. These of its refusals
stand in the table: `record_in_links`, ahead of all else;
`publication_over_budget`; and `retract_refused` and `original_refused`,
where they name the target's class. The others are `credential_refused`, in
this order (§Credential refusals):

- `mint_home_first`: a `publish` at the mint form, by the owner of an
  `account` that holds no document.
- `replaces_not_standalone` and `correspondence_not_standalone`: a `links`
  entry typed in one of those classes, by the owner of its home.
- `claim_first`: the board is unclaimed.
- `signed_session_required`: on a claimed board, a `publish` from a bare
  session by the owner of `doc`, or of the mint form's `account`. A private
  `doc` is no exception.
- `attestation_required` and `attestation_invalid:<cause>`: the entry
  signature is missing, or does not verify.
- `unbound_cell`, `unknown_cell_schema`, `lease_lapsed` and
  `index_rebuilding`: the media door's (§Media).

### Credential refusals

Every `credential_refused` is the ordinary `rejected` shape. `detail`
carries exactly one machine token: key client behavior on the token, never
on prose. The disposition is `"permanent"`, but at the two attestation
codes below, which carry their own classes. A bare session depositing a
credential on a claimed board, for example:

```json
{"code":"credential_refused","detail":"signed_session_required","disposition":"permanent","op":"make_link","resp":"rejected"}
```

**The two attestation codes** answer the write-path check. It runs on a
CLAIMED board, above the claim entry, before the transaction. It judges:

- a publish-class write of the ELEVEN KINDS that have an entry frame, from
  a signed session. The kinds: `create_new_document`, `fork`, `version`,
  `create_well_known_document`, `insert`, `publish`, `make_link`, `emit`,
  `nullify`, `assert_sup`, `edit_link`;
- a `land` (§Landings), the twelfth kind that is signed. Its check is asked
  for in a private project as in a public one, and at its own place among the
  landing's steps;
- at THE RECORD GRADE, every credential deposit above the claim, over the
  record's own `sig`, at the deposit's `make_link` (§The claim ceremony
  and credentials). No other write makes one: a `publish` with such a link
  is refused `record_in_links` (§The publish shot and head-float), and a
  landing `gated_type` (§Landings).

Undecided: today `create_well_known_document` is one of the eleven. It is
checked where its slot's document is born published; at the mailbox's slot
its `attest` is dropped. This may change.
<!-- design: asked SIGNED-OPS write-path B1 -->

The check runs behind the publish-class gate below, and ahead of the
store's own gates. Writes at or below the claim are outside it, and so are
the daemon's own writes as the system account. Six publish-class kinds
have no frame: `delete`, `copy`, `reinstate`, `rearrange`,
`set_arrangement` and `edit`. A published document admits none of them:
the store answers `published_target`.

- `attestation_required`: the write carries no `attest` member.
  Disposition REORDER: send the same content signed and attached. An
  `attest` is DROPPED on a write of the eleven kinds outside the publish
  class, and on the UNCLAIMED board. It is never verified, written or
  refused. On any other op `attest` is an unknown field, refused
  `malformed`. At a credential deposit above the claim, a record that
  carries no `sig` answers `attestation_required` at the deposit's
  `make_link`.

  Undecided: today that answer has disposition reorder. This may change.
  <!-- design: asked SIGNED-OPS record-grade B2 -->

- `attestation_invalid:<cause>`: the `attest` does not verify. The
  `detail` is the code joined to its cause:
  - `signature`: no enrolled key of the algorithm verifies both halves
    over the frame the daemon composed. A `publish` re-submitted over
    another base fails so. PERMANENT: re-compose and re-sign.
  - `not_enrolled_at_position`: the set that opens the writer's account,
    as of the write's base, holds no key of the algorithm. An empty set
    answers it too. PERMANENT.
  - `malformed`: the blob is not the tag's fixed width. PERMANENT.
  - `board_unavailable`: the board has no `H.1`, so the frame's `board`
    term has no value. REORDER: the retry is admitted. On a claimed board
    this holds only while a refused `H.1` is owed, or on a journal damaged
    below `H.1`. The next write's own turn writes the head, so at most ONE
    write meets it. The daemon also writes it with no write sent. It
    retries on its own: its first try 5 s after the refusal, its tries
    never more than a minute apart (§The other endpoints).
  - `withheld`: a `publish` COPIES IN an ispan whose origin the writer may
    not read, and the store would admit the shot. REORDER: re-compose
    without the ispan, or re-send once a grant lets you read its origin.
  - `frame_too_large`: a `publish` whose entry-frame body would pass the
    body budget, 8 MiB (`MAX_REQUEST_BODY`). PERMANENT: publish in
    smaller parts.

  At a credential deposit above the claim, the same causes judge the
  record's `sig`, each in the same class:
  - `signature`: no key of the set that opens the record's HOME verifies
    it over the `record` frame the daemon composed. The anchors alone
    count where the act is anchor-grade.
  - `not_enrolled_at_position`: that set, at that grade, holds no key
    whose row's blob has the `sig`'s width.
  - `malformed`: the `sig` is no hybrid blob's hex: an odd or non-hex
    string, or a width no row takes.
  - `board_unavailable`: as for an entry.

**The entry frame's rows**. Every entry signature is made over
`framed("skep-entry-v1", [alg, board, account, doc, op, body])`: the tag,
then each member as `be32(len) ‖ bytes`. `be32` is a number as four
big-endian bytes, and `be64` one as eight.

- `alg`: the signing key's token.
- `board`: the head document `H.1`'s `(position, chain)` pair,
  `be64(position) ‖ chain`, forty bytes: the position as eight big-endian
  bytes, then the chain's thirty-two raw bytes, not its hex (§The other
  endpoints).
- `account`: the writer's account in the board's local form, dotted
  decimal.
- `doc`: per op (below), one address in dotted decimal. For `edit_link`
  alone it is THE PAIR'S ROW: its two homes as an address-list row of two,
  `0x01 ‖ be64(2) ‖ be32(len) ‖ d_s ‖ be32(len) ‖ d_a`. The successor's
  home comes first, then the claim's.
- `op`: the op-kind token as this document spells it.
- `body`: per op.

The body's rows:

- THE SLOT ROW, a link slot AS THE STORE HOLDS IT, its stored spans
  verbatim and in stored order:
  `0x03 ‖ be64(n) ‖ per span: be32(len) ‖ start ‖ be32(len) ‖ width`, each
  tumbler in dotted decimal. A slot given by ADDRESS stores one unit span
  per address. The address is the start; the width is the unit at the
  address's own length. `1.0.1` is the span from `1.0.1` of width `0.0.1`.
  A slot given as V-SPECS stores the I-extents the store resolves them to,
  against the base the transaction will take. A later reader takes them
  off `read_link` or `find_links`. The EMPTY slot has one spelling,
  `0x03 ‖ be64(0)`. A slot signed over a resolution the base has since
  moved is refused `attestation_invalid:signature`.

  Undecided: today a signer reads that resolution through `image` over
  each source; no read answers a slot's stored form. This may change.
  <!-- design: asked SIGNED-OPS frame D2 -->

- THE ADDRESS-LIST ROW,
  `0x01 ‖ be64(n) ‖ each address be32(len) ‖ dotted decimal`, never a link
  slot's row. It carries the `record` body's two slot rows, the one
  address an optional row names, the base group's member, and the pair's
  row.
- THE OPTIONAL-ADDRESS ROW, one length-delimited group: EMPTY (`be32(0)`)
  where no address is named, else the address as an address-list row of
  one.
- THE VALUE-SEQUENCE ROW, `be64(count)`, then each value
  `be32(len) ‖ bytes`.
- THE EMPTY BODY, the three mints' and the well-known creation's: the
  member PRESENT and empty, `be32(0)` in the frame, each under its op's
  own token.

Each op's `doc` and `body` are stated at the op. The mints' and the
well-known creation's are in §Namespace, with `version` under
§Arrangement. `insert`'s and `publish`'s are in §Arrangement, and the five
link writes' in §Links (writes). The record grade's is in §The claim
ceremony and credentials, and `land`'s in §Landings. A mint's `doc` is the
parent account. The creation's is THE SLOT DOCUMENT's OWN ADDRESS, `<account>.0.<slot>`.

**Three more tokens** (`credential_refused`, PERMANENT):

- `record_sig_required`: an `insert` above the claim, DECLARED under a
  credential kind. Its one value PARSES as a record of that kind and
  carries no `sig` member. Nothing lands. Compose the record WITH its
  `sig` over the `record` frame, then insert and link it. One `insert`
  declared under a credential kind takes no entry signature. Its one value
  parses as a record of that kind, carries its `sig`, and lands in a
  doc 1. Any other bytes declared under the kind, or a signed record
  landed outside a doc 1, take the entry signature as any `insert` does.
- `system_account_keyless`: a credential deposit whose SUBJECT (the
  account the link's `to` names) or whose HOME's owner is the system
  account `1.1.0.1`. It answers ahead of the fold's own verdict, on
  claimed and unclaimed boards alike. On the unclaimed board, a declared
  credential-kind `insert` into that account's doc 1 answers it too.
- `system_account_no_well_known`: a `create_well_known_document`
  (§Namespace) whose `account` is the system account `1.1.0.1`, at EVERY
  `slot`. It answers WHOEVER ASKS, on claimed and unclaimed boards alike.
  It stands in the MINT class of the write order below, so no caller meets
  `claim_first`, a signature demand or `not_owner` first.

**The registrar's gate.** `register_node` (§Namespace) is admitted only
from the board's REGISTRAR. That is the CLAIMANT account's own principal,
in a SIGNED session, under ANY key of that account's enrolled set. A
content-scoped session of the registrar's (§Sessions) is admitted as a
full one is. Every other caller commits nothing, and answers:

- on an UNCLAIMED board, `claim_first`, from bare and signed sessions
  alike;
- from a BARE session on a claimed board, `signed_session_required`,
  whatever principal it binds;
- from any other SIGNED session on a claimed board, `not_registrar`:
  another account's, principal `0`'s, or a keyless account's beneath the
  claimant's. PERMANENT.

A guest answers `unauthenticated` ahead of all three. A refused caller is
told nothing of the address it named: not `not_fresh`, and not `too_deep`.

**The media door's four tokens** (§Media under §Operations):

- `unbound_cell`, `unknown_cell_schema` and `lease_lapsed`, permanent like
  the family's;
- `index_rebuilding`, retry, while the cell index is rebuilt after an
  open.

The door answers them to a value naming a media cell's kind, in a draft
or at the owner's own shot. Every gate above answers first. §Media tables
the four, and pins their spellings.

**The registry sequence's family** (§Registry under §Operations): a
`make_link` typed the registry's binding or endpoint takes a sequence of
its own. So does a registration row that carries a deposit, and so does
the owner's line past the check for secrets. Its refusals
ride the same `rejected` shape under a code of its own,
`registry_refused`: `claim_first`, `signed_session_required`,
`not_doc_one`, `registry_form`, `malformed_record:<cause>`,
`attestation_required` and `attestation_invalid:<cause>`. A token the two
families share is spelled alike. §Registry tables them with their classes.
A registry record's ATOM takes this family's `record_sig_required` at its
`insert`, as a credential record's does.

**The write order.** `unauthenticated` comes first on every path. A guest
write (no token, an unknown token, a dead entry) answers it, never a
credential token. `not_owner` is the store's own code, never a
`credential_refused` detail.

A `publish` with a record's link among its `links` is refused
`record_in_links` next, ahead of every gate below (§The publish shot and
head-float).

**Ordinary (non-deposit) writes** pass five gates, in this order, after
the actor resolves:

1. The MINT class:
   * `mint_home_first`, one of:
     - a `fork`, a `version` or a `stage` by a principal whose account's
       space has never held a document;
     - a `create_well_known_document` (§Namespace) by the owner of the
       `account` it names, at any `slot`, where that account holds no
       document;
     - a `publish` at its mint form (`mint: true`, §The publish shot and
       head-float) by the `account`'s owner, where that account holds no
       document.

     Mint the home first: `create_new_document` becomes the account's
     doc 1 and creates its mailbox in the same commit. At the last two,
     anyone but the owner falls through to the gates below and to
     `not_owner`.
   * `mint_home_public`: an explicit `published:false` on the **first**
     `create_new_document` into an empty account you own. Create the home
     flagless or `published:true`. A non-owner answers `not_owner`
     instead, and a later mint refuses nothing.
   * `system_account_no_well_known` (above) stands in this class too.
2. The `replaces` class, `replaces_not_standalone`: a link write whose OWN
   type slot names the `replaces` type `1.1.0.1.0.1.0.3.12`, alone or
   beside a subtype of its own. That is a `make_link`'s `ty`, an `emit`'s,
   an `edit_link` successor's, or a `publish` `links` entry's `ty` in the
   address form. The type has ONE writer, `make_link`'s
   `replaces` member (§Links). PERMANENT. It answers the owner of every
   home the write names, ahead of the board-state gate. Anyone else meets
   the write's own answer: `not_owner` (or `home_not_registered`) at a
   `make_link` or an `edit_link`, `dc_violation` at an `emit`, and the
   shot's own refusals at a `publish`.
3. The correspondence class, `correspondence_not_standalone`: a link write
   whose OWN type slot names the correspondence record's type
   `1.1.0.1.0.1.0.3.102.1`. It names it alone or beside a subtype of its
   own, in the same four places. The parent `counterpart`,
   `1.1.0.1.0.1.0.3.102`, is no member. The type has ONE writer, the
   `publish` shot's own record class (§The publish shot and head-float,
   the correspondence records). PERMANENT. It answers as the `replaces`
   class does, beside it. Its `nullify` is refused `nullify_audit_view`
   (item 5).
4. The board-state gate, one arm per mode:
   * claimed: `signed_session_required`, the publish class: a bare-session
     op whose write lands in the PUBLISHED world. The inputs:
     - an **explicit** `published:true` on any mint
       (`create`/`fork`/`version`), other than an account's first
       `create_new_document`;
     - a `create_well_known_document` by the account's owner at a slot
       whose document is created PUBLISHED: the bio's (3), the link page's
       (4), the policy document's (5);
     - a flagless `version` of a **published** source;
     - an `insert`, `delete`, `copy`, `reinstate`, `rearrange`,
       `set_arrangement` or `edit` whose `doc` is a published document the
       caller owns. A version member reads as its document (§Arrangement);
     - a link write homed in one, where `edit_link` reads BOTH its homes,
       `d_s` and `d_a`;
     - a `nullify` whose record `home` OR whose `target` link's own home
       is published.

     A foreign or unregistered argument answers the store's own code
     instead (`not_owner`, `*_not_registered`). For `nullify`, both its
     home and its target are judged so, ahead of this gate. Outside the
     gate: signed sessions, draft mints and draft writes, bare reads,
     `delegate`, and the home mint from a bare session. The mailbox's
     creation (`create_well_known_document` at slot 2) is outside it too.
     From a signed session the home mint is publish-class.
   * claimed, `register_node` alone: THE REGISTRAR'S ARM (the registrar's
     gate, above). A BARE session answers `signed_session_required`,
     whatever its principal; a SIGNED session not the registrar's answers
     `not_registrar`. The registrar's `register_node` is admitted and
     carries no `attest`: on it `attest` is an unknown field, refused
     `malformed`.
   * unclaimed: `claim_first`. The unclaimed daemon admits only the
     ceremony's own shape, from bare and signed sessions alike:
     - `delegate` from principal 0;
     - a `create_new_document` into an account holding no documents;
     - an `insert` into the caller's own doc 1.

     Every other write refuses, `register_node` among them. Reads are
     untouched.

     Undecided: today that `insert` is admitted by its address, whatever
     it carries. This may change.
     <!-- design: asked SIGNED-OPS write-path B2 -->
5. The `nullify` class, three cells, one for each class of target link. A
   subtype by prefix is its class's member. It stands behind the
   board-state gate. Before the claim any `nullify` answers `claim_first`.
   Once claimed, a BARE owner's retraction landing in the published world
   answers `signed_session_required`. Once admitted, the record's OWNER
   gets the token, and any other caller answers plain `not_owner`:
   * `nullify_not_retraction`: the target is CREDENTIAL-typed. The token
     reaches the owner of the home the record is filed in.
   * `nullify_not_revocation`: the target is GRANT-typed
     (`1.1.0.1.0.1.0.3.90`, §The read predicate). A grant is withdrawn by
     its revocation. The token reaches the owner of BOTH the record's home
     and the target.
     <!-- design: asked LINK-TYPES supersedes-and-replaces D3 -->
   * `nullify_audit_view`: the target is of a class listed here. Each is
     kept from retraction on one of four grounds. Most are read under the
     AUDIT view, where a retraction would change nothing. A supersession
     claim and a correspondence record are facts of their owner's own past
     act. A published file tree's states and names are what its later
     states rest on. A published judgment and a landing's links are for
     good, since others go by them: a landing may have gone by the
     judgment, and what a landing did is read off its links. The token
     reaches the owner of BOTH the record's home and the target. The
     classes:
     - the succession pair: `successor-of` `1.1.0.1.0.1.0.3.59` and the
       delegator endorsement (`endorse`, `1.1.0.1.0.1.0.3.42`);
     - the consumption marker (`1.1.0.1.0.1.0.3.91`) and the journal
       designation (`1.1.0.1.0.1.0.3.22`);
     - the rail record (`1.1.0.1.0.1.0.3.60`);
     - the steward's classification link (`1.1.0.1.0.1.0.3.61`), where the
       LINK's OWN HOME is published;
     - the `replaces` link a grant is deposited with
       (`1.1.0.1.0.1.0.3.12`, §The read predicate);
     - the registry's classes (§Registry under §Operations): the binding
       (`1.1.0.1.0.1.0.3.55`), the takedown record (`1.1.0.1.0.1.0.3.57`)
       and the policy link (`1.1.0.1.0.1.0.3.58`), each with its subtype
       rows by prefix;
     - the registration's request rows, answer rows and approval link,
       each at its own address (`1.1.0.1.0.1.0.3.54.1.1`, `…3.54.1.2`,
       `…3.54.2.1`, `…3.54.2.2`, `…3.54.2.3`, `…3.54.4`);
     - the correspondence record (`1.1.0.1.0.1.0.3.102.1`), which a
       `publish` writes (§The publish shot and head-float);
     - a file tree's states (`1.1.0.1.0.1.0.3.31`) with their subtype rows
       by prefix, a snapshot `…3.31.1` and a piece `…3.31.2`, where the
       LINK's OWN HOME is published;
     - the names a file tree gives its files (`1.1.0.1.0.1.0.3.27`) with
       their subtype rows by prefix, where the LINK's OWN HOME is published
       and holds a snapshot. A home holds one where a link typed `…3.31` or
       `…3.31.1` is homed there, retracted or not. A piece alone is none;
     - a judgment of a sealed change or of an issue
       (`1.1.0.1.0.1.0.3.63.8`) with its subtype rows by prefix, accepted
       `…3.63.8.1`, declined `…3.63.8.2` and asked `…3.63.8.3`, where the
       LINK's OWN HOME is published. What corrects one is a later judgment
       of the same account that names it, in its `to`, beside what is
       judged;
     - a landing's links (`1.1.0.1.0.1.0.3.67`), which lead from the record
       of a landing, of a change sent back or of a commit that leaves a
       landed change out, with their subtype rows by prefix, sealed-for
       `…3.67.1`, where the LINK's OWN HOME is published. No later link
       corrects one. What a landing did is taken back by a later act on the
       project, as the landing of a revert, and the link stays;
     - the SUPERSESSION CLAIM, `assert_sup`'s and `edit_link`'s, typed
       `1.1.0.1.0.1.0.1.4`, where both of these hold:
       - its `new` (its `to`, one address) is homed in a PUBLISHED
         document, a version member being published as its chain is;
       - its `old` (its `from`) is the claim's owner's own: a link that
         owner owns, or a version member of that owner's own chain.
         `publish`'s `supersede` names such a member (§The publish shot
         and head-float).

       Undecided: today a CREDENTIAL-typed `old` counts as the owner's own
       where its SUBJECT is the account that owns the claim, wherever it
       is homed. This may change.
       <!-- design: asked PUB records B2 -->

   OUTSIDE the list, each an ordinary link whose owner's retraction lands:
   * the endpoint (`1.1.0.1.0.1.0.3.56`);
   * the registration's vouch (`1.1.0.1.0.1.0.3.54.3`);
   * the owner's line past the check for secrets (`1.1.0.1.0.1.0.3.64`);
   * the edition claim (`…3.14`);
   * a draft-homed classification link;
   * a snapshot, a piece or a name link in a private home, whatever that
     home holds;
   * a judgment or a landing's link in a private home;
   * the links that lead from a change (`…3.66`), for-tree `…3.66.1` among
     them, in any home;
   * a name link in a home that holds no snapshot;
   * a file tree's designation (`…3.28`);
   * any other supersession claim;
   * a link whose type slot names two types or more, whichever they are.
     The board knows a class by a slot of ONE address. So a link typed a
     judgment AND another type is found by a search for either, and its
     owner can take it back. Whoever writes a link that has to stay names
     its type once and alone. A judgment or a landing's link whose slot
     names its ONE type twice names no other, and is kept all the same.

   A class whose rows are members by prefix takes a type beneath it that
   has no row yet as well. `GET /kept` answers for one type, before
   anything is written (§The other endpoints).

   ONE code covers the list; a client splits the face by the target's
   type, which the owner can read.

**Credential deposits**, writes whose TYPE slot names a credential type
(§The claim ceremony and credentials), run a stricter order:

* Ahead of any lock, the shape slots:
  - `emit_not_make_link`: every credential-typed `emit`;
  - `resolved_from`: a credential `make_link` whose `from` or `to` is the
    V-spec form or the I-span form, and every credential-typed
    `edit_link`;
  - `replaces_not_credential`: a credential-typed `make_link` carrying a
    `replaces` member. PERMANENT, from every hand.
* Under the credential write lock, the identity fold's own verdict. A
  deposit the fold would record but never honor is refused up front with
  the fold's token:
  - `malformed_shape`;
  - `not_doc_one`: a credential link homed in a document of its account
    other than doc 1;
  - `no_holder`, `not_genesis_registry`, `not_holder_retirement`;
  - `would_empty`: a retirement naming the whole enrolled set;
  - `nothing_changed`, `already_claimed`, `claimant_keyless`,
    `claimant_not_top_level`;
  - `unpublished`: the deposit's home is a DRAFT document. It is read
    ahead of the home pin and of the payload parse, so a draft-homed
    deposit answers it whatever its record says;
  - `malformed_payload:<sub>`, with `<sub>` one of `too_large`,
    `foreign_content`, `missing_value`, `not_utf8`, `bad_record`,
    `duplicate_key:<n>` and `empty`. `<n>` is a 1-based ENTRY index into
    the record's `keys` or `fingerprints` array.
* Then the daemon's own slots, in order:
  1. ONE slot holding TWO tokens, in this order:
     - `preview_key` FIRST: an enrollment record naming ANY key of the
       preview kind, `fndsa512-preview-ed25519`, on a daemon launched
       without `--allow-preview-keys` (§The claim ceremony and
       credentials). It reaches EVERY enrollment record, a genesis
       included. The test reads the entry's `alg` and decodes nothing, so
       a preview key that also fails to decode answers this token.
     - `undecodable_key`: valid-hex key bytes ANY HALF of which does not
       decode. The Ed25519 half decodes to no point, the post-quantum half
       to no key; the FN-DSA half's header byte is among its checks.
       <!-- design: asked AUTH refusals D8 -->
  2. `too_many_enrolled`: the enrolled-set cap, **16**, on the enroll arm
     only. The ceremony's genesis is exempt from the SET's cap, but ONE
     genesis record naming more than **16** keys answers this token too.
  3. ONE slot holding TWO tokens, in this order:
     - `content_session` FIRST: ANY credential-typed deposit (an
       enrollment, a retirement or a claim) from a CONTENT-scoped session
       (§Sessions), whatever key opened it. The act needs a FULL session.
     - `anchor_session_required`: an anchor act from a session no ANCHOR
       key of the account established. A bare session never satisfies it.
       The anchor acts are:
       - an anchor retirement;
       - a post-genesis anchor-flagged enrollment;
       - a genesis that is a HANDOFF, where the set that opens the account
         holds an anchor.

       A genesis is measured at the nearest KEYED account above its
       address, the account whose keys open it. It is device-grade, from
       any signed session, where it is one of:
       - a HIRE's: beneath that account's agent space, a child of its
         first sub-account `X.1`;
       - a SPAWN's: beneath an AGENT, a keyed account standing at `P.1.n`
         beneath its own nearest keyed account `P`;
       - an ADMISSION's: a direct child of a forked lineage's SEAT, other
         than that seat's own first sub-account. The seat is the
         blocked-prefix list's binding-writing account, where the
         operator's header names one that is not the claimant.

       ANYWHERE ELSE beneath a party's keys it is that party's HANDOFF,
       the first sub-account ITSELF included. A genesis into a top-level
       account's first sub-account answers `not_genesis_registry` (above)
       instead, from every hand. A top-level account's own genesis meets
       no gate here.
  4. The two board-state arms again:
     - claimed: `signed_session_required` for ANY bare-session deposit,
       genesis included. Then, still claimed, THE RECORD GRADE:
       `attestation_required` where the record carries no `sig`. And
       `attestation_invalid:<cause>` answers where no key verifies it as
       of the deposit's base (`signature`, `not_enrolled_at_position`,
       `malformed`, above);
     - unclaimed: `claim_first` for any deposit other than the ceremony's
       own genesis and claim.

  The tokens ahead of `content_session` stay ahead: a content session's
  retry of an act another session committed still answers the fold's own
  token (`nothing_changed`, `already_claimed`).
* Behind the unclaimed arm, the CLAIM's own admission, `claim_residue`.
  The claim deposit is admitted only where the top-level account space
  holds EXACTLY ONE principal above the genesis floor. It must be the one
  this ceremony's own `delegate` minted. Otherwise it is refused, from
  every hand, bare and signed alike. `next_account_prefix` under the node
  answers the same frontier: `1.0.1` on a board with no residue. A refused
  claim commits nothing, and the board stays unclaimed. The fold's own
  verdicts stand ahead: an `already_claimed`, `claimant_keyless` or
  `claimant_not_top_level` claim never reaches this token.

## Operations

### Namespace

**`create_new_document`** — mint an empty document in `account`, an
account you own. → `ack_addr` (the new document's address). The example
carries the optional idempotency `id`:

<!-- wire: request create_new_document -->
```json
{"account":"1.0.1","id":"req-1","op":"create_new_document"}
```

It takes the optional `published` flag: `true`, `false` or absent.
`null` is absent.

- Absent: the account's first document is born published, as its home
  page. Every later one is private.
- `true` publishes. `false` keeps the document private.
- `credential_refused:mint_home_public`: `published:false` on the
  account's first mint. Permanent.

The account's first mint also creates its mailbox, `<account>.0.2`,
private and empty, in the same commit. The ack names the home.

The address answered follows the account's own count. The home page is
document 1. A second document stands at the account's address followed
by `.0.64`, a third at `.0.65`. Numbers 2 to 63 are kept for well-known
documents, in every account.

On a claimed board, a mint born published carries the optional top-level
`attest` member, the entry signature (§Credential refusals). A mint is
born published where it is:

- `published:true` into an account that already holds a document;
- an account's first mint from a signed session, flagless or
  `published:true`.

Its frame's slots:

- `doc`: the parent account, `account` itself;
- `op`: `create_new_document`;
- `body`: empty, `be32(0)`, the member present.

Its refusals on a claimed board:

- `credential_refused:signed_session_required`: a bare session's mint
  born published, other than the account's first.
- `credential_refused:attestation_required`: a signed session's mint
  born published carries no `attest`.
- An account's first mint from a bare session is outside the publish
  class. It takes no `attest`.

**`delegate`** — make the account `new_prefix` under an account or node
you own, and seat principal `new_id` there, in one commit. → `ack_addr`
(the new account's address).

- `new_id`: a whole number no larger than `9007199254740991`, which is
  2^53 − 1.
- `new_prefix`: the next prefix under its parent. `next_account_prefix`
  names it.

Its refusals:

- `malformed` under the op `unparseable`: `new_id` is past that bound.
  It has no code or token of its own, and nothing commits.
- `not_valid`: `new_prefix` is not T4-valid.
- `not_account_tier`: `new_prefix` is not account-tier. Its zero
  components must be exactly one.
- `too_deep`: `new_prefix` has more than 64 components.
- `not_top_down`: a principal already sits strictly under `new_prefix`.
- `not_next_form`: `new_prefix` is not the next prefix under its parent.
- `not_authorized`: you are not the effective owner of `new_prefix`. A
  delegation that has landed answers this when it is sent again.

§Rejection codes gives the rest, under Namespace/authority.

<!-- wire: request delegate -->
```json
{"new_id":2,"new_prefix":"1.0.2","op":"delegate"}
```

**`register_node`** — admit the node address `addr`, which provisioning
chose. → `ack_addr`.

Only the registrar is admitted: the claimant account's own principal, in
a signed session under any key of that account's set. Every other caller
is refused, and nothing commits:

- `unauthenticated`: a guest.
- `credential_refused:claim_first`: the board is unclaimed, whatever the
  session.
- `credential_refused:signed_session_required`: a bare session on a
  claimed board.
- `credential_refused:not_registrar`: a signed session of any other
  principal (§Credential refusals, the registrar's gate).

Only the registrar meets the store's refusals:

- `not_valid`: `addr` is not T4-valid.
- `not_node`: `addr` is not node-level.
- `too_deep`: `addr` has more than 32 components.
- `not_fresh`: the node is already admitted.
- `not_descendant_of_bootstrap`: `addr` is not under the bootstrap node
  `1`.

`attest` is an unknown field on `register_node`, and the frame is
refused `malformed`.

<!-- wire: request register_node -->
```json
{"addr":"1.1","op":"register_node"}
```

**`fork`** — mint an empty account-tier document in your own account. It
shares no content: the content-sharing fork is `version`. → `ack_addr`.

<!-- wire: request fork -->
```json
{"op":"fork"}
```

- `credential_refused:mint_home_first`: your account holds no document
  yet.

`fork` takes the optional `published` flag, as `create_new_document`
does. Absent keeps the fork private.

On a claimed board, a fork with `published:true` carries `attest`, and
meets the refusals a mint born published meets. Its frame's slots:

- `doc`: your own account;
- `op`: `fork`;
- `body`: empty, `be32(0)`, the member present.

**`stage`** — make a private draft in your own account that holds
`from`'s whole content, and record where the draft began, in one commit.
→ `ack_addr` (the new draft's address).

`from` is any document you may read: a version member, a published
document, or a draft. The draft takes `from`'s reading surface, as
`version` does (§Arrangement). For a published document with versions,
that is its head. No link is copied.

<!-- wire: request stage -->
```json
{"from":"1.0.1.0.1.1","op":"stage"}
```

- `credential_refused:mint_home_first`: your account holds no document
  yet.
- `withheld`: you may not read `from` (§The read predicate).
- `source_not_registered`: `from` names no document.

The draft is always private. `stage` takes no `published` and no
`attest`: either is an unknown field, and the frame is refused
`malformed`. A bare session may stage on a claimed board.

`doc_metadata` answers the draft's record: its `base`, `base_copied`,
`source` and `merge` (§The response envelope). Undecided: today a shot's
own `base` is taken as the request states it. Nothing compares it with
the draft's recorded base. This may change.
<!-- design: asked PUB publication B2 -->

**`create_well_known_document`** — create the document at one of
`account`'s four well-known slots, the address `<account>.0.<slot>`.
`slot` is required, a number, and names which:

| `slot` | the document | created |
|---|---|---|
| `2` | the account's MAILBOX, `1.0.1.0.2` for the account `1.0.1` | PRIVATE |
| `3` | the account's BIO | PUBLISHED |
| `4` | the account's LINK PAGE | PUBLISHED |
| `5` | the account's POLICY DOCUMENT | PUBLISHED |

Each is created empty, by the account's owner alone, once. → `ack_addr`
(the document's address).

<!-- wire: request create_well_known_document -->
```json
{"account":"1.0.1","op":"create_well_known_document","slot":2}
```

The account's first `create_new_document` creates the mailbox. So on an
account that holds its home, a call at slot 2 is answered the mailbox
standing, as a second call is (below).

A published slot's first version, `<account>.0.<slot>.1`, comes by an
ordinary `stage` and `publish` (§Arrangement). Until then the document
is published and holds nothing.

On a claimed board, the creation at slot 3, 4 or 5 is publish-class:

- `credential_refused:signed_session_required`: a bare session.
- From a signed session it carries `attest`, the entry signature
  (§Credential refusals), with these slots:
  - `account`: the session's own;
  - `doc`: the slot document's own address, `<account>.0.<slot>`;
  - `op`: `create_well_known_document`;
  - `body`: empty, `be32(0)`, the member present.

<!-- wire: request create_well_known_document attested -->
```json
{"account":"1.0.1","attest":{"alg":"mldsa65-ed25519","sig":"00"},"op":"create_well_known_document","slot":5}
```

(The example's `sig` is cut to one byte; the production row's is 6,746
hex.)

The creation at slot 2 is never publish-class. A bare session may make
it on a claimed board, and it signs nothing. An `attest` sent at slot 2
is admitted and dropped: never verified, never written. `published` is
an unknown field on this op, and the frame is refused `malformed`.

A second call at a slot is answered `ack_addr` with the same `addr`, and
commits nothing. It carries `"committed": false` (§The response
envelope). Its `at` is the position the call was judged at, not the
creation's. A re-send under the first request's `id` is answered the
first acknowledgment whole (§Correlation and idempotency).

Its refusals, in the order a caller meets them (§Credential refusals):

- `malformed`, the frame unparsed (`op: unparseable`): no `slot`, or a
  `slot` that names none of the four. Such a `slot` is `1`, `6`, `63`,
  `64` or a string.
- `unauthenticated`: a guest.
- `credential_refused:system_account_no_well_known`: `account` is the
  system account `1.1.0.1`, whoever asks, at every slot.
- `credential_refused:mint_home_first`: the owner's account holds no
  document yet.
- `credential_refused:claim_first`: the board is unclaimed.
- At slot 3, 4 or 5 on a claimed board:
  `credential_refused:signed_session_required`,
  `credential_refused:attestation_required`, or
  `credential_refused:attestation_invalid:signature` where the `attest`
  does not verify.
- `not_owner`: the caller does not own `account`. It is told nothing of
  the account.
- `not_an_account`: `account` names no registered account. Only the
  owner of the space it names is told this.

A stranger's read of `<account>.0.2` is answered `withheld` where the
account has a home page, and `doc_not_registered` where it has none.
`<account>.0.3`, `.0.4` and `.0.5` answer `doc_not_registered` until
they are created.

**`next_account_prefix`** — the next prefix a `delegate` under `parent`
must name. → `maybe_addr`. It is `null` where `parent` is no registered
node or account, or where the next prefix would pass the 64-component
cap.

<!-- wire: request next_account_prefix -->
```json
{"op":"next_account_prefix","parent":"1"}
```

**`principal_prefix`** — the address principal `principal` is seated at:
its account, or the node `1` for principal 0. The argument is named
`principal` on the wire (the envelope key `id` is the idempotency slot).
→ `maybe_addr`, `null` for a principal seated nowhere.

<!-- wire: request principal_prefix -->
```json
{"op":"principal_prefix","principal":2}
```

**`effective_owner`** — who owns `addr`: the longest registered prefix
that contains it, and the principal seated there. `addr` is any address
in this board's own form. It need not be allocated, and it names no
document. → `effective_owner`: `{prefix, principal}`.

- Both members are always present.
- Both are `null` only where no registered prefix contains `addr`: an
  address not under the node `1`.
- `prefix` equals `addr` only where `addr` is itself a seat.
- No session is needed. Every caller gets the same answer.
- `/op-at` serves it too, as of any committed position.

In the example `1.0.1.1` is not allocated: the answer (§The response
envelope's `effective_owner` example) names `1.0.1`, the seat above it,
and that seat's principal.

<!-- wire: request effective_owner -->
```json
{"addr":"1.0.1.1","op":"effective_owner"}
```

**`doc_metadata`** — the publication metadata of each document of
`docs`. `docs` is a list of up to 4,096 addresses (the wire's list cap),
a single document a list of one. The list is read at one position. Each
entry is answered in the request's order, as a read of it alone is
answered. → `doc_metadata`.

Each entry gives (§The response envelope, `doc_metadata`):

- `published`, `owner`, and `head`, the newest member of its chain;
- `birth` and `birth_extent`, its birth version and that version's birth
  content;
- `source` and `source_copied`, what a `version` or a `stage` copied
  into it;
- a member's shot terms, `shot_base` and `stretches` among them, and
  `chain_depth`;
- `base`, `base_copied` and `merge`, a draft's recorded base (`stage`,
  above);
- `own_count`, `arranged_at`, and the address's age, `at`, `time` and
  `time_from`.

Each address is a document argument, judged in its own entry:

- `withheld`: you may not read it.
- `doc_not_registered`: it names no document.
- A version member answers its document's state and its own age.
- An address named twice is answered twice. An empty list answers an
  empty `docs`.

No entry fails the list. A list past the cap is refused at the parse,
`malformed` under the op `unparseable`, its `detail` naming `docs`. A
frame naming `doc` is refused as any unknown field is.

<!-- wire: request doc_metadata -->
```json
{"docs":["1.0.1.0.1"],"op":"doc_metadata"}
```

<!-- wire: request doc_metadata -->
```json
{"docs":["1.0.1.0.1.1","1.0.1.0.64"],"op":"doc_metadata"}
```

### Identity reads

**`key_set`** — the credential table of `account`. → `key_set`.

- No session is needed. Every caller gets the same answer.
- `/op-at` serves it too, as of any committed position.
- `not_an_account` (`reorder`): `account` is not an account.
- An account with no keys answers empty lists.
- An `id` is accepted and ignored, as on every read.

```json
{"account":"1.0.1","op":"key_set"}
```

### Arrangement (document editing)

Who may write:

- `insert`, `delete`, `copy`, `reinstate`, `rearrange`, `edit` and
  `set_arrangement` need the session principal to own `doc`. A
  non-owner is refused `not_owner`, permanent, with `doc` in
  `site.addr`.
- `copy`'s source spans must be readable to the principal. So must the
  origins of the ispans a `reinstate` or a `set_arrangement` places.
  The first unreadable one is refused `withheld`, naming it (§The read
  predicate).

Published documents:

- On a published `doc`, or a version member of one, all seven are
  refused `published_target` (§The version-chain refusals).
- The one exception is a declared deposit `insert` (below).
- On a claimed board, a bare session's write into a published document
  it owns meets `credential_refused:signed_session_required` first
  (§Credential refusals).

The typed state:

- All seven carry `as_of`, required: the position of the document state
  the frame was typed against. A frame without it is `malformed` (§The
  request envelope).
- A frame whose `as_of` is below the position where `doc`'s arrangement
  last changed is refused `arrangement_moved` (§Rejection codes).
- `doc_metadata` serves that position as `arranged_at` (§The response
  envelope).
- A declared deposit is checked against the arrangement it lands in.
  For a deposit naming an older member, that is the head's.

The list cap:

- One ispan list holds at most 262,144 ispans (`MAX_LIST_ISPANS`).
- A write that would leave a list longer is refused `too_many_ispans`.
  `site.addr` names the document whose list it is.

Signatures:

- `insert` and `version` take an optional top-level `attest` member,
  the entry signature. Their entries give its frame.
- On `delete`, `copy`, `reinstate`, `rearrange`, `edit` and
  `set_arrangement`, `attest` is an unknown field. The frame is refused
  `malformed` (§The request envelope).

The values an `insert` or an `edit` mints meet the media door's
refusals (§Media).

§Rejection codes gives each arrangement code and when it answers, under
Arrangement. Each entry below names the ones its own members decide.

**`insert`** — insert content into `doc` at V-position `at`. Each element
of `values` is a §Content values write form. → `ack_addr` (the first
minted I-address).

- `malformed`, at the parse (§The request envelope): `values` holds more
  than 262,144 values.
- `empty_content`: `values` is empty.
- `too_many_ispans`: the insert would leave the list it lands in past
  the list cap.

This example inserts eleven single-byte values at eleven positions. The
string form is per-byte:

<!-- wire: request insert -->
```json
{"as_of":7,"at":{"ordinal":"1","subspace":"1"},"doc":"1.0.1.0.1","op":"insert","values":["hello, wire"]}
```

An atom form mints one composite value, whose inside has no address
(§Content values). This mixed example seats fourteen per-byte values,
one composite, two raw bytes and one non-UTF-8 composite. That is
eighteen positions:

<!-- wire: request insert -->
```json
{"as_of":7,"at":{"ordinal":"1","subspace":"1"},"doc":"1.0.1.0.1","op":"insert","values":["per-byte text ",{"atom":"one indivisible value"},{"hex":"c328"},{"atom_hex":"00ff"}]}
```

The optional top-level `attest` member is the entry signature:
`{"alg": <an ALGS token>, "sig": <hex>}`.

- On a claimed board, an `insert` that lands in the published world
  must carry one.
- Without it, the write is refused
  `credential_refused:attestation_required`. One that does not verify
  is refused `credential_refused:attestation_invalid` (§Credential
  refusals).
- It is made by a hybrid key enrolled on the writer's account as of the
  write's base.
- It signs this entry frame:
  `framed("skep-entry-v1", [alg, board, account, doc, op, body])`.
  - `board`: the head document `H.1`'s `(position, chain)` pair, as its
    forty bytes (§Credential refusals, the entry frame's rows);
  - `account`: the writer's account;
  - `doc`: the document's trunk;
  - `op`: `insert`;
  - `body`: the declared type, then the values placed with their count.
- A declared deposit of one credential or registry record into a doc 1
  needs none, where the record carries its own `sig`. That `sig` is
  checked at the `make_link` that names the record (§The claim ceremony
  and credentials).
- On a claimed board, a declared record with no `sig` is refused
  `credential_refused:record_sig_required`.
- Below the claim, the member is dropped unread.

The optional `deposit` member declares a deposit. Its value is the type
address of the record class.

- Absent means no deposit. `true`, `false`, `null` and any other
  non-address are `malformed`.
- The class holds these types, each by exact address:
  - enroll `1.1.0.1.0.1.0.3.1`;
  - retire `1.1.0.1.0.1.0.3.2`;
  - the registry's parsed rows (§Registry: the binding, the endpoint and
    the registration's deposit-carrying rows);
  - the owner's line past the check for secrets `1.1.0.1.0.1.0.3.64`.
- A published document admits an `insert` only where all three hold:
  - it is declared;
  - its type is one the class holds;
  - its `at` is a content position past every arranged one.
- Any other `insert` into a published document is refused
  `published_target`.
- A declared insert past the append boundary is refused
  `out_of_bounds`.
- Into a draft, the declaration is inert.
- The canonical frame carries `deposit` only where it is declared.

This example deposits one enrollment record atom at the head's second
position:

<!-- wire: request insert -->
```json
{"as_of":7,"at":{"ordinal":"2","subspace":"1"},"deposit":"1.1.0.1.0.1.0.3.1","doc":"1.0.1.0.1","op":"insert","values":[{"atom":"one credential record"}]}
```

**`delete`** — remove `width` positions of `doc` starting at `p`. → `ack`.

- `not_arranged`: `p` names no arranged content position.
- `empty_width`: `width` is zero.
- `too_many_ispans`: the removal would leave `doc`'s list past the list
  cap. A removal that begins and ends inside one ispan leaves it two.

<!-- wire: request delete -->
```json
{"as_of":7,"doc":"1.0.1.0.1","op":"delete","p":{"ordinal":"3","subspace":"1"},"width":"2"}
```

**`copy`** — transclude the given source spans into `doc` at `at`. The
content keeps its identity, and no bytes are copied. → `ack`.

- `empty_result`: nothing is left to place once the specs are clipped.
- `too_many_ispans`, with no site: the placement passes
  `MAX_PLACED_ISPANS` (65,536 ispans, the specs resolved).
- `too_many_ispans`, naming `doc`: the copy would leave `doc`'s list
  past the list cap.
- `arrangement_moved` is judged on `doc` alone, never on the sources.

<!-- wire: request copy -->
```json
{"as_of":7,"at":{"ordinal":"6","subspace":"1"},"doc":"1.0.1.0.1","op":"copy","specs":[{"source":"1.0.1.0.64","span":{"start":"1.1","width":"0.5"}}]}
```

**`reinstate`** — place ispans of content I-addresses into `doc` at
V-position `at`, by identity. → `ack`.

Each ispan is `origin`, `i_start`, `width`, the form `publish`'s ispans
take. An ispan names content positions some document minted, whether or
not any arrangement holds them now.

- `malformed`, at the parse: `ispans` holds more than 4,096 ispans.
- `empty_result`: `ispans` is empty.
- `bad_ispan`: an ispan is no content ispan of its stated `origin`.
- `source_not_registered`: an `origin` is not registered.
- `dangling_source`: an address an ispan names holds no value.
- The first defective ispan decides.
- `too_many_ispans`: the placement would leave `doc`'s list past the
  list cap.
- `arrangement_moved` is judged on `doc` alone, never on the origins.

<!-- wire: request reinstate -->
```json
{"as_of":7,"at":{"ordinal":"3","subspace":"1"},"doc":"1.0.1.0.64","ispans":[{"i_start":"1.0.1.0.64.0.1.4","origin":"1.0.1.0.64","width":"5"}],"op":"reinstate"}
```

**`rearrange`** — swap regions of `doc`'s content about three or four
cut positions. → `ack`.

- The cuts are content positions, strictly ascending, from 1 to one
  past the end.
- Each region runs from its cut up to the next cut, not including it.
- Three cuts `a < b < c` swap `[a, b)` and `[b, c)`. From `a` the
  content reads `[b, c)`, then `[a, b)`.
- Four cuts `a < b < c < d` swap `[a, b)` and `[c, d)` around `[b, c)`.
  From `a` it reads `[c, d)`, `[b, c)`, `[a, b)`.
- The content outside is untouched. Every unit keeps its identity.
- Over `abcde`, cuts 2, 4, 6 give `adebc`, and cuts 1, 2, 3, 4 give
  `cbade`.

Its refusals:

- `bad_cut_count`: there are neither three cuts nor four.
- `not_ascending`: the cuts are not strictly ascending.
- `out_of_bounds`: a cut lies below 1 or past one past the end.
- `too_many_ispans`: the rearrange would leave `doc`'s list past the
  list cap. A cut inside an ispan leaves it two.

<!-- wire: request rearrange -->
```json
{"as_of":7,"cuts":[{"ordinal":"1","subspace":"1"},{"ordinal":"3","subspace":"1"},{"ordinal":"6","subspace":"1"}],"doc":"1.0.1.0.1","op":"rearrange"}
```

**`edit`** — make a list of positional changes to one draft in one
commit. → `ack_addr` or `ack`.

`ack_addr` carries the first I-address the frame minted. A frame that
mints nothing answers `ack`.

`changes` is a list of `{"at", "width", "values"}`:

- `at`: a content V-position, in `insert`'s form;
- `width`: how many positions are removed from `at` on;
- `values`: what is minted where they stood, each element a §Content
  values write form.

A change whose `values` is `[]` is a removal alone. One whose `width` is
`"0"` is a placement before `at` alone, and its `at` may be one past the
end. Any other change is a replacement.

- Every `at` is a position in the state the frame is typed against.
- Each change's `at` is at or past the `at + width` of the change before
  it. Two placements at one position stand in the frame's order.
- The values are minted in the frame's order. A change's first value
  stands at `ack_addr` plus the values of the changes before it.
- `edit` may carry `head`, with the checks `set_arrangement` gives it
  (below). Either ack then carries `head_moved` where the trunk has
  moved past it (§The response envelope).
- Sent again under its `id` in the same session, the frame is answered
  the acknowledgment it was given (§Correlation and idempotency).

Its refusals:

- `malformed`, at the parse (§The request envelope):
  - more than 4,096 changes;
  - more than 262,144 values over all the changes together;
  - a change out of order or overlapping, named in `site.index`;
  - a `base` or a `merge` member, which is an unknown field on `edit`.
- `empty_result`: `changes` is empty.
- A change's own refusals name it in `site.index`, its index in
  `changes`.
- `too_many_ispans`: the changes together would leave the draft's list
  past the list cap. It names no change.

This example changes the draft `1.0.1.0.64` as read at position 12.
`Hi ` is placed at its start, its fourth and fifth positions are
replaced by one character, and its ninth is removed:

<!-- wire: request edit -->
```json
{"as_of":12,"changes":[{"at":{"ordinal":"1","subspace":"1"},"values":["Hi "],"width":"0"},{"at":{"ordinal":"4","subspace":"1"},"values":["é"],"width":"2"},{"at":{"ordinal":"9","subspace":"1"},"values":[],"width":"1"}],"doc":"1.0.1.0.64","op":"edit"}
```

**`set_arrangement`** — the same operation as `edit`, with ispans in
place of values. → `ack`.

It keeps `edit`'s form, bounds, refusals and `head_moved`, but for what
this entry says.

- Each change is `{"at", "width", "ispans"}`. Each ispan is `origin`,
  `i_start`, `width`, placed as `reinstate` places it.
- A frame places at most 65,536 ispans over all its changes. Past that,
  the frame is refused `malformed`, with the count.
- A top-level `ispans` is an unknown field. The frame is refused
  `malformed`.
- An empty `changes` is refused `empty_result`, unless `base` or
  `merge` is present.
- The origins consulted are those of the ispans the frame places. An
  ispan the frame leaves standing is not asked.
- `too_many_ispans`: the changes together would leave the draft's list
  past the list cap. It names no change.

Three optional members follow. Each may be absent, and `null` reads as
absent. A fork is a document with no recorded base whose `source` is a
published surface.

`head` is `{"at": <address>, "extent": <nat>}`: the version the merge
was composed on, and its content count as read then.

- `source_not_registered`: `at` names no registered document.
- `base_not_in_chain`: on a draft with a recorded base, or a fork, `at`
  lies off that chain. A fork's chain is its source's.
- `base_extent_too_large`: on such a draft, `extent` passes `at`'s
  current count.
- On any other draft, nothing more of `head` is checked.
- `fork_base_moved`: on a fork, `at` is not the fork's source.
  `site.addr` names the source.
- A trunk head that has moved past `at` refuses nothing. The write lands,
  and the ack carries `head_moved`.

`base` is `{"at": <address>, "extent": <nat>}`: the base to record.
Present, the draft's recorded base moves to it in the same commit, and
its `source` is kept. `doc_metadata` serves the recorded base as `base`
and `base_copied`. Absent, nothing of the record moves, the marker
included.

- `no_base_to_record`: the draft has no recorded base.
- `source_not_registered`: `at` names no registered document.
- `base_not_in_chain`: `at` lies off the recorded base's chain.
- `base_extent_too_large`: `extent` passes `at`'s current count.

`merge` is `{"sides": [addresses], "at": <position>}`: the merge the
draft is to carry. `sides` may be empty. Its head is the frame's `head`.

- A `merge` without a `head` is `malformed`.
- It is recorded only beside a `base`, as the draft's marker.
  `doc_metadata` serves it as `merge`.
- Absent beside a `base`, the marker is cleared.
- `merge.at`, optional, puts a marker back at that position. Absent,
  the board stamps the marker with this commit's position.
- `merge.at` without a `base` is `malformed`.
- `marker_not_restorable`: `merge.at` names no marker the board stamped
  on this draft since a publication last moved its base. The marker
  must carry these `sides` and this `head`.

This example lands a merge into the staged draft `1.0.1.0.64`. The merge
was composed on version 2 of `1.0.1.0.1`, read at six positions. Its one
side is the daughter `1.0.1.0.1.1.1`. The draft's third position is
replaced by two of the edition's, and two of the draft's own are placed
at its seventh. The frame records version 2 as the draft's base, and the
marker beside it:

<!-- wire: request set_arrangement -->
```json
{"as_of":12,"base":{"at":"1.0.1.0.1.2","extent":"6"},"changes":[{"at":{"ordinal":"3","subspace":"1"},"ispans":[{"i_start":"1.0.1.0.1.0.1.3","origin":"1.0.1.0.1","width":"2"}],"width":"1"},{"at":{"ordinal":"7","subspace":"1"},"ispans":[{"i_start":"1.0.1.0.64.0.1.1","origin":"1.0.1.0.64","width":"2"}],"width":"0"}],"doc":"1.0.1.0.64","head":{"at":"1.0.1.0.1.2","extent":"6"},"merge":{"sides":["1.0.1.0.1.1.1"]},"op":"set_arrangement"}
```

Say that landing committed at position 13. The merge was taken out at
14 by a frame of no change, the same base and no `merge`, and the
draft's words were kept. This frame puts the marker back. It carries no
change again, the base and the head, and the marker's `sides` with the
landing's position. The draft's marker stands again with `at` 13:

<!-- wire: request set_arrangement -->
```json
{"as_of":14,"base":{"at":"1.0.1.0.1.2","extent":"6"},"changes":[],"doc":"1.0.1.0.64","head":{"at":"1.0.1.0.1.2","extent":"6"},"merge":{"at":13,"sides":["1.0.1.0.1.1.1"]},"op":"set_arrangement"}
```

**`version`** — the content-sharing, copy-on-write fork of `d_src`.
→ `ack_addr` (the new version's address).

<!-- wire: request version -->
```json
{"d_src":"1.0.1.0.1","op":"version"}
```

- Where you own `d_src`, the new version is a member of its chain:
  `1.0.1.0.1.1`, `1.0.1.0.1.2`, and so on.
- Where you do not, it mints a fresh document in your own account.
- `not_a_principal`: the caller names no principal.
- `node_tier_cross_owner`: a node-tier caller versions a document it
  does not own.
- `credential_refused:mint_home_first`: the caller's account holds no
  document yet.
- `withheld`: the caller may not read `d_src` (§The read predicate).

`version` takes the optional `published` flag: `true`, `false` or
absent.

- Absent inherits `d_src`'s state. A version of a published document is
  published, and a version of a draft is a draft.
- `true` publishes. `false` keeps the new version private.
- `private_source_versionless`: you own `d_src`, and it is private,
  whatever the flag (§The version-chain refusals).
- `private_version_of_published`: you own `d_src`, it is published, and
  the frame sends `published:false`.
- `credential_refused:signed_session_required`: on a claimed board, a
  bare session's `version` would land published (§Credential refusals).
  That is `published:true`, or no flag on a published `d_src`.

On a claimed board, a signed session's `version` that lands published
must carry `attest`, as an `insert` must. Its frame is `insert`'s, with
these slots:

- `doc`: the acting principal's own account, never the trunk of
  `d_src`;
- `op`: `version`;
- `body`: empty, `be32(0)`, the member present.

`d_src` enters no slot.

Undecided: today the body is empty and binds no source. This may
change.
<!-- design: asked SIGNED-OPS frame D1 -->

**`publish`** — the SHOT: append the next member of `doc`'s
version chain, born published, in one commit. → `ack_addr` (the
member's address, at both forms). At the mint form, the member is `E.1`
of the edition `E` the commit mints.

The member's arrangement is the client's `ispans`. Where the shot names
`stretches`, it is the base with those stretches replaced by the
`ispans`. §The publish shot and head-float gives what the shot lands,
its deposits, its price and its refusals.

A member may hold no words. `ispans` may be the empty list, and
`stretches` may take out every position the copy took and put none in.
The shot is acked and its member minted. The member reads back empty, but
for any positions of its base past `base_extent`, which it keeps.

THE TARGET takes one of two forms:

- `doc`: the published document whose chain the shot appends.
- THE MINT FORM: `account` with `mint: true`, and no `doc`. The commit
  mints a published edition under that account, the shot its birth
  version.
- A frame naming both forms or neither is `malformed`. So is `account`
  without `mint`, and `mint` without `account`.

Undecided: today the mint form mints the edition, writes its claim and
its links, and re-windows the draft, in one commit. This may change.
<!-- design: asked MEDIA placing B1 -->

`claim: true` rides either form. It writes the edition claim, `to` the
`draft`:

- `claim` without `draft` is `malformed`.
- At the mint form, the claim is homed in the edition the commit mints.
- At the document form, it is homed in `doc`, where `doc` is an edition
  holding no member yet.
- `claim_refused`, `detail` `member_stands`: a member already stands.
  `site.addr` is the edition, and nothing is committed.

`base` is the member the draft was staged from, or `doc` where the draft
was staged before any version. `base_extent` is the number of content
positions the staged copy took.

- `base` and `base_extent` are both present or neither. Neither is the
  birth version.
- One without the other is `malformed`.

`stretches`, optional, is THE STRETCH LIST: the shot names its change
against its base. It is a list of `{"start", "width", "count"}`, three
naturals as decimal strings:

- `width` positions of the base from the 1-based `start` on are
  replaced by the next `count` entries of `ispans`.
- `ispans` then holds the change alone, stretch after stretch in
  V-order.
- A stretch of `width` `0` places its ispans before `start`. At
  `base_extent + 1`, that is past the positions the copy took.
- A stretch of `count` `0` only removes.
- Absent and `null` alike are THE WHOLE FORM: `ispans` is the member's
  whole arrangement.

Each of these is `malformed` before any read, `site.index` the entry at
fault:

- an entry whose `start` is below `1`, or below the `start + width` of
  the entry before it (two may touch);
- an entry whose `start` passes `base_extent + 1`;
- an entry whose `start + width − 1` passes `base_extent`;
- `count`s that do not sum to the length of `ispans`.

A list carried without `base` is `malformed`, and so is the empty list.

Every index into `ispans` counts the ispans the request carries, at
either form. That holds for a kept place, a refusal's `site.index` and a
member-position end's ordinals.

THE CAPS:

- `stretches` and `also` are each one wire list, at most 4,096 entries.
- `ispans` holds at most 65,536 ispans. Past that it is `malformed`,
  with the count.
- `places` and each `also_places` list are no longer than `ispans`.
- The frame is the transport's 8 MiB.

Each ispan is `origin`, `i_start`, `width`.

`draft` names the RENDERING draft: the draft whose arrangement the
ispans render. Its ispans are re-inserted as fresh identity under
`doc`'s own I-space. It homes the kept places and the records for its
own words.

`also`, optional, names the family's other drafts: a list of addresses,
other private drafts of yours whose identity this shot re-mints beside
the rendering draft's.

- `also` without `draft` is `malformed`, naming the member.
- An entry that is the `draft` itself, a repeated entry, or an entry
  that is no address is `malformed`, `site.index` the entry.

`keep_base`, optional, is a flag. `true` publishes the rendering draft's
words without moving that draft's base:

- the draft's recorded base and its merge marker stand (§The response
  envelope, `doc_metadata`), as every `also` draft's stand;
- the draft's ispans are re-inserted, its records homed in it and its
  kept places re-windowed, as at its own publication.
- Absent, `null` and `false` alike are the draft's own publication. The
  canonical form writes the flag only where it is `true`.
- `keep_base` without `draft` is `malformed`, naming the member.

`require_head`, optional, is a flag. `true` asks that the shot land as
the trunk's next member, or not at all:

- Where a member stands and `base` is not the trunk's head, the whole
  publication is refused `head_moved`. `site.addr` is the trunk's head,
  and nothing is committed (§The publish shot and head-float).
- `base` = `doc` is refused so once a member stands. While none stands,
  the shot mints the first member.
- Absent, `null` and `false` alike leave the destination to `base`. The
  canonical form writes the flag only where it is `true`.
- `require_head` without `base` is `malformed`, naming the member.
- It serves the document form alone. At the mint form a `base` is
  refused `base_not_in_chain`.

`places`, optional, is the rendering draft's KEPT PLACES (§The publish
shot and head-float, the kept places). It is a list parallel to `ispans`
by index. Each entry is a V-position, spelled as `reinstate`'s `at`, or
`null`:

- beside an ispan of the `draft`, or of an `also` draft the `draft`
  holds by identity: its place in the `draft`. It is read off the
  draft's `image` when the client composes the request;
- beside a STRAY ispan: an ispan of `doc`'s own identity, or of another
  published document's words. The client re-composed it by reference to
  a correspondence record you may read. The place is where the draft
  still arranges the record's draft words.
- A shorter list is padded with `null`. Absent or all `null` writes
  nothing of the draft.
- A place stands beside any ispan, in a request naming a `draft`, at
  either form.

A place is `malformed`, `site.index` the entry, where:

- the request names no `draft`;
- it lies outside the content subspace;
- it stands past the ispans.

`also_places`, optional, is each `also` draft's own kept places. It is a
list of entries
`{"draft": ⟨address⟩, "places": [⟨V-position⟩ | null, …]}`:

- each `draft` is one `also` names, with at most one entry each;
- each `places` is parallel to `ispans` by index, as the rendering
  draft's is;
- a non-null entry is the content V-position the ispan held in that
  draft, read off that draft's image;
- a place stands beside an ispan of that draft's own identity, or beside
  a stray ispan it arranges.
- An entry whose list is all `null` is dropped. A shorter list is padded
  with `null`. Absent, or every entry dropped, re-windows no `also`
  draft.
- The canonical form writes `also_places` only where some entry carries
  a place, those entries in `also`'s order.

These are `malformed`, `site.index` the entry:

- an entry naming a draft `also` does not name;
- a repeated draft;
- an entry that is no object of `draft` and `places`;
- more entries than `also` names drafts.

These are `malformed`, `site.index` the place within the entry's list:

- a list longer than `ispans`;
- a place that is no content V-position;
- a place beside an ispan of the rendering draft's identity, or of
  another `also` draft's.

THE DEPOSITS are four optional lists beside the shot. They land in the
shot's one commit (§The publish shot and head-float, the deposits):

- `links`: one entry per accepted link, `{home, ty, from, to, old?}`.
  `home` is the tag `member`, the member the commit mints, or a
  published document of yours. `old` is the private original the copy
  stands for. No entry is typed a record, as a key's is: `record_in_links`
  (§The publish shot and head-float).
- `retract`: link addresses of yours to retract from their homes.
- `read_with`: published documents of yours the edition is newly read
  with.
- `supersede`: THE DAUGHTERS the member takes in. Each is an address,
  a version member of `doc`'s own chain.

Undecided: today a `links` entry whose `old` is sent as `null` is
refused `malformed`. This may change.
<!-- design: asked DAEMON publication-ops B1 -->

THE PRIVATE RIDER `originals` rides beside `retract`. It is no deposit
and no term of the count. Each entry is `{old, rest?}`:

- `old`: the original's address, a private link of yours whose own
  accept claim names a mark of `retract` as its `new`;
- `rest`, where one stands: the original's words no copy of it has ever
  covered, in the I-span form.
- Its refusal is `original_refused`, by entry (§Rejection codes).

Each end of a `links` entry takes one of three forms:

- the address form `{"addrs": […]}`. The tag `member` is admitted among
  the addresses, and `edition` at the mint form.
- the I-span form `{"spans": […]}`;
- THE MEMBER-POSITION FORM
  `{"member": [{"ordinal": "4", "width": "2"}, …]}`, for an end on the
  shot's own new words.

A member-position end holds spans of positions inside `[1, placed]`,
1-based, counted over the shot's own `ispans` in order:

- With no `stretches`, these are the member's own leading positions.
- With `stretches`, they are the positions of the change. The change
  stands in the member at its stretches' images (`doc_metadata`'s
  `stretches`).
- An end on words the change does not carry takes the I-span form.
- The spelling must be CANONICAL: the lowest positions holding each
  value, consecutive positions merged. Otherwise it is `malformed`,
  naming the spelling owed.

Undecided: today, where the spelling owed passes one list, the refusal
names its first 4,096 spans and says the spelling runs on. This may
change.
<!-- design: asked DAEMON publication-ops B2 -->

- `ty` takes the first two forms over addresses alone.
- A V-spec is admitted in no entry.

Undecided: today a form member sent as `null` counts as that form
named. `{"spans": […], "addrs": null}` is refused `malformed`, as naming
two forms. This may change.
<!-- design: asked DAEMON publication-ops B3 -->

A `supersede` entry's membership of `doc`'s chain is judged by the plan,
not the codec (`supersede_refused`, §The publish shot and head-float).

- A refused entry of any list is `malformed`, `site.index` the entry.
- Absent, `null` and the empty list alike are an empty list. The
  canonical form writes a list only where it holds an entry.

On a CLAIMED board the shot carries the optional top-level `attest`
member (signed ops; the object `insert` describes). It is the entry
signature over the frame whose `doc` is the trunk document and whose
`op` is `publish`. Its `body` is THE COUNT, THE ISPANS THE CLIENT PLACED
IN THE ADDRESS FORM, AND THE BASE EXTENT, in this order:

1. `be64(placed)`, the number of positions the ispans cover.
2. The ispans in V-order as SEGMENTS. Each opens with one class byte:
   - `0x02` a VALUE STRETCH: the maximal ispan of consecutive positions
     the commit COPIES IN. That is an ispan of `doc`'s own I-space placed
     by reference, or one of the `draft` re-inserted as fresh identity.
     It is spelled `be64(count)`, then each value `be32(len) ‖ bytes`.
   - `0x01` a WINDOW: one ispan onto ANOTHER document's I-space, which
     the commit keeps as a reference. It is spelled
     `be32(len) ‖ its i_start's dotted decimal ‖ be64(width)`. Two
     I-adjacent windows in a row are ONE segment.
3. THE BASE GROUP, one length-delimited group. It is EMPTY (`be32(0)`)
   where the shot has no base. Otherwise it is the base MEMBER's address
   as an address-form slot row of one element,
   `0x01 ‖ be64(1) ‖ be32(len) ‖ the dotted decimal`, then
   `be64(base_extent)`.
4. THE STRETCH ROW, only for a shot that carries `stretches`: the token
   `stretches` length-delimited (`be32(9) ‖ stretches`), `be64(n)`, then
   each stretch in the list's order as
   `be64(start) ‖ be64(width) ‖ be64(placed)`. `placed` is the positions
   its `count` of the ispans holds, as `doc_metadata` serves it.
5. THE DEPOSIT ROWS, one group per public deposit in the signed order
   (§The publish shot and head-float, the deposits). A request carrying
   no deposit has none.

- A STRETCH BOUNDARY CLOSES A SEGMENT. Two I-adjacent windows of two
  stretches are two segments.
- A shot carrying no `stretches` spells no row and closes no segment.
- `base` is no member of the frame. A verifier reads it as
  `doc_metadata`'s `shot_base`, beside `base_extent`, and composes it
  into the preimage.
- `require_head` is no part of the body. A signed shot sent again may
  leave it out, and verifies the same.
- A window is signed by where it quotes from, never by its bytes.
- The same signed shot sent again naming another base spells another
  group. It is refused `attestation_invalid:signature`.

A reader holding the member composes the body again from its
`doc_metadata` terms: `placed`, `base_extent`, `shot_base` and
`stretches` (§The response envelope, `doc_metadata`):

- where `stretches` is `null`, the ispans are the member's first
  `placed` positions;
- where it holds the list, they are each stretch's `placed` positions at
  its image, read image by image;
- an ispan the member holds across two images is spelled in each image's
  part, never joined.

A REPLAYED shot verifies as it did. Its `base` is no longer the head:

- Sent without `require_head`, it mints that base's daughter, never the
  trunk's next.
- Sent with `require_head`, it is refused `head_moved`, nothing minted.
- One that re-inserts words from a draft meets the twin fence first, sent
  either way: `already_published`, nothing minted.

`content` and `gate` are defences, as at `insert` (§Rejection codes).

This example publishes a draft staged off the second member: the
edition's own three positions by reference and the draft's two as fresh
identity, with the draft's ispan's kept place beside the ispans — `null`
for the edition's own — so the commit re-windows the draft at its
ordinal 4; and beside the shot one accepted link homed in the member,
`from` the member's own fourth and fifth positions (the draft's new
words, by the member-position form) and `to` another document, its
private original named, one link retracted with the private original it
stands for ended by the rider, and one read-with. Its `require_head`
asks that it land as the third member or not at all:

<!-- wire: request publish -->
```json
{"base":"1.0.1.0.1.2","base_extent":"3","doc":"1.0.1.0.1","draft":"1.0.1.0.69","ispans":[{"i_start":"1.0.1.0.1.0.1.1","origin":"1.0.1.0.1","width":"3"},{"i_start":"1.0.1.0.69.0.1.1","origin":"1.0.1.0.69","width":"2"}],"links":[{"from":{"member":[{"ordinal":"4","width":"2"}]},"home":"member","old":"1.0.1.0.69.0.2.1","to":{"addrs":["1.0.1.0.64"]},"ty":{"addrs":["1.1.0.1.0.1.0.3.13"]}}],"op":"publish","originals":[{"old":"1.0.1.0.69.0.2.2"}],"places":[null,{"ordinal":"4","subspace":"1"}],"read_with":["1.0.1.0.64"],"require_head":true,"retract":["1.0.1.0.1.0.2.1"]}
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

**`publish_cost`** — THE PRICE OF A PUBLICATION, asked before the act.
→ `publish_cost` (§The response envelope).

It carries a `publish`'s members, each parsed as `publish` parses it:

- `doc`, or `mint` with `account`;
- `claim`;
- `base`, `base_extent` and `require_head`;
- `draft`, `also` and `keep_base`;
- `ispans` and `stretches`;
- `places` and `also_places`;
- `links`, `retract`, `originals`, `read_with` and `supersede`.

What answers when:

- A frame the codec refuses as a `publish` is refused here the same,
  `malformed`.
- `attest` is an unknown field here, as on every read.
- `require_head` changes no figure. A moved head is not refused here.
- Nor is a `links` entry typed a record. It is priced as any other, and
  the `publish` is refused `record_in_links`.
- It answers what a `publish` of these members would be priced at,
  over the state the read pins (§The publish shot and head-float). It
  answers whether or not a budget is passed.
- It writes nothing, and takes no write permit and no lock. The daemon
  prices the `publish` again ahead of its own lock.
- The drafts the frame names, `draft` then each of `also`, are document
  arguments. One you may not read answers `withheld`, `site.addr` that
  draft.
- The home of each `originals` entry is a document argument too.
- `homes` counts the documents under your principal's seat that hold a
  link and that you may read. A guest holds no account and is priced
  with none.
- The price is taken at your own read rights, the ones a `publish` of
  the same members would be committed at.

A MINT FORM NAMING NO `draft` is priced as a new document's publication
is written. `staged_bytes` counts a draft at the number the account's
chain hands out next, and the edition at the number after it. A
`publish` sent with no draft at all stages no more than this.

The answer carries `homes`, `entries`, `rewindow`, `fence`,
`by_reference`, `staged_bytes`, `units`, the budgets `read_budget`,
`entry_budget`, `byte_budget`, `unit_budget` and `position_budget`, and
`as_of`. A client admits a request where:

- `homes × entries + rewindow + fence + by_reference` is at most
  `read_budget`;
- `homes × entries` is at most `entry_budget`;
- `staged_bytes` is at most `byte_budget`;
- `units` is at most `unit_budget`;
- the distinct positions its draft-native ispans name, which it counts
  itself, are at most `position_budget`.

This example prices the publication above:

<!-- wire: request publish_cost -->
```json
{"base":"1.0.1.0.1.2","base_extent":"3","doc":"1.0.1.0.1","draft":"1.0.1.0.69","ispans":[{"i_start":"1.0.1.0.1.0.1.1","origin":"1.0.1.0.1","width":"3"},{"i_start":"1.0.1.0.69.0.1.1","origin":"1.0.1.0.69","width":"2"}],"links":[{"from":{"member":[{"ordinal":"4","width":"2"}]},"home":"member","old":"1.0.1.0.69.0.2.1","to":{"addrs":["1.0.1.0.64"]},"ty":{"addrs":["1.1.0.1.0.1.0.3.13"]}}],"op":"publish_cost","originals":[{"old":"1.0.1.0.69.0.2.2"}],"places":[null,{"ordinal":"4","subspace":"1"}],"read_with":["1.0.1.0.64"],"require_head":true,"retract":["1.0.1.0.1.0.2.1"]}
```

### Media — the reference cell and its door, the upload and the fetch

A picture is a document whose content is one reference cell. The cell is
a composite value (`{"atom": "<str>"}`, §Value encodings). Its bytes are
one JSON object, in the schema below. A blind document's cell is a second
kind (below).

**The cell's schema (v1).** One JSON object, three members in this
order, no whitespace, nothing else:

| member | JSON type | value |
| --- | --- | --- |
| `type` | string | the cell kind's address, `1.1.0.1.0.1.0.3.89` (the pins) |
| `hash` | string | BLAKE3's default hash of the file's bytes: 32 bytes, as 64 lowercase hexadecimal characters |
| `size` | number | the file's byte count: an integer, `0` to 2^53 − 1 |

The canonical form is exactly
`{"type":"1.1.0.1.0.1.0.3.89","hash":"<64 hex>","size":<count>}`.
`parse(b)` answers a cell only where `b == encode(parse(b))`. Any other
string is no cell. For example:

- a second `hash` member, or an `extent` member;
- a `size` written as a string;
- the members in another order;
- uppercase hex, or a hash of 63 or 65 characters;
- a space, or a trailing byte.

A body past the cell's cap, 1024 bytes, parses as no cell. The admitted
and refused strings are one vector set,
`crates/skepd/tests/it/fixtures/media/cells.json`.

A value names a kind when its `type` member is that kind's address. Past
the cap, it names a kind when it opens `{"type":"<the kind's address>"`.
A value that names a kind and is no cell of it answers
`unknown_cell_schema`, at the door and at the fetch. A value that names
no kind is an ordinary value.

**The designation.** The cell's schema names its hash function `blake3`.
The blob store files a deposit at `blobs/<designation>/<hex>`.

**The blind document's cell (v1).** A second kind, for a media document
whose picture its owner keeps. The board holds no byte of the file. One
JSON object, two members in this order, no whitespace, nothing else:

| member | JSON type | value |
| --- | --- | --- |
| `type` | string | the blind kind's address, `1.1.0.1.0.1.0.3.88` (the pins) |
| `commitment` | string | 32 bytes as 64 lowercase hexadecimal characters: a keyed hash the owner's client computes |

`parse(b)` answers a blind cell only where `b == encode(parse(b))`. A
`size` or a `hash` member makes it no cell. Its cap is the picture's.
Its vector set is `crates/skepd/tests/it/fixtures/media/blind-cells.json`.

**The door.** The write door answers each value naming a media kind, in
the table's order. It reads these values:

- an `insert`'s values;
- at a `publish`, the values the shot would re-insert from its draft.

At a `publish` it reads them only where all three hold:

- the shot passes the store's own admission;
- the draft is readable to the caller;
- the re-insert is within the shot's two budgets (§The publish shot and
  head-float).

A shot past a budget, or one naming a position that holds no value, is
the store's to refuse (`too_many_values`, `dangling_source`). A run of
single bytes names no kind, and is passed. `copy` and `version` mint no
cell, and meet no arm. Undecided: today the door also reads the values
an `edit` or a `set_arrangement` mints, as an `insert`'s. `reinstate` and
`stage` meet no arm. This may change.
<!-- design: asked MEDIA cell-and-door B1 -->

| code | op | disposition | when |
| --- | --- | --- | --- |
| `published_target` | `insert` | permanent | `doc` is a published document, or a member of one, that the caller owns. This holds whatever the insert's `deposit` declaration |
| `credential_refused`, `detail` `unbound_cell` | `insert` into a draft; the owner's own `publish` | permanent | no deposit of this principal's backs the hash: none made, one past the horizon, or another account's. Or the file is whole at another size |
| `credential_refused`, `detail` `unknown_cell_schema` | `insert` into a draft; the owner's own `publish` | permanent | the value names a media kind and parses under no schema this board reads |
| `credential_refused`, `detail` `lease_lapsed` | `insert` into a draft; the owner's own `publish` | permanent | this principal deposited the hash, or its own cells name it, and the deposit is gone: lapsed within the horizon, or the file not whole |
| `credential_refused`, `detail` `index_rebuilding` | `insert` into a draft; the owner's own `publish` | retry | the cell index is still being rebuilt after an open, and the caller's own lease does not admit the cell |

Undecided: today a file whose size the store cannot read counts as a
deposit gone. The door answers `lease_lapsed`, and the deposit read says
`lapsed`. It is never admitted. This may change.
<!-- design: asked MEDIA cell-and-door B4 -->

A picture's cell is admitted, and the insert commits, where its hash is
one of these:

- a hash the caller's own cells already name, its file whole at the
  cell's `size`;
- a hash the caller holds a live lease on, over a whole file of the
  cell's `size`.

A blind document's cell meets `published_target` and
`unknown_cell_schema` as a picture's does. It never meets `unbound_cell`,
`lease_lapsed` or `index_rebuilding`. It is admitted into a draft, and at
the owner's own shot, with no deposit asked.

Every refusal of the store and of the gates ahead answers before this
door: for example `not_owner`, `doc_not_registered`,
`signed_session_required`, `attestation_required` and `withheld`. A
refused write commits nothing. This example inserts a cell into a draft —
refused `unbound_cell` where the caller holds no lease on its hash:

<!-- wire: request insert -->
```json
{"as_of":7,"at":{"ordinal":"1","subspace":"1"},"doc":"1.0.1.0.64","op":"insert","values":[{"atom":"{\"type\":\"1.1.0.1.0.1.0.3.89\",\"hash\":\"af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262\",\"size\":5}"}]}
```

```json
{"code":"credential_refused","detail":"unbound_cell","disposition":"permanent","op":"insert","resp":"rejected"}
```

**The upload.** One path family, `/blob/upload`. Every method of it is
token-accepting (§Sessions) and class-varying (`Cache-Control: no-store`,
`Vary: Skepd-Session`; §Cross-origin access). The family runs no `Op`,
and commits nothing to the journal.

| method & path | the act | answers |
| --- | --- | --- |
| `POST /blob/upload?length=<N>` | The creation: mints the identifier, writes the record. `N` is the declared byte total. The body is empty, or the first `K ≤ N` bytes | `200 {"expires":<unix ms>,"length":N,"offset":K,"upload":"<32 hex>"}`, the record, where the body stops short of `N`; the finish's answer where it reaches it |
| `PATCH /blob/upload/<id>?offset=<K>` | The resume: the bytes from `K`, which must be the record's offset. `K` plus the body's length is at most `N` | the record where the body stops short; the finish's answer, `200 {"designation":"blake3","hash":"<64 hex>","size":N}`, where the offset reaches the length |
| `GET /blob/upload/<id>` | The progress read: the upload's record, with the offset a resume continues from | `200 {"expires":…,"length":N,"offset":K,"upload":"<id>"}` |
| `DELETE /blob/upload/<id>` | The termination: the upload ended, nothing kept | `204` |
| `GET /blob/upload` | The deposit read: the requester's own deposits and uploads, its usage and its limit | `200 {"base":<bytes>,"deposits":[…],"limits":null,"pending":<bytes>,"per_account":<bytes>,"uploads":[…]}` |

The deposit read's members:

- `base`: the cell index's number for the account. It is the distinct
  hashes its cells name, each at its size.
- `pending`: its live leases on hashes none of its cells name, plus its
  uploads' bytes received.
- `deposits`: each live lease, with `designation`, `expires`, `hash`,
  `lapsed` and `size`. `lapsed` is true where the file is absent or not
  whole.
- `uploads`: each standing upload, with `expires`, `length`, `offset` and
  `upload`.
- `limits`: the installed limits record's address, or `null`.
- `per_account`: the per-account limit in force, in bytes, whatever its
  source. It is `null` only where a written record sets none.

**The order.** A creation or a resume is answered in this order:

1. the session-layer gate: `403 upload_refused`, `detail`
   `unauthenticated`, `claim_first` or `node_tier`;
2. the upload setting: `403 upload_refused`, `detail` `uploads_closed`;
3. the cell index: `503 index_failed`, then `503 index_rebuilding`;
4. the permit: `503 upload_busy` past the upload pool;
5. the query's shape: `400 malformed_blob`;
6. at the creation: `413 payload_too_large` where `N` is past the
   per-file cap, then `400 upload_length` where the body passes `N`;
7. at the resume: `404 no_upload`, `409 upload_held`,
   `409 upload_offset`, then `400 upload_length`;
8. the own scope on the bytes the upload still lacks: `507
   deposit_refused`, `scope` `own`;
9. at the creation: `scope` `standing`, then `scope` `floor`;
10. the body, chunk by chunk: `scope` `own`, `venue`, then `floor`.

Every refusal before step 10 comes before any body byte. It keeps the
upload where one stood, and a creation refused there makes none. Every
method of the family meets step 1. The deposit read meets step 3 too. The
progress read, the deposit read and the termination take no permit.

**The upload's life.**

- The identifier is 128 bits from the OS, as 32 lowercase hex. It is
  answered before any body byte. Where the creation asks
  `Expect: 100-continue`, the `100 Continue` carries it as `Upload-Id`.
- An identifier the requester's own records do not name answers
  `404 no_upload`. So does an expired or ended one.
- An upload expires one lease interval after its creation, or after its
  last byte received, whichever is later (the pins).
- `offset` counts the bytes received and durable. A resume continues
  from it.
- A body that stalls past the idle bound ends its connection. The upload
  is kept.
- A refusal as the body is written ends the upload, and nothing is kept.
  It answers `ended` true, and `offset` the bytes it had taken. A refusal
  before the first body byte answers `ended` false.
- The finish answers once the file is durable under its hash, and a
  lease on it is synced.
- A finish cut before its rename leaves the upload standing at its
  record's offset. A resume finishes it. Where that offset is the length,
  a `PATCH` with no body finishes it.
- The finish's answer is the same whether or not the file was already
  here.

The family's refusals, each a transport refusal:

| status | error | when |
| --- | --- | --- |
| 400 | `malformed_blob` | the query, the identifier or the method's shape |
| 403 | `upload_refused` | `detail` `unauthenticated`, `claim_first`, `node_tier` or `uploads_closed`, each before any body byte. `uploads_closed` is answered at the creation and the resume alone |
| 404 | `no_upload` | an identifier the requester's own records do not name |
| 409 | `upload_held` | another stream holds the upload |
| 409 | `upload_offset` | the stated offset is not the record's; carries `offset` |
| 400 | `upload_length` | the request's bytes would pass the declared length |
| 413 | `payload_too_large` | the declared `length`, or a request's `Content-Length`, past the per-file cap |
| 507 | `deposit_refused` | the gate refused the bytes. Carries `scope` (`own`, `venue`, `floor` or `standing`), `ended` and `offset`; at `standing`, a `detail` naming the act |
| 500 | `blob_io` | the store refused I/O; the upload stands at its last durable point |
| 503 | `index_rebuilding` | the creation, the resume or the deposit read while the cell index is rebuilt after an open; retry-class |
| 503 | `index_failed` | the creation, the resume or the deposit read after the cell index's rebuild at open died. It stands until a restart |
| 503 | `upload_busy` | the creation or the resume past the upload pool, before any body byte; retry-class |

Undecided: today a finish whose session died while its body streamed
answers `403 upload_refused`, `detail` `unauthenticated`, with the death
signal. It answers after the body, and the upload is ended. This may
change.
<!-- design: asked DAEMON media-ops B1 -->

The gate's scopes, as `deposit_refused` names them:

- `own`: the principal's base plus its pending bytes would pass the
  per-account limit. It is read on the declared total before the body,
  and per chunk.
- `venue`: the sum of every account's own scope would pass the venue
  total. It is read per chunk alone.
- `floor`: the volume's free space would fall below the floor. It is read
  at the creation, and per chunk.
- `standing`: the principal already holds the most standing uploads. It
  is read at the creation.

**The limits.** The per-account limit in force is the daemon's default,
unless a limits record is installed. The default is the volume's
capacity divided by 8, read once at start, and never below 256 MiB. On a
host that answers no capacity it is 256 MiB. The default sets no venue
total.

A limits record sets the per-account limit, the venue total, the lease
interval and a per-file cap at or below the route's. It overrides the
default whole. Undecided: today no request installs a limits record, so
the default stands. This may change.
<!-- design: asked MEDIA limits D1 -->

**The upload setting.** `--no-uploads` (`SKEPD_UPLOADS=false`) closes
the upload family. Open is the default. `GET /health` echoes the setting
as `media.uploads`: the `media` object beside `auth`, `{"uploads": true}`.
Where closed, the creation and the resume answer `403 upload_refused`,
`detail` `uploads_closed`, before any body byte. An upload stays where it
stood. Every other request is served as before.

**The readiness refusal.** The daemon rebuilds its cell index at every
open. Until the rebuild completes, its three readers answer
`503 {"error":"index_rebuilding","detail":"…"}`, retry-class. They are
the creation, the resume and the deposit read. Every other request is
served meanwhile, the door included.

Where the rebuild died, the three answer
`503 {"error":"index_failed","detail":"…"}` until a restart. Its
`detail` names the state, and the operator's act: a restart. The door
then answers `unbound_cell` or `lease_lapsed` in place of
`index_rebuilding`.

**The pruner.** Once the index is ready, and then on a cadence (the
pins), the daemon's pass removes:

- each expired upload, with its partial;
- each file that no cell names and no live lease holds.

**The fetch.** `GET /blob?i=<address>` answers a picture's whole file, by
the I-address of its cell. `HEAD /blob?i=<address>` answers its head
alone. The route is token-accepting and class-varying. The query is
exactly `i=<address>`, the address dotted-decimal. A fetch is answered
in this order:

1. The shape: `i` names an element position of a document, or
   `400 malformed_blob`.
2. The gate: the read by identity, `retrieve_i` of the one span
   `{i, 1}`, run as the presented session. With none, it runs as the
   guest. A rejection is answered with the bytes `/op` would answer for
   the same read. Its status is the code's: `403` for `withheld`, `404`
   for `doc_not_registered`, `400` for any other.
   <!-- design: asked DAEMON media-ops D1 -->
3. The value at `i`:
   - `404 no_value`: no value is minted there.
   - `404 not_a_cell`: the value names no media kind.
   - `404 unknown_cell_schema`: it names a media kind under no schema
     this board reads.
   - `404 blind_cell`: it is a blind document's cell. No store is asked.
   - Else it is the picture's cell.

   Undecided: today the fetch asks no registration first. An address
   under a document registered nowhere here answers `404 no_value`. This
   may change.
   <!-- design: asked MEDIA fetch D2 -->
4. The permit: `503 fetch_busy` past the fetch pool, retry-class.
5. The whole file, checked before its first byte. Its length must be the
   cell's `size`, and its BLAKE3 the cell's `hash`.
   - `404 blob_missing`: no file.
   - `404 blob_damaged`: the wrong length, or the wrong bytes.
   - `500 blob_io`: the store failed the read, for any cause but the
     file's absence.

   `blob_missing` and `blob_damaged` carry the cell's own `hash` and
   `size`.

A `HEAD` answers its `GET`'s head, and no body. A refusal's body is JSON.
Only the `200` streams.
<!-- design: asked DAEMON media-ops D2 -->

The admitted answer is `200`, streaming the file:

- `Content-Type: application/octet-stream`;
- `Content-Length`, the file's size;
- `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox`
  (§Cross-origin access);
- the body, the file's bytes.

Between chunks, at the re-check's intervals (the pins), the daemon
resolves the session again and re-runs the gate. A stream whose
requester died, or whose gate now withholds, ends by a reset short of
`Content-Length` (§Transport).

**The pins.** Each figure and spelling below is interim:

- the cell kind's address: `1.1.0.1.0.1.0.3.89`, test-only, in the media
  range 3.80–3.89, which is unallocated;
- the blind kind's address: `1.1.0.1.0.1.0.3.88`, test-only, in the same
  range. Undecided: today the registry document also names both
  addresses as link types. This may change.
  <!-- design: asked MEDIA cell-and-door B5 -->
- the designation's name: `blake3`. The hash, BLAKE3-256, is not interim;
- the cell's cap: 1024 bytes, one for both kinds;
- the door's four tokens: `unbound_cell`, `unknown_cell_schema` and
  `lease_lapsed`, permanent; `index_rebuilding`, retry;
- the fetch's spellings: the path `/blob?i=<address>`, its methods `GET`
  and `HEAD`, its query `i`, and the content type
  `application/octet-stream`. Its refusals, with their statuses above:
  `malformed_blob`, `no_value`, `not_a_cell`, `unknown_cell_schema`,
  `blind_cell`, `fetch_busy`, `blob_missing`, `blob_damaged` and
  `blob_io`;
  <!-- design: asked DAEMON media-ops D2 -->
- the fetch pool: 2 answers at once. Its memory bound is the per-file
  cap times the pool, 128 MiB;
- the re-check's intervals: 1 MiB of bytes and 5 s, whichever comes
  first;
- the upload family's spellings: `/blob/upload` and its five method and
  path pairs, the queries `length` and `offset`, and the header
  `Upload-Id`;
- the upload answers' members, and the family's refusal names with their
  statuses above;
- the upload pool: 4 creations and resumes at once;
- the worker minimum, `MIN_WORKERS`, 24: one more than the slots of the
  daemon's seven permit pools. They include the upload pool and the
  per-document pool's waiting slots (§The model; §Link discovery reads);
- the default worker count, `DEFAULT_WORKERS`, 25;
- the per-file cap: 64 MiB, the route's own. A limits record may set a
  lower one;
- the chunk: 64 KiB;
- the partial's fsync grain: 1 MiB, the most a dropped connection
  re-sends;
- the identifier: 128 bits from the OS, as 32 lowercase hex. The
  partial's name: `.upload-<identifier>`, in its designation directory;
- the lease interval's default: seven days, the upload's expiry interval
  too;
- the horizon: thirty days past a lease's expiry. Within it a lapsed
  lease answers `lease_lapsed`; past it, the lease counts as none;
- the idle bound: 30 s; the transfer bound: 10 minutes, on a streamed
  body;
- the floor: the larger of 256 MiB of the volume's free space, and twice
  the newest checkpoint's size plus one maximal segment (128 MiB). It is
  re-read as each checkpoint lands;
  <!-- design: asked DAEMON media-ops D5 -->
- the standing-uploads bound: 8 per principal, its scope token
  `standing`;
- the upload setting: `--no-uploads` (`SKEPD_UPLOADS=false`), open by
  default. Its echo is the `media` object, `{"uploads": <bool>}`. Its
  refusal is `upload_refused`, `detail` `uploads_closed`;
- the readiness token: `index_rebuilding`, 503, retry-class. The door
  answers it in the rebuild window;
- the failed token: `index_failed`, 503, for the life of the process;
- the pruner's cadence: one hour. The pinned designation set: `blake3`
  alone;
- the compaction trigger: 4 times a log's current records, with a
  minimum of 1024 lines. Past it the pass rewrites `uploads.log` or
  `leases.log`;
- the aside name: `.retired-<hex>-<n>`, in the designation directory;
- the operator's tools' spellings, and the inventory's object (below).

The vector set `crates/skepd/tests/it/fixtures/media/uploads.json`
carries these pins and the refusals, with vectors over the wire. A
client's implementation of the upload can run it too.

**The operator's tools.** Two subcommands of the `skepd` binary. Each
runs over a board directory, with no server.

`skepd inventory --data-dir <dir> [--no-rehash]` prints one JSON object
to stdout.

- It is refused over a directory a daemon serves.
- It is refused, by name, over a copy it cannot write.
- Its open may write the kernel's lock, cut a torn tail and remove a
  stray `checkpoint.tmp`, as every open does. It writes nothing else.

The inventory's members, in sorted order:

| member | what it holds |
| --- | --- |
| `accounts` | per account: `account`, `base`, `pending` and `principal` |
| `asides` | a count of the store's aside files |
| `blob_logs` | the store's two logs, as read. Each has `absent`, `cut`, `lines`, `name` and `unread`. `cut` is `null`, or `at`, `damage`, `len` and `lines_after` |
| `cells` | a count of the cells the walk read |
| `expired_uploads` | a count |
| `foreign_designations` | each designation directory outside the pinned set |
| `halts` | each value naming a kind under no schema this build reads: `at`, `fault` and `kind` |
| `holes` | each reference whose file is absent, the wrong length or, re-hashed, the wrong bytes: `cells`, `designation`, `fault`, `hash`, `size`. `fault` is `absent`, `length` or `hash` |
| `journal` | `feed_from`, `kept_files`, `log_position`, `runs_passed_over`, `skipped_checkpoints`, `start_point`, `stray_checkpoint_removed`, `tail_cut`, `tail_cut_claimed`, `tail_cut_from`, `tail_cut_intact` and `tail_cut_kept`. `tail_cut_from` is `null`, or `byte` and `segment` |
| `orphan_partials` | a count of the partials no upload record names |
| `references` | a count of the files the cells name |
| `rehashed` | whether the holes were re-hashed |
| `standing_uploads` | a count |
| `unattributed` | the bytes no account's scope holds |
| `values_walked` | a count |
| `venue_total` | every account's base and pending bytes, and the unattributed bytes, summed |

`skepd pull --data-dir <dir> [--hash <hex>] <file>` hashes a file, and
installs it at `blobs/blake3/<hex>`.

- Without `--hash`, it reads the board's journal. It refuses a file no
  committed reference cell names.
- With `--hash <hex>`, it refuses a file whose bytes hash to another. It
  leaves the journal unopened, so it runs beside a serving daemon.
- It writes no lease, no record and no journal entry.

### Registry — the rows, the bodies and the record grade

**The rows.** Each row below is a link type. A board names every row,
with the other types it knows, in the registry document `1.1.0.1.0.1`
(§Link discovery reads).

| Address | Row | Deposits |
| --- | --- | --- |
| `1.1.0.1.0.1.0.3.54` | the REGISTRATION, the kind, named `registration` | NONE on the bare ordinal (four readings) |
| `1.1.0.1.0.1.0.3.54.1` | the REQUEST, a PARENT ROW, named `request` | NONE on this row (its kinds are rows beneath it) |
| `1.1.0.1.0.1.0.3.54.1.1` | the request's FRESH kind, named `fresh` | on this row |
| `1.1.0.1.0.1.0.3.54.1.2` | the request's BOARD-CARRIES-ON kind, named `board-carries-on` | on this row |
| `1.1.0.1.0.1.0.3.54.2` | the REPLY, a PARENT ROW, named `reply` | NONE on this row (its answers are rows beneath it) |
| `1.1.0.1.0.1.0.3.54.2.1` | the APPROVED answer, named `approved` | on this row |
| `1.1.0.1.0.1.0.3.54.2.2` | the REFUSED answer, named `refused` | on this row |
| `1.1.0.1.0.1.0.3.54.2.3` | the DENIED answer, named `denied` | on this row |
| `1.1.0.1.0.1.0.3.54.3` | the VOUCH, named `vouch` | on this row |
| `1.1.0.1.0.1.0.3.54.4` | the APPROVAL, named `approval` | on this row: a LINK ALONE, no atom |
| `1.1.0.1.0.1.0.3.55` | the BINDING, the registration record | on the bare ordinal (one reading) |
| `1.1.0.1.0.1.0.3.56` | the ENDPOINT | on the bare ordinal (one reading); no subtype row |
| `1.1.0.1.0.1.0.3.57` | the TAKEDOWN RECORD, the kind | NONE on the bare ordinal (two readings) |
| `1.1.0.1.0.1.0.3.57.1` | the takedown record's own BASE reading | on this row |
| `1.1.0.1.0.1.0.3.57.2` | LIFTED | on this row |
| `1.1.0.1.0.1.0.3.58` | the POLICY LINK, the kind | NONE on the bare ordinal (five readings) |
| `1.1.0.1.0.1.0.3.58.1` | the policy link's OWN reading | on this row |
| `1.1.0.1.0.1.0.3.58.2` | the DISAVOWAL | on this row |
| `1.1.0.1.0.1.0.3.58.3` | an expulsion's GROUND RECORD | on this row |
| `1.1.0.1.0.1.0.3.58.4` | a succession's GROUND RECORD | on this row |
| `1.1.0.1.0.1.0.3.58.5` | the ORG-CHOSEN SUCCESSION POLICY | on this row |
| `1.1.0.1.0.1.0.3.59` | `successor-of`, the succession claim | on the bare ordinal (one reading) |

**The deposit class's members.** The insert door tests a declared
deposit's class type against this set, by equality (§The claim ceremony
and credentials; §Arrangement). Its members, in order:

- enroll `1.1.0.1.0.1.0.3.1`;
- retire `1.1.0.1.0.1.0.3.2`;
- the request's fresh kind `1.1.0.1.0.1.0.3.54.1.1`;
- the request's board-carries-on kind `1.1.0.1.0.1.0.3.54.1.2`;
- the approved answer `1.1.0.1.0.1.0.3.54.2.1`;
- the refused answer `1.1.0.1.0.1.0.3.54.2.2`;
- the denied answer `1.1.0.1.0.1.0.3.54.2.3`;
- the vouch `1.1.0.1.0.1.0.3.54.3`;
- the binding `1.1.0.1.0.1.0.3.55`;
- the endpoint `1.1.0.1.0.1.0.3.56`;
- the owner's line past the check for secrets `1.1.0.1.0.1.0.3.64`.

These are the atom-bearing kinds the daemon parses. A declared `insert`
under any other registry row is refused `published_target`.

**The owner's line** is no row of the registry's range. It is the record
by which an account's owner lets one exact value past the check for
secrets that skep's own clients make before they publish. The daemon
judges it as it judges an endpoint, by the same form of body, the same
record grade and the same sequence. It never asks what the line lets
pass, and makes no such check itself.

**The bodies.** The atom of each row the bodies' table names is one JSON
object. `parse(b)` answers a record only where `b == encode(parse(b))`.
The canonical form, in this order:

- `{"type":"<the row's string>"`;
- the row's members, in the row's order;
- `replaces`, where present;
- `sig`, where present;
- `}`.

No whitespace stands outside strings. Escapes are the shortest JSON
escapes, and no others. No byte follows the brace.

| row | `type` | members, in order |
| --- | --- | --- |
| the binding | `"binding"` | `prefix` — a string, the prefix in address form, dotted decimal; `replaces` — a string, the link's address of the binding this one replaces at that prefix, ABSENT on an allocation |
| the endpoint | `"endpoint"` | `origins` — an array of strings, AT LEAST ONE, the org's origins in its own order; `replaces` — a string, the link's address of the endpoint deposit this one replaces, ABSENT on the org's first |
| the request's fresh kind | `"fresh"` | `door` — a string, the door identifier, `realm:<64 lowercase hex> door:<address>`, with `fork:<address>` between the two on a forked lineage and one space between terms; `fresh` — 64 lowercase hex, the freshness value; `shape` — a string, the address of this body's own row by its ordinal path, `3.54.1.1`; `node` — a string, the node account's self-signed enrolment record; `board` — a string, the board root's; `signer` — 64 lowercase hex, the fingerprint of the key that signed; `signature` — hex of either case, the applicant's one signature over the frame `framed("skep-registration-v1", [door, fresh, shape, node, board])`, each field the UTF-8 bytes of the member of that name. No `replaces` |
| the request's board-carries-on kind | `"board-carries-on"` | the fresh kind's members less `board`, in the same order, `shape` this row's own, `3.54.1.2`, and the frame's `board` field left out as the member is |
| the approved answer | `"approved"` | `prefix` — an address; `node_address` — an address; `node_principal` — a JSON NUMBER, the account's principal id; `board_address` — an address, `board_principal` — a JSON number, and `board_origin` — a string: the three TOGETHER or not at all; `door_origin` — a string, optional; `collection_interval` — a string of decimal digits, whole seconds; `disposition` — `"retirement"` or `"retirement-and-teardown"`; `policy` — an address, the policy version cited. No `replaces` |
| the refused answer | `"refused"` | `fault` — `"not-this-door"`, `"freshness-spent"` or `"enrolment-not-honored"`, and no other member |
| the denied answer | `"denied"` | `policy` — an address, the policy version cited; `clause` — a string of decimal digits, the ground's position in that version, counted from 1 |
| the owner's line | `"allow-line"` | `fingerprint` — 64 lowercase hex, a keyed fingerprint of the value let pass; `key` — an address, the first position its key was written at; `dead_since` — a day, `YYYY-MM-DD`, ABSENT where the owner does not say the secret is dead; `replaces` — a string, the link's address of the line this one replaces, ABSENT where there is none |
| the vouch | `"vouch"` | `fingerprints` — an array of strings, each 64 lowercase hex; `replaces` — a string, the link's address of the vouch this one follows, ABSENT on a first vouch |

The daemon checks each member's form, and refuses the body where one
fails:

- `type` is the string of the row the link's type slot names. Another
  row's name, or a parent row's, is refused.
- A JSON number stands only at a principal, the approved answer's
  `node_principal` and `board_principal`. Each is an integer from `0` to
  `2^53 − 1` (§Namespace, `delegate`), in its one decimal spelling.
- Every count and interval is a string of decimal digits.
- An address member is an address in its one spelling: no sign, no
  zero-padded component, the whole T4-valid.
- `origins` is not empty.
- A hex member is hex of its stated width and case.
- `dead_since` is a day of the calendar.
- A member with stated values holds one of them.
- `sig`, where present, is a string.

The two first examples, in canonical form, 33 and 116 bytes:

```
{"type":"binding","prefix":"1.5"}
```

```
{"type":"endpoint","origins":["https://acme.example","https://acme.example.net","http://<acme's onion host>.onion"]}
```

The parse refuses the same two with a space after each colon and comma.
It refuses a member twice, a member out of order, a `\/` escape and a
trailing newline too. The admitted and refused bodies are one vector
set: `crates/skep-registry/tests/vectors/records.json` for the binding
and the endpoint, and `registration.json` beside it for the
registration's six.

Each body has a cap per kind, its `sig` member inside it:

- a registration request of either kind: 65,536 bytes (64 KiB);
- every other body: 16,384 bytes (16 KiB).

A body past its row's cap is refused before any parse,
`malformed_record:past_cap`.

**The door's policy document** is no record of these rows and no
deposit. The daemon reads none of it, and it carries no `sig`. Its whole
content is one object in the bodies' form, `type` `"admission-policy"`.
Its members:

- `admission`: `"invitation-only"`, `"n-vouches"` or `"open"`;
- `vouches`: decimal digits, present only with n-vouches;
- `approval`: the approval's hand, `"officer"` or `"auto"`. Its reader
  honors `"auto"` only where `admission` is open. Any other value opens
  no approval.
- `intake`: an array of addresses;
- `intake_rate`, `intake_window`, `intake_per_device`,
  `collection_interval`, `stale_request_interval` and
  `transcription_interval`: each decimal digits;
- `contact`: a string;
- `sponsors`: a string, at depth only;
- `grounds`: an array of strings.

A console, a sign-up page and a guest reader read it through
`skep-registry`'s one parser, held to
`crates/skep-registry/tests/vectors/policy.json`.

**The record grade for registry records.** A registry record is signed,
never hashed. Above the claim its `sig` member carries the hybrid
signature blob in hex, as a credential record's does. The writing hand's
key signs the entry frame under the `record` grammar:

- `board`: `H.1`'s pair, as its forty bytes (§Credential refusals);
- `account`: the home's account:
  - the claimant's, for a binding in the registrar's doc 1;
  - the node account's, for an endpoint in its own doc 1;
  - the writer's own, for a request, an answer, a vouch or an owner's line
    in its doc 1.
- `doc`: the home;
- the `record` body's five rows:
  - the link's type address;
  - its target as stored: the account bound, the request answered, or
    none;
  - the `replaces` row, EMPTY;
  - the lineage row, EMPTY;
  - the SIG-LESS CANONICAL PROJECTION of the body.

Where a kind carries `replaces`, the member rides inside the signed
body. No `replaces` link is written with it.

The record covers both of the deposit's positions:

- The atom's `insert` is declared under the row's type. It needs no
  entry signature where it parses as a record of that row, carries its
  `sig` and lands in a doc 1.
- `credential_refused:record_sig_required`: that `insert` is a record of
  the row, and carries no `sig`.
- Its `make_link` takes the registry sequence (below). The `sig` is
  verified there, under the set that opens the home's account, at device
  grade.

On `/changes`, the link's row carries neither `key` nor `attest`, as a
credential deposit's does. The atom's row carries `key`.

The approval is a link alone, not a record. A `make_link` typed
`…3.54.4`, from the genesis the approval wrote to the request answered,
takes the plain path at the entry grade. Its row carries `attest`.

**The registry sequence and its refusals.** A `make_link` takes the
registry sequence where its type slot names a registry row of the
deposit class, or the owner's line. Those rows are the binding, the
endpoint, and each registration row that carries a deposit. A guest is
answered
`unauthenticated` first, ahead of every token below.

Each refusal is the ordinary `rejected` shape under one code,
`registry_refused`. Its `detail` is the token, and its `disposition` the
refusal's class. The table gives the tokens in the order they are
judged:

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

The link's form, judged under `registry_form`:

- an address-form `make_link` with no `replaces` member;
- `from`: one atom in the home's own space;
- `to` for a binding: a registered account on this board, or none for no
  account;
- `to` for an endpoint, or for an owner's line: none;
- `to` for a request of either kind, or for a vouch: the board's own
  binding-writing account, its claimant;
- `to` for an answer: one address, the request's link's. The board
  checks only that it is one address.

A request's link is typed the row its signed `shape` names, by that
row's ordinal path. Else it is refused `registry_form`, after its record
value is judged.

`malformed_record:<cause>` joins the daemon's own parser's cause:
`wrong_type`, `number`, `unknown_member`, `missing_member:board`,
`empty_origins`, `not_an_address:prefix`, `not_hex:fresh`,
`not_digits:clause`, `not_a_day:dead_since`, `unknown_value:fault`,
`not_strings:fingerprints`,
`not_a_number:node_principal`, `not_canonical`, `past_cap` and the rest.
The vector sets' causes are the daemon's.

`attestation_invalid:<cause>` joins the record grade's own cause:
`malformed`, `not_enrolled_at_position`, `signature` or
`board_unavailable`.

A refused link commits nothing.

A record of these rows comes in by no other write. A `publish` `links` entry
typed one is refused `record_in_links` (§The publish shot and head-float),
and a landing's link `gated_type` (§Landings).

**The audit-view refusal.** A `nullify` of a link typed one of these
rows is refused `nullify_audit_view` (§Credential refusals):

- the binding `1.1.0.1.0.1.0.3.55`;
- the takedown record `1.1.0.1.0.1.0.3.57`, and every row under it;
- the policy link `1.1.0.1.0.1.0.3.58`, and every row under it;
- `successor-of` `1.1.0.1.0.1.0.3.59`;
- the registration's records, each at its own address: `…3.54.1.1`,
  `…3.54.1.2`, `…3.54.2.1`, `…3.54.2.2`, `…3.54.2.3` and `…3.54.4`.

The classes outside the registry's rows, a judgment and a landing's links
among them, are listed there alone.

The owner's line is not a member. Its owner's own `nullify` lands, and
the line lets nothing pass from then on, nor does one that it replaced.
The endpoint is not a member. Its org's own `nullify` lands, and the
endpoint before it stands again. The vouch is not a member. Its
voucher's own `nullify` lands, and withdraws it.

### Links (writes)

Who may write:

- A write into a home you do not own is refused `not_owner`. The homes
  are `home`, or an `edit_link`'s `d_s` and `d_a`.
- A `nullify` of a link you do not own is refused `not_owner` too.
  Undecided: today only a link's owner may retract it. This may change.
  <!-- design: asked PUB link-reads N1 -->
- `not_owner` is permanent. `site.addr` names the home or the link that
  failed.
- A `home` may be a version member, such as `1.0.1.0.1.2`.

Readability (§The read predicate):

- A V-spec slot of `make_link`, or of an `edit_link` successor, that
  resolves a document you may not read is refused `withheld`, naming it.
- An `edit_link`'s `original`, or an `assert_sup`'s `old` or `new`, may
  be homed where you may not read. It answers as an address no link
  holds: `original_not_resident` or `endpoint_not_resident` (reorder).

Credential deposits (§The claim ceremony and credentials; §Credential
refusals):

- A `make_link` whose `ty` names a credential type address is a
  credential deposit. Its `from` and `to` must be in the address form,
  else it is refused `resolved_from`.
- A credential-typed `emit` is refused `emit_not_make_link`.
- A credential-typed `edit_link` is refused `resolved_from`.
- A `nullify` of a credential link is refused `nullify_not_retraction`.
- A `publish` `links` entry so typed is refused `record_in_links`, as one
  typed a registry's record is (§The publish shot and head-float).

Records that retraction does not end:

- A `nullify` of a grant-typed link is refused `nullify_not_revocation`.
- A `nullify` of a link of an audit-view class is refused
  `nullify_audit_view`. §Credential refusals, item 5, lists the classes,
  each with the homes it is kept in: the published judgments and the
  published links of a landing are among them.
- `GET /kept` says of a type, ahead of the write, whether a published link
  of it can be taken back (§The other endpoints).
- These two answer only the link's owner. Anyone else meets
  `not_owner`.
- A `publish` `retract` entry naming a credential, grant or audit-view
  link is refused `retract_refused`, `site.index` the entry. Its `detail`
  is the class: `audit_view`, `not_retraction` or `not_revocation` (§The
  publish shot and head-float, the deposits).
- An entry of the `originals` rider naming such a link is refused
  `original_refused`, with the same `detail`.

Entry signatures (§Credential refusals, the entry frame's rows):

On a claimed board, a link write into a published home carries the
optional top-level `attest` member. Its frame's `op` is the write's own
name. Its `doc` and `body` are:

| Write | `doc` | `body` rows |
|---|---|---|
| `make_link` | `home` | the type, `from` and `to` slot rows, then the `replaces` row |
| `emit` | `home` | the type slot row, `ty`'s spans as given; the `from` slot row, its one address's unit span; the `to` slot row, one unit span per address; the `replaces` row EMPTY |
| `nullify` | `home` | the type slot row, the retraction class's one unit span, its reserved ghost tumbler `1.1.0.1.0.1.0.1.5`; the `from` slot row, `home`'s unit span; the `to` slot row, `target`'s; the `replaces` row EMPTY |
| `assert_sup` | `home` | the type slot row, the supersedes class's one unit span, its reserved ghost tumbler `1.1.0.1.0.1.0.1.4`; the `from` slot row, `old`'s unit span; the `to` slot row, `new`'s; the `replaces` row EMPTY |
| `edit_link` | THE PAIR'S ROW: `d_s` then `d_a`, an address-list row of two | the successor's type, `from` and `to` slot rows; its `replaces` row EMPTY; then THE FIFTH ROW, the claim's `from` slot row: `original`'s one unit span |

- A slot row is the slot as the store will hold it, its spans under
  `0x03`. An address-form slot holds one unit span per name, and an
  I-span slot its spans as given.
- A V-spec slot's row holds the I-extents its specs resolve to at the
  transaction's base. A signature over a resolution the base has since
  moved is refused `attestation_invalid:signature`.
- The EMPTY slot is `0x03 ‖ be64(0)`. An `emit`'s `to` slot row is EMPTY
  at a unary class.
- The `replaces` row is one length-delimited group. It is EMPTY
  (`be32(0)`) where the member is absent, else the named address as an
  address-list row of one element.
- An `edit_link`'s claim has no row for its `to` or its type.
- A credential-typed `make_link` carries no `attest`: the record's own
  `sig` covers it (§The claim ceremony and credentials).

**`make_link`** — create an open link homed in `home`. → `ack_addr`
(the link's address). Each of `from`, `to` and `ty` takes **one of three
forms**:

* a **V-spec array** `[{"source": …, "span": …}, …]`. The link holds the
  I-spans the specs resolve to.
* an **address form** `{"addrs": ["<address>", …]}`. The link holds one
  unit span per address, as named. Nothing need stand at an address.
* an **I-span form** `{"spans": [{"start": "<address>", "width": "<n>"},
  …]}`, each span `width` positions from the content element address
  `start`. The link holds the spans as given. Nothing of their document is
  read.

What answers when:

- A slot names one form. An object naming two forms, or none, does not
  parse.
- An I-span whose `start` is not a content-subspace element position
  (`…·0·1·<ordinal>`) is refused `not_content_subspace`. `site.slot` names
  the slot (FROM 1, TO 2, TYPE 3) and `site.index` the span.
- An I-span of zero `width` does not parse (`malformed`).
- A slot of more than `MAX_SLOT_SPANS` spans, in any form, is refused
  `slot_too_large`.
- An empty `ty` is refused `empty_type_resolution`: an empty `addrs` or
  `spans` list, or V-specs that resolve to nothing. `from` and `to` may
  be empty.
- A `ty` in the retraction class is refused `retraction_class`. One in
  the supersession class is refused `dc_violation`.
- A `ty` in the address form naming the correspondence record's type
  `1.1.0.1.0.1.0.3.102.1`, alone or beside a subtype of its own, is
  refused `correspondence_not_standalone` (§Credential refusals). It
  answers a caller who owns `home`. Any other caller meets the home's
  refusal first.
- A seat that would leave `home`'s link list longer than 262,144 ispans
  (`MAX_LIST_ISPANS`) is refused `too_many_ispans`, naming `home`
  (§Rejection codes).
- `not_link_address`, `not_home_link`, `already_seated` and `gate` answer
  only a defect in the daemon, never a request.
- A reader of the link reads its spans as given, a draft's included.

The optional **`replaces`** member names, by address, the record whose
state this link replaces. When it is sent, the same transaction writes a
second link at `home`'s next link address. That link is typed
`replaces` (`1.1.0.1.0.1.0.3.12`), its `from` the first link and its `to`
the address named. The ack names the first link, and `read_link` reads
the second. The second link is seated in `home`'s link list beside the
first, the first and then the second.
<!-- design: asked DAEMON link-ops D2 -->

- A `null` `replaces` does not parse.
- A credential-typed `make_link` (the enroll, retire and claim kinds)
  carrying `replaces` is refused `replaces_not_credential` (§Credential
  refusals).
- A write whose own type is in the `replaces` class is refused
  `replaces_not_standalone` (§Credential refusals). That is a
  `make_link`'s `ty`, an `emit`'s, an `edit_link` successor's, or the
  type of a `publish` `links` entry.
- `replaces_not_standalone` answers a caller who owns every home the
  write names. Any other caller meets the home's refusal first.

The V-spec form in every slot:

<!-- wire: request make_link -->
```json
{"from":[{"source":"1.0.1.0.1","span":{"start":"1.1","width":"0.5"}}],"home":"1.0.1.0.1","op":"make_link","to":[{"source":"1.0.1.0.64","span":{"start":"1.1","width":"0.6"}}],"ty":[{"source":"1.0.1.0.65","span":{"start":"1.1","width":"0.1"}}]}
```

The address form: the `ty` names a ghost address, and the `to` names a
link.

<!-- wire: request make_link -->
```json
{"from":[{"source":"1.0.1.0.1","span":{"start":"1.1","width":"0.5"}}],"home":"1.0.1.0.1","op":"make_link","to":{"addrs":["1.0.1.0.1.0.2.1"]},"ty":{"addrs":["1.0.1.0.65.0.3.6.1"]}}
```

The I-span form: the `from` names five content positions of
`1.0.1.0.64`, and the `to` is the form's empty slot.

<!-- wire: request make_link -->
```json
{"from":{"spans":[{"start":"1.0.1.0.64.0.1.1","width":"5"}]},"home":"1.0.1.0.1","op":"make_link","to":{"spans":[]},"ty":{"addrs":["1.0.1.0.65.0.3.6.1"]}}
```

A re-share (§The read predicate): account `1.0.1` shares its draft
`1.0.1.0.64` with account `1.0.2` again. Its `replaces` names the
revocation it follows, the record at `1.0.1.0.1.0.2.9`.

<!-- wire: request make_link -->
```json
{"from":{"addrs":["1.0.1.0.64"]},"home":"1.0.1.0.1","op":"make_link","replaces":"1.0.1.0.1.0.2.9","to":{"addrs":["1.0.2"]},"ty":{"addrs":["1.1.0.1.0.1.0.3.90"]}}
```

A file tree's snapshot, one state of the tree `1.0.1.0.66`, homed in the
tree. Its `from` names the words of the record that made the state. Its
`to` names, each by address, a file's version, a name link of the tree
and a piece. Its `replaces` names the snapshot before it.

<!-- wire: request make_link -->
```json
{"from":{"spans":[{"start":"1.0.1.0.67.0.1.1","width":"64"}]},"home":"1.0.1.0.66","op":"make_link","replaces":"1.0.1.0.66.0.2.3","to":{"addrs":["1.0.1.0.68.2","1.0.1.0.66.0.2.1","1.0.1.0.66.0.2.4"]},"ty":{"addrs":["1.1.0.1.0.1.0.3.31.1"]}}
```

A piece of that state, a folder's share of it. Its `from` is the address
form's empty slot, and it carries no `replaces`.

<!-- wire: request make_link -->
```json
{"from":{"addrs":[]},"home":"1.0.1.0.66","op":"make_link","to":{"addrs":["1.0.1.0.69.1","1.0.1.0.66.0.2.2"]},"ty":{"addrs":["1.1.0.1.0.1.0.3.31.2"]}}
```

A name link of that tree, a file's path. Its `from` names the path's
eleven bytes in the record, and its `to` the file's document.

<!-- wire: request make_link -->
```json
{"from":{"spans":[{"start":"1.0.1.0.67.0.1.8","width":"11"}]},"home":"1.0.1.0.66","op":"make_link","to":{"addrs":["1.0.1.0.68"]},"ty":{"addrs":["1.1.0.1.0.1.0.3.27.1"]}}
```

**`emit`** — write a managed tuple of type `ty` from `from` to the `to`
addresses, homed in `home`. `from` is one address, `to` a list of
addresses, and `ty` a list of spans, each one type address's unit span.
→ `ack_addr`.

- A repeat of a tuple you can read answers the earliest such tuple's
  `ack_addr`. It carries `"committed": false`, and its `at` is the
  position the call was judged at (§The response envelope).
- A tuple homed where you may not read is not seen. The repeat mints a
  new tuple beside it.
- A `ty` in the retraction class is refused `retraction_class`. One in
  the supersession class is refused `dc_violation`.

The five reserved type addresses are GHOST TUMBLERS at
`1.1.0.1.0.1.0.1.x` for x = 1..5: pred_def, pred_stable, retired,
supersedes and retraction. Nothing is ever minted at them.

The example retires `1.0.1.0.64` under the Retired class,
`1.1.0.1.0.1.0.1.3`. The class is unary, so `to` is empty.

<!-- wire: request emit -->
```json
{"from":"1.0.1.0.64","home":"1.0.1.0.1","op":"emit","to":[],"ty":[{"start":"1.1.0.1.0.1.0.1.3","width":"0.0.0.0.0.0.0.0.1"}]}
```

**`nullify`** — retract `target`, a link, by a retraction homed in
`home`. → `ack_addr` (the retraction's address).

- A repeat from the same home answers the standing retraction's
  `ack_addr`. It carries `"committed": false`, and its `at` is the
  position the call was judged at (§The response envelope).
- On a claimed board, a bare session's `nullify` whose `home` or
  target's home is published is refused `signed_session_required`.

<!-- wire: request nullify -->
```json
{"home":"1.0.1.0.1","op":"nullify","target":"1.0.1.0.1.0.2.1"}
```

**`assert_sup`** — record "`old` is superseded by `new`". → `ack_addr`
(the claim's address).

- An `old` or `new` that no link occupies answers
  `endpoint_not_resident`, a version member included.
- A claim over two version members comes from `publish`'s `supersede`
  entry (§The publish shot and head-float, the deposits).
- A repeat of a claim over the same two links, from any home, answers
  the earliest such claim you can read. Its `ack_addr` carries
  `"committed": false`, and its `at` is the position the call was judged
  at (§The response envelope).
- A claim homed where you may not read is not seen. The call mints its
  own beside it.

<!-- wire: request assert_sup -->
```json
{"home":"1.0.1.0.1","new":"1.0.1.0.1.0.2.2","old":"1.0.1.0.1.0.2.1","op":"assert_sup"}
```

**`edit_link`** — write a successor of link `original`, homed in `d_s`,
and the supersession claim over the two, homed in `d_a`. → `ack_edit`.

- `successor` holds `from`, `to` and `ty`.
- Its `from` and `to` each take a V-spec array or the I-span form
  `{"spans": [i-spans…]}` of `make_link`. A `from` or `to` in the
  address form does not parse, and the frame is refused `malformed`.
  <!-- design: asked DAEMON link-ops D1 -->
- Its `ty` takes one of `{"addrs": [addresses…]}`,
  `{"resolve": [v-specs…]}` or `{"spans": [i-spans…]}`.
- An I-span end is refused `not_content_subspace` as in `make_link`.
- On a claimed board it carries `attest` where either home is published.
- Its other refusals are in §Rejection codes, under Links.

<!-- wire: request edit_link -->
```json
{"d_a":"1.0.1.0.1","d_s":"1.0.1.0.64","op":"edit_link","original":"1.0.1.0.1.0.2.1","successor":{"from":[{"source":"1.0.1.0.64","span":{"start":"1.1","width":"0.5"}}],"to":[{"source":"1.0.1.0.64","span":{"start":"1.6","width":"0.2"}}],"ty":{"addrs":["1.0.1.0.65.0.2.1"]}}}
```

### Links (raw reads)

**`read_link`** — read the link at each address in `links`, a list of
up to 4,096 link addresses. A single link is a list of one.
→ `link_value` (§The response envelope).

- Each entry carries the link as recorded, the position of the commit
  that minted it, and when that position committed.
- Each entry carries `retracted_at`: the position of the link's earliest
  retraction, `null` while it stands.
- For a link you may read, `retracted_at` is given even when the
  retraction is homed where you may not read.
- Entries answer in the request's order, off one position.
- A link you may not read, and an address no link holds, answer
  `link: null` in their places. Their age and `retracted_at` are `null`
  too, and no entry fails the list.
- An address named twice is answered twice. An empty list answers an
  empty `links`.
- A list whose answer would weigh more than 8,454,144 bytes, head and
  body, is refused whole: `too_many_items` (§Rejection codes).
- So is a list whose links would carry more than `MAX_DELIVERY_ITEMS` =
  131072 spans in all. An absent link counts none.
- A list of more than 4,096 does not parse: `malformed`, its `op`
  `unparseable` and its `detail` naming `links`.
- The frame takes `links` and no other member. A frame naming any other
  does not parse.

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
131072 items, or past 8,454,144 bytes, head and body, is refused whole:
`too_many_items` (§Rejection codes). Its first position is answered
whatever it weighs.

<!-- wire: request retrieve_v -->
```json
{"op":"retrieve_v","specs":[{"doc":"1.0.1.0.1","span":{"start":"1.1","width":"0.11"}}]}
```

- The bytes are weighed as the delivery is built. A composite value
  counts two for each of its own, and a single-byte value six. So a read
  may be refused whose answer would have been shorter.
- A read may carry `longest_value`, a number of bytes: the longest
  composite value whose bytes it wants. A longer one is answered by its
  length, as a `long_value` item (§Content values), and weighs as that
  item.
- A read without `longest_value` is answered every value whole. A run of
  single-byte values comes whole whatever it says.

This example asks for no composite value's bytes:

<!-- wire: request retrieve_v -->
```json
{"longest_value":0,"op":"retrieve_v","specs":[{"doc":"1.0.1.0.1","span":{"start":"1.1","width":"0.11"}}]}
```

**Reading in parts.** A `retrieve_v` or a `retrieve_i` past a bound is
asked again as fewer positions. The refusal's `site` says how many:

- `budget` is the bound the read passed, 131072 or 8454144.
- `fits` is how many of the positions asked that bound lets by. It
  counts the request's own spans, end to end in the order sent. A
  withheld ispan counts its `width`, and a position that holds nothing
  counts as one.
- Ask for that many, then for the rest.
- `fits` speaks for the one bound. The other may refuse that many again,
  with a smaller count.
- A `fits` of 0, or of as many positions as were asked or more, says
  nothing. Ask for the two halves.
- `fits` is said at 2^53 − 1 at most.

A part cut inside a character gives that part's run as `hex`. Join the
parts' bytes before you read them as text.

The parts of one `retrieve_v` must be of one state:

- Parts that carry one `as_of` are.
- Else read `doc_metadata` of the document once, after the last part. An
  `arranged_at` above the first part's `as_of` means the text changed.
  Read again from the start.
- Or read every part at one position, by `/op-at` (§Reading history).

A value a `retrieve_i` answers never changes, so its parts need no such
check.

**`retrieve_i`** — THE READ BY IDENTITY: deliver the values at the
I-ADDRESSES the `spans` name. → `i_delivery`.

- Each span is `{start, width}`: an ispan of `width` content positions
  from the element address `start`, in span order.
- `start` must be an ELEMENT address of a document's content subspace,
  else `not_content_subspace`. An empty `width` is `empty_width`. Each
  names the span by index (§Rejection codes).
- The answer holds one item per stretch of the positions. A stretch is
  a run of single-byte values, a composite value, or `null`.
- A `null` stretch is positions the document never minted, or link
  positions.
- Each item carries its first address and its width.
- Each span's document is DERIVED from its `start` and consulted before
  the read (§The read predicate). A span into a document you may not read
  is refused `withheld`, naming that document.
- A read of more than `MAX_DELIVERY_ITEMS` = 131072 positions, the spans'
  widths summed, is refused whole: `too_many_items`. So is one whose
  answer would weigh more than 8,454,144 bytes, weighed as
  `retrieve_v`'s is, its first position answered whatever it weighs.
- `longest_value` asks what it asks of `retrieve_v`. A longer value's
  item holds the `long_value` object as its `value`.
- Past a bound, read in parts (**Reading in parts.**, above). The bound on
  positions is judged before a value is read, so its `fits` is that
  bound.

<!-- wire: request retrieve_i -->
```json
{"op":"retrieve_i","spans":[{"start":"1.0.1.0.1.0.1.1","width":"5"}]}
```

<!-- wire: request retrieve_i -->
```json
{"longest_value":65536,"op":"retrieve_i","spans":[{"start":"1.0.1.0.1.0.1.1","width":"5"}]}
```

**`content_frontier`** — the next unminted content ordinal under `doc`:
its mint count plus one. → `frontier`. Its `doc` is a document argument:
unreadable is `withheld`, unregistered is `doc_not_registered`.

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

**`retrieve_doc_v_span_set`** — `doc`'s exact per-subspace extents.
→ `span_set`: one span per occupied subspace, content before links. Each
is `[S,1]`, its width that subspace's position count. A
registered-empty document answers an empty set.

<!-- wire: request retrieve_doc_v_span_set -->
```json
{"doc":"1.0.1.0.1","op":"retrieve_doc_v_span_set"}
```

**`line_numbers`** — THE LINE READ: `doc`'s line numbers, and no text.
→ `line_numbers`, one item for each entry, in request order. It answers
three questions of one document's content:

- the line each of `positions` lies on;
- the position each of `lines` starts at;
- the document's line count.

Its members and when each answers:

- `positions` is a list of content V-positions, each in `insert`'s `at`
  form. `lines` is a list of naturals.
- Each list is optional: absent, `null` and `[]` are one request. The
  line count is always answered.
- Each list is ONE WIRE LIST, held to `MAX_SLOT_SPANS` = 4096 entries.
  A longer one fails to parse: `malformed`, under the op `unparseable`.
- A position is answered from 1 to one past the end. Any other is
  refused, never clipped, with `site.index` its place in `positions`.
  The first faulty one in request order answers:
  - outside the content subspace: `not_content_subspace`;
  - at ordinal 0, or further past the end: `range_not_present`.
- A line 0, or a line past the count, is answered `null` in its place.
- `doc` is a document argument: unreadable is `withheld`, unregistered
  is `doc_not_registered`. A bare published address answers its trunk
  head, as `retrieve_v` does (§The publish shot and head-float).
- The numbers are masked as a delivery is (§The read predicate). An
  ispan whose origin you may not read counts no line break. A position
  inside such an ispan is on the line the ispan starts on.
- Each number carries `masked`. It is `true` where such an ispan lies at
  or before what it numbers. For the count, that is anywhere in the
  document.
- A document of more content ispans than the line read's walk budget is
  refused whole: `too_many_items` (§Rejection codes).
- It is served on `/op-at` too, numbering the document as it stood
  (§Reading history).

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
→ `compare`. Where an operand resolves more than
`MAX_COMPARE_OPERAND_BLOCKS` = 4096 ispans, it answers `compare_page`:
one page of each operand joined, and `next`, where the rest begins. It
is never refused for the ispans its operands resolve.

<!-- wire: request compare -->
```json
{"op":"compare","rho1":[{"doc":"1.0.1.0.1","spans":[{"start":"1.1","width":"0.5"}]}],"rho2":[{"doc":"1.0.1.0.64","spans":[{"start":"1.1","width":"0.5"}]}]}
```

A region may carry `own: true`. It then reads the arrangement of the
document it names, never that document's head (§The publish shot and
head-float).

- For a published document with versions, that is the arrangement it
  held before version 1. On any other document, the region reads as it
  does without the member.
- The member rides each region on its own.
- Absent, `null` and `false` alike leave it unset. The canonical form
  carries it only where set.
- Every region's document is consulted, whichever arrangement it reads.

Here the first document's own arrangement is compared with a draft's:

<!-- wire: request compare -->
```json
{"op":"compare","rho1":[{"doc":"1.0.1.0.1","own":true,"spans":[{"start":"1.1","width":"0.3"}]}],"rho2":[{"doc":"1.0.1.0.64","spans":[{"start":"1.1","width":"0.3"}]}]}
```

THE PAGES. Each operand is read in its own order: its regions as sent,
each region's spans in order, each span's ispans in V-order. A page holds
`MAX_COMPARE_OPERAND_BLOCKS` ispans of an operand, EVERY ISPAN WHOLE.

- One frame joins one page of `rho1` against one page of `rho2`.
- The frames walk the grid: every page of `rho2` against a page of
  `rho1`, then `rho2` from its start against the next page of `rho1`.
- Two operands within one page each are one frame, answered `compare`.
- THE CONTINUATION is the SAME FRAME, both operands as first sent, with
  the page's `next` sent back whole as `cur` (§Value encodings,
  **Go-ons**). It holds one go-on an operand. Its `at` is the place in
  the operand where its next page begins.
- It answers the next page: `compare_page` again, or `compare`, the last.

<!-- wire: request compare -->
```json
{"cur":{"rho1":{"arranged_at":7,"at":"1","surface":"1.0.1.0.1"},"rho2":{"arranged_at":8,"at":"4097","surface":"1.0.1.0.64"}},"op":"compare","rho1":[{"doc":"1.0.1.0.1","spans":[{"start":"1.1","width":"0.5000"}]}],"rho2":[{"doc":"1.0.1.0.64","spans":[{"start":"1.1","width":"0.5000"}]}]}
```

A continuation is refused:

- `page_moved` where any arrangement its operands read has moved since
  the first page. A draft written, a deposit on a member an operand
  reads, or a version landed that a region's readers now float to each
  moves it. Its `site.addr` names the document of the first region found
  changed. Nothing is answered.
- `bad_region` where a go-on's `at` is zero, or past the positions its
  operand's spans name.
- `bad_region` where a go-on's `surface` is not the arrangement read at
  that place.

The compare's two size refusals (§Rejection codes):

- `too_many_blocks`: an operand NAMES more than
  `MAX_COMPARE_OPERAND_BLOCKS` spans. It is refused before a span is
  walked.
- `too_many_pairs`: a frame whose two pages report more than
  `MAX_COMPARE_PAIRS` = 65536 pairs, the first frame or a later one. The
  read ends there.
  <!-- design: asked DAEMON read-ops D3 -->

**`find_docs_containing`** — the documents whose arrangements contain the
given regions' content. Its regions read the address named. They carry
no `own`: the member is refused as an unknown field. → `addrs`.

<!-- wire: request find_docs_containing -->
```json
{"op":"find_docs_containing","regions":[{"doc":"1.0.1.0.1","spans":[{"start":"1.1","width":"0.5"}]}]}
```

### Link discovery reads

`region` arguments are arrays of depth-2 content V-spans in `d`.

**`image`** — the V→I image of the region (which permanent addresses sit
at those positions). → `ispans`. Where the region resolves more than
`MAX_IMAGE_ISPANS` = 4096 ispans, it answers `image_page`: the first
4096, each whole, and `next`, where the rest begins. It is never refused
for the ispans its region resolves.

<!-- wire: request image -->
```json
{"d":"1.0.1.0.1","op":"image","region":[{"start":"1.1","width":"0.5"}]}
```

THE CONTINUATION is the same frame with the rest of the region, and the
page's `next` sent back whole as `cur` (§Value encodings, **Go-ons**).
Its `region`'s first span begins at `cur.at`. Any spans after that one
follow as they stood. It answers the next page: `image_page` again, or
`ispans`, the last.

<!-- wire: request image -->
```json
{"cur":{"arranged_at":7,"at":"4097","surface":"1.0.1.0.1"},"d":"1.0.1.0.1","op":"image","region":[{"start":"1.4097","width":"0.904"}]}
```

A PAGE SET IS ONE STATE. The continuation is read from `cur.surface`,
not from wherever `d`'s readers float by then.

- For a bare published `d`, the pages after the first come from the
  version the first page floated to.
- A continuation of a version named itself, or under `own`, is answered
  across a landing too.
- Where `cur.surface` is a draft or a private document, a continuation
  is answered only while that document's `arranged_at` is still
  `cur.arranged_at`. Written since, it is refused `page_moved`, with
  `site.addr` the document and nothing answered:

<!-- wire: response rejected_page_moved -->
```json
{"code":"page_moved","disposition":"permanent","op":"image","resp":"rejected","site":{"addr":"1.0.1.0.64"}}
```

A continuation is refused `bad_region`:

- where `cur.surface` is neither `d` nor a version of the bare published
  `d`'s own chain;
- where its `region` does not begin at `cur.at`.

The one document consulted is `d` (§The read predicate). A version reads
as its document does.

A region of several spans is paged in region order. Its `next.at` is an
ordinal of the span the rest begins in. The continuation's region is the
rest of that span, and the spans after it.

With `own: true` the region resolves through `d`'s own arrangement,
never its head (§The publish shot and head-float). For a published
document with versions, that is the arrangement it held before
version 1. On any other document, the answer is the one without the
member. The refusals and the pages are the same. Absent, `null` and
`false` alike leave it unset, and the canonical form carries it only
where set:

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

**`find_links_ftt`** — four-set descriptor query. → `addrs`.

- A query whose answer would hold more than 65,536 links
  (`MAX_FOUND_LINKS`) is refused whole: `too_many_items` (§Rejection
  codes). A link of a home you may not read is never counted.
- Page such a set with `window_ftt`, below. Its pages are the same links
  in the same order, and its `"values": true` form answers the links
  themselves.

<!-- wire: request find_links_ftt -->
```json
{"op":"find_links_ftt","q":{"from":[{"start":"1.0.1.0.1.0.1.1","width":"0.0.0.0.0.0.0.5"}],"home":"any","to":"any","ty":"empty"}}
```

**The class-scan bound** counts the SHAPE of a request alone, by two
pools.

THE CLASS POOL bounds the CLASS SCANS. A class scan is a
`find_links_ftt`, `count_ftt` or `window_ftt` whose four-set is one of
these. Its `cur`, its `n` and its type class change nothing:

- `ty` is constrained, and `home`, `from` and `to` are all `"any"`. A
  `ty` of `"empty"` is the same shape.
- Every slot is `"any"`.
- The `home` slot holds a span that does NOT LIE INSIDE ONE DOCUMENT.

A `home` span is judged by its START AND ITS REACH. It lies inside one
document where both hold:

- its start is at or under a document: the document, a version member of
  it, or any position beneath either. A start that is no address, but
  begins with the document's own address, is under it too;
- its reach is no further than the end of that document's subtree, its
  members included.

So these `home` spans are class scans:

- a span at an ACCOUNT or the NODE;
- a span whose start is no address and lies under no document, such as
  an account followed by a separator;
- a span that starts at or under a document and reaches past that
  document's subtree.
<!-- design: asked DAEMON read-ops D5 -->

`/op` admits at most **`MAX_CONCURRENT_CLASS_SCANS` = 2** class scans at
once. The pool is one for the board: it holds across `find_links_ftt`,
`count_ftt` and `window_ftt`, across every type class, and across every
session and the guest.

THE PER-DOCUMENT POOL bounds the REGION READS: `find_links_v`,
`count_v`, `window_v`, `count_v_by_home`, `find_links_v_history`,
`retrieve_endsets` and `delete_orphans`. Each names the document `d`
whose spans it walks, and the pool is keyed by `d`:

- at most **`MAX_REGION_READS_PER_DOCUMENT` = 2** region reads of one
  document at once;
- inside a ceiling of **`MAX_CONCURRENT_REGION_READS` = 6** region reads
  across every document.

Every other read takes NO permit. Among them are:

- a four-set whose `home` is `"any"` and which constrains `from` or `to`;
- a four-set whose every `home` span lies inside one document;
- `in_claims`, `out_claims`, `edition_claims`, `image`, `project`,
  `discoverable_from`, `read_link` and `follow_link`;
- any read on `/op-at`.

A read that finds no permit in the pool it draws on is refused with

```json
{"detail":"all class-scan permits are in use; retry shortly","error":"scan_busy","op":"find_links_ftt"}
```

at `503`, retry-class. Its `op` names the refused frame. Its `detail` is
one fixed sentence naming the bound that refused:

- `all class-scan permits are in use; retry shortly` for the class pool;
- `all region-read permits of this document are in use; retry shortly`
  for a document that holds its width;
- `all region-read permits across every document are in use; retry shortly`
  for the ceiling.

When it is refused:

- A class scan that finds every class-scan permit in use is refused at
  once.
- A region read whose document has room, but whose board holds its six,
  is refused at once.
- A region read whose document holds its two waits first, holding its
  worker. It waits **`REGION_READ_WAIT` = 2 ms** at most, in one of
  **`MAX_REGION_READ_WAITERS` = 2** waiting slots across the board.
- It is admitted the moment one of its document's permits returns.
- It is refused where its document still holds its width when the wait
  ends, or where it finds every waiting slot taken.

**The name of a type** (the link-type registry, §Registry). Every type the
build knows has one `defines` link in the registry document
`1.1.0.1.0.1`, typed `1.1.0.1.0.1.0.3.50`, the meta-type. It runs FROM
the type's section in that document's latest member TO the type's
address. A client reads a type `T`'s name by two reads. Both answer a
guest.

- One `find_links_ftt` constrained in three slots: `home` the registry
  document's unit span, `to` `T`'s unit span, and `ty` the meta-type's,
  with `from` `"any"`. It takes no permit: a document's unit span lies
  inside one document.
- A read of the answered link's `from` span. Either `project` its slot 1
  into `1.1.0.1.0.1` and `retrieve_v` the span there, or `read_link` and
  `retrieve_i` the I-span as stored. The first line of the text is the
  name (§A first board shows the exchange).

A unit span is the address as `start`, and a width of as many components,
zeros then `1`. The answer for a type with subtypes carries their links
too. Keep the link whose stored `to` is `T`'s own span and whose home is
the registry document. A lookup with `home` `"any"` also answers any
account's link of the meta-type aimed at `T`, homed in its own document.
The lookup for `3.13`:

<!-- wire: request find_links_ftt -->
```json
{"op":"find_links_ftt","q":{"from":"any","home":[{"start":"1.1.0.1.0.1","width":"0.0.0.0.0.1"}],"to":[{"start":"1.1.0.1.0.1.0.3.13","width":"0.0.0.0.0.0.0.0.1"}],"ty":[{"start":"1.1.0.1.0.1.0.3.50","width":"0.0.0.0.0.0.0.0.1"}]}}
```

Undecided: today `find_links_ftt` takes no position fence. A frame that
names one fails to parse, as a frame naming any unknown field does. This
may change.
<!-- design: asked DAEMON read-ops D1 -->

**`count_v`** / **`count_ftt`** — the census forms of the two queries.
→ `count`.

- `count_ftt` takes the class-scan bound as `find_links_ftt` does.
- `count_v` draws on the per-document pool.

<!-- wire: request count_v -->
```json
{"d":"1.0.1.0.1","op":"count_v","region":[{"start":"1.1","width":"0.5"}]}
```

<!-- wire: request count_ftt -->
```json
{"op":"count_ftt","q":{"from":"any","home":"any","to":"any","ty":"any"}}
```

**`window_v`** / **`window_ftt`** — the windowed forms: up to `n`
addresses past cursor `cur`. → `page`.

- `window_ftt` takes the class-scan bound as `find_links_ftt` does,
  whatever `cur` and `n` say.
- `window_v` draws on the per-document pool.
- `window_v` resolves its whole region at every page. A region that
  resolves past `MAX_IMAGE_ISPANS` = 4096 ispans is refused
  `image_too_large`, whatever page is asked.
  <!-- design: asked DAEMON read-ops D2 -->

THE MEMBER `values`. `"values": true` on either frame answers
`link_value_page`, a row a link, in place of `page` (§The response
envelope, `link_value_page`).

- The rows are the links the plain frame answers, in the same order,
  under the same reader.
- Each row is what `read_link` of its address answers at the page's
  position.
- The four-set or the region, the cursor and `n` mean what they mean
  without the member. The frame draws on the pool its own shape names.
- A pass of pages is read one state at a time, as the plain window's
  is. Read it on `/op-at` for one position throughout.
- A page holds at most 4,096 rows (`MAX_PAGE_ROWS`), whatever `n` says.
  It ends before the row that would take its answer past what a client
  reads.
- Absent, `null` and `false` alike leave the member unset, and the answer
  is `page`. The canonical form carries it only where set.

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

**`count_v_by_home`** — THE COUNT BY HOME THAT LIFTS NO LINK. → `homes`.

- It counts, per readable home holding an active link that touches the
  region, how many DISTINCT links it has there. A link touching at two
  slots is counted once.
- Its rows `{home, n}` come in ascending address order.
- The homes `except` names are passed unasked, unstabbed and uncounted.
- The walk stops at the home whose count brings the rows' sum to the
  budget `n`, counting that home whole.
- `exhausted` is `true` where the walk ended under `n`: the rows are then
  every readable home not excepted. It is `false` where the sum reached
  `n`, and more may follow.
- `n` is the request's, as `window_v`'s is. `0` reads as `1`.
- `except` is one wire list of home addresses. Absent or `null` reads as
  none. It is held to `MAX_SLOT_SPANS` entries, the cap `slot_too_large`
  names (§Rejection codes). A longer one fails to parse: `malformed`,
  under the op `unparseable`, the cap named in `detail`.
- `d` is a document argument (unreadable → `withheld`). A home in
  `except` is never consulted.
- It draws on the per-document pool.

<!-- wire: request count_v_by_home -->
```json
{"d":"1.0.1.0.1","except":["1.0.1.0.64"],"n":64,"op":"count_v_by_home","region":[{"start":"1.1","width":"0.5"}]}
```

**`find_links_v_history`** — THE RETRACTED-LINKS READ: every link ever
made whose endsets touch the region, active or RETRACTED. → `links`.

- It is windowed over homes as `window_v` is: up to `n` rows strictly
  past the cursor `cur`, in ascending address order.
- Its `n` is the request's, and `0` reads as `1`. The cursor is a link
  address, and every address is a legal cursor.
- Each row is `{a, at, retracted_at}`. Its `at` is the position of the
  commit that minted the link.
- Its `retracted_at` is the position of the link's earliest retraction,
  or `null` where it is active.
- `next` and `exhausted` are as a `page`'s.
- `at` and `retracted_at` are `null` where a position predates the
  position map.
- A link homed where you may not read is no row (§The read predicate). A
  retraction homed where you may not read still shows on the link's row,
  as its `retracted_at`.
- `d` is a document argument (unreadable → `withheld`). It draws on the
  per-document pool.

<!-- wire: request find_links_v_history -->
```json
{"cur":null,"d":"1.0.1.0.1","n":16,"op":"find_links_v_history","region":[{"start":"1.1","width":"0.5"}]}
```

**`retrieve_endsets`** — the endset fragments of active links falling in
the region, per slot. → `endsets`. It draws on the per-document pool.

<!-- wire: request retrieve_endsets -->
```json
{"d":"1.0.1.0.1","op":"retrieve_endsets","region":[{"start":"1.1","width":"0.5"}]}
```

**`project`** — the I→V projection of link `a`'s slot `slot` into document
`d`, over the content positions `region` names. → `span_set`.

- A region of more ispans than one page joins against the slot answers
  `project_page`. It holds the footprint among the page's ispans, and
  `next`, where the rest begins.
- It is never refused for the ispans its region resolves.
- `region` is REQUIRED: content V-spans of `d`, as `image`'s. A span is
  clipped to what `d` arranges, so a region from the first position past
  the last asks the whole content.
- A page holds at most `MAX_IMAGE_ISPANS` = 4096 ispans, EVERY ISPAN
  WHOLE. Where the slot holds S spans, it holds at most
  ⌊`MAX_ANSWER_SPANS` ÷ S⌋ of them (`MAX_ANSWER_SPANS` = 65536).
- A slot of no span answers the empty `span_set`.

<!-- wire: request project -->
```json
{"a":"1.0.1.0.1.0.2.1","d":"1.0.1.0.64","op":"project","region":[{"start":"1.1","width":"0.5"}],"slot":2}
```

THE CONTINUATION is `image`'s. It is the same frame with the rest of the
region, its first span beginning at `cur.at`. The page's `next` is sent
back whole as `cur`. It answers the next page: `project_page` again, or
`span_set`, the last.

- The pages' sets together are the slot's footprint in the region.
  Where it runs across a page's end, the two pages hold two spans that
  abut.
- A continuation is refused as `image`'s is: `page_moved`, or
  `bad_region`.
- The link is consulted at every page, after the document. An `a` that
  names no link you may read answers `not_a_link`, at a continuation as
  at a first page.

<!-- wire: request project -->
```json
{"a":"1.0.1.0.1.0.2.1","cur":{"arranged_at":7,"at":"4097","surface":"1.0.1.0.64"},"d":"1.0.1.0.64","op":"project","region":[{"start":"1.4097","width":"0.904"}],"slot":2}
```

**`discoverable_from`** — is link `a` arrangement-reachable AND active
from `d`, over the positions `region` names? → `bool`.

- A region of more ispans than one page tests, where the page found no
  touch, answers `discoverable_from_page`. It holds `next` alone, where
  the rest begins.
- It is never refused for the ispans its region resolves.
- `region` is REQUIRED: content V-spans of `d`, then LINK V-spans of it
  (subspace `2`), each of `image`'s region's shape in its own subspace.
  A content span after a link span is refused `bad_region`.
- A span is clipped to what `d` arranges. So a region of both subspaces,
  each from its first position past its last, asks the whole question.

<!-- wire: request discoverable_from -->
```json
{"a":"1.0.1.0.1.0.2.1","d":"1.0.1.0.1","op":"discoverable_from","region":[{"start":"1.1","width":"0.5"},{"start":"2.1","width":"0.1"}]}
```

THE READ STOPS AT ITS FIRST TOUCH. A page tests the link's every span
against at most `MAX_IMAGE_ISPANS` = 4096 ispans, every ispan whole.
Where the link's slots hold S spans in all, it tests at most
⌊`MAX_IMAGE_ISPANS`² ÷ S⌋ of them.

- A page that finds a touch answers `bool` `true`.
- A page that finds none, and has read the region's last ispan, answers
  `bool` `false`.
- A page that finds none, with more to read, answers
  `discoverable_from_page`.
- A retracted link, and a link of no span, answer `bool` `false` at the
  first frame, with no ispan read.
- A region one page holds is one page, both subspaces together. One it
  cannot hold is read a subspace at a time.
- A page ends among the content ispans or at their end, never inside a
  link span. Past the content, `next.at` is the first link span's own
  start.

THE CONTINUATION is `image`'s. Its region is the rest of the span
`next.at` names, then the spans after it. The page's `next` is sent back
whole as `cur`.

<!-- wire: request discoverable_from -->
```json
{"a":"1.0.1.0.1.0.2.1","cur":{"arranged_at":7,"at":"4097","surface":"1.0.1.0.1"},"d":"1.0.1.0.1","op":"discoverable_from","region":[{"start":"1.4097","width":"0.904"},{"start":"2.1","width":"0.1"}]}
```

A continuation is refused as `project`'s is. The position a go-on carries
is the content arrangement's.

**`delete_orphans`** — preview: which links would the delete of `width`
positions at `p` in `d` orphan? Nothing is written. → `orphans`.

- It is ONE ANSWER, never a page.
- It draws on the per-document pool, keyed by `d`.
- It is refused `image_too_large` only where `d`'s ispans, as the range
  splits them, pass `MAX_PLACED_ISPANS` = 65536 (§Rejection codes).

<!-- wire: request delete_orphans -->
```json
{"d":"1.0.1.0.1","op":"delete_orphans","p":{"ordinal":"3","subspace":"1"},"width":"2"}
```

**`in_claims`** / **`out_claims`** — supersession lineage: claims whose
`old` is `y` / whose `new` is `x`, under the given view. → `claims`.

- The key is a link, or a VERSION MEMBER.
- `in_claims{y: a daughter}` answers the claims publications deposited
  over it (`publish`'s `supersede`, §The publish shot and head-float).
  Each `new` is the member that took it in, and each `home` the
  document's trunk.
- `out_claims{x: a member}` answers the daughters it took in.
- A key that is neither a resident link nor a registered member answers
  `[]`.

<!-- wire: request in_claims -->
```json
{"op":"in_claims","view":"active","y":"1.0.1.0.1.0.2.1"}
```

<!-- wire: request out_claims -->
```json
{"op":"out_claims","view":"audit","x":"1.0.1.0.1.0.2.2"}
```

**`edition_claims`** — the audit-view edition-claim lookup. → `edition_claims`.

- It answers every unsuperseded claim of the edition class (`ty` under
  `1.1.0.1.0.1.0.3.14`, its subtypes included) whose `to` slot overlaps
  `target`'s subtree, retracted or not.
  Undecided: today a claim whose `to` names `target`'s account or node
  answers too. This may change.
  <!-- design: asked PUB edition-claim B1 -->
- Each row carries the claim's home (the edition) and its `active` flag.
- `target` is a document argument (unreadable → `withheld`).
  Undecided: today a reader who may not read `target` is refused
  before any row is read. This may change.
  <!-- design: asked PUB delivery D5 -->
- Rows are filtered to those whose home you may read (§The read
  predicate).
- A claim is retracted by its home's `nullify`. A claim superseded by
  `assert_sup` in the managed class is not answered.

<!-- wire: request edition_claims -->
```json
{"op":"edition_claims","target":"1.0.1.0.1"}
```

### Grants

**`universal_grants`** — the any-principal discovery read. →
`universal_grants`.

- It answers the grant fold's live universal set. That is each content
  prefix a live grant with an EMPTY `to` names (§The read predicate),
  with its issuer.
- It comes in pages. `cur` and `n` are a window's: up to `n` rows past the
  address `cur`. `cur` is `null` at the start. `0` for `n` reads as `1`.
- To read all of it, ask with `cur` `null` and an `n`, such as 4096. While
  `exhausted` is `false`, ask again with the page's `next` as `cur`. A page
  that is short, or that has no rows, is not the last unless `exhausted` is
  `true`. Every `next` is past the one before it, so the pages end.
- Give `next` back as it came, as text. Any account may share over an
  address whose numbers are far past 64 bits. So a reader that cannot hold
  such a number passes over its row, and goes on.
- A page ends at `n` rows; once it has looked at 4,096 addresses
  (`MAX_UNIVERSAL_PLACES`), rows or none; or before the address that would
  take the answer past 8,454,144 bytes (`MAX_ANSWER_BYTES`), head and body.
  An address that is no row is counted there as a row's is.
  The first address is always in, so no grant stops the pages behind it.
- One row per prefix, in ascending address order: number by number, and an
  address before those beneath it. All that is answered at one address is
  one row, on one page.
- It names no account. Every bound principal is answered the same rows for
  the same asking, the issuer and a stranger alike.
- A guest is answered `rows: []`, in one page that is the last, whatever it
  asks for: an answer and never a rejection. So to a guest the answer does
  not say that nothing is shared.
- **Look for the death signal on every page** (§Sessions). Where a session
  ends between two pages, the next one is answered as a guest's: empty, and
  the last. That is no end of the list. A page with the signal did not come.
- Each page is of the board as it stands when that page is asked for. A
  grant that stands from the first page to the last comes once, and none
  comes twice. One that is written meanwhile comes if it lies past the
  place where you are, and one that was revoked behind you is not told.
  Where an address is given to another account meanwhile, a grant over it
  that its former owner wrote is no row from then on.
- For all of one moment, ask every page at one position. Ask the first on
  `/op`, and each later one on `/op-at` at the `as_of` that the first
  carried; or ask all of them on `/op-at`. There the rows are those of that
  position: the grants that stood then, by who owned what then.
- If a page does not come, you do not have the list. What came before it
  stands up to the `cur` of that page, and past that nothing is known. Do
  not take it for the whole, nor a grant that it lacks for a revoked one.
- `cur` may be any address, whether or not anything stands there.
- Without `n` the frame names no page. It is then answered all that lies
  past `cur` in one page that is the last, or refused `too_many_items`
  (`permanent`) where one page does not hold that. It is never answered a
  part.
- A row's prefix is the covered one. It is the grant's `from` where
  `effective_owner` answers the issuer for it, or the issuer's own
  account where the `from` is wider. A grant over a document under
  another account is no row.
- A page that looked at such a grant may name its address in `next`. That
  says that a grant names the address, which everybody may read in its
  issuer's first document, and nothing of what stands there.
- A revoked grant's row is gone at the next read.
- It takes no permit (§Link discovery reads).
- It is served on `/op-at` too, as of any committed position.
- A board whose skepd is older than the pages refuses `cur` and `n` as
  `malformed`. Without them it answers the whole, with no `exhausted` and no
  `next` beside the rows.

<!-- wire: request universal_grants -->
```json
{"cur":null,"n":4096,"op":"universal_grants"}
```

The next page, past the last address that the page before looked at:

<!-- wire: request universal_grants -->
```json
{"cur":"1.0.9.0.4160","n":4096,"op":"universal_grants"}
```

All of it in one answer, or a refusal:

<!-- wire: request universal_grants -->
```json
{"op":"universal_grants"}
```

**`issued_grants`** — what one account has shared: each grant that it
wrote, with what the board makes of it now. → `issued_grants`.

- `account` is the account asked about. `cur` and `n` are a window's: up
  to `n` grants past the address `cur`. `cur` is `null` at the start. `0`
  for `n` reads as `1`.
- The answer is the same for a guest and for every principal, whichever
  account is asked about. It tells no more than that account's first
  document, which everybody may read.
- A row is a link of the grants class in the account's first document
  (§The read predicate) that is a grant by its form: its `from` is one
  document or one account, and its `to` is one account or empty. A
  retracted one is a row too.
- No row are: a revocation; a link that gives one address twice in its
  `ty`, its `from` or its `to`; one of a type beneath the grants class;
  one whose `from` is the address of a version; and a link homed in any
  other document. None of them changes a row but a revocation that
  counts, the first one that names a grant that stands.
- To read all of it, ask with `cur` `null`. While `exhausted` is `false`,
  ask again with the page's `next` as `cur`. Each grant that stood when
  the first page was asked comes once. One that is written meanwhile comes
  behind them. What is taken back behind you is not told again: ask each
  page on `/op-at` at one position for all of one moment.
- A page ends at `n` rows; once it has looked at 4,096 links of the
  grants class (`MAX_ISSUED_LINKS`), grants or none; or before the row
  that would take the answer past 8,454,144 bytes (`MAX_ANSWER_BYTES`),
  head and body. Its first row is always in, so no grant stops the pages
  behind it.
- To ask about one grant, give the address just before it as `cur`, or
  `null` where its last number is `1`, and `1` as `n`. It is a grant of
  the account where the one row's `at` is its address. `cur` may be any
  address, whether or not a link stands there.
- An account that has shared nothing is answered one empty page, the last,
  also before its first document stands.
- It is refused `not_an_account` (`reorder`) where `account` names no
  registered account: a document's address, a node's, and one that nobody was given
  yet.
- It takes no permit (§Link discovery reads).
- It is served on `/op-at` too. It answers the grants and the states of
  that position.

<!-- wire: request issued_grants -->
```json
{"account":"1.0.1","cur":null,"n":100,"op":"issued_grants"}
```

The next page, past the last link that the page before looked at:

<!-- wire: request issued_grants -->
```json
{"account":"1.0.1","cur":"1.0.1.0.1.0.2.4100","n":100,"op":"issued_grants"}
```

### Landings

A landing is the one write that makes a finished change the next state of
its project. It gives each file that the change alters its next version,
makes each file that it brings in, leaves out each that it takes out,
writes the links of the project's new state, publishes a record of what
was done, and leads from that record to what was sealed. All of it goes
in by one commit, or none of it.

Two frames ask for one. `land_preview` asks what it would make, and
writes nothing. `land` writes it. They are one request under two names.
Ask first, compare the answer with what you meant, sign, and send the same
request as `land`. What it writes is public for good.

**`land_preview`** — WHAT A LANDING WOULD MAKE, asked before the act.
→ `land_preview` (§The response envelope).

It carries two members, a flag that few landings need, and an `id`,
accepted and ignored:

- `tree`: the project's own document;
- `parts`: what the landing makes, a list in the order in which it is
  made. A part is known by its PLACE in the list, counted from 0;
- `allow_older_seal`, optional: `true` asks that what you land need not be
  the newest version of what was sealed (below). Absent, `null` and `false`
  are one: it has to be the newest.

An `attest` is an unknown field here. The answer says nothing of a
signature: whether one would be taken is not foretold.

**`allow_older_seal`.** Ask for it only to land a change of the list of
judges, and nothing else, to which the person whose project it is has said
yes. Its maker can have sealed a newer version since. At every other change a
newer version says that its maker no longer stands behind the one that you
land: leave the flag out. This board does not look for the yes, nor at which
file the change is of: you have to.

- Where a newer version stands, the answer names the newest under
  `newer_seal`, and the landing goes on.
- All else holds as without it. The project's state and each file's version
  have to be the newest, and the version that you land has to stand.

**The parts.** Each says by `make` what it is.

- `{"make": "record", "draft": …, "ispans": […]}`: the landing's record,
  a new document with its first version. `ispans` are its words, spelled
  as a `publish` spells them. They stand in `draft`, your private staging
  draft, when you ask. Where they stand in it now does not matter. There
  is exactly one record.
- `{"make": "links_document"}`: your document of links for this project,
  made empty and published. Send it only where you have none. One link of
  the landing then says how it is found: homed in it, typed
  `1.1.0.1.0.1.0.3.71`, from `tree` to it.
- `{"make": "version", "doc": …, "base": …, "base_extent": …,
  "stretches": […], "ispans": […]}`: the next version of the file `doc`,
  as its change alone. The members are a `publish`'s (§Arrangement).
  `base` is the version that you built on, and has to be the newest.
  `ispans` is empty where words only go out.
- `{"make": "link", "home": …, "from": …, "to": …, "ty": …,
  "replaces": …}`: a link. One of them is the project's new state: typed
  `1.1.0.1.0.1.0.3.31.1` and nothing else, homed in `tree`, from words of
  the record, by which a reader finds that, with `replaces`, the state that
  you planned over. No other link carries
  `replaces`. One of them leads to what was sealed: typed
  `1.1.0.1.0.1.0.3.67.1` and nothing else, from the record, to the sealed
  version's own address.
- `{"make": "file", "ispans": […]}`: a new file, which the project did not
  have: a document of its own, made in the project's account, with its first
  version. `ispans` say where its words stand already, one after the other.
  None of them is sent again. A file with no words has `"ispans": []`.
  Without `ispans` it has no first version, and is refused. The part gives
  no address of what it makes. Its name is a link of its own (below).

**A new file is public for good**, its words and its name, in a private
project too.

**The state's links.** The new state names, by the `to` of its own link and
of the PIECES that it leads to, all that the project now holds:

- a piece: a link typed `1.1.0.1.0.1.0.3.31.2` and nothing else, homed in
  `tree`, with an empty `from`. It names versions, names and other pieces.
  One that stands already is named again by its address, and leads to what
  it led to;
- of each file its version;
- of each file its NAME: a link typed `1.1.0.1.0.1.0.3.27.1` and nothing
  else, homed in `tree`, from the words of the path, such as `src/a.txt`, to
  the file's document. The words can be the record's own, by `words`, or
  stand elsewhere, by `spans`. To the document, and not to the version: so a name
  stays as it is when the file changes;
- of a file that can be run one link more, typed `1.1.0.1.0.1.0.3.27.2.1`,
  homed in `tree`, from nothing to the file's document.

So a new file takes three things: its part; its name, a link part that leads
to `{"document": n}`; and a piece, or the state's own link, that names both
`{"part": n}`, the version, and the name by its place.

**To take a file out**, write new pieces that leave out its version, its name
and, where it has one, the link that lets it be run. It has no part. Leave
out all of them: every reader refuses a state that keeps one of these links
without the version, or the version without the name. This board does not look
at that. The file's document, its versions and every older state stay as they
are. Neither the request nor the answer says what goes out, so a file that
you forget to name goes out too, unsaid: hold your new pieces to the state
that you planned over. A later landing brings the file back by naming the same version and links
again. In one landing a file can go out and a new one come in at its path.

**What a link names.** `home` is an address, or `{"part": n}` for the
document of links. `from` and `to` are each one of:

- `{"addrs": [...]}`: each an address, or `{"part": n}` for what an
  earlier part makes. That is the file's version, a new file's first
  version, the record's version, the document of links, or the link; or
  `{"document": n}` for the document of the new file that part `n` makes,
  and of no other part;
- `{"spans": [{"start": …, "width": …}]}`: words that stand already, as
  in `make_link`;
- `{"words": {"part": n, "spans": [{"ordinal": …, "width": …}]}}`: words
  of the record, part `n`, by their positions in it, counted from 1.

`ty` is `{"addrs": […]}` or `{"spans": […]}`, and names no part.

A part names only parts ahead of it. What the landing itself makes is
never given by an address. The links of one home are made in the order of
the request, and so are the new documents.

**What this board does not look at, and you have to before you send it.**
What is public cannot be called back, so look first:

- whether a new file's path stands already in the new state, in a part that
  this landing makes or in a piece that it names again; whether one path lies
  inside another, as `a` and `a/b`; whether a folder can have the path, which
  has no empty part, no `.` or `..`, and no `.git`. Every reader would refuse
  the state for good;
- whether everybody may read the words that a new file, or a name, quotes. A
  word from a private draft is a hole in the file for everybody else, and in a
  name it keeps them out of the whole project. `land_preview` shows where
  each word is quoted from;
- whether a new file quotes a picture, or is given the link that lets it be
  run. It takes both as it takes any other word and link;
- whether a file that you take out has a newer version than the state names.
  The landing holds you to the versions that you build on, and to no file that
  you leave out. Ask for its newest version, `head` in `doc_metadata`, before
  you write;
- whether the project is private. skep's reader takes no state of a private
  project that names a version. So it refuses what any landing with a file's
  version leaves there, a changed file's as a new one's.

What the board does at each of these is the same in `land_preview` and in
`land`.

**Where a landing may write.** Every `doc` and every `home` is a public
document, or the project's own. Whoever reads the project has to be able to
check what was signed, so another private document is refused
(`private_document`), in a private project too. The staging draft is the one
exception: the record's words are taken from it, and nobody signs what the
board notes there.

This asks what a landing of one changed file would make. The project has
no document of links of yours yet:

```json
{"op":"land_preview","parts":[{"draft":"1.0.1.0.69","ispans":[{"i_start":"1.0.1.0.69.0.1.1","origin":"1.0.1.0.69","width":"6"}],"make":"record"},{"make":"links_document"},{"from":{"addrs":["1.0.1.0.64"]},"home":{"part":1},"make":"link","to":{"addrs":[{"part":1}]},"ty":{"addrs":["1.1.0.1.0.1.0.3.71"]}},{"base":"1.0.1.0.65.3","base_extent":"12","doc":"1.0.1.0.65","ispans":[{"i_start":"1.0.1.0.68.0.1.1","origin":"1.0.1.0.68","width":"2"}],"make":"version","stretches":[{"count":"1","start":"4","width":"2"}]},{"from":{"addrs":[]},"home":"1.0.1.0.64","make":"link","to":{"addrs":[{"part":3}]},"ty":{"addrs":["1.1.0.1.0.1.0.3.31.2"]}},{"from":{"words":{"part":0,"spans":[{"ordinal":"1","width":"6"}]}},"home":"1.0.1.0.64","make":"link","replaces":"1.0.1.0.64.0.2.2","to":{"addrs":[{"part":4}]},"ty":{"addrs":["1.1.0.1.0.1.0.3.31.1"]}},{"from":{"words":{"part":0,"spans":[{"ordinal":"1","width":"1"}]}},"home":{"part":1},"make":"link","to":{"addrs":["1.0.1.0.68.1"]},"ty":{"addrs":["1.1.0.1.0.1.0.3.67.1"]}}],"tree":"1.0.1.0.64"}
```

**The answer.** Every entry carries `part`, the place of the part that it
comes of.

- `documents`: each document that the landing would make.
- `versions`: each file's version, its next or a new one's first, as `doc`,
  `version`, `base` and `extent`, how many positions it has. `changes` holds one entry for each
  of your stretches, in their order. Its `ispans` say where the words are
  quoted from, from position `at` on: the position ahead of the stretch,
  what the stretch puts in, and the position behind it, as far as there
  are such. Of a new file `base` is `null`, and `changes` has one entry, at
  `1`, over all its words, from the first to the last. Its `ispans` are empty
  where it has none. A word quoted from the wrong place shows by its true address,
  though its letters are the same.
- THE WORDS OF A FILE ARE NOT IN THE ANSWER. What stands at an address
  never changes, so read them there with `retrieve_i`.
- `record`: the record whole. Each entry of `words` is a run of
  addresses, with what would stand there under `items`, spelled as a
  `delivery` spells it.
- `links`: every link that would be written where a reader of the project
  reads it, as the board would store it: its address `a`, its `home`, and its three ends as spans. The
  link that says what the new state replaces is among them, behind the
  state, with the state's `part`.
- `draft`: your staging draft, and under `links` how many links the
  landing would write into it, one for each piece of the record's words.
  They stay private. Where you staged the record in a public document, it is
  `0`, and they are told whole under `links` of the answer.
- `newer_seal`: the newest version of what was sealed. It is there only where
  you asked with `allow_older_seal` and that version is another than the one
  that you land. A version sealed after this answer is not told by `land`.
- `as_of`: the position that all of it holds for. Once you have made
  anything else, the addresses can be others.

The board makes the answer by the landing's own steps over its present
state, and gives up what they made. It writes nothing. It takes no lock
and no write permit.

**Who may ask, and in what order it is refused.** Each step answers alone.
`land` goes by the same steps, with its own differences below:

1. A frame of the wrong form: `malformed`, with `site.index` the part.
2. No session: `unauthenticated`. A board that nobody has claimed:
   `credential_refused`, `claim_first`.
3. You own the project, and every document that the landing writes into:
   each file, each link's home, and the staging draft. Else `not_owner`,
   or `doc_not_registered`, `home_not_registered` or
   `source_not_registered` for a document that is none. `site.addr` is the
   document. An account above or beneath the owner's is refused too.
4. The session was opened with a key: else `credential_refused`,
   `signed_session_required`.
5. You may read what was sealed: else `withheld`.
6. No other such question is being answered: else `503 landing_busy`.
   Ask again shortly.
7. The landing passes no limit: else `landing_over_budget`.
8. The board takes writes: else `poisoned`.
9. What the landing is held to can be read, else `landing_refused`; and
   none of it has moved, else `landing_moved`.
10. Each part is sound: else `landing_refused`.
11. Each part's own write would be taken. Else the answer is the one that
    a `publish` or a `make_link` of it gets (§Rejection codes). A
    picture's cell among the record's words meets the media door first
    (§Media).
12. No address in the request is one that the landing makes, and the new
    state holds each new file whole: else `landing_refused`, with
    `address_of_made`, or for a new file `version_not_in_state`, `no_name`,
    `second_name` or `same_path`, in this order.
13. What the landing would leave can be checked by its signature: else
    `landing_refused`, `uncheckable`.

A refusal from step 3 on carries `part`, the place of the part at fault,
where there is one. Each is permanent for the same request but where its
own row says otherwise. At `/op-at` the question is refused `head_only`.

**`landing_moved`.** `moved` names all that has moved, and nothing that
has not:

- `state`: the project's newest state, by the rule that every reader goes
  by. Plan the landing again over it. `null` where it has none that counts:
  then nothing can be landed there until its owner has given it one;
- `files`: each file with a newer version than your `base`, as `part`,
  `doc` and `newest`. A file can move though the project did not: a run
  stopped half-way leaves a version that no state names;
- `sealed`: the newest version of what was sealed. Its maker no longer
  stands behind the one that you named, so land that one no more. Asked with
  `allow_older_seal`, it is there only where the version that you named does
  not stand.

```json
{"code":"landing_moved","disposition":"permanent","moved":{"files":[{"doc":"1.0.1.0.65","newest":"1.0.1.0.65.4","part":3}],"state":"1.0.1.0.64.0.2.8"},"op":"land_preview","resp":"rejected"}
```

**`landing_refused`.** `detail` is a token on which a client dispatches:

| `detail` | What is wrong, and what to do |
|----------|-------------------------------|
| `tree_not_a_document` | `tree` is a version's address. Give the document's own |
| `no_state`, `second_state` | none of the links is the new state, or two are. Send exactly one |
| `state_elsewhere` | the new state is homed outside `tree`. A landing is of one project |
| `state_replaces_nothing` | the new state carries no `replaces`. Name the state that you planned over |
| `state_type_not_alone` | a link's type names a state's beside another, or twice. No reader would count it. Type it alone |
| `replaces_without_state` | another link carries `replaces`. Leave it out |
| `no_seal`, `second_seal` | no link leads to what was sealed, or two do. Send exactly one |
| `seal_not_a_version` | that link leads to anything but one version's own address |
| `seal_not_from_record` | that link leads from elsewhere than the record |
| `no_record`, `second_record` | no part is the record, or two are |
| `second_links_document` | two parts make the document of links |
| `links_document_stands` | you have a document of links for this project. Home the links in it by its address |
| `links_document_not_found` | no link says how the new document of links is found. Send it |
| `file_not_a_document` | `doc` is no document's own address |
| `base_not_a_version` | `base` is missing, or is no version of `doc` |
| `second_version` | two parts give one file a version. Send one |
| `version_not_in_state` | the new state does not lead to this version. Name it in a piece, or leave the part out. A new file's has to be named by the state's own link or by a piece of the form above |
| `no_first_version` | a new file has no `ispans`. Give its words, or `[]` for an empty file |
| `no_name` | the new state leads to no name of this new file. Write one from its path to `{"document": n}`, and name it in a piece |
| `second_name` | `part` is a second name of one new file, or the one that you wrote while an older link in the new state leads to the same document. Leave one out |
| `same_path` | `part` is the name of a new file whose path another new file of this landing has: the same bytes, wherever they are quoted from. Words that you may not read are compared by where they stand alone |
| `place_empty` | a place holds nothing: the request has no such part |
| `place_not_ahead` | a place is the part's own or a later one. Move what it names ahead |
| `place_of_another_kind` | a place holds another kind of part than is asked for there. `{"document": n}` is for a new file alone, and no link is homed in one |
| `words_outside_record` | `words` names positions that the record does not have |
| `gated_type` | the link's type names one that only a write of its own may make: a key's record, a registry's, a retraction, a supersession, a `replaces`, a correspondence record, an edition claim, or a read-with but the one that finds the new document of links |
| `private_document` | the part writes into a private document other than the project. Give a public one |
| `address_of_made` | an address in the part is one that this landing itself makes, a new file's document and version among them. Name it by its place |
| `uncheckable` | what the landing would leave is nothing that a signature could be held to. No request is known to meet it. Report it |
| `version_sent_whole` | a file's version has no `stretches`. This board does not take one sent whole yet |

**The limits, and `landing_over_budget`.** `over` holds one entry for each
limit that the landing passes: `figure`, its `value`, the `limit`, by how
much it is `over`, and whether the value is `reckoned`. A reckoned value
is never too little, and can be somewhat too large. Split the change into
several that land one after another.

| `figure` | `limit` | What is counted |
|----------|---------|-----------------|
| `request_bytes` | 8388608 | the bytes of this request, and 6791 for the signature that will come with it |
| `signed_bytes` | 8388608 | reckoned: the bytes of what will be signed |
| `answer_bytes` | 8454144 | reckoned: the bytes of this answer, the most that a client reads |
| `reads` | 708608 | one for each piece placed and for each span of a link's end, and two for each stretch. Of a new file's name that is longer than 4096 bytes, one more for each 64 bytes past that, where each run of it that is stored apart counts 64 more |
| `pieces` | 65536 | the entries of all `ispans` together |
| `record_positions` | 1048576 | the different positions of the draft that the record takes |
| `journal_bytes` | 67108864 | reckoned: the bytes that the commit adds to the journal |
| `row_bytes` | 2097152 | reckoned: the bytes of the landing's row in the change feed |
| `stretches` | 4096 | the stretches of one file. It carries `part` |
| `end_spans` | 4096 | what one end of one link names. It carries `part`, and is reckoned where the end is the record's words |

The first eight hold for the landing whole, its new files with the rest.
There is no limit on the number of files, new ones among them, or of links
but what these make. A request past 8 MiB is
refused before any of it is read, `413 payload_too_large`.

```json
{"code":"landing_over_budget","disposition":"permanent","op":"land_preview","over":[{"figure":"pieces","limit":65536,"over":1,"reckoned":false,"value":65537}],"resp":"rejected"}
```

A board that does not know the question answers `malformed`, `detail`
`unknown op 'land_preview'`. Take that for no word on the landing. One that
does not know `allow_older_seal` answers `malformed`, `detail` `unknown field
'allow_older_seal'`, to the question and to the write. It lands nothing but
the newest version.

**`land`** — THE LANDING WRITTEN, whole or not at all. → `ack_addr`.

The frame is the one that you asked about, `allow_older_seal` with it where you
sent that, with `op` `land` and two members more:

- `attest`: the owner's signature (below), as `{"alg": …, "sig": …}`;
- `id`, optional: your idempotency key (§Correlation and idempotency).

```json
{"addr":"1.0.1.0.64.0.2.4","at":52,"resp":"ack_addr"}
```

`addr` is the project's new state. `at` is the one position at which all of
the landing stands: every version, every link and the record. Nothing is
left to be written behind it. The answer is given once the board's disk
holds the landing. Whoever reads meanwhile meets the state before it or the
one after it, and never a part of it.

The addresses are the ones that `land_preview` gave, where you made nothing
in between. If you did, only the numbers of what the landing makes differ.
What it was made over is held to all the same.

**What `land` refuses, and in what order.** It refuses what `land_preview`
refuses, with the same code, `detail`, figures and `part`. `op` is `land`.
The two differ in this alone:

- A repeat under a used `id` gets the first answer again, ahead of step 3.
- At step 6 it takes one of the places that all writes share: else
  `503 write_busy`. Nothing was written. Send it again shortly.
- Step 9 is asked at the moment of the write. What came in after your
  question, or while the landing waited for its turn, is seen.
- Between steps 9 and 10 it asks for the signature: `credential_refused`,
  with `attestation_invalid:board_unavailable`, `attestation_required` or
  `attestation_invalid:malformed` (§Credential refusals).
- Behind step 13 it checks the signature:
  `attestation_invalid:not_enrolled_at_position`, or
  `attestation_invalid:signature`. Any key that your account has enrolled at
  that moment will do, and no retired one.
- The board can fail as at any write: `durability` or `poisoned` (below).

A refused landing leaves nothing, in the staging draft either. The next
write gets the addresses that it would have got.

**What to do at a refusal.**

- `landing_moved`: read what moved, and plan the landing again. Of two
  landings over one state one goes in, and the other is told so. Ahead of a
  second try, look whether the new state is your own (below).
- `landing_refused`, `landing_over_budget`, and a part's own refusal: the
  request is at fault. Mend it, ask again, and sign again.
- `attestation_required`: sign, and send it again.
  `attestation_invalid:board_unavailable`: send it again as it is.
- `attestation_invalid:signature`: you signed other bytes than the board
  composed, for another board, or with a key that is not enrolled. Compose
  the body again (below).
- `durability`: the journal could not be written, and nothing of the landing
  is there. The same request goes in once there is room.
- `poisoned`: see WHERE THE BOARD HAS HALTED.

**After a lost answer.** The landing stands whole, or left nothing.

- In the same session, send it again under the same `id`. If it went in, you
  get the first answer. If not, it is judged afresh.
- In any other case, after a restart or in another session, send it again as
  it is, or read the project's newest state. It never goes in twice: where
  the first one stands, the second is refused `landing_moved`, and
  `moved.state` is the state that the first one made, or a later one where
  something has landed since. The `from` of that state leads to the record
  of whichever landing made it, and that record to what it landed. Each
  state's `replaces` leads to the one before it, so walk back until you meet
  your own landing or the state that you planned over.
- A repeat may meet the first one still on its way. One of them goes in.

**WHERE THE BOARD HAS HALTED,** it answers `poisoned`, and that answer may
be to the very landing at which it halted. That landing may stand after the
next start, or not. No read before then settles it, since the board goes on
serving the state before it. Wait until the board has been started again,
then read the project's newest state. Where the landing is not in, send it
again as it is. Until then send nothing in its place, and tell nobody that it
was refused.

**What is signed.** The signature is made over the entry frame (§Credential
refusals, the entry frame's rows): `doc` is the project's document, `op` is
`land`, and `body` spells all that the landing makes public. No address that
it gives out is in the body, since nobody holds one before the commit.
Whatever it makes is named by its PLACE among what is made, counted from 1:

- a document made, by its number among them, in the order of the request:
  the record's document, each new file's, and the document of links;
- a document's first version, a new file's or the record's, by that
  document's number;
- a file's next version, by the file's address;
- a link, by its home and its number among the links that the landing makes
  there;
- the record's own words, by the record's number and their positions in it.

`be32` and `be64` are a number in four and in eight bytes, the highest
first. Addresses are put in order number by number, so `1.0.1.0.65` stands
ahead of `1.0.1.0.100`. In the frame, `board`'s `chain` is its 32 bytes, and
the tag `skep-entry-v1` stands first with no length ahead of it.

The body is three lists, each `be64(n)` and then its entries:

1. THE DOCUMENTS, in the order of the request. Each is `0x01`, then
   `be32(len) ‖ the account's address`, then its first version as one
   length-delimited `publish` body (§Arrangement), its base group empty,
   `be32(0)`, and no stretch row. So a new file with no words has a version
   that places none. For the document of links, made empty, the whole version
   is empty, `be32(0)`.
2. THE FILES that get a next version, in the order of their addresses. Each is `0x02`, then
   `be32(len) ‖ the file's address`, then its next version as one
   length-delimited `publish` body, with its base group and its stretch row.
3. THE LINKS. Each is `0x03`, its HOME, its type slot, its `from` slot, its
   `to` slot, then the optional-address row of what it replaces. That row is
   empty but for the new state's. They stand home by home: first the homes
   that stood before, in the order of their addresses, then the new
   document of links. Within one home they keep the request's order.

A `publish` body in here is the one that a publication of the same words
has, with no deposit rows:

- By their VALUES: in the record, the words taken from the staging draft; in
  a file, the words first written in that same file, which its change puts
  in again. Values at positions that follow one another are one segment.
- By where they are quoted from: every other word, each word of a new file
  and a word of the staging draft in a FILE among them. Two runs in a row whose addresses follow one
  another are one segment, within one stretch.

A HOME is `0x01 ‖ be32(len) ‖ address`, or `0x02 ‖ be64(number)` for a
document made. A SLOT is `0x05 ‖ be64(n)`, then its elements:

| Element | Spelled |
|---------|---------|
| something that stood before | `0x00`, then the stored span: `be32(len) ‖ start ‖ be32(len) ‖ width` |
| a document made | `0x01 ‖ be64(number)` |
| a made document's first version | `0x02 ‖ be64(number)` |
| a file's next version | `0x03 ‖ be32(len) ‖ the file's address` |
| a link made | `0x04 ‖ its home ‖ be64(number)` |
| the record's own words | `0x05 ‖ be64(document) ‖ be64(ordinal) ‖ be64(width)` |

- A slot's elements stand in the order of the request, and what is named
  twice stands twice. The spans of `addrs` and `spans` are spelled as they
  are given and never joined. A span of `n` words from `start` has a width
  of zeros and then `n`, as many numbers as `start` has.
- `{"part": n}` names the version of a record and the first version of a new
  file, `0x02`, and a file's next version, `0x03`. Of the document of links it
  names the document, `0x01`, and so does `{"document": n}` of a new file.
- `words` that the record took from the staging draft are the record's own.
  Name each by its position in the record; where the record places the same
  word twice, by the lower one. Then join those of the slot that stand
  behind one another and whose positions follow one another, however you cut
  them.
- `words` that the record quotes from another document are named by where
  they stand there: within each entry of the slot's `spans`, one stored span
  for each run of addresses. Two entries are never joined. `land_preview`
  gives the same spans at the link's end.
- THE `replaces` LINK that the board writes behind the new state is not in
  the list and is not counted. What it names stands in the new state's row.
- A record staged in a PUBLIC document, or in the project itself, leaves one
  link there, typed `1.1.0.1.0.1.0.3.102.1`, for each piece of its words.
  `land_preview` gives them among `links`, with the record's `part`. Whoever
  reads the project reads them, so they are signed. They are counted. They are
  made with the record, in the order that `land_preview` gives: so they stand
  behind the links into that document that the request gives ahead of the
  record, and ahead of those that it gives behind it. The end that leads into the record is spelled as
  the record's own words, and the other as the span that it is. Stage the
  record in a private draft of its own and there are none.

The request above, sent as `land` with the staged words `landed`, has this
`body`:

```text
00000000000000020100000005312e302e31000000330000000000000006020000000000
000006000000016c0000000161000000016e000000016400000001650000000164000000
000100000005312e302e31000000000000000000000001020000000a312e302e312e302e
36350000007700000000000000020100000010312e302e312e302e36382e302e312e3100
00000000000002000000210100000000000000010000000c312e302e312e302e36352e33
000000000000000c00000009737472657463686573000000000000000100000000000000
0400000000000000020000000000000002000000000000000403010000000a312e302e31
2e302e36340500000000000000010000000014312e312e302e312e302e312e302e332e33
312e3200000013302e302e302e302e302e302e302e302e302e3105000000000000000005
0000000000000001030000000a312e302e312e302e36350000000003010000000a312e30
2e312e302e36340500000000000000010000000014312e312e302e312e302e312e302e33
2e33312e3100000013302e302e302e302e302e302e302e302e302e310500000000000000
010500000000000000010000000000000001000000000000000605000000000000000104
010000000a312e302e312e302e363400000000000000010000001d010000000000000001
00000010312e302e312e302e36342e302e322e3203020000000000000002050000000000
0000010000000012312e312e302e312e302e312e302e332e373100000011302e302e302e
302e302e302e302e302e31050000000000000001000000000a312e302e312e302e363400
000009302e302e302e302e31050000000000000001010000000000000002000000000302
00000000000000020500000000000000010000000014312e312e302e312e302e312e302e
332e36372e3100000013302e302e302e302e302e302e302e302e302e3105000000000000
000105000000000000000100000000000000010000000000000001050000000000000001
000000000c312e302e312e302e36382e310000000b302e302e302e302e302e3100000000
```

A landing that brings in one file and takes one out. The new file stands
ahead of the record, so it is document 1 and the record document 2. Its two
words and the path, five bytes, are quoted from what was sealed. The project
had two files: `1.0.1.0.65`, which the new piece leaves out, and
`1.0.1.0.66`, which it names again with its name. The document of links
stands already, `1.0.1.0.67`:

```json
{"op":"land_preview","parts":[{"ispans":[{"i_start":"1.0.1.0.68.0.1.1","origin":"1.0.1.0.68","width":"2"}],"make":"file"},{"draft":"1.0.1.0.69","ispans":[{"i_start":"1.0.1.0.69.0.1.1","origin":"1.0.1.0.69","width":"6"}],"make":"record"},{"from":{"spans":[{"start":"1.0.1.0.68.0.1.3","width":"5"}]},"home":"1.0.1.0.64","make":"link","to":{"addrs":[{"document":0}]},"ty":{"addrs":["1.1.0.1.0.1.0.3.27.1"]}},{"from":{"addrs":[]},"home":"1.0.1.0.64","make":"link","to":{"addrs":[{"part":0},{"part":2},"1.0.1.0.66.1","1.0.1.0.64.0.2.1"]},"ty":{"addrs":["1.1.0.1.0.1.0.3.31.2"]}},{"from":{"words":{"part":1,"spans":[{"ordinal":"1","width":"6"}]}},"home":"1.0.1.0.64","make":"link","replaces":"1.0.1.0.64.0.2.5","to":{"addrs":[{"part":3}]},"ty":{"addrs":["1.1.0.1.0.1.0.3.31.1"]}},{"from":{"words":{"part":1,"spans":[{"ordinal":"1","width":"1"}]}},"home":"1.0.1.0.67","make":"link","to":{"addrs":["1.0.1.0.68.1"]},"ty":{"addrs":["1.1.0.1.0.1.0.3.67.1"]}}],"tree":"1.0.1.0.64"}
```

With the staged words `landed` its `body` is:

```text
00000000000000020100000005312e302e31000000290000000000000002010000001031
2e302e312e302e36382e302e312e310000000000000002000000000100000005312e302e
31000000330000000000000006020000000000000006000000016c000000016100000001
6e0000000164000000016500000001640000000000000000000000000000000000000004
03010000000a312e302e312e302e36340500000000000000010000000014312e312e302e
312e302e312e302e332e32372e3100000013302e302e302e302e302e302e302e302e302e
310500000000000000010000000010312e302e312e302e36382e302e312e330000000f30
2e302e302e302e302e302e302e3505000000000000000101000000000000000100000000
03010000000a312e302e312e302e36340500000000000000010000000014312e312e302e
312e302e312e302e332e33312e3200000013302e302e302e302e302e302e302e302e302e
3105000000000000000005000000000000000402000000000000000104010000000a312e
302e312e302e36340000000000000001000000000c312e302e312e302e36362e31000000
0b302e302e302e302e302e310000000010312e302e312e302e36342e302e322e31000000
0f302e302e302e302e302e302e302e310000000003010000000a312e302e312e302e3634
0500000000000000010000000014312e312e302e312e302e312e302e332e33312e310000
0013302e302e302e302e302e302e302e302e302e31050000000000000001050000000000
0000020000000000000001000000000000000605000000000000000104010000000a312e
302e312e302e363400000000000000020000001d01000000000000000100000010312e30
2e312e302e36342e302e322e3503010000000a312e302e312e302e363705000000000000
00010000000014312e312e302e312e302e312e302e332e36372e3100000013302e302e30
2e302e302e302e302e302e302e3105000000000000000105000000000000000200000000
000000010000000000000001050000000000000001000000000c312e302e312e302e3638
2e310000000b302e302e302e302e302e3100000000
```

A file that is taken out is nowhere in the body. What is signed is the piece
without it.

**What is not signed:** the staging draft and where the words stood in it,
how you mixed the files and the links of different homes in `parts`,
`allow_older_seal`, and `id`.

**How a landing is checked later.** Whoever may read the project can put the
same bytes together from what stands. No account is needed for a public one.

1. Take the landing's row (§The change feed): `op` is `land`, the project
   stands first in `docs`, and `attest` is the signature.
2. A version named there was made by the landing. `doc_metadata` gives its
   terms, `image` what each stretch placed, and `retrieve_i` the values: as
   for a publication (§Arrangement).
3. The documents made are those whose `doc_metadata` gives the row's `at`:
   the record's, each new file's, and the document of links. Their numbers go
   by the order of their addresses. The document of a version that the row
   names is one of them too, where it was made there. A new file's first
   version has no base and no stretches, and all its words are quoted from
   where `image` says.
4. Of each document in the row that you may read, and of each made there,
   take the links whose `read_link` gives the row's `at`. Leave out the
   staging draft: the one private document in the row that is not the
   project.
5. Exactly one is typed `1.1.0.1.0.1.0.3.12`. It stands directly behind the
   new state in the project, leads from it, and names what it replaces. At
   least one is typed `1.1.0.1.0.1.0.3.67.1`, to what was sealed.
6. Hold the addresses to each other. The record's new words stand at
   `…0.1.1` and on, each at the next address after the one before, a word
   placed again keeping its first. No address gives two different words, in
   one version or in two. A version numbered `n` was made over the one
   numbered `n - 1`, and the first over the file's own document. The first
   of a document that the landing made, a new file's too, has no base.
7. Turn each address that the landing made into its place, compose the body,
   and try the signature by each key that the project's account had enrolled
   at the row's `at`, and by no other.

Then the landing has one of three words, and so has each thing that it
wrote: SIGNED, UNSIGNED, or NOT DETERMINABLE HERE. The last says that you
could not tell, and nothing against its owner. Go by the first line of this
table that fits what you met:

| What you met | The word |
|--------------|----------|
| the row names no operation, with an `attest` or without one. Its record was lost, as a landing's or another write's can be | not determinable here |
| the row's `attest` is `null`, or the row has neither `attest` nor `key` | not determinable here |
| the row has no `attest`, and a `key` | unsigned |
| a version's terms, a position, or the record of a key is missing | not determinable here |
| no link of step 5's first type is served | not determinable here |
| no link to what was sealed is served | not determinable here |
| step 6 meets anything else than it says | not determinable here |
| the signature fits | signed, whatever hole there is in the numbers of a document's links: no link of the landing is missing |
| the signature does not fit, or nothing can be composed, and something shows that a part is kept back (below) | not determinable here |
| a second link of step 5's first type; or one that stands elsewhere than directly behind the new state; or a link that names by its address what the landing made, where it has a place | unsigned |
| the signature does not fit, and nothing shows why | unsigned. Say with it that one of the landing's links may have been kept back |

What shows that a part is kept back: a number is missing among one
document's links, in front of the landing's first, between two or behind its
last; a link of the landing names a link, a version or a document that is
not served; it names one that stands at the row's `at` and is not in the
row; or the row names a document in which nothing of the landing stands, or a
version that was made at another position.

**A link, a version or a document that stands at the row's `at` and that you
did not put into the body is covered by nothing.** So is one in a document
that the row does not name. Asked about, it is NOT DETERMINABLE HERE. It
takes nothing from the landing, whose signature does not speak of it. Where
you did put it in, since the row names its document, the signature does not
fit.

Before you say SIGNED, look for a link typed `1.1.0.1.0.1.0.3.58.2` in the
account's first document, by which an owner disavows what was signed with
their key. Where there is one and you cannot read it, the word is NOT
DETERMINABLE HERE.

SIGNED says that the owner signed this content for this project. It does not
say at which address, so another landing of the same owner can be served in
its place. Which one was meant, the record of the next landing says.

**What this board does not take yet:** a next version of a standing file that
is sent whole, and not as its change.

## Reading history

A write's acknowledgment carries its position as `at`. A read's answer
carries its position as `as_of`. A refusal carries neither. Position `0`
is the empty genesis state.

**`POST /op-at`** — body `{"at": <position>, "frame": {…}}`, where `frame`
is an ordinary `/op` frame (§Operations, same codec). The session token is
honored exactly as on `/op`. Without one, the read runs as the guest. The
answer is the ordinary response document for that operation, its `as_of`
reporting `at`:

<!-- wire: op_at retrieve_v -->
```json
{"at":9,"frame":{"op":"retrieve_v","specs":[{"doc":"1.0.1.0.1","span":{"start":"1.1","width":"0.5"}}]}}
```

Rules:

* **Read operations only.** `land_preview` is no question of a past
  position and is refused `head_only` (§Landings). A write frame is
  refused:

  <!-- wire: error write_at_history -->
  ```json
  {"error":"write_at_history"}
  ```

  Undecided: today a write frame is refused at the transport, before
  anything runs. This may change.
  <!-- design: asked PUB door B3 -->

* `at` must be a committed position: a value some response's `at` or
  `as_of` carried, or `0`. A number beyond the committed head:

  <!-- wire: error beyond_head -->
  ```json
  {"error":"beyond_head","head":12}
  ```

  A number that falls *between* positions, inside a multi-record commit:

  <!-- wire: error not_a_position -->
  ```json
  {"error":"not_a_position","nearest":7}
  ```

  `nearest` is the greatest position at or below the number you sent.

  Undecided: today a `doc_metadata` list the head withholds whole is
  answered at any number, as the list's rule below says. This may change.
  <!-- design: asked PUB door B3 -->

* **Rejections are history too.** A read is rejected as it would have been
  at that position. A document asked about before its creation answers
  that position's own `doc_not_registered`. A `reorder` there cannot
  resolve by waiting; reissue at a later position instead.

* **A draft's earlier terms read here.** At a position, a draft's `image`
  and `doc_metadata` answer the terms it held then. These are its
  arrangement, `base`, `base_copied` and `merge`.

* **The sets are the head's.** Publication and grants (§The read
  predicate) are judged at the current head, never at the position. The
  reader's class is the presented session's. A document you may not read
  at the head answers `withheld` before anything is rebuilt. That answer
  comes ahead of `history_busy`, `history_reclaimed` and
  `doc_not_registered`, and takes no reconstruction slot.

* **A `doc_metadata` list is judged one entry a document, the head's check
  first.** Each document the head refuses you answers `withheld` in its
  entry's place. A list every document of which is so answered is answered
  at once, `as_of` the `at` you asked, and takes no reconstruction slot.
  Otherwise the position is rebuilt once for the whole list. Each document
  is answered as a read of it alone at that position answers. Where the
  rebuild is refused for its load, `history_busy` or `history_reclaimed`,
  the list is still answered `200`, `as_of` the `at` you asked:

  - each `withheld` entry stands;
  - each document the position was needed for answers that refusal in its
    place: its name under `code`, the refusal's members beside it, and no
    `disposition`.

  Such an entry is never the `{"error": …}` body, and has no status of its
  own. Retry those entries as the refusal says:

  <!-- wire: response doc_metadata_busy -->
  ```json
  {"as_of":9,"docs":[{"code":"withheld","disposition":"reorder","site":{"addr":"1.0.1.0.64"}},{"code":"history_busy","detail":"all reconstruction permits are in use; retry shortly"}],"resp":"doc_metadata"}
  ```

  <!-- wire: response doc_metadata_reclaimed -->
  ```json
  {"as_of":9,"docs":[{"code":"withheld","disposition":"reorder","site":{"addr":"1.0.1.0.64"}},{"code":"history_reclaimed","floor":2048}],"resp":"doc_metadata"}
  ```

  `floor` rides where the refusal names one. Every other refusal of the
  rebuild refuses the whole request, as it refuses any other read:
  `beyond_head`, `not_a_position`, `no_journal`, `history_io` and
  `history_corrupt`.

  Undecided: today a list the head withholds whole, an empty one among
  them, is answered at once at any number, stamped with it. Every other
  read is told such a number is no position. This may change.
  <!-- design: asked PUB door B3 -->

* Envelope faults are `400 {"error": "malformed_op_at", "detail": …}`:

  - a body that is not a JSON object;
  - a missing or non-integer `at`;
  - a missing `frame`, or a `frame` that is not a JSON object;
  - an unknown field.

  A `frame` object the codec cannot parse is answered exactly as `/op`
  answers it: `200` with the `unparseable` rejection. An `id` inside the
  frame is accepted and ignored (§Correlation and idempotency).

**A paged read is one reconstruction.** A read at a position that answers
a short page keeps its state and slot for the continuation. The short
pages are `image_page`, `project_page`, `discoverable_from_page` (§Link
discovery reads) and `compare_page` (§Content & provenance reads). A
continuation sends that page's `next` back as `cur`. Of the same read, at
the same `at` and under the same reader, it is answered from the kept
state. It rebuilds nothing and asks no slot, so it is never refused
`history_busy`. An image of a document in R ispans read whole at a
position is therefore ONE reconstruction and ⌈R ÷ 4096⌉ frames. Each
page's `as_of` is `at`; a continuation that joins no kept read is rebuilt
and answers the same page.

The kept state is let go:

- at the read's last page, whose `resp` is the read's whole answer
  (`ispans`, `span_set`, `bool` or `compare`);
- at a rejection the read itself answers;
- when its reader sends that read's first page again.

Undecided: today a kept read with no page asked of it
for **`KEPT_READ_IDLE` = 10 s** is let go by the next historical request.
That request lets it go before it asks for a slot. This may change.
<!-- design: asked OPS workers-and-pools B5 -->

A read whose pages are all asked at one position meets no `page_moved`. A
continuation sent at another position can meet it, where the draft moved
in between. Each page is judged by the head's sets as they then stand.

**Cost and retention.** At most **`MAX_CONCURRENT_RECONSTRUCTIONS` = 2**
reconstructions run at once. A call that finds every slot taken is refused
at once with `503 {"error": "history_busy"}`. It is a retry-class refusal,
never a queue. Live reads on `/op` and plain `GET /dump` never take a
reconstruction slot. A historical class scan (`/op-at` over a `ty`-only
four-set) takes a reconstruction slot alone, and no class-scan slot (§Link
discovery reads).

How far back a position answers is the operator's setting:
`--retain-checkpoints`, `--checkpoint-every` and `--reclaim-journal`
(RUNBOOK §3). A board run under `--reclaim-journal never` keeps its
journal whole and answers every position. Asking for one the journal has
reclaimed:

<!-- wire: error history_reclaimed -->
```json
{"error":"history_reclaimed","floor":2048}
```

`floor` (when known) is the oldest position still answerable.

**`GET /dump?at=<position>`** (only in `observe` builds) — the world dump
(§The other endpoints) of the state at that position, at the presented
token's class. The state is the position's; the sets that filter it are
the head's. Its position refusals are `/op-at`'s, `503 history_busy`
included. A malformed query is
`400 {"error": "malformed_at", "detail": …}`.

**`GET /chain?at=<position>`** — the commit chain's value as of that
position: `200 {"at": N, "chain": "<64 lowercase hex>"}`. It is the value
`/health` serves as `chain_head` (§The other endpoints), at any committed
position. It is token-blind and class-invariant, like `/health`. At the
current head it equals `chain_head` beside `log_position`. At `0` it is
the genesis seed. Its position refusals are `/op-at`'s: `beyond_head`,
`not_a_position`, `history_reclaimed`, `503 history_busy`, `history_io`
and `history_corrupt`. A malformed or absent query is
`400 {"error": "malformed_at", "detail": …}`.

## The commit stream

**`GET /events`** answers `200 Content-Type: text/event-stream` and never
ends on its own. No session is needed. The route is token-accepting
(§Sessions): a dead or unknown token meets `Skepd-Session: closed` on the
stream's own head, written once, at open.

On connect the daemon sends one event at once. It then sends an event
whenever a new position is announced.

Undecided: today the first event carries the last position announced, not
the kernel's newest. A position is announced only once its change-feed row
is written. This may change.
<!-- design: asked PUB feed B11 -->

Every event has this framing (`data` is compact JSON, the position alone):

<!-- wire: sse commit_event -->
```
event: commit
data: {"log_position":505}
```

A worked exchange on a board at 504, where a write elsewhere then commits
at 505:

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
data: {"log_position":504}

:ka

event: commit
data: {"log_position":505}
```

Rules:

* Several commits may arrive as one event. The positions strictly
  increase, and the last one converges on the head.
* An event carries the position alone: no op kind, no document address and
  no filter.
* **Keepalive.** After 15 seconds of silence the daemon writes the comment
  line `:ka` (followed by a blank line).
* After a reconnect, the first event may follow commits you never saw.
* The stream ends with a clean close when the daemon shuts down.

## The change feed

**`GET /changes?since=N`** answers the committed **write** positions in
`(N, head]`, oldest first.

Each entry:

* `at` — the committed position (the same coordinate `/op-at` accepts).
* `op` — the snake_case op kind of the write, or `null` (below).
* `docs` — the documents the commit wrote, cut to those you may read
  (below), or `null` on a bare row:
  - `insert`/`delete`/`copy`/`reinstate`/`rearrange`/`edit`/`set_arrangement`
    name the target document;
  - a link write names its **home**; `edit_link` names both homes, the
    successor's first;
  - `nullify` names its home and the target link's home, each document
    once;
  - `create_new_document`/`fork`/`version`/`stage`/`create_well_known_document`
    name the **minted** document;
  - an account's first `create_new_document` or `fork` names the home
    first, then the mailbox its commit created: `[home, mailbox]`;
  - a declared deposit into a published chain names the address its
    `insert` was written to;
  - `delegate` and `register_node` touch no document and carry `[]`.

  A `publish` names, in this order:
  - the minted member, such as `1.0.1.0.1.2`;
  - the edition it was minted under, at the mint form;
  - the rendering draft, always;
  - each other `also` draft the commit wrote, in the request's order;
  - every other home the commit's deposits touched, in address order, each
    once.

  A `land` (§Landings) names, in this order:
  - the project, whose new state the landing is;
  - each version that it made, by the version's own address, in address
    order, the record's and each new file's first among them;
  - every other document that it wrote, in address order: the documents
    that it made, the homes of its links, and the staging draft.

  So a file's newest version is found in a `publish` row by its first
  document, and in a `land` row by the versions behind the project.

  Outside the mint form a `publish` row reads `[member, D, A, …]`, with `D`
  the rendering draft and `A` an `also` draft.
* `key` — the write's testimony, present only on an unsigned entry's row.
  It takes one of four values:
  - the 64-hex fingerprint of the enrolled key whose signed session
    committed it;
  - `"bare"` for a bare-session write;
  - `"system"` for a write the board's own daemon makes with no session,
    as the system account's principal;
  - `null` only for lost metadata, on a bare row.

  A row whose entry carries a signature has no `key`. The signature sits
  in its marker slot, or in its record's own `sig` (§The claim ceremony
  and credentials). A credential record deposit's atom row, the `insert`,
  keeps its `key`.
* `time` — the daemon's clock at the commit in unix milliseconds, never
  below an earlier row's `time`, or `null` on a bare row. The `time` of
  `read_link` and of `doc_metadata` answers this value, with
  `time_from: "feed"`, where the row stands.
* `attest` — the entry's signature as its commit marker holds it:
  `{"alg": <token>, "sig": <hex>}`. Its `alg` is the algorithm's token, or
  `<unknown tag N>` for a tag this daemon has no token for. Its `sig` is
  the blob in lowercase hex.
  Undecided: today a tag with no token is served as `<unknown tag N>`.
  This may change.
  <!-- design: asked SIGNED-OPS feed B1 -->
  - It is present where the entry's marker slot is filled, on a bare row
    too where the store holds the slot.
  - It is `null` only where the daemon recorded the slot filled and its
    store cannot answer: lost, never unsigned.
  - It is absent on every other row: an unsigned entry, a credential
    record deposit's two rows, the ceremony's rows and the daemon's own
    `system` rows.
  - It is absent, too, on a row whose `docs` your class REDUCES, the third
    absence. A `publish` row reduced from `[member, D]` to `[member]` keeps
    it. So does a first-mint row reduced from `[home, mailbox]` to `[home]`,
    and a `land` row that still names its project first.
* `new_prefix`, `new_id` — on a `delegate` row: the minted account
  address, the `ack_addr` the op answered, and the principal id it seated.
  The id is a JSON number, at most 2^53 − 1. Absent on every other op's
  row.
* `link` — on a `make_link` row: the link the op minted, the `ack_addr` it
  answered. For a replacing grant (§Links (writes), `replaces`) it is the
  RECORD's address; its `replaces` link sits at the next address in the
  same home. Absent on every other op's row, `emit`'s, `assert_sup`'s and
  `edit_link`'s among them.
* `placed`, `base_extent`, `base` — on a `publish` row: the shot's three
  client terms as `doc_metadata` serves them for the minted member
  (§Operations), `base` there named `shot_base`.
  - `placed` is the count of positions the client placed, a decimal
    string.
  - `base_extent` is the extent of the base the staged copy took, a
    decimal string.
  - `base` is the member or memberless document the shot was made against,
    an address.
  - `base_extent` and `base` are `null` in the birth shape, a shot that
    carried no `base`. The `base` is `null` too on a row written before
    the board recorded it.

  The row carries neither `stretches` nor `chain_depth`: 4,096 entries
  would pass the 8 KiB an ordinary row stays under. Read both off the
  minted member's `doc_metadata`, where `stretches` is `null` for a shot
  that named none. A `land` row carries none of the three: ask each version
  that it names. Absent on every other op's row, but `base` on an
  `edit`'s and a `set_arrangement`'s.
* `base`, `merge` — on an `edit` row and a `set_arrangement` row
  (§Arrangement). A call of several changes is ONE row, at its one commit.
  - `base` is the base the write recorded, an address, or `null` where it
    recorded none.
  - `merge` is the request's `{"sides": [addresses], "head": <address>}`,
    present on every landing. `"at": <position>` stands beside them where
    the write put a marker back (§Arrangement, `merge.at`). It is `null`
    where the request named no `merge`.

  Both are present on every `edit` row and every `set_arrangement` row.
  Both are `null` on a text edit's row and on a bare row. A merge is
  landed, taken back and restored under `set_arrangement`, never under
  `edit`. Absent on every other op's row, but `base` on a `publish`'s.

Undecided: today the feed asks a client to ignore an entry member, or a
page member, it does not know. Each commit has one row, and a call that
committed nothing has none: reads, rejected operations and idempotent
retries add no row. This may change.
<!-- design: asked PUB feed B12 -->

**The feed is class-gated.** The route accepts `Skepd-Session` like every
read; an absent or dead token is the GUEST. Each row is judged over its
`docs` by the read predicate (§The read predicate), at the presented
token's class, off one head snapshot per page:

* a row none of whose `docs` you may read is MASKED: left out of the page,
  never served with nulled fields;
* otherwise its `docs` is REDUCED to the documents you may read, in the
  row's own order;
* a row with `docs: []` (`delegate`, `register_node`) is never masked;
* `limit`, `last` and `more` count the rows you are shown, so a page is
  never short of `limit` before the head;
* a bare row is masked by the documents the journal shows its commit
  touched;
* a draft-homed `nullify` of a public link in `T` is a `[D, T]` entry, and
  a reader of `T` alone sees `{"op":"nullify","docs":["T"]}`;
* an `edit_link` with `d_s` a public `P` and `d_a` a draft reduces to
  `[P]` under `op: "edit_link"`.

**Paging.** `limit` defaults to **`DEFAULT_CHANGES_LIMIT` = 256** and is
at most **`MAX_CHANGES_LIMIT` = 4096**. An out-of-range value is refused,
never clamped. A page whose entries would marshal past the page byte
budget, **`MAX_CHANGES_PAGE_BYTES`** (2 MiB), is REFUSED whole:
`400 {"error": "malformed_changes", "budget": 2097152, "fits": N, "detail": …}`.
Its `fits` is the largest `limit` whose page from the same `since` fits
the budget. Re-ask with `limit=N`, and the page is served whole. The
budget is 256 rows of 8 KiB, the bound a row of ordinary addresses stays
under, but a landing's. That one names every version it made: past some 60
files it is longer than 8 KiB, and with 1,667 files near 30 KiB. So page a
project with large landings by `fits`. No one row is longer than a page may
be: such a landing is refused (§Landings, `row_bytes`). An attested row under tag 1 is under 7.2 KiB, so a reader of a
signed feed pages at or below ~300 rows. The response carries
`last`, the final entry's position or your `since` echoed when the page
is empty, and `more`. Pass `last` as the next request's `since` to page.
`since` is a fence, not necessarily a position:
`since ≥ head` answers the empty page.

**Narrowings.** `under=<address-or-prefix>`, a dotted-decimal tumbler,
keeps the entries whose reduced `docs` name a document at or under it. For
a draft you cannot read the page is empty, `last` your fence. A bare entry
for an arrangement write or a mint into a published document names no
published document, an account's first mint aside. It is therefore absent
from that document's `under=` pages. The plain feed stays complete.

Undecided: today a bare `publish` entry whose shot wrote nothing in its
rendering draft is absent from that draft's `under=` and `drafts=true`
pages. This may change.
<!-- design: asked PUB feed B13 -->

`drafts=true` keeps the entries whose reduced `docs` name a DRAFT you may
read. It is empty for a guest. An account's first-mint row names its
mailbox, a draft, so the account holder's `drafts=true` page carries it.
The two narrowings compose.

The examples below are live daemon bytes; only the `time` values are
illustrative. A fresh board stands at 481 before any client writes, and at
504 once claimed:

- the link-type registry's seed (§Registry) inserts into the system
  account's staging draft at 3, masked at every class but the system's;
- it publishes into `1.1.0.1.0.1` at 10, the row naming the member alone
  to every class but the system's;
- one `defines` link per type follows, three records apart, to 481, each
  a public entry with `key: "system"`;
- the claim ceremony's five commits (§A first board) stand at 483, 485,
  488, 491 and 494;
- the first head `H.1` (below) inserts into the staging draft at 497 and
  publishes into `H` at 504, with `key: "system"`.

The flow then runs from 504 in bare sessions on a CLAIMED-PERMISSIVE
board, so every `key` reads `"bare"` and no row carries `attest`:

- `delegate` at 506, its row carrying the minted pair;
- the home mint at 508, its row naming the home and then the mailbox;
- a second, private document at 509;
- a two-byte `insert` at 512;
- `make_link` at 515, its row carrying the minted link's address.

The feed past 504, `GET /changes?since=504`, read AS PRINCIPAL 1, the
owner of the private documents:

<!-- wire: changes feed -->
```json
{"changes":[{"at":506,"docs":[],"key":"bare","new_id":1,"new_prefix":"1.0.2","op":"delegate","time":1786838400000},{"at":508,"docs":["1.0.2.0.1","1.0.2.0.2"],"key":"bare","op":"create_new_document","time":1786838400012},{"at":509,"docs":["1.0.2.0.64"],"key":"bare","op":"create_new_document","time":1786838400021},{"at":512,"docs":["1.0.2.0.64"],"key":"bare","op":"insert","time":1786838400033},{"at":515,"docs":["1.0.2.0.64"],"key":"bare","link":"1.0.2.0.64.0.2.1","op":"make_link","time":1786838400047}],"last":515,"more":false}
```

The first page of the same feed, `GET /changes?since=504&limit=2`:

<!-- wire: changes feed_page -->
```json
{"changes":[{"at":506,"docs":[],"key":"bare","new_id":1,"new_prefix":"1.0.2","op":"delegate","time":1786838400000},{"at":508,"docs":["1.0.2.0.1","1.0.2.0.2"],"key":"bare","op":"create_new_document","time":1786838400012}],"last":508,"more":true}
```

The same feed read as the GUEST, with no token. The home mint's row is
served reduced to the home. The private document's mint, insert and link
are masked, so `last` is the last visible position and `more` is false:

<!-- wire: changes feed_guest -->
```json
{"changes":[{"at":506,"docs":[],"key":"bare","new_id":1,"new_prefix":"1.0.2","op":"delegate","time":1786838400000},{"at":508,"docs":["1.0.2.0.1"],"key":"bare","op":"create_new_document","time":1786838400012}],"last":508,"more":false}
```

A SIGNED entry's row, for contrast: a grant link deposited into the
claimant's published doc 1 from a signed session on a claimed board. It
carries the request's `attest` and no `key`. The row is illustrative: the
blob is 6,746 hex characters under `mldsa65-ed25519`, elided here, and the
position and time are a board's own:

```json
{"at":21,"attest":{"alg":"mldsa65-ed25519","sig":"<6746 hex>"},"docs":["1.0.1.0.1"],"link":"1.0.1.0.1.0.2.3","op":"make_link","time":1786838400052}
```

**Bare entries.** A position whose metadata the daemon never observed
still appears, rebuilt from the journal. Such a position comes from a data
dir written before this feature existed, or from a record lost to a crash.
Its `docs`, `key` and `time` are `null`. Its `attest` is served where the
store still holds the slot, and is otherwise absent. Its op and terms are
the journal's answer:

- a `delegate` carries `new_prefix` and `new_id` with `op: "delegate"`,
  where a walk from the board's own nodes reaches the account;
- a `publish` carries `placed`, `base_extent` and `base` with
  `op: "publish"`;
- a replacing `make_link` carries `link` with its `op`, and a `nullify`
  its `op` alone;
- every other link write carries `link`, its `op` `null`;
- a landing's row names no operation, to any reader: its `op` is `null`,
  and so is every term. Told as the publication of one version, its
  signature would be held to that version alone;
- a term the journal rules out is absent, and one it cannot decide is
  `null`.

An `attest` on a row whose `op` is `null` says that the write was signed. Of
what, this row cannot say. So its signature is NOT DETERMINABLE HERE, and a
row with no `attest` and no `op` is no more: neither is ever UNSIGNED. The
board still keeps the signature. A reader for whom the row's documents are
cut is served none of it.

A data dir holds three writes the engine made before any daemon ran. They
are a delegate at 2, an account's first mint at 4 and an insert at 7. This
daemon's open then seeds the link-type registry above them (§Registry).
The first page of three, `GET /changes?since=0&limit=3`, carries `more`
true for the seed's rows past it:

<!-- wire: changes bare -->
```json
{"changes":[{"at":2,"docs":null,"key":null,"new_id":1,"new_prefix":"1.0.1","op":"delegate","time":null},{"at":4,"base":null,"base_extent":null,"docs":null,"key":null,"link":null,"merge":null,"new_id":null,"new_prefix":null,"op":null,"placed":null,"time":null},{"at":7,"base":null,"base_extent":null,"docs":null,"key":null,"link":null,"merge":null,"new_id":null,"new_prefix":null,"op":null,"placed":null,"time":null}],"last":7,"more":true}
```

Undecided: today this example is compared with the daemon's answer as a
JSON value, as every marked example is. Its key order and spacing go
unchecked. This may change.
<!-- design: asked DAEMON grammar B1 -->

**Retention.** The feed is kept whole from genesis. `GET /changes?since=0`
reads every row from the board's first commit, however old. The journal's
reclamation bounds `/op-at` alone: below the journal's floor `/op-at`
answers `410 history_reclaimed` (§Reading history), while `/changes` still
serves those rows. On `/changes`,
`410 {"error": "history_reclaimed", "floor": F?}` answers a `since` below
the feed's fence. A fence stands only where the feed lost rows:

- a hole an earlier build's compaction left;
- a region a lost or torn `commits.log` left that the journal could not
  re-cover (Rebuilding, below).

`F` is the first position held above the fence, the same for every class.
A `since` at the fence is served, and so is every `since` on a board that
lost nothing. A row the feed's files hold at or below the fence is served
by no page.
<!-- design: asked DAEMON positions D5 -->

The daemon holds the newest positions' entries in memory
(`FEED_RESIDENT_WINDOW` = 2,048 positions) and reads the rest from its
files by position. A page's bytes never depend on which side of the window
its positions lie. A page below the window whose files cannot be read is
`500 {"error": "history_io", "detail": …}`.

Undecided: today that refusal's `detail` is the system's own account of
the failed read, served to any reader. This may change.
<!-- design: asked PUB feed B18 -->

A malformed query is `400 {"error": "malformed_changes", "detail": …}`:

- a missing `since`, or a non-integer;
- an out-of-range `limit`;
- an `under` that is not a dotted-decimal tumbler;
- a `drafts` that is neither `true` nor `false`;
- a repeated or unknown parameter;
- a `limit` whose page would pass the byte budget (Paging, above), that
  body carrying `budget` and `fits`.

**Rebuilding.** A lost or torn `commits.log`, or a lost or cut
`feed-index.log`, is rebuilt from the journal behind the listener. Reads
are served and writes admitted meanwhile. Until a position lands, a page
whose rows would reach it is
`503 {"error": "feed_rebuilding", "detail": …}`. It is retry-class, as
`history_busy` is. A page that starts below such a position and would
reach it is refused too.

Pages above and below the region are served meanwhile, and so are the
sorted positions on either side of an unsorted one. The stream on
`/events` is untouched, announcing every commit as ever. Each landed
position is a bare entry.

Undecided: today a page served below a position still to be rebuilt
answers `more: true`, whether or not a row you may see lies past it. This
may change.
<!-- design: asked PUB feed B1 -->

Where the walk's thread dies, the refusal keeps its token until a restart,
and its `detail` says the walk ended.

**The feed's files.** `commits.log` records whether an entry was signed,
and by which carrier, never the signature itself. A bare line of it
carries the journal's answer for its row under one `journal` member.

A checkpoint waits for the disk to hold these files, before it lets go of
the journal their lines could be made from again. A write waits for them
only where it makes a checkpoint itself. So a loss of power costs no row
and no signature. But a write made since the last checkpoint, or while the
feed was being rebuilt, may come back as a bare entry, though a page served
its `op`, `docs`, `key` and `time` before.

`/events` and `/health`'s `head_time` move on masked commits too.

## The other endpoints

**`GET /health`** → `200` with `ok`, `log_position`, `head_time`,
`chain_head`, `conditions`, the `auth` object and the `media` and `writes`
objects. It is token-blind and class-invariant: it carries neither cache
header, the one answer for every requester (§Cross-origin access).

`head_time` is the head row's `time` (§The change feed). It is `null`:

- on a fresh world;
- when the head position's row is bare;
- while the head lies in a stretch the feed is still rebuilding.

Undecided: today `head_time` is `null` while the head lies in that
stretch. This may change.
<!-- design: asked OPS monitoring B1 -->

`chain_head` is the commit chain's value at the COMMITTED HEAD: a string
of 64 lowercase hex characters (§Reading history, `/chain`). It is the
32-byte SHA-256 link the kernel's journal computes at every commit, the
chain OF THE `log_position` BESIDE IT. The two are read off one kernel
snapshot, so the pair names one committed state. A fresh world answers the
seed, sixty-four `0`s at `log_position` 0, never `null`.

The published head document carries such a pair: the chain at its own
position (below).
<!-- design: asked DAEMON positions D1 -->

Undecided: today `head_time` and `auth` are read apart from that pair, so
either may trail one in-flight commit; the next probe corrects it. Reading
`head_time` waits on the change feed's lock. This may change.
<!-- design: asked OPS monitoring B2 -->

A client ignores a member it does not know. A claimed board configured
with one origin answers, illustratively:

```json
{"auth":{"claimant":"1.0.1","local_trust":true,"origins":["http://127.0.0.1:8642","http://[::1]:8642","http://localhost:8642","https://board.example"],"signed_origins":["https://board.example"]},"chain_head":"a65b74b44f6e7c4338342b8a6a8760b6d73e753b57492fc43b3ab2599f7b75b7","conditions":[],"head_time":1786838400047,"log_position":24,"media":{"uploads":true},"ok":true,"writes":{"halted":false}}
```

`auth.claimant` is the claiming account's address, `null` while unclaimed.
`auth.local_trust` echoes the flag. TWO origin lists ride side by side,
each its own arm's set:

- `origins` is the BARE arm's: the configured origins and the three
  loopback defaults, in every mode;
- `signed_origins` is the SIGNED arm's: the configured origins alone once
  claimed, the bare set before.

There is no `mode` member: derive the mode from the
`(claimant, local_trust)` pair (§Identity). `media.uploads` echoes the
upload setting (§Media).

`writes` is an object with one boolean, `halted`. It is `false` on a
healthy board. It is `true` once the daemon refuses every write until a
restart, and every write then answers `poisoned` at the `halt` disposition
(§Rejection codes). Reads still serve, and `ok` stays `true`.

`conditions` is an array, EMPTY on a healthy board. Otherwise it holds one
object for each system producer whose last shot was refused: the published
head's writer, the time writer and the registry seed. Each object carries:

- `producer`: `head`, `time` or `registry`;
- `act`: the op of the refused commit, `insert`, `publish` or `make_link`;
- `code`: the refusal's code (§Rejection codes);
- `detail`: its detail, or `null` where none rides;
- `position`: the committed position the refused shot was to stand above;
- `attempts`: the attempts refused since the producer last landed.

An object clears when its producer next lands. The head writer lands at
its next head, the time writer at its next record, and the registry seed
at the next open. A refusal is not a halt: `writes.halted` is read beside
it. On a halted board, a producer that shoots after the halt shows here
refused `poisoned`. A refused head writer answers, illustratively,
`{"act":"insert","attempts":3,"code":"durability","detail":"the volume is full","position":42,"producer":"head"}`.

The hosted image (`README.md`, Running the hosted image) bakes
`SKEPD_LOCAL_TRUST=false` and `SKEPD_BIND=0.0.0.0`. The daemon creates
its data directory `0700` and every file `0600`. Its proxy routes to it
only while this endpoint answers `auth.claimant != null` and
`auth.local_trust == false`.

**`GET /kept?type=<address>`** → `200` with two members, `kept_in_public`
and `type`:

```json
{"kept_in_public":true,"type":"1.1.0.1.0.1.0.3.63.8.1"}
```

It says whether this board keeps a PUBLISHED link of that type for good.
Ask it before you write a link that must never be taken back, such as a
judgment (`1.1.0.1.0.1.0.3.63.8`) or a landing's link
(`1.1.0.1.0.1.0.3.67`). Name the type the link will have.

- `kept_in_public` is a boolean. `true`: the board refuses every `nullify`
  of a link that names this type ONCE and ALONE in its type slot and is
  homed in a PUBLISHED document, whoever sends it. It refuses every `publish` whose
  `retract` or `originals` names such a link. §Credential refusals, item 5,
  says with which code.
- `false`: the board makes no such promise for the type. A link of it can
  be taken back in some published home, or in every one. A type that is
  kept only under a further condition answers `false`: a supersession
  claim, and the names a file tree gives its files.
- `type` is the address asked about, in the daemon's own spelling, with no
  leading zeros.
- At `1.1.0.1.0.1.0.3.63.8` and at `1.1.0.1.0.1.0.3.67` the answer is the
  same as at every type beneath them.
- The answer says nothing of a private home. A judgment or a landing's
  link there can be taken back.

ONLY a whole answer of status `200`, whose body is a JSON object with
`kept_in_public` the literal `true` and `type` the address you asked
about, is a yes. Everything else is no yes:

- `false`;
- `404 no_such_endpoint`: the board's build is older than this question,
  and may take such a link for an ordinary one;
- any other status, no answer, a body shorter than its `Content-Length`,
  and one that does not parse.

What answers when:

- It needs no session and no document, and is token-blind and
  class-invariant, like `/health`. A board that is not claimed yet answers
  too.
- It writes nothing, and the board's position stays as it was.
- It is a fact of the build that serves the board. The type's row in the
  registry document is none: a board served by an older build again keeps
  the row and not the refusal, and a newer build refuses before it has
  written the row. So ask this and never look for the row. Ask again in
  each run, since a board may be served by another build the next time.
- Every answer carries `Cache-Control: no-store`. Go by no answer that was
  stored.
- A query that is absent, names another parameter, repeats `type`, or
  whose value is no address is `400 {"error": "malformed_kept", "detail":
  …}`.

**The published head document** is `1.1.0.1.0.2`, the version-chain
document `H`. The board's own daemon writes each head as a new published
version of `H`. Each is a `skep-head` record, ONE JSON object whose
members are, in this order and no other:

- `type`: `"skep-head"`;
- `format`: the journal stamp the `chain` was computed under, `"SKJ4"`
  today;
- `position` and `chain` (64 lowercase hex): the commit chain at the
  head's own position;
- `base`: the newest retained checkpoint at or below `position`, as `seq`,
  `chain` and `body_hash`, or `null` before the first. One that went to
  make room for the next is named until that one stands;
- `prev`: the previous head's `position` and `chain`, or `null` at the
  first.

<!-- design: asked DAEMON positions D1 -->

The record carries no timestamp and no `sig`: the head is UNSIGNED.

The claim's own step writes `H.1`, the board's first head, before any
later write is admitted. Where that write is refused, the claim stands and
the head is OWED. The daemon tries again with no write sent. Each refused
try doubles the wait: the first try 5 s after the refusal, never more than
a minute apart. Each write's own turn also writes an owed head. An
attested write that comes before it answers
`attestation_invalid:board_unavailable`, and its retry is admitted. A
daemon that opens a claimed board whose journal holds no head writes `H.1`
before it serves.

Every later head is written when one of these holds, never on a peer's
request and never twice for one position:

- 64 commits that are not the writer's own have landed since the last
  head;
- the newest retained checkpoint moved;
- an hour has passed, and the position moved.

`H` is guest-readable. `retrieve_v` on the bare `H` floats to the latest
head; `H.k`, the k-th version member, is pinned forever. Each head shows
on `/changes` as one public `publish` entry with `key: "system"`.

**The time document** is `1.1.0.1.0.4`, the version-chain document `T`,
doc 4 of the system account. The board's own daemon writes each record as
a new published version of `T`. Each is a `skep-time` record, ONE JSON
object whose members are, in this order and no other:

- `type`: `"skep-time"`;
- `position`: the committed head at the write, read before the record's
  own write opens;
- `time`: the daemon's clock at the write, unix milliseconds, never below
  the record before it.

No `sig`. A `/changes` row's `time` is the exact source of a position's
time. Where that row is gone, `read_link`'s and `doc_metadata`'s `time`
answers the newest record at or below the position, with
`time_from: "anchor"`. `T` stands from genesis, published and
guest-readable. `retrieve_v` on the bare `T` floats to the latest record
and delivers nothing before the first; `T.k` is pinned. Each record shows
on `/changes` as one public `publish` entry with `key: "system"`.
<!-- design: asked OPS monitoring D3 -->

Undecided: today the daemon writes a record once an hour has passed since
the last one and the position has moved. It never writes two for one
position. It writes none at the open, so a board younger than an hour
holds none. This may change.
<!-- design: asked DAEMON write-path B1 -->

**`GET /`** (only in builds with the `client` feature) →
`200 text/html`: the guest reader, a web page. The page presents no
token. It sends read frames to `POST /op` and `POST /op-at`, and reads
the head from `GET /health` and `GET /events`. Without the `client`
feature, `/` is an unknown path and answers `404 no_such_endpoint`.

**`GET /dump`** (only in builds with the `observe` feature; absent
otherwise, so a plain build answers 404) → `200 text/plain`: the engine's
deterministic world dump. Its format is **`skep-world-dump v5`**, and it
is cut AT THE PRESENTED TOKEN'S CLASS. Its sections:

- the hints section carries `publication.drafts`;
- the root carries a `publication` SECTION, the draft slice,
  address-sorted;
- the root carries a `grants` SECTION, the grant fold's operative set:
  each grant by its link address, with its home, issuer, content-prefix
  and grantee.

The dump is PER-CLASS. The GUEST, an absent, unparseable, unknown or dead
token, sees the published world alone. Its `publication` slice renders
empty, and no draft's content lines, arrangement, link or hint appears. A
session principal also sees every draft its class reads. An edge in
`hints.supersession` is kept only where a CLAIM asserting it is homed in a
document the class reads.

The `grants` section is kept whole for every class. The dump carries no
identity section; `key_set` is the identity read.
<!-- design: asked DAEMON positions D2 -->

Undecided: today the `authoritative.namespace` slice is kept whole for
every class, the guest among them. This may change.
<!-- design: asked PUB feed C1 -->

`GET /dump?at=N` serves a past position (§Reading history). The route is
token-accepting (§Sessions).

## A first board, end to end

A fresh board is UNCLAIMED. It admits only the opening below; every other
write refuses `claim_first` (§Credential refusals). Reads are open
throughout. The claim ceremony, entirely in ordinary wire ops:

```
POST /session          {"principal": 0}                # bootstrap, bare
POST /op   (session)   {"op": "next_account_prefix", "parent": "1"}
POST /op   (session)   {"op": "delegate", "new_prefix": <that>, "new_id": 900}
POST /session          {"principal": 900}              # the owner, bare
POST /op   (session)   {"op": "create_new_document", "account": <account>}    # doc 1 — the home mint, and the mailbox <account>.0.2 in its commit
```

Compose the enrollment record (§The claim ceremony and credentials). Seat
it in doc 1 as ONE composite value, one position, so one address names the
whole record:

```
POST /op   (session)   {"op": "insert", "doc": <doc 1>, "at": {"subspace": "1", "ordinal": "1"},
                        "deposit": "1.1.0.1.0.1.0.3.1",                 # T_enroll — the record's class type
                        "values": [{"atom": "{\"type\":\"skep-enroll\",\"keys\":[{\"alg\":\"mldsa65-ed25519\",\"key\":\"<3968 hex>\",\"anchor\":true,\"label\":\"paper\"},{\"alg\":\"mldsa65-ed25519\",\"key\":\"<3968 hex>\",\"anchor\":false,\"label\":\"notebook\"}]}"}]}
```

The insert is DECLARED under the record's class type,
`"deposit": "1.1.0.1.0.1.0.3.1"` (T_enroll; §Arrangement). Doc 1 is born
published. An undeclared insert into it, or one declared under any other
type, is refused `published_target`. The `make_link` below carries the
SAME type.

Deposit the genesis enrollment, then the claim from a signed session:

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

Any guest, with no session, can read the board's link types from its first
open (§Registry; §Link discovery reads):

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

Then ordinary work. Doc 1 is born published, so on the claimed board its
content takes a signed session; a bare session writes drafts:

```
POST /op   (session)   {"op": "create_new_document", "account": <account>}    # a draft document
POST /op   (session)   {"op": "insert", "doc": <doc>, "at": {"subspace": "1", "ordinal": "1"}, "values": ["hello"]}
POST /op               {"op": "retrieve_v", "specs": [{"doc": <doc>, "span": {"start": "1.1", "width": "0.5"}}]}
```

The insert seats five single-byte values at positions 1..=5 (§Content
values), so the retrieve's width is `"0.5"` and the delivery is
`[{"content": "hello"}]`.
