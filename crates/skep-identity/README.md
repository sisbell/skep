# skep-identity

The credential model and identity fold of skep's AUTH layer —
pure, deterministic, and standalone.

Part of [skep](https://github.com/sisbell/skep), an open-source hypertext substrate in the Project Xanadu lineage.

- **Credential records** — a byte-exact grammar for enrollment and
  retirement records (hybrid post-quantum + Ed25519 public keys,
  SHA-256 fingerprints, anchor flags), with a frozen fault vocabulary.
- **Key sets** — per-account enrolled/retired key state; retired
  fingerprints never re-enter (dispossession resistance is
  structural).
- **The fold** — a deterministic state machine over credential link
  deposits: same records, same order, same table — on the origin, on
  every mirror, forever. Frozen by a conformance corpus.
- **The doc-1 address** — `doc_1_of`, the address of an account's first
  document, computed from the account address alone: the only document
  of an account a credential link is honored in.
  [skep-namespace](../skep-namespace)'s `first_document_address` names
  the same address; skepd's suite holds the two equal.
- **The signature-filtered key table** — `FilteredTable`, the second
  table a verifying reader keeps beside the fold's: per account, the keys
  the credential records whose own `sig` verifies have enrolled and not
  retired, each record judged in journal order under the set that opens
  its home's account as the table stood at the record's base, at the
  grade the act needs, the claimant's own genesis alone host-trusted; a
  record a reader could not fetch makes its account's table
  undeterminable, never the board's word. The signature check is the
  caller's, handed in as a closure of
  [skep-signature](../skep-signature)'s `verify` shape — the signing
  client and the registry resolver each pass theirs — so this crate still
  verifies nothing.
- **`Values` / `FoldCtx`** — the crate defines its own minimal
  world-fact traits and consumes only
  [skep-address](../skep-address) types: no I/O, no clock, no
  signature verification (verification lives in
  [skep-signature](../skep-signature), which skepd, the signing client
  and the resolver call),
  no engine dependency.
- **Signed-op declarations** — the bytes a signed write's signature
  covers (the entry frame and its members' encodings), the marker-tag
  table of the two hybrid signature schemes, a hybrid key's two halves,
  and a signature blob's spelling in hex; declarations only — making and
  checking signatures is [skep-signature](../skep-signature)'s.
- **What is signed of a landing** — `entry_body_land`, the one body that a
  single signature over a whole landing is made over: the new documents,
  each file's next version, each link, and the snapshot with the state it
  replaces. What the landing makes is named by its place (`Landing`), so it
  can be signed before the commit; `StoredLanding` puts the same body
  together from what stands afterwards, and refuses a link slipped in
  beside the snapshot. `signed_form` says of an operation's name whether
  this build knows what is signed of it: an unknown one is not
  determinable, never unsigned.
- **The admission frame** — the syntax of a registration request, the
  payload an applicant with keys and no account signs for a door:
  `AdmissionFrame`, the bytes the one signature is made over under the
  registration tag; `DoorId`, the door identifier's one spelling;
  `Freshness`, the freshness value's form and its comparison;
  `thread_key`, the key a request's thread is found by; and
  `enrolled_signer`, the test that every enrolment a request carries
  enrols the key that signed it. Syntax only: the signature is checked
  where [skep-signature](../skep-signature) is linked.
- **Write-path type classes** — the credential kinds widened by the
  grants and audit-view classes — the registry's binding, takedown
  record and policy link among them, each with its subtype rows by
  prefix, and the registration's request rows, answer rows and approval
  link, each at its own row, and a judgment and a landing's links, each
  with every kind beneath it — for the daemon's `nullify` refusals, and
  for its answer to a client that asks which types it keeps; recognition
  only, never fold state.

Pure enough for a mirror or an audit tool to embed directly. The
engine seats the fold as its world's identity slice; skepd, the
signing client ([skep-client](../skep-client)) and the registry
resolver ([skep-resolve](../skep-resolve)) build on its keys, records
and frames — the client and the resolver both take the
signature-filtered key table from here — and the `skep` command
([skep-cli](../skep-cli)) on its keys and records.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](../../LICENSE-APACHE))
- MIT license ([LICENSE-MIT](../../LICENSE-MIT))

at your option.
