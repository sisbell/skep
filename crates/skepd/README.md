# skepd

The skep daemon: one long-running process owning a board — the
journal, the engine, and the wire.

Part of [skep](https://github.com/sisbell/skep), an open-source hypertext substrate in the Project Xanadu lineage.

- **A hand-written HTTP/1.1 subset** over `std::net` — no server
  framework, no async runtime: the kernel's single applier already
  serializes writes, so worker threads are the whole concurrency
  story, and the commit stream needs flush-at-commit semantics
  pull-based servers cannot give. Seven permit pools bound the surfaces
  that hold a worker long — the reconstruction, the class scan, the
  region reads of one page (the per-document pool, under a ceiling
  across pages), the fetch, the upload, the write and the word on what a
  landing would make — each refusing retry-class past its count, never queueing, the per-document pool
  after a wait of two milliseconds at most for one of its page's
  permits; the worker count's minimum is one above their slots together,
  the ceiling and the two waiting slots among them, refused below it at
  the parse, and the default one above that, so a daemon whose every
  pool is saturated still answers.
- **The wire** — `/op` (execute), `/op-at` (historical reads over
  reconstructed worlds, an image read in pages rebuilt once and kept,
  with its permit, from its first page to its last, and let go where
  no page is asked of it for ten seconds), `/chain` (the commit chain's
  value at a position), `/kept` (whether the board refuses to take back a
  published link of a type), `/changes`, `/dump`, `/events` (commit stream),
  `/health`, the session routes `/challenge`, `/session`,
  `/session/close`, the blob upload's family `/blob/upload` — the
  resumable PUT of a picture's bytes, streamed to the blob store
  ([skep-blobs](../skep-blobs)) one chunk at a time under a permit pool,
  and the deposit read —
  and `GET /blob?i=` (with `HEAD`), the FETCH: a picture's whole file
  served by the I-address of its cell, gated by the read, checked against
  the cell before the first byte, streamed under a permit pool with the
  requester re-resolved mid-stream.
- **The media resource** is [skep-media](../skep-media)'s, a crate of its
  own beside the write path, whose README lists its surface: the one
  classification of a media cell at every `insert` and `publish`, the media
  door the plain write sequence runs, the gate's three scopes and its
  binding, the cell index entered at every commit that mints a cell and
  rebuilt at every open on a thread, the pruner's pass and the fetch's
  composed order, with a per-account limit ALWAYS in force. The daemon's
  part is the routes and their refusals — the index's three readers (the
  upload's creation and resume, the deposit read) answered `503
  index_rebuilding` until the walk completes and every other request
  served meanwhile, the door answering the same token retry-class where its
  lease arm alone would refuse in that window — the deposit read on the
  upload's own family, the pruner's cadence thread and the credential
  lock's write arm it hands the pass, the floor re-read as each checkpoint
  lands, and the upload pool's and the fetch pool's counts in its worker
  minimum, so a handful of slow uploads never holds every worker.
- **The upload setting and the operator's tools** — `--no-uploads`
  (`SKEPD_UPLOADS=false`) closes the upload family, the creation and the
  resume refused `uploads_closed` before any body byte, echoed on
  `/health` as `media.uploads`; open by default. And two subcommands of
  this binary, run over a board directory with no server: `skepd
  inventory --data-dir <dir> [--no-rehash]` lists the holes — every
  picture cell whose file is absent, of another length or of other
  bytes — each account's base and pending bytes, the bytes whose key names
  no account, and the venue total they all sum to, the standing and
  expired uploads, the halt marks and any foreign
  designation directory, the blob store's two logs as read, the kept
  files beside the journal and the logs, and what the open did to the
  journal's tail — a copy whose tail is damage refused as the open
  refuses it — recording no read and writing nothing under
  `blobs/`; `skepd pull --data-dir <dir> [--hash <hex>] <file>` restores
  a file a committed cell names by the PUT's own install order, no lease
  and no record written, beside a serving daemon when held to the
  inventory's hash.
- **The daemon's core** is [skep-core](../skep-core)'s, the crate below
  this one, whose README lists its surface: the session layer — who may
  act, and what a credential write may do — the commits — the one door
  every write rides, the change feed and its files, the published head's
  cadence, the link-type registry's seed — and the deterministic JSON
  codec, key-sorted marshalling so wire bytes never depend on map
  iteration order. The daemon's part is the router that composes them and
  the files they write, which are the daemon's own — a lost or torn
  `commits.log`, and a lost `feed-index.log`, are made good behind the
  listener by the core's walk thread while the board serves, `/changes`
  answering `503 feed_rebuilding` for a page that would reach a position
  the walk has yet to land, and nothing else waiting on it; and the open's
  one act on every board's content: the seed, run after the change feed opens
  and before the listener binds, which writes into the registry document
  `1.1.0.1.0.1`, as the system account's principal, a named section and a
  `defines` link for every link type of [skep-registry](../skep-registry)'s
  vocabulary the board lacks — all of them on a fresh board, the missing
  ones on an upgraded or interrupted one — said as one `open:` line where
  it wrote, so a guest resolves any type's name by one `find_links_ftt`;
  and, on the write path's cadence, the time writer's `skep-time` record
  into the time document `1.1.0.1.0.4` — the committed position and the
  daemon's clock, once an hour while the position moves, the head record
  untouched — the anchor a link's or a member's age (`read_link`'s and
  `doc_metadata`'s `at`, `time`, `time_from`) falls back on where the
  change feed's line is gone.
- **Durability is configuration** — fsync policy and checkpoint
  cadence are chosen here, not baked into the kernel: a checkpoint every
  1024 commits or a byte bound — a quarter of the newest checkpoint's
  size, never below 24 MiB, re-read as each lands — whichever first, run
  by the daemon's own checkpoint thread off the write path's guard so no
  write waits for it, a failure said once on the operator stream, and what
  the change feed holds read after each landing for its line — the feed's
  files are kept whole from genesis, the daemon holding a window of recent
  positions in memory and reading the rest from disk by position, so no
  landing rewrites one. The cadence's count, the checkpoints kept (two by
  default) and the journal's reclamation below the oldest of them are the
  operator's three settings — `--checkpoint-every`, `--retain-checkpoints`
  and `--reclaim-journal`, each with its `SKEPD_` variable, `never` keeping
  the journal whole so every past state stays readable — read once at the
  open, said there on one line and persisted nowhere, so a board restarted
  without a word runs at the default (`StartOptions`) — save board `1.1`,
  the registry root, which keeps its journal from genesis and starts under
  `never` alone, the binary's parse (exit 2) and the library's open
  refusing it under any other word before anything under the data
  directory is touched (REG-3.15; `ReclaimingRoot`,
  `REGISTRY_ROOT_PREFIX`). So is the start's word: the binary begins a
  board only under `--create` and refuses a directory holding none
  without it, and a
  journal tail that is not a crash's halts the open — the kernel's
  refusal, with the flag's spelling after it — until one start passes
  `--cut-damaged-tail` (`SKEPD_CUT_DAMAGED_TAIL=true`), which keeps every
  byte beside the journal first, cuts, and starts the order past the
  position the tail claimed; the change feed's and the blob store's opens
  keep what a damaged line's cut drops the same way, and every kept file
  is listed at each open and on the standing line until removed
  (`StartOptions`, `Daemon::open_started`).

A library and a binary. The binary runs against a data directory and
serves a board; the library (`Daemon`, `serve`) is the same daemon for
an embedder or a test. Everything it serves is the operation surface
of [skep-febe](../skep-febe) over the world of
[skep-engine](../skep-engine); its core — the session layer, the commits
and the codec — is [skep-core](../skep-core)'s, the crate below it; the
counting permit its seven pools are built on, the operator's notice line,
the codec's key-sorting `obj` and the caught panic — whose site the
binary's panic hook notes for the walks' catches and a worker's death to
say, and an embedder's own hook through the re-exported `note_site` — are
[skep-util](../skep-util)'s, the support crate below both that the media
crate shares; how its modules are layered is in its crate root
(`src/lib.rs`), and `tests/it/tidy.rs` checks it.

The hook says a panic once per condition — its site and the route its
thread was serving, named in the router's own words and never copied from
the request — and counts the panics after it, on any thread: the hourly
`standing:` line says the counts, so does the condition's own next line
where no standing line has come for an hour, and so does the binary's exit
(`admit_panic`, `take_unsaid_panics`, `RouteName`, `AdmittedPanic`,
`UnsaidPanics`). An embedder's own hook calls `admit_panic` after
`note_site`, or the standing line counts none of its panics. A worker
thread's death is said by the worker's own catch, with the workers left,
and stands on the standing line until a restart.

The daemon verifies signatures and makes none: its core calls
[skep-signature](../skep-signature)'s verify with that crate's `sign`
feature off, so the daemon's build holds no signer and no key. That
verify runs at three doors, each in the core's session layer: the signed
session's handshake; the entry signature a
publish-class write carries in its `attest`, checked before the
transaction; and, above the claim, the `sig` a credential record — or a
registry record: the binding, the endpoint and the registration's
requests, answers and vouch of [skep-registry](../skep-registry) —
carries inside its own atom, checked
in the credential or the registry sequence at the record's `make_link`
under the key set that opens the record's home — a record carrying none
is refused at its own `insert`, before it lands. The open runs the
registry's seeding check ahead of every genesis, and seeds the registry
document with the vocabulary after the change feed opens. Build the shipped
binary with `-p skepd` — Cargo unifies features across one invocation,
and a `--workspace` build that compiles the test suites turns the signer
on for everything it builds.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](../../LICENSE-APACHE))
- MIT license ([LICENSE-MIT](../../LICENSE-MIT))

at your option.
