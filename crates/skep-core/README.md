# skep-core

The daemon's core: who may act on a board, what every write rides and
leaves behind, and the wire's JSON grammar — the collaborators `skepd`
composes behind its router, and nothing of the transport. The routes, the
replies, the history service, the operator's tools and the process are
`skepd`'s, the crate over this one. It depends on the engine — the daemon's
two crates are what the Engine Composition Contract permits, the as-built
list kept in `skep-engine`'s crate doc — on `skep-media` for the cell index
the commits enter, on `skep-cell` for the prefix test ahead of it, and on
`skep-util`.

Part of [skep](https://github.com/sisbell/skep), an open-source hypertext substrate in the Project Xanadu lineage.

- **The session layer**, `auth` — `AuthState` (`open`,
  `reinstall_blocked_at_claim`, `reissue_blocked_prefixes`,
  `blocked_supply_path`, `blocked_supply_absent_line`, `auth_object`,
  `commit_tail`), the daemon's one handle on the layer, opened from an
  `AuthStart` (`read`) — the options, with the blocked-prefix list they
  name read before the daemon's open touches its data directory — and its
  parts: `AuthConfig` (`node_prefix`,
  `node_prefix_line`, `mode`, `auth_line`, `claimed_permissive`,
  `blocked_prefixes`, `bind_port`, `port`) with `Mode` (`of`), the
  challenge store and the sessions store below, `CredentialLock` (`new`,
  `read`, `write`) with its two arms `LockRead` and `LockWrite`, and
  `CredMemo` (`new`, `recall`, `store`, `purge`); the options a daemon is
  built from — `AuthOptions`, `PortAlreadyBound` (`port`), `Origin`
  (`parse`, `as_str`) with `NotCanonical`, `NodePrefix` (`address`) with
  `NotANodePrefix`; the blocked-prefix list `BlockedPrefixes` (`covers`,
  `header`, `issue_is_empty`, `log_lines`), its `BlockedHeader` and the
  reissue's two outcomes `Reissue`; the configuration warnings
  `startup_warnings` (`Warning`); `OsEntropy`, the entropy the handshake
  mints from; `MAX_LIVE_NONCES`, the challenge store's cap the daemon's
  eviction line names; and `key_set_of`, the key-table read.
- **The sessions**, `auth::session` — `Peer` (`of`); `Nonce` (`to_hex`,
  `parse_hex`) and `Challenges` (`new`, `issue`, `burn`, `edge`), the
  store the daemon drains the edge pair of; `Token` (`to_wire`, `parse`),
  `Scope`, `SessionBinding` (`testimony`), `Opened`, `Lookup` and
  `Sessions` (`new`, `open`, `lookup`, `close`); the per-request resolution
  `resolve` answering an `Actor` (`GuestReason`); the handshake —
  `parse_session_body` (`SessionBody`), `handshake` (`HandshakeRefusal`,
  `SessionRejected`) and `CHALLENGE_TTL_MS`.
- **The policy**, `auth::policy` — the three write sequences' admission:
  `plain_admission` and, behind it, `retract_class_refusal`
  (`RetractClassRefusal`, `RetractList` — the `retract` list's entries and
  the `originals` rider's, each judged as the `nullify` of its target would
  be), with `keeps_in_public`, which tells of a type whether that refusal
  keeps every published link of it; `precheck` with `RecordSig`, `DepositSpans` (`of`,
  `deposit`) and `op_shape_refusal`; `publication_read_refusal`
  (`PublicationReadRefusal`: the price's five read terms, their total and
  budget, the budget its homes × entries are held to alone, and the staged
  bytes with the transaction budget; `entry_reads`, that product;
  `entries_over`, `reads_over` and
  `bytes_over`, which bound was passed, each the price's own judgment) — a
  publication's in-lock reads priced past M7's `MAX_PUBLICATION_READS`, its
  homes × entries past M7's `MAX_PUBLICATION_ENTRY_READS`, or its staged
  bytes past the kernel's `MAX_TXN_BYTES`, asked of a lock-free snapshot ahead of the
  plain sequence's permit and locks, by the function the read door's
  `publish_cost` answers whole to a client that asks first, and which the
  codec parses a `publish`'s members for under either name; `publication_base`, off the same
  snapshot, which sets on a publication whose `links` name an original the
  ispans its base member arranges over its positions 1..`base_extent`, the
  words (3) leaves out of what a successor must cover; `registry_admission` and
  `genesis_seeding_check`; a landing's four steps, taken alike by the question
  what it would make and by the write: `landing_admission` (`LandingBar`), who
  may ask; `landing_price`, each figure beside its limit, with
  `LANDING_SIGNATURE_BYTES` counted into the request's and
  `landing_question_bytes`, by which the write is priced as its question;
  `landing_steps` (`LandingStop`), the landing itself in the transaction it
  is handed, and `signed_landing_steps`, the same for a `Lander`, held to
  the signature that came with it; and `landing_stopped` (`LandingDoor`),
  the answer to one that stopped, with `landing_uncommitted`, which tells
  the kernel's refusal from the landing's own; `upload_admission` (`UploadRefusal`, `token`);
  `record_sequence` (`RecordSequence`), which of the two sequences for a
  record a write takes, and `deposits_credential_link`, the same asked of the
  first; `record_in_links` (`RecordInLinks`), the first link among a
  publication's `links` that is typed a record of either, for which the
  publication is refused; the refusals `CredentialRefusal` and
  `RegistryRefusal` (each `token`, `disposition`) and the attestation's
  causes `AttestFault`.
- **The commits**, `commits` — `Commits`: `open` (a damaged line's cut
  and the lines a file held above the journal's head are kept beside the
  file as `{file}.cut-<byte>` before a byte is cut or dropped, each line
  naming the kept file; the walk run at the open under the same catch as
  its thread), `serial_lock`,
  `serial_figures`, `commit_under`, `take_turn_after_refusal`,
  `write_first_head` (`FirstHead`), `retry_the_owed_head` — the claim's
  first head, refused and owed, tried again off the write path when the
  checkpoint thread's retry clock runs out, under the serial lock as the
  open takes it — `seed_registry` (`Seeded`: the rows
  `written`, the rows that `stood`, the type `refused`) — the link-type
  registry's seed the daemon runs at every open: one named section and one
  `defines` link into `1.1.0.1.0.1` for every type of `skep-registry`'s
  vocabulary the board lacks, as the system principal through the head
  writer's door and its one staging draft, a refusal said once and the
  open going on — `mint_time`, the daemon's testimony of when a minted
  address's position committed, for the two reads that answer an address's
  age (`read_link`'s and `doc_metadata`'s `time`): the change feed's
  recorded time for the position, read by position and never by a walk,
  else the hour the time writer's record anchors it to — the time writer
  being the commits' other child, writing one `skep-time` record into the
  time document `1.1.0.1.0.4` through the head writer's helpers whenever
  an hour has passed on the head writer's clock and the position moved,
  the head record itself untouched — `changes` (`ChangesQuery`,
  `ChangesAnswer`, `FeedClass` with `of`), `head_time`, `next_step`
  (`StreamStep`), `announced`, `halted_at`, `producer_refusals`
  (`ProducerRefusal` with `code` and `detail`: the system producers'
  standing refusals — the head writer's, the time writer's, the registry
  seed's — each read off its own memo, the daemon condition `/health`'s
  `conditions` member and the standing line's clause carry, cleared by
  that producer's next landed shot), `say_the_kernels_halt_once`,
  `feed_walk_gone` (`FeedPending` with `is_empty`, what the walk behind the
  listener has yet to land: the region a lost or torn `commits.log` left
  uncovered, and the bare positions a lost `feed-index.log` left unsorted,
  counted as `Unsorted`), `feed_figures` (`FeedFigures`: what the change
  feed holds — the first position its files hold a line for, how far
  `commits.log` holds one where it is behind, `commits.log`'s size, the resident window's count and the most it has held — the files
  being kept whole from genesis, a resident window of
  `FEED_RESIDENT_WINDOW` positions over them and the rest read from disk by
  position), `feed_first_held`, the same first position read off a data
  directory's `commits.log` with no feed opened, for the inventory,
  `stopped_feed_files` (`StoppedFile`), `held_for` (`HeldFor`), why the
  last checkpoint's landing kept an older checkpoint and the journal above
  it — what of the feed was not safe on the disk yet — and
  `feed_files_in_doubt` (`FileInDoubt`), the files a failed wait left so
  until a restart writes them anew, `attest_store_figures`
  (`AttestStoreFigures`), what the never compacted `feed-attest.log` holds
  on disk and in memory, `checkpoint_signal`
  (`CheckpointSignal`: `wait`, `stop`, `is_stopped`, `Woken` — a raise,
  the head retry, the tick or the stop), `shutdown`
  and `lines`, the classed door `Lines` (`say`) a line of the daemon's
  goes through to stand in the one record; `write_meta` and, for a whole
  landing, `landing_meta` (`FrameMeta`,
  `attributed`, `WriteMeta`, `Signed`), what the feed will say of a write;
  and `KernelHaltLine` (`at`, `cause`), the kernel's halt line as a
  value.
- **The codec**, `codec` — `JsonCodec` (`marshal_request`, `unparseable`,
  `parse_daemon`, `parse_daemon_value`) answering a `DaemonOp`;
  `to_bytes`, the one marshal door; `op_name`, `check_keys`,
  `key_set_reply`, `credential_refused_reply`, `registry_refused_reply`,
  `doc_metadata_reply` (`EntryReply`), the list answer a transport builds
  when a past position's load is refused, `wire_address` and
  `wire_tumbler`. `DaemonOp::LandPreview` is the question what a landing
  would make and `DaemonOp::Land` the write that makes it, whose forms are
  `codec::land`'s, the flag `allow_older_seal` among them: `landing_reply`,
  which names the newer seal to whoever asked with that flag, and the
  refusals `landing_refused_reply`, `landing_moved_reply`,
  `landing_over_budget_reply` (`Measured`) and
  `landing_part_refused_reply`.
- **The bounds**, `limits` — `MAX_REQUEST_BODY`, `EDGE_HOLD_DOWN` and
  `STANDING_INTERVAL`, the three the daemon reads too, the last its panic
  hook's rate beside the standing line's cadence;
  `FEED_WALK_PROGRESS_BOUNDARIES`, `FEED_WALK_PROGRESS_INTERVAL`,
  `MAX_CHANGES_PAGE_BYTES`, `FEED_RESIDENT_WINDOW`, the change feed's
  resident window in positions, and `HEAD_RETRY_FIRST` and
  `HEAD_RETRY_CAP`, the clock an owed first head is retried on, the core's
  own.
- **The lock**, `serial` — `SerialGuard`, the write-serialization guard
  the routes hold across the door, and `SerialFigures` (`since`), its
  takes and waits, which the daemon's landing line says.
- **The test seam** (`test-hooks`, default off; every item of it
  `#[doc(hidden)]`) — the feed walk's hold (before its first position, or
  after so many of a lost index's positions sorted), its notice and its
  panic arm, the walk's pending region and pending set, whether it has
  landed, and its progress cadence, the feed's resident window moved for
  a board before its open (`set_feed_resident_window`), the head writer's
  clock and its one refusal, the registry seed's three (a type hidden from
  a board's seed, every type lifted, a refusal of the seed's n-th commit),
  the feed's and the attest store's failure arms and the attest store's
  sync mark, the lines said, the checkpoint signal's tick and its head
  retry (its clock fixed, its hold, whether it is armed). Forwards
  nothing.

Its modules, each with a line saying what it holds, are declared in
`src/lib.rs`; and `tests/it/tidy.rs` holds its three layers, every hook to
the feature's gate, and every `pub` item to this list.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](../../LICENSE-APACHE))
- MIT license ([LICENSE-MIT](../../LICENSE-MIT))

at your option.
