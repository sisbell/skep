# skep-kernel

The transactional heart of skep: a generic write-ahead-journal +
snapshot kernel over an engine-supplied world state.

Part of [skep](https://github.com/sisbell/skep), an open-source hypertext substrate in the Project Xanadu lineage.

- **`WorldState`** — the one trait a world implements: a pure,
  deterministic `apply` folds each journaled record at the position it
  takes in the journal — handed in, so a world may keep a fact's commit
  position as state, and the same number live and on replay; `sealed`
  hands the staged world of a transaction of several records the
  transaction's own position once all are staged — by default every
  record folded again there, and a world that knows which facts its
  folds kept at a position moves those and folds each record once;
  `rebuild_derived` reseeds skip-serialized hints at load.
- **Append-only journal** — CRC-framed records, committed by marker;
  recovery is replay: checkpoint (or genesis) plus every committed
  record reproduces the exact world. Every marker carries a commit-chain
  link over its transaction's records, its per-transaction salt and a
  digest of its signature slot, so a rewrite — a signature stripped or
  altered included — is a chain break at its transaction.
- **Single applier** — one writer critical section (`transact`)
  serializes all mutation; readers take lock-free snapshots
  (atomically installed immutable worlds). `foretell` runs a
  transaction's closure over a snapshot, holds what it stages to the
  journal's limits and drops it, under no lock: what the `transact` of
  the same closure would give, with nothing committed.
- **Checkpoints** — periodic serialized worlds with a fallback chain
  at load: a checkpoint that fails to resolve steps back to an older
  one, or to genesis, and replays forward. The cadence is tested on
  commit — a count, a byte bound, or either, whichever first — and runs
  inline on the committing thread or, under the deferred form, sets a
  due flag the caller's own thread services (`checkpoint` clears it
  first, then runs; a second crossing with the flag still set runs
  inline as the backstop). The header carries the file's length, the
  figure a floor or a byte bound is sized by, and the kernel removes
  its own `checkpoint.tmp`: a failed write before answering, the open
  one a crash left. Retention keeps the bases that load: a base the
  open skipped is passed over by the count of bases kept and removed
  as excess, so the first landing after a skip keeps the base the open
  loaded from. The retained bases are held in memory too — the root
  each landing wrote and the base the open loaded, sharing what has not
  changed since — so a history read at or above the oldest reads no
  checkpoint while its file still carries the header it was held
  against. Reclamation is a policy of its own beside retention
  (`Durability::Fsync`'s `reclaim`): `Reclaim::BelowOldestRetained`
  reclaims the closed journal segments below the oldest base kept at
  every landing, and `Reclaim::Never` keeps every segment since
  genesis while the usual bases stand, so a history read below the
  oldest base folds from genesis through the kept journal — read once
  at the open and persisted nowhere, as every knob is. An embedder that
  derives something from the journal sets what each landing asks before
  it gives anything up (`ask_before_giving_up`): the position through
  which it needs nothing more. Every position above the answer stays
  readable, from one base past the retained count and the journal above
  it, until nothing needs it: the next landing lets it go before it
  writes its own base, or the embedder does (`give_up_what_was_held`).
  Before its own base stands a landing gives up no base that an open
  could need: as many stay as are kept, and another that stays has
  just been read whole, with the journal up to the newest that goes.
  Where none has, all stays, and a volume without the room fails the
  checkpoint. The journal back to genesis is a start of its own, and
  stays while fewer than two bases have stood: a board's first landing
  reclaims nothing, however many segments are closed by then, and the
  landing that finds another base beside its own gives that journal
  up, where one base is kept too. So one damaged base loses no young
  board. An empty `checkpoint.<n>.unsafe` beside a base says that the
  disk may not hold its name, and nothing goes on the strength of that
  one.
- **The journal's tail, decided once** — the bytes after the last
  committed marker are a crash's where they are one interrupted
  append's, at most `MAX_CRASH_TAIL_BYTES`, and every open cuts those;
  a tail of any other shape — an intact marker committing nothing, a
  CRC-intact frame that does not decode, or no intact frame over more
  bytes than one append leaves — is refused as `OpenError::Corruption`
  carrying `DamagedTail`, its `DamagedTailTell` naming which, the
  journal as found, until `Durability::Fsync`'s `cut_damaged_tail`
  accepts the cut for one open: then every byte is kept beside the
  journal first, the tail is cut, and the order starts past the
  position the tail claimed (`Kernel::order_floor`), so no
  acknowledged position is handed out twice. `journal_stands` answers
  whether a journal stands in a directory at all.
- **Read seams** — the kernel answers facts and says nothing: `Recovery`
  carries the start point, the bases passed over, the commits
  `replayed`, the bytes of tail cut (`tail_cut`), the file
  and byte the cut began at (`tail_cut_from`), the intact frames among
  them no torn write leaves (`tail_cut_intact`), the files beside the
  journal those bytes were kept in before a byte was cut, where the
  tail was damage and the open accepted its cut (`tail_cut_kept`,
  `seg-{n}.wal.cut-{byte}`, the operator's to keep), and the position
  an intact marker in the cut claimed (`tail_cut_claimed`), whether
  the open `began` a journal where none stood, and the corrupt runs below
  the start point it read and answered around (`runs_passed_over`,
  with the account of the first); `poison_cause` why the write paths
  halted, where they have, a panic's words only where the code wrote
  them; `last_reclaimed_bytes` the journal bytes the last landing
  reclaimed, `last_removed_checkpoints` the checkpoint files its
  retention removed, each with its length, `last_held_back`
  (`HeldBack`) what it kept past its settings because the embedder still
  needs it, and `last_made_room` (`GivenUp`) what the last checkpoint
  call, a failed one too, gave up ahead of its base, and whether
  something was to go and stayed (`kept_to_open`); `inline_checkpoints`
  and `last_inline_checkpoint` how many checkpoints `transact` ran on a
  writer and, of the last, the commit that ran it, how long it held
  that commit's caller, how it ended and what it gave up first;
  `checkpoint_header` one
  base's header by its seq; a checkpoint that fails after its base
  landed is `CheckpointError::Landed`, naming the step (`LandedStep`);
  and `boundaries_above` answers every committed boundary above a
  position with its signature slot in one scan from the base below
  it, where `attestation_at` answers one boundary per scan. Every
  failure on a journal file names the file and the act, `{file}:
  {act}: {error}`, its kind kept; every refusal at the open names the
  file it read — the segment a foreign stamp opens, the checkpoint the
  exhausted fallback chain most wanted — and spells its coordinate as
  `position N`; a halt on unreadable committed data names, wherever
  the damage has a place, the files it lies in and the act that
  clears it.
- **Keyed critical sections** — every write names the `LockKey`s it
  would hold. Under the v1 single applier one lock serializes all writes,
  and the keys are the seam a per-key realization will use without
  changing any call shape.

The kernel knows nothing about documents, links, or addresses — it is
generic over the world the engine assembles.

A journal written under an older format stamp is refused by name
(`OpenError::ForeignFormat`), and the remedy is the ruled one: there is
no migration path — every board is a development artifact (PUB-1.2):
delete the data directory and start over. A journal written under this
build's own stamp by a build with another layout of a record — a
development board written before a layout change made under the stamp —
passes its checksums and its chain, which are taken over the bytes as
they lie, and is refused at the first committed record this build does
not decode (`OpenError::Corruption`); that line ends with the same
remedy, where every account of damage names none.

Under the `test-hooks` feature — default off, and never in a shipped
build — the kernel carries a write-fault seam: a test makes the next
checkpoint write, before or past its rename, or the next journal
append, barrier or repair fail with a named `io::ErrorKind`, or the
next checkpoint write panic, each arm once, through `#[doc(hidden)]`
doors on `Kernel`. The open's tail keep hooks the same seam at its
copy's fsync, which only the cut's own unit suite arms.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](../../LICENSE-APACHE))
- MIT license ([LICENSE-MIT](../../LICENSE-MIT))

at your option.
