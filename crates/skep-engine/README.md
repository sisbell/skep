# skep-engine

The assembler: one crate that composes skep's stores into the
concrete world the kernel journals.

Part of [skep](https://github.com/sisbell/skep), an open-source hypertext substrate in the Project Xanadu lineage.

- **`World`** — the store slices (namespace, content, arrangement,
  links) as one immutable value implementing the kernel's
  `WorldState`, led by a checkpoint format stamp; a base written
  under another layout fails to decode rather than loading as a
  misread world.
- **The central record enum** — one variant per store's record type;
  the engine lifts and folds, but store records stay constructible
  only by their own crates.
- **Accessor impls** — each store's read-seam trait implemented over
  the assembled world, so store crates stay generic.
- **Genesis and recovery order** — the constant initial world (M3's
  roots and its system account seed — four empty documents, three
  born published and one, the staging draft, private and withheld
  from the first moment — over an otherwise empty docuverse; the
  reserved type registry is compiled format, not seeded state) and
  the one stated `rebuild_derived` order.
- **The exception set** — the derived membership index over M3's
  publication bit (`World::published`, `World::owner_account`):
  seeded at load, folded on every document-minting record, never
  checkpointed. The daemon's one publication definition.
- **The read predicate and the grant fold** — `World::readable`,
  the one function every read surface answers through
  (published ∨ owner subtree ∨ grant), and the second derived
  index it rests on: a fold over the link store recognizing
  grant-typed records as values, seeded at load, folded on every
  link deposit, never checkpointed. The fold also enumerates the
  change feed's grant keys (`World::universal_grants`,
  `World::issuers_for`). `World::universal_places` walks what is
  shared with every account from any address on, in the order it is
  answered in, and `World::nearest_who_shared_with_all` says who of
  those that share one address so may own it: M10's any-principal discovery read
  takes its pages off the two. `World::issued_grants` walks the grants one
  account wrote, each with the state the fold gives it, for M10's read of
  what an account has shared.
- **The edition-claim lookup** — `World::edition_claims`, the
  audit-view lookup over the edition-claim class, composed from the
  link store's own reads and answered unfiltered, for the operation
  surface to filter by home.
- **A file tree's states** — `World::honored_snapshots` and
  `World::current_snapshot`: which of a tree's snapshots count and which
  is its newest, by the one function every reader calls
  ([skep-registry](../skep-registry)'s `honored_links`), over the links
  the world holds.
- **A landing's steps** — the `landing` module: `Landing`, the request for
  the one write that makes a finished change its tree's next state;
  `Landing::hold`, which holds it to the state, the versions and the seal
  that it was made over; `Held::check`, which checks its parts; and
  `Checked::stage`, which stages it in the caller's transaction, holds each
  new file to the new state, and answers `Foretold`, read off the records
  it staged.
- **The commons type pins** — the `types` module: every commons type
  address the engine or the daemon keys on as a value, in one ledger
  — prefix-free but for the registry's own nesting, its rows read off
  [skep-registry](../skep-registry)'s table (the kinds at `3.54`–`3.59`,
  the subtype rows under their kinds, and the rows under the
  registration's `request` and `reply`) beside the grant, the edition,
  the audit-view classes and `replaces`.
- **`Engine`** — `Engine::open`, genesis-or-recover in one call; the
  M9 `Coordinator` assembly (`Engine::coordinator`); and the
  `Stores<World>` factory the operation surface injects.
- **The world dump** (behind the default-on `dump` feature) — a
  deterministic, byte-comparable rendering of the whole state, the
  crash and conformance harnesses' oracle, and the same rendering
  filtered at a reader's class for the daemon's `/dump`.

Everything above the stores and below the wire: the one place a
concrete `World` is defined.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](../../LICENSE-APACHE))
- MIT license ([LICENSE-MIT](../../LICENSE-MIT))

at your option.
