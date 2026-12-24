# Architecture

This document describes how skep is laid out: what each part owns, which
way the dependencies point, and the rules that hold across files. Read it
before changing code you did not write. It says what is true of the code;
the reasons behind the design live in the documents linked at the end.

## Bird's-eye view

skep is a document store in which nothing is ever overwritten. Content is
written once and addressed forever; documents are arrangements of that
content; links connect spans of it. Every change is a transaction appended
to a journal, and the whole state can be rebuilt from the journal.

A client talks to one process, the daemon `skepd`, over HTTP and JSON on
the loopback by default (`--bind` names the address; the hosted image
binds its container's). A write arrives as an operation; the daemon checks who is
asking and whether they may do it, applies it to the world through one
serialized write path, records it, and announces it. A read is answered
against the current world, or against the world as it stood at an earlier
position in the journal.

## Code map

The workspace's crates stand under `crates/`. Dependencies point downward
in the list below: a crate may depend only on crates listed above it.

**The foundation**
- `skep-address` — tumblers, addresses and span algebra.
- `skep-registry` — the registry's stable core as values.
- `skep-kernel` — transactions, the journal, checkpoints and recovery.
- `skep-util` — the support crate: the utilities two or more crates take
  and none owns.
- `skep-cell` — the reference cell a document holds for a stored file.
- `skep-blobs` — the blob store: the deposited files, the partial uploads,
  the upload records and the leases.
- `skep-git` — the one start of git, and the readers of its listings and
  its objects.
- `skep-corpus` — the prose corpus a dev board is seeded from and the
  search budgets are measured over.
- `skep-http` — the plain HTTP/1.1 subset two programs speak over loopback.

**The stores** — each owns one slice of the world and depends only on the
foundation and on the stores above it.
- `skep-namespace` — the name space: the minting of every address, the
  entities and principals that exist, and who owns what.
- `skep-content` — the write-once map from address to value or stretch.
- `skep-arrangement` — documents as arrangements of content, versions,
  provenance.
- `skep-links` — the link store.
- `skep-retrieval` — the content and provenance queries.
- `skep-discovery` — the link reads.
- `skep-coordination` — predicate definitions and the coordinator.
- `skep-identity` — credential records, key sets and the identity fold.
- `skep-signature` — the hybrid signature's frozen rules.

**The surface and the assembler**
- `skep-febe` — the operation surface: the one front door every operation
  enters by.
- `skep-media` — the daemon's media resource.
- `skep-engine` — the one assembler: the world from the stores' slices,
  genesis, recovery and reads at a past position.

**The daemon's core**
- `skep-core` — the daemon's core: who may act, and the one door every
  write passes through.

**The programs**
- `skepd` — the daemon, over its core, and the operator's tools over a
  board directory.
- `skep-resolve` — the verifying registry resolver, a library a client
  embeds.
- `skep-search` — the search index, a library a client embeds.
- `skep-client` — the library every acting client embeds.
- `skep-shell` — the shell's core, written once for the dev provider and
  the desktop shell.
- `skep-mcp` — a stdio adapter for agent harnesses over the shell's core.
- `skep-cli` — the `skep` command over `skep-client`, and the dev binary
  `skep-dev`.
- `skep-provision` — the service behind a hosted board's sign-up.
- `skep-conformance` — a differential harness against `udanax-green`'s
  goldens.

## Rules that hold across files

- **Crate dependencies point down.** A crate depends only on crates listed
  above it in the code map. A dev-dependency alone may point back up, for
  a suite that needs a crate listed below its own.
- **Inside `skepd`, imports point down.** A module names only modules in
  its own layer or below it, never above, and names an item of its own
  crate by the item's home module, never through the crate root's
  re-exports. `skepd`'s layers, top to bottom, are the transport, the
  routes, the daemon's vocabulary and the leaves, with the fuzz harness
  above them all, since it drives the daemon. Its core, `skep-core`, keeps
  three layers of its own the same way: the session layer, the commits and
  the leaves. The media resource, `skep-media`, keeps two: the resource and
  the leaves. Each crate's tidy suite holds which module stands in which
  layer, and checks it.
- **The daemon writes only its own files.** Everything a board creates
  stands under its data directory, and each file there has one owning
  crate: the journal and its checkpoints are the kernel's, the commit log
  and the change feed's files are `skep-core`'s, and the media stores are
  `skep-blobs`'s. The daemon writes nothing about the world outside the
  kernel.
- **Tests live beside the code they test.** A unit test is a child module
  of the module it tests; a crate's integration tests are one test binary
  of its own. `AGENTS.md` says where each lives.

## Where the reasons live

- The topic designs in the design project, a set for each subsystem: the
  reasoning behind each crate and each rule above.

This file changes when the layout changes: a crate added, removed or moved
in the order, a layer added or removed, a rule of layout made or lifted. It
does not record history, and it does not say how a crate works: the crate's
own docs do. The rules of mechanism — what every site of a kind must do,
and the one component that does it for all of them — live in `PATTERNS.md`,
numbered `SP-n`, each with the component that holds it and the test that
checks it.
