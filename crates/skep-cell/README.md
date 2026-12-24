# skep-cell

The reference cell: what a document holds in the place of a file that a
board keeps whole beside its journal. It is about a hundred bytes of JSON
that give the file's hash and its size. The daemon and the client library
both read and write a cell, by this one crate.

Part of [skep](https://github.com/sisbell/skep), an open-source hypertext substrate in the Project Xanadu lineage.

- **The picture kind** — a picture's cell, and any other stored file's:
  `KIND`, its address; `Cell` (`hash`, `size`); `parse`, its parser under
  the canonical rule, which answers a cell only where the bytes are exactly
  what `encode` writes of it; `encode`, the canonical form.
- **The hash** — `DESIGNATION`, the name of its function, `blake3`;
  `PINNED_DESIGNATIONS`, the set of the names this build pins; `HASH_BYTES`,
  its width.
- **The classification** — `classify`, what a value is to the media kinds,
  read once for both: `Class`, whose `Picture` and `Blind` each hold a cell
  or the refusal, and whose `None` is a value that names neither kind.
  `CellRefusal` says why bytes are no cell, and `names_kind` whether they
  name one all the same, which a reader never takes for ordinary bytes;
  `UNKNOWN_SCHEMA_TOKEN` is that verdict's name on the wire.
- **The cap** — `MAX_CELL_BYTES`, the most bytes a value is parsed at. Past
  it a value names a kind by its opening alone.
- **The prefix test** — `names_kind_by_prefix`, whether bytes open as the
  picture kind: the cheap test ahead of a parse.
- **The blind kind**, `blind` — the cell of a document whose picture its
  owner keeps: `BlindCell` (`commitment`) and `encode`. It is read through
  `classify` alone.

It depends on `serde_json` and `skep-util` and on nothing else, which
`tests/it/tidy.rs` holds. A parser that cannot share this code is held to
the two vector sets this crate's own tests run, `cells.json` and
`blind-cells.json` under `crates/skepd/tests/it/fixtures/media/`.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](../../LICENSE-APACHE))
- MIT license ([LICENSE-MIT](../../LICENSE-MIT))

at your option.
