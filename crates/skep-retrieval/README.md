# skep-retrieval

Content retrieval and comparison: skep's read-only query layer
over documents.

Part of [skep](https://github.com/sisbell/skep), an open-source hypertext substrate in the Project Xanadu lineage.

- **`retrieve_v`** — deliver the content at a list of document V-spans,
  in the order asked: a maximal run of single-byte positions as one
  `Bytes` item, an atom as its own `Content` item, a link position as
  its address; `retrieve_v_masked` withholds each ispan whose origin the
  caller's predicate cannot read, gives an atom longer than the caller
  wants by its length, and asks the caller's `Weigher` of each item before
  it keeps it.
- **`line_numbers`** — a document's line numbers, with no text moved:
  the line each listed position lies on, the position each listed line
  starts at, and the line count, counted from the content store's
  line-break counts; `line_numbers_masked` counts no line break of an ispan
  the caller's predicate cannot read, and flags each number such an ispan
  lies at or before.
- **`doc_vspan` / `doc_vspanset`** — a document's extents: its bounding
  span, or one exact span per occupied subspace.
- **`show_origin_v`** — the documents a span's content originated in,
  deduplicated (transclusion made visible).
- **`show_deletions`** — what one document deleted that another still
  holds, both ways.
- **`compare`** — the content two document regions share, as
  address-equal correspondences — never a comparison of bytes. The
  join sorts the two sides' blocks and sweeps them once, so its work
  follows the blocks and the pairs it reports, never their product;
  `compare_page` answers operands past 4,096 blocks a side a page of
  one against a page of the other, each page set held to one state,
  the pages' pairs together the whole report.
- **`find_docs_containing`** — the documents that hold some of a
  region's content now; `find_docs_containing_filtered` drops each one
  the caller's predicate cannot read.

Read-only by construction: no transaction, no lock, no write path —
every query pins one immutable snapshot. `retrieve_v`, `line_numbers`,
`compare` and `find_docs_containing` refuse a request past their budgets
rather than answer part of it; a page of `compare_page` says on itself
that it is a page, and where the rest begins. `retrieve_v` has two, one in
positions and the weigher's, and a refusal at either says how many of the
positions asked it lets by.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](../../LICENSE-APACHE))
- MIT license ([LICENSE-MIT](../../LICENSE-MIT))

at your option.
