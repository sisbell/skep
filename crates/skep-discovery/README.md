# skep-discovery

Link query and discovery: the read-only surface for finding the
links that reach a document's content or match a description of
them.

Part of [skep](https://github.com/sisbell/skep), an open-source hypertext substrate in the Project Xanadu lineage.

- **Two ways to find links** — `findlinks_v_on` by content region
  (disjunctive over a link's slots, gated on the document) and
  `findlinks_ftt_on` by four-set descriptor (conjunctive,
  store-wide); results in permanent address order. The descriptor's
  whole answer is bounded: past 65,536 links (`MAX_FOUND_LINKS`) it is
  refused (`TooManyLinks`), the links counted by their keys before one
  is lifted, and the window answers what it refuses a page at a time.
- **Windows and counts** — a stateless cursor over the same answer;
  a window pays for the links it returns and the homes it passes, the
  cursor naming the home it resumes in — the descriptor's window, the
  region's and the audit view's alike, each home read past the cursor
  and no further than the page holds.
- **A page of the links themselves** — `window_ftt_values_on` and
  `window_v_values_on` answer each link of a window's page beside its
  address (`LinkValuePage`): a prefix of the plain page under the same
  reader, a link homed where the reader may not read no row, at most
  4,096 rows (`MAX_PAGE_ROWS`) whatever was asked, and ending — never
  refused, no slot clipped — before the row its caller's budget or the
  span bound refuses.
- **Reads that pay for what the reader may read** — every read of a
  set of links names the homes its query could meet off the link
  store's directory, asks the reader once per home, and reads only the
  homes it may read, so the links of other people's private documents
  cost it nothing; a descriptor constraining two slots drives from the
  one naming fewer homes; a descriptor naming a home reads that home's
  links by their key range; the claims naming a link are read off the
  coverage index, never by a walk of the supersession class.
- **An image in pages** — `image_page_on` answers which permanent
  addresses a region's positions hold, in order. Past 4,096 ispans it
  answers the ispans that fit, each one whole, and where the rest
  begins; a continuation is answered from the arrangement its first
  page read, and refused where a draft has changed since, so a page
  set is never two states.
- **A projection and a reach in pages** — `project_on` answers where
  a link's end sits in a stretch of a document, and
  `addressably_discoverable_from_on` whether a live link reaches one,
  over content and then link positions. Neither is refused for the
  document's ispans: each answers the page its own join's budget
  holds and where the rest begins, under the image's go-on, and the
  reach stops at its first touch.
- **Orphan preview and lineage** — what a proposed delete would
  strand from a document, found by probing the link store with the
  removed stretch alone and testing each link it touches against one
  union of what the delete keeps, for a document of up to 65,536
  ispans; the supersession claims naming a link (one hop — the walks
  are the link store's).
- **Answers for a reader** — every link read takes the caller's
  reader predicate and returns no link homed where that reader may
  not read. What a surviving link contributes — its endsets, a
  supersession claim's endpoints — comes back whole, as the
  publication rules require, and may name such a link.
- **Reads over a snapshot you hold** — every read is a free `*_on`
  function over an explicit snapshot, so the caller owns the
  consistency point and can report as-of positions.

Presents the link store's matcher and keeps no index of its own; reads
one snapshot per operation, the one its caller hands it, and writes
nothing.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](../../LICENSE-APACHE))
- MIT license ([LICENSE-MIT](../../LICENSE-MIT))

at your option.
