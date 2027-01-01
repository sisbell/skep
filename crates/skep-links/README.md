# skep-links

The link store: typed, first-class, bidirectional links whose ends are
spans of the address space — the relation layer of the docuverse.

Part of [skep](https://github.com/sisbell/skep), an open-source hypertext substrate in the Project Xanadu lineage.

- **Links as records** — each link has a permanent address in its home
  document, so a link can name another link, and carries three endsets
  (from / to / type), each a span sequence read back exactly as
  deposited. Nothing stored is ever updated or removed.
- **Typed by address** — a type is matched by the addresses its slot
  names, never by their contents, so any address can type a link. Five
  shipped types, at ghost addresses where nothing is ever minted, carry
  the substrate's own meaning; every other type means what the client
  reading it says it means, and no document defines one.
- **Two write surfaces** — `makelink` deposits a link of any type but
  three fenced classes and always mints a fresh one; `emit`, `nullify`
  and `assert_sup` admit only registered types, check each type's
  shape, and answer a duplicate with the earliest incumbent the caller
  can read, saying so (`Deposited`): such an answer commits nothing.
  `stage_makelink` and `stage_makelink_replacing` are `makelink`'s two
  forms for a write that stages them beside others in one transaction,
  `price_link_bytes`, `price_document_bytes` and
  `stored_unit_span_bytes` what such a write's
  journal bytes come to at the most.
- **Retraction and supersession** — `nullify` deposits a retraction
  link: its target leaves every active view and stays in the audit
  view and in `readlink`. `assert_sup` and `editlink` record what
  replaced a link; the walk follows the chain and stops at a fork
  rather than choosing.
- **Queries** — `readlink`, `followlink`, the typed reads over active
  and audit views, a home's links read as one key range of the store,
  the first link of a type in one home, found by one seek
  (`first_typed_in`), and the rest of them past any address
  (`typed_in_past`),
  and the overlap matcher [skep-discovery](../skep-discovery) presents:
  a coverage index grouped by home, with a directory naming the homes a
  query could meet before any link is touched, so a reader stabs the
  homes it may read and pays nothing for the links of the rest: a
  home's stab reads the levels that home files at and no other home's,
  a span a query names twice is walked and tested once, and a page of
  one home is cut past its cursor by the links' keys, a link lifted
  only where it is answered.

- **The publication and its price** — `LinkWriter::publication` stages
  the publish shot with its correspondence records, its deposits and each
  named draft's re-window at its kept places in one transaction, the
  re-window one identity-checked substitution a draft
  ([skep-arrangement](../skep-arrangement)'s `stage_substitute`). The
  commit is priced before any lock is taken (`price_publication_reads`,
  `ReadPrice`): its in-lock reads — the caller's link-holding homes × the
  entries read over them, per re-windowed draft a bound on what the
  commit reads at its places (M5's `substitution_steps`: the check and
  the one fold of the draft's record), a fence stab a
  re-inserted ispan and a lookup an ispan placed by reference — against
  `MAX_PUBLICATION_READS`, the homes × the entries by themselves against
  `MAX_PUBLICATION_ENTRY_READS` inside it, and the bytes it would stage, from a
  worst-case table held equal to the kernel's own accounting, each ispan
  of the request at the bytes of the addresses it is journaled with and
  each record that carries none — a copy, a claim, a retraction, a
  read-with, the edition's mint and claim, a re-inserted unit — at the
  bytes its home's own addresses write, the edition a mint form mints at
  the number its account's chain hands out next — and a mint form naming
  no draft as a new document's publication is written, through a draft
  minted first: the draft at that number, the edition at the one after —
  against
  the transaction budget — a shot's re-inserted values BY THE UNIT, an
  atom or a whole run of single bytes at `REINSERTED_UNIT_BYTES` and its
  own bytes, the units the ones M5's count answers
  (`Shot::reinserted_units`), so a long run of typed bytes is priced
  near its length; and a shot that names its change against its base at
  the ispans of the change and one entry a stretch (`STRETCH_BYTES`), its
  placing record carrying those and never the base's ispans. The price
  carries those units too (`ReadPrice::units`,
  beside `UNIT_BUDGET` and `POSITION_BUDGET`, M5's two re-insert
  budgets), which the store refuses on and the price never does. It is
  taken at the caller's read class: a link-holding home counts only
  where the class admits it — every home under its account, for an
  account's own principal, and for the node's own principal, seated
  above every account, the homes it may read and no other; a stray place
  counts the
  correspondence records the caller may read and no other, in the
  re-window's steps and in the bytes, a shot's units are counted only
  where the class admits every draft it names, a re-windowed draft's
  content ispans only where the class admits that draft, and the stored
  type a rest's fresh mark is priced from is read only where the class
  admits the original's home, a link homed elsewhere priced as an
  address where no link stands — a price is answered ahead of the
  store's own judgment of who owns a draft or a link. One function
  prices the daemon's refusal and the price a client asks for before it
  sends.

State rides the kernel; span algebra comes from
[skep-address](../skep-address).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](../../LICENSE-APACHE))
- MIT license ([LICENSE-MIT](../../LICENSE-MIT))

at your option.
