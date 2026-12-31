# skep-febe

The operation surface (FEBE — front end / back end): skep's
command layer, where wire requests become store transactions.

Part of [skep](https://github.com/sisbell/skep), an open-source hypertext substrate in the Project Xanadu lineage.

- **`Op` / `Response`** — the typed enumeration of every operation a
  client can request and every answer it can receive. The edit — a list
  of positional changes to one draft in one commit — is one operation the
  enumeration names twice, `Op::Edit` and `Op::SetArrangement`, the name
  a request came under being its kind and its row on the change feed; its
  acknowledgment names the first address minted where it minted
  (`Response::AckAddr`), else `Response::Ack`, either carrying the head
  tell (`head_moved`), and a refusal about one change names it in
  `FaultSite::index`. The two reads that
  answer an address's age, `read_link` and `doc_metadata`, take a list of
  addresses — `Op::ReadLink { links }`, `Op::DocMetadata { docs }` — and
  answer one entry an address in its place (`LinkRead`; a
  `DocumentMetadata` or the `Rejection` that document's read answers,
  judged by `consult_entries`), a `read_link` list refused whole
  `TooManyItems` past `MAX_DELIVERY_ITEMS` spans of link values and past
  what an answer may weigh (`Response::MAX_ANSWER_BYTES`, the weight
  `Response::weight` counts as the entries are built); a
  `DocumentMetadata` names its trunk's newest member (`head`); the two
  windows take `values` and then answer the links themselves
  (`Response::LinkValuePage`), a page cut before the row that would
  pass that weight; the two content reads, `Op::RetrieveV` and
  `Op::RetrieveI`, are refused `TooManyItems` past `MAX_DELIVERY_ITEMS`
  positions and past that weight, as their items are built and with the
  first position let in, the refusal's site naming the budget and how many
  of the positions asked it lets by (`FaultSite::budget`,
  `FaultSite::fits`), and each may name the longest composite value whose
  bytes it wants (`longest_value`), a longer one answered by its length;
  and `find_links_ftt` is refused `TooManyItems` past
  the bound on its answer; each
  entry carries the position of the commit that minted its address off
  the name space's position map, and a slot for the transport's testimony
  of when it committed (`MintTime`, `TimeSource`), every slot handed out
  by `Response::mint_mut` and filled by the daemon that holds the change
  feed — never by this crate. A `LinkRead` carries its link's state too,
  `retracted_at`: the position of its earliest retraction, read by the
  link's address off the link store's own tombstone
  (skep-discovery's `retracted_at_on`) past the home rule, so `None`
  wherever the link reads as absent. One read
  carries a write's members: `Op::PublishCost` holds a `publish`'s five
  and answers what the board prices that publication at
  (`Response::PublishCost`, the link store's `ReadPrice` whole) — the
  function the daemon's `publication_over_budget` refusal reads, inside
  the budgets or past them — consulting the drafts it names and the home
  of each original before it answers.
- **`OperationSurface::execute`** — total by contract: every input yields a
  `Response`, never a panic; failures are typed rejections with
  fault-site localization.
- **`OperationSurface::recall`** and **`OperationSurface::remember`** — the
  retry memo's two halves, for a transport that answers a repeat ahead of
  its own checks, and that commits a write no `Op` asks for (a whole
  landing) and keeps its acknowledgment.
- **`Rejection::io_kind`** — a durability refusal carries the I/O kind
  behind its code for the daemon to read (a full volume is `StorageFull`);
  it never crosses the wire.
- **`lower_txn`** — the lowering door: a caller that drives a store itself
  lowers the store's `TxnError` into the same classified `Rejection` the
  front door would answer, so its refusal renders as code and detail,
  never as the error's `Debug`.
- **Sessions** — open / close / bootstrap handles, the guest
  (`SessionId::GUEST`), and a per-session retry memo that answers a
  retried write with the acknowledgment it committed, bounded at the
  capacity `OperationSurface::new` is handed — the daemon's own pin, no
  default of the crate's.
- **The codec seam** — marshal/unmarshal is a trait boundary, so
  transports choose their encoding; the operation layer never sees
  bytes.
- **Generic over the world** — reaches stores only through a
  `Stores<W>` factory and names no concrete world: the engine defines
  `World`, and the programs that run the surface — the daemon and the
  conformance harness — name it.

The daemon ([skepd](../skepd)) transports this surface over HTTP;
other transports compose the same crate. How its modules are laid out is
in its crate root (`src/lib.rs`).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](../../LICENSE-APACHE))
- MIT license ([LICENSE-MIT](../../LICENSE-MIT))

at your option.
