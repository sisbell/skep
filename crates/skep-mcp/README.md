# skep-mcp

The MCP adapter: newline-delimited JSON-RPC over stdio on one side, the
shell's core — [skep-shell](../skep-shell), the engine the dev provider
and the desktop shell run on — on the other. It is how an agent runtime
speaks to a board: one process per agent, one board, ONE SIGNED SESSION
for the process's life.

Part of [skep](https://github.com/sisbell/skep), an open-source hypertext substrate in the Project Xanadu lineage.

## What it does

- **A signed session, opened at startup.** Before the first tool call the
  adapter opens one content-scoped signed session for the configured
  principal with the key its store holds for it — the store's key for the
  principal, enrolled in the principal's account's set or the nearest set
  above it (a principal under a person's account signs by reference with a
  key enrolled in the person's set, until the hire ceremony lands). No
  key in the store, or a key the board refuses, stops the adapter before
  it serves, with the shell's face in plain words; no bare mode exists.
  The startup lines on stderr name every setting in force and where it
  came from, the board and its mode, the key and the account, and the
  person seam — and, for a board off this machine's loopback, the warning
  that its session's token rides in the clear unless a tunnel carries it,
  and the principal's held bursts an earlier run left at the board, or a
  held file the shell halted. Every line on
  stderr opens `skep-mcp: ` and the moment it was said: a C0 control, DEL or
  bidi control a board's text carries there is shown as its code point, and
  a line break in it continues the line indented.
- **Every tool is one call of the shell**, save `help`, which reads the
  catalog alone and so answers with no board. The wire operations of
  `docs/wire.md` §Operations are tools of their own names — the name is the
  frame's `op`, the arguments are the frame — save `publish`, which the
  shell refuses as a frame and composes itself, and `publish_cost`, the
  read that prices one, which `publication_price` serves; the shell's own
  calls (`boards`, `health`, `probe`, `search`, `places`, `held`, `resolve`,
  `publication_standing`, the read of a draft's standing,
  `publication_price`, the board's price of a publication and the budgets
  it is held to with no panel stood — of the request an open would
  compose, or of a publication's own frame, priced in one read with
  nothing minted — the four of its
  `publication` family, `publication_open`, `publication_count`,
  `publication_confirm` and `publication_cancel`, and the four of its
  `merge` family, `merge_compose`, `merge_land`, `merge_undo` and
  `merge_withdraw`) are tools of theirs; and ten are the adapter's
  apparatus: `session_info`, `changes_since`, `fetch`, `replace_text`,
  `edit_text`, `move_lines`, `mark_text`, `diff_text`, `restore_text` and
  `help`. The catalog an agent reads, `tools.json` beside `Cargo.toml`, is
  embedded and checked against that dispatch at startup.
- **A read at one position.** Every wire read takes `as_of`, a position
  of the board's log that an earlier answer's `at` or `as_of` carried, and
  is then answered from the board as it stood there: the adapter sends the
  read in the shell's `/op-at` form. A past state does not move, so the
  pages of a long `image` read at one position are of one state and none
  is refused `page_moved`, whatever a writer does meanwhile. The board
  rebuilds the state for the read, a few at a time, so it is the read for
  what the head cannot give; its refusals (`history_busy`,
  `history_reclaimed`, `beyond_head`, `not_a_position`) are data. No write
  is sent so: a typed write's own `as_of` goes with its frame to the head,
  and any other write given one is refused -32602 before a frame is made.
  The `help` topic `READING AT A POSITION` tells an agent the rest.
- **Short cards, the detail behind `help`.** A client cuts a long tool
  description or server instructions, so the instructions and each card
  say what an agent needs first: what the tool does, when to use it, its
  answers and the next step after each. The rest lives in the catalog's
  help store, which `help(topic)` answers whole: each rule under its
  heading in capitals (`HELD BURSTS`), and the full reference of each tool
  whose card ends `Full reference: help("<tool>").` `help()` lists the
  topics; a topic it does not hold is `isError`, naming them.
- **A text edit that keeps identity.** `replace_text {doc, old, new}` is
  the shell's `text.replace`, one call made of several of the shell's own:
  it reads a draft's content as text, finds `old`, which must stand exactly
  once, leaves standing what `old` and `new` share at either end, and
  replaces only the bytes that differ, by one `edit` — so every other byte
  keeps its identity and a link on it still follows. The edit is ONE
  commit: the old bytes removed and the new minted in their place land
  together or not at all, no layout of the draft is read for it and nothing
  is taken back. A stale edit and a refused one answer `refused`, nothing
  written; the call holds no line, and behind a held line of the agent's on
  the draft it is refused `held_lines`. The one answer that is no verdict
  is `answer_lost`, `isError`: the board's answer was lost, the same write
  asked again did not settle it and the change feed did not either, so the
  edit landed whole or not at all, and the agent reads the draft before
  editing it again. A published document is refused before any write; the
  raw `insert`, `delete` and `edit` stay offered.
- **Several positional changes in one commit.** `edit {doc, changes, as_of}`
  is the board's one operation of positional changes, in either of its two
  forms, one a call: each change removes `width` positions from `at` and
  puts in their place `values` it mints (`{at, width, values}`, the wire's
  `edit`, passed through) or `ispans` it places by identity (`{at, width,
  ispans}`, each ispan `{origin, i_start, width}` — existing content, nothing
  minted), every position counted in the draft as it stands at `as_of`, and
  the board lands all of them or none. A call whose changes place ispans is
  sent as the wire's `set_arrangement`, the same operation under the name a
  frame placing ispans is sent as — one frame, one commit, one
  `set_arrangement` row on the feed — so an agent moves, restores or
  transcludes several stretches at once. A call mixing the two forms is
  refused at the adapter's door, and so is `base` or `merge` on the placed
  form: a merge's landing, which sends that frame with those terms, stays
  `merge_compose`'s, as its take-backs stay `merge_undo`'s,
  `merge_withdraw`'s and `restore_text`'s. Neither form is a burst, neither
  is held, and each is refused `held_lines` behind a held line of the
  agent's on the draft. No `set_arrangement` tool is offered: the placed
  form is its one way in.
- **Several edits in one call, answered with the lines changed.**
  `edit_text {doc, edits: [{old, new}, …]}` is the shell's `text.edit`:
  every pair's `old` must stand exactly once in the draft as the pairs
  before it leave it, every pair is checked against one read before the
  write, each is made as its minimal changes, and all of them land or none
  — they are sent as one `edit`, one commit. Its result is the shell's
  answer on one line, then, where the call
  landed, the lines it changed, one row a line as the shell spells it: `+N`,
  a tab and the line for a line holding a changed byte, a space, the number
  and the line for the lines around it, `-` and a tab and `(N bytes removed
  here)` where whole lines went, `--` between rows whose lines do not
  touch. `answer_lost` is `isError`, as `replace_text`'s is; a member of a
  pair other than `old` and `new` is refused before any call.
- **Whole lines moved by identity.** `move_lines {doc, first, last?,
  before?}` is the shell's `text.move`: the lines `first` to `last`, both
  included, move to stand before the line `before`, or at the end of the
  text, by one `rearrange` about the positions the lines start at, typed
  against the call's own read of the draft — so no byte is minted, every
  byte moved keeps its identity, and a link on it still follows, where
  lines removed and typed again leave their links behind. Lines are
  counted as `line_numbers` counts them; a line the draft does not hold
  answers `refused`, `no_such_line`, and a draft that changed under the
  call `arrangement_moved`, each with nothing written. Its result is the
  shell's answer on one line — the lines as asked, where they now stand,
  the cuts sent and the commit — then the moved lines `+N`, the lines
  either side of them, and one `-` row saying where they left. `held` is
  `isError`.
- **A mark, and the diff since it.** `mark_text {doc}` is the shell's
  `text.mark`: a private document of the session's account holding the
  draft's whole content by identity — one `copy`, no byte minted — with one
  link typed `marks` saying which draft it marks; its answer names the
  mark, to pass as `since`. `diff_text {doc, since, stat?, hunk?}` is the
  shell's `text.diff`, which writes nothing: what changed in the draft
  since a document that holds its content by identity — a mark, the version
  it was staged from, a document it copied from — told by identity, so a
  block moved shows as moved and text typed again is said re-typed; both
  texts are mapped first through the correspondence records the
  publications left, each draft's read in its owner's account — the
  person's, or another account's whose draft they hold words of — so words
  a publication re-minted pair with `since` and only real edits show.
  Its result is the shell's answer on one line — the positions shared, the
  bytes new, gone and moved, the lines added, removed and moved, the notes
  — then the hunks, one row a line: each under `@@ -a,b +c,d @@`, ` N`
  unchanged, `-N` gone, `+N` new, `>N` moved here, `<` where moved lines
  left; `stat` answers the counts alone, and `hunk` goes on from
  `next_hunk`. A mark whose link did not land answers `partial`, and one
  whose copy's line stays held `held`, each `isError`.
- **A past state made current, by identity.** `restore_text {draft, at,
  as_of}` is the shell's `history.restore`: the draft's state at the
  position `at` made current by ONE `set_arrangement` naming no base and no
  merge, so the old words come back as the very bytes they were and the
  links on them with them, where text typed again is minted anew. It takes
  back every change made since `at`, the agent's own and any other hand's,
  and words published since come back as the published words they became.
  The write is typed against `as_of`, the agent's own state of the draft:
  a draft changed past it is refused `arrangement_moved`, as data, nothing
  changed. Its result is the shell's answer, `{draft, at, position, as_of,
  marker}`: `position` the write's commit, the agent's next typed state, and
  `as_of` a position the draft stood at before the write, so `restore_text
  {draft, at: as_of, as_of: position}` puts it back. The shell's own
  refusals — `merge_refused` (`not_past`, `history_reclaimed`,
  `not_a_position`) and `held_lines` among them — are `isError`, nothing
  sent. A state holding words of a document the agent may not read is
  refused `merge_refused` `window_withheld`, `isError`, nothing changed: it
  names that document and the positions of its words in the state, the
  draft as it stood at `at`; the state is put back once the document is
  shared with the agent, and another such document may then be named.
- **A merge, landed in a draft and published from it.** `merge_compose
  {doc, alternative | draft | fork, into?}` is the shell's
  `merge.compose`: the published document's head merged with ONE side —
  a daughter of its chain, a draft of the owner's account whose recorded
  base is a version of `doc`, or another account's fork whose recorded
  base, else its source, is one — a landing into a fork its owner staged
  moving that base — a draft of the owner's account given as `fork` refused
  `base_unknown` with reason `fork_of_owner` — and the merge landed, at
  its defaults, as the whole arrangement
  of `into` or of a fresh draft staged from the head, by one write; its
  answer is the gap report, and composing again re-opens the draft,
  recording a landing no merge record names, and reading each gap's
  state off it — save at a fork changed since the
  landing, which is composed again on the head and lands over the draft,
  what was settled at a gap that is as it was kept. Whatever a landing
  takes out of a draft is told under `put_aside`, with its words: first
  that `merge_undo` puts it back until something else is written there,
  then the `restore_text` that does after that. Of a merge that is public
  already the answer names the version it went into, and no gap is asked. A
  fork composed by its own owner lands in a fresh draft of theirs staged
  from the head, re-basing it for the document's owner to merge; the fork itself as `into` takes the merge at any head
  where its owner staged it, and where a `version` minted it is refused
  `fork_base_moved` unless its source is the head. With no `into`, a
  merge that landed in a draft of the agent's no merge record names — a
  call cut off before its record — is refused `merge_refused`
  `landing_begun` naming the draft, nothing staged: naming that draft as
  `into` re-opens it with its record.
  A gap that nobody settled is open, and nothing publishes a merge with
  one: not `merge_land`, and not `publication_confirm` of the draft, of a
  part of it or of another draft that its words were brought into, wherever
  they were quoted there; nor does a merge whose private side brings it. A
  quoted place is open where the two changes stand together as the merge alone
  has them, words that a side took out among them. One side's own line that is
  quoted to where the other's change is not beside it goes out, and so do a line
  that both sides left alone and a place that was settled before. Each
  answer that meets one tells it whole under `unsettled`, so that the agent
  can decide by that alone: what stood there before, what each side has and
  whose it is, how it reads merged, each choice with what it would make of
  the place, and the calls that settle it. `merge_compose` with
  `resolutions` and the report's `as_of` lays an answer in the draft; an
  edit of the draft that leaves another of the gap's choices there, or the
  agent's own words, settles it too, and one that only moves the words of both
  sides does not; `as_it_reads` takes what stands there. A gap of another merge,
  which a side brought or the draft quotes, offers the answers alone that the
  words hold already.
  An answer to a report that the head or a side has changed since is not
  taken. Words both sides added alike at one spot are kept once, the
  other side's copy staying in that side with any links on it: both
  answers name each such place in `deduped`, and a `resolutions` choice
  there, or at an `anchor` gap, is refused `malformed_args`, the rules
  having placed it.
  `merge_land {resolutions?, as_of?, into?, answers?}` is the shell's
  `merge.land`: the merge that `into`, its draft, and `as_of`, the report that
  the agent read, name. Tasks that share this adapter share its session, so the
  one named goes out whatever another task composed meanwhile, and no other; a
  call that names none is taken only where one merge alone was ever asked for
  since the adapter was started, and else refused `which_merge`, `isError`,
  nothing sent. The draft is published through the publication family's one signed write with
  the supersession claim on the daughter — none at the draft or fork
  side — then the merge record, every window part — at the fork side the
  fork's own words — answered by the agent or the landing refused
  `window_parts_owed`. With a gap open it is refused `unsettled_gaps`,
  nothing sent. A `resolutions` choice records only what the
  draft holds: one it does not hold, read off the draft at every call
  while the choice stands, is named in `not_taken`, nothing sent. Every
  other gap the rules left is recorded as the words published hold it, by
  whom an answer on record names, and a `moves` gap
  with spots whose words the draft holds elsewhere than the composition
  placed them is refused `merge_refused` `gap_edited`, nothing sent:
  compose again.
  `merge_undo {}` takes a landing back, `merge_withdraw {draft}` takes a
  merge out of a draft and keeps its words, and `merge_undo {draft,
  withdrawal}` puts it back, each by one write. The composition lives with
  the session: after a board restart `merge_land` and `merge_undo` answer
  `no_merge`. The board's verdicts — `arrangement_moved`, and the shot's
  `supersede_refused` race — are data; the shell's own refusals,
  `base_unknown`, `which_merge`, `no_merge`, `nothing_to_undo`, `window_parts_owed`,
  `other_panel` and `held_lines` among them, are `isError`.
- **What is published is public for good, and that is said first.** The words at
  the start of a session say it, and the card of each tool whose write can land in
  public: no act of skep's takes it back, the agent's, its owner's or that of whoever
  runs the board. The two that publish tell the agent to put what it was answered to
  the person who told it to, where that person is there, and to wait for their word;
  nothing checks that it does. The help topic PUBLISHING says what can still be done
  afterwards.
- **A write on published words is told to be hopeless.** Each tool that changes a
  text answers it there, or in another account's document, with `never_lands`: why
  it never goes through, and what does what was meant. A burst is held as every
  refused one is, so its answer also has the `resolve` that takes the line away,
  since each later burst waits behind it.
- **A draft that changed is told before it goes out.** A draft published whole
  goes out as it stands at the confirm, and never with words the agent was not
  told of. Where it changed since, by the agent's hand or another's, the next
  `publication_open` on it says so in `restated`, or `publication_confirm`
  answers `restated` and sends nothing: `added` names each stretch it gained by
  its place, its width and the document its words were written in, never by the
  words. The confirm after that publishes. A part chosen by `selection` goes out
  as it was chosen, and `not_chosen` in each answer names the words of the draft
  that are not in it. `merge_land` tells what was put into the draft beside the
  merge, or what a part leaves of the merge, before it lands.
- **A draft makes one page**, but in two cases, both of a draft with nothing typed
  in it, which only quotes: two requests for it on their way at one time, and one
  that only another draft's publication named beside its own, of which the board
  keeps nothing. Every other that went out, by this session, another or
  another program, is not made into another page, whatever was done to it since.
  Opened with `mint` its panel carries `already_published`, and its confirm is
  `refused` by that arm: the page and the version that hold its words, each
  stretch of the draft that they lack, and `ways`, the calls by which what is new
  goes out as the page's next version or, for a text that holds no word of it, gets
  a page of its own. Where the board cannot tell whether a draft went out, the
  opening or the confirm is refused `gone_out_unknown` (`isError`), nothing sent.
- **A yes names what it is to.** Each opening, each count and each `restated`
  answer carries `statement`, a name no other ever has, and `draft`.
  `publication_confirm {statement}` publishes that draft and no other, whichever
  panel stands. A name that is not its draft's newest, or none, publishes nothing:
  `refused`, arm `other_statement`, with what became of it. After an answer that was
  lost, the same confirm looks for the version first and gives its address where it
  landed, with `lacks`, each stretch that the draft has gained since; while the board shows none, the answer says that it may still land.
- **A secret in the words is reported, not published.** What
  `publication_confirm` and `merge_land` would publish is looked through on
  this machine first. Where it holds a private key, a service's token, an
  address with a password or a key of this store's, or something in it could
  not be judged, nothing is signed or sent: the answer is `refused`, arm
  `leak_gate`, `isError: false`, each match by its kind and its place and
  never the secret. That answer alone opens with a block of plain text ahead
  of its JSON, which tells the agent to report it first to the person who
  answers for it, and that what is done next is that person's to say. The log
  gets one line for it, the tool with each kind and place, and no word of the
  secret, no hash and nothing of how it was known.
- **A value its owner let pass is said, ahead of the send and after it.** The
  owner of the account lets one exact value past that check by a line of their
  own, which `skep allow` writes at a terminal; no tool here writes one, or takes
  one back. The first `publication_confirm` or `merge_land` that meets such a
  value sends nothing and answers `restated` with `let_pass`: each value's kind,
  its place and `by`, the line's address, and beside it `not_looked_into`, the
  words the board withholds. The next one sends, and its answer has both again,
  and `none_found`, the sentence where nothing was found and `null` where
  something was let pass. A send whose answer was lost says the same once it is
  found to have landed. The agent is asked no report of it; the log gets one line,
  for the person. A line that was taken back stops the value again, in a call
  under way too.
- **A refusal as a result.** The board's verdict on a frame comes back as
  data, `isError: false`; `isError` means the shell could not get the
  board's verdict — among the causes, a board not answering and a frame the
  shell refused itself, nothing sent — or `fetch` declined a file, or
  `help` was asked a topic its store holds no text for, or a
  `replace_text`, an `edit_text`, a `move_lines` or a `mark_text` left a
  line held or landed in part. A
  call the adapter will not run is no tool result but a JSON-RPC error,
  `-32602` under the request's id: a tool outside the catalog, an argument
  an adapter tool does not take, a member of an `edit_text` pair the shell
  would ignore, and a request whose line holds a lone surrogate escape
  (`\uD800` to `\uDFFF` with no partner), which JSON writes and UTF-8 text
  cannot carry. A line that is not JSON is answered `-32700` under id null,
  and so is one whose id itself holds such an escape.
- **The session's life.** A board restart is met by the shell's silent
  re-open, and a call that met it is reissued under the re-opened session,
  so the agent sees nothing of it — save a burst that met it at its own
  dial, or at the shell's read after the board refused it
  `arrangement_moved`, which the shell holds (`held`, cause `session_died`,
  as data) and sends under that session itself. A death the shell does not
  re-open — the key retired, the prefix blocked, the account seeded, a
  re-open the board refused — stops the process with one plain line on
  stderr, as does the board's refusal of the session the adapter opens
  once a board that stopped answering answers again: the person stops an
  agent by retiring its key, and the adapter's end is what the agent's
  client sees. A sign-in the board did not accept at either open (`busy`:
  the board busy, or a third party evicting its nonces, transient either
  way) lapses the session instead, and a later call opens one. A board that
  stops answering once the adapter serves refuses each call `unreachable`,
  and the adapter stays up; one not answering at its start stops it, exit
  1: start it again once the board answers.
- **No person at the seam.** The shell is opened with the refusing arm:
  every SECRET and CONSENT moment would be refused `person_required`, and
  no ceremony tool is offered (no `keygen`, `fingerprint`, `claim`,
  `enroll`, `bind`, `recover`, `rotate`, `retire`, `handoff`, `accept`);
  nor `upload` or `restore`, whose media walk the shell does not reach
  yet (skep #502). Nor does `search` take `opts.reindex`: the index's
  refresh, the person's act, re-reads every document the index holds while
  the call waits; the index follows the board's commits without it. A merge
  is the agent's: a gap it settles, by an edit a re-open reads or by an
  answer in its `resolutions`, is recorded `resolved_by: "agent"`, and
  `merge_undo` is typed against the write it takes back — the landing, or
  the withdrawal — so any change since, the agent's own among them,
  refuses it `arrangement_moved`, nothing wiped, where a person's editor
  takes the person's later changes back first.
- **One call at a time.** Calls are served in arrival order, one at a time;
  a `fetch` of a large file, up to its body's deadline, or a `search` while
  the index is building holds the calls behind it, and the log says their
  wait. Stdin's end is the clean exit: the shell's stop closes the session
  at the board and saves the index, and the log says how long it took. A
  signal ends the process with neither — the session then lives on at the
  board until it restarts.
- **Deliberately dependency-light** — the shell's core, `skep-client` for
  the types the shell's surface names, the inert rendering a key's label
  and every log line take, and the plaintext warning the start says, and
  `serde_json`; the stdio framing, the log's writer, the type sniff and the
  base64 are this crate's own.

Each rule above is stated in full where its reader looks: what an agent is
told — every tool's arguments and answers, the held bursts, which refused
writes may still have committed, the fetch's cap — in the catalog
(`tools.json`): what it needs first in the instructions and the tool
descriptions, and the rest in the help store the `help` tool reads by
topic; the rules the code keeps, in the crate doc (`src/main.rs`).

## Settings

Every value the adapter runs with is read once, at its start — a change
takes a restart, and nothing re-reads one mid-run — save the store's key,
which the shell selects anew at each session it opens. A flag beats its
variable, and the start says so where the variable is set beside it to
another value; a variable set empty is unset, as the `skep` command reads
the same variables; a value that is not UTF-8 text is refused by name. Each
setting's refusal is exit 1, naming the setting as it was given, and the
start's `settings:` line names every setting in force and where it came
from. `src/main.rs`'s unit suite (`src/tests.rs`) holds each row's
spelling to the parse's and the figures it states to their constants, and
`tests/it/tidy.rs` holds every variable the source reads to a row here.

| setting | variable | default | checked | said at start | read | what it sets |
|---|---|---|---|---|---|---|
| `--board` | `SKEP_BOARD` (`skep` reads it too) | none: required | a canonical `http://` origin, an `https://` one refused, before any dial; one the board signs sessions for, at the session's open (`origin_state`) | the `settings:` line; the board line; the plaintext warning, off this machine's loopback | once, at start | the board, by one of its `--origin`s as written ([RUNBOOK.md](../../RUNBOOK.md) §3), the origin the agent's key is bound at: the adapter signs for the origin it dials, so a tunnel serves only where its local end is such an origin, and a hosted board, which signs its `https://` origin alone, is out of its reach |
| `--dir` | `SKEP_KEYSTORE` (`skep` reads it too, defaulting it to `~/.skep`; this adapter never does) | none: required | a directory that stands, that this process can write, and that no other adapter holds — waited for up to 30 s — before any dial; the store's key for the principal, before serving (`no_key`, `store_unreadable`) | the `settings:` line, as an absolute path; the signed-as line; a warning where it is the person's own `~/.skep` | at start, and the store's key again at each session the shell opens | the key store — `keys/` and `bindings`, the agent's key and its binding — and beside them the shell's search index (`index/`) and held bursts (`held/`), and `skep-mcp.lock`, whose lock keeps it one adapter process's; never a running `skep-dev serve`'s, which takes no such lock: a second shell over one directory finds its index `busy` and, where the other holds the board's held store, has every write at that board refused `another_window`, nothing held — each said in its log, and the held store's state answered by this adapter's `session_info` as `another_window: true`. The index persists across runs, built from scratch in a fresh directory, `search` and `places` answering `state.arm` `building` meanwhile |
| `--principal` | `SKEP_PRINCIPAL` (`skep` reads it too) | none: required | an integer from 0 to 2^53 − 1, before any dial; one the board seats, at the session's open (`not_registered`) | the `settings:` line; the signed-as line | once, at start | the principal the session acts as |
| `--tools-file` | — | the embedded catalog | read whole and held to this binary's dispatch, before any other setting | the `settings:` and serving lines, by its absolute path; a line where its text differs from the embedded catalog's | once, at start | the catalog every agent is told: the instructions, each tool's name, description and schema, and the help store the `help` tool reads by topic |
| — | `SKEP_COMMONS` | unset | the commons' address, `1.1.0.1.0.1`, alone, before any dial | the `settings:` and serving lines | once, at start | the commons sentence the server instructions end with, pointing agents at the document whose subspace 3 names every link type |
| — | `SKEPD_URL` | — | never decoded | a line where it is set | never | nothing: no longer read |
| — | `HOME`, else `USERPROFILE` | — | — | the warning, where the store is the person's own | once, at start | where the person's own store, `~/.skep`, is, which the start compares the store with |
| — | `HOSTNAME`, else `COMPUTERNAME` | `dev-machine` | — | — | at the shell's open | an anchor box's default name, which the refusing arm never asks for |

`--version`'s commit is the build's `SKEP_GIT_SHA`, compiled in: `unknown`
where the build set none, as a developer's own `cargo build` does;
`scripts/release-pack.sh` sets it for a release. `--version` and `--help`
answer before any setting or stdin is read. The process exits 0 at stdin's
end or a closed stdout, the session closed at the board; 1 at a refusal
before serving or a stop while serving; 2 at a usage error; 101 at a panic,
a bug said in one line of the log.

Not settings: the pins, carded constants a rebuild alone moves, each stated
once at its home — the fetch's cap and deadline (`MAX_FETCH_BYTES`,
`FETCH_DEADLINE`, `src/media.rs`); the wait for a session the shell ended
(`SETTLE_WAIT`, `src/shell.rs`); the slow-call bound (`SLOW_CALL`,
`src/server.rs`, skep-client's `IO_TIMEOUT`) and the revision `initialize`
answers where a client names none (`FALLBACK_PROTOCOL_VERSION`); the start's
wait for a store another adapter holds (`STORE_WAIT`, `src/main.rs`); the
log's queue, line and stall bounds (`QUEUE_BYTES`, `LINE_BYTES`,
`DRAIN_STALL`, `src/log.rs`); skep-client's dial bounds (`CONNECT_TIMEOUT`,
`IO_TIMEOUT`); and skep-shell's own — the text edit's bounds among them, the
largest draft it reads and the most new text one edit inserts
(`MAX_DRAFT_POSITIONS`, `MAX_NEW_BYTES`, its root's).

The log is stderr: every line opens `skep-mcp: ` and the moment it was said,
RFC 3339 UTC to the millisecond, as the daemon's own lines do, and the first
names the version the run began with and its process id. The lines of the
session's life name the session by its reference, as the shell's own lines
and the refusals an agent is answered name it. A call whose wait behind the
calls read before it and its own hold of the loop together pass a dial's
read bound is said with its tool, its request's id, its wait and its hold —
a harness's timeout counts both, from the moment it sent the request — and
a stop with its own wait; the clean stop's line says what the loop answered,
how much of the run it was busy and the longest a request waited, and the
next line how long the shell's stop took, its save of the index growing
with the index. A publication that the check for secrets stopped is one line,
by each match's kind and place, and so is one that gave out a value its owner
lets pass, with the line. No line quotes an answer's text — the client's refusal of
an answer it cannot parse names the parse error and the answer's length, and
the line is cut there — and none runs past four kilobytes. A harness may read the log or leave it: a reader that stops
reading never holds the adapter up — the lines it leaves are dropped, and
the next line it takes says how many went, at the moment the first of them
was said.

## Starting it from an agent app

The MCP client configuration names the binary, its arguments and its
environment — for a board at the daemon's default port, a store under
`/var/lib/agent/skep` holding the agent's key, acting as principal 7:

```json
{
  "mcpServers": {
    "skep": {
      "command": "/usr/local/bin/skep-mcp",
      "args": ["--board", "http://127.0.0.1:8642", "--dir", "/var/lib/agent/skep", "--principal", "7"],
      "env": {}
    }
  }
}
```

The same three settings may ride as `SKEP_BOARD`, `SKEP_KEYSTORE` and
`SKEP_PRINCIPAL` in `env` instead. The store holds the key the agent
signs with — generated and enrolled by the person at their own client
(`skep keygen`, `skep enroll`, `skep bind`), who stops the agent by
retiring it (`skep retire`).

A binary crate; pair it with a running [skepd](../skepd).

## Running it

**Start.** One origin names the board in three places, character for
character: the board signs sessions for it (its `--origin`,
[RUNBOOK.md](../../RUNBOOK.md) §3); the agent's store binds its key at it
(the person's `skep keygen --dir <store> --payload` in that store, `skep
enroll` of the record from the person's own device, and `skep bind --dir
<store> --board <origin>` with the reply); and the harness runs `skep-mcp
--board <origin> --dir <store> --principal <n>`. The start is done when the
log says `signed as principal …` and `serving … tools`; a refusal before
then is one line naming the check that did not hold, and exit 1 — a board
that does not answer then among them, which a start does not wait out:
start the adapter again once the board answers.

**Stop.** The harness closes stdin and waits for the exit. The clean stop
closes the session at the board and saves the index: seconds where the
board answers or is gone, up to about a minute and a half where it accepts
the connection and then stops answering — the close and the feed's last
read each held to skep-client's exchange deadline — and longer as the index
grows, its save rewriting the index whole. The log says how long each stop
took: the figure to set the harness's grace before a signal by. The stop
says what it leaves: the bursts held, those the shell could not write to
its held file (answered `unwritable`, kept in memory alone and gone with
the process), and any burst settled at this run whose `done` the device
refused, which the next start lists as held again. A signal
ends the process at once: its held bursts are already on disk — save one
the shell answered `unwritable`, kept in memory alone and lost with the
process — the session lives on at the board until the board restarts, and
the index resumes from its last save. The person stops an agent for good by
retiring its key (`skep retire`); every start over that store is then
refused `retired`.

**Restart.** Stop it, then start it over the same `--dir`: the held bursts,
counted at the start, and the index carry over. A start over a store
another adapter still holds — a predecessor still stopping — waits up to
30 s for it to end, and is refused after that: a predecessor finishing a
fetch, or stopping at a board that accepts the connection and does not
answer, can take longer — end it by a signal, and start this one again.

**Upgrade.** Stop it, replace the binary, start it. Write any `--tools-file`
afresh from the new release's `tools.json`: the start refuses one whose
tools are not this release's, and says so of one whose text differs. An
older release over a store a newer one wrote leaves the newer index and held
file as found, each said at the start, until the newer release runs there
again.

**Back up.** Copy the store with the adapter stopped. `keys/` and `bindings`
are the agent's key and its binding: a copy of `keys/` is a copy of the
agent's signing key, and the person remakes both where they are lost.
`held/` is the one state only this adapter holds: put back, the shell reads
each document's changes before it resends a line, and a line whose document
moved waits on the agent's `resolve`. `index/` is rebuilt from the board and
needs no copy, and `skep-mcp.lock` is the running process's.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](../../LICENSE-APACHE))
- MIT license ([LICENSE-MIT](../../LICENSE-MIT))

at your option.
