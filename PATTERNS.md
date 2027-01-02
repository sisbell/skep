# Patterns: the rules the code keeps

This file holds skep's rules of MECHANISM. Each says what every site of a
kind must do, and what one component does for all of them. Each rule has
a number, so a brief can cite it and a check can hold a change to it. A
rule that turns out wrong is never worked around. The change that meets
it proposes the fix in its report. The owner changes the rule here, with
the reason in the commit.

The rules of LAYOUT stay in `ARCHITECTURE.md` §Rules that hold across
files, and are not repeated here:
- crate dependencies point down;
- inside `skepd`, imports point down;
- the daemon writes only its own files;
- tests live beside the code they test.

What `AGENTS.md` binds (where a test module lives) and what
`CONTRIBUTING.md` binds (commits, issues, doc comments) stay theirs too.

A rule gets in when it already binds more than one site. That means two
or more callers, files or crates that must keep it today. Or it means a
class of three or more issues that one mechanism would close. A cluster
of same-kind issues is one investigation, and its record ends with the
rule's sentence. The change that builds the component lands the rule, the
component and its test in one commit. The issues it closes are listed on
the rule. A discipline one module keeps for itself is that module's doc
comment, not a pattern, until a second site must keep it.

Each rule is one bullet. It says what must hold, then carries three
lines:
- **Holds it**: the component, by crate and module;
- **Checked by**: the test that enforces it, or "no test yet" and what one
  would check;
- **Closed**: the issues the component closed, and "open:" the ones the
  rule would close when its remaining sites move.

A **Holds it** line names each module by its crate path, such as
`skep_util::file`. It names a file or a folder by its path from the
repository's root, and a feature by its name. What stands inside a
module, such as a function, a type or a file's name, is named in
parentheses after it. A **Holds it** or **Checked by** line too long for
one sentence is a list, one bullet to a module or a test file. A test
holds every rule to this form, and every sentence here to a bound on its
words.

Skep's prefix is `SP-`. `P-n` and `D-n` are the design repository's, and
`FP-n` the frontend's. A bullet that descends from one says "from" it at
its end.

## Files and their tails

- **SP-1 Durable before acknowledged.** A write is on disk and synced
  before anything is answered, installed or named over it. The journal
  appends and syncs before it installs the root readers load. A blob is
  synced before it is named, and leased before it is answered. A held
  line is synced before `held` is answered. A file is synced before its
  rename. A crash after an answer loses nothing the answer promised.
  **Holds it:** `skep_kernel::journal` (the writer's commit), `skep_blobs::store` (the finish), `skep_shell::held`, `skep_util::file` (`publish`, `write_once`), `skep_core::commits::sidecar` (the record between a commit and its ack).
  **Checked by:** `crates/skepd/tests/it/hazard.rs` (`e_acked_writes_survive_sigkill`, `e_blob_acked_puts_survive_sigkill`, `g_disk_exhaustion_stops_acks_before_durability`); `crates/skep-blobs/tests/it/finish.rs` (`a_failure_at_each_step_of_the_finish_leaves_what_the_order_promises`); `crates/skep-shell/src/held/tests.rs` (`an_appends_line_is_on_disk_before_its_answer`).
  **Closed:** #3, #27, #545.
- **SP-2 A whole file lands by a rename, never a write in place.** A file
  that is replaced whole is written to a temp beside its name and synced.
  It is then renamed onto the name, and the directory is synced. A kill at
  any step leaves the name whole or absent, never half. A name that stands
  is never written over: what must move aside takes the first free name.
  **Holds it:**
  - `skep_util::file` (`publish` for a new file; `publish_by` for a rewrite through the caller's twin). Those callers are the blob logs and the daemon, each with its twin (`<name>.compact`). Where the directory's sync fails past the rename, the file is left standing.
  - `skep_kernel::checkpoint` (the temp and the rename)
  - `skep_kernel::journal::scan` (the keep's names)
  - `skep_blobs::store` (the install and the finish)
  - `skep_core::commits::sidecar` and `skep_core::commits::feed::derived`
  - `skep_shell::held` (the aside)
  - `skep_client::search::directory` (the save and the aside)
  - `skep_resolve::mirror::base` and `skep_provision::whole`

  **Checked by:**
  - `crates/skep-util/src/file/tests.rs` (`publish_at_each_step_of_a_kill_leaves_the_name_whole_or_absent`)
  - `crates/skep-blobs/src/jsonl/tests.rs` (`a_compaction_that_fails_before_its_rename_leaves_the_log_as_it_was`)
  - `crates/skep-blobs/tests/it/reopen.rs` (`a_half_written_compaction_twin_is_never_read_in_place_of_its_log`)
  - `crates/skep-core/src/commits/tests.rs` (`a_landing_cut_between_its_rewrites_leaves_the_region_to_walk_again`)
  - `crates/skep-shell/src/held/tests.rs` (`a_misplaced_file_is_moved_aside_without_overwriting`)

  **Closed:** #16, #27, #418, #431.
- **SP-3 Every line file goes through one tail module, and a torn line
  is only ever a file's tail.** A line file is one a process writes line
  by line and reads back after a crash, a kill or a refused write. A log,
  a store's listing, a held queue and a bindings file are line files. Each
  is read, appended, written once, published, removed and listed through
  the one tail module. A line and its newline are one write, where the
  last whole line ends. A write that fails is cut back to the whole lines.
  Where the cut fails too, the file takes no append until it is rewritten
  whole. A crash's tail, the bytes of one line with no newline, is cut off
  or closed by a mark at the next write. So no line is ever written after
  bytes no reader reads. The parse of a line and the policy for a whole
  line that does not read stay the caller's. So do what is kept beside the
  file, every word said and the directory's lock. The modes are handed in.
  **Holds it:** `skep_util::file` (`read_lines`, `LineReader`, `Appender` with `cut`, `append_by_telling` and `sync_handle`, `write_once`, `publish` and `publish_by`, `keep_beside`, `remove`, `stale`). `skep_client::search::directory` keeps a save of its own. The module's callers:
  - `skep_client::store` (the key files, the bindings file)
  - `skep_client::ceremony::backup` and `skep_client::ceremony::import` (the anchor files)
  - `skep_client::ceremony::recover::loss` (the removals)
  - `skep_shell::held`
  - `skep_blobs::jsonl` (the two blob logs)
  - `skep_core::commits::sidecar` (the commit log)
  - `skep_core::commits::feed::derived` (the four derived files and the attest store)
  - `skep_cli::dev::manifest`

  **Checked by:**
  - `crates/skep-util/src/file/tests.rs` (`every_torn_tail_is_cut_at_the_next_append_and_reported`, `a_failed_append_is_cut_back_to_the_whole_lines`, `remove_answers_gone_absent_or_the_failure`, `write_once_makes_a_new_file_and_removes_what_a_failed_write_made`)
  - `crates/skep-client/src/store/tests.rs` (`an_unfinished_key_file_is_named_by_the_listing_and_swept_by_the_next_generation`, `a_bindings_file_in_another_encoding_is_faced_as_the_bindings_files_own`)
  - `crates/skep-shell/src/held/tests.rs` (`a_file_with_no_whole_header_line_is_read_as_fresh_and_headed_by_the_next_line`, `a_held_file_the_compaction_cannot_remove_is_kept_and_appended_on`)
  - `crates/skep-blobs/src/jsonl/tests.rs` (`a_failed_append_is_cut_back_off_the_file`, `a_failed_cut_back_stops_the_log_until_a_compaction`)
  - `crates/skep-core/src/commits/feed/window/tests.rs` (`the_cursor_names_each_lines_byte_and_stops_at_a_torn_line`)
  - the callers, held to the module by a source check in the `tests/it/tidy.rs` of `skep-blobs`, `skep-core` and `skep-cli`. Each refuses an `OpenOptions` append or a `create_new` outside the module, a test module or the test-hooks gate. The blob store's check allows its hard-link probe alone. `skep-client` and `skep-shell` have no such check yet.

  **Closed:** #418, #419, #545, #584, #585, #587, #589, #610, #611, #619, #623. From P38.
- **SP-4 The journal halts on damage and cuts only a crash's tail.** The
  journal is the truth, so its open destroys nothing unsaid. A tail that
  one interrupted append leaves is cut, and said once. These are refused
  as damage until the operator accepts the cut by name:
  - a tail that is not a crash's;
  - an intact marker committing nothing;
  - a frame that does not decode;
  - a run longer than one transaction.

  Once the operator accepts that cut, every byte it takes is kept beside
  the journal first, durably. No position the tail claimed is handed out
  again. Every refusal precedes the cut.
  **Holds it:** `skep_kernel::journal::scan` (the classes, the keep, the cut), `skep_kernel::kernel` (the open's order, the floor), `skepd::tools` (the inventory refuses a damaged copy).
  **Checked by:** `crates/skep-kernel/src/journal/scan/tests.rs` (`a_keep_that_fails_cuts_nothing_and_leaves_no_copy`, `an_intact_frame_no_torn_write_leaves_is_counted_where_the_tail_holds_it`); `crates/skep-kernel/src/kernel/tests.rs` (`a_chain_break_halts_the_open_and_the_history_read_and_cuts_nothing`); `crates/skep-kernel/tests/it/hazard.rs` (`a_torn_journal_tail_recovers_to_the_exact_boundary`).
  **Closed:** #409, #486, #487, #488, #490, #491, #503.
- **SP-5 A derived or honest-null log keeps what it cuts, says it, and
  serves.** A log the journal can rebuild, or whose loss is a null answer,
  never halts the board. Whole lines its open cannot trust are kept beside
  the file, under one naming rule, durably, before they are cut. The cut
  is said as a failure, with the file, the last trusted position and the
  bytes. The open that kept a file names it, and so do every later open,
  the inventory and the standing line. Each names it until the operator
  removes it. And the log serves.
  **Holds it:**
  - `skep_util::file` (`keep_beside`, then `Appender::cut` at the open after the keep). The kept file's name (`{file}.cut-{byte}`) is never over a standing name. The file is written and synced, then the directory synced. A half-saved kept file is left standing.
  - its callers `skep_core::commits::sidecar`, `skep_core::commits::feed::derived`, `skep_core::commits::feed::attest` and `skep_blobs::jsonl`, each wording its own line
  - `skepd::tools` (the kept files listed) and `skepd::server` (the standing line)

  **Checked by:** `crates/skep-core/src/commits/sidecar/tests.rs` (`dropped_lines_are_kept_beside_the_file_under_the_next_free_name`, `a_cut_past_a_damaged_line_names_the_whole_lines_it_takes`); `crates/skep-blobs/tests/it/reopen.rs` (`a_damaged_lease_log_is_cut_and_the_open_answers_the_whole_lines_it_took`); `crates/skepd/tests/it/open.rs` (`the_open_says_the_bytes_it_cut_off_a_torn_tail_once_and_nothing_after_a_clean_close`).
  **Closed:** #414, #424, #429, #441, #484, #489. From P22.
- **SP-6** merged into SP-3: every line file goes through one tail module.
- **SP-7 Every file is born owner-only through one builder.** Every
  directory and file a process makes is `0700` or `0600` on unix. The mode
  is set at creation, so the umask cannot loosen it. Where a crate makes
  many, they go through one builder for the crate. A program refuses to
  start on a data directory other users can read. It names the directory,
  the mode found and the act that fixes it, and repairs nothing.
  One kind is excepted: the files and the folders of a tree that an export
  writes. They are a project's own, and have the modes that git's checkout
  gives. That is what the person's umask leaves of `0666`, and of `0777` for
  a folder and for a file that may be run. A staged file has that mode from its
  making, behind a folder of `0700`. Every folder that skep keeps under
  `.skep-folder`, and `.skep-folder` itself, stays `0700`. Every file that skep keeps there
  for itself stays `0600`. A person's file set aside there keeps the mode it
  had.
  **Holds it:**
  - `skep_kernel::journal::segment` and `skep_blobs::blobs` (`dir_builder`, `file_options`)
  - `skep_util::file` (every file it makes, at the mode its caller hands in: the daemon's line files, the blob logs, the client's and the shell's files)
  - `skep_client::search::directory` and `skep_provision::statedir`
  - `skep_client::tree::dir` (`new_file`, `new_folder`, at the mode its caller hands in), and the four sites of the exception over it: `skep_client::tree::export` (`MadeFolders`), `skep_client::tree::export::stage` (`Staging::write`, `rid_of`) and `skep_client::tree::export::install` (`way_to`)
  - `crates/skepd/src/main.rs` (the loose-directory refusal)

  **Checked by:**
  - `crates/skep-kernel/tests/it/tidy.rs` (`every_entry_the_library_makes_is_born_through_one_home_for_its_modes`)
  - `crates/skep-kernel/tests/it/modes.rs` and `crates/skep-blobs/tests/it/modes.rs`
  - `crates/skepd/tests/it/modes.rs` (`every_directory_and_file_the_board_creates_is_owner_only_under_a_loose_umask`, `a_loose_data_directory_is_refused_before_the_open_and_a_tight_one_admitted`)
  - `crates/skep-client/src/store/tests.rs` (`generate_writes_once_under_the_modes`)
  - `crates/skep-client/tests/it/tree/export.rs` (`a_look_is_written_out_as_it_was_brought_in`) and `crates/skep-client/tests/it/tree/export/kept.rs` (`what_is_staged_and_what_is_set_aside_is_open_to_its_owner_alone`)

  **Closed:** #283.
- **SP-8 A refusal decidable by reading runs before the first write, and
  a halt cuts nothing.** An open or a start judges everything a read alone
  can judge before it touches the directory. That includes the command
  line, a held port, a link at a name it acts on and a log of another
  build. A refusal made after the first write names what that write left.
  **Holds it:**
  - `skep_kernel::kernel` (the open's order)
  - `skep_blobs::store` (the two read-only doors)
  - `skepd::server` (the start's order) and `skep_core::auth::blocked` (the list read first)
  - `skepd::tools` (the inventory's store judged ahead of the journal's open)
  - `skep_client::ceremony::import` (a typed path looked for before a question is asked)
  - `skep_provision::args` and `skep_provision::statedir` (a start refuses what would fail later)

  **Checked by:** `crates/skepd/tests/it/open.rs` (`a_misspelled_variable_stops_the_start_before_the_directory_is_touched`, `a_link_under_blobs_is_refused_before_the_engines_open_touches_the_directory`, `a_held_port_refuses_in_milliseconds_with_the_bind_line_and_creates_no_directory`, `the_registry_root_under_the_reclaiming_default_stops_before_the_directory_is_touched`); `crates/skepd/tests/it/checkpoint_settings.rs` (`the_registry_root_opens_under_never_alone_at_every_library_door`); `crates/skep-blobs/tests/it/reopen.rs` (`a_link_at_a_name_open_acts_on_fails_the_open_and_touches_nothing`); `crates/skepd/tests/it/tools.rs` (`a_copy_made_by_hard_links_is_refused_with_nothing_written_to_it_or_to_the_board`, `a_copy_whose_store_is_itself_a_link_is_refused_by_name`).
  **Closed:** #245, #381, #408, #484, #485, #1058. From P13.

## What is said, and by whom

- **SP-9 One door to the operator's stream.** Every line the daemon's
  crates write to stderr goes through the notice door. A line is prefixed
  with the program's name, timed on its head line, and carries its class
  word. It is put on a bounded queue that one thread writes in order. So a
  write never fails the work the notice is about, and never waits on it. A
  line a full queue cannot take is dropped, and counted on the next. No
  `eprintln!`, which panics on a lost reader, stands on the daemon's path.
  **Holds it:** `skep_util::notice` (`emit`, `emit_lines`, `drain`, `set_sink`); its callers in `skepd`, `skep_core` and `skep_media`; `skep_blobs` and `skep_kernel` write none (SP-10).
  **Checked by:** `crates/skep-util/src/notice/tests.rs` (`a_failing_write_fails_no_door_and_stops_no_later_line`, `a_sink_that_never_takes_a_byte_blocks_no_door`, `a_drain_gives_up_on_a_sink_that_takes_no_line_for_its_bound`); `crates/skepd/tests/it/open.rs` (`the_binarys_lines_survive_a_lost_reader_and_the_daemon_serves_on`, `every_line_of_a_served_open_carries_a_class_word_the_door_spells`). No test yet holds the three crates to the door. One would refuse an `eprintln!` or a `stderr()` handle under their `src/`, outside the binary's own exit lines.
  **Closed:** #175, #245, #303, #311, #404, #411; open: #472, #473.
- **SP-10 A library answers facts; the program that embeds it says
  them.** A crate below a program writes no stream. What its open found,
  repaired, cut, kept and freed is answered as figures and names. So is
  what each act did. The embedder says them once, in its own words.
  **Holds it:**
  - `skep_kernel` (the recovery and the landing's figures)
  - `skep_blobs` (the open's account, each log's reading, the inspection)
  - `skep_util::file` (every append, removal and listing answered)
  - `skep_search` (every refusal a disposition)
  - `skep_corpus`, `skep_git` and `skep_resolve` (every outcome a named value)
  - the sayers: `skepd::server`, `skep_shell::hold` and `skep_cli::terminal`

  **Checked by:** `crates/skep-blobs/tests/it/reopen.rs` (`the_inspection_reads_the_stores_as_they_stand_and_writes_nothing`, `what_the_open_found_absent_it_answers_made`); `crates/skep-kernel/tests/it/hazard.rs` (`a_torn_tails_cut_is_reported_as_the_bytes_above_the_last_committed_marker`); `crates/skepd/tests/it/open.rs` (`the_open_says_its_directory_first_and_its_recovery_with_the_kernels_figures`); `crates/skep-identity/tests/it/tidy.rs` (`src_reads_no_world_but_its_ctx`) for one crate.
  **Closed:** #188, #299, #378, #379, #387, #424.
- **SP-11 A standing condition is said at its edges.** A bound that
  refuses, a failure that recurs, a thread that dies or a bad state that
  stands is said at its edges. It is said once as it begins, and once as
  it clears after a hold-down. It is never said per request or per tick.
  While it stands, one line at a cadence names every standing state with
  its position or file. Nothing is said on a healthy board.
  **Holds it:**
  - `skep_util::permits` (`EdgeTracker`), held by `skepd::history`, `skepd::server`, `skepd::server::scan` and `skepd::server::listen`, by `skep_media::pools` and by `skep_core::auth::session`
  - the standing line in `skepd::server`
  - `skep_core::commits::head` (a refused head once per cause)
  - `skep_media::gate` (the floor's refusal and its lift)
  - `skep_shell::feed` (the stream once per outage; the board's state once per change, through `Holds::state_change`)
  - `skep_shell::hold::labels` (a refused read of an account's key labels once per cause, and once as it next succeeds)
  - `skep_provision::rates`
  - `skep_cli::dev::board` (a stall as it begins)

  **Checked by:**
  - `crates/skepd/tests/it/edges.rs` (`no_edge_pair_takes_the_unclassed_door_and_the_write_pool_has_one_door` and its ten siblings)
  - `crates/skep-util/src/permits/tests.rs` (`the_first_refusal_is_the_failure_edge_and_later_ones_inside_the_episode_are_none`)
  - `crates/skepd/tests/it/standing.rs` (`each_tick_says_one_line_carrying_every_standing_clause_and_none_once_the_states_clear`)
  - `crates/skepd/tests/it/volume.rs` (`a_write_refused_at_a_full_volume_is_said_once_and_again_after_a_landed_commit`)
  - `crates/skep-shell/src/feed/tests.rs` (`the_boards_state_is_said_once_per_change_with_its_reason`)
  - `crates/skep-shell/src/hold/tests/labels.rs` (`a_read_that_fails_names_the_fingerprint_says_one_line_and_leaves_the_session`)

  **Closed:** #290, #292, #295, #297, #301, #375, #400, #403, #410, #865, #869; open: #546, #460, #557.
- **SP-12 A failure in the process's own keeping is said to its
  operator or its person, whatever the caller is answered.** An I/O
  failure in the board's own files, a thread's death, a removal the volume
  refuses: each is said once, with its cause. It is said where the
  operator or the person reads. A refusal answered to a client or a page
  is never the only record of it.
  **Holds it:**
  - `skep_core::commits` (a storage failure said with its file)
  - `skep_core::commits::feed::derived` (a stopped file said once)
  - `skepd::server::listen` (a thread's death with its consequence)
  - `skep_util::file` (every failure answered for the caller to say)
  - `skep_client::store` (an unappended binding line is a warning carrying the line)
  - `skep_shell::sessions` (a key store a death cannot list, said on `Talk` with its file)

  **Checked by:** `crates/skepd/tests/it/volume.rs` (`a_write_refused_for_a_cause_but_room_is_refused_durability_and_said_by_its_own_line`); `crates/skepd/tests/it/threads.rs` (`the_kernels_halt_is_said_once_at_the_write_paths_door_and_health_says_halted`, `the_pruners_death_is_said_once_and_the_standing_line_names_it`); `crates/skep-client/src/store/tests.rs` (`a_read_only_store_warns_with_the_line`); `crates/skep-shell/src/shell/tests/ceremonies.rs` (`a_self_retirement_is_the_own_hands_arm_though_the_store_cannot_be_listed`).
  **Closed:** #290, #399, #428, #619; open: #500, #501, #497, #493, #620, #550, #552.
- **SP-13 Every failure names its file, its act and the position it is
  about.** An I/O error reads the file as it stands within the data
  directory, the act that failed and the OS's cause. It is composed where
  the fact is known, and carried whole. A refusal about history names the
  position it refused. A client is never handed the directory's path.
  **Holds it:**
  - `skep_blobs::blobs` (the file, the act, the cause)
  - `skep_kernel::error` (the file and the act, the journal directory by its name alone)
  - `skep_core::commits::sidecar` and `skep_core::commits::feed::derived` (the file and the last trusted position)
  - `skepd::server::reply` (no path to a client)
  - `skep_client::store` (a halt names the path)

  **Checked by:**
  - `crates/skep-blobs/tests/it/reopen.rs` (`an_open_refused_at_a_log_names_the_log_and_its_act_and_keeps_the_kind`)
  - `crates/skepd/tests/it/volume.rs` (`a_refused_open_names_its_file_and_keeps_the_kind`, `a_write_refused_at_a_rotation_hands_its_writer_no_path`)
  - `crates/skep-kernel/src/journal/writer/tests.rs` (`a_rotation_refused_its_directory_sync_names_the_journal_directory_and_never_its_path`)
  - `crates/skep-kernel/tests/it/tidy.rs` (`every_account_names_a_file_never_a_path`)
  - `crates/skep-core/src/commits/feed/tests.rs` (`a_derived_cut_says_it_is_re_derived_and_a_failure_names_its_file`)
  - `crates/skep-client/src/store/tests.rs` (`a_file_cut_short_in_the_store_halts_its_listing_naming_the_file_to_move`)

  **Closed:** #292, #386, #422, #428, #592; open: #423, #492, #505, #536, #555, #565, #566, #593, #596.
- **SP-14 A failure is never read as an absence.** Not-found is absent.
  Every other failure is answered as itself. A size that cannot be read is
  not "no file". A setting given badly is not a setting absent. A
  directory that cannot be read is not "no board". A free space that
  cannot be read is not zero. A file in another encoding is not missing.
  **Holds it:**
  - `skep_blobs::store` (the open's acts and the size read)
  - `skep_util::file` (`remove`)
  - `skep_cli::args` (a setting refused)
  - `skep_client::store` (the bindings file's read)
  - `skep_media::gate` (a free-space read refused binds the floor)
  - `skep_kernel::checkpoint` (a base that cannot be read)
  - `skepd::tools`
  - `skep_corpus` and `skep_git` (an error per cause)
  - `skep_shell::sessions`. A death's listing of its key store may be refused, or a retirement's record or hand may go unread. Either way the fork is left unsaid. It is never read as a store holding no keys, or as another hand. A head record that stands and cannot be read refuses a signed write (`head_unreadable`). So does no head record, at a board that names a claimant. Neither is read as an unclaimed board.
  - `skep_shell::hold::labels`. A refused read of an account's key labels leaves standing what an earlier read named. The key is named by its fingerprint, and the session is untouched. It is never read as a key no record names.
  - `skep_client::board`. A head record that stands and cannot be read halts, and is never answered as no record. Every signed write of the crate makes one read of the head (`board_head`). That read answers none at a board that names a claimant as its owed head, never as an unclaimed board.
  - `skep_client::publication::send`. A damaged head record sends nothing, claimed or not. The board's refusal (`board_unavailable`) is faced as the head, never as its own fault.
  - `skep_client::share` and `skep_client::merge::land`. A grant, a revocation and a merge's landing send nothing where the head is owed. They face the board's refusal (`board_unavailable`) as that head, never as their own fault.
  - `skep_client::board` (its `answers` and the change feed's page). A list of an answer that holds an entry that does not read is said unread. It is never answered as a shorter list. No list is never answered as an empty one. Every caller faces an unread list in its own words, and nothing is written over it. A signed list that does not read is never said to be empty.
  - `skep_client::share`. A page of the board's answer of what an account has shared that is refused, is lost or does not read ends the read. A row whose reader is not said does not read: it is never read as a grant to every account. No list gives a part, and no grant is written after it. Two lists are the exceptions. That of what a stolen key shared (`standing`) gives what it could read, names each account that it could not, and is never said to be whole. That of what is open to every account gives the pages that came, and says where it breaks off and why. No grant is written by it. With the first page missing it is not read. A revocation needs the one grant that it takes back. It is written though any other read is not answered, and what was not read is then said not to be known.
  - `skep_client::share::shown` and `skep_client::share::outline`. A first line or a key's name that could not be read is told as that, never as if there were none. A draft of which it could not be read whether it shows a closed document is told of as one that does.
  - `skep_client::board` (`content_extent`, the feed's page and `/health`). A document's length that does not read is said unread, never 0. A page that does not say where it ends or whether more stands is no page. A health answer that does not say the board's position is no answer, never position 0. The shell reads a length, a find and a document's claims by the same readers.
  - `skep_client::derive::records`. The board's refusal of one link's read ends the read, naming the link. A link that is not there has an answer of its own, so a refusal is never read as no record. A link that another account made too heavy to read ends no walk. No credential record weighs so much, so such a link is none, whomever it names.
  - `skep_client::derive::records` and `skep_client::ceremony::enumerate`. A link that a search answered is kept only where its type and its target are exactly the ones searched for. Any other that reads is no record, whatever else it holds. One whose type or target does not read halts, since it could be the record.
  - `skep_client::derive::records`, `skep_client::ceremony::deposit` and `skep_client::ceremony::registry_record`. A record's home whose map does not read halts, and so does a value whose answer does not read. Neither is a record that did not read back, nor one that is not there.
  - `skep_client::board` (`key_set`, `challenge` and `chain_at`). A key's grade, a set's position, a challenge's principal and a chain value's position are each said, or the answer is a fault. None is guessed.
  - `skep_client::merge::journal`. A page whose link does not lie past the cursor it was asked from ends the find. No journal is minted for it.
  - `skep_shell::hold`. A feed row whose documents do not all read may be the write that changed any of them. It marks every held line for a new look.
  - `skep_client::search::consumer`. A discovery read of the grants a session holds may be refused, run past what the client reads, or not read. It leaves standing the grants its last answer named. A feed row whose documents do not all read is counted as a change not placed. A refresh reads the feed again. It leaves the count at the rows that still do not read, and clears none where it does not end. A link that did not read is remembered as nothing, and asked for again.
  - `skep_client::merge::record`. A record lookup counts a record no candidate in two cases alone. Its journal is withheld, unregistered or past the image read's budget (`image`), or its atom is unarranged. The lookups are the current record's (`current`), the composition's prior records, and the read-first of the landing and of the take-backs. Every other refusal of a read is answered as itself, the session's end among them, never as no record standing.
  - `skep_client::board::answers` (`shot_stretches`). The list of a version's changed stretches is read whole or said unread. An entry that does not read never makes a shorter list. The publication's walk, the merge's record and the merge's landing take it so.
  - `skep_client::media::upload`. A deposit read with a member or an entry that does not read is said unread. It is never read as fewer deposits.
  - `skep_client::tree::source`. A git that fails ends the read of a folder, and so does a look for a repository that fails. Neither is ever read as a folder of no repository, which would bring in what git keeps out. A file, a folder or an ignore file that cannot be read ends it too, and is never passed over.
  - `skep_client::tree::import`. A read that fails ends the import, and a plan says what it could not ask. It is never read as no tree, as a file not sent, or as a write that did not land.

  **Checked by:**
  - `crates/skep-blobs/tests/it/blobs.rs` (`an_unreadable_size_is_a_failure_never_an_absence`)
  - `crates/skep-cli/tests/it/cli.rs` (`a_refused_setting_is_never_read_as_an_absent_one`)
  - `crates/skep-util/src/file/tests.rs` (`remove_answers_gone_absent_or_the_failure`)
  - `crates/skep-kernel/src/checkpoint/tests.rs` (`a_base_that_cannot_be_read_says_so_rather_than_looking_damaged`)
  - `crates/skep-shell/src/shell/tests/ceremonies.rs` (`another_hands_retirement_is_answered_own_unknown_where_the_store_cannot_be_listed`)
  - `crates/skep-shell/src/sessions/tests.rs` (`a_retirement_read_names_its_position_whatever_its_hand`, `a_board_term_is_read_only_where_the_boards_head_record_reads`)
  - `crates/skep-shell/src/hold/tests/labels.rs` (`a_failed_read_leaves_what_an_earlier_read_named_and_labels_are_inert`)
  - `crates/skep-shell/src/hold/tests/write.rs` (`a_signed_burst_over_an_unreadable_head_record_is_held_and_sent_once_it_reads`)
  - `crates/skep-client/src/board/tests.rs` (`a_head_record_present_but_unreadable_halts_and_only_an_absent_one_is_none`, `the_board_head_tells_an_owed_head_from_a_board_no_one_has_claimed`, `a_page_with_no_list_of_changes_is_no_page`, `an_end_a_more_or_a_head_that_is_not_said_is_no_answer_the_wire_gives`, `a_grade_a_position_or_a_principal_that_is_not_said_is_no_answer_the_wire_gives`)
  - `crates/skep-client/src/publication/tests.rs` (`a_damaged_head_record_sends_nothing_claimed_or_not`, `the_boards_own_board_unavailable_is_head_unreadable_signed_or_not`, `a_list_of_an_answer_that_does_not_read_is_a_fault_and_nothing_is_sent_past_it`)
  - `crates/skep-client/src/merge/tests/scripted/land.rs` (`claims_at_a_daughter_that_do_not_read_end_the_landing_with_nothing_sent`, `a_page_that_does_not_move_ends_the_landing_and_the_last_page_holds_the_newest_record`)
  - `crates/skep-client/src/merge/tests/scripted/undo.rs` (`a_marker_whose_sides_do_not_all_read_is_refused_with_nothing_sent`)
  - `crates/skep-client/src/share/tests.rs` (`a_claimed_board_serving_no_head_record_sends_no_grant_and_an_unclaimed_one_sends_it_unsigned`, `a_page_that_is_not_answered_ends_every_read_and_every_share_and_no_revoke`, `a_board_that_does_not_know_the_read_is_said_to_be_older`)
  - `crates/skep-cli/tests/it/unanswered.rs` (`a_share_writes_nothing_and_a_revoke_is_written_where_a_page_is_not_answered`, `a_list_that_is_not_read_is_named_and_the_others_are_given`)
  - `crates/skep-client/src/board/answers/tests.rs` (`every_list_of_an_answer_is_read_whole_or_said_unread`, `a_length_that_does_not_read_is_never_nothing`)
  - `crates/skep-client/src/derive/records/tests.rs` (`a_credential_link_that_does_not_read_ends_the_read_and_an_absent_one_is_none`, `a_link_too_heavy_to_read_is_never_this_accounts_record_and_the_record_beside_it_is_read`, `a_link_is_kept_only_where_its_type_and_its_to_are_exactly_the_ones_asked`, `a_record_whose_value_does_not_read_ends_the_read_and_one_not_arranged_is_none`)
  - `crates/skep-client/tests/it/heavy_links.rs` (`another_accounts_oversized_link_stops_no_recovery`, `another_accounts_oversized_link_stops_no_retirement_and_no_rotation`, `another_accounts_oversized_link_stops_no_handoff_and_no_hire`, `a_heavy_claim_or_a_heavy_link_at_home_stops_no_walk`)
  - `crates/skep-cli/tests/it/ceremonies.rs` (`verify_and_bind_end_beside_another_accounts_oversized_link`)
  - `crates/skep-client/src/ceremony/deposit.rs` (`a_length_that_does_not_read_is_never_a_home_of_nothing`, `a_read_back_that_does_not_read_is_never_a_mismatch`)
  - `crates/skep-client/src/ceremony/registry_record.rs` (`an_atom_whose_map_or_value_does_not_read_is_never_said_to_be_absent`)
  - `crates/skep-client/src/ceremony/enumerate.rs` (`a_heavy_link_or_one_of_another_type_is_no_enrollment_of_a_homes`)
  - `crates/skep-client/src/merge/tests/scripted/journals.rs` (`a_board_that_repeats_a_page_ends_the_find_and_mints_nothing`)
  - `crates/skep-shell/src/attest/tests.rs` (`an_answer_that_does_not_read_ends_the_composition_with_nothing_signed`)
  - `crates/skep-shell/src/shell/tests/merge.rs` (`claims_at_a_daughter_that_do_not_read_are_said_and_nothing_is_composed`)
  - `crates/skep-client/src/ceremony/trail.rs` (`a_trail_that_does_not_read_is_never_said_to_be_absent`, `a_claim_too_heavy_to_read_or_of_another_type_is_no_trail`)
  - `crates/skep-client/src/derive.rs` (`a_signed_list_that_does_not_read_is_never_said_to_be_empty`)
  - `crates/skep-client/src/search/tests.rs` (`a_discovery_that_fails_keeps_the_grants_the_last_one_answered`, `a_row_whose_documents_do_not_all_read_is_a_change_not_placed`, `a_refresh_that_does_not_end_clears_no_count_and_the_next_poll_goes_on`, `a_link_the_index_could_not_read_is_asked_for_again_and_a_heavy_one_once`)
  - `crates/skep-client/src/merge/tests/scripted/land_refusals.rs` (`a_claimed_board_serving_no_head_record_lands_nothing_and_an_unclaimed_one_lands_unsigned`, `a_landing_that_stands_writes_its_record_unsigned_while_the_head_is_owed`)
  - `crates/skep-client/src/merge/tests/scripted/session_end.rs` (`a_death_at_any_request_under_the_token_is_the_typed_session_end`)

  **Closed:** #35, #126, #401, #405, #416, #504, #583, #589, #618, #636, #729, #773, #812, #869; open: #478, #498, #594, #596.
- **SP-15 No secret reaches a line, an answer or the page.** A token, a
  seed, a key and an invite code are written to no log, no error, no page
  and no tool result. Nor are a person's address and the data directory's
  path. A reference minted per process stands in for a token. A log keeps
  sizes and routes. A value that holds a secret shows none of it in its
  debug form.
  **Holds it:**
  - `skep_shell::refs`, `skep_shell::log` and `skep_shell::person`
  - `skep_shell::script` and `skep_shell::dev_arm` (a refused script line named by its number; what a script typed never said, a path only where something stands at it)
  - `skep_client::board` (an answer that is not JSON told by its length and the parser's words)
  - `skep_client::ceremony::import` (a typed path that names no file never said back)
  - `skep_client::ceremony` (a wrong answer at a confirmation or a pick, never shown back)
  - `skep_cli::commands` (the same at a share; no line of a reply in `bind`'s halts)
  - `skep_client::halt` (a face's path beside its words, never in them)
  - `skep_shell::shell` (a halt's path said on `Talk`, never rendered)
  - `skep_provision` (the log and every `Debug`)
  - `skep_mcp::log`
  - `skep_cli::args` (a token is never an argv value)
  - `skepd::server::reply` (no directory path to a client)
  - `skep_kernel::error` (no directory path in an account)

  **Checked by:**
  - `crates/skep-shell/src/shell/tests/modes.rs` (`a_paper_claim_hands_the_page_no_seed_and_no_path`, `a_paper_claims_destroy_offer_hands_the_page_no_anchor_path`, `a_claim_halted_at_an_anchors_destination_hands_the_page_no_path`, `the_indexs_io_halt_hands_the_page_no_path`)
  - `crates/skep-shell/src/shell/tests/door.rs` (`a_shells_options_print_no_seed`, `a_face_about_a_file_crosses_as_its_words_and_its_path_is_said_on_talk`)
  - `crates/skep-shell/src/person/tests.rs` (`a_walks_halt_crosses_as_its_refusal_naming_no_path`)
  - `crates/skep-shell/src/script.rs` (`no_part_of_a_seed_is_shown_for_a_line_that_is_refused`)
  - `crates/skep-shell/src/dev_arm.rs` (`no_part_of_a_seed_is_said_for_a_line_that_is_understood`, `a_path_a_script_typed_is_said_only_where_something_stands_there`)
  - `crates/skep-client/src/board/tests.rs` (`an_answer_cut_short_shows_no_part_of_a_token`)
  - `crates/skep-client/tests/it/recover.rs` (`a_seed_typed_for_a_files_path_is_never_shown`)
  - `crates/skep-cli/src/commands/tests.rs` (`a_wrong_answer_at_the_shares_confirmation_is_never_shown_back`)
  - `crates/skep-client/src/store/tests.rs` (`every_face_about_a_file_names_its_path_beside_its_words_and_never_in_them`)
  - `crates/skep-client/tests/it/backup.rs` (`the_destroy_offer_names_its_anchor_and_says_the_files_path_natively_before_it`)
  - `crates/skep-client/tests/it/loss.rs` (`a_fresh_anchor_that_does_not_read_back_is_retired_and_the_pair_re_run`)
  - `crates/skep-mcp/tests/it/mcp.rs` (`no_session_token_and_no_key_seed_reaches_a_tool_result_or_a_log_line`)
  - `crates/skep-provision/src/flow/status_map/tests.rs` (`the_maps_debug_shows_no_token`)
  - `crates/skepd/tests/it/volume.rs` (`a_write_refused_at_a_rotation_hands_its_writer_no_path`)

  **Closed:** #244, #329, #331, #354, #361, #382, #422, #517, #541, #592, #832, #844, #845.
- **SP-16 A secret lives in a type that wipes on drop.** A seed, a
  signing key and every text a rendering makes of one are born into a
  value that overwrites itself when dropped. They are born at their final
  size. They leave that value only as the signer derived from it. A copy
  in a plain string or a JSON value is a copy left in freed memory. So is
  a copy in a buffer grown past its birth.
  **Holds it:**
  - `skep_signature::signer` and `skep_signature::kdf`
  - `skep_client::sheet` (`Seed`, `SeedText`)
  - `skep_client::sign`
  - `skep_client::store` (the seed leaves only as the signer)
  - `skep_cli::terminal` (`Drawing`: the sheet's rows, its box and each line's inert rendering)

  **Checked by:** `crates/skep-client/src/sheet/tests.rs` (`the_seed_and_the_sheets_text_of_it_wipe_on_drop`); `crates/skep-cli/src/terminal/tests.rs` (`the_sheets_drawing_holds_the_seed_only_in_buffers_born_at_their_size_that_wipe`). No test yet holds the key file's export and read. One would read the freed pages after each.
  **Closed:** #88, #249, #261, #445, #598; open: #599, #600, #601.

- **SP-42 A run's exit goes by what the run has sent.** A command that stops
  ends by what its board may have by then, and never by its last failure
  alone. A later step fails for a cause of its own, and knows nothing of the
  write before it. So every board that a command dials goes through one
  dialer, which keeps each write that goes out and the answer that came. Every
  stop of a command goes through one function, which makes the exit of the
  stop and of what was kept. No command makes an exit from its last failure
  by itself. An exit of 1 or 4 then says that nothing was written.
  **Holds it:**
  - `skep_client::sent` (`Sent::watches`, `Sent::status`), which keeps the writes and makes the exit
  - `crates/skep-cli/src/shared.rs` (`dialer`), through which every board is dialed
  - `crates/skep-cli/src/shared.rs` (`end_of`), through which every stop goes

  **Checked by:** `crates/skep-cli/tests/it/ending.rs`, which breaks the connection of one command after another at each of its requests; `crates/skep-cli/src/shared/tests.rs`. No test yet finds a board that is dialed past the one dialer. One would read the sources of the commands for another.
  **Closed:** none yet.

## What comes in from outside

- **SP-17 A stranger's bytes are read under a bound on size and on
  wait.** Every read from another process, a socket, a page or a file
  another hand may have written is bounded twice. It is read no further
  than a cap its reader names, and no longer than a deadline. A reply past
  either is refused by name. It is never held in memory whole, or waited
  on forever.
  **Holds it:**
  - `skep_http::read` (`Limits`)
  - `skepd::server::http` (the head cap, the body cap, the deadlines) and `skep_core::limits`
  - `skep_client::dial` (the answer cap, the exchange's deadline)
  - `skep_resolve::http` (the answer cap, the page budget)
  - `skep_shell::wire` and `skep_shell::held` (the frame cap, the line bound)
  - `skep_mcp` (the fetch cap, a line's size and pace)
  - `skep_util::file` (`LineReader`'s bound)
  - `skep_provision::urlform` (three fields)
  - `skep_cli::commands` (the payload cap)

  **Checked by:**
  - `crates/skep-http/src/read/tests.rs` (`t5_a_body_past_the_callers_cap_is_too_large_and_one_at_it_is_read`)
  - `crates/skep-client/src/dial/tests.rs` (`an_answer_past_the_cap_is_read_no_further`, `a_trickling_board_is_cut_off_at_the_exchanges_deadline`)
  - `crates/skepd/tests/it/fuzz_http.rs` (`http_slow_loris_read_timeout_fires`)
  - `crates/skepd/src/server/http.rs` (`the_deadlines_and_the_head_cap_are_the_wires`)
  - `crates/skepd/tests/it/wire_doc.rs` (`doc_states_the_largest_single_answer`)

  **Closed:** #82, #259, #302, #318, #334, #357; open: #473, #533, #535, #549.
- **SP-18 A stranger's value passes one check at the door and is typed
  after it.** A name, an address, a code, a flag's value or a record body
  is checked once, at the entry it arrives by. It is carried as a type its
  rule's one constructor makes. So what keeps or uses it checks nothing
  again, and no other string of its shape can stand in. No name reaches a
  path out of its root. A body is admitted only as its own canonical
  re-encoding. A second parser of it is held to the owner's vector set,
  never derived from the owner's parser.
  **Holds it:**
  - `skep_blobs::blobs` (every name at the store's entry points and at open)
  - `skep_provision::name`, `skep_provision::domain`, `skep_provision::mail_address` and `skep_provision::invite_code`
  - `skep_client::address` and `skep_client::origin`
  - `skep_client::merge`. A write's refusals (`withheld`, `fork_base_moved`) are typed only on a site the address parser accepts (`site.addr`). So are the refusals at a read of several documents (`withheld`, `doc_not_registered`). Those reads are the join (`compare`) and the read by identity. The act's own document, or one of the read's, never stands in for that site.
  - `skep_shell::shell::merge`. Each gap and choice of the landing's resolutions (`merge.land`, `resolutions`) is checked against the composition the shell holds. The checks: a gap the rules left unsettled, named once, and no spine's gap of moves (`moves`); a side among its ispans; its own anchor. Each choice is read off the words the shot publishes, at every call while it stands, before any is recorded.
  - `skep_shell::wire` (a document address in one spelling)
  - `skep_cli::args`
  - `skep_registry::body` and `skep_cell` (the canonical rule and the vector sets)
  - `skep_identity` (the canonical record)
  - `skep_search::header`

  **Checked by:**
  - `crates/skep-blobs/tests/it/blobs.rs` (`every_entry_point_answers_a_malformed_name_as_absent_and_touches_nothing`)
  - `crates/skep-cli/src/args/tests.rs` (`a_command_line_parses_and_each_malformed_part_is_refused`)
  - `crates/skep-provision/src/mail_address/tests.rs` (`the_rules_words_name_its_bound_and_every_special`)
  - `crates/skep-registry/tests/it/body.rs` and `crates/skepd/tests/it/vectors.rs` (the vector sets)
  - `crates/skep-search/src/header/tests.rs` (`a_re_spelled_line_is_damaged`)
  - `crates/skep-client/src/merge/tests/scripted/land_again.rs` (`the_take_backs_refusals_are_mapped`)
  - `crates/skep-client/src/merge/tests/scripted/land_refusals.rs` (`the_draft_landings_refusals_are_mapped`, `the_shots_withheld_names_the_words_the_head_does_not_carry`)
  - `crates/skep-client/src/merge/tests/scripted/records.rs` (`a_refusal_naming_no_document_at_the_joins_compare_is_the_boards_refusal_verbatim`, `a_withheld_naming_no_document_at_the_read_by_identity_is_the_boards_refusal_verbatim`)
  - `crates/skep-client/src/history/tests.rs` (`a_restores_withheld_naming_no_document_is_the_boards_refusal_verbatim`)
  - `crates/skep-shell/src/shell/tests/merge.rs` (`words_both_sides_added_alike_are_kept_once_named_in_both_answers_and_take_no_resolution`, `the_resolutions_are_checked_against_the_composed_gaps`, `a_choice_is_read_off_the_draft_by_its_ispans_their_order_and_their_spot`, `a_choice_a_re_statement_carried_is_read_off_the_draft_again`)

  **Closed:** #32, #34, #53, #56, #58, #65, #250, #350, #362, #369, #1145, #1147, #1150, #1151; open: #425, #440. From P35.
- **SP-19 A refusal is for a stranger's input; a panic is the code's own
  bug.** Bytes from outside are parsed into a documented answer or a
  named refusal on every input. They are never unwrapped, indexed or
  printed into a panic. A panic is a broken precondition the code's own
  caller owes. It is caught at one hook, which says it once. The hook
  names the payload only where the code wrote it as a literal.
  **Holds it:**
  - `skep_febe` (every failure a typed rejection)
  - `skep_core::codec` (any bytes, a documented shape)
  - `skep_blobs` (errors carry only answers; a precondition panics)
  - `skep_corpus` and `skep_git` (an error, never a panic)
  - `skep_cli::shared` (every stop a code; no print macro)
  - `skep_mcp` and `skep_shell` (page and board input)
  - `crates/skepd/src/main.rs` (the panic hook)

  **Checked by:** `crates/skepd/tests/it/fuzz_codec.rs` (`a_mutated_frame_never_panics_and_answers_one_documented_shape`); `crates/skepd/tests/it/fuzz_envelope.rs` (`envelope_parsers_answer_documented_shapes`); `crates/skep-cli/tests/it/tidy.rs` (`no_stream_is_written_by_a_print_macro`); `crates/skep-blobs/tests/it/finish.rs` (`a_finish_short_of_the_declared_length_stops_as_its_callers_bug_and_names_nothing`).
  **Closed:** #21, #57, #132, #202, #229, #230, #240, #241, #329, #554; open: #558.
- **SP-20 What reaches a terminal or a log from outside is rendered
  inert.** Every byte a board, a reply, a page or a file chose is rendered
  line by line. Every control and bidi character is shown as its name.
  This happens before stderr, a log line or a label sees it, through one
  writer per program. So a stranger's bytes act on no terminal and forge
  no line.
  **Holds it:** `skep_cli::terminal` (`write_inert`, the one writer of stderr; `c0_inert` on stdout), `skep_client::sheet` (`render_inert`), `skep_mcp::log` (every line), `skep_shell::sessions` and `skep_shell::shell::ceremony` (the faces).
  **Checked by:** `crates/skep-cli/tests/it/tidy.rs` (`stderr_is_written_inert_by_write_inert_and_clear_alone`); `crates/skep-cli/tests/it/hostile.rs` (`a_board_s_bytes_reach_the_terminal_inert_never_as_commands`); `crates/skep-mcp/tests/it/startup.rs` (`a_boards_text_reaches_the_log_inert`); `crates/skep-client/src/sheet/tests.rs` (`a_label_renders_inert`).
  **Closed:** #137, #517, #541. From AUTH-5.2.

## The world, the wire and the figures

- **SP-21 Nothing in the world is overwritten.** Content is written once
  and addressed forever. A link, a version and a journal entry are
  appended. A removal, a retraction and a retirement are new records.
  What they remove stays readable as removed. A fold that meets an
  address twice refuses, on every build.
  **Holds it:**
  - `skep_content` (the write-once map)
  - `skep_links::state` (a fresh address asserted at the one insertion)
  - `skep_arrangement` (the provenance relation keeps every removed address)
  - `skep_namespace` (the position map and the publication bit written once)
  - `skep_kernel::journal` (append-only segments)
  - `skep_identity` (a retired key stays in its set)

  **Checked by:** `crates/skep-namespace/tests/it/publication.rs` (`the_bit_is_immutable_and_recovers_by_checkpoint_and_replay`); `crates/skep-content/tests/it/recovery.rs` (`the_slice_refuses_a_body_naming_one_address_twice`); `crates/skep-kernel/tests/it/golden.rs` (the journal's bytes pinned).
  **Closed:** #156, #281, #284. From D4.
- **SP-22 Who may read is asked at one door.** Each crate that answers a
  read asks the reader's predicate in one place. The predicate is bound
  once per request, off the snapshot the read answers from. Every other
  read takes the predicate as its caller's. It projects a link to its
  home before asking, since the predicate answers about a document.
  **Holds it:**
  - `skep_febe::operation::door`
  - `skep_discovery::home`
  - `skep_retrieval::query` (the two doors)
  - `skep_media::door` (the seam)
  - `skep_engine::readable` (the one definition)

  **Checked by:** `crates/skep-febe/tests/it/tidy.rs` (`only_the_door_asks_the_worlds_own_predicate`); `crates/skep-discovery/tests/it/tidy.rs` (`only_home_projects_a_home_or_asks_the_readers_predicate`).
  **Closed:** #77, #145.
- **SP-23 A read's cost is counted in one place and stated where its
  caller reads it.** Every budget is a constant one module compares
  against. It refuses before the work it bounds, never after it. A bound
  that cuts an answer says so on the answer. What each read walks is
  stated once, in the crate's own doc. The pool that bounds the read links
  that doc by name.
  **Holds it:**
  - `skep_retrieval::budget` (`Count`)
  - `skep_discovery::budget` and the crate doc's cost section
  - `skepd::server::scan` (the class-scan pool's card)
  - `skep_search` (every bound a flag on the answer)
  - `skep_shell::attest` and `skep_shell::wire` (the board's budgets pinned to the board's constants)
  - `skep_blobs::lease` (a principal's reads at its own leases' cost)

  **Checked by:** `crates/skep-retrieval/tests/it/tidy.rs` (`only_budget_compares_a_count_to_a_budget`); `crates/skep-discovery/tests/it/tidy.rs` (`the_cost_statement_names_every_read_this_crate_publishes`).
  **Closed:** #48, #63, #72, #74, #110, #150, #200, #203, #406. From P29.
- **SP-34 A read the board bounds is read past its bound in parts, and the
  parts are the one read.** A client that needs more than one frame of a
  bounded read gets it in parts. One pure function cuts the request into
  parts, by state the caller already holds, and reads nothing to decide
  the cut. Each part is inside every bound the board holds a frame to. The
  parts are sent one at a time. Their answers are joined into exactly what
  one read answers: the same members, each once, in the one read's order.
  None is dropped, doubled or re-ordered. A request that fits one frame is
  sent as the one read's frame, byte for byte. A client read never fails at
  the board's bound where parts would answer it. A test holds the join to
  the one read at a size one read still answers, with the bound taken
  small. Past that size, a test holds it to an oracle. The parts are not
  read at one state. Each is answered at the head as it stands when it is
  read. A write between the cut and a part may refuse that part, and the
  caller's own re-read catches the rest.
  **Holds it:**
  - `skep_client::publication::enumerate` (`region_parts`, the cut where the image's ispans end; `joined`, the join)
  - `skep_client::publication` (`Door::region_addrs`, which sends the parts)
  - `skep_client::board::answers` (a refused list is read again as its halves)
  - `skep_client::board::parts` (a content read refused for its size is asked again for what fits, else as its halves)

  **Checked by:** `crates/skep-client/src/publication/tests.rs` (`a_region_is_cut_into_parts_within_the_ispans_and_the_spans_a_board_answers`, `the_parts_answers_join_into_each_address_once_in_address_order`, `a_region_read_in_parts_answers_what_one_read_answers`); `crates/skep-client/tests/it/publication.rs` (`a_region_read_in_parts_answers_the_one_reads_links_at_the_daemon`).
  **Closed:** none yet. From P86.
- **SP-39 A price table's constant is its kind at the shallow end, and
  every address is priced at the bytes it writes past that.** An address
  is read off the request, or peeked where the commit mints it. A figure
  that holds a number at one byte under-prices every record whose home,
  node, account or minted edition sits past the shallow end. A constant
  that counts the deepest case over-prices every shallow one. So a kind
  grows from its constant and never shrinks below it. Each figure equals
  its constant at the shallow end. No price figure holds an address or a
  number at a fixed width.
  **Holds it:** `skep_links::writes::publication::sizes` (`past`, `widened`, and one function for each kind). A minted edition is priced at the number its account's chain hands out next (`minted_of`).
  **Checked by:** `crates/skep-links/src/writes/publication/sizes.rs` (`a_flat_kind_is_its_constant_at_the_shallow_end_and_grows_with_its_addresses`).
  **Closed:** none yet. From P91.
- **SP-24 The wire document is the contract of forms, and a test reads
  it.** The wire document states each route, operation, member and
  refusal, with its exact form and what answers when. A change to any of
  these changes the document in the same commit. The reasons behind a
  rule, how the daemon does it and how it came to be are not its text
  (§Where the reasons live). Every rejection is a classified code the
  document names. It is lowered through one table with no wildcard arm. A
  client keys on one token and no other. The examples, the figures, the
  rows and the declarations the document and the shell carry are read
  back by tests. No test pins a sentence's wording.
  **Holds it:**
  - the wire document, `docs/wire.md`
  - `skepd::server::reply` and `skep_core::codec` (what the daemon answers)
  - `skep_febe::reject` (the classification) and `skep_febe::lower` (the lowering)
  - `skep_client::board` (the one dispatch token)
  - `skep_shell::shapes` (the declarations)
  - `skep_signature` (the frozen rules)

  **Checked by:**
  - `crates/skepd/tests/it/wire_doc.rs` (`doc_request_examples_are_canonical_and_complete`, `doc_error_examples_match_their_fixtures`)
  - `crates/skepd/src/server/http.rs` (`the_deadlines_and_the_head_cap_are_the_wires`) and `crates/skepd/src/server/scan/tests.rs` (`the_five_figures_are_the_wires`)
  - `crates/skep-signature/tests/it/wire_doc.rs`
  - `crates/skep-kernel/tests/it/docs.rs` (`the_docs_restate_the_segment_ceiling_as_the_constant_sets_it`)
  - `crates/skep-client/src/board/tests.rs` (`a_rejection_keys_on_the_one_token_the_wire_dispatches_on`)
  - a test that cuts part of the wire document out ends its cut at a heading, a bold paragraph head or a marker. It never ends it at a sentence that may be re-said.

  **Closed:** #20, #211, #302, #305; open: #469, #567, #570, #575, #581.
- **SP-25 A figure is spelled once, and every text that states it is
  held to its constant.** A default, a cap, a port, a directory's name, a
  row's address and a program's name are each one constant. The constant
  is `pub` where another crate reads it. A help, a README table, the
  runbook and the wire document render it from the constant. Where one
  does not, a test reads it back against the constant. So a moved figure
  is a red test, not a drift.
  **Holds it:**
  - `skep_cli::args` (every default, every `SKEP_*` variable) and `skep_provision::args`
  - `skep_mcp` (its settings table)
  - `skepd::limits`, `skep_core::limits` and `skep_media::limits` (each bound `pub` for its reader; the store directory's one spelling)
  - `skep_kernel` (the segment ceiling)
  - `skep_registry::rows` (one table, one address apiece)
  - `skep_util::notice` (the program's name)

  **Checked by:**
  - `crates/skep-cli/src/args/tests.rs` (`every_default_the_helps_state_is_its_constant`, `the_readmes_settings_table_is_the_grammars`)
  - `crates/skep-cli/tests/it/tidy.rs` (`every_skep_variable_is_named_in_args_alone`)
  - `crates/skep-mcp/tests/it/tidy.rs` (`every_variable_the_source_reads_is_a_row_of_the_readmes_settings`)
  - `crates/skepd/tests/it/runbook_doc.rs` (`runbook_quotes_the_figures_the_constants_supply`)
  - `crates/skep-provision/src/args/tests.rs` (`every_default_is_its_named_constant`)

  **Closed:** #49, #72, #93, #326, #358, #390, #412, #417, #470; open: #506.
- **SP-26 Every JSON object the daemon writes is built through one
  key-sorting builder.** An object on the wire, in a log line or in a
  feed file is built through the one builder. The builder sorts its keys
  and keeps the last of a duplicate. So the bytes of an object never
  depend on the order a site named its members in.
  **Holds it:** `skep_util::json` (`obj`); its callers in `skepd`, `skep_core` and `skep_media`.
  **Checked by:** `crates/skep-util/src/json/tests.rs` (`obj_is_order_insensitive`, `obj_keeps_the_last_of_duplicate_keys`); `crates/skepd/tests/it/wire_doc.rs` (`doc_states_the_writes_member_and_the_health_examples_keys_are_the_daemons_in_its_order`).
  **Closed:** none yet.
- **SP-27 Every bounded pool is one permit type.** A bound on concurrent
  work is a counting pool, or a keyed table of widths inside one. Its
  permit returns every slot it holds on drop. The permit is taken before
  the lock or the body it protects. A take past the pool is refused by a
  retry-class name. The pool is counted into the worker minimum. A permit is a
  slot of the pool that minted it, so no bound can spend another's.
  **Holds it:**
  - `skep_util::permits` (`Permits`, `Permit`)
  - held by `skepd::history` (reconstructions), `skepd::server::scan` (class scans; the per-document pool: `ClassScans::take_region`, `RegionPermit`) and `skepd::server` (writes)
  - held by `skep_media::pools` (fetches, uploads)

  **Checked by:** `crates/skep-util/src/permits/tests.rs` (`a_pool_hands_out_exactly_its_count_and_a_drop_returns_one_slot`); `crates/skepd/tests/it/write_pool.rs` (`parked_writers_hold_their_permits_and_the_one_past_the_pool_is_refused_before_the_lock`); `crates/skepd/tests/it/scan_bound.rs` (`a_documents_region_reads_contend_only_among_themselves`); `crates/skepd/tests/it/wire_doc.rs` (`doc_states_the_write_permit_pool_and_its_token`, `doc_states_the_reconstruction_pools_width_and_the_root_route_as_the_guest_reader`).
  **Closed:** #87, #293.
- **SP-30 A write another store's composite may need is a staging
  function.** A write whose records another store may stage inside its
  own commit is a staging function. It is a function over
  `&mut Staging<W>`, with the op's own bound. It pushes its records and
  opens no transaction. The public op is `transact` around it, with its
  keys and its attested arm. So a composite opens one transaction over the
  union of the keys, and never meets the kernel's reentrancy panic.
  **Holds it:**
  - `crates/skep-arrangement/src/ops/publish.rs` (`stage_publish`/`publish`)
  - `crates/skep-arrangement/src/ops/reinstate.rs` (`stage_reinstate_at`/`reinstate`)
  - `crates/skep-arrangement/src/ops/delete.rs` (`stage_delete_at`/`delete`)
  - `crates/skep-arrangement/src/seat.rs` (`stage_seat_link`/`seat_link`)
  - `crates/skep-content` (`stage_write`/`write`)
  - `crates/skep-links/src/writes/publication.rs` (`stage_publication`/`LinkWriter::publication`, the composite over the union of the shot's keys and the draft's link key). It also holds the record's deposit and seat (`stage_correspondence`), which the publication alone stages.

  **Checked by:** `crates/skep-arrangement/tests/it/rewindow.rs` (the three compose under one `transact`); the per-op-bound cells in `crates/skep-arrangement/src/ops/tests.rs` and `crates/skep-arrangement/src/ops/reinstate/tests.rs`. No test yet holds a new store op to the form. One would list the staging functions, and assert each public op's body is the `transact` wrapper alone.
  **Closed:** #680.
- **SP-31 One door for every write.** Every write the shell sends asks
  one door, before any dial and before any read the write makes. No row
  that sends a write asks any part of it on its own. The door asks in one
  order:
  1. a session that may not write;
  2. another shell holding the board's held store;
  3. a stopped, poisoned or halted board, for a write that cannot be held;
  4. the draft's standing held lines, for a write over a whole draft.

  **Holds it:** `skep_shell::shell` (`Shell::write_door`, `Shell::signed`), with `skep_shell::hold`'s reads as its parts.
  **Checked by:** `crates/skep-shell/src/shell/tests/door.rs` (`the_write_door_asks_its_four_questions_in_one_order`) and the rows' cells.
  **Closed:** #829, #849, #850, #854, #868, #880.

## How the state is held and written

- **SP-33 A checkpoint's bytes follow the record stream and the field
  order alone, and its decode costs what the body carries.** A structure
  whose bytes name a checkpoint takes its shape and its order from the
  record stream and the field order alone. Two writes of one state are
  then one byte string on any process, after an open or after a replay. A
  pointer, a hash value or a map's iteration may find a candidate: a node
  already met, or a bucket of equal-looking content. It never orders or
  decides anything, so no checkpoint byte, order or identity moves with
  it. Identity is content, compared in full. A decode costs what the body
  carries, never what the body names. A body that names a vast structure
  in a few entries is decoded in work those entries bound.
  **Holds it:**
  - `skep_arrangement::ispan_list::table` (the node table: its walk's order, its identity by content, its decode door)
  - `skep_arrangement::ispan_list::tree` (the tree's cuts follow the fold's operations alone)
  - `skep_address::decode` (the doors that read a collection one entry at a time, reserving nothing from its count)

  **Checked by:**
  - `crates/skep-arrangement/src/ispan_list/table/tests.rs` (`each_node_is_opened_once_and_written_once_whatever_roots_share_it`, `a_seam_under_a_node_named_many_times_is_mended_once`)
  - `crates/skep-arrangement/src/state/tests.rs` (`the_checkpoint_form_is_a_function_of_the_records_folded`)
  - `crates/skep-arrangement/tests/it/recovery.rs` (`a_checkpoints_body_is_one_byte_string_after_an_open_and_after_a_replay`)
  - `crates/skep-kernel/tests/it/golden.rs` (the golden byte fixture, which fails by name where a slice's iteration order stops being a function of its contents)
  - `crates/skep-address/tests/it/written.rs` (`a_count_the_bytes_do_not_carry_is_refused_in_work_the_bytes_bound`)

  **Closed:** none yet. From P85.
- **SP-35 A number the fold assigns in the journal's order is added only
  by the fold; every read, door and seam looks it up.** A structure may
  assign a number as it folds the record stream. The number may be a
  handle, an index, or an ordinal into a table a checkpoint writes as it
  stands. Only the fold adds such a number, in the journal's order. So a
  checkpoint written from it and a replay of the journal number alike. No
  number is assigned in another order, such as a hash's or a map's
  iteration. Every read, every door that decodes a written form, and every
  test seam that builds state by hand looks the number up. Each takes its
  absence for an answer, and none adds one. A door that meets a name the
  table lacks refuses it, and mints nothing. A table no checkpoint writes
  holds no number, unless an open can assign it again in the order the
  fold did. A shared pointer is not a number, and only the fold shares
  one.
  **Holds it:**
  - `skep_arrangement::ispan_list::origins` (`Origins::placing`, which the fold's four placing arms call; nothing else adds an origin, and the section's door reads the table back as written)
  - `skep_arrangement::ispan_list::table` (`OriginNotHeld`: a whole ispan whose origin the table lacks is refused, never minted)
  - the test seams in `skep_arrangement::ispan_list` (`IspanList::sharing`) and `skep_arrangement::state` (`M5State::holding`), each of which looks a handle up after one real placement is folded

  **Checked by:** `crates/skep-arrangement/src/state/tests.rs` (`only_the_fold_adds_an_origin_and_in_the_order_its_records_place_ispans`, `every_read_given_an_address_of_no_held_origin_leaves_the_origins_as_they_were`, `a_refused_write_a_past_world_and_an_older_snapshot_each_meet_their_own_origins`).
  **Closed:** none yet. From P87.
- **SP-36 What an `im` map or set holds is held in a form whose clone
  shares.** A key or value an `im` map or set holds is held in a form
  whose clone shares its bytes. That form is a pointer to one shared
  block, not an owned copy. A persistent map's path copy clones every
  entry of each node it copies. So an insert, a remove or a rebuild over a shared map
  clones the whole path's entries. An owned entry pays its bytes and its
  blocks at every such clone. A value held once and named by many entries,
  such as an address or a type endset, is one allocation the entries
  share. No owned `Vec`, `Tumbler` or other heap value is an `im` map's or
  set's key or value where the same bytes are held elsewhere. Nor is one
  where the map is cloned on a write path.
  **Holds it:**
  - `skep_links::state` (`LinkKey`, one allocation the map and every hint share; `held_types`, one stored copy of each distinct type endset)
  - `skep_links::endset` (`Link` and `Endset`, each holding its slice as one shared block)

  **Checked by:** `crates/skep-links/tests/it/store_form.rs` (`a_clone_of_a_link_or_an_endset_shares_its_block_and_asks_nothing`, `a_deposit_asks_for_the_path_it_copies_whatever_the_store_holds`, `a_links_address_is_one_allocation_shared_by_the_map_and_every_hint_that_names_it`).
  **Closed:** none yet. From P88.
- **SP-37 A number has one written spelling, defined in one place and
  strict at its read.** Nothing else lays a number's bytes or restates how
  many they are. A natural is written seven bits a byte, for as long as it
  needs. A tumbler is written as its count of parts, then its parts. The
  read refuses every byte string the write never makes. Two spellings of
  one number are two answers to "is this the same record". A size computed
  beside the spelling drifts from it. A read looser than its write admits
  a record the write never made. So no path the board writes or reads
  holds a second spelling: a dependency's layout, a fixed-width digit loop
  or a hand-written count. A size, a price or a bound asks the spelling for
  a number's bytes, and never restates them by arithmetic.
  **Holds it:**
  - `skep_address::written` (the one spelling and its strict read; the journal and the checkpoint write every tumbler and bare number through it)
  - `skep_arrangement::state` and `skep_arrangement::ispan_list::origins` (each `Nat` field of a record or an origin names `written::natural`)
  - `skep_links::writes::publication::sizes` (the price table's size functions ask the spelling for an address's bytes)

  **Checked by:**
  - `crates/skep-address/tests/it/written.rs` (`a_number_round_trips_in_its_one_spelling`, `every_other_spelling_is_refused_by_name`)
  - `crates/skep-engine/src/world/tests.rs` (`a_number_of_any_size_crosses_a_journal_and_a_checkpoint_whole`)
  - `crates/skep-arrangement/src/state/tests.rs` (`every_record_writes_each_natural_at_its_written_length`)
  - `crates/skep-arrangement/src/ispan_list/origins/tests.rs` (`the_section_writes_each_origin_in_the_form_its_door_reads_at_any_component_size`)
  - `crates/skep-links/src/writes/publication/sizes.rs` (`the_stored_bytes_of_a_tumbler_and_a_span_are_their_written_length`)
  - `crates/skep-links/tests/it/publication.rs` (`the_worst_case_table_is_the_bytes_the_kernel_prices_each_kind_at`)

  **Closed:** none yet. From P89.

## The builds and the checks

- **SP-28 A test seam is a feature, off in every shipped build.** Every
  hold, fault door, override, fake and scripted stand-in a suite drives
  compiles only under a default-off feature. The feature is hidden from
  the docs. The full gate builds each library and binary without it. The
  seam is reached through doors of the same standing, never a
  `cfg(test)` branch in shipped code.
  **Holds it:** the `test-hooks` feature of `skep_kernel`, `skep_blobs`, `skep_media`, `skep_core`, `skepd`, `skep_client`, `skep_signature`, `skep_content`, `skep_arrangement`, `skep_namespace`, `skep_links` and `skep_provision`; the gate script `scripts/gate-full.sh`.
  **Checked by:**
  - `crates/skep-kernel/tests/it/tidy.rs` (`every_test_hook_compiles_only_under_test_hooks`), and the same test in `crates/skep-blobs/tests/it/tidy.rs`, `crates/skep-media/tests/it/tidy.rs`, `crates/skep-core/tests/it/tidy.rs`, `crates/skepd/tests/it/tidy.rs` and `crates/skep-links/tests/it/tidy.rs`
  - `crates/skep-client/tests/it/tidy.rs` (`the_scripted_person_compiles_only_under_test_hooks`)
  - `crates/skep-signature/tests/it/tidy.rs` (`hooks_rs_lists_every_test_hook_and_nothing_else`)

  **Closed:** #26, #37, #92, #180, #325, #510.
- **SP-29 A source check that finds nothing fails.** A test that reads
  the source for a rule asserts it found the lines the rule is about. So
  a reader gone blind, a renamed file or a moved marker fails, rather than
  passing a clean tree. A check that passes with its fix removed is not a
  check.
  **Holds it:** every tidy check that reads source (`tidy`), in `skep_conformance`, `skep_discovery`, `skep_links`, `skep_febe`, `skep_retrieval`, `skep_coordination`, `skep_identity`, `skep_arrangement` and `skep_cli`.
  **Checked by:** the checks' own control inputs: `crates/skep-identity/tests/it/tidy.rs` (`the_module_map_readers_see_the_forms_src_does_not_spell`, `the_purity_readers_see_the_world_in_every_form`); `crates/skep-coordination/tests/it/tidy.rs` (`the_order_readers_see_the_forms_src_does_not_spell`).
  **Closed:** #22, #117, #130, #282.
- **SP-32 An open defect is pinned as an expected failure on its
  invariant.** A defect class found open and not yet fixed gets one
  normal test. It asserts the invariant as the code should keep it. Its
  assertion message opens with the invariant's id. The test is marked
  `#[should_panic(expected = "<id>: ")]` until the change that closes the
  class removes the marker. It is never `#[ignore]`d, since the full gate
  runs ignored tests, and never weakened.
  **Holds it:** the held store's class cells in `crates/skep-shell/src/hold/tests/classes.rs` and `crates/skep-shell/src/shell/tests/classes.rs`.
  **Checked by:** the full gate, `scripts/gate-full.sh` (a marked cell that stops failing fails the gate).
  **Closed:** #874, #856, #857, #858, #873, #849, #854.
- **SP-41 A check that no caller may skip is a value only the check can
  make.** Some acts may not go out before a check has passed them. The check
  answers such an act with a value, and no other code can make one. The one
  builder of the act's frame asks for that value, and compares it with what the
  frame sends. Nothing gives one by default, and no test seam makes one. So a
  caller that left the check out does not compile, or builds no frame. A read
  that sends nothing of the act, such as its price, asks for none.
  **Holds it:** `skep_client::leak_gate`, which makes the answer; `skep_client::board::frames` (`publication`), which asks for it; `skep_client::publication::request` (`Request::frame`), which compares it with what is sent.
  **Checked by:**
  - the documentation tests of `crates/skep-client/src/leak_gate.rs` (`Answer`, `Judged`) and `crates/skep-client/src/board/frames.rs` (`PublishFrame`): a block that must not compile, and beside it a twin that does
  - `crates/skep-client/src/publication/tests.rs` (`an_answer_makes_no_frame_for_other_words_another_order_or_other_neighbours`)

  **Closed:** none yet.

## Renames and restatements

- **SP-38 A word that names two things in one file is sorted by a
  reviewer's read, never by a substitution.** A rename moves one sense of a
  word, and a substitution over a file moves every sense. So where a file
  holds a word in more than one sense, a reviewer reads each use. A tool's
  sort is a proposal, which the reviewer checks by class. Where the word
  has a second sense in the file, a rename by `sed`, a search-and-replace
  or a tool pass needs a reviewer's read. Code inside a multi-line string
  literal, or inside a doc-comment fence, takes the code's rule, not the
  prose's.
  **Holds it:** no component; a reviewer's read of each use holds it.
  **Checked by:** no test yet, since no test can tell one sense of a word from another. The review of a rename's diff checks each use, by class.
  **Closed:** none yet. From P90.
- **SP-40 A restatement of another crate's private relation names every
  site that restates it.** A crate may restate another crate's private
  relation, one it cannot call and so derives again. It names every site
  that restates the relation, in one place: its manifest's note on its
  dependency on that crate. So a change to the relation finds each copy. A
  new copy adds its site to the note in the same commit. No copy goes
  unnamed, and no note names one site where two restate the relation.
  **Holds it:**
  - `crates/skep-discovery/Cargo.toml` (the notes on its dependencies on `skep-arrangement` and `skep-links`)
  - `skep_discovery::pointwise` (`SpanBounds::overlaps`) and `skep_discovery::sets` (`ExtentUnion::touches`), which restate the link store's private overlap
  - `skep_discovery::survival` (`DeletePartition::of`), which restates the arrangement's private admission of a delete

  **Checked by:** `crates/skep-discovery/src/pointwise.rs` (`overlaps_answers_as_classify_spans_on_every_pair_of_mixed_lengths`), `crates/skep-discovery/src/sets.rs` (`the_union_touches_a_span_exactly_where_some_ispans_extent_overlaps_it`) and `crates/skep-discovery/tests/it/survival.rs` (the preview held to the delete's verdict) hold each copy to the relation it restates. No test yet holds a note to its copies. One would find each restatement named in its crate's manifest.
  **Closed:** none yet. From P92.

## Classes with no rule

Each is a cluster of three or more issues that no component closes
today. The rule is the owner's, by an investigation. This list names the
class, its issues and the question a rule would have to answer.

- **A lock held across I/O.** #89, #206 (closed); #475, #499, #534,
  #616 (open). The one decided site is the PUT's arm (`skep-media`'s
  crate doc: the PUT "takes no `Serial`"). The notice door's queue is one
  answer for one kind of write. The question: which I/O may a lock of the
  write path be held across? The journal's own barrier is held by design.
  And where does each other read, unlink or dial move: before the lock,
  after it, or onto a thread of its own?
- **A read that re-reads the whole.** #48, #63, #110, #291, #406,
  #407, #432, #526 (closed); #462, #466, #467, #468, #474, #476, #553,
  #576 (open). The question: which whole-store walks want an index of
  their own, and which a line that carries its classification? And what
  does each cost at the open and at the write?
- **A pass that stops at one bad entry.** #236, #415 (closed); #480,
  #494, #495, #586 (open). The question: when a pass over many entries
  meets one it cannot read or remove, does it go on? And what does it
  answer for the entry it passed over? The key store, the pruner and the
  open would share this listing policy.
- **A held write's state, said to no one who can act.** #550, #531,
  #532, #551, #607, #608, #609 (open). The question: who is told of a
  held burst's state and its board's, and in which words? And which
  answer does each word promise?
