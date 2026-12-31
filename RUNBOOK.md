# Running a board

This file is how to run a skep board. One `skepd` process serves
one board from one data directory. It is for whoever runs a board,
a self-hosted one included. §10 runs `skep-provision`, the service
that makes boards for other people.

Every line quoted here is one this build writes: `skepd`'s, or in
§10 `skep-provision`'s. Most lines on stderr begin `skepd: ` and the
UTC time. A quote starts after the time. A name in braces stands for
what the daemon fills in.

## 1. The full volume

Take the steps of this section and the next in their order. Done
in the wrong order, either one takes a board down. The volume is
the filesystem the data directory lives on. The daemon tells two
states of it apart.

1. **Tell the two states apart.**

   *At the floor*, the volume's free space is below the floor in
   force. The floor is the room the daemon holds back from deposits
   (step 6). Uploads are refused `507 deposit_refused` with `scope`
   `floor`. Every other write is served. The daemon says so once, at
   the first refusal:

   ```
   failure: deposits refused at the floor: the volume's free space {free} bytes is below the floor in force {floor}; every write but a deposit serves; the acts: room on the volume, a pass run early
   ```

   When an upload next finishes above the floor, it says so once
   more:

   ```
   landing: deposits admitted again: an upload of {bytes} bytes finished with the volume's free space {free} bytes above the floor in force {floor}
   ```

   Where the host will not read the volume's free space, the floor
   binds the same way. Its line names the failed read:

   ```
   failure: deposits refused at the floor: the volume's free space is unread ({cause}), so the floor in force {floor} admits no deposit; every write but a deposit serves; the act: check the volume's mount, its device and the data directory's permissions, as the cause names; room on the volume clears nothing
   ```

   `{cause}` is the blob store's account, `blobs/: statvfs:
   {error}`, the OS's own words last. Room clears nothing here, and
   neither does the pruner's pass. Read the OS's words:

   - `No such file or directory`: the volume is unmounted from under
     the data directory, or `blobs/` was removed.
   - `Permission denied`: a permission on the data directory or a
     directory above it.
   - `Input/output error`: the device.
   - `Stale file handle`: a network volume.

   `df` run on the data directory's `blobs/` reads what the daemon
   reads, and fails the same way. Where the volume was unmounted,
   mount it again before any restart. A start without it is
   refused, exit 2, and creates nothing. Its line begins
   `skepd: no board at {path}` (Start, step 2). Never answer that
   line with `--create`: that begins a new, empty board there. Once
   the read answers with room, the next upload is admitted, and its
   finish says so.

   *Full*, the board's own writes are refused. Any one of these
   says so:

   - A write is refused with the code `durability`. The daemon says
     so once, and again only after a write lands in between. Its
     `{detail}` names the file, the act and the OS's words, as in
     `seg-{n}.wal: append: No space left on device …`:

     ```
     failure: a write was refused at a full volume at position {position} ({detail}): no write lands until room is freed on the volume; reads serve; the next write succeeds by itself once room stands, and no restart is owed — a restart before room stands runs its open into the full volume, and where the open refuses, reads stop with it
     ```

     The first write that lands after it says so once, with the
     refusals it ends and how long they stood:

     ```
     landing: writes land again at position {position}, {n} refused over {ms} ms since position {position}
     ```

   - A checkpoint fails. It is said at each attempt:

     ```
     failure: checkpoint FAILED after {ms} ms (the head stood at position {position} when the run began): the volume is full ({error}); the journal is not reclaimed and holds every commit; the next attempt is at the cadence's next crossing
     ```

   - `feed-attest.log` fails a line. The daemon says so once, and
     refuses every write `poisoned` until a restart. Reads serve:

     ```
     failure: feed-attest.log: position {position}'s line could not be written ({error}); every later write is refused until a restart, whose open rebuilds the line from the journal
     ```

     On a full volume `{error}` reads `the volume is full (…)`, and
     the line goes on: `; free room on the volume first: the
     restart's open writes the line back, and on a full volume it
     refuses and reads stop with it`. For every other cause it asks
     for a check first, of the volume, its device and the board
     user's quota.

   - A change-feed file stops taking lines. The board serves on from
     what it holds in memory. `{file}` is one of the four index
     files: `feed-index.log`, `feed-offsets.log`, `feed-masked.log`
     or `feed-streams.log`.

     ```
     failure: commits.log append failed at position {position}: {error}; this file takes no further line, so the next open re-derives from {position} as bare entries; every write until then is held in memory alone, its key and its time lost at that open, the journal held back for it and growing — restart soon
     failure: {file} append failed at position {position}: {error}; this file takes no further line until a restart, whose open re-derives it — the board serves from memory, and nothing is lost
     failure: commits.log rewrite failed past its rename: {error}; this file takes no further line, so the next open re-derives above position {position} as bare entries; every write until then is held in memory alone, its key and its time lost at that open, the journal held back for it and growing — restart soon
     failure: {file} rewrite failed past its rename: {error}; this file takes no further line, so the next open re-derives above its fence at position {position}
     ```

     A full volume's `{error}` reads `the volume is full ({the OS's
     text})`. An append's line ends on the act owed before that
     restart: `; free room before that restart: …`, or a check of the
     volume, its device and the board user's quota.

   - A checkpoint's wait for the disk fails for `commits.log`,
     `feed-attest.log` or `feed-index.log`:

     ```
     failure: {file}: the wait for the disk at the landing at position {position} failed: {error}; what the file holds above position {above} may not be on the disk, whatever a later wait answers; no write is refused for it, and the journal it can be made from again is held back and grows until a restart, whose open writes the file anew — restart soon
     failure: {file}: the landing at position {position} could not wait for the disk: {error}; it gave up nothing the file's lines could still be made from, and the next landing tries again
     ```

     The first goes on with the act owed, as an append's line does.

   - An upload is answered `500 blob_io`, its detail naming the
     file, the act and the OS's cause. The pruner's hourly line ends
     with a clause naming `blobs/uploads.log` or `blobs/leases.log`,
     what stopped it, how long ago and the appends refused since:

     ```
     ; STOPPED: blobs/uploads.log takes no append until a compaction completes — {cause}; stopped {ms} ms, {n} appends refused
     ```

     `{cause}` ends in the OS's own words: `its append failed
     ({error}) and the cut back to its last whole line failed too
     ({error})`, or `its rewrite failed past its rename ({file}:
     {act}: {error}): the rewrite stands at its name`. A full
     volume's `{error}` reads `the volume is full ({the OS's
     text})`.

   - The kernel halts its writes. Every write is refused
     `poisoned`, and the daemon says once:

     ```
     failure: the kernel halted its write paths at position {position}: {cause}; every write is refused poisoned until a restart; reads serve; check the volume and the device, then restart
     ```

     `{cause}` is the kernel's account of the failure: the
     transaction by its positions, and each file, act and OS's
     words.

   A volume can be full of files while it holds bytes to spare. On
   a volume of many small deposits, the inodes run out first. The
   board's writes are then refused as *full*. Their causes read `the
   volume is full (… No space left on device …)`. The journal's and
   the checkpoint's first name the file they could not create:
   `(seg-{n}.wal: create: No space left on device …)` or
   `(checkpoint.tmp: create: …)`. Yet the floor never binds, and
   each checkpoint's landing names gigabytes free. `df -h` agrees,
   and `df -i` shows the inodes spent.

   A write can be refused for a cause other than room, and it is said
   by its own line. The journal's other causes include:

   - the board's user over its quota, `Disk quota exceeded`;
   - the device answering `Input/output error`;
   - a volume remounted read-only.

   Such a write is refused `durability`, disposition `retry`, as at
   a full volume. The daemon says so once per cause until a write
   lands. `{detail}` is the kernel's account, the OS's own words
   last, as in `seg-{n}.wal: append: {error}`:

   ```
   failure: a write was refused durability at position {position} ({detail}): no write lands until its cause clears; reads serve; check the volume, its device and the board user's quota — the next write succeeds by itself once the cause clears; a restart before then runs its open into the same cause, and where the open refuses, reads stop with it
   ```

   No checkpoint line comes, and `writes.halted` stays `false`. The
   floor never binds, and `df -h` shows room. For a quota, run
   `quota -v` as the board's user: it shows the quota spent. For the
   device, read the OS's own log, `dmesg`.

   A deposit's file the store cannot read is said by its own line
   too. Where a read of a deposited file fails, a cell over that
   deposit is refused `lease_lapsed`, as if the deposit were gone.
   Its owner's listing of deposits marks it `lapsed`. The file may
   still stand whole, and nothing is removed for it. Every other
   write serves. The daemon says so once, at the first such read,
   and once more for each cause of another kind:

   ```
   failure: a deposit's file is unread ({cause}): a cell over it, or over any deposit whose file the store cannot read, is refused as if the deposit were gone, and its owner's listing of deposits marks it lapsed, until the read answers; nothing is removed for it, and every other write serves; the act: check the volume's mount, its device and the data directory's permissions, as the cause names
   ```

   `{cause}` is the blob store's account, `blobs/blake3/{hex}:
   stat: {error}`, read as the floor's unread line's is above. `Not
   a directory` is a file standing where `blobs/` or `blobs/blake3/`
   should be. `stat` run on that file, as the board's user, reads
   what the daemon reads. Once the cause is cleared, the next read
   of that file says so once. That read is a request's, or the
   standing line's own (step 8). `{n}` counts the requests' reads
   that failed meanwhile:

   ```
   landing: a deposit's file is read again (blobs/blake3/{hex}), {n} reads failed over {ms} ms
   ```

   A file the device lost is put back beside the serving daemon by
   the pull with `--hash` (Restore, step 6). Its owner's upload of
   the same bytes also replaces it, where the store can write.

2. **Make room first.** Grow the volume, or free space that
   something other than the board holds. Grown room ends the floor's
   refusals at the next upload. It raises the default per-account
   limit, one part in 8 of the volume's capacity, only at the next
   start (Start, step 3, item 9).

   Where the inodes are spent (step 1), only removed files or a
   grown volume make room. An ext4 volume's inodes grow with it. A
   large file freed elsewhere frees one inode, however many bytes.
   Where the board's user is over its quota (step 1), raise the
   quota, or remove files that user owns outside the data directory.
   The next write then succeeds by itself. Do not restart before
   then (step 4).

   Never delete, move or truncate a file in the data directory to
   make room. That includes:

   - the journal's files: `seg-<n>.wal`, `checkpoint.<n>`,
     `checkpoint.tmp` and `kernel.lock`;
   - `feed-attest.log`;
   - the deposited files under `blobs/`;
   - each file whose name holds `.cut-`.

   A `.cut-` file holds bytes an open cut as damage and kept (Start,
   step 3, item 8). The open and the standing line list them while
   any stands. Copy one off the volume before you remove it.

   A pattern such as `feed-*.log` matches `feed-attest.log` too.
   Nor move `blobs/` to another disk behind a symbolic link or a
   mount to make room (Start, step 2).

3. **At the floor, run the pruner's pass early.** A restart runs
   it, once the open is done and the cell index is rebuilt. After
   that it runs hourly. A restart is how to run the pass early, not
   a way to make room. The pass removes expired partial uploads, and
   deposited files that no cell names and no live lease holds. It
   never touches a placed picture. Its line says what it did and
   freed, each blob log's size, how long it took and the daemon's
   memory:

   ```
   landing: pruner: {n} expired partials removed, {n} files unlinked, {n} kept, {n} asides removed, {n} bytes freed; blobs/uploads.log {n} lines ({n} bytes); blobs/leases.log {n} lines ({n} bytes); the pass took {ms} ms; the process's resident set {bytes} bytes, the largest of this uptime's readings {bytes} bytes
   ```

   `{n} bytes freed` is the room the pass made. Where it is `0`
   beside files unlinked, a hard-link copy of the data directory
   still holds those files. `cp -al` and `rsync --link-dest` make
   such copies. Give the copy bytes of its own, or remove it (Back
   up, step 1). Where the line goes on with `the unlink pass halted:
   {why}`, the pass unlinked no file. A log the pass rewrote adds
   `— compacted from {n} lines ({n} bytes)`. A slow pass is a slow
   volume.

   Where a step of the pass failed, the line is a `failure:`. It
   names each failure in step order, ahead of the same figures. Each
   gives the step, the store's words for its first failed act, and
   how many of its acts failed.

   ```
   failure: pruner: the pass failed: {step}: {cause} — the first of {n} failures; {n} expired partials removed, {n} files unlinked, {n} kept, {n} asides removed, {n} bytes freed; blobs/uploads.log {n} lines ({n} bytes); blobs/leases.log {n} lines ({n} bytes); the pass took {ms} ms
   ```

   `{step}` is `step (a), the expired partials`, `step (b), the
   halts' read` or `step (c), the unreferenced files`. The rest of
   the pass runs past a failure, so the figures are what it did.
   Read the count beside the figures: every removal failing, with
   nothing removed, is the directory or the device; one failing is
   one file. A failure at step (b) adds `the unlink pass halted: the
   halts are unread, so no file is judged`. Act on a cause that names
   a stopped log as step 5 says.

   Where step (a)'s cause names a partial the OS will not remove,
   `a partial in blobs/{designation}/: remove: {error}`, clear the
   cause the error names. Such a cause may be an immutable flag, the
   directory's permissions or the device. The partial goes at the
   first pass after its cause is cleared. A restart neither clears it
   nor is needed: the next open leaves it too, says so (Start, step
   3, item 9), and serves.

4. **When the volume is full, never restart before there is
   room.** A restart's open writes before it serves. Where any of
   its writes is refused, the open stops with exit 1. A board that
   was still serving reads is then down:

   ```
   skepd: change-feed sidecar: {file}: {error}
   skepd: blob store: {file}: {act}: {error}
   skepd: engine open: journal open/recovery I/O failure: seg-{n}.wal.cut-{byte}: {act}: {error}
   ```

   Make room for a second copy of each file the open rewrites. The
   lines give their sizes:

   - the blob store's two logs: the pruner's last line, as
     `blobs/uploads.log {n} lines ({n} bytes)`;
   - `commits.log` and `feed-attest.log`: each checkpoint's landing
     line (step 6);
   - `feed-attest.log`: the open's report too (Start, step 3, item
     11);
   - the four index files: no line.

   A start that accepts a damaged journal tail's cut first keeps the
   cut bytes (Start, step 3, item 8). That takes at most one
   segment's room. A keep refused cuts nothing.

5. **Then act on the line you saw.**

   - The floor's line with the free space unread: clear the cause it
     names, as step 1 reads it. Room and the pass clear nothing.
     Where the volume was unmounted, mount it before any restart.
   - A deposit's file unread: clear the cause it names, as step 1
     reads it, and soon. Meanwhile each person who places that
     picture's cell, or lists their deposits, is told the deposit is
     gone. `Input/output error` is the device, as for `500 blob_io`
     below. Where the device lost the file, put it back (Restore,
     step 6). Room and the pass clear nothing.
   - `feed-attest.log`'s line: make room, or clear the cause its line
     names, then restart. Where the cause still stands, that open
     refuses, and reads stop. While the walk behind the listener has
     positions to re-cover, let its `landing:` line come first
     (Restart, step 3).
   - A change-feed file's stop: make room, or clear the cause its line
     names, then restart. Restart soon where the file is
     `commits.log`. The journal grows meanwhile (step 6).
   - A checkpoint's failed wait: clear its cause, then restart soon.
     The open writes the file anew and says so (Start, step 3, item
     11).
   - The checkpoint's failure: make room, and nothing more. The next
     attempt comes by itself, after another `--checkpoint-every`
     commits (Start, step 2) or a quarter of the newest checkpoint's
     size in journal bytes, never less than 24 MiB. Where the run had
     made room first, its line names what went. Where nothing
     could go without a risk to the next start, it says so.
   - The write refused at a full volume: make room (step 4).
   - A write refused `durability` for a cause but room (step 1): act
     on the cause its line names. Treat a quota as step 2 says, and
     `Input/output error` as for `500 blob_io` below. Do not restart
     before the cause clears. On a volume remounted read-only, or a
     device answering `Input/output error`, copy the data directory
     while it still reads. Then repair the volume.
   - `500 blob_io`, or a log the pruner names `STOPPED`: act on the
     words its detail or its cause carries.
     - `the volume is full (No space left on device …)`: make room.
       The client's resume continues the upload from its last
       durable point. A finish that met a stopped log finishes once
       the stop lifts. The next hourly pass rewrites a stopped log
       whole, and says so:
       `; blobs/uploads.log's stop lifted, rewritten whole after {cause}; stopped {ms} ms, {n} appends refused`.
       Where the pruner's thread has ended, as `pruner thread ended:
       …` says, the stop stands until a restart.
     - `Read-only file system` or `Input/output error`: the volume
       or its device has failed, and room does not help. Stop the
       daemon. Repair or replace the volume, restoring from a copy
       where the device lost data (Restore). Then start again. A
       deposit's file unread with the same cause (step 1) is the
       same device.
     - `Disk quota exceeded`: the board's user is over its quota.
       Act as step 2 says.
     - `no partial stands for this upload`, on a resume: that
       upload's finish failed past its rename. Neither room nor the
       pass brings it back. The act is the client's, as the detail
       says: end the upload and PUT its bytes again. The re-PUT puts
       back all there was to lose, so it is never a case for
       Restore.
   - The kernel's halt, or writes refused `poisoned` with no
     `feed-attest.log` line: where the volume is full, make room.
     Then restart. While the walk behind the listener has positions
     to re-cover, let its `landing:` line come first (Restart, step
     3).

6. **Know what the floor keeps meanwhile.** The floor in force is
   the larger of 256 MiB and twice the newest checkpoint's size
   plus 128 MiB. It is read again as each checkpoint lands. No
   deposit may take the volume below it. It holds back nothing else
   that fills the volume. The open names the floor in force and the
   free space (Start, step 3, item 9). So does each line that
   follows a landing:

   - each checkpoint's landing line, below;
   - the backstop's line, `checkpoint: the cadence outran the
     checkpoint thread; …; the newest checkpoint at position
     {position} ({bytes} bytes): …`;
   - a checkpoint's failure after a base landed.

   ```
   landing: checkpoint at position {position} landed ({bytes} bytes) in {ms} ms; {reclaimed}; the cadence's byte bound {bytes}, the media floor in force {floor}, the volume's free space {free}; …
   ```

   `{reclaimed}` reads `{bytes} journal bytes reclaimed` or `nothing
   reclaimed`. Under `--reclaim-journal never` it always reads
   `nothing reclaimed` (Start, step 2). `{free}` reads `unread` where
   the host refused the read. The floor's line and the standing line
   then name its cause (step 1).

   Where the landing removed a checkpoint, a clause names each file
   and its length: `; checkpoint.{n} removed ({bytes} bytes)`. The
   daemon keeps as many checkpoints as `--retain-checkpoints` names,
   two by default (Start, step 2).

   Where some of the change feed is not safe on the disk yet, the
   landing keeps what it can be made from again, and says what stays:

   ```
   ; HELD BACK: checkpoint.{n} and {bytes} journal bytes stay, since the change feed may still have to be made from them: {why}
   ```

   `{why}` ends on what lets it go: by itself, or a restart once a
   cause is cleared. Until that restart the journal grows with every
   write, past what the floor keeps room for. Where it goes before
   the next landing, a line says so:

   ```
   landing: what was held back for the change feed is given up, nothing needing it now: checkpoint.{n} ({bytes} bytes) and {bytes} journal bytes; the volume's free space {free}
   ```

   Further on, `the write guard taken {n} times since position
   {position}, {n} of them after a wait` says how busy writing is. A
   share of waits that climbs from landing to landing means writing
   nears the load at which writes are refused `503 write_busy`.

   Next, `the change feed holds every line from position {position}:
   commits.log {bytes} bytes, {n} entries resident, the most this
   uptime {n}` gives `commits.log`'s size and the feed's entries in
   memory. Where the file lacks the last positions, the clause goes
   on `to position {position}, and none on file above it yet`. Those
   entries stay within a window of 2,048 positions. A
   figure above it is the writes a walk behind the listener held
   until its landing (Start, step 3, item 11). The line ends with
   `; feed-attest.log {bytes} bytes, {n} slots resident`.

7. **Know what no act clears.** The change feed's six files are kept
   whole from genesis. Nothing the daemon does shrinks any of them:

   - `commits.log` and its four index files gain a line each per
     commit. That is about 210 bytes a commit in all, 98 of them
     `commits.log`'s. A commit naming more documents writes a longer
     line.
   - `feed-attest.log` gains a line for every attested commit, about
     6.9 KB.

   Size the volume for the board's whole history of events and its
   signed history. The feed's memory stays within the window step 6
   names, whatever the files' size. Each landing line names both, so
   a resident set that climbs is told apart from a leak.

8. **Watch between the lines.** `GET /health` answers
   `writes.halted` as `true` while either halt stands. Its
   `conditions` hold one object per system producer whose last shot
   was refused, and are empty otherwise. The producers are the head
   writer, the time writer and the registry seed. And once an
   hour, while any bad state stands, the daemon writes one
   `standing:` line naming each, its clauses joined by `; `, in this
   order:

   ```
   the write path is halted since position {position} (feed-attest.log)
   the kernel is poisoned since position {position}
   the {producer} producer's last shot was refused at its {act} ({cause}) at position {position}, {n} attempts refused since its last landing
   a history read found the journal unreadable at position {position}
   {file} stopped since position {position}
   {file} may lack on the disk what it holds above position {above} ({cause})
   the journal is held back above position {above} until a restart
   the pruner's thread is gone
   {n} of {workers} worker threads are gone
   the feed walk's thread is gone; positions ({low}, {head}] stay uncovered
   {n} more panics at {location} while serving {route} since its last line
   {n} panics at sites past the hook's memory of 1024
   the cell index failed to build
   deposits refused at the floor (free space {free} below the floor in force {floor})
   a deposit's file is unread ({cause}), {n} reads failed over {ms} ms
   CLAIMED-PERMISSIVE
   kept files beside the journal and the logs: {n} ({names})
   ```

   Each clause carries the position or the file its first line
   named. The damage's site reads `at position {position}`, or
   `({file}: {act}: {error})` where the read failed. Where the host
   refused the free space's read, the floor's clause names the cause
   in place of the figures: `deposits refused at the floor (free
   space unread: {cause})` (step 1). The kept files are listed by
   name at each tick (Start, step 3, item 8). A panic's clause names
   the site and the route its first line named. What ends each:

   - the write path's halt and the kernel's: a restart, once the
     volume has room and the device answers (step 5).
   - a producer's refusal: that producer's next landed shot. The head
     writer's comes at the first write after its cause is gone (step
     5). The time writer's comes at the first write of the next hour.
     The registry seed's comes at the next open (Start, step 3).
   - the history read's damage: a restart, after the acts Restore's
     lead names.
   - a stopped file: a restart once there is room (step 5). Restart
     soon where the file is `commits.log`: every write after its stop
     is held in memory alone.
   - a file that may lack lines on the disk, and the journal held
     back: a restart soon, once the cause is cleared (step 5).
   - the pruner's thread: a restart. The blob logs' stops stand until
     it.
   - the worker threads: a restart. The board serves on the workers
     left, and the binary exits 1 once none is left (Stop, step 3).
   - the feed walk's thread: a restart soon, as for `commits.log`'s
     stop. Meanwhile `/changes` refuses pages into the region
     (Restart, step 3).
   - a panic's clause: it is said once with its count, and again
     only where more came. A clause at tick after tick is a recurring
     defect. Keep its first line, `failure: {thread}: a thread
     panicked at {location} …` (Stop, step 3), and report it with
     the route. Where the line's message is
     `OS entropy unavailable: …`, mend the host's entropy source.
     Until then `GET /challenge` and `POST /session` answer
     `500 internal_panic`. Each `POST /session` counted leaves a
     session that nothing can close.
   - the cell index: a restart. Uploads and the listing of one's
     deposits are answered `503 index_failed` until it (Start, step
     3, item 18).
   - the floor: room (steps 2 and 3), the refusals ending at the next
     upload. Where its clause reads the free space unread, the cause
     it names, cleared (step 1).
   - a deposit's file unread: the cause it names, cleared, or the
     file put back (step 1).
   - `CLAIMED-PERMISSIVE`: a restart with `--no-local-trust`, where
     local trust on a claimed board was not meant (Start, step 3,
     item 13).
   - the kept files: your removing them, once each is copied off the
     volume and the writes it held are accounted for (step 2). No
     open removes one.

   Where the stream holds `checkpoint thread ended: …` or
   `checkpoint thread: the OS refused it …`, no standing line comes
   until a restart. Its absence then says nothing of the board's
   health. Restart soon: until then each second crossing's
   checkpoint holds every write for its length. A panic's count then
   comes on its site's next line past the hour, `; {n} more at this
   site since its last line`, or at the exit.

## 2. Restore

**A history read can find the damage first**, while the board
serves. A read of an earlier position that meets the damage is
answered `500 history_corrupt` or `500 history_io`. Such reads are
`POST /op-at`, `GET /chain?at` and `GET /dump?at`. The daemon says
so once:

```
failure: history: journal corrupt at rest; position {position} names the damage: {account}; reads at the head and every write serve on, since neither reads the journal back, but the next start's open reads the journal above its start point and may refuse on the same file: copy the data directory, run skepd inventory over the copy (its open reads the journal as a start does), and restore what it refuses from a copy before the board restarts; where no copy holds that file whole, keep the board serving and do not restart it until the next checkpoint lands: an open then starts above the damage and passes it over; check the volume and its device
```

Every hourly `standing:` line after it carries `a history read
found the journal unreadable at position {position}`. An I/O failure
reads `history: history read I/O failure: {file}: {act}: {error}; …`
instead, without the wait for a checkpoint.

Take the steps before a restart, not after it:

- copy the data directory;
- run the inventory over the copy (Back up, step 2);
- have the act its account names ready before you stop the daemon.

Where the inventory refuses and no copy holds the damaged file
whole, rewind nothing and do not restart. Keep the daemon serving
until the next checkpoint lands. Then an open from it passes the
damage over, loses nothing, and says so (Start, step 3, item 5).
The landing's line begins `landing: checkpoint at position
{position} landed …` (The full volume, step 6). It comes at the
cadence The full volume, step 5, gives. Copy the data directory
again after the landing, and run the inventory over the new copy.
Where it answers its object, the journal opens as a start's would.
Until that landing, a crash or a reboot meets the refusal.

An I/O failure is never passed over in a file the open reads. In
the active segment no checkpoint helps: the act is the device's, or
the rewind. In a closed segment that no copy holds whole, the same
wait serves.

**Read the refusal before you restore.** An open the journal's own
data refuses says so on one line: `skepd: engine open: durable
committed data cannot be read; position {position} names the
damage: {account}`. It leaves every segment and checkpoint as it
found them. First copy the data directory aside, whole. Then act on
the account:

- `damaged sync word: {segment} opens with …`: restore that one
  file from a copy, or rewrite its first four bytes as the account
  says, and start again.
- `corrupt run … {segment} is closed — {next} follows it …`:
  restore that one segment, alone, from a copy that holds the
  segment named after it. Then start again. Nothing is lost. Where
  `commits.log`'s walk met the same damage first, with
  `commits.log's walk: the journal refused …` (Restart, step 3), put
  back `commits.log` too. Take it from a copy taken before the open
  the walk ran in. Every write since that open then comes back as a
  bare entry, its key and its time lost.
- `corrupt run …` with `… {segment} is the active segment …`:
  restore the data directory whole from one copy (the steps below).
  That rewinds the board to that copy.
- `{segment} is {n} bytes, past …` or `{segment}'s frames could not
  be enumerated …`: where the file is not one of this board's
  segments, move it out of the data directory. Where it is, restore
  it from a copy.
- `chain break at the base: checkpoint.{n} …`: move
  `checkpoint.{n}` out of the data directory and start again.
- `chain break: …` or `chain break at an edited transaction: …`:
  restore the data directory from a copy you trust (the steps
  below). Keep the refused directory for whoever investigates.
- `damaged journal tail: the {bytes} bytes after the last committed
  marker at position {head}, from byte {byte} of {segment}, are not
  a crash's — …`: the write those bytes held may have been
  acknowledged. Take one of the two acts the line names. Restore
  `{segment}` from a copy that holds it whole. Or start once under
  `--cut-damaged-tail`, which first keeps the bytes beside the
  journal as `{segment}.cut-{byte}` (Start, step 3, item 8).
- an account in the serializer's own words, such as
  `invalid value: …` or `… expected variant index …`: a newer build
  wrote a record this build cannot decode. Run that build (Upgrade,
  step 5).

A journal of another format, and a fallback chain with no
checkpoint left to stand in, are answered in Upgrade, steps 3 and 4.

1. **Stop the daemon** (Stop).

2. **Prove the copy** if it was not proved when it was taken:
   `skepd inventory --data-dir <COPY>` (Back up, step 2).

3. **Replace the data directory whole, from that one copy.** Never
   put the journal of one moment beside the `blobs/` or the
   `feed-attest.log` of another. Keep the directory readable by you
   alone. The daemon refuses to start on one that other users can
   read, and names the `chmod 700` that fixes it (Start, step 3).

   The directory holds none of the board's settings. Start it under
   the ones kept beside the copy (Back up, step 1). Put back the
   file `--blocked-prefixes` names first. Started under the defaults
   instead, the board comes back with local trust on, no configured
   origin and its off-board test off. The open's report says each.
   The blocked list costs more:

   - with the flag kept and its file absent the start is refused,
     exit 1;
   - with the flag dropped, every standing takedown lapses, and the
     open says only that no file was named.

   Read the open's items 13 to 16 (Start, step 3) against the
   board's last report before the copy. Restart under the right
   settings where they differ.

4. **Start only once all of `blobs/` has landed.** An open before
   then retires each upload whose partial file has not arrived. It
   also removes each partial file whose record has not.

5. **Read the open's report** (Start, step 3), and look for a cut
   line for `feed-attest.log`. It ends one of four ways. Two owe
   nothing. The first says the open rebuilt what it cut:

   ```
   failure: feed-attest.log: trust ends at position {last} (byte {n} of {length}); the {k} bytes after it are cut; every cut line lies above the reclaim floor at position {floor} and is rebuilt from the journal
   ```

   The second comes in place of any other, when the cut took no
   signature:

   ```
   failure: feed-attest.log: trust ends at position {last} (byte {n} of {length}); the {k} bytes after it are cut; they held an open's fence line alone, and the cut took no signature
   failure: feed-attest.log: trust ends at position {last} (byte {n} of {length}); the {k} bytes after it are cut; the board is unclaimed, and the cut took no signature
   ```

   Where the journal refused the rebuild beside it, the refusal's own
   line, below, says what that refusal costs. The other two endings
   mean signatures held nowhere else are gone from the file. The
   refusal's own line follows them:

   ```
   failure: feed-attest.log: trust ends at position {last} (byte {n} of {length}); the {k} bytes after it are cut; the lines between position {edge} and the reclaim floor at position {floor} are LOST unless the board directory's backup is restored
   failure: feed-attest.log: trust ends at position {last} (byte {n} of {length}); the {k} bytes after it are cut; every cut line lies above the reclaim floor at position {floor}, but the journal refused their rebuild: they are LOST unless the board directory's backup is restored
   failure: feed-attest.log: the journal refused the rebuild above position {last} ({account}): any attested commit in ({last}, {head}] serves attest: null, its line LOST at this store and not retried — restore this file and the segment the account names from a copy taken before this open (RUNBOOK §2)
   ```

   The first goes on with what `commits.log` records between
   `{edge}` and the floor. The copy you restore must hold those
   positions. The clause reads one of:

   - `; commits.log records {n} attested commits there, positions {first}–{last}`;
   - `; commits.log cannot tell which commits there were attested, positions {first}–{last}`;
   - `; commits.log records {n} attested commits there, positions {first}–{last}, and cannot tell for positions {first}–{last}`.

   Where trust ended at a damaged line, the open first keeps the cut
   bytes as `feed-attest.log.cut-{n}`, or `….{k}` where that name
   stood. The line then reads `…; the {k} bytes after it are cut,
   kept in feed-attest.log.cut-{n}; …`. Either LOST ending then reads
   `LOST unless restored from feed-attest.log.cut-{n} or the board
   directory's backup`. It goes on with the whole lines the cut took:
   `; the cut took {n} whole lines with it, positions
   {first}–{last}`. The copy you restore must hold those lines. The
   kept file is the first copy to read them back from.

   For a LOST ending, stop the daemon. Put back `feed-attest.log`
   from a copy that holds it whole and took it after its journal
   (Back up, step 1). Then start again. The same line on a board you
   did not restore, after a disk fault, calls for the same act.

   A copy with no `feed-attest.log` at all is begun afresh. The lines
   above the reclaim floor are rebuilt, and those below it are gone.
   Where one below could have held a signature, the open says so,
   with the same clause after it:

   ```
   failure: feed-attest.log was absent at this open and is begun afresh: the attested commits above the reclaim floor at position {floor} are rebuilt from the journal ({n} lines); every signature this board kept between position {edge} and position {floor} is LOST unless the board directory's backup is restored
   ```

   Without that line, the store held no signature below the floor.

   A copy with no `commits.log` loses every commit's key and time.
   The open says so:

   ```
   failure: commits.log was absent at this open and is begun afresh: every position in ({covered}, {head}] is walked from the journal as a bare entry, its op recovered where the journal names it — its key and its time are LOST unless the board directory's backup is restored
   ```

   Put back `commits.log` from the copy, whole, and start again.

   A copy with no `feed-index.log`, or one cut short, loses no row.
   The open rebuilds it while the board serves. Until the rebuild
   lands, `/changes` may refuse a page `503 feed_rebuilding`
   (Restart, step 3). But who may see a bare entry at or below the
   reclaim floor stands in that file alone. Without it, each such
   entry is shown to everyone. So put back `feed-index.log` beside
   `commits.log`, from the same copy.

   A copy taken while the daemon ran may hold lines past its own
   journal's head. The open drops them and keeps them as
   `{file}.cut-{byte}`. It says so for `commits.log` and
   `feed-attest.log`. After a journal tail cut that took acknowledged
   commits (Start, step 3, item 8), they are the cut commits' own.
   The line then ends `, whose markers the journal's kept file
   {segment}.cut-{byte} holds too`:

   ```
   open: {file} held {n} lines past the journal's head at position {head} (positions {first}–{last}): dropped and kept in {file}.cut-{byte} — a live copy taken after its journal holds them; after a journal tail cut that took acknowledged commits they are the cut commits' {testimony | signatures}
   ```

6. **Put back one deposited file**, a hole the inventory lists,
   with the pull:

   ```
   skepd pull --data-dir <DIR> --hash <HEX> <FILE>
   ```

   With `--hash`, take the hex from the inventory's `holes`. The pull
   then holds the file to that hash, and can run beside a serving
   daemon. Without `--hash`, the pull reads the board's journal, so
   stop the board first. It refuses, exit 1:

   - without `--hash`, a file no committed cell names;
   - a file whose bytes are not the hash named;
   - with `--hash`, a `--data-dir` where no directory stands.

   ```
   skepd pull: no committed reference cell names {hex}: the pull restores a file a cell already names and deposits nothing
   skepd pull: nothing installed: the file's bytes hash to {hex}, not the {expected} the cell names
   skepd pull: nothing installed: no directory stands at {dir}: the pull installs into a board's own directory and makes none
   ```

   Any other refusal before the install names the file and the act:
   `skepd pull: nothing installed: {file}: {act}: {error}`. A failure
   past the install says the file stands, but its durability is
   owed. Run the pull again once the volume answers:

   ```
   skepd pull: installed at blobs/blake3/{hex}, but {file}: fsync: {error}: the file stands under its hash and a power loss may yet take it; run the pull again once the volume answers
   ```

   On success it prints one line, and the daemon serves the file at
   its next fetch:

   ```
   pulled {hex} ({bytes} bytes) into {path}
   ```

   The pull holds back no floor. Beside a serving daemon, first check
   that the volume has room for the file above the floor in force.
   Each checkpoint's landing line names both (The full volume, step
   6).

7. **Know what an older copy does.** A restore from an older copy
   rewinds the board. Later writes take positions it had already
   used. Nothing the daemon writes tells a restored board from one
   that ran on. So whatever holds a position from before the restore
   must notice for itself:

   - `GET /health` serves `log_position` and `chain_head`;
   - `GET /chain?at={position}` serves the chain's value at a
     position;
   - a saved `(position, chain)` pair the board now answers
     differently marks the rewind;
   - so does a saved position past its head, answered
     `400 beyond_head`.

   The verifying resolver's mirror, `skep-resolve`, will not resume a
   copy the board no longer matches. A client that keeps its own
   index of the board may not check.

8. **After a compromise, discard the blob store's two logs before
   the board serves again.** The deposited files stay; the records
   that bind them go. With the daemon stopped (Stop):

   - prove the files first with `skepd inventory --data-dir <DIR>`
     (Back up, step 2). It lists the holes. A link or a special file
     planted under `blobs/` makes it refuse, and the open too (Start,
     step 3).
   - remove `blobs/uploads.log` and `blobs/leases.log`, and the
     `.compact` file beside either where one stands. Remove nothing
     else under `blobs/`.

   Then start. The cost:

   - every upload in progress is gone, its client's resume answered
     `404 no_upload`.
   - every deposit not yet placed in a cell is no deposit. The
     pruner's first pass unlinks its file, and its depositor PUTs it
     again.

   A placed picture keeps its file. Put back each hole the inventory
   listed with the pull (step 6).

## 3. Start

1. **Build the binary**, from the workspace root:

   ```
   cargo build --release -p skepd
   ```

   It lands at `target/release/skepd`. Or take the prebuilt archive
   for your platform, and check it as README.md's Prebuilt binaries
   section says. Name `-p skepd` alone in that command, never
   `--workspace`. Three features matter:

   - `observe`, on by default: the `GET /dump` route, a dump of the
     board's world. Build with `--no-default-features` to leave it
     out.
   - `client`, off by default: the guest reader at `GET /`, a page
     that reads the board and holds no key.
   - `test-hooks`, off: the test suites' hooks. Never build a binary
     you run with it. The one exception is `skep-dev serve --own`,
     under skep-cli's `dev-hooks` feature. It links one in-process,
     for a throwaway board that serves no one else.

2. **Run it**, for a notebook you keep, with its origin set and local
   trust off:

   ```
   skepd --data-dir <DIR> --create --origin http://127.0.0.1:8642 --no-local-trust
   ```

   `<DIR>`, or `SKEPD_DATA_DIR`, is the board's directory. It is the
   one setting the daemon requires. A notebook you keep lives in the
   platform's data directory:

   - on macOS, `~/Library/Application Support/skep/board/`;
   - on Linux, `$XDG_DATA_HOME/skep/board/`, by default
     `~/.local/share/skep/board/`;
   - on Windows, `%LOCALAPPDATA%\skep\board\`, once the daemon builds
     there (Running it as a service, 9.3).

   Any other path works on a filesystem that makes hard links,
   outside a synced folder (Back up, step 1). APFS, HFS+, ext4, XFS,
   btrfs and ZFS make them. FAT, exFAT and some network shares do
   not, and the daemon refuses to start on one (step 3).

   Give `--create` to the first start alone. It makes the directory
   where it does not exist, readable by you alone: the directory mode
   700, each file 600. The board begins at genesis, and the open's
   report says so (step 3, item 6). Every later start names the
   directory alone and recovers the board there.

   A start without `--create` on a directory holding no journal is
   refused, exit 2. Nothing is created and no port is held. A
   mistyped path, a volume not mounted over its mount point or an
   empty directory meets this refusal. So does `--create` on a
   directory holding a board:

   ```
   skepd: no board at {path}: no journal segment stands there; pass --create to begin one there, or name the board's directory; skepd --help prints the usage
   skepd: --create: a board stands at {path} already; start it without --create; skepd --help prints the usage
   ```

   The directory is one volume, the blob store inside it at `blobs/`.
   Never move `blobs/` to another disk behind a symbolic link or a
   mount. The daemon opens the store through either and serves on.
   But a snapshot of the data directory's volume (Back up, step 1)
   then holds none of the pictures' files. Nor does a copy that keeps
   the link as a link. Then the free space the open and each
   checkpoint's landing report is the other disk's. For room, grow
   the volume, or move the whole directory to a larger one with the
   daemon stopped. Start it only once all of `blobs/` has landed
   (Restore, step 4).

   `--origin` names the origin a signed session binds to. For a
   notebook that is the loopback address at the daemon's port, 8642
   unless `--port` names another. Once the board is claimed, a signed
   session is accepted from the configured origins alone. A claimed
   board with none refuses every one.

   `--no-local-trust` refuses a bare, unsigned session once the board
   is claimed. With local trust on, any loopback party may write as
   any principal. Leave local trust on only for a throwaway board you
   develop against (`README.md`, Running a daemon for frontend
   development). Every program on this machine, and every other user
   of it, can then read your drafts and write as you. Run `skep-mcp`
   with local trust off too, as you run `skep`.

   Every setting follows, these two among them, each with its
   environment variable where it has one. A flag beats its variable.
   A `SKEPD_` variable the daemon does not read is refused at start,
   exit 2. The refusal names it beside the ones the daemon reads.

   - `--port <PORT>`, variable `SKEPD_PORT`: the TCP port. Default
     8642; `0` picks a free port.
   - `--bind <ADDR>`, variable `SKEPD_BIND`: the address the port is
     bound on. Default 127.0.0.1. Change it only inside a container
     whose network is the boundary, as the hosted image does
     (`README.md`, Running the hosted image).
   - `--workers <N>`, variable `SKEPD_WORKERS`: request threads.
     Default 25, minimum 24. A count below the minimum is refused,
     exit 2, naming the minimum. A later build may raise the minimum,
     so a unit or an image that sets `SKEPD_WORKERS` takes the new
     figure before the upgrade. Each worker can hold one request body
     of up to 8 MiB on `/op` and `/op-at`. That costs about 160 MiB
     of transient memory per worker reading a body at the cap. So a
     raised count raises the daemon's peak memory with it.
     `failure: the worker pool is saturated` says every worker was
     busy at once. New connections, `/health` among them, waited
     until one freed. `landing: the worker pool has room again` says
     they have stood free a hold-down. A raised count gives more
     connections a worker, at the memory cost above. Where the line
     comes with a `/health` that hangs on the volume (step 6), more
     workers park as the rest did.
   - `--checkpoint-every <COMMITS>`, variable
     `SKEPD_CHECKPOINT_EVERY`: a checkpoint every this many commits,
     or sooner at a byte bound no setting moves. Default 1,024; 0 is
     refused, exit 2. A smaller count costs more writes and holds a
     shorter history on disk. With the next setting, it sets how far
     back the oldest kept checkpoint stands. That is the oldest
     moment `/op-at` can rebuild where the journal is reclaimed. It
     also bounds how much of a lost `commits.log` a walk re-covers
     (step 3, item 11).
   - `--retain-checkpoints <N>`, variable `SKEPD_RETAIN_CHECKPOINTS`:
     keep the newest N checkpoints, each a whole copy of the board on
     the volume. Default 2; 0 is refused, exit 2. The oldest is where
     the open falls back to when a newer one refuses (step 3, item
     5). Under the default, the journal is reclaimed below it. Each
     retained checkpoint is also held in memory, so a larger N costs
     resident memory too. One older stays beside them while the
     change feed may need it (The full volume, step 6).
   - `--reclaim-journal <POLICY>`, variable `SKEPD_RECLAIM_JOURNAL`:
     what a checkpoint's landing does to the journal below the oldest
     kept checkpoint. `below-oldest-checkpoint`, the default, reclaims
     it. A history read below that checkpoint then answers `410
     history_reclaimed`. `never` keeps every journal segment since
     genesis. Every past state then stays readable, at the cost of the
     whole journal on disk. Any other word is refused, exit 2. The
     three checkpoint settings are read at every start and kept
     nowhere. So a board run under `never` and restarted without the
     word reclaims at its next landing. The open names the three in
     force (step 3, item 4).
     Board `1.1`, the registry root, keeps its journal from genesis
     and starts under `never` alone. A start with `--node-prefix 1.1`
     under the default or any other word is refused, exit 2, before
     the data directory is touched:

     ```
     skepd: --node-prefix 1.1: board 1.1 is the registry root, which keeps its journal from genesis (REG-3.15); start it with --reclaim-journal never (or SKEPD_RECLAIM_JOURNAL=never); skepd --help prints the usage
     ```
   - `--local-trust` or `--no-local-trust`, variable
     `SKEPD_LOCAL_TRUST=true|false`: whether bare, unsigned sessions
     from this machine are honoured once the board is claimed. On by
     default. A board served to others must pass `--no-local-trust`.
   - `--uploads` or `--no-uploads`, variable
     `SKEPD_UPLOADS=true|false`: the upload family, open by default.
     Closed, an upload's creation and resume are refused
     `403 upload_refused`, its `detail` `uploads_closed`. Everything
     else serves.
   - `--origin <ORIGIN>`, variable `SKEPD_ORIGIN`, comma-separated:
     an origin the board answers for, repeatable. Any `--origin`
     replaces the variable's list. Repeated, the flags add to one
     another.
   - `--blocked-prefixes <FILE>`, variable `SKEPD_BLOCKED_PREFIXES`:
     the blocked-prefix list, read at start (step 8). A file that
     cannot be read, or is not a list, stops the start and leaves the
     directory as it found it. A replaced file is read again at the
     next request.
   - `--node-prefix <PREFIX>`, variable `SKEPD_NODE_PREFIX`: the
     board's node prefix, `1.N`. Without it the blocked-prefix list's
     off-board test is off. A daemon started at `1.1` is the registry
     root, the registry's own board, by that prefix alone. So is one
     started at `1.01`, while `1.1.3`, beneath it, is another board.
     The root keeps its journal from genesis, so it starts under
     `--reclaim-journal never` alone. Under the default or any other
     word it is refused, exit 2, before the data directory is
     touched:

     ```
     skepd: --node-prefix 1.1: board 1.1 is the registry root, which keeps its journal from genesis (REG-3.15); start it with --reclaim-journal never (or SKEPD_RECLAIM_JOURNAL=never); skepd --help prints the usage
     ```
   - `--cut-damaged-tail`, variable
     `SKEPD_CUT_DAMAGED_TAIL=true|false`: accept, for this one start,
     the cut of a journal tail the open refuses as damage (step 3,
     item 8). Every byte of it is kept beside the journal first. Give
     it to one start, by hand, and never keep it in a unit file. Left
     there, a later damage would be cut unasked.
   - `--create`: begin a board where none stands, as above. It is a
     flag with no variable, for the first start alone.
   - `--allow-preview-keys`: a development setting, with no variable.
     A served board runs without it.

   `skepd --help` prints the whole text. A command line the daemon
   cannot read is refused with one line, exit 2. Where stderr is a
   terminal, the whole text follows it. Anywhere else, a service
   manager's log among them, the one line ends by naming `--help`:

   ```
   skepd: --data-dir (or SKEPD_DATA_DIR) is required; skepd --help prints the usage
   ```

3. **Read the open's report** on stderr. After the prefix and the
   time, each line opens with a class word: `open:` for the report,
   `warning (at open):` or `warning (at start):`, `failure:`,
   `landing:`. The binary's own refusals, written as it exits, carry
   neither a time nor a class word. They are quoted whole, from
   `skepd:`. In the order the daemon writes them:

   1. The port, bound first, at the address `--bind` names. A port
      another process holds refuses the start, exit 1, before
      anything in the data directory is read or written:

      ```
      skepd: bind {address}:{port}: {error}
      ```

   2. A data directory that other users can read is refused, exit 1:

      ```
      skepd: the data directory {path} is mode {mode}: other users of this machine can read the board; chmod 700 {path} and start again
      ```

   3. The build's version and commit, as `skepd --version` names
      them, the formats it reads and its features:

      ```
      open: version {version} ({commit}); this build reads journal format SKJ4, checkpoint format SKC4 and world format 0x534b505700000001; built with {features}
      ```

      `{commit}` tells two builds of one version apart, and reads
      `of no commit` where no commit holds what was built. Then `{features}` lists
      `observe`, `client` and `test-hooks`, in that order, or reads
      `no optional feature`. Step 1's build reads `observe`. A binary
      you run never names `test-hooks` (step 1).

   4. The directory, before anything is read from it, then the three
      checkpoint settings this start runs under (step 2):

      ```
      open: data-dir {path}
      open: checkpoint settings: a checkpoint every {n} commits (--checkpoint-every), {k} retained (--retain-checkpoints), the journal reclaimed below the oldest retained checkpoint (--reclaim-journal below-oldest-checkpoint); read at this start alone, each the default where neither its flag nor its variable was given
      ```

      Under `--reclaim-journal never` the reclamation clause reads
      `the journal kept whole, never reclaimed (--reclaim-journal
      never)`. A board that ran under `never` and comes up without
      the word reads the default here. It reclaims at its next
      landing.

   5. Each retained checkpoint the open passed over:

      ```
      warning (at open): checkpoint.{n} is not a start point and was SKIPPED — {why}; the world was resolved from {base} and replayed forward from there
      ```

      `{why}` is the checkpoint's own refusal. One written before a
      change to the world's layout reads `a body in another layout of
      world format {format}, an older build's most often: its {slice}
      slice does not decode under this build's layout (the decoder's
      words: …)` (Upgrade, step 4). The board opened whole from
      `{base}`, so nothing is to undo.

      After them, the corrupt runs the open read below its start
      point and passed over:

      ```
      warning (at open): a corrupt run lies below the start point {base} and was PASSED OVER — corrupt run {span}, holding no position above position {n}: a history read from a base below position {n}, or an open that falls back to one, meets it and refuses; {act}
      ```

      Where there are several, the line opens `{runs} corrupt runs
      lie below … and were PASSED OVER — the first: …`. The board
      serves. A history read from an older base refuses at the run.
      So would this open, the day `{base}` fails to load. Do the act
      the line names while `{base}` stands:

      - a run in closed segments: restore those files alone from a
        copy that holds the segment named after them;
      - a run in the active segment: it stays until that segment has
        closed and a landing reclaims the journal below it.

   6. The recovery, `{base}` being `checkpoint.{n}` or `genesis`:

      ```
      open: recovered from {base} to position {position}, {n} commits replayed, in {ms} ms
      ```

      `{position}` is the committed head the open came back at. Every
      write acknowledged at or below it stands. On a large board the
      open takes a while. The line says how long it took.

      Where no journal stood, the open began a new board under
      `--create` (step 2). It says so after the recovery's line:

      ```
      open: no journal stood in the data directory: this open began a new board at genesis, as --create asked; start it again without --create
      ```

   7. A checkpoint a crash left half-written, now removed:

      ```
      open: checkpoint.tmp found ({bytes} bytes) and removed: a checkpoint a crash or the journal's own full volume left half-written, no base, its room on the volume reclaimed by the open
      ```

   8. A write caught before its commit was durable, cut from the
      journal's tail. Said only where bytes were cut:

      ```
      open: journal tail cut ({bytes} bytes, beginning at byte {byte} of {segment}, past position {position}): the un-acked tail a crash or a kill left past the last committed marker — a write caught before its commit was durable, never acknowledged — removed by the open; every acknowledged write stands
      ```

      `{position}` is the committed head the open left. Every write
      at or below it stands. A crash leaves at most one interrupted
      append, and every open cuts it of its own accord, keeping
      nothing.

      A tail of any other shape is damage, and the write it holds may
      have been acknowledged. The open refuses it, exit 1, and leaves
      the journal as it found it. The refusal says which shape, the
      position the tail claims, that nothing was cut, and the two
      acts:

      ```
      skepd: engine open: durable committed data cannot be read; position {claimed} names the damage: damaged journal tail: the {bytes} bytes after the last committed marker at position {position}, from byte {byte} of {segment}, are not a crash's — {tell}; nothing was cut. Two acts: restore {segment} from a copy, or open once accepting the cut, which first keeps every one of the {bytes} bytes beside the journal as {segment}.cut-{byte} and then cuts them, handing out no position the tail claims; under skepd the one-start flag is --cut-damaged-tail (SKEPD_CUT_DAMAGED_TAIL=true), given to one start and never kept in a unit file
      ```

      `{tell}` is one of three:

      - `the intact commit marker at byte {byte} of {segment} commits
        nothing — the records it closes fail their check — and claims
        position {claimed}, the position the write it closed was
        acknowledged at: rot in that write's records, or a rewrite of
        them`;
      - `the frame at byte {byte} of {segment} passes its CRC and
        does not decode, which no torn write leaves: a rewrite, or a
        frame this build does not read`;
      - `no intact frame stands among them and they are longer than
        one interrupted append leaves (67174400 bytes: a transaction
        at the budget and its signature slot at the cap): decay over
        the journal's trailing bytes, or bytes no writer of this
        journal left`.

      `{claimed}` is the position an intact marker in the tail
      claims. Where no marker reads, it is the first position above
      the head. The refusal repeats at every start until one of the
      two acts is done. Under a unit that restarts on failure, each
      attempt refuses and touches nothing (Running it as a service).

      Restore `{segment}` from a copy that holds it whole (Restore),
      and the write stands. Where no copy does, start once under
      `--cut-damaged-tail` (step 2). That start keeps the bytes, cuts
      them and says so as a failure:

      ```
      failure: journal tail cut ({bytes} bytes, beginning at byte {byte} of {segment}, past position {position}), {n} of its frames intact on disk — a commit marker whose records failed their check, or a frame no writer of this format writes, the signature of rot in or a rewrite of the journal's last transaction rather than of a crash — cut under --cut-damaged-tail: a write this daemon acknowledged may be among the cut, at position {claimed}, the position an intact commit marker in the cut claims; the open kept the cut bytes in {kept}, beside the journal in the data directory, where no open reads, moves or removes it — copy it off the volume before you remove it; positions ({position}, {claimed}] are left a gap and the next write takes position {next}, so a client holding that acknowledgement is answered a missing write, never another's; check the volume and its device
      ```

      Where no frame of the tail was intact and it was longer than
      one append, the clause after the bytes reads `, no frame of it
      intact and more of it than one interrupted append leaves —
      decay over the journal's trailing bytes, or bytes no writer
      left, rather than a crash — cut under --cut-damaged-tail: …`
      instead.

      Where no intact marker in the cut claims a position above the
      head, the line reads `at a position above {position}` instead.
      There, and where the claim is more positions above the head
      than the cut's frames could hold, the line ends
      `; the next write takes position {next}`. That `{next}` is the
      one after the head.

      `{kept}` names each file the cut kept, beside the journal in
      the data directory:

      - `{segment}.cut-{byte}`, the cut segment's bytes from byte
        `{byte}` on;
      - `seg-{n}.wal.cut-0` for each later segment the cut took
        whole;
      - `….1`, `….2` where a name already stood.

      They are the one copy of the write the cut may have taken. Copy
      them off the volume, keep them until the write is accounted
      for, then remove them. Never move one back under its segment's
      name. The open also drops the change feed's lines above the
      cut's head. It keeps them beside each file the same way (item
      11; Restore, step 5).

      The flag is for that one start. The next start, without it,
      lists the kept files again (item 11). Given to a start that
      finds no damage, the flag keeps nothing and says so, and the
      start goes on:

      ```
      open: --cut-damaged-tail was given and no damaged tail stood: nothing was kept; the flag is for one start — remove it from the command line or the unit file
      ```

      The board serves by the time you read the cut's line. Check the
      volume and its device now.

      The inventory reports the cut (Stop, step 2; Back up, step 2):

      - `journal.tail_cut`, the bytes cut;
      - `journal.tail_cut_claimed`, the position the cut claimed;
      - `journal.tail_cut_kept`, the kept files.

      Over a copy whose tail is damage, the inventory refuses as the
      open does and cuts nothing.

   9. What the blob store's open found of its two logs,
      `blobs/uploads.log` and `blobs/leases.log`. A crash's torn last
      line is cut as the open's own repair:

      ```
      open: {log}: a torn last line cut ({n} bytes), a crash's or a kill's, never answered over; every acknowledged {upload | lease} stands
      ```

      As failures, the open says three things:

      - a whole line that does not read, cut with every whole line
        after it, and kept first as `{log}.cut-{at}`, or `….{k}`
        where that name stood;
      - lines another build wrote, or damaged ones, removed by the
        open's compaction;
      - a log absent beside a standing store, begun empty.

      ```
      failure: {log}: trust ends at byte {at} of {len}; the {n} bytes after it are cut, kept in {log}.cut-{at}: a whole line that does not read, which no crash leaves — damage to {upload | lease}s the store answered over, {m} whole lines after it cut with it; each lost {upload | lease} reads as none, cured by a re-PUT
      failure: {log}: {n} lines read as no {upload | lease}: lines another build wrote, or damaged ones, removed by the open's compaction; each reads as none, cured by a re-PUT
      failure: {log} was absent beside a standing store, and is begun empty: every {upload | lease} it held reads as none, cured by a re-PUT
      ```

      A lost upload's client is answered `404 no_upload` at its
      resume. Where the lease log's line is a failure, the open halts
      the pruner's unlinking for this uptime. It says so once the
      open is done, `{reason}` restating the lease log's failure. The
      depositors' re-PUTs restore the leases meanwhile:

      ```
      failure: pruner: the unlink pass is halted for this uptime — {reason}: a lease the open lost holds no file in memory, so the pass would unlink files their depositors hold; expired partials are still removed and the logs compacted at each pass; the next start, its open reading the log whole, lifts it
      ```

      The pass's own line carries the halt each hour (The full
      volume, step 3). The next start lifts it.

      The open removes the leftovers nothing will read again:

      - an expired upload's partial;
      - an orphan partial, one no record names, which a crash or a
        copy left;
      - an aside, the second name a replace or the pruner left on a
        file.

      One the volume refuses to remove stands, and the board serves.
      The open says so once, after the logs' lines:

      ```
      failure: blob store: the open could not remove every leftover file: {cause}; {k} of the {m} it found stand ({e} expired partials, {o} orphan partials, {a} asides), and the board serves; once that cause is cleared, the pruner's next pass removes the expired partials and the next open the rest
      ```

      `{cause}` is the store's words for the first removal that
      failed, `{file}: {act}: {error}`. A partial is named by its
      directory alone, as in
      `a partial in blobs/blake3/: remove: {error}`. Where `{k}` is
      `0`, only a directory's fsync failed: check the device.

      Find the bad entry among `blobs/blake3/.upload-*`, or among the
      asides `blobs/blake3/.retired-*`, by what the cause names:

      - a flag such as immutable, seen with `lsattr` on Linux or
        `ls -lO` on macOS;
      - a mode;
      - a directory standing at the name.

      Clear that cause, and nothing else is owed. Delete no other
      partial by hand: one whose upload still stands holds a client's
      bytes.

      Then the media limits and the floor in force, and the volume's
      free space:

      ```
      open: media limits: no record installed — the daemon's default stands: per-account {bytes} (one part in 8 of the volume's capacity of {bytes} bytes, never below 268435456 bytes), venue total none, lease interval 604800000 ms, per-file cap 67108864; the floor in force {floor} bytes of the volume's free space (never below the constant 268435456 bytes; twice the newest checkpoint's size plus one maximal segment of 134217728 bytes above it, re-read as each checkpoint lands)
      open: the volume's free space at start: {free} bytes
      ```

      The capacity is read once, here. A volume grown or shrunk while
      the daemon runs moves the default per-account limit only at the
      next start. No setting of this build moves the per-account
      limit, the venue total, the lease interval or the per-file cap.
      Every board runs at the figures this line names.

      Where the free space stands below the floor, the second line
      goes on `…, below the floor in force {floor}: every deposit is
      refused until room stands; every other write serves`. Make room
      (The full volume, step 2).

      Where the host refused the read, the line reads `open: the
      volume's free space at start: unread ({cause}): every deposit
      is refused until the read answers; every other write serves`.
      Clear the cause (The full volume, step 1).

   10. The upload setting, `{source}` being `the default`, the flag
       as typed, or the variable with its value:

       ```
       open: media uploads: open ({source})
       open: media uploads: CLOSED ({source}): the creation and the resume are refused uploads_closed
       ```

   11. Each change-feed file the open had to cut, and ahead of it a
       rewrite's temp file a crash or a failure left beside a file:

       ```
       open: {file}.compact stands ({bytes} bytes): a rewrite cut short before its rename left it, {file} as it stood before that rewrite; its next rewrite overwrites it
       open: {file}: a wait for the disk failed or was cut short before this start, so the file was written anew: {bytes} bytes, safe on the disk, in {ms} ms
       failure: {file}: a wait for the disk failed or was cut short before this start, and the file could not be written anew: {error}; what it holds may not be on the disk; …
       failure: {file}: trust ends at position {last} (byte {n} of {length}); the {k} bytes after it are cut; {what follows}
       ```

       The third goes on as a failed wait's line does. Act as it does
       (The full volume, step 5).

       Where trust ended at a damaged line, a whole line that does
       not read, the open first keeps the cut bytes beside the file.
       It keeps them as `{file}.cut-{n}`, or `….{k}` where that name
       stood. The line then goes on `, kept in {file}.cut-{n}` ahead
       of the `;`. Then `{what follows}` is:

       - for `commits.log`,
         `the cut part is re-derived as bare entries`. After a
         damaged line it goes on `; the cut took {n} whole lines with
         it, positions {first}–{last}: their keys and times are LOST
         to the feed and stand in commits.log.cut-{n} alone`. Where
         those keys and times matter, read the kept file, or put back
         that copy's `commits.log` (Restore);
       - for the four index files, `the cut part is re-derived`;
       - for `feed-attest.log`, one of the four endings in Restore,
         step 5.

       What a file holds that this daemon cannot read is said once
       per open:

       ```
       failure: feed-attest.log: {n} slots this daemon cannot read, the first at position {position}; their rows serve attest: null, the lines kept as written
       failure: {file}: {n} positions carry malformed document names, the first at position {position}
       ```

       For `commits.log` the second goes on
       `; those positions serve as bare entries`. For
       `feed-index.log` it goes on `; {r} of them answer from
       commits.log's testimony, and {b} bare ones stay unclassified,
       each shown to any class that reaches it`.

       Lines a file holds past the journal's head are dropped. Those
       of `commits.log` and `feed-attest.log` are said (Restore, step
       5). Where the change feed's files open with a hole, the open
       says so once (Restart, step 3):

       ```
       open: the change feed can tell nothing at or below position {fence}: an earlier build's compaction, or a walk the journal refused, left the fence there, and what the files still hold below it is served by no page; /changes answers 410 history_reclaimed for every since below position {fence}, and serves every row from position {floor} on
       ```

       The fence is kept as found: nothing below it comes back.

       The bare positions `feed-index.log` lost are sorted by a walk
       behind the listener, while the board serves (Restart, step 3).
       Until it lands, `/changes` answers `503 feed_rebuilding` for a
       page that would reach one. The change feed's last line names
       what waits on the walk, `positions ({covered}, {head}]`,
       `{n} bare positions the index lost`, or both:

       ```
       open: the change feed answers from position {floor} to position {head}: commits.log {n} entries, {b} of them bare; {what} wait on the walk, in {ms} ms
       ```

       Where the journal refuses `feed-attest.log`'s rebuild
       (Restore, step 5):

       ```
       failure: feed-attest.log: the journal refused the rebuild above position {covered} ({account}): …
       ```

       Then `feed-attest.log`'s size, its slots resident, and what
       the open wrote back to it:

       ```
       open: feed-attest.log: {bytes} bytes, never compacted, {n} slots resident; {n} lines rebuilt from the journal's markers (positions {first}–{last}), in {ms} ms
       ```

       Where no line of `commits.log` above the store's coverage
       records a filled slot, the journal is not asked:

       ```
       open: feed-attest.log: {bytes} bytes, never compacted, {n} slots resident; the journal not asked: no line of commits.log above position {covered} records a filled slot, in {ms} ms
       ```

       Last of the change feed's lines, how far back `/changes`
       answers, what `commits.log` holds and any region still to
       walk:

       ```
       open: the change feed answers from position {floor} to position {head}: commits.log {n} entries, {b} of them bare; positions ({covered}, {head}] wait on the walk, in {ms} ms
       ```

       Its `{floor}` is the oldest position a `410 history_reclaimed`
       names. With no walk pending the region clause is absent. A
       change feed holding nothing says `open: the change feed
       answers no position yet, the head at position {head}, in {ms}
       ms`. Where `commits.log` was lost or torn, a walk re-covers it
       while the board serves (Restart, step 3).

       Last of the report on the board's files, the kept files beside
       the journal or the logs. Each open lists them while one
       stands, this open's and every earlier open's you have not
       removed. The standing line names them each hour too (The full
       volume, step 8):

       ```
       open: kept files beside the journal and the logs: {n} — {names}; each holds bytes an open cut as damage: copy them off the volume, and remove them once the writes they held are accounted for
       ```

       Then the link-type registry (wire §Registry). What the
       registry document `1.1.0.1.0.1` lacks of this build's link
       types is written now, before anything is served. The line
       comes only where a type was written:

       ```
       open: link-type registry 1.1.0.1.0.1: {written} of {total} types written, {stood} stood, in {ms} ms
       ```

       Where the journal refuses one of the seed's commits, the seed
       stops there and the board serves on. The next open writes the
       rest. `{op}` is `insert` for the sections, `publish` for the
       member, or `make_link` for a type's link. This line never
       refuses the open, unlike the `registry seeding:` refusal
       below:

       ```
       failure: link-type registry: the {op} for the type {address} ({name}) was refused ({cause}); {n} of {total} types stand, the rest wait for the next open; the board serves
       ```

   12. On a claimed board whose journal holds no head, the board's
       first head, written now:

       ```
       landing: the board is claimed and its journal held no head: H.1 written at open at position {position} in {ms} ms, naming the committed pair at position {position}
       ```

       Where the head writer refuses it, the open goes on and says
       so. Its `{op}` is `insert` for the record, or `publish` for
       the shot into `H`:

       ```
       failure: head writer: the head at position {position} was refused at its {op} ({cause}); no head written this cycle; no head stands yet, so a claimed board refuses every attested write attestation_invalid:board_unavailable until one lands — tried again at every write's turn, and on a claimed board by the daemon within a minute
       ```

       When a head next lands, it says so once, with the refusals it
       ends:

       ```
       landing: head writer: a head landed at position {position}; {n} refused attempts since position {position}, over {ms} ms, are cleared
       ```

   13. With the open done, the configuration warnings, each where it
       applies:

       ```
       warning (at start): board is claimed with --local-trust still on: any loopback party may write as any principal (CLAIMED-PERMISSIVE); where that is not meant, restart with --no-local-trust (SKEPD_LOCAL_TRUST=false)
       warning (at start): board is claimed with no configured origin: signed_origins is empty and every signed session will be refused — with --local-trust off, every bare one too, so no session can write; restart with --origin <ORIGIN> (or SKEPD_ORIGIN) naming the origin this board is reached at
       warning (at start): board has no configured origin: once it is claimed it will refuse every signed act, a publication among them; before anybody claims it, stop this daemon and type its line again with --origin <ORIGIN> (or SKEPD_ORIGIN), naming the origin this board is reached at, and without --create; for a board on this machine alone that is --origin http://127.0.0.1:8642
       warning (at start): configured origin {origin} names a loopback host at a port this daemon is not bound to; re-issue the origin for the bound port: origins are read at start, so restart with --origin (or SKEPD_ORIGIN) naming that host at the port the serving line names
       warning (at start): the dev setting --allow-preview-keys is on: the enrollment of a preview key (the tag-3 row, fndsa512-preview-ed25519) is admitted, a genesis included — a served board runs without it; drop the flag and restart
       ```

   14. The board's mode and its origins. `{mode}` is `unclaimed`,
       `CLAIMED-ENFORCING` or `CLAIMED-PERMISSIVE`. An empty list
       reads `none`. The configured set's `{source}` is `--origin`,
       `SKEPD_ORIGIN` or `the default`:

       ```
       open: auth: {mode} (--local-trust {on|off}, {source}); configured origins {origins} ({source}); signed origins {origins}
       ```

   15. The node prefix, or its absence:

       ```
       open: node prefix {prefix} ({source}): egress and assertion config, never journaled; the blocked-prefix list's off-board test runs against it
       open: no --node-prefix: the off-board test is off (every operator account reads as this board's own); a hosted board must supply one (--node-prefix or SKEPD_NODE_PREFIX) at a restart
       ```

   16. The blocked-prefix list in force. Where a file was named, the
       line is `open: blocked-prefix list (at start, {path}):`.
       Beneath it come the count of entries in force and each inert
       entry (step 8). Where none was, it says so:

       ```
       open: no --blocked-prefixes (or SKEPD_BLOCKED_PREFIXES): no prefix is blocked, and none can be until a restart names a file — a board that may need a takedown starts with one holding {"entries": []}
       ```

   17. The worker threads, started last. A worker thread the OS
       refuses stops the start, exit 1:

       ```
       skepd: the OS refused a worker thread at start: {error}; the workers that started are stopped, the port and the data directory released, and nothing serves; retry under a higher thread limit
       ```

       A refused pruner or checkpoint thread is said, and the board
       serves on:

       ```
       failure: pruner: the OS refused its thread ({error}); no pass runs on this daemon's cadence
       failure: checkpoint thread: the OS refused it ({error}); …
       ```

       Earlier, ahead of item 13's warnings, a refused thread for the
       cell index's walk is said:

       ```
       failure: cell index: the OS refused the rebuild's thread ({error}); the walk runs at open
       ```

       The open then walks the board itself, and the board answers
       nothing until the walk lands (item 18). On a large board the
       start takes that much longer. `{error}` is the OS's own words
       for the limit. Where the worker refusal above follows it,
       retry under a higher limit.

   18. The rebuilt cell index, later, on a thread of its own. Where
       the OS refused that thread (item 17), it comes at the open,
       ahead of item 13:

       ```
       landing: cell index rebuilt at open: {n} values walked, {n} cells, {n} halt marks, {ms} ms ({ms} ms past the prefix test)
       ```

       Until then, an upload's creation and resume, and the listing
       of one's deposits, `GET /blob/upload`, are answered
       `503 index_rebuilding`. Every other request is served. Where
       the rebuild fails, the daemon says so, and those three are
       answered `503 index_failed` until a restart:

       ```
       failure: cell index: the walk failed (a panic at {location}: {message}); the upload family and the door's index arm refuse for the uptime; the act: a restart, or the build's fix where it recurs
       ```

       `{location}` is where the walk died, as the line before it
       names it: `failure: skepd-cell-index: a thread panicked at
       {location}`. Where the walk ran at the open, that line names
       `main` in place of `skepd-cell-index`. Where a restart meets
       the same failure, the act is the build's fix: keep both lines
       for it.

       The pruner's first pass follows (The full volume, step 3).

   An open that fails says why on one line and exits 1. A refusal
   from the journal reads `skepd: engine open: {reason}`. A second
   daemon on the same directory is refused at the kernel's lock, and
   the line says what holds it:

   ```
   skepd: engine open: journal open/recovery I/O failure: kernel.lock: lock: another process holds it — a second kernel open over this journal directory, a daemon or a tool; stop it, or open another directory: {error}
   ```

   Every other I/O refusal of the journal's reads `journal
   open/recovery I/O failure: {file}: {act}: {error}`. Its `{file}`
   is the file's name in the data directory, or
   `the journal directory` for the directory itself. A refusal that
   the journal's data cannot be read is answered at the head of
   Restore.

   Every other refusal names what refused, after the `skepd: `:
   `registry seeding:`, `blob store:`, `change-feed sidecar:` or
   `blocked-prefix list:`. The list's refusal follows the `data-dir`
   line, with no recovery line between. Nothing in the directory has
   moved. Mend the file, or name the one the board was started with,
   and start again. Under a unit that restarts on exit 1, the refusal
   repeats until then, each attempt touching nothing.

   The blob store's refusal names the file, by its place in the data
   directory, and the act that failed, the OS's cause last. A partial
   is named by its directory alone. The line opens
   `skepd: blob store: {file}` (The full volume, step 4).

   Where `blobs/` holds a symbolic link, a special file or a second
   link to a file the store writes in place, the open refuses. It
   follows and writes through none of them. Its one line names up to
   eight, counts the rest by kind, and gives the act for each kind at
   its end:

   ```
   skepd: blob store: blobs/ holds {n} entries the blob store never makes, and nothing was followed or written through them: {file} has {n} links; {n} partials in blobs/blake3/ have {n} links; {file} is a symbolic link; …; and {n} more symbolic links. …
   ```

   - A second link comes from a hard-link copy, such as `cp -al`,
     `ln` or an `rsync --link-dest` backup. Give the copy bytes of
     its own with `cp -a`, or remove the link.
   - A symbolic link or a special file: remove it, and put the
     store's file back from the board directory's copy (Restore).

   Then start again.

   Where `blobs/uploads.log` holds an upload record under a hash
   function this build does not compute, the open refuses with
   nothing changed. Such a log is another build's, restored here, or
   a newer build's under an older binary (Upgrade, step 5):

   ```
   skepd: blob store: blobs/uploads.log: read: {n} upload records name {designation}, a hash function this build does not compute (it computes blake3), so a finish here would name a file and its lease under {designation} by a hash that function did not make; nothing was changed: start the board with the build that wrote this log, one that computes {designation}
   ```

   Start the board with the build that wrote the log. To serve it
   under this build instead, remove `blobs/uploads.log` while no
   daemon runs. Every upload in progress then reads as none, and its
   client's resume is answered `404 no_upload` (Restore, step 8). The
   other build's directory under `blobs/` halts the pruner's
   unlinking while it stands (The full volume, step 3).

   A volume that makes no hard link refuses the start. The open
   probes for one in a `.link-probe/` directory under `blobs/`, which
   it removes again:

   ```
   skepd: blob store: blobs/: link: {error}: the volume under blobs/ makes no second name for a file (a hard link), which a re-PUT of a file the board holds needs; put the data directory on a filesystem that makes hard links — APFS, HFS+, ext4, XFS, btrfs, ZFS; not FAT or exFAT, nor a share that refuses them — and start again
   ```

4. **Read the one line on stdout**, written once the report is out.
   It names the address and the port bound:

   ```
   skepd: serving http://{address}:{port}/ data-dir {path} log-position {position} workers {n}
   ```

   Under `--port 0` it gives the port picked. On an unclaimed board,
   the `auth:` line's signed origins name it too (step 3, item 14).

5. **Expect a wait, not a refusal, while it opens.** The port is
   bound at once, but nothing answers until the workers start. A
   connection made during the open waits. A health check during a
   long open meets a hang. The `open:` lines on stderr say how far
   the open has got.

6. **Check from outside** with `GET /health`:

   - `ok` is `true`;
   - `log_position` equals the stdout line's;
   - `auth.claimant` is the claiming account, or `null` while the
     board is unclaimed;
   - `media.uploads` matches the setting;
   - `writes.halted` is `false`.

   A `/health` that does not answer once the open is done points to
   the volume. A device that stops answering holds every probe and
   every `/changes` page, each on a worker of its own. Once no worker
   is left, the stream says `failure: the worker pool is saturated`,
   and nothing of why. Read the OS's log for the device with `dmesg`.
   A restart does not help while the device does not answer.

7. **Claim it, the first time.** While `auth.claimant` is `null`, any
   process that can reach the port can claim the board. So claim the
   notebook you keep before anything else runs against it. Use the
   `skep` command, at a terminal. Build it with
   `cargo build --release -p skep-cli --bin skep`, or take the
   prebuilt archive's:

   ```
   skep keygen
   skep claim --board http://127.0.0.1:8642
   ```

   `skep keygen` makes this device's key in `~/.skep`. It asks the
   device's name, a permanent byline. Name the board to `skep claim`
   exactly as step 2's `--origin` names it, character for character.
   To the key store, `localhost` is another board than `127.0.0.1`.

   The claim asks each of the two anchors its name, and a directory
   for its file, with no default. An anchor's file is a key's seed.
   Name two places you control, apart, outside `~/.skep` and outside
   any synced folder (Back up, step 1).

   Then `skep health --board http://127.0.0.1:8642` shows
   `auth.claimant`, the claiming account. It says the mode on stderr:
   `ENFORCING`, with step 2's local trust off.
   `crates/skep-cli/README.md` tables every setting the command
   reads.

8. **Block or lift a prefix.** The blocked-prefix list is the one
   setting the daemon takes while it runs. It comes from the file a
   start named. The path `--blocked-prefixes` or
   `SKEPD_BLOCKED_PREFIXES` names is read at start alone. A board
   started without one blocks nothing, and its open says so (step 3,
   item 16). A takedown on it waits for a restart that names a file.
   So start any board that may need one on a file that holds the
   empty list:

   ```
   {"entries": []}
   ```

   The file is one JSON object:

   - `entries`, required: each entry the `prefix` it blocks and the
     `record`, the version address of the takedown record it cites;
   - `operator` and `binding_writer`, two optional header fields.

   Each field has its form:

   - `operator` and every `record` are in the registry's global form.
     The board's node prefix stands in place of the local form's
     leading `1`: local `1.0.7` under `--node-prefix 1.3` is
     `1.3.0.7`.
   - `binding_writer` and every `prefix` are in this board's local
     form, as its accounts are.

   The daemon checks no form. A header in the wrong form misjudges
   which entries it exempts. To block the account `1.0.7`:

   ```
   {"operator": "1.3.0.1", "entries": [{"prefix": "1.0.7", "record": "1.3.0.1.0.69.1"}]}
   ```

   Write each new issue beside the file, in the same directory, and
   rename it over the old one: `mv blocked.json.new blocked.json`.
   Never edit it in place: it can be read half written, which is
   refused.

   Under a container, mount the directory that holds the file, never
   the file itself. With the file mounted, a rename on the host is
   never seen, and the old list stays in force with nothing said.

   Keep the file on a filesystem local to the host, as the data
   directory is. A mount that stops answering holds every request,
   `/health` and `/events` included, until the pool reports itself
   saturated. A start waits in the same read.

   The next request installs the new list. On a quiet board, send
   one: `curl -s http://127.0.0.1:8642/health`. From then, a session
   whose account sits at or under a listed prefix is refused
   `403 prefix_blocked`, naming the entry's record. A live one ends
   at its next request. The install says the list in force:

   ```
   landing: blocked-prefix list (reissued, {path}):
   ```

   Beneath it come the count of entries in force and each entry it
   holds INERT, ignored. An entry is inert where it covers the
   operator's account. Where that account is off-board, one that
   covers the account that writes the board's bindings is inert. An
   entry you meant to block that reads inert names a header in the
   wrong form.

   A file the daemon cannot read, or that is no list, installs
   nothing, and the list in force stands:

   ```
   failure: blocked-prefix list: reissue REFUSED — {error}; the list in force stands until a restart, and the next start REFUSES until a valid list stands at {path}: an empty "entries" lifts every block, an absent file lifts none
   ```

   Lift a block with an issue that drops its entry, and every block
   with the empty list, never by deleting the file. A start refuses a
   named file that is gone.

## 4. Stop

1. **Send the process a signal.** There is no stop command. SIGTERM
   from `kill <pid>`, or SIGINT from Ctrl-C at a terminal, ends the
   daemon at once. So does SIGHUP, which reloads nothing. A changed
   setting takes a restart. The blocked-prefix list is read again when
   its file is replaced (Start, step 8). The next start recovers, and
   every write the daemon acknowledged is kept. Under 9.2's unit,
   systemd counts a death by SIGHUP, SIGINT or SIGTERM a clean stop,
   and does not start the daemon again. Start it with
   `systemctl --user start skepd`.

2. **Know what a stop leaves**, by what was in flight, and what the
   next open does with it:

   - A checkpoint being written leaves `checkpoint.tmp`. The next
     open removes it and says so (Start, step 3). The journal that
     checkpoint would have freed is freed when a later one lands.
   - A change-feed file being rewritten leaves a `.compact` file
     beside it, such as `commits.log.compact`. The file itself stands
     whole, as it was before that rewrite. The next open says the
     `.compact` file with its size (Start, step 3, item 11). The next
     rewrite of the file overwrites it.
   - A checkpoint waiting for the disk leaves an empty
     `{file}.unsafe` beside a change-feed file or its own. Never
     remove one. The next open writes a feed file anew and says so.
   - An upload being finished: the next open reconciles the blob
     store with what the stop left.
   - The pruner's pass may leave an aside, a `.retired-` file under
     `blobs/`, which the next open removes.
   - An open stopped while it probes the volume's hard links leaves
     `blobs/.link-probe/` (Start, step 3). The next open removes it.
     Until then the inventory lists it among `foreign_designations`.
   - A write caught before its commit was durable is cut from the
     journal's tail at the next open. The open says the bytes it cut,
     where the cut began and the position it lies past: `journal tail
     cut ({bytes} bytes, beginning at byte {byte} of {segment}, past
     position {position}): …` (Start, step 3). The inventory reports
     the bytes as `journal.tail_cut`. A tail that is not a crash's
     halts the next open until a start accepts the cut by name (Start,
     step 3, item 8). That start keeps every byte of the cut first. The
     inventory refuses such a copy as the open does.
   - A claim stopped before its first head: the next open writes the
     head and says so (Start, step 3).
   - The walk that re-covers a lost `commits.log` (Restart, step 3):
     the file is left as the open found it. The next open walks again.
     Writes made during the walk come back as bare entries. Their key
     and their time are lost. So is their operation, save where the
     journal names it.
   - A loss of power may take what the change feed's files gained
     since the last checkpoint landed. No write is lost, nor its row,
     nor its signature: the next open writes them back from the
     journal. Such a row may come back as a bare entry, its key, its
     time and its operation lost. Before you cut the power on purpose,
     stop the daemon, then shut the machine down or run `sync`.

3. **Know how it ends on its own.** The binary ends by itself only
   once every worker thread has ended.

   A panic is said on one line the first time it comes at its site. On
   a worker, that line names the route it was serving,
   `while serving {route}`, and comes once for each route. Then the
   panics after it there, on any thread, are counted and said within
   the hour:

   - on the hourly `standing:` line, as `{n} more panics at {location}
     since its last line` (The full volume, step 8);
   - or, where no standing line has come for an hour, on the site's
     next line: `; {n} more at this site since its last line`.

   A worker thread's death is said on a line of its own, with the
   panic's site and the workers left. When the last worker is gone,
   the daemon lets what still runs finish. Then it says the counts not
   yet said and the last line below, and exits 1:

   ```
   failure: {thread}: a thread panicked at {location}
   failure: a worker thread ended on a panic at {location}; {left} of {workers} workers serve, and none is replaced before a restart
   failure: {n} more panics at {location} since its last line
   failure: every worker thread has ended; the board serves nothing
   ```

   A hung disk I/O, or a deadlock, holds the process there, with no
   exit for a unit to restart on. The workers' deaths are said, and
   `every worker thread has ended` never comes. Send it a signal
   (step 1) and start it again. Where a device does not answer, the
   process can stay past the signal until it does. A restart does not
   help while the device does not answer: check the volume and its
   device first.

   A panic on the binary's own thread, `main`, ends it at once, exit
   101. Such a panic comes in the open, before any worker starts. Its
   line, and the open's lines before it, reach the stream first. A
   unit that restarts on failure runs the open again each time. Where
   the same line comes at each attempt, it is a defect of the build,
   which a restart does not mend. Stop the unit and keep the line.

   Two such panics are caught, and the daemon goes on. Each comes from
   a walk the open ran itself, because the OS refused the walk its
   thread:

   - The cell index's walk (Start, step 3, item 17). Its line names
     `main`, and the walk's own line follows it (Start, step 3, item
     18). The board serves. Uploads and the listing of one's deposits
     are answered `503 index_failed` until a restart.
   - The change feed's walk. Its line names `main`, and
     `failure: the feed walk ended: …` follows it. `GET /changes`
     refuses pages into the positions it left uncovered until a
     restart (Restart, step 3).

## 5. Restart

1. **Stop, then start** (Stop; Start). A restart compacts the blob
   store's logs and reconciles its partial uploads. Once the cell
   index is rebuilt, the pruner's pass runs. So a restart is how to run
   the pass early (The full volume, step 3). It leaves the change
   feed's files whole.

2. **Expect the open's cost.** The board answers nothing until the
   open is done. The open's cost grows with the board. The recovery
   line says how long it took (Start, step 3). Then the cell index is
   rebuilt. Until it is done, an upload's creation and resume, and the
   listing of one's deposits, are answered `503 index_rebuilding`.

3. **Where `commits.log` was lost or torn, or `feed-index.log` was**,
   the open re-covers the positions the log no longer holds. It also
   sorts the bare positions the index no longer classifies. It does
   both by walking the journal behind the listener. Reads are served
   and writes accepted meanwhile. A page of `GET /changes` that reaches
   into the positions not yet covered or not yet sorted is answered
   `503 feed_rebuilding`. The `/events` stream is untouched. A
   checkpoint that lands meanwhile keeps the journal the walk reads
   (The full volume, step 6).

   A torn file is cut first, said as a `failure:` line. A damaged one
   is kept beside the file before the cut (Start, step 3, item 11). An
   absent one is said first too, by the `failure:` line that names the
   positions walked back as bare entries (Restore, step 5). There, the
   `{covered}` below is the fence under which `/changes` answers
   `410 history_reclaimed`. It is not a position the file held.

   The walk then says three things, the `progress:` line every 1,000
   boundaries or ten seconds, whichever comes first:

   ```
   open: commits.log covers to position {covered}; walking {n} boundaries to position {head}
   progress: the walk at position {position} of {head}, boundary {i} of {n}, {ms} ms in
   landing: commits.log re-covered positions ({covered}, {head}]: {n} boundaries walked, {k} of them unclassifiable and served to every class, in {ms} ms; the landing held the change feed's lock {ms} ms
   ```

   Read how far the walk has come by `boundary {i} of {n}`. Boundaries
   lie unevenly among positions. The `{k}` counts the boundaries whose
   world the journal could not answer. Each is served to every class,
   its position alone.

   Where the landing's fence stands inside the region, the line goes
   on: `; the fence stands at position {fence}: /changes answers 410
   history_reclaimed for every since below it`. Where the landing's
   rewrite failed, the region is re-covered `in memory alone`.

   Only the journal's first refusal is said, where the walk meets it,
   with the fence as it stands then. The walk goes on. Where the
   journal refused the list itself, the line names
   `the boundaries above position {position}`. It then comes right
   after the walk's first line:

   ```
   failure: commits.log's walk: the journal refused position {position} ({account}): once the walk lands the change feed answers 410 history_reclaimed for every since below position {fence}; the walk goes on, and its landing writes that fence into commits.log, which a segment restored alone does not move — to re-cover the positions, stop the daemon, put back the segment the account names and commits.log from a copy taken before this open, and start again (RUNBOOK §2)
   ```

   After a refused list, the landing follows the line at once. The
   fence is then in `commits.log`, and every later open reads it back.
   A segment restored alone mends the journal and nothing of the feed.
   Put back `commits.log` beside it, from a copy taken before this
   open. The next open then walks the positions again. Every write
   since this open comes back as a bare entry, its key and its time
   lost.

   Where `feed-index.log` was lost or cut, the same thread sorts the
   bare positions it no longer classifies. It says three lines of its
   own, before or beside the log's. While it sorts, it says a line
   every 1,000 positions or ten seconds, whichever comes first. It
   lands each position as it is sorted. So a restart part-way keeps
   the progress, and the next open pends the rest. The `{r}` counts
   the world reconstructions it will pay. The landing's `{ms}` over its
   `{k}` bounds what one costs on this board. Size the next such sort
   by that figure:

   ```
   open: feed-index.log covers to position {covered}: {n} bare positions are classified from the journal behind the listener, {r} world reconstructions in all
   progress: feed-index.log: the bare classification at position {position}, {i} of {n}, {ms} ms in
   landing: feed-index.log: {c} of {n} bare positions classified from the journal, {k} world reconstructions, in {ms} ms; the landing held the change feed's lock {ms} ms
   ```

   The positions sorted so far serve. A write made meanwhile is not
   lost, and nothing comes back bare. Where the journal refuses a
   position's classification, that position is served to every class,
   its position alone. That is said once, after the sort:

   ```
   failure: feed-index.log: the journal refused to classify {n} bare positions, the first at position {position} ({account}): each is served to every class, its position alone
   ```

   A landing rewrite that fails before its rename is said once per
   file, and the file takes no further line:

   ```
   failure: commits.log: the walk's landing rewrite failed before its rename: {error}; the file stands as it was and takes no further line, so the next open walks again from position {covered}; every write since this open is held in memory alone, its key and its time lost at that open, the journal held back for the walk and growing — restart soon
   failure: {file}: the walk's landing rewrite failed before its rename: {error}; the file stands fenced at position {fence}, short of what the walk landed, and takes no further line, so the next open re-derives above it — the board serves from memory, and nothing is lost
   ```

   Each goes on with the act owed before that restart, as a stopped
   file's line does (The full volume, step 1).

   A restart while the walk has positions to re-cover walks them
   again. Every write made since the open then comes back as a bare
   entry, its key and its time lost. A line may ask for a restart
   while the walk runs, such as `feed-attest.log`'s or the kernel's
   halt. Let the walk's `landing:` line come first, after making room
   where the volume is full. Neither halt stops the walk.

   Where the walk's thread dies, what it had left stays uncovered or
   unsorted until a restart:

   ```
   failure: the feed walk ended: a panic at {location}: {message}; positions ({low}, {head}] stay uncovered — /changes refuses pages into them until a restart, which walks again; until that restart commits.log takes no line: every write since this open is held in memory alone, and the restart's walk re-covers each as a bare entry, its key and its time lost, the journal held back for that walk and growing — restart soon
   failure: the feed walk ended: a panic at {location}: {message}; {n} bare positions the index lost stay unsorted — /changes refuses pages reaching them until a restart, which sorts them again; until that restart the change feed's index files take no line: every write since this open enters the feed's memory alone, which the restart's open re-derives from commits.log, the journal held back for the sort and growing — restart soon
   ```

   Restart soon, as the first line says. Under the second alone, the
   restart sorts what is left. Where both pended, the first line names
   the set after the region. The `{location}` is where the walk died,
   as the hook's line before it names it (Stop, step 3). The panic's
   words follow it, as `: {message}`, only where the code wrote them
   as a literal.

4. **Read the report as at a start.** A restart under a new
   `--node-prefix` moves the blocked-prefix list's off-board test. The
   list is read again. If the daemon refused a replaced list while
   it ran, the next start refuses too, until a valid list stands at
   the path. The refusal said while it ran opens
   `failure: blocked-prefix list: reissue REFUSED` (Start, step 8).

## 6. Upgrade

1. **Take a copy first** (Back up). It is the one way back.

2. **Build the new binary** (Start, step 1) and start it over the
   same directory. The files' format stamps decide whether it opens,
   and so does the world's layout. A change to the layout lands under
   the same world format. A checkpoint written before such a change is
   refused (step 4). The change feed's files and the blob store's two
   logs carry no stamp (step 5).

   The open's first line names the build, by version and commit, and
   the formats this build reads. It opens
   `open: version {version} ({commit})` (Start, step 3, item 3). So
   the stream says which binary opened the board, and the commit tells
   it from the one before.

3. **A journal of another format is refused by name**, newer or
   older, before the journal is scanned or written, exit 1:

   ```
   skepd: engine open: journal is not this build's format: {segment} opens with the stamp `{found}`, this build reads and writes `{expected}` only; there is no migration path …
   ```

   The `{segment}` is the file the stamp was read from, the first
   segment the scan reads. The line ends by saying to delete the data
   directory and start over. Nothing of the journal was written. So
   the binary that last served the board still opens it, and the copy
   from step 1 stands as well.

4. **A checkpoint the new build cannot use is passed over**, with
   the warning in Start, step 3, item 5. The open replays from an
   older checkpoint, or from genesis while the journal still reaches
   it: slower, once. Where no checkpoint loads and the journal no
   longer reaches genesis, the open is refused, exit 1. Restore from a
   copy, or start over:

   ```
   skepd: engine open: no retained checkpoint loads and genesis is unreachable; the newest refused: checkpoint.{n}: {cause}
   ```

   The `checkpoint.{n}` is the newest retained checkpoint, the one the
   open most wanted. The `{cause}` is why it refused. A checkpoint
   written before a change to the world's layout carries the world
   format this build reads, and still does not decode. Its `{cause}`
   says so, and the line ends on the one remedy:

   ```
   skepd: engine open: no retained checkpoint loads and genesis is unreachable; the newest refused: checkpoint.{n}: a body in another layout of world format {format}, an older build's most often: its {slice} slice does not decode under this build's layout (the decoder's words: {words}); there is no migration path — every board is a development artifact: delete the data directory and start over
   ```

   The `{slice}` is where the decode stopped, not always the part that
   changed. No copy helps here. A copy written by the same older build
   is refused the same way. The binary that wrote it still reads it.

5. **Never open a board directory with an older binary than the
   one that last served it.** The change feed's files carry no format
   stamp. An open that meets a line it cannot parse cuts the file
   there and says so. A cut in `feed-attest.log` below the reclaim
   floor loses signatures held nowhere else.

   The blob store's two logs, `blobs/uploads.log` and
   `blobs/leases.log`, carry no stamp either. An open keeps none of
   their lines of a shape its build does not read. It says how many:
   `failure: {log}: {n} lines read as no …` (Start, step 3, item 9).
   An older build's lines under a newer binary are dropped the same
   way.

   - An upload whose record is lost is no upload. Its client's resume
     is answered `404 no_upload`.
   - A deposit whose lease is lost is no deposit. The pruner takes its
     file unless a cell names it or another live lease holds it. The
     cure is the depositor's re-PUT.

   The open's compaction then removes the lines for good. An upload
   record under a hash function the older binary does not compute is
   refused instead, the log left whole (Start, step 3). Go back to an
   older binary only with the copy from step 1.

## 7. Back up

1. **Take one moment's copy of the whole data directory.** The
   directory is one unit, backed up and moved together. Its parts are
   the journal, the change feed's files with `feed-attest.log` among
   them, and `blobs/`. It holds the board's state and none of its
   settings. Keep beside each copy:

   - the command line or the environment the board runs under: its
     origins, `--no-local-trust`, `--node-prefix`, the upload setting;
   - a copy of the file `--blocked-prefixes` names. It lives outside
     the directory, and a restore needs it in place (Restore, step 3).

   Take the copy one of three ways:

   - a snapshot of the volume;
   - a copy with the daemon stopped;
   - a live copy, in this order:
     - the journal: its `checkpoint.<n>` files, then its `seg-<n>.wal`
       files;
     - the daemon's own files: `commits.log`, the four index files
       `feed-index.log`, `feed-offsets.log`, `feed-masked.log` and
       `feed-streams.log`, and `feed-attest.log`;
     - `blobs/`: its designation directories, such as `blobs/blake3/`,
       first, then `blobs/uploads.log`, then `blobs/leases.log`.

   In a live copy, list the directory before the journal's files are
   copied and again after. Check that each `checkpoint.<n>` and
   `seg-<n>.wal` of the first list is in the second.

   Where one is not, take the journal's files again. Such a copy opens,
   and fails only later, when a read or a fallback reaches below the
   newest checkpoint.

   A copy taken while a checkpoint lands may hold a `checkpoint.tmp`,
   and a `feed-attest.log` with lines past the journal's head. Both
   are harmless: the copy's open removes the first and says so, and
   drops the second.

   A copy holds bytes of its own. Never take it by hard links, such as
   `cp -al` or an `rsync --link-dest` backup, or by symbolic links into
   another directory. A second name would carry the board's next
   writes into the copy. Both the open and the inventory refuse a
   `blobs/` that holds one (Start, step 3).

   Never keep the data directory, the key store at `~/.skep/`, or the
   claim's anchor files under a synced folder. Such folders include
   Dropbox, iCloud Drive and OneDrive. Sync corrupts journals and
   copies keys.

2. **Prove the copy with the inventory**, over the copy and never
   over the served directory:

   ```
   skepd inventory --data-dir <COPY>
   ```

   It prints one JSON object:

   - the holes: every picture whose file is absent, of the wrong
     length, or of other bytes. It re-hashes each file in one whole
     read, and `--no-rehash` checks lengths alone;
   - the halt marks and any foreign designation directory;
   - under `blob_logs`, each of the blob store's two logs as read, with
     the cut the open would make. Its `damage` says whether the first
     untrusted line was whole (Start, step 3, item 9);
   - under `journal`, its `log_position`, `start_point`,
     `skipped_checkpoints`, `runs_passed_over`, `feed_from`, `tail_cut`
     with `tail_cut_from`, `tail_cut_intact`, `tail_cut_claimed` and
     `tail_cut_kept`, `stray_checkpoint_removed`, and `kept_files`. The
     last names every kept file the copy holds beside the journal and
     the logs (Start, step 3, item 8).

   It proves the copy's newest checkpoint and the journal above it. It
   does not prove the older checkpoint a damaged newest falls back to.
   Step 1's check is what keeps that one whole. A served directory is
   refused at the kernel's lock, exit 1:

   ```
   skepd inventory: the journal at {dir} is held by a running daemon: run the inventory over a copy or a stopped board, and pass --hash <hex> from its listing to pull beside the daemon
   ```

   The inventory writes nothing under `blobs/`. Its open does to the
   journal what every open does:

   - It takes the kernel's lock, creating `kernel.lock`.
   - It cuts a crash's torn tail, reported as `journal.tail_cut`, and
     `0` where nothing was cut.
   - It removes a stray `checkpoint.tmp`, reported as
     `journal.stray_checkpoint_removed`, and `null` where none stood.

   It refuses a tail that is damage as the open does, exit 1. It leaves
   the copy as found and keeps nothing. Its `{refusal}` is the open's
   own line (Start, step 3, item 8):

   ```
   skepd inventory: the journal could not be opened: engine open: {refusal}
   ```

   Prove such a copy by restoring the segment the refusal names. Or run
   the daemon over the copy once under `--cut-damaged-tail`, and prove
   what that left.

   The inventory needs a copy it can write. One it cannot write is
   refused, exit 1:

   ```
   skepd inventory: the copy at {dir} is read-only: the inventory's open writes the kernel's lock and may cut a torn tail; run it over a writable copy
   ```

   A snapshot mounted read-only is proved only once copied to storage
   that can be written.

   The inventory reads one change-feed file, `commits.log`, for
   `journal.feed_from` alone. That is the first position the change
   feed holds a line for, and `null` where the copy holds none. Where
   the file could not be read, the field holds the failure's words,
   `unread: {error}`. So a copy that lacks `feed-attest.log`, or holds
   it torn, still proves clean (Restore, step 5).

   It looks at `blobs/` first, before it opens the journal. A copy it
   refuses there is left as found, with no `kernel.lock` made and no
   tail cut.

   It refuses a copy whose `blobs/` holds a link or a special file the
   store never makes, exit 1. It counts and names them as the open's
   refusal does (Start, step 3):

   ```
   skepd inventory: blobs/ holds {n} entries the blob store never makes, and nothing was followed or written through them: {file} has {n} links; … Then try again.
   ```

   It refuses a copy whose `blobs/` is itself a link, exit 1:

   ```
   skepd inventory: blobs/ at {dir} is itself a link, which the inventory does not follow: the stored files are another directory's, and prove nothing of this one; put the directory the link leads to in its place, and run the inventory again
   ```

   Of the blob store's two logs, it reports what its reading found
   under `blob_logs`, and cuts and keeps nothing. So a copy whose
   `uploads.log` or `leases.log` is torn or damaged still proves clean.
   Its `cut` says what the daemon's open would cut, keep where it is
   damage, and say (Start, step 3, item 9).

3. **Label the copy.** Label it by the position of the checkpoint
   landing nearest it:
   `landing: checkpoint at position {position} landed (…`. The
   inventory's `journal.log_position` is the copy's own position.

4. **Keep the keys apart from the board.** The board and the key
   store are two sets. Back up the board. Back up the key store, at
   `~/.skep/`, only where you must. Keep the claim's anchor files
   apart from both.

## 8. The cold mirror

1. **Begin a mirror at any age.** A mirror is the verifying
   resolver's, `skep-resolve`, or any client that copies the board's
   change feed. It reads `GET /changes` from position 0 and nothing
   else. The change feed's files are kept whole from genesis. So a
   mirror begun today reads the rows a mirror begun on the board's
   first day read.

   The journal's reclamation bounds the reads of an earlier position
   alone: `POST /op-at`, `GET /chain?at` and `GET /dump?at`. The
   feed's rows need none of them. The verifying resolver's mirror
   makes two of them. It asks `GET /chain?at` when it opens over a
   copy it already holds. It asks `POST /op-at` for a record its rows
   cannot place, as a last recourse.

   Below the journal's reclaim floor, both answer
   `410 history_reclaimed`, and the mirror stops with
   `history reclaimed below position {floor}`:

   - at its open over a held copy, where a mirror begun again in an
     empty directory reads every row;
   - at a record's row, past which only a mirror already holding that
     record's bytes goes.

   A board run under `--reclaim-journal never` answers both reads at
   every position (Start, step 2). The landing line's
   `{bytes} journal bytes reclaimed` marks nothing for the rows a
   mirror copies. For the two reads, it marks a landing that raised
   the floor they are refused below.

2. **The one board that refuses a mirror from genesis** is one whose
   change feed opened with a hole. The hole is one of two:

   - a `commits.log` an earlier build compacted to the journal's
     reclaim floor;
   - a region a lost or torn `commits.log` left, which the journal
     could no longer re-cover (Start, step 3, item 11; Restart, step
     3).

   Its open says so once. A page from position 0 is answered
   `410 history_reclaimed`, naming as `floor` the first position the
   feed holds. Then begin the mirror at `floor − 1`. The rows below
   the hole are gone from the board for good. A copy taken before the
   compaction or the loss holds them (Restore).

## 9. Running it as a service

A notebook you keep can run under the platform's service manager. It
starts the daemon at login, and again after a failure. The two units
below are written from what the daemon does, and are untested.
Neither has been loaded on a machine. Each names what to confirm on
the first one. What every unit here shares:

- **Your own user.** The daemon runs as you. So the directory is
  yours to copy (Back up, step 1), and `skepd pull` runs over it
  without `sudo`.
- **No secret.** The unit passes the daemon only a path, a port, an
  origin and local trust off.
- **A closed umask**, `077`, so every file the daemon makes is 600
  under a directory at 700.
- **SIGTERM to stop.** SIGTERM ends the daemon at once, and the next
  start recovers (Stop, step 1). SIGHUP and SIGINT end it the same
  way, and 9.2's unit restarts none of the three.
- **A restart on failure, never after a stop.** An exit other than 0,
  or a crash, starts the daemon again. A stop through the service
  manager does not. A start the daemon refuses is retried at the
  unit's pace, its refusal written to the log each time. A command
  line it cannot read, exit 2, is the exception: 9.2's unit leaves it
  failed, and 9.1's agent retries it. A damaged journal tail (Start,
  step 3, item 8) is such a refusal, exit 1. Each attempt refuses with
  the same line, and touches nothing. Stop the unit and act by hand.
  Restore the segment the line names. Or run the binary once with
  `--cut-damaged-tail` and the unit's other flags, and stop it once
  its serving line shows. Then start the unit again. Never add
  `--cut-damaged-tail` to a unit: it would cut the next damage
  unasked.
- **The first start by hand.** Neither unit carries `--create`. Begin
  the board before you enable one, with
  `skepd --data-dir <DIR> --create` and the unit's other flags (Start,
  step 2). Stop it once its serving line shows. A unit started on a
  directory holding no board is refused, exit 2, and 9.2's unit leaves
  it failed. A unit that keeps `--create` is refused at every start
  after the first.
- **Room for descriptors.** The unit sets the open-file limit to
  1,024. The daemon sizes its 64 live event streams against a limit
  of 256.

### 9.1 macOS: a launchd agent

Save the agent as `~/Library/LaunchAgents/io.skep.skepd.plist`. It
starts at login and runs as you. Put your login name for `USERNAME`,
and the path of the binary you built (Start, step 1) for
`/usr/local/bin/skepd`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>              <string>io.skep.skepd</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/skepd</string>
    <string>--data-dir</string>
    <string>/Users/USERNAME/Library/Application Support/skep/board</string>
    <string>--port</string>          <string>8642</string>
    <string>--origin</string>        <string>http://127.0.0.1:8642</string>
    <string>--no-local-trust</string>
  </array>
  <key>WorkingDirectory</key>   <string>/Users/USERNAME/Library/Application Support/skep</string>
  <!-- the umask, decimal: 63 = 0o077, so every file the daemon creates is 0600 under 0700 (UNTESTED: the key's integer encoding) -->
  <key>Umask</key>              <integer>63</integer>
  <key>RunAtLoad</key>          <true/>
  <!-- restart on a non-zero exit (a refused open, every worker gone), not on a clean stop -->
  <key>KeepAlive</key>
  <dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key>   <integer>10</integer>
  <key>SoftResourceLimits</key>
  <dict><key>NumberOfFiles</key><integer>1024</integer></dict>
  <key>StandardOutPath</key>    <string>/Users/USERNAME/Library/Logs/skepd.out.log</string>
  <key>StandardErrorPath</key>  <string>/Users/USERNAME/Library/Logs/skepd.log</string>
</dict>
</plist>
```

Make its working directory before the first load. The daemon makes
`board/` inside it:

```
mkdir -p -m 700 "$HOME/Library/Application Support/skep"
```

Load the agent, which starts the daemon. Restart it. Stop it, which
sends SIGTERM and unloads the agent:

```
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/io.skep.skepd.plist
launchctl kickstart -k gui/$(id -u)/io.skep.skepd
launchctl bootout gui/$(id -u)/io.skep.skepd
```

The daemon's stderr goes to `~/Library/Logs/skepd.log`. Its one
stdout line goes to `~/Library/Logs/skepd.out.log`. The `Umask`
integer's encoding is unverified. After the first start, `ls -l` the
directory and confirm `-rw-------` and `drwx------`.

launchd has no key that spares one exit code. An agent whose
arguments the daemon cannot read restarts every ten seconds. Its
one-line refusal goes to `~/Library/Logs/skepd.log` each time. Then
`launchctl print gui/$(id -u)/io.skep.skepd` shows
`last exit code = 2`. Run `launchctl bootout` on it, mend the plist,
and load it again.

### 9.2 Linux: a systemd user unit

Save the unit as `~/.config/systemd/user/skepd.service`. It starts at
login and runs as you. Put the path of the binary you built (Start,
step 1) for `/usr/local/bin/skepd`. The unit names `~/.local/share`
as `%h/.local/share`. Where `XDG_DATA_HOME` points elsewhere, change
both its paths:

```ini
[Unit]
Description=skepd — this machine's skep notebook (loopback, the bind's default)
After=network.target

[Service]
ExecStart=/usr/local/bin/skepd --data-dir %h/.local/share/skep/board --port 8642 --origin http://127.0.0.1:8642 --no-local-trust
WorkingDirectory=%h/.local/share/skep
# every file the daemon creates is 0600 under 0700
UMask=0077
# a restart on exit 1 (a refused open, every worker gone) and on a crash; never on exit 2, a command line the daemon cannot read, which no retry mends — the unit stops, failed, its refusal in the journal once; not on `systemctl stop` (SIGTERM is a clean stop to systemd)
Restart=on-failure
RestartPreventExitStatus=2
RestartSec=5
# the daemon handles no signal: SIGTERM ends it at once, the next open recovers
KillSignal=SIGTERM
TimeoutStopSec=10
LimitNOFILE=1024
# the stream carries its own time per line; the journal adds its own
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=default.target
```

Make its working directory before the first start. The daemon makes
`board/` inside it:

```
mkdir -p -m 700 ~/.local/share/skep
```

Enable it, which starts it now and at each login. Restart it. Stop
it, which sends SIGTERM. Follow its log:

```
systemctl --user enable --now skepd
systemctl --user restart skepd
systemctl --user stop skepd
journalctl --user -u skepd -f
```

A user unit runs while you are logged in. The command
`loginctl enable-linger $USER` keeps it running with no session open.
Confirm three things on the first machine it runs on, and for 9.1's
agent too:

- a stop during a checkpoint is followed at the next start by the
  `checkpoint.tmp` line (Start, step 3, item 7);
- with 64 `GET /events` streams open, `/health` still answers, and
  the daemon closes a 65th;
- another user of the machine is refused a bare session on the
  claimed board, and a read of its files.

Under `Restart=on-failure`, an open the journal refuses is tried
again every five seconds. A damaged journal tail is one such refusal
(Start, step 3, item 8). Each attempt writes the same line to the
journal and touches nothing. Run `systemctl --user stop skepd`, then
take the act by hand the list above gives. The unit never carries
`--cut-damaged-tail`.

A dedicated user is an option on Linux, never the recipe. A system
unit can run the daemon as a `_skepd` user that owns the data
directory. Make the directory with
`install -d -m 700 -o _skepd -g _skepd /var/lib/skepd`. That keeps
the board's files from every program you run. Its cost:

- the files are no longer yours, so a copy of the directory and
  `skepd pull` run under `sudo -u _skepd`;
- the key store stays yours, so whatever runs as you still holds your
  key and still signs as you.

### 9.3 Windows

Windows is a question, and this file gives it no unit. `skepd` does
not build for Windows. The blob store reads the volume's free space
and capacity through a call `rustix` leaves out of its Windows build.
What settles it:

- a Windows reading of those two figures, or a Windows build without
  the media resource;
- then `skepd` built for a Windows target;
- then, on Windows, a second daemon refused at the kernel's lock on a
  directory one already serves;
- and, on Windows, a killed daemon's lock taken by the next start.

### 9.4 A registry's unattended hand, in a container

A registry whose door is open, and whose policy names the `auto`
hand, answers its queue with `skep approve --auto`
(`crates/skep-cli/README.md`). It is no daemon. It is a client of the
registry's board that holds one key. It runs in the foreground until
it is stopped. The note below is written from what the command does,
and is untested in a container. What a container owes it:

- **The key store is a mounted folder, never in the image.** Mount
  it, and name it with `SKEP_KEYSTORE` or `--dir`. Name the key with
  `SKEP_KEY` or `--key`. The key is the registrar's labeled device
  key: a device key enrolled at the registrar's own account for this
  one purpose. Its file is under the folder's `keys/`. An anchor's file is
  refused. Mount the folder writable. Before the command makes an
  account, it writes that account's number into the folder's
  `bindings` file. Where it cannot, it stops before anything is made.
- **No terminal.** It asks no person anything, so the container needs
  no `-t` and no stdin.
- **A stop grace period of about 60 seconds.** It catches SIGTERM and
  SIGINT itself. A signal only asks it to stop between two requests.
  An approval under way runs to its end, and the process then exits
  0, saying it stopped. Docker's default waits 10 seconds before it
  kills. Give it about 60.
- **A kill inside an approval is safe.** The next start finishes the
  approval that was cut. It makes no second account, binding or
  answer.
- **`restart: always`.** Once it is watching the door, a pass the
  board does not answer is said and tried again 10 seconds later. Any
  other halt ends the process, non-zero. A board that does not answer
  at the start is one such halt. The restart resumes by reading. It
  ends by itself, exit 3, where the policy standing does not open the
  unattended hand. That can be at its start, or when a later version
  withdraws it. Each restart then refuses the same way and writes
  nothing. That lasts until the container is stopped, or until the
  policy the door means is published with `skep set-policy <file>`.
- **The board's origin.** `SKEP_BOARD` or `--board` names an origin
  the registry's daemon accepts signed sessions at (Start, step 2).
  Spell it the same at every run: the key store's lines are kept by
  the origin as written. The `skep-cli` image target is built without
  `tls`, for a sidecar in the daemon's own network namespace. An
  `https://` board takes an image built with the default features.

In a compose file, run it as a sidecar of a daemon service named
`skepd`. That service counts the loopback origin among its own. The
image, the service and the paths are yours to name:

```yaml
services:
  registry-hand:
    image: skep-cli
    command: ["skep", "approve", "--auto"]
    network_mode: "service:skepd"
    environment:
      SKEP_BOARD: http://127.0.0.1:8642
      SKEP_KEYSTORE: /keys
      SKEP_KEY: /keys/keys/<the labeled key's fingerprint>.key
    volumes:
      - /srv/registry/keys:/keys
    stop_grace_period: 60s
    restart: always
```

Its stdout is one line an act: `approved`, `refused` or `yielded`,
then the request's address. Its stderr says what it did and why. Keep
both. An officer may answer the same queue by hand while it runs, with
`skep approve <request>` or `skep deny <request> --clause <n>`. Where
both take one request, one answer is written.

## 10. Hosting boards for other people: the provisioning service

This section is for an operator hosting boards for other people. The
shape is README.md's Running the hosted image: one container per
board, behind Caddy. `skep-provision` is the service behind its
sign-up. It serves the sign-up page and the claim form, makes each
board through `docker`, routes it through Caddy and mails the person
the reply. Its own README gives its verbs, flags, requests and files
(`crates/skep-provision/README.md`). The unit and the steps below are
UNTESTED on a VM: none has run on one. The list at the end of this
section names what to confirm on the first VM. The service's lines
begin `skep-provision: ` and carry no time of their own. The journal
adds it.

1. **Ready the host.** Before the service's first start:

   - Docker Engine, with its `docker` command and its `docker` group.
     Make the bridge the boards and Caddy share, once:
     `docker network create skep`.
   - The images the service runs, `skep-hosted` and `skep-cli`. Build
     them as README.md's Running the hosted image says, from the
     repository at the release's tag. That is the commit
     `skep-provision --version` names. An image from another commit
     can fail every board after its claim run. An image names its
     commit in a label, whose first twelve characters are the
     binary's:
     `docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' skep-cli`.
     The binaries in the images say the same twelve:
     `docker run --rm skep-cli skep --version` and
     `docker run --rm skep-hosted --version` each end in the
     `(<commit>)` that `skep-provision --version` ends in.
   - Keep both images, and the `:previous` tags step 13 makes, through
     every cleanup of the host. Two cleanups break the boards:
     - `docker image prune -a` or `docker system prune -a` removes
       `skep-cli`. Every board then fails at its dark claim until it is
       built again, the sidecar's lines naming the image not found.
     - `docker system prune` or `docker container prune` removes every
       stopped run. After the Engine's restart (step 12), that is each
       board's run, its volume left.

     Make room with `docker builder prune` and `docker image prune`
     without `-a`, by trimming the system's logs, or with a larger
     disk.
   - Caddy 2.10.0 or later, as a container on the `skep` bridge
     publishing 443 alone. `skep` connects by a quantum-safe key
     exchange, X25519MLKEM768 over TLS 1.3, or not at all. Caddy makes
     it by itself from 2.10.0 on. No `skep` reaches a board behind an
     older one. Ask the one you run:
     `docker exec caddy caddy version`.
     Name no `curves` and no `protocols` in a `tls` block of its
     Caddyfile: either can turn the exchange off.
     Its Caddyfile imports `/etc/caddy/boards/*.caddy` for the boards.
     Its `skep.host` block forwards to the service with
     `reverse_proxy <address>:8842`. `<address>` is the host's address
     on the `skep` bridge, the gateway `docker network inspect skep`
     names.
   - For the mail, OPTIONAL: a relay client, `msmtp` or `sendmail`.
     Configure it once its user stands (step 2), with the relay's
     credentials. Give the sending domain SPF, DKIM and DMARC records,
     so a mail lands and is not junked. The service runs the client as
     `<program> -t`. Without one no mail is sent, and the person reads
     the reply on their status page alone.

   Five of the service's settings are each one half of a pair. Change
   the two halves together or not at all, and never while boards
   stand:

   - `--listen`'s port and the `reverse_proxy <address>:8842` of
     Caddy's `skep.host` block;
   - `--network` and the bridge Caddy's run line joins;
   - `--caddy` and Caddy's container's name;
   - `--boards-dir` and the Caddyfile's
     `import /etc/caddy/boards/*.caddy`, through Caddy's mount of
     `/etc/caddy`, where the service's reload reads
     `/etc/caddy/Caddyfile`;
   - `--suffix` and the Caddyfile's two site blocks, the DNS wildcard
     and every `invite`'s `--suffix` (step 7).

   The service reloads Caddy as `docker exec <caddy> caddy reload`. It
   routes each board at `<name>:8642` on the bridge. Caddy as a
   container on the bridge is the one shape it runs. A Caddyfile that
   does not load fails every board's reload, and the board with it.
   So prove a changed Caddyfile beside the loaded one first:

   ```
   sudo cp /etc/caddy/Caddyfile /etc/caddy/Caddyfile.new
   sudoedit /etc/caddy/Caddyfile.new
   docker exec caddy caddy validate --adapter caddyfile --config /etc/caddy/Caddyfile.new
   sudo mv /etc/caddy/Caddyfile.new /etc/caddy/Caddyfile
   docker exec caddy caddy reload --config /etc/caddy/Caddyfile
   ```

2. **Make the service's user**, a system user with no home and no
   login, in the `docker` group. These are the forms Debian and Ubuntu
   take:

   ```
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin skep-provision
   sudo usermod -aG docker skep-provision
   ```

   The membership lets you run `docker` as the user by hand:
   `sudo -u skep-provision docker volume ls` lists what the service
   sees. The group is the host's root in effect. So the user owns the
   service's two directories and nothing else, and runs nothing but
   the service.

   For the mail, the user has no home, so the client reads its system
   file. For msmtp it is `/etc/msmtprc`, holding the relay's account.
   Sendmail's is its own. Make it owned by root and readable by the
   service's group alone. Prove it as the service's user before the
   service's first start, the mail landing:

   ```
   sudo chown root:skep-provision /etc/msmtprc
   sudo chmod 640 /etc/msmtprc
   printf 'To: <you>\nSubject: test\n\ntest\n' | sudo -u skep-provision /usr/bin/msmtp -t
   ```

   The start proves only that the client can be run, never that it is
   configured. The client reads its file at every send, so a
   credential's change needs no restart.

3. **Make the snippet directory**, which the service writes and
   Caddy reads, the service's user its owner:

   ```
   sudo install -d -m 755 -o skep-provision -g skep-provision /etc/caddy/boards
   ```

   A start that cannot read it, or cannot write it, is refused,
   exit 1.

   The directory is also the service's list of boards. At every start
   the sweep (step 9) removes each volume under its label with no
   snippet here, and its run. So a start over an emptier directory
   removes every board it lacks.

   - Never change `--boards-dir`, and never empty the directory.
   - Never start the service on a VM restored with its volumes but not
     this directory. Restore the directory with the volumes (step 14).
     Or write each board's snippet again before the first start.

   To write a board's snippet by hand, copy a standing board's
   `<name>.caddy` to the board's own name. In the copy's first three
   lines, put the board's name where the other's stands. Where no
   snippet stands, write the text `caddy::snippet` writes, in
   `crates/skep-provision/src/caddy.rs`.

   To take a board's route down and keep its volume, stop its run,
   `docker stop <name>`, and leave its snippet. Caddy then answers 503
   for the name. Or copy the volume out before removing the snippet.

4. **Install the binary** from the release archive for the VM's
   platform, `x86_64-unknown-linux-gnu` on an x86-64 VM, checked
   first (README.md, Prebuilt binaries):

   ```
   sudo install -m 755 skep-<version>-x86_64-unknown-linux-gnu/skep-provision /usr/local/bin/
   skep-provision --version
   ```

   It answers `skep-provision <version> (<commit>)`, the version and
   the commit every binary in the archive answers.

5. **Install the unit**, `deploy/skep-provision.service` in the
   repository at the release's tag. In the installed copy:

   - Put the owner's mailbox for `<OWNER-MAILBOX>`. The failure page
     names it, and an answer to the mail goes to it. A unit installed
     with it left refuses to start, naming `--reply-to`.
   - Put the mail's sending address for `noreply@skep.host`.
   - To run without mail, drop the `--mailer` and `--from` lines
     together.

   Then load it, start it now and at every boot, see its status, and
   follow its log:

   ```
   sudo install -m 644 deploy/skep-provision.service /etc/systemd/system/
   sudoedit /etc/systemd/system/skep-provision.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now skep-provision
   systemctl status skep-provision
   sudo journalctl -u skep-provision -f
   ```

   Every setting is on the unit's `ExecStart=`, read once at start.
   The service reads no environment variable for one. To change one,
   `sudoedit` the installed unit, run `sudo systemctl daemon-reload`,
   and restart when step 12 allows. The image, the bridge, the suffix
   and the log rotation are fixed into each board at its making. A
   change to one reaches only the boards made after the restart
   (step 13).

   It is a system unit, where §9.2's is a user unit. It runs as the
   service's own user, not yours. It HOLDS A POWER, the `docker`
   group, where the daemon holds none. Its state directory,
   `/var/lib/skep-provision`, is made by systemd for the user at
   `0700`. The service refuses at start a state directory other users
   can read.

   It binds `0.0.0.0:8842`, every interface. Let the VM's firewall
   admit 443 alone, so the port is reached from the bridge and never
   from outside the VM.

   Run ONE SERVICE PER VM. A second one on the Engine would remove this
   one's boards being made at its start (step 9). Under another
   snippet directory it would remove the live boards too. A second
   `serve` over this one's state directory is refused at its start,
   before its sweep: `another serve holds /var/lib/skep-provision/serve.lock`.
   So is one on its port. Nothing refuses a staging service under
   another state directory and port: run it on another VM.

6. **Read the start.** With the unit's settings, the start says:

   ```
   skep-provision: version <version> (<commit>)
   skep-provision: boards made from image skep-hosted with the sidecar skep-cli, on the bridge skep behind the proxy container caddy, each serving run's log in files of 10m, 5 kept; mail through /usr/bin/msmtp -t from noreply@skep.host; the failure page names <the owner's mailbox>
   skep-provision: the sign-up file holds 0 of its 262144 bytes
   skep-provision: sweep: listing the volumes under the label
   skep-provision: sweep: volumes: exit 0
   skep-provision: sweep: 0 volumes under the label, 0 of them half-made and 0 cleared; in <d> ms
   skep-provision: proxy: caddy version: exit 0
   skep-provision: proxy: Caddy <version> makes the quantum-safe connection that skep asks for
   skep-provision: serving http://0.0.0.0:8842/ state-dir /var/lib/skep-provision boards-dir /etc/caddy/boards suffix skep.host live 0 swept 0 workers 3 connections 16 mail on
   ```

   - The version line names the binary an upgrade's restart now runs.
   - The settings line says what every board is made with. Read a
     wrong `--network` or `--caddy` there, before a board fails on it.
   - The sweep (step 9) names its listing before it asks the Engine.
     A start that ends on that line, with no serving line, is an
     Engine that has not answered (step 12).
   - The sweep's last line says what it listed and did, and how long
     the start waited on it.
   - The proxy's last line names the Caddy that serves the boards.
     - `proxy: Caddy's version could not be read` is a Caddy that does
       not run. Start it. No board is made until it answers.
     - `proxy: Caddy names no version` is a Caddy built by hand. Make
       sure that it is built from 2.10.0 or later.
   - The serving line is the start's one line on stdout. On it:
     - `live` is the boards whose snippets it found;
     - `swept` is the half-made boards it cleared;
     - `workers` is the boards it makes at once;
     - `connections` is the requests it serves at once, a connection
       past them waiting its turn.

   Without the mail lines, the settings line says `no mail`. The
   serving line then ends
   `mail OFF (no --mailer and --from): no follow-up mail is sent`.

   A refused start is one line on stderr and exit 1, naming its cause:

   - a state directory other users can read, one another user owns, or
     one it cannot make or that is no directory;
   - another `serve` holding it;
   - a `--mailer` it cannot run;
   - a snippet directory it cannot read or write;
   - an address it cannot bind;
   - a Caddy older than 2.10.0 (step 1);
   - a thread the machine will not give.

   All but the last two are refused before the sweep. The unit retries a
   refused start every five seconds, each refusal in the journal. A
   usage refusal is exit 2: the unit's command line misspelt, or its
   `<OWNER-MAILBOX>` left. It is not retried. `systemctl status` shows
   the unit failed, and the journal the usage text once. Mend the
   line, `daemon-reload`, and start it.

7. **Admit a person.** A sign-up is one line in
   `/var/lib/skep-provision/signups`, `<address> <date>`, and sends
   nothing. Read the file. For each person to admit, mint an invite as
   the service's user, and mail them the one line it prints, by hand:

   ```
   sudo cat /var/lib/skep-provision/signups
   sudo -u skep-provision skep-provision invite --address <address> --state-dir /var/lib/skep-provision
   ```

   The line is the invite link, the claim form's URL carrying the code:
   `https://skep.host/claim?invite=<code>`. Where the unit's `serve`
   takes `--suffix`, give `invite` the same, for the link carries it.

   Mint as the service's user, never as root. A mint by any user but
   the state directory's owner is refused at its door, naming both
   owners, and touches nothing. Minting while the service runs is
   safe.

   The service spends the invite once the person's board is live. A
   failed board leaves it issued, and the person posts again.

8. **Know what it keeps, and what it never logs.** It keeps:

   - in the state directory, `signups`, one line per sign-up, and
     `invites`, one line per invite, issued or spent with its board's
     name, each born `0600`;
   - beside them, `invites.lock`, `0600` too, held over each rewrite of
     the invite file, and `serve.lock`, held by a running `serve`;
   - in the snippet directory, one `<name>.caddy` per live board, from
     which each start rebuilds its list of live boards;
   - on the Engine, every volume it made, labelled `skep.provision=1`.

   The sign-up address is the one personal datum it keeps. How long it
   is kept is the operator's to decide and say.

   Its log names the board, the step, each call's exit code and the
   sidecar's stderr. That stderr names each entry of the record by its
   fingerprint and its label, the person's own words. The log never
   carries the record whole or a key of it, a person's address, an
   invite code or a status token.

9. **Know what a stop leaves.** The service handles no signal:
   SIGTERM, which `systemctl stop` sends, ends it at once. A stop
   tears none of the files it keeps.

   A board a stop cuts off before its snippet is written leaves its
   volume, and perhaps a run, with no snippet. The next start's sweep
   removes each volume under its label with no snippet, and any run
   under its name. It counts those on the serving line as `swept`. It
   ends on a line of its own:

   ```
   skep-provision: sweep: 3 volumes under the label, 2 of them half-made and 1 cleared; left INCOMPLETE: bob; in 412 ms
   ```

   A snippet that stands with no volume under the label is said and
   left: `<name>: its snippet stands with no volume under the label …`.
   It is a route to no board, its name taken for good: remove the
   snippet and reload Caddy, as below. Or it is a board made by hand,
   outside the label, which `docker volume inspect <name>` finds.

   A listing that fails skips the sweep, and its line says so. A
   half-made board then stays taken until a start whose listing
   answers.

   A board a stop cuts off after its snippet is written stands. Caddy
   routes it now or at its next reload. The next start counts it
   `live`, leaves it, and names it:
   `<name>: routed at start with no invite line spent under it …`.
   Mark its invite spent (step 11). Reload Caddy, as below, to route
   it now.

   A failed board's cleanup logs what its run said before it removes
   the run, each line `<name>: cleanup: the run said: …`. That is the
   board's own daemon's account of the failure, kept nowhere else
   once the run is gone.

   Where a removal by the sweep or by a failed board's cleanup itself
   fails, the log line says INCOMPLETE and names what stands. The name
   stays taken until the operator clears it:

   - the snippet: `sudo rm /etc/caddy/boards/<name>.caddy`, then
     `docker exec caddy caddy reload --config /etc/caddy/Caddyfile`;
   - the run: `docker rm -f <name>`;
   - the volume: `docker volume rm <name>`. The next start's sweep
     clears a volume left with no snippet too.

   A verdict `INCOMPLETE — the look at what stands could not be made: …`
   names the look's source: `docker could not run`, or the snippet
   directory by its path. Once a look can be made, clear what stands,
   as above.

   A stop ends the queue, the status URLs, any mail not yet sent and
   the invite codes its posts hold. A status URL from before a stop
   answers 404. Its page tells the person to post again. Where their
   name now meets "That name is taken", it tells them to write to the
   owner, for the board may be theirs.

   The invite file may still say issued for a live board's code: its
   spend was not written, or the stop came before it. From the next
   start, a post on that code is admitted again, until the operator
   marks it spent (step 11). The log names the board, never the code:

   - `<name>: the invite could not be marked spent`;
   - `<name>: snippet: written` with no `<name>: the invite is spent`
     after it;
   - at the next start,
     `<name>: routed at start with no invite line spent under it …`.

10. **Know what this version does not do.** It serves no TLS of its
    own: Caddy terminates TLS for `skep.host`. It limits no request's
    rate. These bound the posts and the sign-ups instead:

    - A post must name an issued invite.
    - Four posts at most look at what stands under their names at
      once, one per invite.
    - Four at most wait for a worker. A fifth is told to try again
      later.
    - A sign-up needs no invite. The sign-up file's 256 KiB cap alone
      limits it. Past the cap a sign-up is refused until the owner
      trims the file. The cap is said once, and its end once.

    It serves sixteen requests at once, as `--connections` sets. Each
    request in and each answer out is given a minute, so a client that
    trickles its bytes is cut off. One that holds all sixteen keeps
    everyone else waiting. A limit per client is the proxy's to set.
    The log says when the pool fills, and when a thread has stood free
    for fifteen seconds after:

    ```
    skep-provision: connections: all 16 threads serving; a connection past them waits in the listener's queue
    skep-provision: connections: a thread free again after all 16 stood serving 3 times, across 2841 ms
    ```

    Its log is bounded too:

    - A refusal no invite bounds is said at most once a minute, with
      the count of like ones since: `— <n> more since the last said`.
      It is a post with no code of the code's form, or a code the
      invite file does not hold or holds spent. Or it is a sign-up
      with no address.
    - A failure met at every request is said once as it starts, naming
      the file and what it refuses. It is said again as it ends, with
      the requests it refused. It is the invite file unread, the
      sign-up file unkept, or a look at a name not made.

    It sends no mail without the relay client.

11. **Do by hand what the log asks**, as the service's user and never
    as root. A state file root writes is one the service cannot read.
    A mint as root is refused at the state directory's door.

    - `<name>: the invite could not be marked spent (…)`, a
      `<name>: snippet: written` with no `<name>: the invite is spent`
      after it, or at a start
      `<name>: routed at start with no invite line spent under it …`.
      Mark the invite spent as the service's user, before any restart.
      Until then the next start admits a post on it. Hold the invite
      file's lock, so the service's own rewrite waits. A board going
      live meanwhile waits at its spend:

      ```
      sudo -u skep-provision flock /var/lib/skep-provision/invites.lock vi /var/lib/skep-provision/invites
      ```

      Rewrite the line `<code> <address> issued <date>` of the person
      who asked for the name as `<code> <address> spent <name> <today>`.
      Find the line by its issue date. The log names it at the board's
      admission, `<name>: admitted; … its invite issued <date>`, and
      again at the failed spend. It never names the code or the
      address. Until the line is marked, a post naming the code is
      refused, naming the board that holds it:
      `its invite is held by <name>'s board, live, …`.
    - `a sign-up refused: the sign-up file is at its … cap`, said once
      until a sign-up is kept again. Trim the file as the service's
      user: `sudo -u skep-provision vi /var/lib/skep-provision/signups`.
      A sign-up made during the edit may be lost. The start says the
      file's fill against its cap, so read it filling before it is full.
    - `<name>: mail: given up …`: write to the person yourself. Their
      address is on the invite file's line spent under the name. The
      reply's facts are `https://<name>.skep.host`, account `1.0.1` and
      principal `1`. Its whole text stands on the post's status page
      until the service stops. Each refused try names the relay
      client's exit code, with its `sysexits.h` name where it has one:
      - `exit 75 (EX_TEMPFAIL)`: the relay unreachable or deferring;
      - `exit 77 (EX_NOPERM)`: refused for the sender;
      - `exit 78 (EX_CONFIG)`: the client's own configuration.

      A try's line never carries the relay's words, which name the
      recipient. To see why the relay refused, run step 2's mail try
      by hand, the `printf` line piped to `msmtp -t`.
    - `connections: accept failed (Too many open files …)`, said once
      until `connections: accept recovered after <n> failures, …` with
      the span the failures took. New connections wait in the
      listener's queue meanwhile. The cause is `--connections` past
      what the unit's `LimitNOFILE=` covers, or descriptors leaked.
      Lower the one or raise the other, and restart (step 12).

12. **Restart or upgrade knowing what a stop ends.** Restart when no
    board is in flight. Every `taken by a worker` in the log then has
    its `LIVE` or `FAILED` after it, and every `LIVE` its
    `the invite is spent`. A sooner stop leaves each board where it was
    cut. So does a stop that is no one's choice: a crash, the Engine's
    restart, a reboot.

    - A board cut before its `snippet: written` is swept at the next
      start. Its person's page answers 404, and they may post again.
    - A board cut after its `snippet: written` stands, routed now or
      at Caddy's next reload, its invite still issued. The next start
      names it:
      `<name>: routed at start with no invite line spent under it …`.
      Until its invite is marked, a post on it is admitted again. Its
      person, whose page answers 404 and whose name now meets "That
      name is taken", may post another name. That makes a second board
      on one invite.

    For each board the start so names, reload Caddy,
    `docker exec caddy caddy reload --config /etc/caddy/Caddyfile`.
    Then mark its invite spent (step 11).

    A post `admitted` with no `taken by a worker` after it waited in
    the queue, which a stop drops too, its page answering 404. A mail
    with no `sent` or `given up` line is dropped. With mail off, every
    live board's reply stands on its status page alone, and a stop
    ends every status page.

    A board's lines say how long each wait took, so read a board's
    length and the queue's from them. Every step says something at
    least once a minute. The `/health` wait, the longest, says its
    bound as it begins and what it sees at every fifteenth try:

    ```
    skep-provision: alice: taken by a worker 1840 ms after its admission; 2 still waiting
    skep-provision: alice: health: waiting for the pair, at most 60 tries 1000 ms apart
    skep-provision: alice: health: no pair yet at try 15 of 60, 21530 ms into the wait: claimant null, local_trust false
    skep-provision: alice: LIVE at https://alice.skep.host, 48210 ms after a worker took the post
    skep-provision: alice: mail: handed to the sender, 0 ahead of it
    ```

    A board `taken by a worker` with no further line for a minute is a
    `docker` call that has not returned. `sudo -u skep-provision docker ps`
    hangs too. Restart the Engine, which restarts the service with it.
    A start whose last line is `sweep: listing the volumes under the label`,
    with no serving line for a minute after it, is the same.

    An Engine restart stops every container. By Docker's documentation,
    `--restart on-failure` restarts none the Engine's own restart
    stopped, nor any after a reboot. Every board's serving run and
    Caddy's run carry that policy. After either, start what stands
    stopped, Caddy first, then each board:

    ```
    docker ps -a --filter status=exited --format '{{.Names}}'
    docker start caddy
    docker start <name>
    ```

    The service's start counts every board whose snippet stands as
    `live`, its run running or not.

    A board `LIVE` with no `the invite is spent` after it for a minute
    waits at the invite file's lock. An editor step 11 opened holds it,
    the board's worker and its mail waiting behind it. Close the
    editor. Never restart for it: a stop there leaves the board
    standing and its invite issued. Where the count of mails ahead
    climbs from one board's hand-over to the next, the relay client has
    not returned. Every later mail waits behind it.

13. **Upgrade the service and its boards together.** The binary and
    the two images are one release, at one commit (step 1).

    - Before: copy each board's volume (§7, a snapshot of the volume).
      Keep the images in service under tags of their own, out of every
      prune (step 1). A board the new image refuses can then run the
      old one again:

      ```
      docker tag skep-hosted skep-hosted:previous
      docker tag skep-cli skep-cli:previous
      ```

    - Build both images at the release's tag (step 1) and install the
      binary (step 4). Compare the release's
      `deploy/skep-provision.service` with the installed copy, since a
      release's change to the unit reaches the VM only by hand. Carry
      it across, keeping the installed mailbox and sending address.
      Then `sudo systemctl daemon-reload` and restart (step 12). The
      version line names the binary.
    - Boards made from then on run the new image. A board made before
      keeps its image through Docker's restarts. To move it, make its
      serving run again on its own volume. Use the line the service
      makes it with, the settings line's values in place of these
      defaults:

      ```
      docker stop <name>
      docker rm <name>
      docker run -d --init --name <name> --read-only --cap-drop ALL --security-opt no-new-privileges --ulimit nofile=1024:1024 --restart on-failure --log-opt max-size=10m --log-opt max-file=5 --network skep -v <name>:/var/lib/skepd -e SKEPD_ORIGIN=https://<name>.skep.host --label host=<name>.skep.host skep-hosted
      ```

      Between the stop and the run the name answers no board. Caddy
      routes it again once the new run's `/health` answers the pair.
      Where the new image refuses a journal (§6 step 3), run
      `skep-hosted:previous` by the same line, its last word that tag.
      Never run the old image over a volume the new one has served
      (§6 step 5).

14. **Back up and restore the host's boards as one moment.** Three
    things make the service's picture of its boards, and they move
    together:

    - the state directory, `/var/lib/skep-provision`: the invites and
      the sign-ups;
    - `/etc/caddy`: the Caddyfile and the snippet directory, the list
      of boards the sweep spares (step 3);
    - the Engine's volumes under the label: the boards.

    A snapshot of the VM's disk takes them at one moment where they
    share it. Where boards' volumes stand on disks of their own, stop
    the service, `sudo systemctl stop skep-provision`, and snapshot
    every disk.

    Restore all three from one moment, never one alone:

    - A snippet directory older than the volumes leaves each board made
      since with a volume and no snippet. The first start's sweep
      removes it, its data with it.
    - An invite file older than the boards says issued for codes boards
      have spent since. A post then spends such a code again on a
      second board. The first start names each such board:
      `<name>: routed at start with no invite line spent under it …`.
      Mark each such line spent (step 11). Find it by its issue date in
      the service's log, `journalctl -u skep-provision`:
      `<name>: admitted; … its invite issued <date>`.

    Before the first start after a restore, with the service stopped,
    set the two lists side by side:

    ```
    sudo -u skep-provision docker volume ls -q --filter label=skep.provision=1
    ls /etc/caddy/boards
    ```

    Write the snippet of each board to keep that has a volume and no
    `<name>.caddy`, as step 3 says.

Confirm on the first VM what the unit and these steps assume:

- that the Engine's unit is `docker.service`, which the unit requires
  (step 5);
- that `SupplementaryGroups=docker` gives the service the socket
  (step 2), so the sweep's listing logs `sweep: volumes: exit 0`, and
  no refusal, before the first serving line;
- that systemd makes `/var/lib/skep-provision` `0700` and the user's,
  by `StateDirectory=` (step 5);
- that `RestartPreventExitStatus=2` leaves a usage refusal failed and
  unretried (step 6);
- whether a board's serving run and Caddy's run, `--restart on-failure`
  both, run again after `sudo systemctl restart docker` and after a
  reboot (step 12);
- that `docker logs --tail 20 <name>` reads a failed run's lines back
  under the Engine's log driver (step 9);
- that Caddy reaches the service at the bridge's gateway on port 8842,
  and nothing outside the VM reaches that port (steps 1 and 5);
- that `caddy validate` runs on the VM's Caddy build (step 1);
- that the relay client reads its configuration where step 2 puts it,
  msmtp's `/etc/msmtprc` for a user with no `~/.msmtprc`;
- the codes the VM's relay client exits with (step 11);
- that `flock(1)` and the service's lock are one lock, the service's
  being `flock(2)` on Linux (step 11);
- that a board's busiest hour fills less than its five log files of
  `10m` hold, so they keep its last hourly `standing:` line;
- the `useradd` and `usermod` lines on the VM's distribution (step 2);
- and a real mail landing in an inbox.
