# skep-git

The one start of git, and the readers of what it answers: git started in
the repository a caller names, so that nothing the machine or the
environment holds beside it changes the answer, and no read fetches what
the repository lacks; a tree's listing read as bytes, each name whole; and
objects read by their stated size, one at a time.

Part of [skep](https://github.com/sisbell/skep), an open-source hypertext substrate in the Project Xanadu lineage.

- **The start**, `Repository::git` — `git --no-replace-objects -c
  core.fsmonitor= -C <repository>` as a `Command`, to be given its
  arguments, in a process group of its own, so that an interrupt at the
  keyboard is its caller's to answer. The setting keeps git from starting the
  file monitor that a repository's own settings name. It is started without the variables of
  `CLEARED_VARIABLES`: the repository-local ones git lists
  (`GIT_DIR` and its kin, which a hook exports and `git -C` does not
  override); `GIT_DIFF_OPTS`, which would change the hunks of a diff; and
  the four that change what a pattern of paths matches, such as
  `GIT_LITERAL_PATHSPECS`. The two that carry what a person gave by
  `git -c` are left. It sets one, `GIT_NO_LAZY_FETCH`, whatever the
  environment holds for it: in a clone made without all its objects git
  2.45.0 or later then answers that one is missing, where it would else
  fetch it. An older git reads past the variable.
  `Repository::run` runs a call to its end and answers its `Output`.
- **The start that runs no hook**, `Hookless::git`, for a caller whose git
  writes: the same start with the folder of hooks set aside and each hook
  that a setting names, `hook.<name>.command`, turned off by its name, and
  without the variables of `IDENTITY_VARIABLES`, by which the environment
  would give a commit its author, its committer and its dates.
  `Repository::hookless` makes it, and asks git which hooks the settings
  name. `Hookless::run` runs a call to its end, and `fed` runs one with
  words on its standard input.
- **The listing**, `Repository::listing` — every file of a tree as an
  `Entry`: its mode, its `Kind`, its object's id and its path as bytes,
  never quoted and never decoded, from the tree's root whichever folder of
  the repository it is asked from. `Repository::listing_with_sizes` adds
  each file's size, and `records` is the cut at NUL alone, for a `-z`
  listing of another form.
- **The objects**, `Repository::objects` — one `Answer` for each ask, in
  order, through one `git cat-file --batch`: an `Object`, read by the size
  git states whatever its bytes are; `Missing`, naming the ask; or
  `TooLong`, with the size of an object past the most bytes the caller
  holds, its bytes read past. Each is handed on before the next is asked
  for, so one is held at a time; a caller may stop at any of them, and no
  git is left running. An ask that git would read as another is refused
  before it is sent: one that holds a line break, and one that ends in a
  carriage return, which git takes off.

Every failure is an `Error` a caller renders, naming the command and git's
own words, the record, or the ask. The crate writes no stream, and nothing
a repository holds makes it panic.

The prose corpus, `skep-corpus`, reads through it, and so does the client,
`skep-client`, where it plans an import of a project and where it puts
landings into git. An item lives here
if and only if it is the start or a reader any caller needs; which commits,
refs or differences a caller asks git for is the caller's own. The crate
names nothing of skep and depends on `std` alone, and on a `git` on the
path. Its rules are stated in its crate root, `src/lib.rs`, its one module;
its place in the workspace, in `ARCHITECTURE.md` §Code map.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](../../LICENSE-APACHE))
- MIT license ([LICENSE-MIT](../../LICENSE-MIT))

at your option.
