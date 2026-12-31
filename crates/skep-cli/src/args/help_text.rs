//! The help text of `skep`, and nothing else.
//!
//! It stands apart from the grammar in `args.rs`, since its sentences change
//! far more often than the parser does. Every other module names it as
//! `args::HELP`, and the unit tests of `args` hold it to the grammar.

/// The help text: the thirty-six commands and the flags each takes.
///
/// Each command is as the design writes it, and the text is the grammar
/// in `args.rs`, documented beside it.
pub const HELP: &str = "\
usage: skep <command> [flags]

`skep help <command>` gives the help of one command alone, with its flags.

  keygen       generate one DEVICE key into the store; --payload prints its
               enrollment record; --anchors runs the door-side backup moment
  claim        claim a board: the notebook walk (a person door), or
               --hosted <payload|-> the dark claim for a hosted customer
  session      open a CONTENT-scoped signed session and print the token;
               --close - ends the token in SKEP_SESSION where it is set
               (stdin then unread), else the one read from stdin
  fingerprint  list the store's keys, or the one --select or --key names
               (never both); --payload, --json
  verify       the pre-check as a command: the origin arm, the key arm, and
               with --payload/--anchor the whole-set compare; exit 0/3
  health       GET /health verbatim on stdout; the derived mode on stderr
  bind         land the three facts of an enroll hop, a handoff or a
               hosted signup here; a genesis another hand wrote is
               compared whole (--anchor, or asked), then the account's
               first signed session runs where one is owed
  enroll       the hop's signed-in half: enroll another device's payload,
               one key, from a full session this command opens (a person
               door); --reply <fp-prefix> re-derives the three facts, no write
  recover      the recovery ceremony (a person door): import one anchor,
               enroll this store's device key, retire the lost one;
               --stolen the thief copy; --anchor-lost the paper-loss arm
  retire       retire a device key from a full session this command opens,
               after the preview and a typed answer (a person door)
  rotate       replace this device's key in one gesture: enroll the new
               key, write the trail, retire the old (a person door)
  handoff      the giver's walk: --account delegates and prints the
               address; with --payload the genesis, each key of the
               record asked for (a person door)
  accept       the recipient's beat at a handed-off address: the device
               key and the anchor pair, the record for the giver and
               its keys to compare (a person door); --reprint re-composes
               the record, no write
  merge        merge an alternative into its document's head: the base,
               the head and the side read at one position, the merged
               list and its gaps composed under the rules and reported as
               one JSON document on stdout; --publish lands it as the next
               version with its record once every gap has a choice (while
               one is open nothing is published), asking first at every
               window part of the merged text (no answer given for you).
               What it publishes is public for good: anyone who can read
               the board can read it, and nobody can take it back, so run
               the line without --publish first; a wrong passage leaves
               the page by the next version and stays readable at this one.
               --into sets a draft's whole text to the merged text in one
               write — what the draft held is replaced and named, and
               --undo <draft> puts it back while nothing else is written
               there (refused whole where the draft changed since; a draft
               that carries this merge already keeps what was written in
               it) — --new in a fresh draft staged from the head, or in
               the draft your landing of this merge stands in; a newer
               version published since is told; --undo puts a draft back
               as it stood before a merge landed in it (with --withdrawal
               it puts back the merge a withdrawal took out), --withdraw
               takes the merge out of a draft and keeps the words; a draft
               of another account is refused (another account's fork goes
               as --fork); no person door
  share        share a draft (--doc <D>) or your whole account
               (--whole-account) with ONE account (--to <account>); or
               --privash one draft: open it to every account on this
               board, never a guest, until you revoke; --revoke <grant>
               withdraws a share (the reader keeps what it fetched);
               --list what you shared, what is shared with you and what
               is privashed here. The draft that holds the new words of
               your changes of a project is shared with nobody by itself:
               it says why, and names each file's own draft, which can be;
               the statement before the act, then a
               typed confirmation at a terminal — --yes stands for it
               elsewhere; one JSON document on stdout; no person door
  restore      put a draft back as it stood at an earlier position: the
               state read as of --at is set as the draft's whole
               arrangement in one write, words a publication since made
               public coming back as the published words they became.
               With --as-of, the position you read the draft at, nothing
               is written where it has changed since, and the refusal says
               how to look; without it, whatever was written since --at is
               taken back, seen by you or not, and that is said. Of the
               document of a change it takes a move of that change back, and
               writes nothing where anything was edited in the change since. A merge
               the draft carries stands, and is said; one JSON document on
               stdout, with the line that puts the restore back; no
               person door
  hint         print a registry's root hint, read off its board as a
               guest (no key, no session): the line a reader is given to
               find this registry; it is a setting the reader can change;
               the board's origin first, then each --also, then the realm,
               the fingerprint of the key set the board's claimant
               enrolled at its genesis, and with --fork the fork point of
               a forked lineage; one line on stdout; no person door
  resolve      find the board a cross-board address lives on, through the
               registry the root-hint setting names: the address is one
               global tumbler, its node field the prefix the registry
               binds, and the rest is read at that board; the registry is
               read as a guest (no key, no session) into a mirror kept
               beside the key store, read afresh to the registry's head
               at every run; BOUND prints one line on stdout, the origin
               to dial, then the address in that board's local form, the
               prefix swapped for 1; every other named state — the prefix
               unregistered, retired, bound and not reachable, the hop
               not made — is said on stderr, nothing on stdout, exit 3;
               --json one object on stdout at every state; no person door
  deposit      tell the registry where your board is: deposit the endpoint
               of a registered board at its node account (--account), on
               the board that account is on (--board), naming the board's
               own origin (--origin, repeated in the order a reader tries
               them); the account's home page is made first where it is
               missing, born published; a later deposit names the one it
               replaces, and nothing is erased; the record is signed by a
               key of the node account's own set, the board owner's — the
               service that hosts a board holds no such key and signs
               nothing; stdout carries the endpoint's address, and under
               it the address of the one it replaces; no person door
  hire         hire an agent (a person door): make its account beneath
               the space for your agents and write its first key record
               — the agent's own working key, read from --payload as
               `skep keygen --payload` printed it on the agent's host,
               beside two custody sheets this command makes for you to
               keep; what the agent will be able to do is stated first;
               you compare the key's fingerprint with the agent's host
               and type its first group; the agent's home page is then
               made, and only then its principal printed — the number
               the agent's program takes as a setting; --anchorless hires
               with no custody sheets, once its costs are stated and
               typed; --replaces <address> names the agent's account
               this one replaces, and a key that account already held is
               refused; a run that stopped part way is resumed by
               running it again, and makes no second account
  register     ask a registry for your org's place in it (a person door):
               make the keys on this device and print the signed request
               the registry's door takes — your org's own root pair and
               its node pair, four anchor sheets, each written, read back
               and verified before anything is printed, beside this
               store's device key: the one it holds is named and no second
               is made, and where it holds none one is made after the
               sheets; --existing-board is for an org that already has
               its board: the node pair alone, two sheets, and the device
               key that board's key set already holds, taken as this
               store's own and not checked; --door names the one door the
               request is for and is checked for its form alone — no
               board is read, no connection opened, nothing written to
               any board; file one sheet of each pair to a place, never
               both sheets of one; stdout carries the request as one line
               to pipe, copy or redirect, never edited, and each key's
               name and fingerprint are said beside it for the comparison
               with whoever approves it; a request serves its one door,
               and its sheets belong to that one application
  review       list the requests at your registry's door, read off its
               board as a guest (no key, no session): three blocks on
               stdout — WAITING, APPROVED AND NOT COLLECTED, CLOSED — each
               request by its link address, the name approve and deny
               take, with its kind, its time, the approval check's
               verdict or its answer, and each key's label beside its
               fingerprint; the door's identifier and the policy standing
               are said on stderr; a door with no policy lists nothing;
               it writes nothing; no person door
  approve      approve a request at your registry's door (a person door):
               skep approve <request>, the request's link address as
               review prints it; the approval's check is run again, and
               where it passes you compare the request's keys and type
               the first 8 hex of its device key's fingerprint; then, in
               order, the org's node account is made and given the
               request's node keys, the next prefix is bound to it and
               read back, and the approved answer is written on the
               request's thread; where the check fails the request is
               answered refused, with its fault, and nothing else is
               written; at an open door alone — at an invitation-only or
               an n-vouches door it is refused, naming the mode; a run
               that stopped part way is resumed by running it again, and
               makes no second account, binding or answer; where another
               of your consoles took the request first, this one sends no
               answer and retires a prefix it bound; with --auto
               the unattended hand instead: it runs until stopped, reads
               the queue every 10 seconds and approves or refuses each
               waiting request under this key, the registrar's labeled
               device key; it takes no request, needs no terminal, and
               refuses to start unless the policy is open admission
               approved by auto; SIGINT or SIGTERM stops it between two
               requests, never inside one
  deny         deny a request at your registry's door (a person door):
               skep deny <request> under --clause, the position of a
               ground in the policy standing, counted from 1; the answer
               cites the policy's version and the clause, and says
               nothing of the applicant; you type the first 8 hex of the
               request's device key's fingerprint to confirm; an
               officer's act, at every admission mode
  set-policy   publish your registry's door policy (a person door): skep
               set-policy <file>, the policy as one canonical JSON
               object; the file is checked first — at most 16384 bytes,
               an admission policy as every reader parses one, and no
               secret in it that skep knows — and a file that fails is
               refused before anything is asked or written;
               the door's policy document is made where it is missing,
               and the file is published as its next version, which you
               confirm by typing publish; where the version standing
               already holds the file, nothing is published
  import       bring a project's files in as a tree, published or private.
               PUBLISHED: skep import <folder> --published makes a project
               that anyone who can read the board reads for good, of the
               folder as it stands; with --git <revision> of a git commit in
               its place, the whole repository at <folder> as that commit has
               it. It shows its whole plan and waits for a yes to exactly
               that: the word publish typed at a terminal, or on the line
               --yes=<digest>, the digest that the plan gives. Off a terminal
               with no digest it writes nothing, answers the plan with its
               digest and ends 3. Where anything of it has moved since, it is
               stated again, and an old digest ends restated.
               What goes out: all of it is looked through for secrets, at the
               plan and again before the first public write, and a match
               publishes nothing. Before the project has its state all of it
               is read back as a stranger reads it, and written out into a
               folder of its own, among the system's temporary files or where
               --proof <folder> says, which is tried before anything is sent
               and taken away at the end; both are held to the source.
               A folder in git that holds what its commit does not, an edit or
               a new file, is refused before the yes, with each named;
               --allow-dirty takes it as it stands. That flag is no yes and
               lets no secret by. No word is public before every word is
               gathered, and a file that changes meanwhile stops it, with
               nothing public. The folder gets a .skep-folder, which says
               which project was made of it, and no other file there is
               changed. Afterwards its files are skep's to write, by skep
               export, and no edit made there is lost; where the project
               follows a branch they stay git's to write. Nothing is published
               as the space of an account's agents.
               The branch: a commit's project follows the branch that the
               revision goes through, or the one that --ref names, and none
               where the commit is named by its id or a tag; a folder's
               follows the branch that HEAD is on where the folder is all of
               that commit and nothing else, and else none.
               Afterwards: nothing in this build changes a project once it
               stands. A file that should not have gone out stays readable for
               good: where it holds a secret, make that useless where it was
               issued, at once.
               PRIVATE: skep import <folder> --private makes a look, for
               reading and not for work: you, your agents, the accounts above
               and beneath yours, anyone you ever grant it, anything running
               on the machine this board runs on, where the board trusts that
               machine, and whoever runs this board can read it; it publishes
               nothing. It says its plan, writes the tree, and reads it back
               against the files. It asks nothing, but where another account
               holds a grant of your whole account and would read the look at
               once: it names that account then and waits for the word import,
               or for the plan's digest by --yes=. It leaves a .skep-folder in
               the folder that says which look was made of it, on which board
               and by whom; the folder stays yours to work in, and no export
               writes into it. What the look brings in stays on the board for
               good. Run again where nothing has changed it writes nothing on
               the board, and where something has it makes another look beside
               the first; a file that changes before the first write has the
               plan shown again, once.
               ONE THAT STOPPED is gone on with by --continue, or given up by
               --abandon. A look, and a project of which a word is public, can
               be gone on with: a commit's from any clone that holds the
               commit, a folder's at its own path and with the files that it
               still needs as they were, under the options it was started
               with, which the line need not give; no word goes out twice. A
               file that is new by then is left out and named. A project of
               which nothing was public is begun anew by the same line. To
               give one up says first what stays for good, and of a project
               waits for a yes; what was public stays so. A start over a
               source of which such an import stopped, or is still at work,
               writes nothing, says what stands and what has changed, and
               leaves the choice to you. Wherever a published one ends it says
               what is public.
               Interrupted once it sends or writes, it makes no other write
               and says what stands; a second interrupt ends it at once.
               --dry-run prints the plan and ends as the act would: a row a
               file, a row a path left out with the reason, what goes by
               upload, and what a person would not guess; nothing is then
               written, on a board or in the folder.
               With neither kind it would bring files into a tree that stands,
               which does not stand yet: in the folder of a project it says
               what stands, and writes the .skep-folder again where that is
               lost.
               Your keys: no import takes a folder that a person's keys stand
               in, your home folder mostly, nor one above it; one beneath can
               be imported. Nothing in a folder called .skep or .skep-folder
               comes in, nor, of a folder, a .DS_Store that no commit holds.
               Which files: in a git repository a folder is read by git's own
               set, its .gitignore files, its info/exclude and your own git
               settings: what git tracks comes in, and what it neither tracks
               nor ignores; and a .skepignore is read over both, whichever act
               made the folder, unless the repository ignores it and tracks
               nothing in it; where git fails, or says a word beside its list,
               the import stops. In a folder of no repository the .gitignore
               and .skepignore files in it are gone by, and none of git's
               other lists. --git brings in a commit whole, as git stores it,
               less what the .skepignore files in it leave out.
               No form of it starts a program that a repository's settings or
               attributes name, a filter among them: of a file with a filter
               it says that nobody knows whether it was edited.
               Each secret found is told by its place and its kind: a private
               import goes on, and a --dry-run with --published ends 3 as the
               act would.
               A board that is busy, which it says by a 503 of any name but
               index_failed, or that could not store a write, which it says by
               durability, or that does not look words through yet, by
               index_rebuilding, is asked again at every request, three times,
               after 200, 500 and 1000 milliseconds, and at the requests that
               send a file or fetch one after 200, 400 and 800; still busy
               then, it ends stopped, 3, with the way on. On a board that
               takes no uploads an import that has a file to send is refused,
               with the line that goes on without it.
               Which board and as whom, where the line does not say, is what
               the .skep-folder of the folder that it names says, then the
               variables; no person door
  trees        list the trees of your account, or of the one given: the
               position it was read at, and a row a tree, its address,
               whether it is published, how far it came, the day it was made
               and its label; a private tree is listed to whoever may read
               it, and a tree whose import stopped with where it stopped,
               and, of your own, with the line that goes on with it and
               where that is typed, and the one that gives it up; the board
               and the person are those of the folder you stand in where the
               line names none; no person door
  export       write a tree out into a folder: skep export <tree>
               [<folder>], every file of its current state byte for byte as
               the board stores it, in a new or an empty folder, or in a new
               one here called what the tree is, or in the folder that a
               published project was made of, where that follows no branch;
               the folder is output, for a
               build or a test to run on, and an edit made there is not kept
               in skep; a .skep-folder in it says what it is a copy of, so
               typed in that folder, or beneath it, skep export alone brings
               it up to date: only what differs is written, a file the tree
               no longer has is removed, one deleted there is written again;
               a file that somebody edited or made there is never deleted: in
               the way of the tree's it is moved whole under
               .skep-folder/aside with the version it was made from, and
               named first, and out of its way it is left and named; whatever keeps the folder from being
               brought to the state whole is found and said before any of it
               is touched; with --change <change>, in a folder of the project,
               it writes a change of yours, laid over the state that the change
               is over: the folder is in that change from then on, so that skep
               export alone writes there what the change has by then, and no
               later state of the project, though it names the files of the
               change that are another there; a change of which an edit was
               stopped, or is at work, is not written, and the file is named; a
               folder is in one change, and another one, or the project without
               it, goes into a new folder; with --seal <seal> <folder> it writes
               a change that was handed in, by the address of its seal, as it
               was handed in and over the state that it was made over, for
               whoever judges it to build and to test: anybody may, with no
               account too; into a new or an empty folder alone, in which no
               change is made and which no later export brings on; it says
               first whose the change is, the digest of what was read of it,
               that every other file is there on the board's word alone, and
               that another's code is to be run only where it can read no key;
               a run that was stopped is finished by the same
               line; a board that is busy, which it says by a 503 of any name
               but index_failed, is asked again at every read of the tree,
               three times, after 200, 500 and 1000 milliseconds; at a stored
               file's fetch, where it answers fetch_busy, after pauses that
               begin at 200 milliseconds and double up to 5 seconds, 28 times,
               for 120 seconds in all; the fetch is made anew too where its
               line breaks or falls silent, 3 times in all; the requests that
               open the session and the first read, of the board's chain, are
               asked once, so a board that is busy at one of them stops the
               run; and a fetch that is not over within the time that its file
               is given, 775 seconds and one more for each 256 KiB, stops it
               too, and so does an answer whose head is not whole within 52
               seconds and one more for each 256 KiB, or a refusal that is
               not within 30; a published tree is read with no key; which kind the tree
               is it says, and what changes it: a published one is changed
               through skep, and a private one is a look, in which nothing is;
               it writes nothing on the board; no person door
  list-tree    give every path of a project: skep list-tree <project>, its
               address as trees lists it, as it stands now, or with --at as
               it stood; a line that names the project, the state and the
               position that it was read at, and a row a path: file, runs
               (a file that may be run) or symlink, and then the path as a
               shell takes it, of a symlink with what it leads to
               What it reads: the project, its states, the links and names
               of the one, and whether its owner lists it, each kind by
               lists of up to 4096; so some ten requests for a few thousand
               paths, and never one a path; and with a key the six that
               open and close a session
               In the project's folder, which export or import made, and
               beneath it, no project need be named, and each path is
               spelled from where you stand; the board and the person are
               then the folder's where the line names none. A line that
               names another project or another board is read as outside of
               the folder
               A board that is busy, which it says by a 503 of any name but
               index_failed, is asked again at every request, three times,
               after 200, 500 and 1000 milliseconds; no other answer is
               asked for again, and one that does not come ends the read
               It ends 0 where the whole list is given, one of no path among
               them; 1 where the board refuses, a project that you may not
               read among it; 2 where the line is wrong or names no project;
               3 where skep refuses, as at an import that stopped, at a
               state of another project or at a position that the board has
               not reached, where the board stays busy, and where whoever
               reads the output goes away; 4 where no answer came. No part
               of a list is given but where the output was cut
               A published project is read with no key; it writes nothing;
               no person door
  read-lines   give the lines of one file with their numbers, as skep holds
               it: skep read-lines <path> --tree <project>, or in the
               project's folder skep read-lines <path>, from where you
               stand; or skep read-lines <address>, by the address of a
               version or of a draft, with no project named; --lines gives
               some of them, and --at reads the file as it stood
               With --change <change> the file is given as that change of yours
               has it, edited or not, and it says which; that needs a key.
               Where the record of the folder names the change, --change can be
               left out, and --at reads the project. It says too where the
               change is not whole, and where the project has a later state
               than the change is over, with the line that moves the change
               First comes a line that names the file, the project, the
               state, the version and the position that it was read at; then
               a row a line, its number, a tab and its words. A line ends at
               a line feed alone. A sign that a terminal acts on or does not
               show is written by its number, as <U+001B>, with * before the
               line's number; --json has the words themselves, in text, or
               in text_hex where they are no UTF-8
               What reads as an address is taken for one, and what opens
               with a dash for a flag: a file called so is typed with ./
               before it, as ./1.0.1.0.9 or ./-n
               What it reads: what list-tree does, which an address needs
               nothing of; and of the one file how long it is, and its words
               131072 bytes a request. The words of a private look are read
               as they stand now, and again where they changed meanwhile,
               five times at most; it keeps no earlier ones
               Where the file in your folder is not what is given, or is not
               there, it says so
               A board that is busy, which it says by a 503 of any name but
               index_failed, is asked again at every request, three times,
               after 200, 500 and 1000 milliseconds; no other answer is
               asked for again, and one that does not come ends the read
               It ends 0 where all that was asked for is given; 1 where the
               board refuses, what you may not read among it; 2 where the
               line is wrong or names no project; 3 where skep refuses: a
               path with nothing at it, a folder, a symlink, a file that is
               no text, a project's own address, lines that the file does not have, those that it has
               being given first, a state of another project or a position
               that the board has not reached; and 3 too where the board
               stays busy or whoever reads the output goes away; 4 where no
               answer came
               A published project is read with no key; it writes nothing;
               no person door
  edit-text    put exact words in the place of others, in a file of a project or
               in a private draft: skep edit-text <path> --change <change> --old
               <words> --new <words>, in the project's folder from where you
               stand, or with --tree <project> from its root; or skep edit-text
               <draft> --old <words> --new <words>, the draft by its address. The
               old words stand exactly once in it, or nothing is written, and how
               often they stand is said. Give enough of the words around them;
               they may run over several lines. An empty --new takes the old
               words out. Words that are spelled as a flag of skep's are joined
               by a =, as --old=--json
               --edits <file> makes a list of such edits, or --edits - one from
               standard input: in their order, each on what those before it
               leave, and all of them in one write or none. A list is JSON,
               each sign of it in UTF-8, a line end within words as \\n and a
               double quote as \\\":
               [{\"old\": \"a red door\", \"new\": \"a green door\"},
                {\"old\": \" and a bell\", \"new\": \"\"}]
               What nobody changed keeps its place and its address, and each
               link on it leads there still, the words between two edits too
               A file of a project is edited in a change alone, one of yours that
               skep change new began; where the record of the folder names it,
               --change can be left out. The project stays as it is, for
               everybody, nothing of the edit is public, and the file in your
               folder is not touched. The file is the one of the state that the
               change is over, also where your folder shows another, and a
               second edit goes on from the first. Where a line was stopped half
               way the change is not whole: it says so, with the file, and the
               same line typed again finishes it, or else skep change mend.
               Where another run wrote in the
               same file meanwhile and the change does not count this edit yet,
               it says that and ends 3. Nothing is written in a change that holds
               something this build does not know
               It shows the lines that changed as diff does, and the line that
               puts a draft back, or takes an edit out of a change. Nothing is
               written into what is published, into another account's draft, into
               a private look, or where the draft changed between the read and
               the write
               What it reads: six requests to open and close a session, some five
               that tell whether the draft is a look's, and the draft, 131072
               bytes a request; and it writes once. In a change it reads the
               project's state and the change's document too, some twenty
               requests, and writes three times, at a file's first edit five. A
               board that is busy, which it says by a 503 of any name but
               index_failed, is asked again at every request, three times, after
               200, 500 and 1000 milliseconds. Where no answer comes to the
               write, the same request goes out once more, which is said: the
               board takes it once at most
               It ends 0 where the edit is in, or the new words are the old
               ones; 1 where the board refuses, as another account's draft or
               one that changed meanwhile; 2 where the line is wrong; 3 where it
               is refused by skep, where the edit is in and whoever reads the
               output goes away, and where it is in a file's draft and the
               change does not count it yet, and where something was written, or
               may have been, and no answer says that the edit is in: it says
               what is not known; 4 where no answer came and nothing was
               written. The same line can be
               typed again: where its edit is in, nothing is written, it says
               so and ends 3
               It publishes nothing and asks for no yes; no person door
  diff         show all that a change did, or that a draft changed: skep diff
               --change <change>, every file of that change against the state
               that it is over, and skep diff <path> --change <change> one of
               them, in the project's folder from where you stand, or with
               --tree <project> from its root. Where the record of the folder
               names the change, --change can be left out. It tells nothing of
               files that were edited in a folder by hand. It says where the
               change is not whole, and where the project has a later state by
               now, with the line that moves the change
               Or skep diff <draft>, by its address, against the version that it
               was made from, or with --since <address> against another version,
               a mark or a draft. A draft that was made from nothing has no such
               version: --since is then asked for, and nothing is picked
               First comes a line that names the two, the position and how
               many lines are new, gone and moved. Beneath it each part that
               changed stands under a line that opens with @@, with two lines
               around it: + is a line that is new, - one that is gone, > one
               that was moved here with its words the same, < says where lines
               went that were moved, and a line that opens with a space is
               unchanged. Behind the sign is the line's number, in the draft
               or, at -, in the other; then a tab and the words. Every line is
               shown. Where the two share no word none is, and it says how each
               is read. A sign that a terminal acts on is written by its
               number, as <U+001B>, with * before the line's number; --json
               has the words themselves
               It says too what the lines do not show: which were moved, and
               which were typed again word for word, on whose old words a link
               does not lead here
               What it reads: six requests to open and close a session, some
               ten for the two texts and what was published of them, and the
               words, 131072 bytes a request. A board that is busy, which it
               says by a 503 of any name but index_failed, is asked again at
               every request, three times, after 200, 500 and 1000
               milliseconds
               It ends 0 where all is shown, or nothing changed; 1 where the
               board refuses; 2 where the line is wrong; 3 where skep refuses,
               as where no version is known to compare with, and where whoever
               reads the output goes away; 4 where no answer came
               It writes nothing; no person door
  change       begin a change of a project, in private: skep change new
               --hidden -m <title>, in the project's folder or with --tree
               <project>; or, each below, show one that was handed in, to judge
               it: skep change show <seal>; make one whole that a stop left
               half: skep change mend; move one to the project's newest state:
               skep change update. In a folder of the change every command that
               takes --change <change> goes by the one that the folder's record
               names, where the flag is left out
               A change is one piece of work on the project's files, and the
               place that later edits of them go into. The title says what it is
               for, in one line. --hidden is required: nobody else is told of
               the change, not its title, nor whose it is. Without it a change
               is one that everybody sees from its start, and with --for it
               names the issue that it is for: neither is built yet, and each is
               refused, with the line that works. It is over the project's
               current state, also where your folder shows an older one. The
               folder is not touched, and is not in the change
               Before it writes it says the title, the project and the account
               whose name the change bears; the changes that you have open there
               already, of which the new one holds nothing; who can read it all
               the same: the accounts above and beneath yours, every agent of
               yours among them, whoever runs the board, and each account that
               you shared your whole account with. Where there is one of those it
               waits for the word begin, typed at a terminal, or for
               --yes=<digest>, the digest that it gives
               Its files are edited by edit-text, and shown by diff and
               read-lines, each given the address of the change; the answer has
               the line for a first edit. In the project's folder it gives the
               line of skep export too that writes the change into that folder,
               to be built and tested there. It stays private until you hand it
               in, by skep seal: no publication, no merge, no public link and no
               share by itself lets out its title or its new words. From its
               seal on everybody can read it, until it lands and also where it
               never does: so a change that closes a hole is public while the
               project still has the hole. This build lands no change yet
               It is refused in a private look, where the project follows a git
               branch, and where its import has not ended. What it prints is
               begun and the address of the change, by which later commands name
               it. The same line typed again begins another. What it reads: six
               requests to open and close a session, some twenty of the project,
               its state and your account, and three for each change that you
               have open there; and it writes four times, the first time in a
               project six. A board that is busy, which it says by a 503 of any
               name but index_failed, is asked again at every request, three
               times, after 200, 500 and 1000 milliseconds. Where no answer
               comes to a write, the same request goes out once more: the board
               takes it once at most
               By skep change show <seal> anybody, with an account or with none,
               is shown what a change does that was handed in: <seal> is the
               address that skep seal gave. It says the title, the summary, the
               maker, when it was sealed and over which state; all that keeps it
               from landing now, and whose turn it is; each yes and no that was
               given to it, with its reason, whether it counts and whether it
               was taken back since, by the maker, the person whose project it
               is, their agents and the judges whom the project names; of
               strangers' words only how many there are; what nobody has looked
               at: nothing was run over it, and no signature is checked; the
               digest of all read, for skep judge; its files, the largest
               change first; and then each line that it changes, a moved one as
               moved, as skep diff shows them; and the line of skep export that
               writes it into a folder, to build and test. What somebody else
               wrote stands behind a | on every line, a line of a file behind
               its sign and number. With no address it is the change that the
               folder is in. One of yours that is not handed in is shown to you
               alone. The address of a change, or an older one of its page, is
               refused with that of its newest seal. What it reads: some thirty
               requests, two or three for each file, and two for each account
               that judged it; a guest opens no session. It is asked again
               where the board is busy, as above. It writes nothing
               skep change mend, in the folder of the change or with --change
               <change>, shows what keeps a change of yours from being whole,
               and writes nothing: each file in which something was written that
               the change does not count, by an edit that was stopped or by a
               run still at work; what was written, as diff shows it; when; and
               the lines that settle it. A change that is not whole is neither
               written out, moved nor sealed. One of the two keeps the file as
               it stands: skep change mend --keep <path> --as-of <position>. The
               other is a skep restore, which puts the file's draft back as the
               change had it; skep change mend then gives the line that counts
               that. Each line settles one file, holds the position at which you
               were shown it, and writes nothing where the file has changed
               since: it is then shown again. Where the board no longer keeps
               the file as the change had it, it says so, and shows all that the
               change did there. In the place of the restore stands --anew
               <path> --as-of <position>, by which the file is made again as the
               project's state has it, with no edit of the change's; what was
               edited stays in a private draft, which is named. Where the board
               still keeps it, --anew is refused
               Where a move left something out it shows each place again, with
               what the file has there now. Make the edit again by edit-text or
               drop it: --keep settles each place of the file, says which edits
               it drops, and gives the line that takes that word back
               skep change update, in the folder of the change or with --change
               <change>, moves a change of yours to its project's newest state.
               Your edits are laid over the files as they are there, each word
               at the address that it has. Nothing goes into the project by it,
               and nothing becomes public
               An edit goes along where the lines that it changed, and the line
               on either side, still stand together in the newest state, at one
               place, wherever in the file that is. Else both sides met, and
               that edit alone is left out: the file has the project's lines
               there, and no mark. Why comes first, then each place, with the
               lines as they were, as the change has them and as the project
               has them, whose each side is and what the project did there. It
               ends 3. The change is then not whole: it is neither written out,
               moved nor sealed. skep change mend shows each place again, and
               settles it. The way back is the line that the move gives
               That line, a skep restore of the change's own document, takes the
               whole move back. It writes nothing where anything was edited in
               the change since, and works as long as the board keeps the older
               state. It says what follows, also where there was nothing to
               move: that an older seal stays as it was, that a folder shows the
               change over the older state until the next skep export there,
               that it did not look for lines that were moved to another file,
               and what comes next. It names what it cannot move, all of it, and
               writes nothing: a file of the change that the project no longer
               has, or has under another name; one that is no text, or too
               large; a change of which a seal has landed; a project that
               follows a git branch by now
               What it reads: six requests to open and close a session, some
               thirty of the project and the change, and some twelve for each
               file that the project has altered; it writes twice for each of
               those, and once last, by which the change is moved. A stop before
               that leaves it where it was, and the same line ends with one move
               Each of the four ends 0 where it did its work, or found it done,
               and change mend also where it shows a change that is not whole;
               1 where the board refuses; 2 where the line is wrong or, at
               change new, names no project; 3 where skep refuses, or a write
               stands or may stand and the act is not done: it says which; 4
               where no answer came and nothing was written. It ends 3 too
               where change new waits for a yes; where what change show is
               given is no seal, or holds something that this build does not
               know; where a file that change mend is to settle has changed
               since; and where change update left an edit out
               None of the four publishes anything; no person door
  seal         hand in a change: publish it, whole and for good, for somebody
               else to read and judge: skep seal -m <summary>, in the folder of
               the change, or with --change <change>. The summary says to
               everybody what the change does, in one line or several
               It says first all that would be public: the account, the title,
               the summary, the project and the state beneath, each file with
               how many lines come in, go out and move, as git counts them, the
               link by which everybody finds the change from its project, and the
               page for your links that is made where you have none; that nobody
               can take it back; what the check for secrets found, by its kind
               and its place and never by its words; and last what speaks
               against it now. That is, where there was a seal before, that this
               one ends it; a later state of the project; that this build lands
               no change; that no test was run over it; and in the project's
               folder each file whose words are others than the change has, with
               the line that brings the folder level. Files that are new in the
               folder are not looked for
               Then it waits for your yes to exactly that: the word seal, typed
               at a terminal, or --yes=<digest>, the digest that it gives. Where
               anything that would be public is another by then, or a newer seal
               stands, nothing goes out, and it is said anew
               --dry-run says it and asks nothing, and nothing is written
               What is handed in is a version of a public page of the change's
               own, whose address it prints: sealed and that address. Your drafts
               stay private and as they were. What is edited later is in no seal
               until you seal again; a newer seal takes the older one's place,
               and the older one stays public and can never land. Where nothing
               was edited and the summary is the same it prints stands and the
               address of the seal, and writes nothing
               The same line typed again after a stop, with the same yes, finds
               its seal where that went out, and else hands the change in: never
               twice
               It is refused where the change is not whole, which skep change
               mend settles, has nothing in it, is another account's, needs more
               than one publication, has a merge in it or holds something this
               build does not know, and where the project follows a git branch
               What it reads: six requests to open and close a session, some
               thirty of the project and the change, and some eight for each
               file; and in the folder each file that skep wrote there. It writes
               four times, the first time in a project six. A board that is
               busy, which it says by a 503 of any name but index_failed, is
               asked again at every request, three times, after 200, 500 and 1000
               milliseconds
               It ends 0 where the change is handed in, or its seal stands; with
               --dry-run, where a seal would take it; 1 where the board refuses;
               2 where the line is wrong; 3 where skep refuses, for a secret too,
               where it waits for a yes, where the statement is another by
               now, and where it was stopped behind a write, or got no answer
               to one, or the board has halted: it says whether the change is
               not handed in, or that this is not known; 4 where no answer
               came and nothing was written
               It is refused too while a no that counts holds: of the person
               whose project it is, on any seal of the change, or of a judge
               whom the project names, on the last one. It says whose no it is.
               Two ways lead out: that whoever said it corrects it, or asks for
               another seal in its place. Where such an account asks for the
               change again with something altered, it goes out also with
               nothing edited. What anybody else says stops nothing
               It publishes, for good, once you have said yes; no person door
  judge        say yes or no to a change that was handed in, or ask for it again
               with something altered: skep judge <seal> --accept, --decline or
               --ask, with -m <why> and --read=<digest>. The word, its reason
               and your account are public for good: a later word of yours can
               correct it, and takes nothing away
               --read=<digest> is what you looked at: the digest that skep
               change show <seal> gives with what it shows, and skep export of
               a sealed change with what it writes: it is the same one. Give it
               once for each look, where there were several. The seal is read
               once more here, whole, and where that gives another digest
               nothing is written. It is asked for at each of the three words
               It says first which change it is, by title, maker and time; all
               that keeps it out now, and who can mend that; the word as it
               will stand, under which account and on which board; whether it
               counts and, if not, why; what it stops and what it leaves; which
               earlier word of yours it corrects; and what nobody has looked at
               Then it waits for your yes to exactly that: the word accept,
               decline or ask, typed at a terminal, or --yes=<digest>, the
               digest that it gives with the statement. That is another digest
               than the one of --read. Where the change, what keeps it out or
               your own earlier word is another by then, nothing is written and
               it is said anew
               The word of the person whose project it is is typed by a person
               and needs a terminal: --yes stands for nothing there. Without
               a terminal it prints the line for them to type
               No yes lets a change in yet: this build lands nothing, and no
               judge counts before a first change of the file that names them
               has landed. A maker's yes on their own change never counts as a
               judge's. A no of the person whose project it is counts already: it
               keeps the change out, each later seal of it too, and stops its
               maker from handing it in again, until it is corrected. To have
               something altered say --ask, and not --decline
               The same line typed again finds the word where it stands, writes
               nothing and ends 0; after a stop it goes on, and the word stands
               once. The same line after another word of yours corrects that one
               It takes no issue yet, and no change of a project whose record
               of its judges lists files that wait for that person's own yes. It
               is refused too for a secret in the reason, and on a board that
               does not say that it keeps such words for good
               What it prints is judged and the address of the word, or stands
               and that address where it stood already
               What it reads: six requests to open and close a session, some
               forty of the change and the project, twice, and three for each
               file; it writes twice, the first time in a project six times. A
               board that is busy, which it says by a 503 of any name but
               index_failed, is asked again at every request, three times, after
               200, 500 and 1000 milliseconds
               It ends 0 where the word stands; 1 where the board refuses the
               first write; 2 where the line is wrong; 3 where skep refuses,
               where it waits for a yes or the statement is another by now, and
               where it was stopped behind a write, or got no answer to one, or
               the board has halted: it says whether the word stands, or that
               this is not known; 4 where no answer came and nothing was written
               It publishes, for good, once you have said yes; a person door
               under the account of the person whose project it is
  allow        let ONE exact value past the check for secrets, where it is
               no secret or is a dead one (a person door): skep allow
               <draft>, or a file's or a folder's path; you never type the
               value: each one found there is listed by its kind and its
               places, you pick one by its number, are told that every act
               may then give it out, from any file and in any project, and
               that what goes out so is public for good, and type allow;
               any other value is stopped as before; what is written is a
               public line
               signed by you that names the value by a fingerprint and
               never spells it, and every act that gives the value out
               names that line; it counts for you and every agent of
               yours, so an agent's account writes none; --undo stops the
               value again from then on, and what went out meanwhile stays
               public, by the address of any line for it, or by what
               holds the value: the line that counts for it is taken back
               and named; it asks no yes and needs no terminal but where
               it finds several

flags (a flag beats its env variable; a variable set empty is unset):
  --board <origin>      the board, a canonical origin (env SKEP_BOARD)
  --dir <path>          the key store (env SKEP_KEYSTORE; default ~/.skep)
  --key <path>          one key file, bypassing the store's lookup (env
                        SKEP_KEY): read at session, verify, bind,
                        fingerprint, merge, share, restore, deposit,
                        register, approve, deny, set-policy, import,
                        trees, list-tree, read-lines, edit-text, diff,
                        change, seal, judge, export, allow and accept --reprint, an
                        anchor file
                        refused where the key signs; at register it names
                        the device key, where the store holds several; at
                        approve --auto it names the registrar's labeled
                        device key;
                        refused where enroll, retire and hire sign, their
                        walks taking none yet; not consulted elsewhere
  --principal <n>       the principal (env SKEP_PRINCIPAL), read at
                        session, verify, enroll, recover, retire, rotate,
                        handoff, hire, merge, share, restore, import,
                        trees, list-tree, read-lines, edit-text, diff,
                        change, seal, judge, allow and export (at an
                        import's plan beside a board alone; at export,
                        list-tree, read-lines, edit-text, diff, change and seal in a
                        working folder, the one its record names where omitted) — where omitted, the store's one binding at the
                        board (a store that has hired holds its agents'
                        lines too, and then names its own); at bind, the
                        reply's where omitted; at claim, the new account's
                        id, 1 where omitted; at deposit, the one the board
                        seats at --account where omitted; at approve, deny
                        and set-policy, the one the board seats at its
                        claimant, the door's own account, where omitted;
                        not consulted elsewhere
  --label <text>        a byline (keygen, rotate, accept; at register, of
                        the device key it makes, refused where the store
                        already holds one; refused at import, where --name
                        names the tree, and refused at export, whose folder
                        is typed; refused at list-tree,
                        refused at read-lines, refused at edit-text,
                        refused at diff, refused at change, refused at
                        seal and refused at judge, which name nothing)
  --json                one JSON document on stdout (verify, health,
                        fingerprint, resolve, import, trees, list-tree,
                        read-lines, edit-text, diff, change, seal, judge, export; merge, share, restore and allow print one always, so the flag
                        changes nothing there)
  --version             this program's version and the commit it was
                        built from, the one that a record it writes names;
                        or that no commit holds what was built; one line on
                        stdout
  keygen:   [--payload]  [--anchors, and with it  [--paper]
            [--anchor-label <l>]... (two at most)
            [--anchor-out <dir>]... (one per anchor, two at most)]
  claim:    [--name <display name>]  [--anchor-out <dir>]... (two at
            most)  [--paper]; or --hosted <payload|-> without them
  session:  --close -
  fingerprint: [--select <fp-prefix|label>, or --key <path>; never both]
            [--payload]
  verify:   --payload <file|->  --anchor <path> (once per anchor)
  bind:     --account <address>  --payload <reply|->  --anchor <path>
  enroll:   --payload <file|->; or --reply <fp-prefix> without it
  recover:  [--anchor <path>]  [--lost <fp-prefix>]...  [--stolen]; or
            --anchor-lost  [--anchor <path>]  [--lost <fp-prefix>]
            [--anchor-out <dir>]... (two at most)  [--paper]
  retire:   --fingerprint <fp-prefix>
  rotate:   [--label <l>]  [--payload <file|->]
  handoff:  --account <address>  [--payload <file|->  [--anchor <path>]]
  accept:   --account <address>  [--label <l>], and the pair
            ([--anchor-out <dir>]... (two at most)  [--paper]) or its
            decline (--no-anchors); or --reprint  [--anchor <path>]...
  merge:    --doc <D>  --kind <address> (env SKEP_MERGE_KIND; the merge
            record kind's type address)  and one side: --alternative
            <D.k.m>, or --draft <S> [--base <D.k>], or --fork <F>
            (another account's fork of a published version of D,
            readable to you — a draft of D's owner's own account is
            refused here and goes as --draft; its base is read up
            from where the board records it standing: the version a
            landing into it last moved it to, else the one it was
            forked from)
            [--head <D.h>] (else the
            feed's last trunk version)  [--journal <J>] (a private
            document of yours, else the account's private journal: a
            merge record is kept only in a private document, so a
            published one is refused before any write and no
            publication publishes a record; what a merge makes public
            is its version and, at a published daughter, the claim
            riding its shot)  [--resolve <gap>=<choice>]... (a gap
            that nobody settled is told with every choice it has and how
            each reads; nothing is published while one is open: that ends
            3. A choice: keep:<side> (the whole of what that side has
            there)  both  order:<side>,<side>...  omit  as_it_reads
            (what a draft that carries the merge has there now)
            after:<address>  before:<address> (into a draft alone); a
            side is its index as the report numbers it; words of your own
            are put there with the tools, in the draft that --new makes)
            [--as-of <P>] (the position of the report the choices were
            read from, its as_of: a line that lands needs it, and takes
            no choice where the head or a side has changed since)
            [--no-dedup]  [--retype]
            [--retries <n>]  [--publish, or --into <draft> (the draft's
            whole text set to the merged text, what it held replaced and
            named: --undo <draft> puts it back while nothing else is
            written there, and restore after that; one that carries this
            merge already keeps what was written in it), or --new];
            with none it composes and prints; at --publish each window
            part of the merged text is answered by name, none for you
            (the refusal lists them and exits 3, publishing nothing):
            [--window <E.j>]... windows words a record names as
            published in <E.j>, [--leave-out <E.j or origin>]... leaves
            words out, [--keep-private <origin>]... keeps words behind a
            placeholder. A passage of a change of a project is
            published by no answer: --leave-out leaves it out (without it
            the merge ends 3, publishing nothing); or --undo <S>  --kind
            <address>  [--journal <J>] without them (the draft back as it
            stood before the merge landed, its base restored, the merge
            taken out — refused where the draft changed since); or
            --undo <S>  --withdrawal <P>  --kind <address>  [--journal
            <J>] (the merge the withdrawal at position P took out put back
            as it stood — refused where the draft changed since); or
            --withdraw <S>  --kind <address>  [--journal <J>] without
            them (the merge taken out, the words kept, the draft's next
            version an ordinary one)
  share:    --doc <D> --to <account>; or --whole-account --to <account>;
            or --doc <D> --privash; or --revoke <grant>; or --list; and
            [--yes] at a share, a privash or a revoke, required where
            stdin and stderr are not both a terminal
  restore:  <draft> (its address), or --draft <S>
            --at <n> (a commit position before the draft's current one, as
            the change feed and the acknowledgments number them)
            [--as-of <n>] (the later position, at which you read the draft)
  hint:     --board <origin>  [--also <origin>]... (a further origin of
            the same registry, tried after those before it: written as
            given, and never dialed)  [--fork <address>] (the address of
            the fork's succession record; never inferred)
  resolve:  --address <address> (one global tumbler, as the wire spells
            it; a bare prefix resolves the prefix alone)  --root-hint
            <line> (env SKEP_ROOT_HINT; required, and no default: the
            registry's root-hint line as `skep hint` prints it, its
            origins in the order they are tried, then realm:<64 hex>)
            [--dir <path>] (the mirror is kept under the key store, in
            registry/<the realm's 64 hex>/)
  deposit:  --board <origin> (the board the node account is on: the
            registry's)  --account <address> (the node account, in that
            board's own form)  --origin <origin>... (the origin your
            board answers at, then each further one, in the order a
            reader tries them: written as given, and none dialed)
            [--principal <n>]  [--key <path>] (else the store's key for
            that board and principal)
  hire:     --payload <file|->  [--replaces <address>], and the custody
            pair ([--anchor-out <dir>]... (two at most)  [--paper]) or its
            decline (--anchorless)
  register: --door <identifier> (one quoted string, as the door
            publishes it: realm:<64 lowercase hex> door:<address>, with
            fork:<address> between the two on a forked lineage)
            [--existing-board]  [--label <l>] (the device key's, where
            one is made)  [--key <path>] (the device key, named)
            [--paper]  [--anchor-label <l>]...  [--anchor-out <dir>]...
            (four of each at most, in the order org root a, org root b,
            node a, node b; with --existing-board two, node a and node b)
  review:   --board <origin> (the registry's board; nothing else is read)
  approve:  <request> (the request's link address, as review prints it)
            --board <origin>  [--principal <n>]  [--key <path>]; or
            --auto without a request (the unattended hand: the key the
            registrar's labeled device key, the key store a folder this
            run is handed, never one it assumes)
  deny:     <request>  --clause <n> (the ground's position in the policy
            standing, from 1)  --board <origin>  [--principal <n>]
            [--key <path>]
  set-policy: <file> (the policy, one canonical JSON object of at most
            16384 bytes)  --board <origin>  [--principal <n>]
            [--key <path>]
  import:   <folder> (or any folder of a repository, beside --git)
            --private | --published  [--dry-run] (or -n: the plan alone, no
            board required)  [--git <revision>] (a branch, a tag, an id or
            HEAD, whose commit comes in and not the folder as it
            stands)  [--name <words>] (the tree's label, else the
            folder's or the repository's own name)  [--exclude
            <pattern>]... (one line of an ignore file each, the last that
            matches deciding, and all of them read after every ignore
            file)  [--per-byte <path>]... (a file that is not text, taken
            a byte at a time and sent by no upload)  [--board <origin>]
            (else the one that the .skep-folder in the folder names)
            [--principal <n>]  [--key <path>]; with --published
            [--allow-dirty] (a folder in git as it stands, with what its
            commit does not hold)  [--ref <branch>] (beside --git, the
            branch that the project follows)
            [--yes=<digest>] (the yes to the plan with that digest)
            [--proof <folder>] (where the folder of the proof is made); or
            [<folder>]  --continue  [--git <revision>]  [--yes=<digest>]
            [--proof <folder>] (an option that it is given and that is not
            the first start's stops it);
            or [<folder>]  --abandon  [--git <revision>]  [--yes=<digest>];
            or --abandon --tree <address>  [--yes=<digest>] (any import of
            yours that stopped, by the address of its tree)
  trees:    <account> (its address; else your own)  [--board <origin>]
            (in a folder with a record the board that it names)
            [--principal <n>]  [--key <path>]
  export:   <tree> (its address, as trees lists it; in a working folder the
            folder's own; else env SKEP_TREE)  [<folder>] (in a working
            folder that one, else a new one here)  [--at <state>] (a state's
            address, or a position of the board, whose state then it was), or
            [--commit <id>] (the state that came from that git commit, by its
            id or the first digits of it), or [--change <change>] (its address,
            as change new gives it; in a folder of its project, over its own
            state; else the one that the folder is in)  [--board <origin>] (in a
            working folder the board its record names)  [--principal <n>]  [--key
            <path>]; or  --seal <seal> <folder> (a seal's address, as seal gave
            it, which is one version of the change's page; a new or an empty
            folder, always named)  [--board <origin>]  [--principal <n>]  [--key
            <path>]
  list-tree: <project> (its address, as trees lists it; in its folder the
            folder's own; else env SKEP_TREE)  [--at <state>] (a state's
            address, or a position of the board, whose state then it was)
            [--board <origin>] (in a project's folder the board its record
            names)  [--principal <n>]  [--key <path>]
  read-lines: <path> (from the project's root, or in its folder from where
            you stand), or an address  [--tree <project>] (in its folder the
            folder's own; else env SKEP_TREE)  [--at <state>] (as at
            list-tree)  [--lines <n> | <n>-<m>] (those lines alone, counted
            from 1)  [--change <change>] (as that change has it, not beside
            --at)  [--board <origin>]  [--principal <n>]  [--key <path>]
  edit-text: <path|draft> (a path as at read-lines, or a draft's address)
            [--change <change>] (at a path: its address, as change new gave
            it; else the one that the folder's record names)
            [--tree <project>] (at a path)  --old <words>
            --new <words> (empty takes the old ones out), or --edits <file|->
            (a list of such pairs)
            [--board <origin>] (in a project's folder the board its record
            names)  [--principal <n>]  [--key <path>]
  diff:     <path|draft> (as at edit-text; with a change it can be left out,
            for every file of it)  [--change <change>]  [--tree <project>]
            [--since <address>] (at a draft: a version, a mark or a draft;
            else the version that the draft was made from)
            [--board <origin>] (as at edit-text)  [--principal <n>]
            [--key <path>]
  change:   <new|show|mend|update>: new  --hidden  -m <title> (one line)
            [--tree <project>] (its address, as trees lists it; in its folder the folder's own; else env
            SKEP_TREE)  [--yes=<digest>] (the yes to what is said, where another
            account would read the change at once)  [--for <issue>] (not built
            yet); or show  [<seal>] (its address, as seal gave it; else the
            change that the folder's record names); or mend
            [--change <change>] (its address, as change new gave it; else the one that the folder's record names)  [--tree
            <project>]  [--keep <path> or --anew <path> (one file, or its
            document's address), and with either --as-of <position> (the one at
            which you were shown it)]; or update  [--change <change>]  [--tree
            <project>] (each as at mend)
            [--board <origin>] (in a project's folder the board its record
            names)  [--principal <n>]  [--key <path>]
  seal:     -m <summary> (one line or several)  [--dry-run | --yes=<digest>]
            [--change <change>]
            (its address, as change new gave it; else the one that the folder's
            record names)  [--tree <project>] (the change says its own)
            [--board <origin>] (in a project's folder the board its record
            names)  [--principal <n>]  [--key <path>]
  judge:    <seal> (its address, as seal gave it)  --accept | --decline | --ask
            -m <why> (one line or several)  --read=<digest> (as change show
            gave it with what you looked at; once for each look)...
            [--yes=<digest>] (the yes to the statement that this command
            gives, by that one's own digest; not for the person whose project
            it is)  [--board <origin>]  [--principal <n>]  [--key <path>]
  allow:    <draft> (its address), or <path> (a file or a folder here), or
            <path> --git <revision> (as that commit stores it, from the
            repository's root)  [--lines <n> | <n>-<m>] (the values that
            start there alone)  [--dead-since <yyyy-mm-dd>] (the secret was
            made useless, and since when); or --undo with the line's
            address, or with any of those that holds the value;
            [--board <origin>]  [--principal <n>]  [--key <path>]

git's words beside skep's, at an import and at an export:
  repository   the tree
  commit       a snapshot and its record
  tree object  a piece
  checkout     export
  pull         export and sync, the two acts it covers; sync does not
               stand yet
  revert       revert, of one landed change, which keeps every later one,
               and beside it undo, which takes back every later state too;
               neither stands yet
  HEAD         the current snapshot
  a branch     the one ref a tree follows
  a tag        a release

exit codes: 0 done, 1 the board refused, 2 usage, 3 halt and surface,
4 transport. At 1 and at 4 nothing was written, and at 4 the same line
can be typed again. At 3 somebody has to look: skep itself refused, a
person is needed, or something was written, or may have been, before the
act was done, and what stands is said. A board that has halted its writes
has refused nothing: a write to it ends 3, since it may stand once the
board is started again. 0 is also the end where there was nothing left to
do, and where only the closing of the session failed.
3 is also the end of an act that the check for secrets
stopped: it found one in what the act would publish, or could not judge
all of it, and nothing was published. stdout carries data; stderr carries
talk. A retirement's confirmation is typed at the terminal, and allow's
too, and no --yes stands for either. share takes a bare --yes, for a share, a
privash or a revoke off a terminal; import takes --yes=<digest>, for a
published import, its --continue and its --abandon, and for a private one
that another account would read at once, as change does, and never a bare one.
Any flag's value may be joined to it by a =, as --board=<origin>.
";
