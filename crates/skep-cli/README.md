# skep-cli — the `skep` command, and the dev binary `skep-dev`

The command over `skep-client` (`client.md` §1.2, §2), forty commands:
`keygen`, `claim`, `session`, `fingerprint`, `verify`, `health`, `bind`,
the ceremonies `enroll`, `recover`, `retire`, `rotate`, `handoff`,
`accept`, `merge` — the editor's act on a daughter over the library's
`merge` feature (the design's merge record, §6), the one command that
touches content: it composes the merge and prints the report as one JSON
document, saying that nothing was merged by that and giving the line that lands it, `--publish`
lands it as the next version with its record once you have said yes to what that makes
public (**What waits for a yes**, below), every
window part of the merged text answered by name first (`--window`,
`--leave-out`, `--keep-private` — it answers none for you, and refuses,
exit 3, naming every part where one is owed, publishing nothing), a passage
of a change published by no answer (exit 3 before
anything is asked, naming the `--leave-out` that lets the rest go out), the
draft side's words looked through first for secrets, on this machine: at a
match, or where something could not be judged, a damaged file among the keys
of the store among such things, it ends with exit 3 and publishes nothing,
each match a line on stderr by its place and its kind and never the secret,
with what can be done, one that its owner lets pass (`allow`) said in the
answer with their line, on stderr and in the report's `checked`, a `--draft` side's own words taken from the draft in
the same commit so it reads them as published, its base unchanged, so a later merge from it
composes against the base it was staged from (a draft changed since the
composition refused with nothing published), nothing published while a gap is
open, a place that neither the rules nor you settled, in this merge or in one
that a private side was made by or quotes: that ends with exit 3,
each open gap told on stderr with what every side has there, what each choice
would make of it and whole lines to type — `--into` sets a draft's whole
text to it in one write, what the draft held replaced and named, or goes on
from a draft that carries this merge as it stands, `--new` lands it in
a fresh draft staged from the head or finds this composition's landing
standing in a draft of yours and says so, `--resolve ⟨gap⟩=⟨choice⟩`
settles a gap by its number in one report, which a run that lands names by
its position, `--as-of ⟨P⟩`, no choice taken where the head or a side changed
since, `--undo
⟨S⟩` puts a draft back as it stood before the merge landed in it (with
`--withdrawal ⟨P⟩` a withdrawal taken back) and `--withdraw ⟨S⟩` takes the
merge out keeping the words — a merge that is public already, by a run whose answer was lost say, is
found and named, its record written where that is lacking, `outcome` `unchanged` in the
report and exit 0, as is one whose head already holds the merged list; one that another version
came before publishes nothing, and gives the line that composes on that one, and a landing of this merge begun in a
draft and never recorded is refused `landing_begun`, exit 3, nothing
written, its words naming this command's own way on, and a landing
stopped with its record unwritten giving the line that writes it — the record kept only
in a private document
— a published `--journal` said by the composition's talk and refused
before any write, exit 3 — a daughter that an earlier landing left beside the head is reported,
the talk naming the run that merges that daughter with the new head,
another account's fork of the document (`--fork`) is merged from where the board records
it standing — its recorded base, which a landing into it moves, else its source — every
side's base derived up the bases the board recorded
and never from an address — a side begun from the bare document before its
first version merged over the document's arrangement from before that
version, the report's `base` the document itself — and a side whose base
the board does not serve — a draft of another account, a line through a
member the board records no base for — is refused with the reason, as is a
`--fork` of the document owner's own account (`fork_of_owner`: the owner's
draft goes as `--draft`) — and `share`, over the
library's `share` module: a draft (`--doc`) or the caller's whole account
(`--whole-account`, every draft under it, those written later included)
shared with ONE account (`--to`); a draft PRIVASHED (`--privash`, Nelson's
term: opened to every account on the board and never a guest, until
revoked); a share revoked (`--revoke`, the reader keeping what it
fetched); a share made again after a revoke, naming the revocation it
follows; and `--list`, what you shared, what is shared with you and what
is privashed on the board. What you shared, and which of it stands, is the
board's own answer. Each share has its day, the draft's first line, the name of the reader's
first key, and, where it stands, the line that ends it. The list says that it is of shares alone:
accounts above and beneath yours, and whoever runs the board, read with none, and what an agent of
yours shared is in the agent's list. `--list <account>` gives that of another account, and opens no
session: it needs no key and no key store, and has no line that ends a share; an address at which no
account stands is refused as that, and never given as an empty list. One of the three lists that cannot be read is `null` and
named under `not_read` with the reason, the other two given whole, and the run
then ends by that reason's exit. What is privashed comes from the board in pages:
where one behind the first does not come, the prefixes before it are given, and
`not_whole` names the list, the address past which nothing is known (`past`) and
the reason (`why`); the run ends as above. The draft that holds the titles and the new words of
one's changes of a project is shared with nobody by itself (CHANGE-SETS-1418), nor is the
document of a change that is not handed in (CHANGE-SETS-1380): the command says why ahead of any statement and any question, prints
this same share for each file's own draft, whose reader finds the new words withheld, and
ends with exit 3, nothing written. The share gesture's statement is said on stderr
before the act, always in six paragraphs: in its first sentence what is opened, to whom, on
which board and until when; the past of the draft, every word that ever stood in it among it;
that skep has not looked through it for secrets; what the reader can do with it; what taking it
back does not undo, and that only a key that opens your account can; and who stands behind an
account. What applies to one share alone is a sentence in one of these: a wider share that stands,
each share that you took back and that this opens again, a reader who reads by the line of accounts,
what the draft quotes or links to that the reader may not read, and a value let past the check for
secrets whose key it opens. What it quotes is told by the draft's own changes, in one request; of a
draft with a long past it is said as if it did. A share waits for a
yes to it (**What waits for a yes**, below). A published document is refused, since everybody has
it, and another account's draft with the line for that account to run. A revoke says what it leaves and asks nothing:
it says of the one grant that it opens nothing from then on, and names everything by which its
reader still reads: each other share that opens any of it to them, or to an account above or beneath
theirs, with the line that ends it; the line of accounts; and that the document is published.
`still_open_by` has the address of each such share, and `tree` and `published` for the other two; it
is empty only where the reader reads no further. Where any of that cannot be read, the grant
is taken back all the same: it is said what is not known, and `still_open_by` is
`null`, never an empty list, with `still_read` for the parts that are known. The
grant, with the line that takes it back, the revocation or the lists come back as one JSON document on
stdout, and so does a grant that stands already, or a revocation that was made
before, with `outcome` `unchanged`, nothing written and exit 0. Where the answer to a
share, a privash or a revoke is lost, the same request is asked for once more, and then it
is said what was found: a reader reads only by a share that stands, one that was taken back
meanwhile ends 3, `refused`, and what is still not known ends 3, `unknown`, with the list as
its `next` and with how to be sure that a share opens nothing. Where the grant that stands
may be this run's or another's, `written_by_this_run` is `null`. A board that is claimed
while the command is at work ends it with nothing written and `claimed_meanwhile`; the same
line then signs. And `restore`, over the library's `history` module (B3-S7): a
draft put back as it stood at an earlier position (`skep restore <draft>
--at <n> --as-of <n>`), its state read as of
that position and set as the draft's whole arrangement in one write,
words a publication since made public coming back as the published words
they became, a merge the draft carries left standing and said beside the
withdrawal that takes it out; held by `--as-of`, the position its caller
read the draft at, to that state (SOURCE-CLIENT-1225): where the draft
has changed since, nothing is written, and the refusal gives the line
that shows the draft and the one that takes back what was written since
too; without `--as-of`, where anything was written in the draft since `--at`, nothing is
written either, exit 3, and the line is given filled in, beside the one that shows the
draft; the statement before the act on stderr, then one JSON
document on stdout, its `restore` the whole line that puts the restore
back, held to the restore's own position. Given the document of a change, it
takes a move of that change back (SOURCE-CLIENT-1601): where anything was edited
in the change since, also what the change does not count yet, nothing is written,
exit 3; else it says over which state the change is then, and whether it is whole
(`change`). And `hint`, over the library's
`resolve` module (REG-3.2): a registry's root hint printed as one line on
stdout — the line a reader is given to find this registry, a setting the
reader can change — its origins in the order given (`--board`, then each
`--also`, a further origin written as given and never dialed), then
`realm:` and the fingerprint of the key set the board's claimant enrolled
at its genesis, never the set the account holds now, read off the board
as a guest — no key, no session, no store — by the read a registry
mirror's realm check makes, so a mirror opened from the line passes that
check; `--fork` adds a forked lineage's fork point and is never inferred;
an unclaimed board, and a claim that names no genesis record, are halts
naming the board, exit 3, and no refusal prints anything on stdout. And
`resolve`, over the same module (REG-3.7, REG-3.80): the board a
cross-board address lives on. The address (`--address`) is one global
tumbler; its node field is the prefix the registry binds, resolved whole,
and the rest is read at that board. The registry is the one the root hint
names — `--root-hint`, or `SKEP_ROOT_HINT`, the line `hint` prints;
required, with no default — read as a guest into a mirror kept beside the
key store, `<store>/registry/<genesis>/`, the hint's genesis fingerprint
naming the directory so two registries keep two copies; every run reads
the registry to its head before it answers, a held copy checked against
the root and resumed, and nothing is answered from a copy alone (REG-3.10).
BOUND prints one line on stdout, the origin of the endpoint member to dial
and then the address in that board's local form, the prefix swapped for
`1` (REG-1.63; a bare prefix prints the origin alone), exit 0. Every other
named state — UNREGISTERED, RETIRED-WITH-HISTORY, BOUND-BUT-UNREACHABLE,
unreachable-by-policy, THE DIAL NOT MADE, THE HOP NOT MADE — is a halt
under the face's own name, exit 3, with nothing on stdout; `--json` puts
the face and its facts on stdout as one object at every state. A root that
did not answer is exit 4 and one that refused exit 1; a copy that does not
read, a root that does not answer for the copy held and a root of another
realm than the hint's are halts naming the mirror's directory, exit 3.
The command dials no org's board, so BOUND-BUT-DISCLAIMED and the
live-enforcement face, read at that dial, are not answered. And
`deposit`, over the library's `first_session` and `registry_record`
compositions (REG-1.9): a registered board's node account tells the
registry where its board is. `--account` names the node account, on the
board that account is on (`--board`: the registry's), and each `--origin`
an origin the board answers at, in the order a reader tries them — a
canonical origin, written as given and never dialed. The session is the
command's own, content-scoped, as the principal the board seats at the
account (`--principal`, where given, must be that one), under the
selected key: one of the node account's own set, the board owner's, never
the service that hosts the board, which holds no such key and signs
nothing (REG-4.120). The account's home page is read first, as a guest:
missing, this session mints it, born published; published, the run
resumes at the deposit; a draft, the run halts naming its act, an
out-of-band report, before any session opens (REG-1.52). The endpoint
then names, in `replaces`, the deposit current in that home — the latest
that stood, a nullified one included, and none on the account's first —
so a reader holds the new one current, and the one it replaces stays in
the home (REG-1.10). Stdout carries `endpoint <address>`, and under it
`replaces <address>` where it names one. No person door. And `hire`, the
library's `hire` walk (AUTH-5.58, the owner's side): an owner hires an
agent. The agent's key is made on the agent's own host, `skep keygen
--payload` there, and its one-entry record comes to this command as
`--payload`. The command first says what the agent will be able to do
under the owner's account, and what no act of the owner's takes back.
It then makes the agent's account, the next one beneath the space for the
owner's agents, and with it two custody sheets for the owner to keep,
exported to `--anchor-out` (one directory per sheet) and under `--paper`
printed too; the owner names each sheet at its box. The owner compares
the fingerprint the command shows with the one the agent's host shows and
types its first group. Only then is the agent's first key record
written — the owner's own record, holding the agent's key and the two
sheets' keys, signed by the owner's key, in the home page of the space
for the owner's agents — and the agent's home page made, from a session
one of the two sheets opens. Last, stdout carries the agent's `account`,
`principal` and `origin`, and under them `key <fingerprint>`: the
principal is the number the agent's program takes as its
`SKEP_PRINCIPAL`, beside the board and its own key store. An agent's
program takes those as settings and never runs `skep bind`, which refuses
at an agent's account. `--anchorless` hires with no custody sheets: what
that costs is stated after the account is made and ahead of the key
record, and taken by a typed answer; the agent's home page is then the
agent's own to make, the first act of its first session. `--replaces
<address>` names the agent's account this one replaces: a key that
account ever held is refused, and the sheets' boxes show its labels so
the new ones are named apart. A record carrying an anchor-flagged entry,
more or fewer than one device key, or a key with no label is refused
after the account is made and before the key record: the account stands
empty, and running the command again resumes at it and makes no second.
A run that ended after the key record and before the agent's home page
is not resumed: the command stops, writes nothing, prints no principal
and names the act left. The owner's key is the store's for the board and
principal, and a key file (`--key`, `SKEP_KEY`) is refused. After a second
hire the store holds a line for an agent's account beside the owner's
own, so the owner's later commands name `--principal`. A person door. And
`register`, the library's `registration` composition (REG-4.67): an
applicant asks a registry for its org's place in it. The command runs on
the applicant's own device, with no board and no account: it reads no
board, opens no connection and writes nothing to any board. It makes the
keys the registry's door asks for and prints the request that carries
them. `--door <identifier>` is required and names the one door the
request is for — one quoted string as the registry publishes it,
`realm:<64 lowercase hex> door:<address>`, with `fork:<address>` between
the two on a forked lineage — and it is checked for its form alone,
before anything is asked, made or written; whether a door answers to it
is that door's check. A request is a fresh registration's: two pairs of
anchor sheets, the org's own root pair and its node pair, four sheets,
each named at its box (the default names the pair and the sheet), written
to its `--anchor-out` directory, read back and verified before anything
is printed. `--existing-board` is for an org that already has its board:
the request then makes the node pair alone, two sheets, the org root's
pair being the one that board has. The sheets are filed across the pairs:
each place holds one sheet of each pair, never both sheets of one — the
command says so twice, and says when both sheets of a pair land in one
directory; with `--existing-board` the two new sheets go one to each
place the org root's own sheets already occupy. One device key serves
every board, so the store's own device key is named and no second is
made; `--key` names it where the store holds several, which is otherwise
a halt listing them. A fresh registration over a store that holds none
makes one, under `--label` or the box's answer, after the sheets are
verified. With `--existing-board` none is ever made: the key is taken as
the one the board's own key set holds, which the command says it has not
checked, and a store that holds none halts before anything is asked.
`--label` beside a key that is named is refused. `--anchor-label`,
`--anchor-out` and `--paper` are the backup moment's, four labels and
four directories at most in the order org root a, org root b, node a,
node b, and two, node a and node b, with `--existing-board`. Stdout
carries the request, one line of JSON signed once by the device key — to
pipe, copy or redirect whole, never edited; there is no `--out`. After
it, stderr shows each key's name beside its fingerprint, for the
comparison with whoever approves the request, the fingerprints the
request's thread is found by, and that the request serves its one door
and its sheets belong to that one application: where it ends without an
account they are destroyed and fresh ones made for any other door — with
`--existing-board` the two node sheets alone, never the org root's own.
A run that stops short says what it leaves behind. A person door. And the
registrar's four, over the library's `console` walk and `policy`
composition (REG-4.107, REG-4.131): a registry's door answered by its
registrar, on the registry's own board (`--board`), whose claimant is the
door's account. Each names a request by its LINK ADDRESS, the address of
the link the intake home wrote it under, as `review` prints it. `review`
is the queue read (REG-4.78): the requests a home the door's policy admits
wrote at this door, each judged by the approval's check, read as a guest —
no key, no session, no store — from the board's records alone, writing
nothing. Stdout carries three blocks, each headed by its name and its
count: `WAITING`, the requests no answer stands for; `APPROVED AND NOT
COLLECTED`, the approved requests whose node account has no home page
yet; and `CLOSED`, the refused, the denied and the approved and collected.
Each request is one line — its link address, its kind (`fresh` or
`board-carries-on`), its time in UTC as the board testifies it, where it
stands (`passes`, `fails:` with the fault, or its answer) and `no name
given` — and under it each of its keys, its label beside its fingerprint
in groups, for the comparison with the applicant out of band. Stderr says
the door's identifier, the policy version standing, and each record of a
request's type that is no request. It takes no flag of its own, and is no
person door. `approve <request>` is an officer's approval, at a door whose
policy is `open` admission alone: at `n-vouches` and `invitation-only` it
refuses before any write, naming the mode. The approval's check is run
again on the request. Where it passes, the officer is shown the request's
keys and types the first 8 hex of its device key's fingerprint, and the
approval is written whole and in order — the org's node account, made
from principal 0's signed session, its number written to the key store
first; its first key record, the request's own node record word for
word, from the registrar's own session, and with it the approval link
from that record to the request; the binding of the next prefix to the
account, read back until a guest's resolution finds it; and the approved
answer on the request's thread — each act said on stderr. Where it fails,
the request is answered refused, with its fault (`not-this-door`,
`freshness-spent`, `enrolment-not-honored`), and nothing else is written;
that is exit 0 too. Stdout carries `approved <request>`, then `prefix`,
`account`, `principal` and `answer` lines, or `refused <request>`, then
`fault` and `answer`. A run that stopped part way is resumed by running
it again: every act is found by reading before it is made, and none is
made twice. Two consoles of one registrar — an officer's and the
unattended hand — may take one request at once: the registration is the
first key record by journal order that names the request's node keys, so
the run that finds another's ahead of its own, or finds the thread
answered, sends no answer, retires a prefix it bound, says which on
stderr and prints `yielded <request>` (REG-4.86). A person door. `approve --auto` is the unattended hand (REG-4.108): it
takes no request and answers the whole queue, approving what passes the
check and refusing what fails it, and denies nothing. It runs in the
foreground until SIGINT or SIGTERM, reading the queue every 10 seconds; it
needs no terminal, so it runs in a container, its key the registrar's
labeled device key (`--key`, `SKEP_KEY`, or the store's own lookup) and
its key store the folder it is handed (`--dir`, `SKEP_KEYSTORE`). It
refuses to start unless the policy standing is `open` admission approved
by `auto`, and stops, saying why, when a later version withdraws that. It
catches both signals itself, and each only sets a flag read between two
requests: an approval under way runs to its end, and the process then
exits 0, saying it stopped, or 3 where the board was lost within its last act.
A kill inside an act is safe, since every act
resumes by reading. Stdout carries one line an act — `approved <request>
<prefix> <account> <principal> <answer>`, `refused <request> <fault>
<answer>` or `yielded <request>`; a board that does not answer is said
and read again at the next pass. `deny <request> --clause <n>` is an officer's denial (REG-4.99),
at every admission mode and never the unattended hand's: `<n>` is the
position, counted from 1, of a ground in the policy version standing, and
the answer cites that version's address and that position and nothing
else. The officer is shown the clause's words and types the first 8 hex of
the request's device-key fingerprint. A clause past the version's
grounds, an address that names no request on this door's queue, a request
already answered and one whose approval is begun are each refused before
any write, the last two read again after the confirmation. Stdout carries `denied <request>`, then `policy`, `clause` and
`answer` lines. A person door. `set-policy <file>` publishes the door's
policy (REG-4.131): the policy is well-known document 5 of the door's
account, and each version of it one publication. `<file>` is the policy
as every reader parses it, one JSON object in its canonical form of at
most 16 KiB (16,384 bytes); it is read and judged first, ahead of the door
and of any socket, so a file that would stand as no policy — too long, or
one the parser refuses, a trailing newline among its causes — is refused
naming its cause, and nothing is written. The check for secrets looks
through it in the same place, the keys of the store among what it looks for,
and once more under the session, whose token it could not know before: a
match at either ends the command with exit 3 and nothing written, told by
its line and its kind, and at the first the officer is asked nothing. A match
has the session opened before that, to read the lines by which the owner may
let the value pass (`allow`); what one lets pass is said before the word is
typed, with the line, and again in the answer, and the file's own texts are
then not repeated. Where a file is stopped and its very words stand published
already, that is said, with where. The officer is told what the version says and that a published version is
permanent and public, and types `publish`; the document is created where the door has none, and the
file is published as its next version, its text the file's bytes. Where
the version standing already holds exactly those bytes nothing is
published and nothing is asked, so a run cut after its publication is
answered by the next. Stdout carries `policy <version address>`. A person
door. A door with no policy — document 5 absent, created and holding no
version, or its standing version one the parser refuses — is shut:
`review` says so and lists nothing, and `approve`, `approve --auto` and
`deny` refuse before any write. At `approve`, `deny` and `set-policy` the
principal is the one the board seats at its claimant where `--principal`
is omitted; each approval leaves the new node account's line in the
registrar's key store, so that store's other commands at this board name
`--principal`.

And five over the library's `tree` module. `import` brings a project's files
in as a tree, private or published (SOURCE-CLIENT-1126). `skep import <folder>
--private` reads a folder, and with `--git <revision>` the commit that revision names, as
git stores it, in the repository the folder stands in, less what a
`.skepignore` of the commit's leaves out. It makes a look, for reading and not
for work, and publishes nothing. Its plan says who can read one: its owner and
their agents, the accounts above and beneath theirs, whoever they grant it,
anything that runs on the board's own machine where the board trusts that, and
whoever runs the board. Before a write it checks what can be known, and says
that plan: which board and account, what is left out and why, what a person
would not guess, what goes by the upload, what stays on the board for good, and
what a stop would leave. It asks nothing, but where an account neither above nor
beneath the one it writes to holds a grant of the whole account, and would read
each word as it comes in: the plan names that account, and nothing is written
before a person types `import`, or, off a terminal, the line has the plan's digest
as a published import's has. Then it sends the files that are not
text, writes the tree, reads all of it back against the files, and gives the
tree a state only where they agree. A file that changes between the plan and
the first write has the plan made and shown again, once. At a folder it ends by
writing `.skep-folder/` there, which says which look was made of it, on which board
and by whom, and names no file: the folder stays the person's own to work in,
and `export` refuses it. In the folder of a published project it is refused, and
the project named. `--name` gives the tree a label of its own. Run again
where nothing has changed it writes nothing on the board, and where a file or
an option has it makes another look beside the first, which stays.

**No import takes a folder that a person's keys stand in** (SOURCE-CLIENT-1788),
private or published, planned or gone on with. That is the folder that the key
store of the line stands in, at its top or deeper, and the one of the `.skep` in
the home folder too, where the line names another store; that store itself, and
what lies in it; and any folder with a `.skep` at its top that holds a key or does
not open, whosever it is. It is refused before the board is asked for anything,
with 3, and says that a folder beneath can be imported, where one can, and what
whoever has that very folder for their project can do. Nothing under a folder
called `.skep` or `.skep-folder` comes in, at any depth, from a folder or a commit,
whatever a pattern says: a `.skep` is told in the plan as left out, and the record
says that something was. A commit of a repository whose root is the home folder
comes in all the same, with nothing of its `.skep`; one that holds a file of the
person's own key store under another name is refused, with the line that leaves
that folder out. Of a folder the Mac's own `.DS_Store` stays out as well, at any
depth, and is told, but for one that HEAD's commit holds.

A start that meets an import of the same source that stopped, or one that is
still at work, writes nothing and hands on no next command: it names the tree,
its newest write, what in the folder is not as it was, and the two ways on.
`--continue` reads what landed and writes what is missing. It goes by the
options that the look's record states, which the line need not give, and one
that is given and differs stops it. At a folder it asks for the same path and
for the files that it still needs as they were; a file that was changed after
its words came in, or that is new, is named and stops nothing. `--abandon`
takes the tree off the account's list, by the folder it was made of or by
`--tree <address>`. What had landed stays on the board, private, and it says
how much, before and after. An interrupt, from the keyboard or by `SIGTERM` or
`SIGHUP`, ends an import that has begun to send or to write with no other
write, and with its answer; a second one ends it at once. A line with neither
kind brings files into a change of a tree that stands, each by its name (*In a change of a
project*, below); a look refuses it by its name. With a folder alone, in the folder of a
project, it says which project that is and which files differ, writes nothing on the board,
and brings nothing in, since this build takes in no whole folder so.

`skep import <folder> --published --git <revision>` publishes a git commit as a
project that anyone reads, for good: the whole repository that `<folder>`
stands in, as that commit has it, less what its `.skepignore` files and
`--exclude` leave out. The project follows the branch
that the revision goes through, or the one that `--ref` names, which has to
hold the commit on its line of first parents; named by an id, a tag, an
expression or a HEAD on no branch it follows none.

`skep import <folder> --published` publishes the folder as it stands, in git or
not: the files that a private import of it takes. One in no git repository goes
out whatever the account has published before, commits among them, and with no git
installed; one whose repository git cannot read is refused before anything is
written. Where git has the folder and
something stands there that HEAD's commit does not hold, an edit, a new file, or
one whose filter leaves it unknown, it is refused before the yes, each file named,
with the two ways on: the line with `--git HEAD`, and the one with
`--allow-dirty`, which takes the folder as it stands. That flag is no yes and lets
no secret by. Nothing is published as the space that an account keeps for its
agents, that space itself: the line is refused before anything is sent, and the one
that publishes as the account's owner is given (TREE-RECORD-1974). An agent's own
account publishes as any other. The record says that the source is a folder. It names a commit, and
the branch that HEAD is on, where the folder is all of that commit less what the
rule leaves out, and else neither; the folder's path and its name stand in no
public word of the import's own, and the name and a fingerprint of the path in the
private draft alone.

**The yes.** The plan says all that goes out for good, each file by its path
and its size, and next to the yes what the choice turns on. At a terminal a
person then types `publish`. A program gives the plan's digest on the line,
`--yes=<digest>`: with none, off a terminal, nothing is sent or written, the
answer is the plan with its digest, and it ends 3, `refused`. The digest stands
for all that the yes is given to, the files' bytes, the record's words, the
board, the account and the projects that the plan names. The plan is made
afresh behind the yes, and where any of it has moved the act is stated again: a
person is asked again, and an old digest ends 3, `restated`. A bare `--yes` is
a wrong line, and no line that comes next holds a digest. Where something that
the digest stands for could not be asked, or a secret stops the import, none is
given.

**The act.** The files that are not text go by the upload. The words are
gathered in one private draft, a commit's part by part and a folder's all of them
before one is public, and all that would go out is judged for secrets once more. A
file of the folder that changes or goes before its own words are gathered stops
the import, which names it, with nothing public. Then the project's page is made and listed, the record goes out part
by part, its statement and the files' names first, and each file gets a page
that shows its own words of it. Before the project has its state all of it is
read back as a stranger reads it and written out into a folder of its own, and
both are held to the commit, byte for byte; at one difference no state is made,
and it ends `mismatched`. That folder stands among the system's temporary
files, or where `--proof <folder>` says; it is tried before anything is sent,
so that two names which its disk takes for one are met there, and it is taken
away at the end; one that a killed run left is taken away by the next import with
the same place for it. The folder of a commit's repository is left as it was.

**What this machine keeps of it.** A published import keeps in `states/` of the key
store which state it made: its address, the SHA-256 of its record's statement, and each
file's version, mode and SHA-256. By that an older state that the board shows later, as
after it was put back from a copy, can be told. No command asks it yet. Keep it: with it
gone, nothing on this machine tells the two apart. Where it could not be kept, the answer
says so and names the file, and the project stands all the same.

**The folder afterwards.** A folder that was published gets `.skep-folder/`, which names
the project, the board and the account, and no other file of it is written. From
then on its files are skep's to write, by `skep export` alone, which loses no edit
made there; or, where the project follows a branch, git's, and an export there is
refused. It is the person's alone again once `.skep-folder` is taken out. Every
later `import` there names the project and makes neither a second one nor a look.
Where a run was killed before it wrote that record, or it is gone, the same line
writes it again, with nothing written on the board, unless so many files differ that
it is most likely another folder. Once changes have landed in the project the same line
finds it still, and writes the record as the import left it. A file that landed since and
that nobody edited here is told as behind the project, with the `skep export` that brings
the newer one, and the line ends 0; under `--json` it stands in `behind_files`, as `path`
and `is` (`newer`, `new` or `taken_out`), a member that is there where the folder is behind.
A file that is neither as skep knew it nor as the project has it now is named, and refuses
the line as any edit does. With no kind and no board named, such a line says
that no board was asked, and nothing of what stands on one. A line that is given for
a folder with no such record, or for a copy without one, names the board and the
person of the run that gave it (SOURCE-CLIENT-1787): it can be typed long after, in
another shell.

**A stop** says what is public by then, up to which file, and what stays in the
private draft. Before a word is public the same line begins anew, and an empty
page that was listed is given up by `--abandon --tree <address>`. From then on
the same line writes nothing, names both ways on, and says how to find out whether
the first run is still at work. `--continue` publishes
what is still to go, under the options that the record states, and no word twice:
a commit's from any clone that holds the commit, a folder's at its own path, and
with each file as it was whose words are not public yet; `--abandon` takes the project off
its owner's list, and what was public stays so. Each waits for a yes of its
own.

The board and the person come from the line; else from the `.skep-folder/` of the very
folder that the line names; else from the variables. A variable that names
another board than that record is told and not gone by. A record whose board
neither the line nor a variable names, and with which the key store has no
binding, has nothing sent there until the line gives `--board`.

`--dry-run` (or `-n`) prints the plan with either kind and ends as the act would
(TREE-RECORD-1708), but for what it could not ask and what only a write could
tell. Nothing is then written, on the board or in the folder. No board is
needed. One that is named is asked, by reads alone, and what it did not tell is
said with the reason: with the board out of reach the plan is shown and the
command ends 4, `stopped`, and where another read got no answer 3, `unknown`.

No form of the import starts a program that a repository's settings or
attributes name, a filter or a file monitor among them. Of a file with a filter
it says that nobody knows without one whether it was edited, and brings in what
stands. In a git repository what git tracks comes in, and what it neither tracks
nor ignores, by its `.gitignore` files, its `info/exclude` and the person's own
git settings, with every `.skepignore` from its root down read over both; and a
git that fails, or that
says a word beside its list, stops the command: a folder of a repository is
never read as one that has none, since the files git keeps out would then come
in. In a folder of no repository, and in one that a repository ignores and
tracks nothing in, its `.gitignore` and `.skepignore` files are gone by.
`--exclude` leaves out what one line of an ignore file would, and `--per-byte`
names a file that is not text to be taken a byte at a time, which goes by no
upload.

What would come in is looked through for secrets as it is read, on this
machine and with a board or without one: each file, one that is not text by
its bytes as they stand, and each name, the paths, a symlink's target, the
tree's name, the branch's and the patterns among them. Each match is a line of
its own on stderr and in the plan, by its path, its line and, for `--git`, the
commit, with its kind and never the secret; a name that holds one is told by
what it is. A private import tells them and goes on, and tells them again in
its answer however it ended. A published dry run ends as the act would: at a
match, or where something could not be judged, `refused` and exit 3, its whole
plan printed all the same. The refusal stands on stderr behind the plan: what was
found and where, that nothing went out, and each way on as a line to type, the one
that leaves the files out among them; stdout names the kind and the place too. What the owner lets pass (`allow`) stops nothing and
is told all the same, by its path, its line and their line, in the plan and in
the answer. Where nothing was found the plan says which kinds
were looked for, and never that there is none.

Stdout opens with the word the import ended by: `landed` or `unchanged`, each
with the state's address, and `done`, exit 0; `refused`, `stopped`,
`mismatched` and `unknown`, exit 3, but for a refusal of the board's own,
exit 1, and a board out of reach before anything was written, exit 4. A plan
prints beneath it a row a file, a row a path left out with the reason, and
what the choice turns on, and last the plan's digest, where it has one. Stderr
says the rest: at a good ending, last, the
line that makes the import again with the build and git's version beside it,
and of a project, ahead of that, its address, who can read it and the line by which
another writes its files out; at any other ending the line that comes next, where
one does. Each line can be
typed from any folder, whatever the folder of the project is called: a path
that is not text is spelled as bash and zsh read it. One that a secret was
struck out of is said not to be whole. `--json` prints all of it as one
document: `sentence` is what the answer opens with, `said` the answer's lines,
and `said_before` each line that the screen had before it.

`export` writes a tree out into a folder (SOURCE-CLIENT-1127). `skep export
<tree> [<folder>]` writes every file of the tree's current state, or of the one
that `--at` or `--commit` names, byte for byte as the board stores it, into a new
or an empty folder, and leaves `.skep-folder/` there, which says what the folder is a
copy of. With no folder named it makes one here, called what the tree is. The
folder is output, for a build or a test to run on. Typed in it, or in any folder
beneath, `skep export` alone brings it up to date: the folder's record names the
tree, the board and the principal, and a variable that names another is told and
not gone by. Only what differs is written; a file that the state does not have is
removed; one that was deleted there is written again.

No file that somebody else wrote is deleted. One in the way of the tree's own is
moved whole under `.skep-folder/aside/`, with the version it was made from beside it;
one that was edited and is in nobody's way is left. Both are said first. A text that the
project has no place for comes in as a new file, by the line that is given; what this build
cannot bring in is said to be so, and no line is given for it (TREE-RECORD-1811). With
`--json` such a copy has an empty list of `acts`, and `lacks` says why;
and a copy set aside is said by every later run too, however it ends, until
somebody has taken it away. Nothing outside the folder is written, moved or
removed: a symlink that stands in the way is itself set aside, and what it leads
to is not touched. A file stands under the name that the tree gives it, on a
disk that takes two spellings for one name too.
Whatever keeps the state from being written whole is found before anything of
the folder is touched, and all of it is said at once: files of somebody's in a
folder with no record, another tree's or another board's folder, two names that
the filesystem takes for one, a name, a mode or a symlink it does not keep, a
filesystem that cannot exchange two files, a file that is locked, a folder that
takes no write, a file or a folder that is mounted by itself, or that is another
user's in a folder with the sticky bit, where the state has to move it, something
at a name of skep's own under `.skep-folder/` that skep did not make, and each file that
the board does not give whole. So is a board that was put back to an older copy
and lacks what the folder's record names: the folder may then hold the only copy
of what was written since, so it is left as it is. A run that was killed at any
moment, and however many after it, is finished by the same line, and what
somebody moved away meanwhile and put back since is looked for by it.

`skep export --change <change>`, typed in a folder of the project, writes a change of
the caller's own into it, so that it can be built and tested there. The files come to
the state that the change is made over, whatever state the folder showed and however
far the project has come, and those that the change edits to the change's text. Only
what differs is written. From then on the folder is in that change: `.skep-folder/`
names it, and `skep export` alone writes there what the change did since. The answer
names the change by its title and its address, the state beneath it, and a later state
of the project where there is one, with the files of the change that are another there
and the line that moves the change (CODE-ORGANIZATION-1141). Nothing is written of a change that is not whole
(TREE-RECORD-1885), as where an edit of it was stopped, or is at work while the export
reads: the file is named, and that edit's own line finishes it, or `change mend`. Nor is
one that a move left something out of (`change update`), which `change mend` settles, nor one that holds
something which this build does not know. An edit made in the folder by hand is kept as
at any other export. A folder is in one change: another one, another state, or the
project without the change goes into a new folder, which is written out first.

`skep export --seal <seal> <folder>` writes a change that was handed in, for whoever
judges it to look at, to build and to test, with nothing of its maker's folder
(CHANGE-SETS-1110). The seal is named by its version's address, as `skep seal` gave it;
the address of the change's page is refused with the newest seal's (SOURCE-CLIENT-1722).
Anybody may type it, with no account too. The folder gets the state that the change was
made over, whatever the project has come to, and over it what was handed in, whatever
its maker did since. It has to be a new or an empty one, and to stand in no folder that
has a record of skep's. Ahead of the first file it is said on stderr, with `--json` too:

- whose change it is, by its maker, its title and its seal;
- where it is not your own, that the code is another's, and is to be built and run only
  where it can read no key (CHANGE-SETS-1253, CHANGE-SETS-1456). This build starts no
  such run;
- the state beneath, and a later one of the project where there is one;
- the digest of what was read of the seal (CHANGE-SETS-1479), which is over the seal and
  over each file that the change changes, as it was and as it is now, and is the one that
  `change show` gives and that `judge` takes by `--read`;
- that every other file is there on the board's word alone, and that nothing was held to
  a signature.

The digest, and where another's code may be run, are said once more at the end, behind
the row for each path.

The folder's record names the seal (CHANGE-SETS-1127). `edit-text`, `diff`, `change`,
`seal` and a plain `export` typed there say what the folder holds and write nothing, but
where the line itself names a change of the project. A folder that a stop left half
written is known for one, and the same line goes on with it; where a file was altered or
put there meanwhile a new folder is asked for. Once it is whole no line writes there.
With `--json` the document has `seal`, what was read of it, and `foretold`, what was said
ahead.

A file of the person's own that skep had entered for an open change, which had brought it
in from the folder, stays where it is once the state has nothing at its path, and is named
(TREE-RECORD-1587); with `--json` such files are `stays`, a member that stands only where
there is one. A folder whose list of files another build of skep wrote, with something in it
that this one does not know, is refused, and the list stays as it is (TREE-RECORD-1894): the
way on is that build, or a new folder.

A board that is busy is asked again; how often and for how long the command's
help says. A file that goes on changing on the board, and a stored file that does
not come in the time that its fetch is given, end the run as `stopped`, the file
named, and the same line may bring them.

Stdout opens with `done` or `unchanged` and the state's address, behind it that of the
change where the folder is in one, or of the seal, exit 0, and a
row for each path set aside, left, removed or written, spelled from where the
line was typed; or with `refused`, exit 3, and `stopped`, exit 3, but for the
board's own refusal, exit 1, and a board out of reach before the folder was
touched, one whose fetch ran out of time among them, exit 4. `--json` prints one document at every ending, its paths from
the folder's root. A published tree is read with no key: so is one whose folder
an account wrote, where that account's key is not here, and that is said.

`to-git` puts the landings of a project into a git repository, each as one commit
(TREE-RECORD-2044 to TREE-RECORD-2080). `skep to-git <tree> --branch <name>` is typed in
a folder of the repository that the project was brought in from, by `skep import --git`,
or of a clone of it. Each landing that the branch lacks goes in, the oldest first; with
the address of one landing in the project's place, each up to that one. `--dry-run` says
which commits would come, by the ids that they will have, and writes nothing.

- **What a commit holds**: every file of the landed state, byte for byte and with its mode,
  and beside them what the import left out, a submodule or a file past the cap say, as the
  commit that the project came from has it. Git lists each commit before the branch moves,
  and the list has to be just that. Each file that the landing changed is held to the
  SHA-256 in its record, and no other path may differ.
- **Who stands in it**: you, by `user.name` and `user.email` in git's files of settings,
  and never by the environment. An agent of yours that made the change stands in a
  `Co-Authored-By` line, by its first key's label and its address; `skep.coAuthorEmail`
  gives one e-mail address for all such lines. Somebody else who made the change is its
  author, and you committed it: their address comes from the setting
  `skep.<chain>.<account>.authorEmail`, where `<chain>` names the board, and where that is
  lacking the line stops and gives the `git config` that sets it. No address comes from the
  board, and each that stands in a title, a summary or a label is taken out.
- **What it says**: the change's title and summary; a `Skep-Accepted-By` line for each
  accept that the change needed, or that one was not found, whom the project names as a
  judge being told by signatures (CHANGE-SETS-1435); and last `Skep-State`, with the
  board's first chain value, the state's address and the SHA-256 of its record's statement.
  Both dates are the landing's. So two clones make one and the same commit.
- **Typed again** it finds the commits by their last lines, writes nothing and says
  `unchanged`. The branch moves last, once, under git's own lock, so a run that was stopped
  left it where it stood, and the same line does the rest.
- **The branch** has to be checked out nowhere: the folder that the line is typed in is not
  touched, and `git merge --ff-only <name>` brings your own branch on. It has to stand at
  the commit that the project came from or at one that this command made.
- **It is refused**, with the repository as it was, where somebody committed to the branch
  by hand, where it is checked out, held by a rebase or locked, where a landing has its
  commit on another branch, where a later state was brought in from git, in a repository that
  lacks the project's commit, where it could not be determined whom the project names as its
  judges, and where a name or an address is not set. Each refusal says what gets past it,
  where something does.
- **A state that no commit can be made of**, since it is broken, lost a file or is not what
  its record says, is passed over only beneath a later landing, whose commit names it.
- It pushes nothing and merges nothing, moves no other branch, signs no commit, and runs no
  hook, neither a file's nor one that `hook.<name>.command` names, and no filter.

It writes nothing on the board and needs no key. With `--json` it is one document: `commits`,
each with its `commit`, `landing`, `title`, `signature` and `author`; `before` and `after`,
where the branch stood and stands; `notes`, what may want an act of yours; `you`, with the
files that name you; `next`, the line that brings your own branch on; and `outcome`, `done`,
`unchanged`, `refused` or `stopped`, with `is` and `ways` beside a refusal.

`trees` lists the trees of the caller's account, or of the one that is typed
behind it (SOURCE-CLIENT-1129): the position it was read at, and a row a tree,
its address, whether it is published, how far it came, the day it was made and
its label. A private tree is listed to whoever may read it. One whose import
stopped is listed with where it stopped, and one of the caller's own with the
line that goes on with it, with where that is typed, and the line that gives it
up; the latter alone where the tree has no label yet. Typed in a folder that has
a `.skep-folder/`, or beneath one, it takes the board and the person from there where
the line names none. A board that stays busy ends it with exit 3, and one that
gives no answer with exit 4.

`list-tree` gives every path of a project (SOURCE-CLIENT-1159), and `read-lines`
the lines of one file with their numbers (SOURCE-CLIENT-1155); neither writes
anything, on the board or here. `skep list-tree <tree>` reads the state that
stands now, or the one that `--at` names, by its address or by a position of the
board. Stdout opens with a line that names the project, the state and the
position it was read at, and has a row a path beneath it: `file`, `runs` or
`symlink`, and the path. `skep read-lines <path> --tree <tree>` opens so too,
with the file and its version, and gives a row a line: the number, a tab, and the
words. `--lines 12` or `12-14` gives those alone. A line ends at a line feed and
at nothing else, so the lines put together are the file, byte for byte. In the
path's place the address of a version, or of a draft, needs no project. With
`--change <change>` a path is read as that change has it, below.

`search-text` gives each line of a project that holds some words (SOURCE-CLIENT-1158):
`skep search-text <words> --tree <tree>`, with `--at` for an earlier state and `--change` for
the project as a change has it. The words are sought as they are typed, within one line, and
are no pattern. Stdout opens with a line that names the project, the state and the position it
was read at, and says how many lines hold the words, in how many files, how many files were
searched and how many were not; beneath it stands a row a line, by path and number: the path, a
colon, the number, a tab, and the line. No file is passed over unsaid: one that is no text, one
in UTF-16, and one that the board does not let the caller read whole are counted there, and
named on stderr with why. That nothing was found is an answer, with exit 0, and so is one that
some files gave no text for. With `--json` the document has `words`, `count`, `files`,
`searched`, `not_searched`, each with its `path` and `why` (`no_text`, `utf16`, `withheld`,
`in_part`, `unknown`, `refused` or `changed_since`), and `lines`, each with `path`, `typed`,
`number` and `text`, or `text_hex`. It writes nothing, and every file's words cost what an
export of the project asks for them.

Behind `--` each word is a thing that the command takes, whatever it opens with, and never
a flag (CLIENT-2212). Where the command takes a path there, as `read-lines`, `edit-text`,
`diff`, `allow`, `import` and `export` do, it is a path: `skep read-lines -- 3.14` reads the
file that is called so, and no address. At `search-text` it is the words that are sought:
`skep search-text -- '->'`. `--` with nothing behind it is refused, and so it
is at a command that takes nothing but flags.

Typed in the folder of a project, one that an export wrote or that an import
brought in, or beneath it, all three mean that project, and a path is typed and
printed from where one stands. A line that names another project or another board
is read as outside the folder. The lines are always those that skep holds: where
the file in the folder is another or is not there, or the folder's record names
another state, that is said. With no project named, by the line, the folder or
`SKEP_TREE`, nothing is read.

What the writer of a file chose passes for no row and no word of skep's. A path is
printed as a shell takes it, in quotes or by its bytes where it is not plain, and
with `./` before it where it would else read as an address or a flag. In a line, a
sign that a terminal acts on or does not show is written by its number, as
`<U+001B>`, and the line has `*` before its own. `--json` gives one document, in
which each path and each line stands exactly, by `path` and `text`, or by
`text_hex` where it is no UTF-8. A file in UTF-16 is cut into lines at the same
byte, and that is said.

A path that is not there, a folder, a symlink, a file that is no text, a project's
own address in the path's place, lines that the file does not have, an import that stopped and a position that the board has
not reached are each said by name and end 3. Whatever is refused of a file or a path says of
which project, state and version it is too, and what the folder holds instead.
What the board does not let the
caller read ends 1; a wrong line, or one that names no project, 2. Of lines that a
file has in part that part is given, and it ends 3. Under `--json` a line that ends
so has a document too, but where the line itself does not read, and its `ending`
is not `done`. A board that stays busy ends it 3, and no answer 4, and nothing is
then given.

`edit-text` puts exact words of a private draft in the place of others
(SOURCE-CLIENT-1160), and `diff` shows all that a draft changed
(SOURCE-CLIENT-1154). `skep edit-text <draft> --old <words> --new <words>` takes
the draft by its address, and the old words where they stand exactly once: else
nothing is written, and how often they stand is said. An empty `--new` takes them
out. `--edits <file>`, or `-` for standard input, gives a list of such pairs, in
their order, and all of them land in one write or none:

```json
[{"old": "a red door", "new": "a green door"},
 {"old": " and a bell", "new": ""}]
```

What nobody changed keeps its address, and a link on it leads there still.
Nothing is written into what is published, into another account's draft, into a
private look, or where the draft changed between the read and the write. The
answer shows the lines that changed and the line that puts the draft back.

`skep diff <draft>` compares with the version that the draft was made from, and
`--since <address>` with another version, a mark or a draft; where the board
records no such version `--since` is asked for, and none is picked. A seal in the place
of either is refused, since its page names no file; two seals of one change are compared
file by file, below. Stdout opens
with a line that names the two and counts the lines. Beneath it `@@` opens each
part, `+` is a line that is new, `-` one that is gone, `>` one that was moved here
with its words the same, `<` says where moved lines went, and each has its number.
Every line is shown. What is typed again word for word is said beside it.

Both plan by the library's `text::edit` and `text::compare`, by which the agents'
tools `edit_text` and `diff_text` go too. A session of the command's own is
opened, so a key is needed. A refusal says that nothing was written, and ends 1
where it is the board's and 3 where it is skep's. Where no answer comes to the
write, the same request goes out once more under the same `id`, which is said, and
then the draft is read: the edit is told as in only where the draft reads so, and
else as not known, exit 3. A line that is typed again puts nothing in twice.

**Two seals of one change.** `skep diff <seal> --since <older seal>` shows what the newer one
alters against the older, file by file, each under its path (CHANGE-SETS-1112). A line that
came from the project, as the change was moved to a later state, has `p` ahead of its sign,
as in `p+12`: it stands so, whole, in the project, and did not before. Every other line that
differs is the maker's, one that holds words of both among them. Anybody is shown that, with
an account or with none. Ahead of the files stands what was altered in the summary, line by
line, also where no file was altered, or that it is the same. It says which files are alike by
both, and that a word is given on the whole of a seal and not on this. A seal beside anything
else, or ahead of a newer one, ends 3 with the line that works. With `--json` each of `files`
has `path`, `by_the_maker` and `from_the_project`, the lines counted, and `whose`, for each of
its `rows` `maker`, `project` or null; `edited_by_the_maker` and `alike` stand beside them, and
`summary_altered`, with `lines` and `rows` as a file has them, or null where the summary is the
same.

**In a change of a project** a path stands in the draft's place, for these two and for
`read-lines`. `--change <change>` names the change by the address that `change new`
gave; in a folder whose record names one it can be left out. Where somebody who is no
stranger has judged the last seal of the change, each of the three says so, with whose word
it is and the line that shows the reason, and so do `export`, `seal` and `change update`:
nobody sends its maker word of it. With `--json` that is `words_on_the_seal`. The change says its
project and its state, so outside of a folder `--tree` is needed by nobody, and one
that names another project is refused.

`skep edit-text <path> --change <change> --old <words> --new <words>` takes the file
from the state that the change is over (CODE-ORGANIZATION-1119), also where the folder
shows another, and a second edit goes on from the first. Its first edit makes a private
draft of the file, in which every word that was left alone is still the project's own
(CODE-ORGANIZATION-1118); the new ones are typed into the maker's staging draft and
quoted from there (CODE-ORGANIZATION-1129). The project stays as it is, nothing is
public, and no file in the folder is touched. It is refused where that state has no such
path, where the change is another account's, and where none is named, with the line of
`change new`; and nothing is written in a change that holds something this build does
not know (CODE-ORGANIZATION-1128).

`skep import <file> ... --change <change>` brings new files into the change, each by its
name (SOURCE-CLIENT-1126). It gives no kind, since that is the project's. The files are
text, and stand in a folder of the project: the one that they stand in counts, and not where
the line is typed, and where it is in the change `--change` can be left out. Files that stand
in no such folder go to the path that is typed. With no change named nothing is sent, and the
changes that the account has open are named. Every path of a line is looked at before
anything is sent, and all come in or none. What stops one is told with its path: no text, a
file that may be run, a symlink or a path through one, a name that is no text, an ignore
file that leaves it out, other words at that path in the change or the project, a path that
was taken out while the file here is another one, the bytes of a file that is gone from the folder and so was most likely
renamed, a secret, and more new words than one hand-in takes. With `--json` each stands
under `stopped_by`, as `path`, `is` and `why`. A file that is there with the same words is
passed over, and said. One that the change takes out, and that the folder has just as the
project does, is put back by this line (SOURCE-CLIENT-1513): the same document is at its path
again, whatever kind of file it is, and nothing is sent. What the change had edited in it
stays in its draft, which is named. `--dry-run` shows what would come in.

What comes in is private, and a file of the change like any other from then on. Its words
are typed into the maker's staging draft, and the change's document names all files of the
line by one write, its last. So a run that is stopped leaves the change as it was, and the
same line finishes it, with each file there once; a private draft that no change names may
stay behind, and is named. The folder's record then says of each file that it was the
person's own, by which no export takes it away. The answer names the change and the account,
and the line that takes the files out of it again. Where the change was handed in before, it
says that what that seal holds is public. `seal` hands a change with new files in, and no
build lands one yet.

`skep rm <path> ... --change <change>` takes files out of the project, in the change
(SOURCE-CLIENT-1137). Each is typed by its path; a folder and a symlink are refused. All
paths of a line go by one write of the change's document, or none
(SOURCE-CLIENT-1524): one that is not there stops the line, each such is named, and under
`--json` stands in `stopped_by`. With no change named the open ones are listed
(SOURCE-CLIENT-1506). The project has the file until the change lands, and the folder's
stands until an export writes the change there (SOURCE-CLIENT-1523). A file that the change
had edited goes with its edits, and the answer names the draft that holds them
(SOURCE-CLIENT-1852). One that the change itself brought in is let go: nothing in the change
says that it was there, its draft goes out by no line, and no export takes the person's own
file (SOURCE-CLIENT-1851). The answer names the links that are left on each file, and two
ways back (SOURCE-CLIENT-1861): `back`, a restore of the change's document, which brings all
of it back with the edits until something else is written in the change; and `back_later`, an
import of the paths, where the folder's files are such that it does so now. The same line
again finds a file of the project out already, writes nothing and says the same; for one that
was let go it is refused, and says why.

**A file that a change brings in or takes out** (CODE-ORGANIZATION-1123) is read, or stops the
line by name, and is passed over by no command (SOURCE-CLIENT-1845). A path is looked for in the
state beneath with both laid over it. A file that was brought in is read, edited, compared and
mended by its path as any other, though `change mend --anew` has no text to make it again from;
`diff` and `change show` give all its lines as new. Of one that was taken out they give all
lines as gone, and `read-lines` and `edit-text` refuse it, with the line that reads what the
project has. `list-tree`, typed in the folder of such a change, lists the project, and beneath
it a row `removed` or `added` for each. `export` writes the one and takes the other away.
`seal` hands the change in with them, and its seal names each as new or as gone. No other
command goes by such a seal yet: `change show`, `judge`, `land`, `export --seal`, `diff` of two
seals and `to-git` each name every such file, say that this build cannot take it in, and end 3
with nothing shown, written or judged; with `--json` `is` is `files_come_or_go`, beside
`brings_in` and `takes_out`. A change whose paths do not go with its state, as with a file where
that has a folder, stops each of them. With `--json` the document has `brings_in` and
`takes_out`; of `diff` and `change show` each such file has `what`, `brought_in` or
`taken_out`.

A change is whole while its document counts every edit (CODE-ORGANIZATION-1125). A line
that is stopped half way leaves it not whole: each of the three commands then says so,
with the file, and the same line typed again finishes the edit and puts nothing in
twice; without that line `change mend` settles it, below. Of two lines that were stopped in one file the first is typed first. Where two
runs edit one file at one moment, each plans over what stands. An edit that is in the
file's draft and that the change does not count yet, or behind which another run has
written since, ends 3, and says so.

`skep diff --change <change>` shows every file that the change edited against the state
that it is over, and `skep diff <path> --change <change>` one of them. It says that it
tells nothing of files edited in a folder by hand, and, where the project has a later
state by then, that it has, which of the files shown are another there
(CODE-ORGANIZATION-1141), and the line that moves the change to it. `skep read-lines <path> --change <change>` gives a file as the
change has it, and says whether the change edited it. These two are given to whom the
board gives the drafts. With `--json` each of the three has `change`, `state`, `whole`,
and `not_whole`, a list of the files in doubt, with `left_out` where a move left
something out: its `places`, by addresses, and `back`; `edit-text` has `outcome`, `draft`, `at`,
`rows`, `counted`, `was_stopped` and `back`, the line that takes the edit out again; and
`diff` has `files`, each with the members of a draft's comparison.

`change mend` shows what keeps a change from being whole, and settles it by its maker's
word (SOURCE-CLIENT-1588). `skep change mend` is typed in the folder of the change, or
with `--change <change>`, by its maker alone. It writes nothing. For each file whose
draft has changed since the change last counted it, it shows what has changed, as `diff`
does; when the draft was last written, and that a run may still be at work there
(SOURCE-CLIENT-1807); and the lines that settle it (SOURCE-CLIENT-1808). A whole change
is told to be whole.

`skep change mend --keep <path> --as-of <position>` counts the file as it stands
(SOURCE-CLIENT-1723). The `skep restore` that is given beside it puts the draft back as
the change had it. That is a write too, so `change mend` then says that the draft stands
as the change had it, and gives the `--keep` line that counts it. Each line settles one
file, given by its path or its document's address, and holds the position at which the
file was shown. Where the draft has changed since, nothing is written, the file is shown
again, and the line ends 3 (SOURCE-CLIENT-1225). What a `--keep` wrote is taken back by a
line that it gives.

A board drops its past from the oldest on. Where it no longer keeps the draft as the
change had it, nothing can show what was written since (CODE-ORGANIZATION-1127): that is
said, and all that the change did in the file is shown instead. Two ways are left.
`--keep` loses nothing, but counts an edit that was stopped half way as meant. `--anew
<path> --as-of <position>` makes the file again from the state beneath the change: the
change loses every edit of it, and the private draft that holds them is named. Where the
board still keeps the older text `--anew` is refused, and the file is shown.

**What a move left out** (`change update`) `change mend` shows as the move did, in any
session and whatever became of the older draft: of each place what stood there before, both
sides and whose each is, and the lines around. It adds what the file has there since. The
edit is made again by `edit-text`, or not at all; `--keep` then settles every place of the
file, and the change is whole there. Its answer names each of them (CHANGE-SETS-1429). It
says whether the file was edited there since the move, or still holds what the project has,
so that the edit is dropped. Whether an edit there is the one that was left out it cannot
say. One line takes the word back, and each place is shown again. Where the project has
moved once more, and nothing was edited since the move, the line that takes the move back
stands first (CHANGE-SETS-1430). That a folder still shows the older state is said too.
`--anew` settles no place.

**A file that a move left out whole** it shows too, with what the one side edited in it or
with both files, and by which act of the project it came to that. Three lines settle one.
`--keep <address> --as-of <position>` drops what was left out: the edits in a file that is
gone, the file that the change brought in, or its removal. The line names the file by an
address, since a path may lead to another by then (CHANGE-SETS-1062); a path is taken too
where it says which is meant. `rm <path>` takes a file out all the same that was edited
since. What was dropped stays in a private draft, which is named, and one line takes the
word back.

A command that meets a change which is not whole names the line that was stopped first,
and then `change mend`; where a draft was put back it names that alone, since no line
typed again helps there. `skep edit-text <draft>` and `skep restore <draft>`, given the
draft of a file in a change by its own address, say that the change is not whole now, and
give the line. With `--json` it is one document, whose `outcome` is `whole`, `in_doubt`,
`left_out` where nothing but a move keeps the change from being whole, `kept`, `anew`,
`counted` where there was nothing to settle, or `changed_since`; `files`
has for each `why` (`written`, `put_back`, `past_not_kept`, `draft_gone`), `last_written`,
the members of a comparison, and `lines_to_settle`, with `keep`, `restore` and `anew`.
`places` has what a move left out, each with the members that `change update` gives it,
`since` (`not_edited`, `edited`, `edited_beside`, `not_known`), `now`, the lines that the
file has there, and `is_dropped`, true where a `--keep` drops the edit and null where only
its maker can tell; `places_to_settle` has the `keep` line of each such file. After a
`--keep` it is `places` too, with `dropped`, how many of them were dropped, and `back`.
`left_whole` has each file that was left out whole, with `left_out` (`edited`, `added`,
`removed`), `project_has`, `edits`, `change`, `project`, `acts` and `lines_to_settle`; where a
`--keep` dropped one the `outcome` is `dropped`.
Where no answer says whether a word was taken, that is said, the `outcome` is `unknown`,
and it ends 3.

`change show` shows a change that was handed in, for whoever is to judge it
(SOURCE-CLIENT-1142). `skep change show <seal>` takes the address that `seal` gave, under
any account or with none. All of it goes to stdout, and it writes nothing. In this order:

- what it is: the title, the summary, the maker, when it was sealed, the project and the
  state beneath; that the title and the summary can become the message of git's commit, for
  good, and that a judge's reason does not; and where the change was handed in before, the seal that this one took the
  place of, with the line that shows what is altered since (CHANGE-SETS-1111), and the last
  one that whoever asks has judged, where that is another;
- where it stands: every cause that keeps it from landing now, and not the first alone
  (CHANGE-SETS-1404), and whose act comes next (CHANGE-SETS-1048). Where no judge counts on
  the change, an asking for another seal makes it the maker's turn, though that word does not
  count either;
- what was said of it: each yes, no and asking with its reason, whether that word counts and
  why not (CHANGE-SETS-1187), and one that was corrected marked so, with the link of what corrects it
  (CHANGE-SETS-1091). These
  are the words of the maker and the accounts above them, of the person whose project it is
  and every account beneath, and of whom the project's record names. Of strangers' words only
  the number is given, and that it is so (CHANGE-SETS-1252). Behind them stands each asking
  and each no of the same accounts on an earlier seal, unless its writer took it back or
  accepted a later one: with its reason, whether it counts, and whether the maker has edited
  the change since (CHANGE-SETS-1238). Then stands the last yes of each that was to an earlier
  seal, where that account has said nothing of a later one: with when it was given, its reason,
  and that it does not count for this seal (CHANGE-SETS-1032);
- what skep has not looked at: that it ran nothing itself, what the seal does not speak of,
  that nobody looks whether the text beneath each changed file reads signed, and when a false
  one shows (CHANGE-SETS-1490), that no size was worked out, and of what this build does
  not tell (CHANGE-SETS-1108). With it stands what is left to the reader, the line of
  `export --seal` that writes the change into a folder to be built and tested, and the form of
  the line of `judge`;
- whether the seal reads signed, with each earlier version of its page and the words that it
  takes in or moves (CHANGE-SETS-1289). Something of the change, or of the state beneath it,
  that does not is a cause, and so is a yes of somebody who counts that does not, or that was
  given to something else (CHANGE-SETS-1250);
- the digest of all that was read (CHANGE-SETS-1481): of the seal, and of each file as it was
  and as it would be. Two who read the same get the same, and `export --seal` gives it too;
- the list of its files, which says how it is ordered (CHANGE-SETS-1106, CHANGE-SETS-1107):
  what waits for the person's own yes; what has no new line, or may now be run; and then the
  largest change first, a line that only moved not counted. The figures are counted here,
  and where the seal gives others that is said;
- and each file, line by line, in the rows of `diff`, with the words that it takes in from
  another document named with that document (CHANGE-SETS-1109).

Where a number in it is the account of whoever asks, `(you)` stands behind it, at a word of
theirs and where the turn is theirs; a guest sees no such mark. `judge` marks it so too.

It shows the seal and nothing else: what is edited in the change later, or added to its
public page, is in no answer (CHANGE-SETS-1015). What somebody else wrote stands behind `|`
on each line, and what goes on from a long line behind `:`, as at a terminal the lines of a
file do too. It is broken between two words, and a name of plain signs is not broken at all;
a sign that a terminal acts on is written by its number.

What is no seal ends 3. The address of a change, of its page or of an older version there
that is no seal is refused with the newest seal's (SOURCE-CLIENT-1722); and a seal that holds
something this build does not know is named with what was met, and nothing of it is shown.
With no address it is the change that the folder is in; in a folder that `export --seal`
wrote the line that shows its seal is given. A change of one's own that is not
handed in is shown to its maker alone; to anybody else the answer is the one for an address
where nothing stands. With `--json` it is one document, whose `outcome` is `shown`,
`unsealed` or `refused`; `signed` is `signed`, `unsigned`, `before_attestation` or
`not_determinable_here`; `causes` has for each `is` and `said`, `turn` says whose act comes
next, `judged` has the judgments by account, `judged_before` those of earlier seals, each with
`seal`, `no_counts` and `edited_since`, `yes_before` the yeses to earlier seals, each with
`seal`, `time`, `edited_since` and `counts_for_this_seal`, which is false, `altered_since` the line that shows what differs,
`strangers` the number, and `files` the members of a comparison for each file. `you` has the
`account` of whoever asks, `is_your_turn` and `your_words`, by their links, or is null for a
guest; and `message_in_git` says what of the change becomes the message of git's commit. `judge`
has these three too, and `seal` the last.

`change update` moves a change to the newest state of its project (SOURCE-CLIENT-1601).
`skep change update` is typed in the folder of the change, or with `--change <change>`,
by its maker alone. Nothing goes into the project by it, and nothing becomes public,
which it says. A file that the project has not altered since stays as the change has it.
In one that it has, each edit goes along where the lines that it changed, with the line on
either side, still stand together there at one place (CHANGE-SETS-1424): every word that
the maker typed at the address that it has, and every other the project's own.

Where they do not, both sides met, and that edit alone is left out
(CODE-ORGANIZATION-1139). So it is where those lines stand together at several places
(CHANGE-SETS-1425), and where they did before and one is left that may be another's. The
answer opens with why; then it has each place, with the lines as they were, as the change
has them and as the project has them, up to the nearest line on either side that both
kept, the change's title and account, and each act of the project that altered the place
(CHANGE-SETS-1062, CHANGE-SETS-1063, CHANGE-SETS-1431); and then the rest. A landing is
named by the change that it brought in, its title, its maker and its seal, and who landed it
stands behind that. Where it cannot be told which change that was, the answer says so and why,
and names neither. In the file
stand the project's lines, and no mark (CHANGE-SETS-1428). It ends 3, `stopped`.

**Files that came and went.** What others brought into the project and took out of it, and
the change does nothing with, is counted and stops nothing. A file that the change brings in
or takes out goes along. Three things are left out whole, each named with the line that
settles it (CODE-ORGANIZATION-1139, CHANGE-SETS-1062): an edit in a file that is gone; a file
brought in at a path where the project has another by now, a folder, or a file in the place of
a folder; and the removal of a file that somebody edited since, which stays until its maker
says that it goes all the same. What another did just alike, the same file taken out or the
same words brought in at one path, is let go (CODE-ORGANIZATION-1415).

**What has landed** is let go too (CODE-ORGANIZATION-1397). Where a seal of this change has
landed and nobody has taken that back, the change keeps what was edited since, and nothing
else. A file that it had brought in is then one of the project's that it edits, and its words
stand at their public addresses. What was undone since that seal stays as the project has it,
and is named. So it goes past several landings at once, each named, also where the change
was taken back to how it stood before the first. That a seal has landed is said by a link that
was made with the landing and that the landing's signature covers, and by no other
(CHANGE-SETS-1395). Where such a landing does not read signed, or its record is of a form that
this build does not know, the move stops and names the state.

The change is then not whole: `export`, `seal` and `change update` refuse it, edits still
go into it, and every answer about it names the files. `skep change mend` shows each place
again, and settles it, above.

**The way back** is one line, given with every move: the `skep restore` of the change's own
document. It leaves the change as it was, each file, draft and address, and writes nothing
where anything was edited since, or where the board no longer keeps the older state.

It says each time, also where there was nothing to move, what becomes of an older seal
(CHANGE-SETS-1426), that a folder shows the older state until the next `export` there
(CHANGE-SETS-1427), that lines moved to another file were not looked for, and what comes
next. What it cannot move it names, all of it, with nothing written: a file of the change
that has another name; one that is no text, or too large to be read; a landing of which it is
not known what it did with the change; and a project that follows a git branch by now.

Of its writes the last alone moves the change (CODE-ORGANIZATION-1138): a stop leaves it as
it was, or moved whole, and the same line ends with one move. Where the answer to that
write is lost, or the board has halted, it says that this is not known, exit 3. Where the
change was not moved, or that is not known, each private draft that the line had made by
then is named by its address; they are no part of the change (CLIENT-2960). An edit
that another program makes meanwhile goes along, or one of the two says that it is not in
the change, and which draft holds it. With `--json` it is one document, whose `outcome` is
`moved`, `there`, `stopped`, `refused`, or `unknown`; `places` has for each its `before`,
`change`, `project`, `above` and `below`, line by line, its `acts`, of which a landing has `change`, or null with
`change_not_known`, and its `addresses`; `left_whole` has each file that was left out whole, as above; `paths` what became of each
that the change brings in, takes out or has lost; `landed` the newest seal that it let go of, with
`undone_since`, and `landings` each of them, the oldest first; `others` what others brought in and took out; and `files`, `back`,
`older_seal` and `next` stand beside them.

`change new` begins a change of a project, in private (SOURCE-CLIENT-1139). `skep
change new --hidden -m <title>` is typed in the project's folder, or with `--tree
<tree>`; the title is one line, by `-m` or `--message`. `--hidden` is required: a change that everybody
sees from its start is not built yet, nor one that names its issue by `--for`, and
each is refused with the line that works. The change is over the project's current
state, also where the folder shows an older one, and the folder is left as it is:
typed in one, it gives the line that writes the change there, `skep export --change`.

Before it writes it says the title, the project and the account whose name the change
bears; the changes that this account has open there; who can read it all the same,
which is the accounts above and beneath, whoever runs the board, and each account that
a share of the whole account reaches; and how long hidden holds, which is until its seal
and not until it lands (CHANGE-SETS-1379). Where there is such a share it waits for a yes, the word `begin` typed at a
terminal or `--yes=<digest>` (CHANGE-SETS-1361). It is refused in a private look, on a
project that follows a git branch by the record of its current state, and on one whose
import has not ended. Once it is begun it gives the line for a first edit.

Stdout is `begun` and the address of the change, which names it to later commands
(SOURCE-CLIENT-1721); with `--json` one document, whose `outcome` is `begun`,
`refused`, `restated` where the digest is of another statement, or `unknown`. Where
no answer comes to a write it goes out once more under the same `id`, and the last one
is then looked for; a start that is stopped leaves private words that nothing lists,
and the same line begins one.

`seal` hands a change in: it publishes the change, whole and for good, for somebody else
to read and judge (SOURCE-CLIENT-1144). `skep seal -m <summary>` is typed in the folder
of the change, or with `--change <change>`; the summary has one line or several.

It says first all that would be public, in one statement. What would go out stands first,
as it would stand: the board, the account, the title, the summary, the project, the state beneath,
and each file with how many lines come in, go out and move, and which moved
(CHANGE-SETS-1019). A file that the change brings in is named as new and one that it takes out
as gone, each with its lines; a gone one that has none to count, as a picture, with what it was.
The figures are git's: what comes in is what git shows by a `+`, what
goes out by a `-`, and a line that moves is one of each, told by its words alone. A file
that was edited and reads as the state has it is named, and nothing of it goes out. What the
seal says beside this for programs is named too: of each new word whether an import typed it
(CHANGE-SETS-1196), and the SHA-256 of each file as it was and as it will be
(CODE-ORGANIZATION-1149). The
link by which everybody finds the change from its project is named, with the public page
that keeps this account's links for the project, which is made where there is none
(CHANGE-SETS-1281). Then it says that everybody could read all of it for good, and in how
many publications (CHANGE-SETS-1027); before the first seal, that the change is public from
then on while the project still has what it mends, and when the project's lander last put
anything in; when a judge whom the project names last gave a word on any change
(CHANGE-SETS-1381); that the title and
the summary can become the message of git's commit, for good; what comes after a seal, with the accounts whose yes would count or why
nobody's does (CHANGE-SETS-1047, CHANGE-SETS-1365); what the check for secrets found, in each new word with the line that
it stands on, in the title and in the summary; and the digest of all that would go public. A
change that was handed in before has each word on its last seal told in the statement too. The
digest is not over those, nor over anything else that others do or say (CHANGE-SETS-1364).

Last stands all that speaks against a seal now (CHANGE-SETS-1369): that it ends the seal
before it, which can then never land (CHANGE-SETS-1368), or that this one has landed, which
voids a yes that was given before (CHANGE-SETS-1364); each file that the change brings in or
takes out, since this build cannot show, judge or land such a change yet (CHANGE-SETS-1194);
a later state of the project; that skep itself ran nothing over it; and, in the project's
folder, what is told apart there (CHANGE-SETS-1021, CHANGE-SETS-1505): each file that was
edited there by hand and is not so in the change; each whose words in the change are not in
the folder, since they were edited, or put back, after its last `export`; each that the change
brings in and the folder lacks; each that it takes out and the folder has still; and the files
that are new there and in no change, as an import would list them, the first 20 by name
and then how many more. With each stands the line that mends it: of a new file the `import`
that brings it in or, where `import` would refuse it, why. What was tested there is then not
what goes out. None of it refuses anything or makes the yes another (CHANGE-SETS-1022).

**The yes** is given to that very statement: the word `seal`, typed at a terminal, or
`--yes=<digest>`. Off a terminal with neither the statement is printed on stdout and the
line ends 3. Where anything that would be public is another by the yes, or a newer seal stands,
nothing goes out and the statement is said anew, behind a typed word with what has changed
(SOURCE-CLIENT-1293). What others say of the last seal meanwhile voids no yes.
Where the line has the yes the statement is said all the same, on stderr, ahead of the
publication. `--dry-run`, or `-n`, says it, asks nothing and writes nothing.

**What it prints** once the change is handed in is `sealed` and the address of the seal,
one version of a public page of the change's own (SOURCE-CLIENT-1722). Stderr says what is
public now, by what link it is found, what was edited meanwhile and is in no seal
(CHANGE-SETS-1028), whether the change can still land as it is sealed, and what can be
done. The drafts stay private and as they were. Sealed again, the change gets a newer
version, in which nothing stands that it has no longer; with nothing edited and the same
summary the line prints `stands` and the seal's address, and writes nothing
(CHANGE-SETS-1195). So it is too over a seal of an older build, whose form has no room for the
SHA-256 of its files nor for what an import left out: the line says that it does not say these.
Over a seal that gives a SHA-256 which is not that of the text as it is read now, a new one
goes out, and the statement says why.

**What others said meanwhile** is told once a further seal stands (CHANGE-SETS-1529): each word
on the seal that it ended that came since the statement was read at this terminal, with its
reason and when it was given, those that count first; the comments; and of strangers the number
alone. A no of the person's is said to hold over the new seal too. Where the yes came by
`--yes`, which of it was read before is not known: that is said, and all that stands is given.
The same line again, which finds its seal, gives that too. Where the words cannot be read, that
is said.

**A word that counts is heeded, and no other.** While a no holds, of the person whose project
it is on any seal of the change or of a judge whom the project names on the last one, nothing
goes out: the line ends 3, says whose no it is with its reason, and names the two ways out
(CHANGE-SETS-1225). Where such an account asks for the change again with something altered, it
goes out also with nothing edited, and the statement says why in their words. A word that does
not count stops nothing. Where one that counts is not known to this build, nothing goes out.
Such a no is looked for once more as the last thing ahead of the publication. Where there is one
by then, or the look fails, no seal is published and the line ends 3; the summary is then typed
in your private draft, and nothing is public.

**A stop leaves the whole seal or none.** The same line with the same yes finds the seal
where it went out, asks for no second yes and names what was edited since; and else hands
the change in. Where no answer came, or the board has halted, it says that this is not
known and ends 3. An empty public page that a stop left behind is named where the line
knows of it.

What a seal would refuse is refused with exit 3 and its cause: a change that is not
whole, with the lines that settle it, that has nothing in it, that needs more than one publication, that has a merge in
it, that holds something this build does not know or words of a document that is not
public, that is another account's, one that would put a record of the judges in place that cannot be
read whole (CHANGE-SETS-1242), and one on a project that follows a git branch. A
secret is told by its kind and its place, never by its words, with what can be done: the
statement is printed all the same, a title or a summary that holds one is not spelled, no
digest is given, and it ends 3.

With `--json` it is one document, whose `outcome` is `sealed`; `stands`; `foreseen`, at
`--dry-run`; `waits_for_a_yes`; `restated`; `secret`; `refused`, with `is`, the cause; or
`unknown`. A statement has `files`, each with `is`, `edited`, `new` or `gone`, and its `lines`, `null` where it has none; `checked`; `digest`;
`ends_the_seal`, the seal before it; `folder`, with `edited_by_hand`, `new_edited_by_hand`, `lacks_the_new`,
`still_has_the_gone`, `new_here`, `new_here_more`, `behind_the_change`
and `level`; and `against`. An answer has `seal`, `edition`, `document_of_links`,
`in_no_seal`, each file that was edited since with its `lines`, and with `what` where it was
brought in, taken out, let go of or put back,
`can_land_over_the_current_state`, and `said_meanwhile`, with the `seal` before, its `words` and
`comments`, and `since_the_statement`, `false` where these are all that stand. Both have `judges`, each with whether its yes counts,
`no_judge_counts`, why nobody's does, `judges_last_acted` and `asked_for_by`.

`judge` gives a word on a change that was handed in, for all to read and for good
(SOURCE-CLIENT-1145): `skep judge <seal>` with `--accept`, a yes, `--decline`, a no, or
`--ask`, which asks for the change again with something altered; with `-m <why>`, the reason;
and with `--read=<digest>`, the digest that `change show` gave with what it showed, or
`export --seal` with what it wrote, which is the same one, once for each look (CHANGE-SETS-1485). Any account may give one, whether or not it counts.

**To what was looked at, and to nothing else.** The seal is read once more, whole. Where that
gives another digest than one of `--read`, nothing is written; the line says why, and gives
no digest (CHANGE-SETS-1486). The address of the change's page is refused with that of its
newest seal.

**What it says first**, on each run that writes, also where the line carries the yes
(CLIENT-2978): the change by its title, maker and time, and that a newer seal has taken its
place; all that keeps it out, each with whose act mends it (CHANGE-SETS-1404); the word as it
will stand, with the account and what named it, and the board; which earlier word of the same
account it corrects, which is looked up (CHANGE-SETS-1090); where the change was handed in
before, each asking and each no on an earlier seal that was not taken back, and each yes, as
`change show` has them, and the line that shows what is altered since (CHANGE-SETS-1238); whether the word counts and, if
not, why, and what it stops and leaves (CHANGE-SETS-1125); whether the seal reads signed; and what
skep has not looked at. Of a
change of the file that names the judges it says who becomes one and who is one no more, which
files come to wait for the person's own yes, and what a judge's yes can then let in
(CHANGE-SETS-1243, CHANGE-SETS-1287). A yes lands nothing by itself: the account that owns the
project does, by `skep land`. Of a change that is in the project already that is said first, and
that no word takes it out again.

**The yes** is given to that very statement: the word `accept`, `decline` or `ask`, typed at
a terminal, or `--yes=<digest>`, the digest of the statement, which is another than the one of
`--read`. Behind it all of it is read again, and where something that the yes is held to is
another by then, nothing is written and it is said anew, behind a typed word with what has
changed (CHANGE-SETS-1247, SOURCE-CLIENT-1293). Each yes is held to the word itself, the seal,
the earlier words of the same account and how the project stands. A yes that lets the change in
is held to each cause that keeps it out too, and to each word on an earlier seal that counts.
`--decline` and `--ask` wait on nobody's word (CHANGE-SETS-1530), and the no of the person whose
project it is on no newer seal either, over which it holds. What others said meanwhile is told
in the answer (CHANGE-SETS-1248). Under the account of the person whose project it is the word is typed at a
terminal, however that account was named; `--yes` stands for nothing there, and without a
terminal the line prints the whole line for a person to type (CHANGE-SETS-1251). So under
that account, and no other, `judge` is a person door.

**What it writes** goes out in one publication: a page of its own with a statement of what was
read and the reason behind it, and the link from the reason to the seal. The link stands in
the one public document that keeps this account's links for the project, which is made first
where there is none. Stdout is `judged` and the link's address, or `stands` and that address
where the same word stood already; then nothing is written and it ends 0.

**A stop leaves the word whole or not at all**, and the same line goes on. Where it is not
known whether the word stands, the line says so and ends 3, `unknown`, also where the board
has halted. Where anything else stops it once a write stands it ends 3, and says what is
public.

It is refused with exit 3 for an issue, which no build judges yet; on a project whose record
of its judges counts and lists files or folders for the person's own yes, but for a change of
that record alone, since this build lands no other there yet (CHANGE-SETS-1230); for a yes to a record of the judges that cannot be read whole; for a secret in the reason, told
by its kind and place; and on a board that does not answer that it keeps such a word for good
(CHANGE-SETS-1417).

With `--json` it is one document, whose `outcome` is `done`, `unchanged`, `refused`,
`stopped`, `restated` or `unknown`; `ending` has the finer word, `judged`, `stands`,
`waits_for_a_yes`, `waits_for_a_person` or the cause among them; `next` the same line where
that goes on. A statement has `causes`, each with `said` and `mends`; `counts` and
`does_not_count`; `corrects`; `judges`, what a change of their record does; and `digest`. An
answer has `link`, `page`, `document_of_links`, `document_of_links_made`, `account_named_by`
and `came_meanwhile`, with the new `causes` and the `words` of others.

`land` puts a change that was handed in and judged into its project (SOURCE-CLIENT-1146):
`skep land <seal>`, by the account that owns the project. It asks for no yes
(CHANGE-SETS-1322). With `--dry-run` it looks for the same and writes nothing.

**A change that is in the project already** is told as that, by the landing whose signature
covers its link to the seal (CHANGE-SETS-1168, CHANGE-SETS-1395): the line writes nothing,
prints `unchanged` and the state that landing made, and ends 0, whatever has landed since. Where
it cannot be told whether a landing stands, that is said, and nobody is sent to move the change
or to hand it in again.

**What it does.** It looks for all that could keep the change out. Where nothing does, it says
in one line which change it is about to land, by its title and its maker, that what goes out is
public for good, and that where the project moves first nothing lands (CHANGE-SETS-1321); what
was said of an earlier seal and not taken back; each key that signed the seal or a yes and was
retired since, which alters nothing of what it signed (CHANGE-SETS-1514); and what was not
looked for (CHANGE-SETS-1498). Then it makes the whole look once more (CHANGE-SETS-1222), types the
landing's record into the account's private draft for the project, asks the board what the one
commit would make, and holds that to what was sealed: each file, each link and each word of the
record, each new word read as somebody with no account reads it (CHANGE-SETS-1340,
CHANGE-SETS-1339). Only then it signs, and sends the very request that it asked about
(CHANGE-SETS-1344). Each file's next version, the links, the record and the project's new state
stand at one position of the board, or nothing does (CHANGE-SETS-1152).

**Stdout is `landed` and the address of the project's new state.** Stderr says what came between
the last look and the landing, a no among it, with whose it is (CHANGE-SETS-1303); whether the
new state was read back; and whether this machine keeps it, by which the next landing is held
(CHANGE-SETS-1497). Whatever of these fails, the change has landed and the line ends 0
(CHANGE-SETS-1157).

**Where it did not land** the line ends 3, or would not, with `--dry-run`: with every cause, each
with whose act mends it, and whose turn it is: the maker's where their act mends one and nobody's
no holds (CHANGE-SETS-1048, CHANGE-SETS-1510), and never a judge's while the list of judges names
files that wait for the person, since no word is taken on the change then. The causes of
`change show` and `judge` are the same, by the same read (CHANGE-SETS-1404). Looked for here
alone are that the board shows the project otherwise than this machine last knew it; that the
board answers the last look otherwise than the first; a secret in the words that the change
brings in, told by its kind and place (CHANGE-SETS-1288); a landing that is too large, with each
limit, also one that only the board counts, and by how much it is passed (CHANGE-SETS-1221); and
what the board says beforehand, where that is another thing than was sealed. It opens with "not
yet" where the change can land as it is sealed once something else has happened
(CHANGE-SETS-1166), and with "refused" where it has to be handed in again. Over another state of
the project it names both, and `skep change update`, which is the maker's line
(CHANGE-SETS-1349). At the most the record's words are left in the private draft, which the
answer names (CHANGE-SETS-1263).

**A fault that passes** is no stop (CHANGE-SETS-1156): each step is made again, three times more,
after one second, two and five. Where the landing was sent and no answer came, it is looked for
before it is sent again, and the board takes one of two at the most. Where the last try got no
answer and nothing is found, the line ends 3, `unknown`, and names `skep change show`. So it does
where the board has halted, whatever a look finds (CHANGE-SETS-1396). Where the board refuses a
landing that was sent, it says all that moved, that nothing stands at this look, and that the
board holds the signed request still (CHANGE-SETS-1502).

**With `--dry-run`** it ends 0 where the change would land. The first line names it by its title
and its maker, as it was sealed. Then come each file that would get a next version, with
how many bytes go and come; each link, with what it stands in the place of; the record of the
landing, word for word (CHANGE-SETS-1499); how the text beneath each file was held, to the
SHA-256 of an earlier record, to the one that this machine has, or to nothing, and where the
project's older records do not hold together that this is why (CHANGE-SETS-1490); what this
machine last knew of the project; and what was not looked for, what the board would say among it
(CHANGE-SETS-1387).

**A change of the file that names the judges,** and of nothing else, waits for the yes of the
person whose project it is, and for nobody else's (CHANGE-SETS-1204). Once it has that, and for
as long as it could land as it was sealed, every other change waits for it. The record of its
landing does not hold that yes yet, and the answer says so.

**What it does not land yet:** a change that brings a file in, takes one out or alters whether
one may be run, one that stored links count on, one in a project that follows a git branch, and
one over a later state than its own (CHANGE-SETS-1388). Each is refused by its name.

Anybody but the owner is told which account lands, and a maker that their part ended at the
seal (CHANGE-SETS-1145). With `--json` it is one document, which holds all that is said.
`outcome` is `done`, `unchanged`, `refused`, `stopped` or `unknown` (SOURCE-CLIENT-1279), and
`ending` `landed`, `unchanged`, `would_land`, `not_yet`, `refused`, `stopped`, `unknown`, or why
nothing is told. `state_now` is the state by which the change is in the project, with `state_at`,
`came_meanwhile`, `read_back` and `kept_here` beside it; `files`, `links` and `record` say what
is written, `causes` what keeps it out, each with `said`, `mends` and `is_not_yet`, `staged_in`
the private draft that has the record's words, and `next` the line that mends it all, with
`whose` it is to type.

`allow` lets one exact value past the check for secrets, where it is no secret
or is a dead one (SOURCE-CLIENT-1687). `skep allow <draft>`, by the draft's
address, or `skep allow <path>`, a file or a folder here, or with `--git
<revision>` a path as that commit stores it, from the repository's root, looks
through what is named and lists each value that the check finds in it: by its
kind and every place it stands at, never by itself, several of a kind on one
line each by its number there from the left, and each text that could not be
judged by its place. The words around each place are shown with it, at that terminal
and nowhere else: the nearest line above, the line itself and the nearest below, with
a mark (`███ this value ███`) in the place of the value and one in that of every other
that the check finds, one let pass already among them. Nothing is shown behind a value
whose end was not seen, nor what is joined to an address with no space. Where the words
around two are alike, or none stand there, that is said, with what parts them; and where
an address may have a longer password than skep reads, that another one which begins
like it would pass too. What a folder or a commit leaves out, as an import would, is
named and not looked through. `--lines 12` or `12-14` leaves the values that start
there. The owner
picks one by its number, is told all that follows for good, and types `allow`;
any other answer writes nothing, and no flag stands for the word. A person door.
What is written is a record in the owner's first document, public and signed by
them, that names the value by a keyed fingerprint and spells no part of it; the
key of that stands in a private draft of the owner's. It lets that value out at
every publication, merge, policy and import of the owner's and of every agent
under their account, each of which says so, and no other value. `--dead-since
<yyyy-mm-dd>` says in it that the secret was made useless. The line counts as
long as it stands, is the latest for its value and is signed by a key that opens
the account still: a key that is retired ends the lines it signed. An account
whose lines would not count, an agent's or one that another account's keys open,
is refused, naming the account whose act it is; so is one that has no first
document yet, naming what makes it. A run that stops says what stands of it, and
the same line again goes on from there.

`skep allow --undo <line>`, by the address of any line for the value, stops the
value again at every act after it and in one under way: it takes back the line
that counts for it now, a newer one where one took the place of the line named,
and names it. It asks no yes and needs no terminal. With what holds the value in
the line's place it takes back the line of the one value let pass there and names
it; where there are several a person picks one from the same list, and with no terminal none is taken
back, exit 3, and each one's own command is given. Stdout carries one JSON
document: `outcome` `done` or `unchanged`, the `line` with its `kind`, `places`,
`replaces` and `undo`; or `taken_back` with `kind` and `places`, `named` the line
asked for where another was taken back, and `stopped`, true, or null where lines
made under another key stand, `not_compared`, of which only the value would tell
whether they let it pass too; and at several with no terminal `refused`, with
`let_pass` and `next` null.

Flag parsing by hand, one file
per command, a `Person` over the terminal, stdout DATA and stderr TALK,
and an exit that a script can go by.

## A key from another device

A key made on one device goes into an account by a command on another. The
command shows each key that would go in and asks for the first 8 hex of its
fingerprint; read them off the device that made it.

- **`skep enroll --payload`** and **`skep rotate --payload`** take a record of
  one key, as `skep keygen --payload` prints it. A record of more is refused
  with nothing written, and so is one that gives `rotate` the key it is to
  retire, or a paper of the account. `rotate` asks nothing about a key that
  stands in the account already as a device's, and says which it is.
- **`skep handoff --payload`** takes one device key, or one device key and two
  paper keys, as `skep accept` prints them. It says first how many keys the
  record holds, so that the two of you can compare the number, and asks for
  each key. Anything else is refused with nothing written.
- **`skep accept`** lists on stderr every key of the record that it prints, in
  the order in which the giver is asked for them; so does `--reprint`, which
  takes both `--anchor` files or none.

## Exits

| Exit | What it says |
|---|---|
| 0 | Done. Also where there was nothing left to do, and where the session that the command opened for itself could not be closed once the act was done. |
| 1 | The board itself refused, and nothing was written. |
| 2 | The line is wrong; no board was asked. |
| 3 | Stopped, and somebody has to look: skep itself refused, a person is needed, or the run was stopped after it had written, or may have written, something. What stands is said, and what is not known. |
| 4 | The board gave no answer, and nothing was written: the same line can be typed again. |

So once a run has written anything on the board, or has sent a write that was not
answered, it ends 0 or 3, whatever stopped it: a refusal of a later write, a board that
is busy, or a lost connection. A board that has halted its writes (`poisoned`) has
refused nothing: what it was sent can stand once it is started again, so that ends 3
too. A file that was uploaded and that nothing names yet is no such write. Where a
document is printed, its `outcome` is then `stopped`, or `unknown` where a write may have
reached the board and no answer came; an `ending` beside it has the finer word.

A run that stopped so says on stderr what it wrote before, each thing by its address and
its position, and what it sent with no answer. That a read does not find such a write is
no proof that it did not land: the board carries out a request that it has read, whatever
becomes of the connection. One function decides the exit, `end_of` in `src/shared.rs`,
from what the run has sent (`skep_client::sent`), and every command ends by it.

**What waits for a yes.** `import --published`, `seal`, `judge`, `merge --publish` and `share` make
something public for good, or open it to somebody who then has it. So does a private import, or a hidden
change, that another account would read at once. Each says first what goes out, who
can read it, on which board and under which account, on stderr, on every run that goes on
to the act; and it waits for a yes to exactly that. At a terminal that is a typed word: the
address that the share names, `publish` at a merge. Elsewhere it is `--yes=<digest>`, by the
digest that the same line gives without it, which then ends 3 with nothing written
(SOURCE-CLIENT-1291, SOURCE-CLIENT-1292). At `judge` the word of the person whose project it
is has no digest, and is typed at a terminal alone. So a program takes two runs, and whoever types
the second one for somebody else shows them the statement first. A bare `--yes` names no
statement and ends 2; at `share --revoke` alone, which asks for no yes, one is taken and
changes nothing.

The digest stands for all that the yes is given to, and for where it is given: the board, by
its chain and by its address, the account, and

- at a merge the document, the head, the side, each piece of the text with the address that
  its words come from, the words that become public, the versions that it marks as
  superseded and each answer at a private passage;
- at a share what is opened, the reader, the statement's own words, and the withdrawal that
  the share follows. The words name each share with that reader that was taken back and that this one
  would open again, wider and narrower ones too. So a line from before a share was taken back
  opens nothing when it is typed again. What stands in brackets beside an address, a draft's
  first line or the name of a reader's key, is no part of it.

What is written elsewhere on the board changes no digest. Where something of it is another by
then, nothing is written, a person is asked again, and an old digest ends 3, `restated`. The
board is held to it too: a merge stands right behind the version that its statement named or
nowhere, and a share counts over the state that its statement named or not at all. Of a share the
board compares that one state alone: a wider or a narrower share that is taken back after the
last look, in the moment of the write, is passed over, and the reader is let in. A merge
that is public already, and a share that stands already, are found first and end 0.

**In a project's folder** `merge`, `share`, `restore` and `allow` go by that project's board
and by that folder's person, as the commands of a project do, unless the line names others.
A variable, or a line, that names another board than the folder's is told.

**In a folder that another board wrote**, one that stood at the same address before this one
was made, say, no command goes by what the folder's record names, since the same address can
be that of something else here. Before anything else the board is asked for its chain, by
which two boards are told apart. Where it is not the folder's, the line ends 3, and says so,
with the lines that write a project and a change into a new folder; nothing is read of what
the line was on, nothing is written, and the folder stays as it is. Such a line works there
all the same where it needs nothing of the folder:
- one that names its project, and its change where it is on one, as `skep diff --change
  <change> --tree <tree>` does, is read as outside of the folder;
- one that is on an address alone, as `skep restore <draft>` or `skep land <seal>` is, names
  the board too, by `--board`: the address may have been had from the board that is gone;
- `skep trees` lists the projects of the board that answers.

`import` of a file that stands in the folder is refused whatever the line names. A board that
does not tell its chain is not taken for the folder's: the line stops, and says that it could
not be told.

`skep help` is a list of two kilobytes: the usual path from finding a bug to
handing its mend in, and one line a command, in groups, with a mark at those that
can make something public for good and at those that ask for a yes. `skep help
<command>`, or `skep <command> --help`, is one command's page: a sentence, whole
lines to type, the options, what to know, what the same line does again, and last
what the command reads, what it asks a busy board again and how it ends. `change`
has a page for each of its four words too, as `skep help change new`. `skep help
git` gives what to type in the place of git's words, and such a word typed as a
command is answered with its line. A line that is refused as usage is said first and
once: beneath it stands the opening of the command's page alone, and at a word that is
no command one line, with the command that is spelled nearest. The pages are texts of
their own under `src/args/help/`. Settings, below, has every
value the two programs run with — its variable, its default and where it
is read. The person doors, which refuse without a controlling terminal,
are the commands marked so above; how the files fit is in the crate root,
`src/main.rs`.

Beside it the crate builds `skep-dev`, a dev binary over the same
plumbing with two verbs. `skep-dev seed` dials a RUNNING board the
person started per `RUNBOOK.md` §3 and claimed with `skep claim`, opens
one content-scoped signed session under the person's key, and fills the
board from a git checkout of prose at a pinned commit (`--repo`, or
`SKEP_SEARCH_CORPUS`; `--pin`, by default the search budgets' commit):
the documents `skep-corpus` cuts (`--documents`; `--from` a subtree) as
editions a guest reads, the backticked `.md` cites among them as citation
links — a ghost document where the cited file is outside the set — a
second version of every k-th document (`--versions`; a paragraph
appended, a paragraph removed, a sentence changed, in rotation), drafts
past the tier (`--drafts`) with the first windowed by the first edition,
and a keyless second account with a draft the claimant cannot read. One
JSON object on stdout; a manifest beside the key store
(`<store>-seed/<chain>.jsonl`) makes a second run add nothing and a
killed run resume. The first run fixes the seed: the manifest's header
records the board, the account, the principal, the pin, the cut rule,
`--from` and the three counts, and a later run naming any other is
refused, naming each difference — a different seed takes a fresh board. A
resume makes again the one write the killed run had in flight — an
envelope id holds within one session alone — so a mint or a shot that
had landed lands twice, which the resumed run says as it opens the
manifest; where the board's exact shape matters, seed a fresh board
instead. A run that stops inside a write names it ahead of its halt, and
whether its frame was in flight — its answer never read, or `poisoned`,
which the board's restart may land; the resume names it again as it makes
it, so the two runs' stderr join on its envelope id. A manifest write
that fails — at a full volume — halts showing the lines it would have
appended, whole, and the run after it cuts a torn last line away before
its first record. On stderr the seed
also names the board, the session's principal, account and key — the
fingerprint the board testifies each write by — each stall the board's
`write_busy` puts it through (as it begins, then at most once per ten
seconds), and at its end the frames sent and retried, the commits landed
since the run read its position, and the manifest lines this run
recorded.

`skep-dev serve` is THE DEV PROVIDER: the shell's core (`skep-shell`)
served to a page in a browser over loopback HTTP and server-sent events —
`POST /bridge/<call>` for the forty-five calls of `skep-shell`'s
`CALLS`, `client.md` §4b.1's thirty-two — the publication family's four,
the merge family's four, `history.restore` and `held.show` among them —
the notebook's three acts, `node.start` (the door's act), `node.stop` and
`node.restart`, `publication.standing`, the read
of a draft's standing, `publication.price`, the board's price of a
publication with no panel stood, `history.past`,
the read of a draft's past state, `places`, the document index's listing,
`text.replace`, the text edit of a draft, `text.edit`, several of them
in one call, `text.move`, whole lines of a draft moved by identity,
`text.mark`, a private copy of a draft's content by identity to diff
against, `text.diff`, what changed in a draft since such a document, told
by identity, and
`changes`, the change feed's page
(`{result}` or `{refused}` back, HTTP 200 either way;
a 4xx is the provider's own refusal), `GET /bridge/events` for every
event of §4b.2 (`event:` and `data:` lines, a `:ka` comment every fifteen
seconds), `POST /bridge/answer` and `/bridge/cancel` for a moment's two
answers, `GET /bridge/log` (every call the page made and every dial the
provider made), `GET /bridge/shapes` (the TypeScript declarations), `POST
/bridge/script` (the next answer of a call armed as a canned result or a
named refusal, served once — `fetch`'s as a refusal alone; an event fired
by hand), and `POST /bridge/fetch`, which streams a blob's bytes. ONE
page origin is admitted (`--page-origin`, required): every request's
`Origin` must equal it, `Host` must name the listen address
(`--listen`), the peer must be loopback, and the per-run secret must ride
the `Skep-Provider` header, or the event stream's URL as
`?provider=<secret>`, since an `EventSource` sends no custom header
(unverified here); the CORS answer names the one origin and never `*`.
The secret is `--secret`, one or more of `A-Z a-z 0-9 - . _ ~` — the
characters the page's URL and header carry unchanged — a fixed one
keeping the page's URL across restarts; else one is generated anew each
run. Either way it is printed once on stdout, its one carrier, no stderr
line naming it; and a command line is visible to every user of this
machine (`ps`), so where others use it, let the provider generate the
secret. The session is `--session bare` as the principal (`--principal`)
on the permissive board — the keyless session, which reads alone: every
write in it is refused `write_in_bare_session` before any dial, and its
held lines wait for a session that writes — or `--session signed` with the
dev key in `--dir`, which writes; `~/.skep` is never consulted, a key file
(`--key`, `SKEP_KEY`) is refused, and a bare run without `--dir` takes a
throwaway directory under the system temp dir. `--script <file>` answers
the SECRET and CONSENT
moments from a script (`skep-shell`'s grammar), read once, at start —
an edit to it takes a restart, as the arm's start line says; absent, the
auto arm answers and says so on stderr. The board is `--board`, a daemon
already running, or — in a build with the `dev-hooks` feature, which no
shipped build enables — `--own --data-dir <dir> [--port <p>]`, the daemon
run in-process with its test hooks and its fault doors at `POST
/bridge/fault/<door>` (`write_busy`, `scan_busy`, `fetch_busy`,
`release`, `refuse_next_head`, `hold_feed_walk`, `release_feed_walk`,
`media_free_space`, `panic_checkpoint_thread`, `halt_writes`, `poison`).
`--own` starts the daemon at launch, a claimed notebook's launch;
`--own --unstarted` leaves it unstarted for the notebook door's act, the
bridge's `node.start`, and a claim's cancel or close stops it again while
its board is unclaimed. Either way the bridge's `node.stop` stops it and
`node.restart` stops it and starts it again — the act that clears a
halted, poisoned or silent notebook — and the shell starts and stops it
through one keeper, every start at the port the first one bound, so the
board's origin stands, and each start and stop said on stderr.
The provider stops cleanly when stdin closes — Ctrl-D at a terminal —
saying why it stopped and what the run came to (the connections accepted,
the refusals by kind; every pending moment cancelled, so a call still
waiting on one answers `abandoned`, sessions closed, the index saved — the
stop's seconds once it completes — the in-process daemon stopped, the
throwaway store removed), exit 0; an interrupt (Ctrl-C) ends it with
none of that: its sessions live at the board until it restarts, and a
throwaway store stays in place. Exit 2 is usage, exit 3 a halt before
serving. A request the provider refuses itself — a page from another
origin, a wrong host, no secret — is said on its stderr the first time
each kind is met, with the route it was met at, since a browser shows the
page an origin refusal only as a CORS failure, and every one is counted
to the stop.

The forty commands stand: the dev binary is no command of `skep`, and
the sidecar image, built `--no-default-features --bin skep`, holds none of
it and no `skepd` (the default build neither: `dev-hooks` alone links the
daemon, which `scripts/gate-full.sh`'s isolation line and
`tests/it/serve.rs` hold).

## Settings

Every value the two programs run with, each read once per run: a change
takes the next run, and nothing re-reads one mid-run. A flag beats its
variable; a variable set empty is unset, and one whose value is not UTF-8
text is refused; a flag given an empty value, or another flag where its
value stands, is refused. Each refusal is exit 2, before any socket opens.
`src/args.rs`'s unit tests hold every flag below to the grammar that takes
it and every default to its constant, and `tests/it/tidy.rs` holds every
variable the source reads to a row here.

### `skep`

| setting | variable | default | checked | read at | what it sets |
|---|---|---|---|---|---|
| `--board` | `SKEP_BOARD` | none | a canonical origin, as the command reads it | every command but `keygen`, `fingerprint`, `register`, which reads no board, and `resolve`, whose registry is the root hint's; asked at `accept` where absent; at a plan of `import` none is needed; at `import` of a folder, and at `trees`, `list-tree`, `read-lines`, `search-text`, `edit-text`, `rm`, `diff`, `change`, `seal`, `judge`, `land`, `merge`, `share`, `restore`, `allow` and `export` typed in one, it is the one that the folder's `.skep-folder/` names, ahead of the variable | the board; the store keys each binding by the origin as written, so `localhost` is another board than `127.0.0.1` |
| `--dir` | `SKEP_KEYSTORE` | `~/.skep`, under `HOME`, else `USERPROFILE` | the home an absolute path, else refused | every command but `health`, `hint`, `review`, `claim --hosted` and `session --close`; at a plan of `import` beside a board alone | the key store: `keys/` (each file 0600, the directory 0700), `bindings` and `lock`; `resolve`'s registry mirror in `registry/<genesis>/` under it (the directories 0700, `feed.jsonl`, `fetched.jsonl` and `lock` 0600), which no reader of the store's keys or bindings opens; what a published `import` keeps of each project's state in `states/<chain>/<project>` under it (the directories 0700, the files and `lock` 0600); `skep-dev seed`'s manifest in `<store>-seed/` beside it |
| `--key` | `SKEP_KEY` | none | the file, as the command reads it; an anchor's file refused where the key signs | `session`, `verify`, `bind`, `fingerprint`, `merge`, `share`, `restore`, `deposit`, `register`, `approve`, `deny`, `set-policy`, `import`, `trees`, `list-tree`, `read-lines`, `search-text`, `edit-text`, `rm`, `diff`, `change`, `seal`, `judge`, `land`, `export`, `allow`, `accept --reprint`; refused at `enroll`, `retire` and `hire` | one key file, bypassing the store's lookup; at `fingerprint`, the one key listed; at `register`, the device key the request is signed by, where the store holds several; at `approve --auto`, the registrar's labeled device key the unattended hand signs with |
| `--principal` | `SKEP_PRINCIPAL` (`skep-mcp` reads it too) | the store's one binding at the board; at `import` of a folder, and at `trees`, `list-tree`, `read-lines`, `search-text`, `edit-text`, `rm`, `diff`, `change`, `seal`, `judge`, `land`, `merge`, `share`, `restore`, `allow` and `export` typed in one, the one that the folder's `.skep-folder/` names, ahead of the variable; at `bind`, the reply's; at `claim`, `1`; at `deposit`, the one the board seats at `--account`; at `approve`, `deny` and `set-policy`, the one the board seats at its claimant | an integer from 0 to 2^53 − 1, as the command reads it | `session`, `verify`, `enroll`, `recover`, `retire`, `rotate`, `handoff`, `hire`, `merge`, `share`, `restore`, `bind`, `claim`, `deposit`, `approve`, `deny`, `set-policy`, `import`, `trees`, `list-tree`, `read-lines`, `search-text`, `export`, `allow` | the principal; at `claim`, the new account's id; at `hire`, the owner's, never the agent's, which the command prints |
| `--json` | — | off | — | `verify`, `health`, `fingerprint`, `resolve`, `import`, `trees`, `list-tree`, `read-lines`, `search-text`, `edit-text`, `rm`, `diff`, `change`, `seal`, `judge`, `land`, `export`; at `merge`, `share`, `restore` and `allow` the answer is one JSON document always, and the flag changes nothing; at `hint` the answer is the one line always | one JSON document on stdout |
| `--root-hint` | `SKEP_ROOT_HINT` | none: required at `resolve` (the hint a build ships with is decided at launch, REG-3.72) | one root-hint line as the resolver reads it — one or more canonical origins, `realm:<64 hex>`, and on a forked lineage `fork:<address>` — before any socket opens and before the mirror's directory is made | `resolve` | the registry an address is resolved through: its roots in the order they are tried, and its realm (REG-3.2); the line `skep hint` prints |
| `--kind` | `SKEP_MERGE_KIND` | none: required at `merge` | an address, as the command reads it, before any socket opens | `merge` | the merge record kind's type address — the kind's commons row is interim and unpinned (the merge record's decision 9), so the caller names it |
| — | `SKEP_TREE` | none | a tree's address | `export`, `list-tree`, `search-text`, `change`, `seal`, and `read-lines`, `edit-text`, `rm` and `diff` at a path, where neither the line nor a working folder names a tree | the tree that is written out, read, or changed |
| — | `SKEP_SESSION` | none | a session token, 32 lowercase hex | `session --close -` alone; never at `merge`, `share`, `restore`, `import`, `trees`, `list-tree`, `read-lines`, `search-text`, `edit-text`, `rm`, `diff`, `change`, `seal`, `export` or `allow`, whose sessions are their own — a token cannot sign the shot or the grant, nor name the account the restore's reads judge by | the token to end; stdin is then not read |
| — | `HOME`, else `USERPROFILE` | — | an absolute path | where `--dir` and `SKEP_KEYSTORE` are absent | where the default store lives |
| — | `COMPUTERNAME`, `HOSTNAME` | `this-machine` | — | at an anchor's name box | the box's default name, beside today's date: the first that answers of the two, `/etc/hostname` and `hostname` on `PATH`, cut at its first dot and lowercased |

`--version` names the commit that an import's record names, and says `of no
commit` where the record says so: the build's `SKEP_GIT_SHA`, compiled in, or else
the commit of the repository these sources stand in, where nothing of them is
changed. `scripts/release-pack.sh` sets the variable for a release, with
`+changes` behind it for a tree that no commit holds, which `--version` prints as
it stands, and the Dockerfile's builder sets it from its `REVISION` build argument
(`build.rs`). `tls` is on by
default; the sidecar image builds `--no-default-features --bin skep`
without it, and an `https://` board is then a transport halt that names
the feature. An `https://` board is reached by a quantum-safe key exchange
(`X25519MLKEM768` over TLS 1.3) or not at all: a server that cannot make it is
a transport halt, exit 4, with nothing sent, that names what to update, and no
flag and no variable goes round it.

### `skep-dev`

| setting | variable | default | checked | read at | what it sets |
|---|---|---|---|---|---|
| `--board` | `SKEP_BOARD` | none | a canonical origin, before any socket opens | `seed`; `serve` without `--own` | the board dialed |
| `--dir` | `SKEP_KEYSTORE` | at `seed`, `~/.skep`; at `serve`, none — required under `--session signed`, else a throwaway under the system temp dir, removed at the clean stop | as `skep`'s | `seed`, `serve` | the key store; at `seed`, its manifest beside it |
| `--key` | `SKEP_KEY` | none | the file, an anchor's refused | `seed`; refused at `serve` | one key file, bypassing the store's lookup |
| `--principal` | `SKEP_PRINCIPAL` | at `seed`, the store's one binding at the board; at `serve`, `1` | an integer from 0 to 2^53 − 1 | `seed`, `serve` | the principal the session opens as |
| `--repo` | `SKEP_SEARCH_CORPUS` (`skep-search`'s budgets read it too) | none: required | a directory, then the corpus readable at the pin, before any socket opens | `seed`, through `git` on `PATH` | the checkout the corpus is cut from |
| `--pin` | — | `b17656e9` | the corpus readable at it | `seed` | the commit read |
| `--from` | — | the whole set (`cut-v1`) | — | `seed` | a subtree the cut reads alone, the rule then `cut-v2` |
| `--documents` | — | `1000` | a count of at least one | `seed` | the documents cut as editions |
| `--versions` | — | `20` | a count of at least one | `seed` | a second version of every k-th document |
| `--drafts` | — | `10` | a count of at least one | `seed` | the drafts past the tier, the first windowed |
| `--page-origin` | — | none: required | a canonical origin | `serve` | the one page origin admitted |
| `--session` | — | none: required | `bare` or `signed` | `serve` | the session mode |
| `--listen` | — | `8742` | a port from 1 to 65535 | `serve` | the provider's loopback port |
| `--secret` | — | one generated anew each run | one or more of `A-Z a-z 0-9 - . _ ~` | `serve` | the admission secret |
| `--script` | — | the auto arm | read and parsed once, at start | `serve` | the dev arm's answers |
| `--own` | — | off | a `dev-hooks` build; never beside `--board` | `serve` | the daemon run in-process |
| `--data-dir` | — | none: required with `--own` | — | `serve --own` | the in-process daemon's board directory |
| `--port` | — | `8642`; `0` a free port, named on stderr | a port | `serve --own` | the in-process daemon's port |
| `--no-local-trust` | — | local trust on | — | `serve --own` | local trust off |
| `--unstarted` | — | off: the daemon starts at launch | beside `--own` alone, with a `--port` that names the board before it starts (never `0` or `80`) | `serve --own` | the in-process daemon left unstarted until the bridge's `node.start` |
| — | `TMPDIR` | the system temp dir | — | `serve` without `--dir` | where the throwaway store is made |

Not settings: the pins, carded constants a rebuild alone moves, each
stated once at its home — the payload cap (`MAX_PAYLOAD_BYTES`,
`src/commands.rs`) and the echo bound (`CLIPPED_CHARS`, `src/shared.rs`);
`skep-client`'s dial bounds (`CONNECT_TIMEOUT`, `IO_TIMEOUT`); the seed's
insert frame and its retry (`INSERT_CHUNK`, `WRITE_BUSY_BACKOFF_FIRST`,
`WRITE_BUSY_BACKOFF_CAP`, `WRITE_BUSY_PATIENCE`, `STALL_SAID_EVERY`,
`src/dev/board.rs`); and the provider's socket timeouts, request caps and
keep-alive (`src/dev/serve/http.rs`), its accept pause (`ACCEPT_PAUSE`,
`src/dev/serve.rs`) and its loopback-only bind.
