//! The crate's one integration-test target: every suite below is a module of
//! this binary. `cli` and `ceremonies` spawn skepd in-process and drive the
//! built `skep` binary through its argv, stdin and stdout; `hostile` drives it
//! with what arrives from outside the person's trust — a board's bytes, a third
//! party's reply, a payload's length; `dev` spawns and claims a board and
//! drives the built `skep-dev` against a corpus it builds under the system temp
//! dir; `merge` seeds a claimed board with a document's versions by hand and
//! drives the fourteenth command, `skep merge`, against them; `share` drives
//! the fifteenth, `skep share` — the usage forms against a dead port, then the
//! share, the revoke, the re-share, the privash and the lists on a claimed
//! board; `restore` drives the sixteenth, `skep restore` — the usage forms
//! against a dead port, then a draft put back to a past state on a claimed
//! board over the merge suite's rig; `hint` drives the seventeenth, `skep hint`
//! — a claimed board's root hint printed as one line, its origins in order and
//! its realm the genesis set's, then each refusal, an unclaimed board's and a
//! scripted board's among them; `resolve` drives the eighteenth, `skep resolve`
//! — each refusal, then an address resolved against a claimed board as its
//! registry, the root hint read from its flag and from its variable, the mirror
//! kept beside the keys and the store's own files untouched; `deposit` drives
//! the nineteenth, `skep deposit` — on an enforcing board, a node account made
//! by the suite's own hands: the real `skep bind` minting its doc 1 from its
//! first signed session, the command minting a missing home and depositing the
//! endpoint a verifying mirror reads current, a later deposit naming the one it
//! replaces, and each refusal; `hire` drives the twentieth, `skep hire` — its
//! line read whole ahead of its door, the door refused without a terminal, one
//! run typed at a pseudo-terminal from the standing statements to the agent's
//! principal, and `skep bind` refused at the account a hire made; `register`
//! drives the twenty-first, `skep register`, with no daemon at all — its line
//! read ahead of its door, the door refused without a terminal, a door
//! identifier that is none halting before anything is asked or written, one
//! fresh registration typed at a pseudo-terminal from an empty store to the
//! request on stdout, verified as a reader verifies it, the board that carries
//! on, and `skep keygen --anchors` unchanged beside it; `console` drives the
//! twenty-second to the twenty-fifth, the registrar's `skep review`, `skep
//! approve`, `skep deny` and `skep set-policy` — on an enforcing board its
//! registrar claimed, an intake home beside it writing each request: the four
//! end to end with what each prints, the three person doors refused on a pipe,
//! the unattended hand on pipes from its refusal to start through its first
//! pass to its stop between two requests and its stop with an approval under
//! way, the policy's four acts and the files it refuses, and a door with no
//! policy; `import` drives the twenty-sixth, `skep import` — the usage forms at
//! a folder that is not there, then the plan of a folder and of a commit with
//! no board, over a claimed board by the requests it is sent, over one that
//! nobody claimed and over one that takes no uploads, and how often it starts
//! git; and the act over a claimed board behind a door, to each of its endings,
//! with the line that repeats it run on a second board, its document's members,
//! and the word that ends uploads typed at a pseudo-terminal; `interrupts`
//! sends an import under way each signal that interrupts it, once and twice;
//! `lines` has an import and a list go to the board of the folder that the line
//! names, over two boards, and pastes the lines they hand on into a shell
//! elsewhere; `trees` drives the twenty-seventh, `skep trees` — the list of an
//! account that holds none, and of one with a finished tree and two whose
//! import stopped, to its owner and to a guest; `export` drives the
//! twenty-eighth, `skep export` — a commit written out and held to git's own
//! tree of it, a working folder that names its own settings, each ending by its
//! exit and its document, and the folder that an export did not finish; `allow`
//! drives the twenty-ninth, `skep allow` — each form judged ahead of its door
//! and of a board, then an owner who was stopped at a pseudo-terminal, with one
//! value and with twelve of one kind, the line taken back by its address and by
//! what holds the value, a path in a commit, and what an import and a policy
//! say of a value let pass; `reading` drives the thirtieth and the
//! thirty-first, `skep list-tree` and `skep read-lines` — a project's paths and
//! its files' lines held to what an export of it writes, an earlier state, a
//! look that changes under a read, what is no text and what is not there, names
//! and words that try to pass for skep's own, and a board that is busy or does
//! not answer; `editing` drives the thirty-second and the thirty-third, `skep
//! edit-text` and `skep diff` — a draft edited beside a like one that the shell's
//! own calls edit, each refusal with the draft and the board as they were, a
//! list whole or not at all, and an edit cut off before the write, after it and
//! before its answer; `change` drives the thirty-fourth, `skep change new` — a
//! change begun and found again, what everybody else can see of it, who is said to
//! read it, each refusal with the board as it was, and a start that is cut off at
//! each of its writes; `changing` drives `edit-text`, `diff` and `read-lines` on a
//! project's file in a change — what the edits left of the project's own words, who
//! else sees them, each refusal with the board as it was, a state that came later, an
//! edit cut off at each of its writes and finished by its own line, two programs at
//! one moment, and a change in a stranger's form; `bringing` drives every command that
//! reads a change over one that brings a file in and takes one out — each takes both in or
//! stops by name, and no export takes a file that was made by hand; `mending` drives `skep change mend`
//! — a change that a stop left half made, shown and settled each way by the printed
//! lines alone, a word that holds for what its giver saw, a board that keeps little of
//! its past, and what each command says of such a change; `sealing` drives the thirty-fifth,
//! `skep seal`, as far as `--dry-run` — what would go out held to git, a secret in each place that one
//! can stand in, what the folder holds otherwise, each refusal, and what moves the digest;
//! `handing_in` drives the act — what goes out read back by somebody with no account, no
//! yes and one to another statement, each write stopped and the same line typed again, two
//! programs at one moment, and what a change that was handed in can still do; `showing`
//! drives `skep change show` — a seal held to what its maker and git see, each cause that
//! keeps it out, judgments by the maker, their agents, the person and a stranger, words
//! that try to pass for skep's own, and what is no seal, a hidden change of somebody
//! else's among it;
//! `sealed_out` drives `skep export --seal` — what was handed in held to its maker's folder,
//! what is said ahead of the first file, each folder that is refused, each line typed in
//! the one that was written, and a stop at each step;
//! `judging` drives the thirty-sixth, `skep judge` — each of the three words read back by
//! somebody with no account, one given to what was looked at and to nothing else, the
//! person's typed at a terminal, each write stopped, what comes between the statement and
//! the word, a change of the file that names the judges, and what a further seal heeds;
//! `looking_again` drives `change show`, `judge` and `diff` over a change that was handed in
//! more than once — what was asked for at an earlier seal, whose turn it is, and what a newer
//! seal alters, the maker's words told apart from the project's;
//! `lost_share` drives `skep share` where an answer is lost on the way, or another device acts
//! meanwhile — what is said of the reader held to what the reader reads, each line that is
//! given typed, and a board that is claimed between two requests of a run; `share_told` holds what
//! `skep share` says before a share, at a revoke and in its lists to what the board then does, an
//! old yes and each read that is lost among it;
//! `meanwhile` drives `judge` and `seal` while others write words on the change between the
//! statement and the yes — which of them void it, and how the answer tells of the rest;
//! `unsealed` drives the lines that would
//! let out something of a change by hand — a share of the draft of its new
//! words, a merge that would publish a passage of it — and types the lines that are
//! given in their place; `updating` drives `skep change update` — a change moved to a later
//! state of its project, written out there and handed in; a place where both sides met, as it
//! is shown and as each command then speaks of it; the way back by its printed line, at once
//! and after an edit that the change counts or does not; and a move that is stopped at each
//! of its writes, or that a second program edits into; `brought` tells which change a landing
//! brought in — by its maker where an edit met it, by no link that the landing's signature does
//! not cover, and past two of one change at once; `ending` breaks the connection at
//! every request of each command that writes, one after the other, and halts the board at
//! every write: how the run then ends is held to what the board has; `signed` reads what the
//! commands wrote by the library's reader of signatures; `landing` asks what a landing would
//! do, as the owner and as others, where it would land and where it waits; `behind` types an import again in the folder
//! of a project in which changes have landed since; `to_git` puts landings into a git repository
//! and holds each commit to what git lists and to an export; `secure` dials servers of `https`
//! that cannot be reached safely, and holds each refusal apart from the others; `after_a_theft`
//! has a stolen key share, ends it at a pseudo-terminal by `skep retire` and by `skep recover`, and
//! types each line that these give in a folder of its own, held to what the reader reads then;
//! `others_folder` types each command in the folder of a board that stood at the same address
//! before, where each is refused but what names all that it is on; `searching` drives the
//! fortieth, `skep search-text` — five searches held to what grep finds in an export of the same
//! state, an earlier state, a folder and a change, each file that is not searched, and a line and
//! a name that try to pass for skep's own; `tidy` reads the crate's own source for the
//! arrangement `src/main.rs` states.

mod after_a_theft;
mod agreeing;
mod allow;
mod behind;
mod bringing;
mod brought;
mod ceremonies;
mod change;
mod changing;
mod cli;
mod common;
mod console;
mod deposit;
mod dev;
mod editing;
mod ending;
mod export;
mod handing_in;
mod help;
mod hidden_list;
mod hint;
mod hire;
mod hostile;
mod import;
mod interrupts;
mod judging;
mod landed;
mod landing;
mod lands;
mod lines;
mod looking_again;
mod lost_share;
mod meanwhile;
mod mending;
mod merge;
mod moving_past;
mod new_files;
mod others_folder;
mod publish;
mod reading;
mod register;
mod resolve;
mod restore;
mod searching;
mod sealed_out;
mod sealing;
mod secure;
mod serve;
mod share;
mod share_told;
mod showing;
mod signed;
mod taking_out;
mod tidy;
mod to_git;
mod trees;
mod unsealed;
mod unanswered;
mod updating;
mod with_files;
