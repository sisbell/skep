# Agent instructions for this workspace

## The two files that describe the code

`ARCHITECTURE.md` is a short map of the layout: what skep is, one line
for each crate saying what it owns, the order the crates depend in, the
layers of the crates that have them, and the rules of layout that hold
across crates. It names no module inside a crate, no file, no count and
no figure, and says nothing of how a crate works: the crate's root doc
and each module's `//!` doc say that, and the crate's `README.md` its
surface. It changes only when a crate is added, removed or moved in the
order, a layer is added or removed, or a rule of layout is made or
lifted; a test holds it to its sections, its crates and its size.
`PATTERNS.md` holds the rules of
mechanism, numbered `SP-n`: what every site of a kind must do and the
one component that does it for all. A module's own behaviour lives in
its `//!` doc. History lives in the commit. What a change makes the code
do that no design rule states — a name others read, a token on the wire,
a figure, an order, a refusal — is told in two places: the module's
`//!` doc says what the module does and why, and the change's report
says it under a heading `## For the design`: what the code now does,
where, and why. A rule of the wire and its reason go there too; the wire
document takes the form and what answers when. Nothing else goes in
`ARCHITECTURE.md`: not how a function works, not a figure, not a dated
aside, not a rule that binds more than one site — that is a pattern.
Before a change, read `PATTERNS.md` and cite the rule it keeps or moves
onto; never work around it. A change never adds a rule or changes one's
words: where a rule is missing or wrong, its report proposes one under
a heading `## Proposed rule` — what must hold, and the sites it binds —
and the owner adds it. Only a brief that names the rule to land
lands it.

## The runbook

`RUNBOOK.md` is the operator's steps: what to do, the command, and each
line the daemon or `skep-provision` writes, quoted as the binary writes
it. It says no reason a step has beyond what the operator needs to
choose, and nothing of how the daemon works; the crate docs say how, and
the line itself names its cause. Each sentence is short, one fact, with
no aside; a list is bullets. A change adds a step or a quoted line, or
cuts one. A test holds the file to its sections, its size, its sentences
and every place that cites a section and step.

## Tests

Unit tests live in the module they test, under `#[cfg(test)] mod tests`.
A test module under 200 lines (counted from the `#[cfg(test)]` line to
the module's closing `}`) may stay inline at the file's end. At 200 lines
or more it lives in the module's own `tests.rs` — `foo/tests.rs` beside
`foo.rs`, or `tests.rs` beside a `mod.rs` — declared
`#[cfg(test)] mod tests;`. Integration tests stay under each crate's
`tests/`.

## skepd

skepd is layered; imports point down. Its layers, and those of
`skep-media` and `skep-core`, are named in `ARCHITECTURE.md` §Rules that
hold across files. Each crate's `tests/it/tidy.rs` holds which module
stands in which layer, and checks it.

## Commits and comments

Commit messages and doc comments follow `CONTRIBUTING.md`: the commit
convention, the body that states the problem first, and the citation of
the design rule a change implements.
