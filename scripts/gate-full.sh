#!/usr/bin/env bash
# gate-full — THE GATE OF RECORD. Every test in the workspace, including
# the #[ignore = "timing test - gate-full only"] partition, no fail-fast:
# a partial gate hid seven red targets for three rounds, so round close
# and nightly run THIS script end to end and read every red it reports.
# The `full` profile adds a per-test termination timeout so a hung daemon
# test fails WITH ITS NAME instead of wedging the gate.
set -uo pipefail
cd "$(dirname "$0")/.."

# The shipped build, checked first: skepd's library and binary alone, at
# default features, so `test-hooks` is OFF. The test run below compiles
# skepd with that feature on (the tests that reach its hooks enable it), so
# it cannot show that the daemon compiles without them; this check can, and
# a red here fails the gate before any test runs.
cargo check -p skepd --lib --bins || exit $?

# skep-signature's two builds, neither of which the test run below makes —
# every test build turns its `test-hooks` on: with no feature, the
# verify-only build the daemon links (skepd depends on it so, and its build
# holds no signer); and with `sign`, the signer a shipped client links.
cargo check -p skep-signature || exit $?
cargo check -p skep-signature --features sign || exit $?

# skep-kernel's library without `test-hooks` — every test build turns it on
# (the crate's self dev-dependency, and skepd's forward), so this is the
# build that shows the kernel below every store compiles without its test
# seam (`src/hooks.rs`).
cargo check -p skep-kernel --lib || exit $?

# skep-kernel's docs as they ship, without `test-hooks`, for skep-blobs'
# reason: a shipped doc that linked a gated item would resolve with the
# feature on and break here, so the crate names one by code span, never by
# link.
RUSTDOCFLAGS="-D rustdoc::broken_intra_doc_links" \
    cargo doc -p skep-kernel --lib --no-deps --document-private-items || exit $?

# skep-arrangement's library without `test-hooks` — every test build turns
# the feature on (the crate's self dev-dependency, and skep-retrieval's), so
# this is the build that shows the store compiles without `seat_link`,
# whatever the daemon's graph holds.
cargo check -p skep-arrangement --lib || exit $?

# …and its docs as they ship, without `test-hooks`, private links denied too,
# for skep-content's reason: `stage_seat_link`'s doc names `seat_link` by code
# span, never by link — without the feature no `seat_link` exists for a link
# to reach — and a public card names a crate-private item by code span as
# well. The crate-private cards link each other by path, so a move inside the
# crate that strands a link fails here rather than in a reader's hands.
RUSTDOCFLAGS="-D rustdoc::broken_intra_doc_links -D rustdoc::private_intra_doc_links" \
    cargo doc -p skep-arrangement --lib --no-deps --document-private-items || exit $?

# Every crate's doctests, which no nextest run reaches, and a doctest the gate
# never runs pins nothing. Most are `compile_fail` pairs that pin the seals a
# foreign crate meets: on skep-arrangement's `Ispan` and `M5Rec`, on
# skep-namespace's `M3Rec` — `Allocation`'s private fields against a write
# (E0616) and a literal (E0451), `Principal`'s against a write (E0616), the
# node variant's (E0639) and the type's (E0004) — and on skep-client's answer
# of the check for secrets, which only that check makes. One run of the whole
# workspace, so a crate that gains its first doctest is in it with no line
# added here.
cargo test --workspace --doc || exit $?

# skep-namespace's fail-stops in release, which no debug run can tell from a
# `debug_assert`: M3's fold holds every allocation to its chain's next
# ordinal on every build, and its range mint refuses a range of nothing on
# every build, so a check that turned debug-only would pass every debug test
# and fail here. Only the tests named `fail_stops` run: the suite's heap-cost
# tests count the heap bytes a call asks for, which an optimized build may
# elide (`GlobalAlloc`'s own docs), so those counts are a debug build's to
# pin.
cargo nextest run -p skep-namespace --release --profile full -E 'test(/fail_stops/)' || exit $?

# skep-content's library without `test-hooks` — every test build turns it on
# (the crate's self dev-dependency, and skep-retrieval's), so this is the
# build that shows the store compiles without `write` and without the two
# crate edges only it takes.
cargo check -p skep-content --lib || exit $?

# …and its docs as they ship, without `test-hooks`, private links denied
# too. A shipped doc names `write` by code span, never by link: without the
# feature no `write` exists for a link to reach. A public doc names a private
# codec item (`Key`, `in_tumbler_order`, `entry_by_entry`) by code span too:
# a link to one resolves here, where private items are documented, and
# breaks in the docs a dependent's `cargo doc` renders without them. The
# crate is in no `--all-features` doc build below: the feature adds the
# `ops` module, whose doc links nothing, and `write`, which is
# `#[doc(hidden)]`, and rustdoc checks no link in a hidden item's doc.
RUSTDOCFLAGS="-D rustdoc::broken_intra_doc_links -D rustdoc::private_intra_doc_links" \
    cargo doc -p skep-content --lib --no-deps --document-private-items || exit $?

# …and its suite in release. Every other run here is a debug build, and two
# of M4's checks are debug assertions, so what M4 does without them is
# reached only here: the fold keeps a stored value where a debug build
# panics, and both write doors take an address the routing assertion would
# stop — `stage_write` stages it as given, and `write` writes it, or reaches
# its `.expect` when it has no document.
cargo nextest run -p skep-content --release --profile full || exit $?

# skep-links' library without `test-hooks` — every test build turns it on
# (the crate's self dev-dependency), so this is the build that shows the
# link store compiles without its test seam: the reads that lend a suite the
# slice's own parts, and the door that takes a slice apart to be weighed. A
# library function that reached one would pass every test and fail here. No
# shipped doc names a seam item — each is `#[doc(hidden)]` — so the crate
# takes no doc build without the feature.
cargo check -p skep-links --lib || exit $?

# skep-blobs' library without `test-hooks` — every test build turns it on
# (the crate's self dev-dependency, and skepd's), so this is the build that
# shows the store compiles without its test seam (`src/store/hooks.rs`).
cargo check -p skep-blobs --lib || exit $?

# skep-blobs' docs as they ship, without `test-hooks`: the intra-doc check
# below builds with `--all-features`, where a shipped doc's link to a
# test-only item resolves; here it does not, so the crate names one by code
# span, never by link.
RUSTDOCFLAGS="-D rustdoc::broken_intra_doc_links" \
    cargo doc -p skep-blobs --lib --no-deps --document-private-items || exit $?

# skep-media's library without `test-hooks` — every test build turns it on
# (the crate's self dev-dependency, and skepd's forward), so this is the
# build that shows the media resource compiles without its test seam: the
# walk and stream holds, the prune hold, the gate's clock, free-space and
# limits overrides, the index's report and counts, the pools' `try_hold`.
cargo check -p skep-media --lib || exit $?

# …and its docs as they ship, without `test-hooks`, for skep-blobs' reason:
# a shipped doc that linked a gated item would resolve under
# `--all-features` below and break here, so the crate names one by code
# span, never by link.
RUSTDOCFLAGS="-D rustdoc::broken_intra_doc_links" \
    cargo doc -p skep-media --lib --no-deps --document-private-items || exit $?

# skep-core's library without `test-hooks` — every test build turns it on
# (the crate's self dev-dependency, and skepd's forward), so this is the
# build that shows the daemon's core compiles without its test seam: the
# feed walk's hold and fault, the head writer's clock and refusal, the
# feed's and the attest store's failure arms, the lines said.
cargo check -p skep-core --lib || exit $?

# …and its docs as they ship, without `test-hooks`, for skep-blobs' reason:
# a shipped doc that linked a gated item would resolve under
# `--all-features` below and break here, so the crate names one by code
# span, never by link.
RUSTDOCFLAGS="-D rustdoc::broken_intra_doc_links" \
    cargo doc -p skep-core --lib --no-deps --document-private-items || exit $?

# skep-util, the support crate below skepd and the media crate: `std` and
# `serde_json` alone, no feature. The test run below builds it as a member,
# but only after every check above has passed and inside the one long run;
# checked alone here, a red in the crate every daemon build starts with
# fails the gate before any test runs.
cargo check -p skep-util || exit $?

# skep-cell, the cell's one parser beneath the media crate and the client:
# `serde_json` and skep-util alone, no feature. Checked alone here for the
# same reason.
cargo check -p skep-cell || exit $?

# skep-resolve's library without the signer — every test build turns
# skep-signature's `sign` on (the crate's own dev-dependency, and in the
# workspace's builds skep-mcp's dependency, skep-client's default `acting`
# feature and skepd's dev-dependency), so this is the build that shows the
# verify-only library a client embeds compiles with no signer in it.
cargo check -p skep-resolve --lib || exit $?

# skep-search, the search index a client embeds: skep-address and the two
# Unicode crates alone, no feature. The test run below builds it as a
# member, but only after every check above has passed and inside the one
# long run; checked alone here, a red in the crate the shell will link
# fails the gate before any test runs.
cargo check -p skep-search || exit $?

# skep-client's two halves and skep-cli's two binaries without `tls`, none
# of which the full run below makes: the READING half alone (`acting` off —
# no signer, no store, no ceremony: what a daemon embedding the dialer would
# take), the ACTING half explicitly, the SEARCH half — `search`, default-off,
# the shell's feed consumer over skep-search, which the test run below
# compiles only through the crate's self dev-dependency — the MERGE half and
# the TREE half, `merge` and `tree`, each default-off and each alone here,
# where the test run compiles them together — and BOTH binaries
# of skep-cli without `tls`: `skep`, whose sidecar image is built
# `--no-default-features --bin skep` (the `--bin` keeps the dev binary out
# of the image, which `tests/it/dev.rs` holds), and `skep-dev`, which needs
# none of `tls`.
cargo check -p skep-client --lib --no-default-features || exit $?
cargo check -p skep-client --lib --features acting || exit $?
cargo check -p skep-client --lib --features search || exit $?
cargo check -p skep-client --lib --features merge || exit $?
cargo check -p skep-client --lib --features tree || exit $?
cargo check -p skep-cli --bins --no-default-features || exit $?

# skep-cli's `dev-hooks` build, which no test run below makes at the
# default features: `skep-dev serve --own` with the daemon in-process and
# its fault doors. And THE ISOLATION PROOF beside it: the dependency tree
# of skep-cli at no feature — the sidecar's `--bin skep` build — names no
# `skepd`, so the shipped binary links no test-hooks daemon; a `skepd`
# line here is a red before any test runs.
cargo check -p skep-cli --bins --features dev-hooks || exit $?
if cargo tree -p skep-cli --no-default-features -e normal --prefix none | grep -q '^skepd '; then echo "gate-full: skep-cli at no feature depends on skepd — the sidecar build would link the daemon"; exit 1; fi

# The feature edges the full run below never compiles: `client` is
# default-off, and `observe` is on in every test build. The notebook build
# (`client` on); the build without the dump route (`observe` off), its
# library and binary and then every target; and, with every feature on, the
# tests whose answers turn on `client`.
cargo check -p skepd --lib --bins --features client || exit $?
cargo check -p skepd --lib --bins --no-default-features || exit $?
cargo check -p skepd --all-targets --no-default-features || exit $?
cargo nextest run -p skepd --all-features --profile full \
    -E 'test(/^client::/) | test(/^cors::/) | test(/the_death_signal_rides_exactly_the_documented_routes$/) | test(/the_route_set_agrees_across_preflight_dispatch_and_refusal$/)' \
    || exit $?

# Every intra-doc link in skepd, skep-core, skep-media, skep-signature,
# skep-resolve, skep-search, skep-blobs, skep-util, skep-cell,
# skep-registry and skep-http resolves —
# a private item's too, and a link resolves only where its module could
# name the target in code, so a narrowing that strands a link fails here
# rather than in a reader's hands. skep-search's docs link its three
# modules' items through the crate root's re-exports, which this build is
# what holds together; skep-registry's docs, the crate's map, link across
# its three private modules and to their crate-private items, which a
# rename strands without a word from the compiler; skep-http's map links
# its two private modules' items through the root's re-exports the same way.
RUSTDOCFLAGS="-D rustdoc::broken_intra_doc_links" \
    cargo doc -p skepd -p skep-core -p skep-media -p skep-signature -p skep-resolve -p skep-search -p skep-blobs -p skep-util -p skep-cell -p skep-registry -p skep-http --lib --no-deps --document-private-items --all-features \
    || exit $?

# skep-provision's binary without `test-hooks` — every test build turns it on
# (the crate's self dev-dependency), so this is the build that shows the
# binary `release-pack.sh` ships compiles without its two fakes; the doc
# build below type-checks no function body. Run, it refuses the two fakes'
# flags as unknown arguments, exit 2, and its usage names neither — what
# `src/args/tests.rs` cannot show, every build of it having the feature on.
# The output is held and matched whole, never piped to an early-exiting
# `grep -q`, whose broken pipe `pipefail` would read as no match.
cargo check -p skep-provision --bins || exit $?
for flag in --docker-fake --mailer-fake; do
    out=$(cargo run -q -p skep-provision -- serve --state-dir /nonexistent --reply-to o@x "$flag" x 2>&1); code=$?
    if [ "$code" -ne 2 ] || [[ $out != *"serve: unknown argument '$flag'"* ]]; then
        echo "gate-full: skep-provision without test-hooks did not refuse $flag (exit $code)"; exit 1
    fi
done
usage=$(cargo run -q -p skep-provision -- --help) || exit $?
if [[ $usage == *fake* ]]; then echo "gate-full: skep-provision's shipped usage names a fake flag"; exit 1; fi
# …and THE NO-SIGNER PROOF beside it: that build's own feature resolution
# links skep-signature with no feature — its verify alone, for the record's
# all-halves decode — so the binary holds no signer (AUTH-2.89, I1). Each
# package's line carries its resolved features after the `|`; the tree is
# held, then read line by line.
tree=$(cargo tree -p skep-provision -e normal --prefix none -f '{p}|{f}') || exit $?
while IFS= read -r line; do
    case $line in
        'skep-signature v'*'|'?*) echo "gate-full: skep-provision's shipped build links skep-signature with features ${line##*|}"; exit 1 ;;
    esac
done <<< "$tree"

# skep-provision, a binary alone, cannot join a `--lib` line; its module
# docs link across its modules through `main.rs`'s `mod` tree.
RUSTDOCFLAGS="-D rustdoc::broken_intra_doc_links" \
    cargo doc -p skep-provision --bins --no-deps --document-private-items || exit $?

# skep-mcp's binary as `release-pack.sh` builds it (`-p skep-mcp`): every
# test build compiles it against a skep-client with `test-hooks` on (the
# suite's dev-dependency), and the workspace run below with `merge` on too
# (skep-client's self dev-dependency, skep-cli's dependency), so no test
# run compiles the adapter that ships, and a `src` use of either feature's
# items would pass every one of them and fail at release. This check
# compiles it with the features it ships with. Its docs, like
# skep-provision's, link across its modules through `main.rs`'s `mod`
# tree, which no `--lib` line reaches.
cargo check -p skep-mcp --bins || exit $?
RUSTDOCFLAGS="-D rustdoc::broken_intra_doc_links" \
    cargo doc -p skep-mcp --bins --no-deps --document-private-items || exit $?

# --run-ignored all re-admits the #[ignore] timing partition. One test is
# excluded BY NAME, not by ignore-ness: hazard G (disk exhaustion) is
# env-gated by its owners (hdiutil, mount rights, macOS only — "run it
# explicitly"), and this gate preserves that ruling. Any FUTURE #[ignore]
# lands in this gate by default — deliberate: an ignore that should not be
# run at round close must be excluded here, visibly.
cargo nextest run --workspace --profile full --run-ignored all \
    -E 'not (package(skepd) & test(=hazard::g_disk_exhaustion_stops_acks_before_durability))'
exit $?
