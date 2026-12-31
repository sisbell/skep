//! T7 — THE SNIPPET: byte for byte the deployment notes' block for `alice`
//! under `skep.host`, tabs included; its health pattern naming the account the
//! dark claim founds; every occurrence substituted for another name and
//! another suffix; written whole by rename, one file and no temp file left; an
//! unwritable directory an error, and the start's probe of the write leaving
//! nothing; whether it stands, the removal, the reload and the rebuild's
//! read of the directory; and the proxy's version, held to the lowest that fits,
//! which `RUNBOOK.md` §10 names.

use super::*;
use crate::docker::fake::{line, FakeDocker};
use crate::scratch::Scratch;

/// THE NOTES' BLOCK, as a LITERAL: `_designs/deployment-notes.md` §4a, "One
/// board's snippet", `/etc/caddy/boards/alice.caddy` — from `@alice host
/// alice.skep.host` to its closing brace, each indent a TAB as the notes
/// write it, a line break ending every line.
const ALICE: &str = "@alice host alice.skep.host\n\
handle @alice {\n\
\treverse_proxy alice:8642 {\n\
\t\t# AUTH-4.57 (d): the route stands only while /health answers\n\
\t\t# the pair \u{2014} claimant not null AND local_trust false\n\
\t\thealth_uri /health\n\
\t\thealth_interval 10s\n\
\t\thealth_timeout 5s\n\
\t\thealth_status 200\n\
\t\thealth_body `\"claimant\":\"1\\.0\\.1\",\"local_trust\":false`\n\
\t\t# GET /events: no response buffering (media setting 2)\n\
\t\tflush_interval -1\n\
\t}\n\
}\n";

fn name(n: &str) -> Name {
    Name::parse(n.as_bytes()).expect("a name")
}

/// A suffix by the grammar.
fn domain(text: &str) -> Domain {
    Domain::parse(text).expect("a domain")
}

/// The directory's file names, sorted.
fn listing(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir).expect("the directory").map(|e| e.expect("an entry").file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    names
}

/// T7: THE SNIPPET FOR `alice` UNDER `skep.host` IS THE NOTES' BLOCK, BYTE
/// FOR BYTE.
#[test]
fn the_snippet_is_the_notes_block_byte_for_byte() {
    assert_eq!(snippet(&name("alice"), &domain("skep.host")), ALICE);
    assert_eq!(snippet(&name("alice"), &domain("skep.host")).matches('\t').count(), 20, "the notes' tabs");
}

/// THE PROXY's PATTERN NAMES THE ACCOUNT THE DARK CLAIM FOUNDS: the
/// snippet's `health_body` holds the claimant to `sidecar::ACCOUNT`, the
/// account the dark claim's read holds every board this flow makes to — so
/// the flow's own `/health` guard, which takes any claimant, and the
/// proxy's narrower pattern agree on every such board.
#[test]
fn the_proxys_pattern_names_the_account_the_dark_claim_founds() {
    let escaped = crate::sidecar::ACCOUNT.replace('.', "\\.");
    let text = snippet(&name("alice"), &domain("skep.host"));
    assert!(text.contains(&format!("\thealth_body `\"claimant\":\"{escaped}\",\"local_trust\":false`\n")), "{text}");
}

/// T7: ANOTHER NAME SUBSTITUTES EVERY OCCURRENCE — the matcher, the
/// handle, the host and the upstream — and another suffix the host's.
#[test]
fn another_name_and_suffix_substitute_every_occurrence() {
    let bob = snippet(&name("bob"), &domain("skep.host"));
    assert_eq!(bob, ALICE.replace("alice", "bob"));
    assert!(!bob.contains("alice"));
    assert_eq!(bob.matches("bob").count(), 4);
    let elsewhere = snippet(&name("alice"), &domain("example.org"));
    assert_eq!(elsewhere, ALICE.replace("alice.skep.host", "alice.example.org"));
}

/// T7: THE WRITE leaves EXACTLY ONE FILE — `<name>.caddy`, the snippet,
/// readable by all — and no temp file; a second write replaces it whole.
#[test]
fn the_write_leaves_one_file_and_no_temp_file() {
    let dir = Scratch::new();
    write(dir.path(), &name("alice"), &domain("skep.host")).expect("written");
    assert_eq!(listing(dir.path()), vec!["alice.caddy"]);
    assert_eq!(fs::read_to_string(snippet_path(dir.path(), &name("alice"))).expect("the snippet"), ALICE);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(snippet_path(dir.path(), &name("alice"))).expect("its mode").permissions().mode() & 0o777, 0o644);
    }
    write(dir.path(), &name("alice"), &domain("example.org")).expect("written again");
    assert_eq!(listing(dir.path()), vec!["alice.caddy"]);
    assert!(fs::read_to_string(snippet_path(dir.path(), &name("alice"))).expect("the snippet").contains("alice.example.org"));
}

/// T7: A DIRECTORY THAT CANNOT BE WRITTEN is an error — the flow's failed
/// step — and leaves no file.
#[cfg(unix)]
#[test]
fn an_unwritable_directory_is_an_error() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Scratch::new();
    let boards = dir.path().join("boards");
    fs::create_dir(&boards).expect("the snippet directory");
    fs::set_permissions(&boards, fs::Permissions::from_mode(0o555)).expect("read-only");
    assert!(write(&boards, &name("alice"), &domain("skep.host")).is_err());
    fs::set_permissions(&boards, fs::Permissions::from_mode(0o700)).expect("writable again");
    assert!(listing(&boards).is_empty());
    assert!(write(dir.path().join("absent").as_path(), &name("alice"), &domain("skep.host")).is_err(), "a directory that does not stand");
}

/// THE PROBE AT START: a directory the service cannot write is the probe's
/// error — the start's refusal, never a board's failed step — and one it can
/// write takes the probe and is left as it was, no probe and no temp file;
/// a probe a stop left behind is no board's, never routed, and the next
/// probe replaces it.
#[cfg(unix)]
#[test]
fn the_probe_tries_the_write_and_leaves_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Scratch::new();
    let boards = dir.path().join("boards");
    fs::create_dir(&boards).expect("the snippet directory");
    fs::set_permissions(&boards, fs::Permissions::from_mode(0o555)).expect("read-only");
    assert!(probe(&boards).is_err(), "a directory the service cannot write");
    fs::set_permissions(&boards, fs::Permissions::from_mode(0o700)).expect("writable again");
    assert!(listing(&boards).is_empty());
    probe(&boards).expect("a directory the service can write");
    assert!(listing(&boards).is_empty(), "the probe left behind");
    fs::write(boards.join(PROBE), b"a stop's leftover").expect("a leftover probe");
    assert!(routed(&boards).expect("read").is_empty(), "a leftover probe routed");
    probe(&boards).expect("over a leftover");
    assert!(listing(&boards).is_empty(), "the leftover left behind");
    assert!(probe(dir.path().join("absent").as_path()).is_err(), "a directory that does not stand");
}

/// A SNIPPET STANDS from its write until its removal: not before its
/// write, then after it, and not after its removal — another name's
/// snippet standing for none of it.
#[test]
fn a_snippet_stands_from_its_write_until_its_removal() {
    let dir = Scratch::new();
    write(dir.path(), &name("bob"), &domain("skep.host")).expect("bob's snippet");
    assert!(!stands(dir.path(), &name("alice")).expect("read"));
    write(dir.path(), &name("alice"), &domain("skep.host")).expect("written");
    assert!(stands(dir.path(), &name("alice")).expect("read"));
    remove(dir.path(), &name("alice")).expect("removed");
    assert!(!stands(dir.path(), &name("alice")).expect("read"));
    assert!(stands(dir.path(), &name("bob")).expect("read"));
}

/// The removal answers whether a snippet stood: `true` where one did,
/// `false` after; the reload is one call through the runner.
#[test]
fn a_removal_answers_whether_one_stood_and_a_reload_is_one_call() {
    let dir = Scratch::new();
    write(dir.path(), &name("alice"), &domain("skep.host")).expect("written");
    assert!(remove(dir.path(), &name("alice")).expect("removed"));
    assert!(!remove(dir.path(), &name("alice")).expect("nothing to remove"));
    assert!(listing(dir.path()).is_empty());
    let fake = FakeDocker::parse(&line("caddy_reload", None, 0, "", "")).expect("a script");
    assert!(reload(&fake).expect("an answer").success());
    fake.assert_done();
}

/// THE VERSION: what `caddy version` prints, of each kind that a Caddy prints,
/// told older than the lowest that fits, not older, or as no version.
#[test]
fn a_proxys_version_is_held_to_the_lowest_that_fits() {
    for fits in ["v2.10.0 h1:fonubSaQKF1YANl8TXqGcn4IbIRUDdfAkpcsfI/vX5U=\n", "v2.11.9", "2.10.2\n", "v2.11.9+custom", "v2.11.0-beta.1", "v3.0.0", "v2.100.0"] {
        assert!(matches!(version(fits.as_bytes()), Version::Fits(_)), "{fits}");
    }
    for older in ["v2.9.1 h1:OEYiZ7DbCzAWVb6TNEkjRcSCRGHVoZsJinoDR/n9oaY=\n", "2.6.2", "v2.10.0-beta.4", "v1.0.4", "v0.11.5"] {
        assert!(matches!(version(older.as_bytes()), Version::Older(_)), "{older}");
    }
    for unnamed in ["", "(devel)\n", "unknown", "v2.10", "2.x.0", "\u{fffd}"] {
        assert!(matches!(version(unnamed.as_bytes()), Version::Unnamed(_)), "{unnamed}");
    }
    assert_eq!(version(b"v2.9.1 h1:x\n"), Version::Older("2.9.1".into()), "as it is said, with no `v` and no sum");
}

/// The RUNBOOK's step 1 names the lowest Caddy, and the client names it where it
/// refuses a server: each the one this service holds its proxy to.
#[test]
fn the_runbook_and_the_client_name_the_lowest_caddy() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for (file, words) in [("RUNBOOK.md", format!("Caddy {} or later", lowest())), ("crates/skep-client/src/dial.rs", format!("Caddy to {} or later", lowest())), ("crates/skep-cli/src/shared.rs", format!("by itself from {} on", lowest()))] {
        assert!(fs::read_to_string(root.join(file)).expect("read").contains(&words), "{file}: `{words}`");
    }
}

/// THE ROUTED NAMES: each `<name>.caddy` regular file whose stem is a name
/// in the grammar, sorted; a temp file, another file, a directory, a link
/// and a stem out of the grammar passed over — the directory and a link to a
/// snippet though [`stands`] finds each standing, where a link to nothing
/// does not stand.
#[test]
fn only_a_snippet_file_whose_stem_is_a_name_is_routed() {
    let dir = Scratch::new();
    for file in ["bob.caddy", "alice.caddy", "alice.caddy.tmp", "README", "Upper.caddy", "-x.caddy", "a.b.caddy"] {
        fs::write(dir.path().join(file), b"").expect("a file");
    }
    fs::create_dir(dir.path().join("carol.caddy")).expect("a directory");
    assert!(stands(dir.path(), &name("carol")).expect("read"), "a directory stands");
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(dir.path().join("bob.caddy"), dir.path().join("dan.caddy")).expect("a link to a snippet");
        symlink(dir.path().join("nowhere.caddy"), dir.path().join("eve.caddy")).expect("a link to nothing");
        assert!(stands(dir.path(), &name("dan")).expect("read"), "a link to a snippet stands");
        assert!(!stands(dir.path(), &name("eve")).expect("read"), "a link to nothing does not stand");
    }
    assert_eq!(routed(dir.path()).expect("read"), vec![name("alice"), name("bob")]);
}
