//! T13: one post provisioned on the test's own thread, a worker's one turn.
//!
//! The turn is `Service::run_next`'s: (a) the whole flow, call by call, to
//! the snippet, the live status, its page the reply, the invite spent and one
//! mail sent after the status turned live, its lines carrying their figures —
//! the invite's issue date, the time waited and the posts behind, the
//! `/health` wait's bound, the time the steps took, the mails ahead of the
//! hand-over — and an anchorless record's page and mail carrying the
//! anchorless sentence, an anchored one's none; (b) the decision table, one
//! case per failing step as the provisioning record §5.2 tabulates it, a
//! failed claim run's row taking the container its `docker run` may leave —
//! the dark claim's every refusal, a shape the read refuses among them, and
//! the claim run's own removal refused after a claim — each that made a run
//! reading its last lines before removing it, removing what was made for the
//! name and nothing for any other, then, where anything was made, looking at
//! what stands and saying done, the snippet absent, the reload called where
//! the snippet was written, the status D-8, the invite still issued and no
//! mail; a failed run's last lines logged above its removal, which takes them
//! with it, the last `/health` body's pair named where the wait gave up, and
//! the wait never a minute unsaid — its bound as it begins, its progress every
//! fifteenth try; (c) a cleanup's removal failing — a docker call's or the
//! snippet's — logged, and the look after the removals naming what stands, the
//! name left taken; a refused `rm -f` of a run that never stood, and a
//! cleanup's reload failing, each logged as itself, the look finding nothing
//! standing; a snippet whose write failed after its rename, removed by the
//! cleanup, the write's failure naming it by its path; step 3's second look, a
//! name taken since its post failing before anything is made; a step or a
//! cleanup that panics, costing its post alone and never the worker; the dark
//! claim's retry, thirty tries two seconds apart, its last exit 4 past them the
//! step's failure; the `/health` wait given up, logged by its bound, the time
//! into it, its last try's exit and its stderr; and every failure said with the
//! time its steps took. Beside them, T12's flow half: no send before live, an
//! outage with the status live throughout, and no mail where none is
//! configured.

use std::sync::atomic::{AtomicBool, Ordering};

use super::*;
use crate::docker::Call;
use crate::invites::InviteState;
use crate::sender::fake::messages;

/// A proxy that the start could not ask is asked before each board, and nothing
/// is made until it has answered with a Caddy that fits.
///
/// The start's question finds the container stopped, and the start stands. The
/// first post finds it stopped still, the second an old Caddy: each fails at the
/// proxy's version with no volume made and its invite issued. The third finds one
/// that fits and is made; the fourth asks no more.
#[test]
fn no_board_is_made_until_a_proxy_that_did_not_answer_fits() {
    let made = |name: &str| {
        [
            inspects(name),
            line("volume_create", Some(name), 0, "", ""),
            line("run_claim", Some(name), 0, "", ""),
            line("sidecar_claim", Some(name), 0, SIX, ""),
            line("rm_force", Some(name), 0, "", ""),
            line("run_serving", Some(name), 0, "", ""),
            line("health", Some(name), 0, PAIRED, ""),
        ]
        .concat()
    };
    let stopped = line("caddy_version", None, 1, "", "Error response from daemon: container caddy is not running\n");
    let script = [
        stopped.clone(),
        stopped,
        line("caddy_version", None, 0, "v2.9.1 h1:x=\n", ""),
        line("caddy_version", None, 0, "v2.10.0 h1:x=\n", ""),
        line("caddy_reload", None, 0, "", ""),
        line("caddy_reload", None, 0, "", ""),
        inspects("alice"),
        inspects("bob"),
        inspects("carol"),
        made("carol"),
        inspects("dave"),
        made("dave"),
    ]
    .concat();
    let rig = rig(&script, None);
    assert_eq!(rig.service.ask_the_proxy(), Ok(()), "a proxy that does not answer refuses no start");
    assert!(rig.logged("proxy: Caddy's version could not be read; no board is made until it answers with 2.10.0 or later (RUNBOOK §10 step 1)"), "{:?}", rig.log());
    for (name, live) in [("alice", false), ("bob", false), ("carol", true), ("dave", true)] {
        let code = rig.invite();
        let token = rig.admitted(name, &code);
        assert!(rig.service.run_next());
        assert_eq!(matches!(rig.service.status(&token), Some(Shown::Live(_))), live, "{name}: {:?}", rig.log());
        assert_eq!(lookup(&rig.state_dir, &code).expect("read").expect("held").issued(), !live, "{name}");
        assert_eq!(rig.log().iter().any(|l| l.starts_with(&format!("{name}: FAILED at the proxy's version"))), !live, "{name}: {:?}", rig.log());
    }
    assert!(rig.log().iter().any(|l| l.starts_with("bob: the proxy runs Caddy 2.9.1, which cannot make the quantum-safe connection")), "{:?}", rig.log());
    let calls = rig.fake.said();
    assert!(!calls.iter().any(|c| c == "volume_create alice" || c == "volume_create bob"), "{calls:?}");
    rig.fake.assert_done();
}

/// T13 (a): the whole flow runs every step, in order.
///
/// The post's two inspects; then the worker's two inspects, `volume_create`,
/// `run_claim`, `sidecar_claim` with the record trimmed on its stdin,
/// `rm_force`, `run_serving`, `health` once per try, `caddy_reload`, in that
/// order and no other call; the snippet on disk; the status live, its page
/// the reply; the invite spent; one mail sent, to the invite's address, after
/// the status turned live, its body the page's text; the log saying the
/// post's admission with its invite's issue date, its taking with the time it
/// waited and the posts behind it, the `/health` wait's bound and the try
/// that paired, its end with the time its steps took, and the mail's
/// hand-over with the mails ahead of it, between the live line and the mail's
/// first try; and no record byte, address, code or token in the log.
#[test]
fn the_whole_flow_runs_every_step_in_order() {
    let script = [
        inspects("alice"),
        inspects("alice"),
        line("volume_create", Some("alice"), 0, "alice\n", ""),
        line("run_claim", Some("alice"), 0, "c0ffee\n", ""),
        line("sidecar_claim", Some("alice"), 0, SIX, TALK),
        line("rm_force", Some("alice"), 0, "alice\n", ""),
        line("run_serving", Some("alice"), 0, "beef\n", ""),
        line("health", Some("alice"), 1, "", "the board did not answer\n"),
        line("health", Some("alice"), 0, PAIRED, ""),
        line("caddy_reload", None, 0, "", ""),
    ]
    .concat();
    let rig = rig(&script, Some(Vec::new()));
    let code = rig.invite();
    let token = rig.admitted("alice", &code);
    assert_eq!(rig.service.status(&token), Some(Shown::BeingMade));
    assert!(rig.service.run_next());
    assert!(!rig.service.run_next(), "one post, one turn");
    rig.fake.assert_done();
    assert_eq!(
        rig.fake.said(),
        said(&[
            "volume_inspect alice",
            "container_inspect alice",
            "volume_inspect alice",
            "container_inspect alice",
            "volume_create alice",
            "run_claim alice",
            "sidecar_claim alice",
            "rm_force alice",
            "run_serving alice",
            "health alice",
            "health alice",
            "caddy_reload",
        ])
    );
    let trimmed = record(true).trim_end().to_owned();
    assert_eq!(rig.fake.calls()[6].input.as_deref(), Some(trimmed.as_bytes()), "the record, trimmed, on the sidecar's stdin");
    assert_eq!(fs::read_to_string(rig.snippet("alice")).expect("the snippet"), crate::caddy::snippet(&Name::parse(b"alice").expect("a name"), &suffix()));
    let status_url = crate::pages::status_url(&suffix(), &token);
    let page = reply::text("https://alice.skep.host", false, &status_url);
    assert_eq!(rig.service.status(&token), Some(Shown::Live(page.clone())));
    assert!(matches!(lookup(&rig.state_dir, &code).expect("read").expect("held").state, InviteState::Spent { ref name, .. } if name == "alice"));
    assert_eq!(rig.probe.seen.lock().unwrap().as_slice(), [Some(Shown::Live(page.clone()))], "one send, made with the status already live");
    let mail = messages(&rig.dir.path().join("mail.log")).expect("the mail log");
    assert_eq!(mail.len(), 1);
    assert!(mail[0].starts_with("To: person@example.com\nFrom: noreply@skep.host\nReply-To: owner@skep.host\nSubject: Your board is live\n"));
    assert!(mail[0].ends_with(&format!("\n\n{page}")), "the mail's body is the page's text");
    for logged in [
        "alice: sidecar: payload entry: 9f86d081884c7d65 anchor=true label=(none)",
        "alice: sidecar: the genesis stands: committed",
        "alice: health: waiting for the pair, at most 60 tries 1000 ms apart",
        "alice: the invite is spent",
        "alice: mail: handed to the sender, 0 ahead of it",
        "alice: mail: sent at try 1 of 7",
    ] {
        assert!(rig.logged(logged), "{logged}: {:?}", rig.log());
    }
    // The lines that carry a time: each by its fixed parts, the time between.
    for (opening, closing) in [
        ("alice: admitted; 1 waiting; its invite issued ", ""),
        ("alice: taken by a worker ", " ms after its admission; 0 still waiting"),
        ("alice: health: the pair answered at try 2 of 60, ", " ms into the wait"),
        ("alice: LIVE at https://alice.skep.host, ", " ms after a worker took the post"),
    ] {
        assert!(rig.logged_around(opening, closing), "{opening}…{closing}: {:?}", rig.log());
    }
    let log = rig.log();
    let at = |opening: &str| log.iter().position(|l| l.starts_with(opening)).unwrap_or_else(|| panic!("{opening}: {log:?}"));
    assert!(
        at("alice: LIVE at ") < at("alice: mail: handed to the sender") && at("alice: mail: handed to the sender") < at("alice: mail: sent at"),
        "the hand-over said after live and before the mail's first try: {log:?}"
    );
    let log = log.join("\n");
    for never in [code.as_str(), token.as_str(), "person@example.com", "9f9f9f9f", "skep-enroll"] {
        assert!(!log.contains(never), "the log carries {never:?}: {log}");
    }
}

/// The anchorless fact reaches the person.
///
/// A post whose record carries no anchor-flagged entry —
/// `skep keygen --payload`'s — goes live with the anchorless sentence
/// (AUTH-5.62) on its status page and in its mail, the two one text, and an
/// anchored post's carry none: the record's own fact, carried from the post
/// through the book to the page and the mail.
#[test]
fn an_anchorless_records_page_and_mail_carry_the_anchorless_sentence() {
    for anchor in [false, true] {
        let script = [
            inspects("alice"),
            inspects("alice"),
            to_the_serving_run(),
            line("run_serving", Some("alice"), 0, "", ""),
            line("health", Some("alice"), 0, PAIRED, ""),
            line("caddy_reload", None, 0, "", ""),
        ]
        .concat();
        let rig = rig(&script, Some(Vec::new()));
        let token = rig.post("alice", &record(anchor), rig.invite().as_str()).expect("admitted");
        assert!(rig.service.run_next());
        rig.fake.assert_done();
        let page = reply::text("https://alice.skep.host", !anchor, &crate::pages::status_url(&suffix(), &token));
        assert_eq!(page.contains(crate::strings::ANCHORLESS.text), !anchor, "the reply for anchor {anchor}");
        assert_eq!(rig.service.status(&token), Some(Shown::Live(page.clone())), "the status page, anchor {anchor}");
        let mail = messages(&rig.dir.path().join("mail.log")).expect("the mail log");
        assert_eq!(mail.len(), 1, "anchor {anchor}");
        assert!(mail[0].ends_with(&format!("\n\n{page}")), "the mail, anchor {anchor}: {}", mail[0]);
    }
}

/// One case of the decision table.
///
/// It holds its name, the script its worker runs through the failure, the
/// cleanup and the look after it, the calls that follow the four inspects,
/// whether the reload is called, and what the case does to the rig before
/// the worker's turn.
struct Case {
    what: &'static str,
    script: String,
    calls: Vec<&'static str>,
    reloads: bool,
    before: fn(&Rig),
}

fn nothing(_: &Rig) {}

#[cfg(unix)]
fn boards_read_only(rig: &Rig) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&rig.boards, fs::Permissions::from_mode(0o555)).expect("read-only");
}

fn cases() -> Vec<Case> {
    // A failure's removals of a run and the volume: the run's last lines read
    // first, then the run and the volume removed.
    let removed = || vec!["run_logs alice", "rm_force alice", "volume_rm alice"];
    // The look after a cleanup's removals: the truth asked what stands, the
    // two inspects answering nothing.
    let looked = || vec!["volume_inspect alice", "container_inspect alice"];
    let mut cases = vec![
        Case { what: "volume_create fails", script: line("volume_create", Some("alice"), 1, "", "Error response from daemon\n"), calls: vec!["volume_create alice"], reloads: false, before: nothing },
        Case {
            what: "run_claim fails",
            script: line("volume_create", Some("alice"), 0, "", "")
                + &line("run_claim", Some("alice"), 125, "", "docker: Error response from daemon: failed to create task for container\n")
                + &run_and_volume_removed()
                + &inspects("alice"),
            calls: [vec!["volume_create alice", "run_claim alice"], removed(), looked()].concat(),
            reloads: false,
            before: nothing,
        },
        Case {
            what: "sidecar_claim exits 4 past the bound",
            script: to_the_claim()
                + &(0..SIDECAR_WAIT.tries.get()).map(|_| line("sidecar_claim", Some("alice"), 4, "", "skep: the board could not be dialed\n")).collect::<String>()
                + &run_and_volume_removed()
                + &inspects("alice"),
            calls: [vec!["volume_create alice", "run_claim alice"], vec!["sidecar_claim alice"; SIDECAR_WAIT.tries.get() as usize], removed(), looked()].concat(),
            reloads: false,
            before: nothing,
        },
    ];
    for (exit_code, stdout) in [(3, ""), (1, ""), (2, ""), (0, "claimed by 1.0.1\n")] {
        cases.push(Case {
            what: match exit_code {
                3 => "sidecar_claim exits 3",
                1 => "sidecar_claim exits 1",
                2 => "sidecar_claim exits 2",
                _ => "sidecar_claim answers `claimed by` on the fresh volume",
            },
            script: to_the_claim() + &line("sidecar_claim", Some("alice"), exit_code, stdout, "skep: a halt\n") + &run_and_volume_removed() + &inspects("alice"),
            calls: [vec!["volume_create alice", "run_claim alice", "sidecar_claim alice"], removed(), looked()].concat(),
            reloads: false,
            before: nothing,
        });
    }
    cases.push(Case {
        what: "sidecar_claim answers six lines naming another account",
        script: to_the_claim() + &line("sidecar_claim", Some("alice"), 0, &SIX.replace("account 1.0.1", "account 1.0.2"), "") + &run_and_volume_removed() + &inspects("alice"),
        calls: [vec!["volume_create alice", "run_claim alice", "sidecar_claim alice"], removed(), looked()].concat(),
        reloads: false,
        before: nothing,
    });
    cases.push(Case {
        what: "the claim run's removal fails",
        script: to_the_claim()
            + &line("sidecar_claim", Some("alice"), 0, SIX, "")
            + &line("rm_force", Some("alice"), 1, "", "Error response from daemon: cannot remove container: could not kill\n")
            + &run_and_volume_removed()
            + &inspects("alice"),
        calls: [vec!["volume_create alice", "run_claim alice", "sidecar_claim alice", "rm_force alice"], removed(), looked()].concat(),
        reloads: false,
        before: nothing,
    });
    let serving = vec!["volume_create alice", "run_claim alice", "sidecar_claim alice", "rm_force alice", "run_serving alice"];
    cases.push(Case {
        what: "run_serving fails",
        script: to_the_serving_run() + &line("run_serving", Some("alice"), 125, "", "Conflict\n") + &run_and_volume_removed() + &inspects("alice"),
        calls: [serving.clone(), removed(), looked()].concat(),
        reloads: false,
        before: nothing,
    });
    cases.push(Case {
        what: "health never pairs",
        script: to_the_serving_run()
            + &line("run_serving", Some("alice"), 0, "", "")
            + &(0..HEALTH_WAIT.tries.get()).map(|_| line("health", Some("alice"), 0, UNPAIRED, "")).collect::<String>()
            + &run_and_volume_removed()
            + &inspects("alice"),
        calls: [serving.clone(), vec!["health alice"; HEALTH_WAIT.tries.get() as usize], removed(), looked()].concat(),
        reloads: false,
        before: nothing,
    });
    #[cfg(unix)]
    cases.push(Case {
        what: "the snippet's write fails",
        script: to_the_serving_run() + &line("run_serving", Some("alice"), 0, "", "") + &line("health", Some("alice"), 0, PAIRED, "") + &run_and_volume_removed() + &inspects("alice"),
        calls: [serving.clone(), vec!["health alice"], removed(), looked()].concat(),
        reloads: false,
        before: boards_read_only,
    });
    cases.push(Case {
        what: "caddy_reload fails",
        script: to_the_serving_run()
            + &line("run_serving", Some("alice"), 0, "", "")
            + &line("health", Some("alice"), 0, PAIRED, "")
            + &line("caddy_reload", None, 1, "", "Error: loading new config\n")
            + &line("caddy_reload", None, 0, "", "")
            + &run_and_volume_removed()
            + &inspects("alice"),
        calls: [serving, vec!["health alice", "caddy_reload", "caddy_reload"], removed(), looked()].concat(),
        reloads: true,
        before: nothing,
    });
    cases
}

/// T13 (b): the decision table — each failed step removes what was made.
///
/// For each failing step come the removals the record tabulates for what was
/// made, a failed claim run's taking the container its `docker run` may
/// leave by the record's own rule, in the reverse of the order made, for the
/// name alone, and then, where anything was made, the look at what stands,
/// finding nothing and saying done; the snippet absent; the reload called
/// again where the snippet was written; the status D-8; the invite still
/// issued; no mail tried.
#[test]
fn each_failed_step_removes_what_was_made_and_nothing_else() {
    for case in cases() {
        let rig = rig(&(inspects("alice") + &inspects("alice") + &case.script), Some(Vec::new()));
        let code = rig.invite();
        let token = rig.admitted("alice", &code);
        (case.before)(&rig);
        assert!(rig.service.run_next(), "{}", case.what);
        rig.fake.assert_done();
        let calls = rig.fake.said();
        assert_eq!(calls[4..], said(&case.calls)[..], "{}", case.what);
        assert!(rig.fake.calls().iter().all(|c| c.name.as_deref().is_none_or(|n| n == "alice")), "{}: a call for another name", case.what);
        assert_eq!(calls.iter().filter(|c| *c == "caddy_reload").count(), if case.reloads { 2 } else { 0 }, "{}", case.what);
        assert!(!rig.snippet("alice").exists(), "{}: the snippet stands", case.what);
        assert_eq!(rig.service.status(&token), Some(Shown::Failed), "{}", case.what);
        assert!(rig.issued(&code), "{}: the invite was spent", case.what);
        assert!(rig.probe.seen.lock().unwrap().is_empty(), "{}: a mail was tried", case.what);
        let log = rig.log().join("\n");
        assert!(log.contains("alice: FAILED at "), "{}: {log}", case.what);
        assert!(!log.contains("INCOMPLETE"), "{}: {log}", case.what);
        let looked = case.calls.ends_with(&["volume_inspect alice", "container_inspect alice"]);
        assert_eq!(rig.logged("alice: cleanup: done — nothing stands under the name"), looked, "{}: the verdict, where the look was made: {log}", case.what);
        let read = case.calls.contains(&"run_logs alice");
        assert_eq!(rig.logged("alice: cleanup: the run said nothing"), read, "{}: a run's last lines, read where one may stand: {log}", case.what);
        assert!(!log.contains(code.as_str()) && !log.contains(&token), "{}", case.what);
    }
}

/// T13 (c): a cleanup call that fails is logged, the next removal still made.
///
/// The look after the removals names what stands — the container the refused
/// `rm -f` left — so the name is left taken: a re-post meets D-4 off what
/// stands.
#[test]
fn a_failed_cleanup_call_leaves_the_name_taken_and_is_logged() {
    let script = [
        inspects("alice"),
        inspects("alice"),
        to_the_serving_run(),
        line("run_serving", Some("alice"), 125, "", ""),
        line("run_logs", Some("alice"), 0, "", ""),
        line("rm_force", Some("alice"), 1, "", "Error: cannot remove container\n"),
        line("volume_rm", Some("alice"), 0, "", ""),
        line("volume_inspect", Some("alice"), 1, "", ""),
        line("container_inspect", Some("alice"), 0, "[{}]", ""),
        line("volume_inspect", Some("alice"), 1, "", ""),
        line("container_inspect", Some("alice"), 0, "[{}]", ""),
    ]
    .concat();
    let rig = rig(&script, Some(Vec::new()));
    let first = rig.invite();
    let token = rig.admitted("alice", &first);
    assert!(rig.service.run_next());
    assert_eq!(rig.service.status(&token), Some(Shown::Failed));
    let log = rig.log().join("\n");
    assert!(log.contains("alice: cleanup: rm_force: exit 1"), "{log}");
    assert!(log.contains("alice: cleanup: rm_force: Error: cannot remove container"), "{log}");
    assert!(log.contains("alice: cleanup: volume_rm: exit 0"), "the next removal still made: {log}");
    assert!(log.contains("alice: cleanup: INCOMPLETE — a container stands under it, and the name refuses posts (D-4) until the operator clears it"), "{log}");
    let second = rig.invite();
    assert_eq!(rig.post("alice", &record(true), second.as_str()), Err(Refusal::Name));
    assert!(rig.log().join("\n").contains("alice: a post refused: taken — a container stands under it"));
    rig.fake.assert_done();
}

/// T13 (c): the named gap at the snippet.
///
/// A snippet the cleanup cannot remove, its directory read-only by the time
/// the reload fails, is logged, the reload still made, the run and the volume
/// still removed, and the look after the removals — the snippet read, no
/// docker call — says `INCOMPLETE` and names it: the snippet stands, and a
/// re-post meets D-4 off it with no docker call.
#[cfg(unix)]
#[test]
fn a_snippet_the_cleanup_cannot_remove_leaves_the_name_taken_and_is_logged() {
    use std::os::unix::fs::PermissionsExt;
    let script = [
        inspects("alice"),
        inspects("alice"),
        to_the_serving_run(),
        line("run_serving", Some("alice"), 0, "", ""),
        line("health", Some("alice"), 0, PAIRED, ""),
        line("caddy_reload", None, 1, "", "Error: loading new config\n"),
        line("caddy_reload", None, 0, "", ""),
        run_and_volume_removed(),
    ]
    .concat();
    let rig = rig(&script, None);
    let (boards, seen) = (rig.boards.clone(), Arc::new(AtomicBool::new(false)));
    rig.fake.pause(move |method, _| {
        if method == "caddy_reload" && !seen.swap(true, Ordering::SeqCst) {
            fs::set_permissions(&boards, fs::Permissions::from_mode(0o555)).expect("read-only");
        }
    });
    let token = rig.admitted("alice", &rig.invite());
    assert!(rig.service.run_next());
    assert_eq!(rig.service.status(&token), Some(Shown::Failed));
    assert!(rig.snippet("alice").exists(), "the snippet the cleanup could not remove");
    for logged in ["alice: cleanup: caddy_reload: exit 0", "alice: cleanup: rm_force: exit 0", "alice: cleanup: volume_rm: exit 0"] {
        assert!(rig.logged(logged), "{logged}: {:?}", rig.log());
    }
    for opens in ["alice: cleanup: snippet: not removed: ", "alice: cleanup: INCOMPLETE — its snippet stands"] {
        assert!(rig.log().iter().any(|l| l.starts_with(opens)), "{opens}: {:?}", rig.log());
    }
    assert_eq!(rig.post("alice", &record(true), rig.invite().as_str()), Err(Refusal::Name));
    assert!(rig.logged("alice: a post refused: taken — its snippet stands"), "{:?}", rig.log());
    rig.fake.assert_done();
}

/// T13 (c): a cleanup whose reload fails leaves nothing standing.
///
/// The reload's failure is logged as itself — the snippet removed, the run and
/// the volume removed — and the look after the removals finds nothing the
/// truth about names reads standing, so the cleanup is said done, never
/// `INCOMPLETE`: a re-post for the name is admitted.
#[test]
fn a_cleanup_whose_reload_fails_leaves_nothing_standing() {
    let script = [
        inspects("alice"),
        inspects("alice"),
        to_the_serving_run(),
        line("run_serving", Some("alice"), 0, "", ""),
        line("health", Some("alice"), 0, PAIRED, ""),
        line("caddy_reload", None, 1, "", "Error: loading new config\n"),
        line("caddy_reload", None, 1, "", "Error: loading new config\n"),
        run_and_volume_removed(),
        inspects("alice"),
        inspects("alice"),
    ]
    .concat();
    let rig = rig(&script, None);
    let token = rig.admitted("alice", &rig.invite());
    assert!(rig.service.run_next());
    assert_eq!(rig.service.status(&token), Some(Shown::Failed));
    assert!(!rig.snippet("alice").exists(), "the snippet stands");
    for logged in [
        "alice: cleanup: snippet: removed",
        "alice: cleanup: caddy_reload: exit 1",
        "alice: cleanup: rm_force: exit 0",
        "alice: cleanup: volume_rm: exit 0",
        "alice: cleanup: done — nothing stands under the name",
    ] {
        assert!(rig.logged(logged), "{logged}: {:?}", rig.log());
    }
    assert!(!rig.log().iter().any(|l| l.contains("INCOMPLETE")), "{:?}", rig.log());
    rig.admitted("alice", &rig.invite());
    rig.fake.assert_done();
}

/// T13 (c): after a refused `rm -f` of a run that never stood, nothing stands.
///
/// The serving run's `docker run` was refused before it made one: the read
/// of its last lines refused and logged as a removal's answer is, the refusal
/// logged, the volume removed, the look after the removals finding nothing,
/// the cleanup said done, never `INCOMPLETE`; a re-post for the name is
/// admitted.
#[test]
fn a_refused_rm_of_a_run_that_never_stood_leaves_nothing_standing() {
    let script = [
        inspects("alice"),
        inspects("alice"),
        to_the_serving_run(),
        line("run_serving", Some("alice"), 125, "", "docker: Error response from daemon: network skep not found.\n"),
        line("run_logs", Some("alice"), 1, "", "Error: No such container: alice\n"),
        line("rm_force", Some("alice"), 1, "", "Error: No such container: alice\n"),
        line("volume_rm", Some("alice"), 0, "", ""),
        inspects("alice"),
        inspects("alice"),
    ]
    .concat();
    let rig = rig(&script, None);
    let token = rig.admitted("alice", &rig.invite());
    assert!(rig.service.run_next());
    assert_eq!(rig.service.status(&token), Some(Shown::Failed));
    for logged in [
        "alice: cleanup: run_logs: exit 1",
        "alice: cleanup: run_logs: Error: No such container: alice",
        "alice: cleanup: rm_force: exit 1",
        "alice: cleanup: rm_force: Error: No such container: alice",
        "alice: cleanup: volume_rm: exit 0",
        "alice: cleanup: done — nothing stands under the name",
    ] {
        assert!(rig.logged(logged), "{logged}: {:?}", rig.log());
    }
    assert!(!rig.log().iter().any(|l| l.contains("INCOMPLETE")), "{:?}", rig.log());
    rig.admitted("alice", &rig.invite());
    rig.fake.assert_done();
}

/// T13 (c): the snippet's write failing after its rename is a failed step.
///
/// The directory's sync is refused, the snippet standing, and the step's
/// cleanup removes the snippet and reloads: the snippet is the cleanup's from
/// its write's first act, so the write's error is read as a snippet that may
/// stand, and the look after the removals finds nothing standing under the
/// name.
#[cfg(unix)]
#[test]
fn a_snippet_whose_write_failed_after_its_rename_is_removed_by_the_cleanup() {
    use std::os::unix::fs::PermissionsExt;
    let script = [
        inspects("alice"),
        inspects("alice"),
        to_the_serving_run(),
        line("run_serving", Some("alice"), 0, "", ""),
        line("health", Some("alice"), 0, PAIRED, ""),
        line("caddy_reload", None, 0, "", ""),
        run_and_volume_removed(),
        inspects("alice"),
    ]
    .concat();
    let rig = rig(&script, None);
    // The snippet directory writable and searchable but not readable: the
    // snippet's rename lands and the directory's sync, an open of the
    // directory, is refused. Once the write's failure is logged the
    // directory is readable again, so the cleanup's removal is made whole.
    let boards = rig.boards.clone();
    rig.on_log(move |line| {
        if line.starts_with("alice: snippet: the write failed: ") {
            fs::set_permissions(&boards, fs::Permissions::from_mode(0o700)).expect("readable again");
        }
    });
    let code = rig.invite();
    let token = rig.admitted("alice", &code);
    fs::set_permissions(&rig.boards, fs::Permissions::from_mode(0o300)).expect("not readable");
    assert!(rig.service.run_next());
    rig.fake.assert_done();
    let after = [
        "volume_create alice",
        "run_claim alice",
        "sidecar_claim alice",
        "rm_force alice",
        "run_serving alice",
        "health alice",
        "caddy_reload",
        "run_logs alice",
        "rm_force alice",
        "volume_rm alice",
        "volume_inspect alice",
        "container_inspect alice",
    ];
    assert_eq!(rig.fake.said()[4..], said(&after)[..]);
    assert!(!rig.snippet("alice").exists(), "the snippet stands");
    assert_eq!(rig.service.status(&token), Some(Shown::Failed));
    assert!(rig.issued(&code));
    for logged in ["alice: cleanup: snippet: removed", "alice: cleanup: caddy_reload: exit 0", "alice: cleanup: done — nothing stands under the name"] {
        assert!(rig.logged(logged), "{logged}: {:?}", rig.log());
    }
    assert!(rig.logged_around("alice: FAILED at the snippet's write, ", " ms after a worker took the post"), "{:?}", rig.log());
    let failed = rig.log().into_iter().find(|l| l.starts_with("alice: snippet: the write failed: ")).expect("the write's failure");
    assert!(failed.ends_with(&format!(" — {}", rig.snippet("alice").display())), "the write's failure names the snippet by its path: {failed}");
}

/// The dark claim's retry: exit 4 is tried again after the bound's interval.
///
/// Exit 4 — the claim run's daemon not yet listening — is tried again after
/// a sleep of the bound's interval, and the bound is the one the flow states,
/// thirty tries two seconds apart; past it — thirty exits 4, a sleep before
/// each try but the first — the last exit 4 is the step's failure, named
/// once.
#[test]
fn the_dark_claim_retries_exit_4_two_seconds_apart_thirty_times() {
    assert_eq!((SIDECAR_WAIT.tries.get(), SIDECAR_WAIT.interval), (30, Duration::from_secs(2)), "thirty tries two seconds apart");
    let slept = Arc::new(Mutex::new(Vec::new()));
    let into = Arc::clone(&slept);
    let rig = rig_with(&(flow_of("alice", true) + &reloads(1)), None, Arc::new(move |d: Duration| into.lock().unwrap().push(d)));
    let token = rig.admitted("alice", &rig.invite());
    assert!(rig.service.run_next());
    assert!(rig.live(&token));
    assert_eq!(*slept.lock().unwrap(), [SIDECAR_WAIT.interval], "one sleep, between the two tries");
    rig.fake.assert_done();

    let tries = SIDECAR_WAIT.tries.get() as usize;
    let slept = Arc::new(Mutex::new(Vec::new()));
    let into = Arc::clone(&slept);
    let script = inspects("alice")
        + &inspects("alice")
        + &to_the_claim()
        + &line("sidecar_claim", Some("alice"), 4, "", "skep: the board could not be dialed\n").repeat(tries)
        + &run_and_volume_removed()
        + &inspects("alice");
    let past = rig_with(&script, None, Arc::new(move |d: Duration| into.lock().unwrap().push(d)));
    let token = past.admitted("alice", &past.invite());
    assert!(past.service.run_next());
    assert_eq!(past.service.status(&token), Some(Shown::Failed));
    assert_eq!(*slept.lock().unwrap(), vec![SIDECAR_WAIT.interval; tries - 1], "a sleep before each try but the first");
    assert_eq!(past.log().iter().filter(|l| *l == "alice: sidecar_claim: exit 4 (transport)").count(), 1, "{:?}", past.log());
    assert!(past.logged_around("alice: FAILED at the dark claim, ", " ms after a worker took the post"), "{:?}", past.log());
    past.fake.assert_done();
}

/// The `/health` wait given up: the bound's tries with no pair fail the step.
///
/// The last try is a failed run, and the step's failure is logged once with
/// the bound, the time into the wait and the last try's exit, as the runner
/// spells an exit, and the last try's stderr whole; a failed run's stdout is
/// no body, so no pair is named.
#[test]
fn a_health_wait_given_up_is_logged_with_its_bound_and_its_last_exit() {
    let tries = HEALTH_WAIT.tries.get() as usize;
    let script = inspects("alice")
        + &inspects("alice")
        + &to_the_serving_run()
        + &line("run_serving", Some("alice"), 0, "", "")
        + &line("health", Some("alice"), 0, UNPAIRED, "").repeat(tries - 1)
        + &line("health", Some("alice"), 4, "", "the board did not answer\n")
        + &run_and_volume_removed()
        + &inspects("alice");
    let rig = rig(&script, None);
    let token = rig.admitted("alice", &rig.invite());
    assert!(rig.service.run_next());
    assert_eq!(rig.service.status(&token), Some(Shown::Failed));
    let gave_up = |l: &&String| l.starts_with("alice: health: no pair after 60 tries, ") && l.ends_with(" ms into the wait (the last exit 4)");
    assert_eq!(rig.log().iter().filter(gave_up).count(), 1, "{:?}", rig.log());
    assert!(rig.logged("alice: health: the board did not answer"), "the last try's stderr: {:?}", rig.log());
    assert!(!rig.log().iter().any(|l| l.starts_with("alice: health: the last body's pair")), "a pair read off a failed run: {:?}", rig.log());
    assert!(rig.logged_around("alice: FAILED at the /health wait, ", " ms after a worker took the post"), "{:?}", rig.log());
    rig.fake.assert_done();
}

/// A failed run's last lines are logged before it is removed.
///
/// With the serving run never pairing — every `/health` body naming no
/// claimant — the cleanup reads the run's last lines first, its daemon's own
/// account of the failure, and logs each above the run's removal, which
/// takes them with it; and the wait's give-up names the last body's pair as
/// the board answered it, a claim not on the volume read apart from local
/// trust on.
///
/// **The wait is never a minute unsaid.** It says its bound as it begins,
/// and at its fifteenth, thirtieth and forty-fifth tries without the pair
/// what each saw, with the time into the wait — and no progress line at its
/// last try, whose give-up says it — so a long wait reads apart from a
/// `docker` call that has not returned.
#[test]
fn a_failed_runs_last_lines_are_logged_before_it_is_removed() {
    let tries = HEALTH_WAIT.tries.get() as usize;
    let refused = "skepd: the data directory /var/lib/skepd/board: Permission denied (os error 13)";
    let script = inspects("alice")
        + &inspects("alice")
        + &to_the_serving_run()
        + &line("run_serving", Some("alice"), 0, "", "")
        + &line("health", Some("alice"), 0, UNPAIRED, "").repeat(tries)
        + &line("run_logs", Some("alice"), 0, "", &format!("{refused}\n"))
        + &line("rm_force", Some("alice"), 0, "", "")
        + &line("volume_rm", Some("alice"), 0, "", "")
        + &inspects("alice");
    let rig = rig(&script, None);
    let token = rig.admitted("alice", &rig.invite());
    assert!(rig.service.run_next());
    rig.fake.assert_done();
    assert_eq!(rig.service.status(&token), Some(Shown::Failed));
    let log = rig.log();
    let at = |wanted: &str| log.iter().position(|l| l == wanted).unwrap_or_else(|| panic!("{wanted}: {log:?}"));
    assert!(at(&format!("alice: cleanup: the run said: {refused}")) < at("alice: cleanup: rm_force: exit 0"), "the run's lines read after its removal: {log:?}");
    assert!(rig.logged("alice: health: the last body's pair: claimant null, local_trust false"), "{log:?}");
    assert!(!rig.logged("alice: cleanup: the run said nothing"), "{log:?}");
    assert!(rig.logged("alice: health: waiting for the pair, at most 60 tries 1000 ms apart"), "{log:?}");
    let progress: Vec<&String> = log.iter().filter(|l| l.starts_with("alice: health: no pair yet at try ")).collect();
    assert_eq!(progress.len(), 3, "every fifteenth try but the last: {progress:?}");
    for (line, at) in progress.iter().zip([15, 30, 45]) {
        assert!(line.starts_with(&format!("alice: health: no pair yet at try {at} of 60, ")) && line.ends_with(" ms into the wait: claimant null, local_trust false"), "{line}");
    }
    assert!(at("alice: health: waiting for the pair, at most 60 tries 1000 ms apart") < log.iter().position(|l| l == progress[0]).expect("the first progress line"), "the bound said first: {log:?}");
}

/// Step 3's second look: a name taken since its post fails the post.
///
/// With its snippet written, or a volume or a container made under it
/// meanwhile, the name fails the post at the look, D-8, before anything is
/// made: no `volume_create`, and no cleanup, so nothing this post never made
/// is removed — the snippet that took the name stands as written — and the
/// invite still issued.
#[test]
fn a_name_taken_since_its_post_fails_before_anything_is_made() {
    let volume = line("volume_inspect", Some("alice"), 0, "", "");
    let container = line("volume_inspect", Some("alice"), 1, "", "") + &line("container_inspect", Some("alice"), 0, "", "");
    for (by, written, worker, looked) in [
        ("its snippet stands", true, String::new(), vec![]),
        ("a volume stands under it", false, volume, vec!["volume_inspect alice"]),
        ("a container stands under it", false, container, vec!["volume_inspect alice", "container_inspect alice"]),
    ] {
        let rig = rig(&(inspects("alice") + &worker), None);
        let code = rig.invite();
        let token = rig.admitted("alice", &code);
        if written {
            fs::write(rig.snippet("alice"), b"a snippet written by hand").expect("a snippet");
        }
        assert!(rig.service.run_next(), "{by}");
        rig.fake.assert_done();
        assert_eq!(rig.fake.said(), said(&[&["volume_inspect alice", "container_inspect alice"][..], &looked[..]].concat()), "{by}");
        assert_eq!(rig.service.status(&token), Some(Shown::Failed), "{by}");
        assert!(rig.issued(&code), "{by}: the invite was spent");
        assert!(rig.logged(&format!("alice: taken since the post: {by}")), "{by}: {:?}", rig.log());
        assert!(rig.logged_around("alice: FAILED at the second look at the name, ", " ms after a worker took the post"), "{by}: {:?}", rig.log());
        assert!(!rig.log().iter().any(|l| l.contains("cleanup")), "{by}: a cleanup of what this post never made: {:?}", rig.log());
        if written {
            assert_eq!(fs::read(rig.snippet("alice")).expect("the snippet stands"), b"a snippet written by hand");
        }
    }
}

/// T13 (c): a step or a cleanup that panics costs its post alone.
///
/// It never costs the worker: a step that panics is a failed step —
/// `run_claim` panicking once the volume is made, the cleanup's `rm -f` made
/// for the run it may have left and the volume removed, and the look after
/// them finding nothing — and a cleanup that panics too — its `volume rm`
/// panicking — is logged `INCOMPLETE`; either way the worker's turn ends, the
/// post is D-8, its invite still issued and its code let go of: the post made
/// again on it is admitted.
#[test]
fn a_step_or_a_cleanup_that_panics_costs_its_post_alone() {
    /// A runner that panics at the claim run, and where asked at `volume rm`.
    ///
    /// It panics at the removal where `volume_rm_panics`; the volume's
    /// creation and its removal otherwise exit 0, and every other call exit 1
    /// — nothing standing.
    struct Panics {
        volume_rm_panics: bool,
    }
    impl Docker for Panics {
        fn run(&self, call: Call<'_>) -> io::Result<Exit> {
            let exit_code = match call {
                Call::RunClaim(_) => panic!("a step's call that panics"),
                Call::VolumeRm(_) if self.volume_rm_panics => panic!("a cleanup's call that panics"),
                Call::VolumeCreate(_) | Call::VolumeRm(_) => 0,
                _ => 1,
            };
            Ok(Exit { code: Some(exit_code), stdout: Vec::new(), stderr: Vec::new() })
        }
    }
    for volume_rm_panics in [false, true] {
        let dir = Scratch::new();
        let boards = dir.path().join("boards");
        fs::create_dir(&boards).expect("the snippet directory");
        let state_dir = StateDir::open(&dir.path().join("state")).expect("the state directory");
        let lines = Arc::new(Mutex::new(Vec::new()));
        let into = Arc::clone(&lines);
        let log: Log = Arc::new(move |line: &str| into.lock().unwrap().push(line.to_owned()));
        let config = Config { boards_dir: boards, suffix: suffix() };
        let service = Service::new(config, state_dir.clone(), Box::new(Panics { volume_rm_panics }), None, log, Arc::new(|_| {})).expect("the service");
        let code = mint(&state_dir, &MailAddress::parse("person@example.com").expect("an address"), None).expect("minted");
        let record = record(true);
        let post = Post { name: b"alice", record: record.as_bytes(), invite: code.as_str().as_bytes() };
        let token = service.admit(&post).expect("admitted");
        assert!(service.run_next(), "{volume_rm_panics}");
        assert_eq!(service.status(&token), Some(Shown::Failed), "{volume_rm_panics}");
        assert!(lookup(&state_dir, &code).expect("read").expect("held").issued(), "{volume_rm_panics}: the invite was spent");
        let cleaned = if volume_rm_panics {
            "alice: cleanup: INCOMPLETE — the cleanup panicked, and what it had not undone stands until the operator clears it"
        } else {
            "alice: cleanup: done — nothing stands under the name"
        };
        let log = lines.lock().unwrap().clone();
        assert!(log.iter().any(|l| l == cleaned), "{cleaned}: {log:?}");
        assert!(log.iter().any(|l| l.starts_with("alice: FAILED at a step that panicked, ") && l.ends_with(" ms after a worker took the post")), "{log:?}");
        assert!(log.iter().any(|l| l == "alice: cleanup: rm_force: exit 1"), "the claim run, recorded from its first act, not removed: {log:?}");
        assert!(service.admit(&post).is_ok(), "{volume_rm_panics}: the code, or the name, held past the post's end");
    }
}

/// T12: a mail outage leaves the status live throughout.
///
/// The outage — every try refused — is retried to its bound on the sender's
/// side and given up, every try made with the page already live, and live
/// after.
#[test]
fn a_mail_outage_leaves_the_status_live_throughout() {
    let script = [
        inspects("alice"),
        inspects("alice"),
        to_the_serving_run(),
        line("run_serving", Some("alice"), 0, "", ""),
        line("health", Some("alice"), 0, PAIRED, ""),
        line("caddy_reload", None, 0, "", ""),
    ]
    .concat();
    let rig = rig(&script, Some(vec![75; crate::sender::MAIL_WAIT.tries.get() as usize]));
    let code = rig.invite();
    let token = rig.admitted("alice", &code);
    assert!(rig.service.run_next());
    let seen = rig.probe.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), crate::sender::MAIL_WAIT.tries.get() as usize);
    assert!(seen.iter().all(|s| matches!(s, Some(Shown::Live(_)))), "a try made before the status was live");
    assert!(matches!(rig.service.status(&token), Some(Shown::Live(_))));
    assert!(messages(&rig.dir.path().join("mail.log")).expect("the log").is_empty());
    assert!(rig.log().join("\n").contains("alice: mail: given up after 7 tries; the board stands live"));
}

/// With no mail configured the board goes live and nothing is sent.
#[test]
fn with_no_mail_the_board_goes_live_and_nothing_is_sent() {
    let script = [
        inspects("alice"),
        inspects("alice"),
        to_the_serving_run(),
        line("run_serving", Some("alice"), 0, "", ""),
        line("health", Some("alice"), 0, PAIRED, ""),
        line("caddy_reload", None, 0, "", ""),
    ]
    .concat();
    let rig = rig(&script, None);
    let code = rig.invite();
    let token = rig.admitted("alice", &code);
    assert!(rig.service.run_next());
    assert!(matches!(rig.service.status(&token), Some(Shown::Live(_))));
    assert!(rig.probe.seen.lock().unwrap().is_empty());
    assert!(!rig.log().join("\n").contains("mail"));
}
