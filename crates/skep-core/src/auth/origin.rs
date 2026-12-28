//! Web origins (AUTH-4.1–4.11).
//!
//! It holds the canonical form, the two origin sets the handshake and the
//! bare bind admit from, and the config-lockout warnings with the dev
//! setting's echo beside them.

use std::collections::BTreeSet;
use std::fmt;

use super::options::{AuthConfig, Mode};

// ── origins (AUTH-4.1–4.8) ───────────────────────────────────────────────

/// One canonical web origin: `scheme://host[:port]` (AUTH-4.2).
///
/// It is lowercase, with no path, no trailing slash, and the scheme's
/// default port omitted. `parse` admits only the canonical text, so
/// `parse(s).as_str() == s` for every admitted `s` and the handshake's
/// already-canonical check *is* this parse.
///
/// The canonical text is the whole value; `https` and `host` sit beside it
/// because they are what tells a loopback-host origin
/// (`Origin::names_loopback_host`), which is the one question anything asks
/// of an origin's parts. No resolved port is kept: an origin's port is *in*
/// that text (omitted at the scheme's default, which is what makes the text
/// canonical), and every other reader asks only for membership, which the
/// text decides — the admission rule above makes it determine the rest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Origin {
    canonical: String,
    https: bool,
    host: String,
}

impl Origin {
    /// Parses a canonical origin, or answers `None`.
    ///
    /// `None` for anything else — uppercase, a path, a trailing slash,
    /// `null`, an explicit default port, a zero-padded port.
    pub fn parse(s: &str) -> Option<Origin> {
        let (https, rest) = match s.strip_prefix("http://") {
            Some(r) => (false, r),
            None => (true, s.strip_prefix("https://")?),
        };
        let (host, port_text) = if let Some(after) = rest.strip_prefix('[') {
            // Bracketed IPv6 host.
            let close = after.find(']')?;
            let host = &rest[..close + 2];
            match &after[close + 1..] {
                "" => (host, None),
                p => (host, Some(p.strip_prefix(':')?)),
            }
        } else {
            match rest.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (rest, None),
            }
        };
        if host.is_empty() || !host_is_canonical(host) {
            return None;
        }
        let default = if https { 443 } else { 80 };
        if let Some(p) = port_text {
            // The two conditions std does not perform: a leading zero is
            // not canonical, and `u16::from_str` would accept a leading
            // `+`. Emptiness and the range are its own — an empty or
            // over-65535 port fails the parse here.
            if p.starts_with('0') || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            // Canonical form omits the scheme's default port.
            if p.parse::<u16>().ok()? == default {
                return None;
            }
        }
        Some(Origin { canonical: s.to_string(), https, host: host.to_string() })
    }

    /// Builds the loopback defaults' canonical origin from parts.
    ///
    /// It is the second mint site, so it owes what [`Origin::parse`] admits,
    /// and the assert is what keeps the two in step: every origin built here
    /// is one the front door would accept. Reached only for a bound port,
    /// which is why the claim needs no exception ([`loopback_defaults`] has
    /// no port to build from until then).
    ///
    /// # Panics
    ///
    /// Panics in a debug build where the text built is one
    /// [`Origin::parse`] refuses.
    fn from_parts(https: bool, host: &str, port: u16) -> Origin {
        let scheme = if https { "https" } else { "http" };
        let default = if https { 443 } else { 80 };
        let canonical = if port == default {
            format!("{scheme}://{host}")
        } else {
            format!("{scheme}://{host}:{port}")
        };
        debug_assert!(
            Origin::parse(&canonical).is_some(),
            "from_parts built an origin the front door refuses: {canonical}"
        );
        Origin { canonical, https, host: host.to_string() }
    }

    /// Returns the canonical text, what the wire carries and health publishes.
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    /// Returns whether this origin names a loopback host over plain HTTP.
    ///
    /// The host is one of the three [`LOOPBACK_HOSTS`] — the shape
    /// [`loopback_defaults`] mints, whatever port it carries. It is the one
    /// question anything asks of an origin's parts, so the parts answer it
    /// here: [`startup_warnings`]'s port-change arm is about a configured
    /// origin naming a loopback host at a port this daemon is not bound to,
    /// and this is the first half of that sentence.
    fn names_loopback_host(&self) -> bool {
        !self.https && LOOPBACK_HOSTS.contains(&self.host.as_str())
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}

/// The text is not a canonical origin: [`Origin::parse`] refused it.
///
/// It carries no reason — the canonical form is one shape, and enumerating
/// the ways to miss it here would be a second enumeration to keep in step
/// with `parse`'s own doc.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NotCanonical;

impl fmt::Display for NotCanonical {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "not a canonical origin (scheme://host[:port], lowercase, \
             the scheme's default port omitted)",
        )
    }
}

impl std::error::Error for NotCanonical {}

/// The ecosystem door: [`Origin::parse`] as `FromStr`.
///
/// [`Origin::parse`] stands beside it: its `Option` is the predicate form
/// the session layer uses internally (`Origin::parse(h).is_some_and(…)`),
/// and `FromStr` is what a generic caller can reach — skepd's `main.rs`
/// among them, through `str::parse`, for each `--origin` and `SKEPD_ORIGIN`
/// element.
///
/// # Errors
///
/// [`NotCanonical`] for any text [`Origin::parse`] refuses.
impl std::str::FromStr for Origin {
    type Err = NotCanonical;

    fn from_str(s: &str) -> Result<Origin, NotCanonical> {
        Origin::parse(s).ok_or(NotCanonical)
    }
}

/// Returns whether every byte of `host` is in the canonical host alphabet.
///
/// The alphabet is lowercase letters, digits, `.`, `-`, and the
/// bracketed-IPv6 alphabet (`[`, `]`, `:`). Uppercase anywhere refuses —
/// canonical-only admission is what makes `parse` the already-canonical
/// check.
fn host_is_canonical(host: &str) -> bool {
    host.bytes().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'[' | b']' | b':')
    })
}

/// The three loopback-host names — the whole defaults set (AUTH-7.21).
///
/// The set is deliberately closed at these three; a fourth member falsifies
/// the alias-drop claims silently.
const LOOPBACK_HOSTS: [&str; 3] = ["127.0.0.1", "localhost", "[::1]"];

/// Returns the bound port's three loopback origins (AUTH-4.1, AUTH-4.2).
///
/// They are canonical members, derived from the port — never configured,
/// never stored. An unbound config has no port, so it has no defaults: the
/// set is empty rather than three members at a port nothing can serve on,
/// which is the same honest degenerate stated once, in the type.
fn loopback_defaults(port: Option<u16>) -> BTreeSet<Origin> {
    let Some(port) = port else { return BTreeSet::new() };
    LOOPBACK_HOSTS.iter().map(|h| Origin::from_parts(false, h, port)).collect()
}

/// Returns the bare arm's origin set (AUTH-4.3).
///
/// It is `configured ∪ loopback_defaults(port)` in every mode — the bare arm
/// is loopback-privileged by design and the defaults never drop from it.
pub(crate) fn bare_origins(cfg: &AuthConfig) -> BTreeSet<Origin> {
    let mut set = loopback_defaults(cfg.port());
    set.extend(cfg.configured.iter().cloned());
    set
}

/// Returns the signed arm's origin set (AUTH-4.3).
///
/// It is `configured` alone once claimed — the claim-time drop that closes
/// the cross-board relay — else the bare set. `claimed` is the mode
/// boundary (`ClaimedPermissive` and `Enforcing` alike), read off the
/// World's identity slice by the caller, which hands over the one bit this
/// function reads.
pub(crate) fn signed_origins(cfg: &AuthConfig, claimed: bool) -> BTreeSet<Origin> {
    if claimed {
        cfg.configured.clone()
    } else {
        bare_origins(cfg)
    }
}

// ── startup warnings (AUTH-4.9–4.11) ─────────────────────────────────────

/// The config-lockout warnings, and beside them the dev setting's echo.
///
/// The rule's three are evaluated at startup and at the claim flip, logged both
/// times (RES-30: unconditionally at the flip). A fourth is said while the board
/// is unclaimed, at startup alone: that a claim would leave it with no signed
/// session, since the claim is not made twice and the origins are read at start.
/// The echo (`operations.md`
/// §1.1 m5) is the last kind, said at the first two points, so the one flag
/// with no variable, no `/health` member and no start line is echoed
/// wherever it is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// The board is claimed with `--local-trust` still on.
    ClaimedWithLocalTrust,
    /// The board is claimed with an empty configured origin set.
    ClaimedWithEmptyConfigured,
    /// The board is unclaimed with an empty configured origin set.
    ///
    /// It carries the port, where one is bound, for the origin that a board on
    /// this machine is reached at.
    UnclaimedWithEmptyConfigured(Option<u16>),
    /// A configured loopback-host origin names a port not bound (AUTH-4.10).
    ///
    /// It carries the offending configured origin, one arm each.
    ConfiguredLoopbackPortChanged(Origin),
    /// `--allow-preview-keys` is on (AUTH-1.44).
    ///
    /// The enrollment of a tag-3 preview key is admitted, a dev setting a
    /// served board never sets.
    PreviewKeysAllowed,
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // The warning form (§1): the setting, the consequence, the act.
            Warning::ClaimedWithLocalTrust => f.write_str(
                "board is claimed with --local-trust still on: any loopback \
                 party may write as any principal (CLAIMED-PERMISSIVE); where \
                 that is not meant, restart with --no-local-trust \
                 (SKEPD_LOCAL_TRUST=false)",
            ),
            Warning::ClaimedWithEmptyConfigured => f.write_str(
                "board is claimed with no configured origin: signed_origins \
                 is empty and every signed session will be refused — with \
                 --local-trust off, every bare one too, so no session can \
                 write; restart with --origin <ORIGIN> (or SKEPD_ORIGIN) \
                 naming the origin this board is reached at",
            ),
            Warning::UnclaimedWithEmptyConfigured(port) => {
                f.write_str(
                    "board has no configured origin: once it is claimed it will \
                     refuse every signed act, a publication among them; before \
                     anybody claims it, stop this daemon and type its line again \
                     with --origin <ORIGIN> (or SKEPD_ORIGIN), naming the origin \
                     this board is reached at, and without --create",
                )?;
                // At 80 a canonical origin leaves the port out.
                match port {
                    None => Ok(()),
                    Some(80) => f.write_str("; for a board on this machine alone that is --origin http://127.0.0.1"),
                    Some(port) => write!(f, "; for a board on this machine alone that is --origin http://127.0.0.1:{port}"),
                }
            }
            // The origin consequence alone (AUTH-4.9 as RES-206 amends it):
            // no key strands at an origin change — the frontend's keys are
            // its shell's, bound to no origin, and no per-origin key store is
            // planned — so the warning names the re-issue and nothing of
            // keys; and, origins being read at start alone, the restart that
            // makes the re-issue.
            Warning::ConfiguredLoopbackPortChanged(o) => write!(
                f,
                "configured origin {o} names a loopback host at a port this \
                 daemon is not bound to; re-issue the origin for the bound port: \
                 origins are read at start, so restart with --origin (or \
                 SKEPD_ORIGIN) naming that host at the port the serving line names",
            ),
            // The warning form (§1): the setting, the consequence, the act.
            Warning::PreviewKeysAllowed => f.write_str(
                "the dev setting --allow-preview-keys is on: the enrollment of a preview key \
                 (the tag-3 row, fndsa512-preview-ed25519) is admitted, a genesis included — a \
                 served board runs without it; drop the flag and restart",
            ),
        }
    }
}

/// Returns the warnings `cfg` earns at a claim of `claimed` (AUTH-4.9).
///
/// This is the one pure warnings function: arm 1 `ClaimedPermissive`, arm 2
/// claimed-with-empty-configured, or the same ahead of the claim, arm 3 the port change — pure set
/// membership over config, one arm per offending origin — and, beside the
/// three the rule declares, the dev setting's arm (m5): `allow_preview_keys`
/// on, whatever the claim, so a board that admits preview keys says so at
/// both of AUTH-4.11's points as the others are said.
pub fn startup_warnings(cfg: &AuthConfig, claimed: bool) -> Vec<Warning> {
    let mut out = Vec::new();
    if Mode::of(cfg, claimed) == Mode::ClaimedPermissive {
        out.push(Warning::ClaimedWithLocalTrust);
    }
    if cfg.configured.is_empty() {
        out.push(if claimed { Warning::ClaimedWithEmptyConfigured } else { Warning::UnclaimedWithEmptyConfigured(cfg.port()) });
    }
    let defaults = loopback_defaults(cfg.port());
    for o in &cfg.configured {
        if o.names_loopback_host() && !defaults.contains(o) {
            out.push(Warning::ConfiguredLoopbackPortChanged(o.clone()));
        }
    }
    if cfg.allow_preview_keys {
        out.push(Warning::PreviewKeysAllowed);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::AuthOptions;
    use super::*;

    /// Checks the canonical-member rule (AUTH-4.2).
    ///
    /// At the scheme's default port the port is omitted, and `parse` admits
    /// only the canonical text.
    #[test]
    fn origins_are_canonical_only() {
        for ok in ["http://127.0.0.1:8642", "http://localhost:8642", "http://[::1]:8642",
                   "http://127.0.0.1", "https://example.org", "https://skep.example:8443"] {
            let o = Origin::parse(ok).unwrap_or_else(|| panic!("'{ok}' is canonical"));
            assert_eq!(o.as_str(), ok);
        }
        for bad in ["http://127.0.0.1:80", "https://example.org:443", "HTTP://x",
                    "http://X.org", "http://x/", "http://x/path", "null", "",
                    "http://x:08642", "ftp://x", "http://", "http://x:", "http://x:0"] {
            assert!(Origin::parse(bad).is_none(), "'{bad}' must not parse");
        }
    }

    /// Checks the bound port's three loopback origins, the defaults (AUTH-4.1).
    ///
    /// They are canonical (port omitted at 80) — and an unbound config has
    /// none, which is the honest degenerate stated in the type: the
    /// alternative is three members at a port no listener serves and no
    /// `Origin` header can name.
    #[test]
    fn loopback_defaults_are_the_three_canonical_members() {
        let at_8642: Vec<String> =
            loopback_defaults(Some(8642)).iter().map(|o| o.as_str().to_string()).collect();
        assert_eq!(
            at_8642,
            ["http://127.0.0.1:8642", "http://[::1]:8642", "http://localhost:8642"]
        );
        let at_80: Vec<String> =
            loopback_defaults(Some(80)).iter().map(|o| o.as_str().to_string()).collect();
        assert_eq!(at_80, ["http://127.0.0.1", "http://[::1]", "http://localhost"]);
        assert!(loopback_defaults(None).is_empty(), "an unbound config derives no defaults");
    }

    /// Checks that an unbound config's bare set is `configured` alone.
    ///
    /// Having no port, it has no unmatchable members, and nothing `/health`
    /// publishes that [`Origin::parse`] would refuse if an operator copied it
    /// back.
    #[test]
    fn an_unbound_config_derives_no_origins() {
        let cfg = AuthConfig::new(AuthOptions {
            local_trust: true,
            configured: vec![Origin::parse("https://board.example").expect("canonical")],
            ..AuthOptions::default()
        });
        assert_eq!(cfg.port(), None);
        let bare = bare_origins(&cfg);
        assert_eq!(bare.len(), 1, "configured alone: {bare:?}");
        assert!(bare.contains(&Origin::parse("https://board.example").unwrap()));
    }

    fn cfg_with(port: u16, local_trust: bool, configured: &[&str]) -> AuthConfig {
        let cfg = AuthConfig::new(AuthOptions {
            local_trust,
            configured: configured.iter().map(|s| Origin::parse(s).expect("canonical")).collect(),
            ..AuthOptions::default()
        });
        cfg.bind_port(port).expect("a fresh config binds once");
        cfg
    }

    /// Checks that the two origin sets split at the claim (AUTH-4.3).
    ///
    /// Bare keeps the defaults in every mode; signed drops to configured
    /// alone at the claim.
    #[test]
    fn the_two_origin_sets_split_at_the_claim() {
        let cfg = cfg_with(8642, false, &["https://board.example"]);
        let bare = bare_origins(&cfg);
        assert_eq!(bare.len(), 4, "configured ∪ the three defaults");
        assert!(bare.contains(&Origin::parse("http://localhost:8642").unwrap()));
        let unclaimed = signed_origins(&cfg, false);
        assert_eq!(unclaimed, bare, "unclaimed: the signed set is the bare set");
        let claimed = signed_origins(&cfg, true);
        assert_eq!(claimed.len(), 1, "claimed: configured alone");
        assert!(claimed.contains(&Origin::parse("https://board.example").unwrap()));
    }

    /// Checks the warning cells (AUTH-4.9/AUTH-4.62 item 9).
    ///
    /// The canonical-form cell is included: bound at 80, configured
    /// `http://127.0.0.1` is silent and `http://127.0.0.1:8080` warns, naming
    /// the origin.
    #[test]
    fn each_warning_arm_fires_only_on_its_own_cell() {
        assert!(startup_warnings(&cfg_with(8642, false, &["https://b.example"]), true).is_empty());
        assert_eq!(
            startup_warnings(&cfg_with(8642, true, &["https://b.example"]), true),
            [Warning::ClaimedWithLocalTrust]
        );
        assert_eq!(
            startup_warnings(&cfg_with(8642, false, &[]), true),
            [Warning::ClaimedWithEmptyConfigured]
        );
        let moved = cfg_with(80, false, &["http://127.0.0.1", "http://127.0.0.1:8080"]);
        assert_eq!(
            startup_warnings(&moved, false),
            [Warning::ConfiguredLoopbackPortChanged(
                Origin::parse("http://127.0.0.1:8080").unwrap()
            )],
            "the canonical member is silent; the moved port warns and is named"
        );
        // A hosted board configured with its public origin alone is silent.
        assert!(startup_warnings(&cfg_with(443, false, &["https://b.example"]), false).is_empty());
        // The two claimed arms and the moved port's name the act that clears
        // them (the warning form: the setting, the consequence, the act) —
        // each a restart, the three settings being read at start.
        let permissive = Warning::ClaimedWithLocalTrust.to_string();
        assert!(
            permissive.ends_with(
                "(CLAIMED-PERMISSIVE); where that is not meant, restart with --no-local-trust \
                 (SKEPD_LOCAL_TRUST=false)"
            ),
            "{permissive}"
        );
        let unconfigured = Warning::ClaimedWithEmptyConfigured.to_string();
        assert!(
            unconfigured.ends_with(
                "every signed session will be refused — with --local-trust off, every bare one \
                 too, so no session can write; restart with --origin <ORIGIN> (or SKEPD_ORIGIN) \
                 naming the origin this board is reached at"
            ),
            "{unconfigured}"
        );
        let moved_port =
            Warning::ConfiguredLoopbackPortChanged(Origin::parse("http://127.0.0.1:8080").unwrap())
                .to_string();
        assert!(
            moved_port.ends_with(
                "re-issue the origin for the bound port: origins are read at start, so restart \
                 with --origin (or SKEPD_ORIGIN) naming that host at the port the serving line \
                 names"
            ),
            "{moved_port}"
        );
    }

    /// A board with no configured origin says so while it is unclaimed too, with the
    /// start that mends it: the claim is not made twice, and the board refuses every
    /// signed act from the claim on.
    #[test]
    fn a_board_with_no_origin_says_so_before_it_is_claimed() {
        let at = |port| startup_warnings(&cfg_with(port, true, &[]), false);
        assert_eq!(at(8650), [Warning::UnclaimedWithEmptyConfigured(Some(8650))]);
        assert!(startup_warnings(&cfg_with(8650, true, &["https://b.example"]), false).is_empty(), "one that has an origin");
        for (port, ends) in [(8650, "that is --origin http://127.0.0.1:8650"), (80, "that is --origin http://127.0.0.1")] {
            let said = at(port)[0].to_string();
            assert!(said.ends_with(ends), "{said}");
            for says in ["refuse every signed act", "before anybody claims it", "--origin <ORIGIN> (or SKEPD_ORIGIN)", "without --create"] {
                assert!(said.contains(says), "{says:?} missing from {said:?}");
            }
        }
        let unbound = Warning::UnclaimedWithEmptyConfigured(None).to_string();
        assert!(unbound.ends_with("without --create"), "{unbound}");
    }

    /// Checks the dev setting's arm (m5).
    ///
    /// `allow_preview_keys` on yields the warning at both points, claimed or
    /// not, after the three lockout arms; off — a served board's setting —
    /// it yields nothing, so the three cells above stand. The words carry
    /// the setting, the consequence and the act.
    #[test]
    fn the_preview_keys_arm_fires_whenever_the_setting_is_on() {
        let allowing = AuthConfig::new(AuthOptions {
            local_trust: false,
            configured: vec![Origin::parse("https://b.example").expect("canonical")],
            allow_preview_keys: true,
            ..AuthOptions::default()
        });
        allowing.bind_port(8642).expect("a fresh config binds once");
        assert_eq!(startup_warnings(&allowing, false), [Warning::PreviewKeysAllowed]);
        assert_eq!(startup_warnings(&allowing, true), [Warning::PreviewKeysAllowed]);
        let refusing = cfg_with(8642, false, &["https://b.example"]);
        assert!(startup_warnings(&refusing, true).is_empty(), "off: nothing to say");
        let words = Warning::PreviewKeysAllowed.to_string();
        for needle in
            ["--allow-preview-keys is on", "preview key", "tag-3", "drop the flag and restart"]
        {
            assert!(words.contains(needle), "{needle:?} missing from {words:?}");
        }
    }
}
