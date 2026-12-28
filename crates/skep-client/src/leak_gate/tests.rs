//! The check over made-up values, each put together as the test runs: no file
//! of this repository holds a whole one.

use super::kinds::{holds_keys_by_name, signs_of, Failed, Found, SERVICES, WIDEST_WORD};
use super::*;
use crate::board::frames;
use crate::sheet::{group_hex, Facts, KeyFile, Label, Seed};
use crate::store::{FileStore, KeySelector, KeyStore};

/// The characters a made value is filled with.
fn charset(name: &str) -> &'static [u8] {
    match name {
        "an" => b"Zq7Kd2Xw9Rb4Tn6Yh8Lc3Vg5Mj1FsPkGtHvBxNzWrQmCaDeEfUiOoJ0uSyAlIp",
        "lo" => b"q7kd2xw9rb4tn6yh8lc3vg5mj1fspzgthvbxnzwra0",
        "up" => b"Q7KD2XW9RB4TN6YH8LC3VG5MJ1FSPZGTHVBXNZWRA0",
        "le" => b"qkdxwrbtnyhlcvgmjfspzgthvbxnzwra",
        "hx" => b"7d29b46e83c5f1a0",
        "dg" => b"7294683510",
        "32" => b"Q7KD2XW3RB4TN6YH5LC3VG5MJFSPZGTHVBXNZWRA",
        "ag" => b"Q7KD2XW9RP4TN6YH8LC3VG5MJFSPZGTHVXNZWRA0",
        "ah" => b"7d29b46e83c5f1a0hg",
        other => panic!("no characters called {other}"),
    }
}

/// Returns a private key that `openssl` makes for this run alone, by the words
/// `args` say, its lines ended by `\n`.
///
/// # Panics
///
/// Where the machine has no `openssl`, or it makes none.
pub(crate) fn throwaway_key(args: &str) -> String {
    throwaway_key_of(&args.split(' ').collect::<Vec<_>>())
}

fn throwaway_key_of(args: &[&str]) -> String {
    let made = std::process::Command::new("openssl").args(args).output().expect("openssl runs");
    let key = String::from_utf8(made.stdout).expect("text");
    assert!(made.status.success() && key.starts_with("-----BEGIN") && key.trim_end().ends_with("-----"), "openssl {args:?} makes a key");
    key
}

/// What makes an RSA key and an EC one, each in the two forms it is written in,
/// for [`throwaway_key`].
pub(crate) const KEYS: [&str; 4] = [
    "genrsa 2048",
    "genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072",
    "ecparam -name prime256v1 -genkey -noout",
    "genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256",
];

/// Puts a value together from its shape: letters as they stand, and `{an:36}`
/// for 36 characters of the set `an`. `{}` parts a shape whose letters alone
/// would be a value.
pub(super) fn made(shape: &str) -> Vec<u8> {
    let (mut value, mut rest, mut n) = (Vec::new(), shape, 5usize);
    while let Some((letters, fill)) = rest.split_once('{') {
        value.extend_from_slice(letters.as_bytes());
        let (fill, after) = fill.split_once('}').expect("a fill is closed");
        if let Some((set, count)) = fill.split_once(':') {
            let set = charset(set);
            for _ in 0..count.parse::<usize>().expect("a count") {
                n = (n * 31 + 17) % 10_007;
                value.push(set[n % set.len()]);
            }
        }
        rest = after;
    }
    value.extend_from_slice(rest.as_bytes());
    value
}

/// Each service's form by the name the list has for it, and the shape of one
/// value of it as the service issues them: written from the services' own
/// tokens and not from the list's patterns.
const SHAPES: [(&str, &str); 112] = [
    ("1password-secret-key", "A3-{up:6}-{up:6}-{up:5}-{up:5}-{up:5}-{up:5}"),
    ("1password-service-account-token", "ops_{}eyJ{an:400}"),
    ("adobe-client-secret", "p8e-{an:32}"),
    ("age-secret-key", "AGE-SECRET-KEY-1{ag:58}"),
    ("airtable-personnal-access-token", "pat{an:14}.{hx:64}"),
    ("alibaba-access-key-id", "LTAI{an:20}"),
    ("anthropic-admin-api-key", "sk-ant-admin01-{an:93}AA"),
    ("anthropic-api-key", "sk-ant-api03-{an:40}-{an:52}AA"),
    ("artifactory-api-key", "AKCp{an:69}"),
    ("artifactory-reference-token", "cmVmd{an:59}"),
    ("authress-service-client-access-key", "sc_{lo:12}.{lo:4}.acc-{lo:16}.{lo:48}"),
    ("aws-access-token", "AKIA{32:16}"),
    ("aws-amazon-bedrock-api-key-long-lived", "ABSK{an:128}="),
    ("aws-amazon-bedrock-api-key-short-lived", "bedrock-api-key-{}YmVkcm9jay5hbWF6b25hd3MuY29t{an:80}=="),
    ("azure-ad-client-secret", "{an:3}8Q~{an:34}"),
    ("clickhouse-cloud-api-secret-key", "4b1d{an:38}"),
    ("clojars-api-token", "CLOJARS_{hx:60}"),
    ("cloudflare-origin-ca-key", "v1.0-{hx:24}-{hx:146}"),
    ("databricks-api-token", "dapi{hx:32}-2"),
    ("digitalocean-access-token", "doo_v1_{hx:64}"),
    ("digitalocean-pat", "dop_v1_{hx:64}"),
    ("digitalocean-refresh-token", "dor_v1_{hx:64}"),
    ("doppler-api-token", "dp.pt.{an:43}"),
    ("duffel-api-token", "duffel_live_{an:43}"),
    ("dynatrace-api-token", "dt0c01.{up:24}.{up:64}"),
    ("easypost-api-token", "EZAK{an:54}"),
    ("easypost-test-api-token", "EZTK{an:54}"),
    ("facebook-access-token", "{dg:15}|{an:27}"),
    ("facebook-page-access-token", "EAAC{an:180}"),
    ("flutterwave-encryption-key", "FLWSECK_TEST-{ah:12}"),
    ("flutterwave-public-key", "FLWPUBK_TEST-{ah:32}-X"),
    ("flutterwave-secret-key", "FLWSECK_TEST-{ah:32}-X"),
    ("flyio-access-token", "fm2_{an:160}=="),
    ("frameio-api-token", "fio-u-{an:64}"),
    ("gcp-api-key", "AIza{an:35}"),
    ("github-app-token", "ghs_{an:36}"),
    ("github-fine-grained-pat", "github_pat_{an:22}_{an:59}"),
    ("github-oauth", "gho_{an:36}"),
    ("github-pat", "ghp_{an:36}"),
    ("github-refresh-token", "ghr_{an:36}"),
    ("gitlab-cicd-job-token", "glcbt-{an:2}_{an:20}"),
    ("gitlab-deploy-token", "gldt-{an:20}"),
    ("gitlab-feature-flag-client-token", "glffct-{an:20}"),
    ("gitlab-feed-token", "glft-{an:20}"),
    ("gitlab-incoming-mail-token", "glimt-{an:25}"),
    ("gitlab-kubernetes-agent-token", "glagent-{an:50}"),
    ("gitlab-oauth-app-secret", "gloas-{an:64}"),
    ("gitlab-pat", "glpat-{an:20}"),
    ("gitlab-pat-routable", "glpat-{an:44}.01{lo:7}"),
    ("gitlab-ptt", "glptt-{hx:40}"),
    ("gitlab-rrt", "GR1348941{an:20}"),
    ("gitlab-runner-authentication-token", "glrt-{an:20}"),
    ("gitlab-runner-authentication-token-routable", "glrt-t3_{an:44}.01{lo:7}"),
    ("gitlab-scim-token", "glsoat-{an:20}"),
    ("gitlab-session-cookie", "_gitlab_session={hx:32}"),
    ("grafana-api-key", "eyJrIjoi{an:88}=="),
    ("grafana-cloud-api-token", "glc_{an:120}="),
    ("grafana-service-account-token", "glsa_{an:32}_{hx:8}"),
    ("harness-api-key", "pat.{an:22}.{hx:24}.{an:20}"),
    ("hashicorp-tf-api-token", "{an:14}.atlasv1.{an:67}"),
    ("heroku-api-key-v2", "HRKU-AA{an:58}"),
    ("huggingface-access-token", "hf_{le:34}"),
    ("huggingface-organization-api-token", "api_org_{le:34}"),
    ("infracost-api-token", "ico-{an:32}"),
    ("intra42-client-secret", "s-s4t2ud-{hx:64}"),
    ("linear-api-key", "lin_api_{an:40}"),
    ("maxmind-license-key", "{an:6}_{an:29}_mmk"),
    ("microsoft-teams-webhook", "https://{le:8}.webhook.office.com/webhookb2/{hx:8}-{hx:4}-{hx:4}-{hx:4}-{hx:12}@{hx:8}-{hx:4}-{hx:4}-{hx:4}-{hx:12}/IncomingWebhook/{hx:32}/{hx:8}-{hx:4}-{hx:4}-{hx:4}-{hx:12}"),
    ("notion-api-token", "ntn_{dg:11}{an:35}"),
    ("npm-access-token", "npm_{an:36}"),
    ("octopus-deploy-api-key", "API-{up:26}"),
    ("openai-api-key", "sk-proj-{an:74}T3BlbkFJ{an:74}"),
    ("openshift-user-token", "sha256~{an:43}"),
    ("perplexity-api-key", "pplx-{an:48}"),
    ("planetscale-api-token", "pscale_tkn_{an:64}"),
    ("planetscale-oauth-token", "pscale_oauth_{an:64}"),
    ("planetscale-password", "pscale_pw_{an:64}"),
    ("postman-api-token", "PMAK-{hx:24}-{hx:34}"),
    ("prefect-api-token", "pnu_{an:36}"),
    ("pulumi-api-token", "pul-{hx:40}"),
    ("pypi-upload-token", "pypi-AgEIcHlwaS5vcmc{an:140}"),
    ("readme-api-token", "rdme_{lo:70}"),
    ("rubygems-api-token", "rubygems_{hx:48}"),
    ("scalingo-api-token", "tk-us-{an:48}"),
    ("sendgrid-api-token", "SG.{an:22}.{an:43}"),
    ("sendinblue-api-token", "xkeysib-{hx:64}-{an:16}"),
    ("sentry-org-token", "sntrys_{}eyJpYXQiO{an:60}LCJyZWdpb25fdXJs{an:40}=_{an:43}"),
    ("sentry-user-token", "sntryu_{hx:64}"),
    ("settlemint-application-access-token", "sm_aat_{an:16}"),
    ("settlemint-personal-access-token", "sm_pat_{an:16}"),
    ("settlemint-service-access-token", "sm_sat_{an:16}"),
    ("shippo-api-token", "shippo_live_{hx:40}"),
    ("shopify-access-token", "shpat_{hx:32}"),
    ("shopify-custom-access-token", "shpca_{hx:32}"),
    ("shopify-private-app-access-token", "shppa_{hx:32}"),
    ("shopify-shared-secret", "shpss_{hx:32}"),
    ("sidekiq-sensitive-url", "{hx:8}:{hx:8}"),
    ("slack-app-token", "xapp-1-A{up:10}-{dg:13}-{hx:64}"),
    ("slack-bot-token", "xoxb-{dg:12}-{dg:13}-{an:24}"),
    ("slack-config-access-token", "xoxe.xoxp-1-{up:166}"),
    ("slack-config-refresh-token", "xoxe-1-{up:146}"),
    ("slack-legacy-bot-token", "xoxb-{dg:9}-{an:26}"),
    ("slack-legacy-token", "xoxs-{dg:11}-{dg:11}-{dg:12}-{hx:10}"),
    ("slack-legacy-workspace-token", "xoxa-2-{an:48}"),
    ("slack-user-token", "xoxp-{dg:12}-{dg:12}-{dg:13}-{hx:32}"),
    ("slack-webhook-url", "https://hooks.slack.com/services/T{up:10}/B{up:10}/{an:24}"),
    ("sourcegraph-access-token", "sgp_{hx:16}_{hx:40}"),
    ("square-access-token", "sq0atp-{an:22}"),
    ("stripe-access-token", "sk_live_{an:99}"),
    ("twilio-api-key", "SK{hx:32}"),
    ("vault-batch-token", "hvb.{an:160}"),
    ("vault-service-token", "hvs.{an:95}"),
];

/// Where a form's value stands in what it is found by: before it and after.
fn around(name: &str) -> (&'static str, &'static str) {
    match name {
        "sidekiq-sensitive-url" => ("https://", "@gems.contribsys.com/"),
        _ => ("", ""),
    }
}

pub(super) fn own() -> OwnSecrets {
    OwnSecrets::none()
}

/// What the list finds in `text`.
fn found(text: &[u8]) -> Vec<Found> {
    by_the_list(own().beside(None), &[text]).expect("the list judges")
}

/// What the list finds in a text that comes in `parts`, each searched as it
/// comes.
fn in_parts(own: &OwnSecrets, parts: &[&[u8]]) -> Vec<Found> {
    let mut scan = Scan::of_text(own.beside(None)).at_every_part();
    for part in parts {
        scan.part(part).expect("the list judges");
    }
    scan.end().expect("the list judges")
}

/// The kinds and the exact bytes found in `text`.
fn values(text: &[u8]) -> Vec<(Kind, Vec<u8>)> {
    found(text).into_iter().map(|one| (one.kind, one.secret.bytes().to_vec())).collect()
}

/// What stops a text of the caller's.
fn stopped(text: &[u8]) -> Stopped {
    look(Matter::of_text("the page", text, &own())).expect_err("something stops it")
}

/// One made value of a service's.
fn token() -> Vec<u8> {
    made("ghp_{an:36}")
}

fn text_of(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

// The list.

#[test]
fn every_service_of_the_list_is_met_by_a_value_of_its_own() {
    assert_eq!(SHAPES.map(|(name, _)| name), std::array::from_fn(|n| SERVICES[n].name), "a shape for each form, in the list's order");
    for ((name, shape), form) in SHAPES.iter().zip(&SERVICES) {
        let (before, after) = around(name);
        let value = made(shape);
        let text = text_of(&[before.as_bytes(), &value, after.as_bytes()]);
        assert!(values(&text).contains(&(Kind::Service(form.told), value)), "{name} is found whole");
    }
}

#[test]
fn a_value_is_met_wherever_prose_and_code_put_it_and_is_told_to_its_exact_end() {
    // What may stand right after a value, and right before one.
    let after: [&[u8]; 17] = [b".", b". Then", b",", b", and", b";", b":", b")", b"]", b"}", b">", b"\"", b"'", b"`", b" ", b"\\n", b"\\\"", b"\n"];
    let before: [&[u8]; 11] = [b"", b" ", b"\"", b"'", b"(", b"`", b"=", b"\\n", b"\\r", b"\\t", "\u{e9}".as_bytes()];
    for ((name, shape), form) in SHAPES.iter().zip(&SERVICES) {
        let value = made(shape);
        let (opens, shuts) = around(name);
        let mut text = Vec::new();
        let mut places = Vec::new();
        for (ahead, behind) in after.iter().map(|mark| (&b" "[..], *mark)).chain(before.iter().map(|mark| (*mark, &b" "[..]))) {
            // This form's own opening refuses a letter, the one after the
            // written break among them.
            if *name == "azure-ad-client-secret" && ahead.starts_with(b"\\") {
                continue;
            }
            text.extend_from_slice(b"\nA line: ");
            text.extend_from_slice(ahead);
            text.extend_from_slice(opens.as_bytes());
            places.push(text.len() as u64);
            text.extend_from_slice(&value);
            text.extend_from_slice(shuts.as_bytes());
            text.extend_from_slice(behind);
        }
        // And at the end of the text.
        text.extend_from_slice(b"\nThe last: ");
        text.extend_from_slice(opens.as_bytes());
        places.push(text.len() as u64);
        text.extend_from_slice(&value);
        text.extend_from_slice(shuts.as_bytes());
        let met: Vec<Found> = found(&text).into_iter().filter(|one| one.kind == Kind::Service(form.told)).collect();
        assert_eq!(met.iter().map(|one| one.at).collect::<Vec<_>>(), places, "{name}: each one is met where it stands");
        assert!(met.iter().all(|one| one.secret.bytes() == value), "{name}: and nothing beside it is told with it");
    }
}

#[test]
fn the_eighteen_made_values_are_judged_as_the_list_was_chosen_for() {
    let line = |text: &str| text.as_bytes().to_vec();
    let key = text_of(&[b"-----BEGIN PRIV", b"ATE KEY-----\n", &made("{an:64}"), b"\n", &made("{an:64}"), b"\n-----END PRIV", b"ATE KEY-----"]);
    let file = text_of(&[b"{\"type\":\"skep", b"-key\",\"seed\":\"", &made("{hx:64}"), b"\"}"]);
    let caught = [
        key,
        file,
        text_of(&[b"t = ", &token()]),
        made("github_pat_{an:82}"),
        made("glpat-{an:20}"),
        made("AKIA{32:16}"),
        made("k=\"sk-ant-api03-{an:93}AA\""),
        made("k=\"sk-proj-{an:74}T3BlbkFJ{an:74}\""),
        made("k=\"AIza{an:35}\""),
        made("npm_{lo:36}"),
        made("pypi-AgEIcHlwaS5vcmc{an:70}"),
        made("xoxb-{dg:12}-{dg:12}-{an:24}"),
        made("k=\"sk_live_{an:40}\""),
        made("k=\"SG.{an:66}\""),
        made("postgres://admin:{an:14}@db.example.net/main"),
    ];
    for (n, text) in caught.iter().enumerate() {
        assert_eq!(found(text).len(), 1, "value {n} is caught, once");
    }
    let passed = [made("k=\"ey{an:34}.ey{an:60}.{an:43}\""), made("api_key = \"{an:32}\""), line("the password is horse-battery-9")];
    for (n, text) in passed.iter().enumerate() {
        assert_eq!(found(text), [], "value {n} has no form the list can be sure of");
    }
}

#[test]
fn a_private_key_is_met_by_its_opening_and_the_key_after_it() {
    for (opening, closing) in [("", ""), ("RSA ", ""), ("OPENSSH ", ""), ("ENCRYPTED ", ""), ("PGP ", " BLOCK")] {
        let line = |word: &str| format!("-----{word} {opening}PRIV{}{closing}-----", "ATE KEY");
        let body = String::from_utf8(made("{an:64}")).expect("letters");
        for ends in ["\n", "\r\n", "\\n"] {
            let text = format!("{}{ends}{body}{ends}{}", line("BEGIN"), line("END"));
            assert_eq!(values(text.as_bytes()).iter().map(|(kind, _)| *kind).collect::<Vec<_>>(), [Kind::PrivateKey], "{opening:?} with {ends:?}");
        }
        assert_eq!(found(line("BEGIN").as_bytes()), [], "the opening line alone holds no key");
    }
}

/// The two lines that a private key stands between.
pub(super) fn key_lines() -> (String, String) {
    let line = |word: &str| format!("-----{word} PRIV{}-----", "ATE KEY");
    (line("BEGIN"), line("END"))
}

/// What a page on keys prints that is long and no secret, each with the words
/// before it on its line: the public half of a key that `openssl` makes, in the
/// block it prints and in a DKIM record, as one string and as two; OpenSSH's
/// public keys; and the hashes of a script and of a package.
pub(crate) fn harmless_runs() -> Vec<(&'static str, String)> {
    let dir = tempfile::tempdir().expect("a folder");
    let file = dir.path().join("key.pem");
    std::fs::write(&file, throwaway_key(KEYS[0])).expect("written");
    let public = throwaway_key_of(&["pkey", "-pubout", "-in", file.to_str().expect("a path")]);
    let one_line: String = public.lines().filter(|line| !line.starts_with('-')).collect();
    let body = |set: &str| String::from_utf8(made(set)).expect("letters");
    vec![
        ("a public key", public.clone()),
        ("a certificate", public.replace("PUBLIC KEY", "CERTIFICATE")),
        ("an armoured public key", public.replace("PUBLIC KEY", "PGP PUBLIC KEY BLOCK").replace("MII", "mQE").replace("AQAB", "zz")),
        ("a DKIM record", format!("mail._domainkey IN TXT \"v=DKIM1; k=rsa; p={one_line}\"")),
        ("a DKIM record in two strings", format!("mail._domainkey IN TXT ( \"v=DKIM1; k=rsa; p={}\"\n  \"{}\" )", &one_line[..200], &one_line[200..])),
        ("an ssh public key", format!("ssh-ed25519 {}{} me@example.org", "AAAAC3NzaC1lZDI1NTE5AAAAI", body("{an:43}"))),
        ("an RSA ssh public key", format!("ssh-rsa {}{}= me@example.org", "AAAAB3NzaC1yc2EAAAADAQABAAAB", body("{an:340}"))),
        ("a script's hash", format!("<script src=\"/app.js\" integrity=\"sha384-{}\"></script>", body("{an:64}"))),
        ("a package's hash", format!("    \"integrity\": \"sha512-{}==\",", body("{an:86}"))),
    ]
}

/// The kinds met in a page that is new as a whole.
fn kinds_in(page: &str) -> Vec<Kind> {
    values(page.as_bytes()).into_iter().map(|(kind, _)| kind).collect()
}

/// A KEY IS MET WHATEVER A HINT ABOVE IT SAYS: words of its lines, a line with
/// its dashes cut, a certificate's own line, or something public printed whole
/// between the two.
#[test]
fn a_key_is_met_under_any_hint() {
    let (opening, closing) = key_lines();
    let mut hints: Vec<String> = [
        "",
        "Paste here all that stands between -----BEGIN and -----END\n",
        "(paste the whole key here, -----BEGIN… and -----END… lines too)\n",
        "It starts with -----BEGIN PRIVATE KEY\n",
        "-----BEGIN CERTIFICATE-----\n",
        "-----BEGIN\n",
        "-----END\n",
        "----------------------------------------\n",
    ]
    .map(str::to_string)
    .to_vec();
    hints.extend([format!("Include the lines `{opening}` and `{closing}` too.\n"), format!("{closing}\n"), format!("{}\n", &opening[..opening.len() - 1])]);
    hints.extend(harmless_runs().into_iter().map(|(_, run)| format!("Not {run}\n\n")));
    for made in KEYS {
        let key = throwaway_key(made);
        let (first, rest) = key.split_once('\n').expect("lines");
        for hint in &hints {
            assert!(kinds_in(&format!("Set up\n{first}\n{hint}{rest}\nEnd\n")).contains(&Kind::PrivateKey), "{made}, under {hint:?}");
        }
    }
}

/// A PAGE THAT IS NEW AS A WHOLE IS JUDGED BY THE LIST'S FORM ALONE: an opening
/// line with a long run close behind it is a key whatever that run seems to be.
/// What looks harmless there may be the line a key stands behind.
#[test]
fn a_long_run_close_behind_an_opening_line_is_a_key_whatever_it_looks_like() {
    let (opening, closing) = key_lines();
    let template = format!("{opening}\n...\n{closing}\n");
    for (what, run) in harmless_runs() {
        assert_eq!(kinds_in(&format!("{template}\nThe other:\n\n{run}\n")), [Kind::PrivateKey], "{what}");
    }
    assert_eq!(kinds_in(&template), [], "a template alone holds none");
    assert_eq!(kinds_in(&format!("{template}{}{}", "a word ".repeat(50), "x".repeat(70))), [], "nor does one with nothing long close behind it");
}

/// Returns `bytes` in base64, those of the last three that are not all there
/// left out.
pub(super) fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let four = |three: &[u8; 3]| (0..4).map(|n| char::from(DIGITS[(u32::from_be_bytes([0, three[0], three[1], three[2]]) >> (18 - 6 * n) & 63) as usize])).collect::<String>();
    bytes.as_chunks().0.iter().map(four).collect()
}

/// Returns the plain filler of a form's shape: `one` in every place that a
/// service fills.
fn filled(shape: &str, one: &str) -> String {
    let mut text = String::new();
    for (n, piece) in shape.split('{').enumerate() {
        let (fill, letters) = if n == 0 { ("", piece) } else { piece.split_once('}').expect("a fill is closed") };
        text.push_str(&one.repeat(fill.split_once(':').map_or(0, |(_, count)| count.parse().expect("a count"))));
        text.push_str(letters);
    }
    text
}

/// What a page tells of a service's: an address may be told by its password
/// too, and a password of noughts is judged as one.
fn services_in(text: &str) -> Vec<Kind> {
    kinds_in(text).into_iter().filter(|kind| *kind != Kind::Address).collect()
}

#[test]
fn a_plain_filler_in_a_services_form_is_no_secret() {
    let (mut fillers, mut told) = (0, Vec::new());
    for (name, shape) in SHAPES {
        let (before, after) = around(name);
        for one in ["x", "X", "0", "9", "a", "A", "z"] {
            let filler = filled(shape, one);
            for page in ["{}", "T={}\n", "\"k\": \"{}\",", "Use `{}`.", "| {} |", "\\n{}\\n", "{}…", "<!-- {}-->"] {
                let text = page.replace("{}", &format!("{before}{filler}{after}"));
                if !services_in(&text).is_empty() {
                    told.push(format!("{name} filled with {one}, in {page}"));
                }
                fillers += 1;
            }
        }
    }
    assert!(told.is_empty(), "{} of {fillers} told:\n{}", told.len(), told.join("\n"));
    assert_eq!(fillers, 112 * 7 * 8);
    assert_eq!(kinds_in(&format!("{}{}", "ghp_", "x".repeat(300))), [], "one longer than the form");
    let readme = format!("export GITHUB_TOKEN={}{}\n", "ghp_", "x".repeat(36));
    assert!(look(Matter::of_text("the page", readme.as_bytes(), &own())).is_ok());
}

/// NOTHING BUT A PLAIN FILLER IS LET BY FOR HOW IT LOOKS: not a value of two
/// characters nor one that lies under its form's floor, as one token in some
/// thousands does; not a filler that a token or a word stands right against;
/// and not a value over the floor whose places are too short to be filled over
/// and over.
#[test]
fn a_value_that_is_no_plain_filler_by_itself_is_met() {
    let (filler, token) = (format!("{}{}", "ghp_", "x".repeat(36)), String::from_utf8(made("{an:36}")).expect("letters"));
    for (what, value) in [
        ("two characters in turn", format!("{}{}", "ghp_", "12".repeat(18))),
        ("two rows", format!("{}{}{}", "ghp_", "x".repeat(18), "0".repeat(18))),
        ("a pattern", format!("{}{}", "SK", "deadbeef".repeat(4))),
        ("one under the floor", format!("{}{}", "AKIA", "BBBBBBCCCDDEFGHI")),
        ("four places of one character", format!("{}{}", "xoxo-", "1-2-3-4")),
        ("a token behind the filler", format!("{filler}{token}")),
        ("a token behind a filler that is too long", format!("{filler}xxxxxxxx{token}")),
        ("a token behind the signs that fill one up", format!("{}{}=={token}", "glc_", "x".repeat(40))),
        ("a token behind one of two halves", format!("{}{}.01xxxxxxx{token}", "glpat-", "x".repeat(44))),
        ("a token before the filler", format!("{token}{filler}")),
        ("a token before what is left of the filler", format!("{}{token}{}", "sk_live_", "x".repeat(24))),
        ("words behind the filler", format!("{filler}_replace_me")),
    ] {
        assert_eq!(services_in(&format!("T={value}\n")).len(), 1, "{what}");
    }
}

/// A FILLER THAT LIES OVER TWO PARTS OF A TEXT is judged by its whole word.
#[test]
fn a_filler_is_told_from_a_token_wherever_the_text_is_cut() {
    let filler = format!("{}{}", "ghp_", "x".repeat(40));
    for (word, told) in [(filler.clone(), 0), (format!("{filler}{}", "Q7kd2xW9"), 1), (format!("Q7kd2xW9{filler}"), 1)] {
        let text = format!("{}T={word}\n", "words of a line\n".repeat(300));
        for cut in text.len() - 70..=text.len() {
            assert_eq!(in_parts(&own(), &[&text.as_bytes()[..cut], &text.as_bytes()[cut..]]).len(), told, "cut {} from the end", text.len() - cut);
        }
    }
}

/// A TOKEN IS MET BEFORE WHAT IS LEFT OF ITS PLACEHOLDER, one `x` of it or
/// hundreds: whoever types it in front of them and forgets them sends it whole.
#[test]
fn a_token_is_met_before_what_is_left_of_its_placeholder() {
    let mut missed = Vec::new();
    for (name, shape) in SHAPES {
        let (before, after) = around(name);
        for one in ["x", "X", "0"] {
            for count in [1usize, 3, 12, 40, 300] {
                // The one ends where its address goes on, and the other asks for
                // a word's edge within its own form too.
                if after.is_empty() && name != "openai-api-key" {
                    let text = text_of(&[b"T=", before.as_bytes(), &made(shape), one.repeat(count).as_bytes(), b"\n"]);
                    if !values(&text).iter().any(|(kind, _)| matches!(kind, Kind::Service(_))) {
                        missed.push(format!("{name}: {count} of {one}"));
                    }
                }
            }
        }
    }
    assert!(missed.is_empty(), "{} missed:\n{}", missed.len(), missed.join("\n"));
}

/// WHAT A NOTEBOOK, A STYLE SHEET AND A PAGE HOLD IN BASE64 IS NO TOKEN, though
/// the noughts of small numbers spell the letters that one form opens with.
#[test]
fn numbers_in_base64_are_no_token() {
    for first in 1..400u32 {
        let figures: Vec<u8> = (first..first + 12).flat_map(|n| f64::from(n).to_le_bytes()).collect();
        let counts: Vec<u8> = (first..first + 60).flat_map(u32::to_be_bytes).collect();
        for bytes in [figures, counts] {
            assert_eq!(kinds_in(&format!("{{\"dtype\":\"f8\",\"bdata\":\"{}\"}}", base64(&bytes))), [], "from {first} on");
        }
    }
}

#[test]
fn a_key_file_of_skeps_is_met_in_either_order_escaped_or_not() {
    let facts = Facts { account: "1.1.0.1".to_string(), principal: 7, origin: crate::Origin::parse("https://board.example").expect("an origin") };
    for anchor in [false, true] {
        let label = Label::new("of the desk").expect("a label");
        let json = KeyFile::new(Seed::fresh(), anchor, Some(label), Some(&facts)).to_json();
        let kinds = |text: &str| values(text.as_bytes()).into_iter().map(|(kind, _)| kind).collect::<Vec<_>>();
        assert_eq!(kinds(&json), [Kind::KeyFile], "as it is written, an anchor's exported file too: {anchor}");
        assert_eq!(kinds(&serde_json::to_string(&json).expect("a string of code")), [Kind::KeyFile], "in a string of code");
        let wide = json.replace(':', " :\n  ").replace(',', "\n,\t");
        assert_eq!(kinds(&wide), [Kind::KeyFile], "in any white space");
        let seed = json.split("\"seed\"").nth(1).and_then(|rest| rest.split('"').nth(1)).expect("its seed").to_string();
        let turned = format!("{{\"seed\":\"{seed}\",\"public\":\"{}\",\"type\":\"skep{}\"}}", "ab".repeat(900), "-key");
        assert_eq!(kinds(&turned), [Kind::KeyFile], "with its seed before its type");
    }
}

#[test]
fn an_address_is_met_by_its_password_and_one_that_everybody_writes_is_let_by() {
    let password = made("{an:14}");
    for scheme in ["postgres", "https", "HTTPS", "mongodb+srv", "amqp"] {
        let text = text_of(&[scheme.as_bytes(), b"://admin:", &password, b"@db.example.net/main"]);
        assert_eq!(values(&text), [(Kind::Address, password.clone())], "{scheme}");
    }
    for known in ["pass", "password", "PASSWORD", "Pass", "***", "********", "xxx", "XXXXX"] {
        assert_eq!(found(format!("postgres://admin:{known}@db.example.net").as_bytes()), [], "{known}");
    }
    for text in ["https://example.net/a:b@c", "https://$USER:$TOKEN@example.net", "https://<user>:<secret>@example.net", "https://admin@example.net"] {
        assert_eq!(found(text.as_bytes()), [], "{text}");
    }
}

#[test]
fn an_access_key_out_of_a_manual_is_let_by() {
    let sample = text_of(&[b"AKIA", b"IOSFODNN7", b"EXAMPLE"]);
    assert_eq!(found(&sample), []);
    assert_eq!(found(&made("AKIA{32:16}")).len(), 1);
}

/// The whole of each secret found in `text`: what an owner's line is made over.
fn wholes(found: Vec<Found>) -> Vec<Option<String>> {
    found.into_iter().map(|one| one.whole.map(|(_, whole)| String::from_utf8(whole.bytes().to_vec()).expect("letters"))).collect()
}

/// A made private key of `lines` lines, `ends` at the end of its last one.
fn a_key(lines: usize, ends: &str) -> String {
    let line = |word: &str| format!("-----{word} RSA PRIV{}-----", "ATE KEY");
    let body: Vec<String> = (0..lines).map(|n| String::from_utf8(made("{an:64}")).expect("letters").replacen(char::is_alphanumeric, &format!("{n}+"), 1)).collect();
    format!("{}\n{}\n{ends}==\n{}", line("BEGIN"), body.join("\n"), line("END"))
}

/// THE VALUE OF A MATCH IS THE WHOLE SECRET, and nothing two of a kind share
/// (PUB-2996): a private key with both its lines, whatever its line breaks; one cut
/// short up to its last run, though a whole one stands under it; a token as far as
/// its word goes; and an address up to where it names its host.
#[test]
fn the_whole_of_a_secret_is_what_a_line_is_made_over() {
    let whole = |text: &str| wholes(found(text.as_bytes()));
    let (one, two) = (a_key(12, "Q1w2"), a_key(12, "Q1w3"));
    for (before, after) in [("", ""), ("see\n", "\n"), ("key: \"", "\" # and more\n")] {
        assert_eq!(whole(&format!("{before}{one}{after}")), [Some(one.clone())]);
    }
    assert_eq!(whole(&format!("{one}\n{two}\n")), [Some(one.clone()), Some(two.clone())]);
    let returns = one.replace('\n', "\r\n");
    assert_eq!(whole(&format!("{returns}\r\n")), [Some(returns.clone())]);
    let escaped = one.replace('\n', "\\n");
    assert_eq!(whole(&format!("k = \"{escaped}\"")), [Some(escaped.clone())]);
    let cut = one.rsplit_once('\n').expect("a last line").0;
    assert_eq!(whole(&format!("{cut}\n")), [Some(cut.to_string())], "with no closing line, all there is");
    assert_eq!(whole(&format!("{cut}\nand then\n{two}\n")), [Some(cut.to_string()), Some(two.clone())], "two keys");

    let token = String::from_utf8(token()).expect("letters");
    for (after, more) in [("", ""), (" and", ""), ("-more", "-more"), ("x9 y", "x9"), ("\n", ""), (".", "")] {
        assert_eq!(whole(&format!("T={token}{after}")), [Some(format!("{token}{more}"))], "{after:?}");
    }
    let password = String::from_utf8(made("{an:14}")).expect("letters");
    for after in ["/main?x=1", " and", "\"", ""] {
        assert_eq!(whole(&format!("url postgres://admin:{password}@db.example.net{after}")), [Some(format!("postgres://admin:{password}@db.example.net"))], "{after:?}");
    }
}

/// An address of a made database whose password is `password`.
fn an_address(password: &str) -> String {
    ["postgres", "://admin:", password, "@db.example.net"].concat()
}

/// A PASSWORD THAT HOLDS AN `@` IS NO SHORTER ONE'S: a form ends it at the first,
/// and a value cut there would let every password pass that begins like it. The
/// host is the one behind the last `@` of what is written there, whatever sign
/// stands between; and what the text says around an address is none of it, so that
/// it is the same value wherever it stands.
#[test]
fn an_address_is_whole_whatever_its_password_holds() {
    let whole = |text: &str| wholes(found(text.as_bytes()));
    let passwords = ["hunter", "hunter@2024", "hunter@2024!Rk9x", "hunter@2024#a", "hunter@2024#b", "hunter@20/24", "hunter@20/25", "hunter@2024a", "hunter@20'24", "hunter@20\"\"24", "hunter@20\\\"24", "hunter@20é4"];
    for one in passwords {
        for (before, after) in [("", ""), ("x ", " y"), ("\"", "\""), ("url=\"", "/app?x=1\", \"mail\": \"me@example.org\""), ("see ", ". And me@example.org"), ("", ":5432/app\n"), ("(", ")"), ("**", "**"), ("", ",")] {
            assert_eq!(whole(&format!("{before}{}{after}", an_address(one))), [Some(an_address(one))], "{one:?} between {before:?} and {after:?}");
        }
        for text in [format!("a page\n{} \nand more", an_address(one)), format!("a page\n\"{}\",\"me@example.org\"\n", an_address(one))] {
            for cut in 0..=text.len() {
                let parts = [&text.as_bytes()[..cut], &text.as_bytes()[cut..]];
                assert_eq!(wholes(in_parts(&own(), &parts)), [Some(an_address(one))], "{one:?} cut at {cut} of {text:?}");
            }
        }
    }
    // One right behind another is another, and so is another host.
    let two = format!("{},{}", an_address("hunter2"), an_address("hunter3"));
    assert_eq!(whole(&two), [Some(an_address("hunter2")), Some(an_address("hunter3"))]);
    let at = |host: &str| ["postgres", "://admin:hunter2@", host].concat();
    assert_eq!(whole(&format!("{} {}", at("db_one/x"), at("db_two/x"))), [Some(at("db_one")), Some(at("db_two"))]);
    // Where what was read ends, more of the password may follow.
    let judged = |goes_on: bool| {
        let run = format!("a page {}", an_address("hunter@2024"));
        let mut passages = version(&[(true, run.as_bytes())]);
        passages.extend(goes_on.then(|| Passage::withheld(Ispan::new(trunk(), 1, 3))));
        look(Matter::of_version(&draft(), passages, &own(), &session())).expect_err("met").matches[0].whole().cloned()
    };
    assert_eq!((judged(false).is_some(), judged(true)), (true, None));
}

/// NO WRITING CUTS A PASSWORD SHORT: a mark that stands in it, as a shell, a language
/// or a page writes one within its own, closes nothing. Two passwords that part only
/// behind such a mark are two values, whatever stands around them.
#[test]
fn a_mark_within_its_own_marks_closes_no_address() {
    let whole = |text: &str| wholes(found(text.as_bytes()));
    let writings: [(&str, &str, &str, &str); 11] = [
        ("A='", "'", r"'\''", "a shell's word"),
        ("A='", "'", r#"'"'"'"#, "the same by the other mark"),
        ("A=\"", "\"", "\\\"", "a shell's other word, and JSON"),
        ("'", "'", "''", "YAML and SQL"),
        ("a,\"", "\",b", "\"\"", "a table"),
        ("k = '''", "'''", "'", "three marks"),
        ("k = \"\"\"", "\"\"\"\n", "\"", "three of the other"),
        ("see ``", "`` too", "`", "doubled back ticks"),
        ("{\"db\":\"", "\",\"owner\":\"me@example.org\"}", "\\\"", "JSON with a mail behind it"),
        ("A='hunter' B='", "'\n", r"'\''", "a word behind another"),
        ("A=", "\n", "'", "no marks at all"),
    ];
    for (opens, ends, mark, what) in writings {
        let written = |password: &str| format!("{opens}{}/app{ends}", an_address(&password.replace('|', mark)));
        let values = ["hunter@20|24", "hunter@20|99Zx", "hunter@20"].map(|password| whole(&written(password)));
        for value in &values {
            assert_eq!(value.len(), 1, "{what}: {value:?}");
            assert!(value[0].as_ref().is_some_and(|value| value.ends_with("@db.example.net")), "{what}: {value:?}");
        }
        assert!(values[0] != values[1] && values[0] != values[2] && values[1] != values[2], "{what}: {values:?}");
    }
}

/// ONE ADDRESS IS ONE VALUE WHATEVER STANDS BEHIND ITS SERVER'S NAME, a scope, a
/// version or a mail's name among it, so its owner lets it pass once; and a name with
/// no dot in it, or with nothing of an address behind it, may be the password's own.
#[test]
fn an_address_ends_at_its_servers_name_whatever_stands_behind() {
    let whole = |text: &str| wholes(found(text.as_bytes()));
    let at = |host: &str| Some(["https", "://bot:q7Rk2mZp@", host].concat());
    let written = |host: &str, behind: &str| format!("x {}{behind} y", at(host).unwrap_or_default());
    for behind in ["/@types/node/-/node-1.0.1.tgz\",", "/x/y.git@v1.2", "/?to=ann@example.org", ":5432/app?user=a@b", "?a=b@c.org", "#a@b", "/a</url><mail>ann@example.org</mail>", "/x,me@example.org", ""] {
        assert_eq!(whole(&written("npm.example.net", behind)), [at("npm.example.net")], "{behind}");
    }
    // Nobody can tell whether the password goes on: it is then taken to.
    for (host, behind, ends) in [("localhost", "/app@x", "localhost/app@x"), ("a.example", ",b@c.example.net/x", "a.example,b@c.example.net"), ("a..b", "/c@d", "a..b/c@d"), ("a.b-", "/c@d", "a.b-/c@d")] {
        assert_eq!(whole(&written(host, behind)), [at(ends)], "{host}{behind}");
    }
    // The next address is no part of it, and a scheme that the password writes is.
    let two = format!("{},{}", at("localhost/a").unwrap_or_default(), at("localhost/b").unwrap_or_default());
    assert_eq!(whole(&two), [at("localhost"), at("localhost")]);
    assert_eq!(whole(&written("xs://y", "@db.example.net/z")), [at("xs://y@db.example.net")]);
    // At a cut between two parts it is the same.
    let text = written("npm.example.net", "/@types/node");
    for cut in 0..=text.len() {
        assert_eq!(wholes(in_parts(&own(), &[&text.as_bytes()[..cut], &text.as_bytes()[cut..]])), [at("npm.example.net")], "cut at {cut}");
    }
}

/// An address with a password and no name before it is met as one with a name is, and
/// told by the same words; one with no password is none.
#[test]
fn an_address_with_no_name_before_its_password_is_met() {
    let address = ["redis", "://:hunter2x@cache.example.net"].concat();
    assert_eq!(wholes(found(format!("URL={address}:6379/0\n").as_bytes())), [Some(address)]);
    for none in ["redis://:@cache.example.net", "redis://:password@cache.example.net", "http://:8080/a@b", "redis://cache.example.net:6379/a@b", "redis://:$PW@cache.example.net"] {
        assert_eq!(found(none.as_bytes()), [], "{none}");
    }
}

/// A TOKEN IS WHOLE BY THE SIGNS OF ITS OWN FORM, which are held here for good: a
/// line that stands was made over a value that ended by them. A form's own signs
/// go on in it, and none of another's; a full stop that ends it is the sentence's.
/// No token has a whole in a row of them that never ends.
#[test]
fn a_token_ends_where_no_sign_of_its_form_follows() {
    let signs: Vec<(&str, String)> = SERVICES.iter().map(|form| (form.name, String::from_utf8(signs_of(form.pattern)).expect("signs"))).filter(|(_, signs)| !signs.is_empty()).collect();
    let expected = [
        ("1password-service-account-token", "+/="),
        ("authress-service-client-access-key", "+/="),
        ("aws-amazon-bedrock-api-key-long-lived", "+/="),
        ("aws-amazon-bedrock-api-key-short-lived", "+/="),
        ("azure-ad-client-secret", ".~"),
        ("duffel-api-token", "="),
        ("flyio-access-token", "+/="),
        ("frameio-api-token", "="),
        ("grafana-api-key", "="),
        ("grafana-cloud-api-token", "+/="),
        ("hashicorp-tf-api-token", "="),
        ("planetscale-api-token", "=."),
        ("planetscale-oauth-token", "=."),
        ("planetscale-password", "=."),
        ("sendgrid-api-token", "=."),
        ("sentry-org-token", "+/="),
        ("sidekiq-sensitive-url", "/"),
        ("slack-webhook-url", "+/"),
    ];
    assert_eq!(signs, expected.map(|(name, signs)| (name, signs.to_string())));

    let whole = |text: &str| wholes(found(text.as_bytes()));
    let of = |shape: &str| String::from_utf8(made(shape)).expect("letters");
    let password = of("pscale_pw_{an:40}");
    for (after, more) in [(".", ""), (". And", ""), (".b7", ".b7"), (".b7.c8=.", ".b7.c8="), ("/x", ""), (" ", "")] {
        assert_eq!(whole(&format!("p: {password}{after}")), [Some(format!("{password}{more}"))], "{after:?}");
    }
    let token = String::from_utf8(token()).expect("letters");
    for after in ["/x", "=", "+a", "~", ".b7"] {
        assert_eq!(whole(&format!("{token}{after}")), [Some(token.clone())], "{after:?} is no sign of its form");
    }
    let row = token.repeat(600);
    let all = whole(&row);
    let (none, some): (Vec<_>, Vec<_>) = (all.iter().filter(|one| one.is_none()).collect(), all.iter().flatten().collect());
    assert_eq!((all.len(), none.len() + some.len()), (600, 600), "each is told all the same");
    assert!(none.len() > 150 && some.iter().all(|one| one.len() <= token.len() + WIDEST_WORD), "{} with no whole", none.len());
    assert_eq!(all, wholes(in_parts(&own(), &row.as_bytes().chunks(5000).collect::<Vec<_>>())), "however it is read");
}

/// A SECRET THAT COMES IN PARTS IS THE SAME ONE, however the parts fall and
/// though its closing line lies far past what is kept of a part; and one whose
/// end is not seen within reach has no whole at all, rather than a beginning
/// that others share.
#[test]
fn a_secret_in_parts_has_the_same_whole_or_none() {
    for lines in [12, 80, 400] {
        let key = a_key(lines, "Z9");
        let text = format!("a page\n{key}\nand its end\n");
        for width in [1000, 4096, 5003, 40_000] {
            let parts: Vec<&[u8]> = text.as_bytes().chunks(width).collect();
            assert_eq!(wholes(in_parts(&own(), &parts)), [Some(key.clone())], "{lines} lines in parts of {width}");
        }
    }
    let far = a_key(1500, "Z9");
    let (opened, after) = (far.rsplit_once('\n').expect("a last line").0, "words that follow\n".repeat(6000));
    let text = format!("{opened}\n{after}");
    let parts: Vec<&[u8]> = text.as_bytes().chunks(4096).collect();
    assert_eq!(wholes(in_parts(&own(), &parts)), [None], "no closing line within reach");
}

#[test]
fn a_file_made_to_hold_keys_is_met_by_its_opening_and_by_its_name() {
    let openings: [&[u8]; 7] = [
        b"\x30\x82\x0a\x10\x02\x01\x03\x30\x82",
        b"\x30\x80\x02\x01\x03\x30\x80",
        b"\xfe\xed\xfe\xed\x00\x00\x00\x02",
        b"\xce\xce\xce\xce\x00\x00\x00\x01",
        b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5",
        b"\x03\xd9\xa2\x9a\x65\xfb\x4b\xb5",
        b"PuTTY-User-Key-File-3: ssh-ed25519",
    ];
    let through = |bytes: &[u8]| {
        let own = own();
        let mut look = FileLook::new(own.beside(None));
        look.part(bytes);
        let finds = look.end();
        assert!(!finds.failed);
        finds.found.into_iter().map(|one| (one.kind, one.at, one.line)).collect::<Vec<_>>()
    };
    for opening in openings {
        assert_eq!(through(opening), [(Kind::KeyStore, 0, 1)], "{opening:x?} as a whole file");
        assert_eq!(through(&text_of(&[opening, &[0x41; 9000]])), [(Kind::KeyStore, 0, 1)], "{opening:x?} at the head of a longer one");
        assert_eq!(through(&text_of(&[b" ", opening])), [], "{opening:x?} further in opens nothing");
    }
    for name in ["key.p12", "certs/server.PFX", "a.jks", "release.keystore", "id.ppk", "mine.kdbx", ".p12"] {
        assert!(holds_keys_by_name(name.as_bytes(), false), "{name}");
    }
    for name in [".env", "web/.env", ".netrc", ".npmrc", ".pypirc"] {
        assert!(holds_keys_by_name(name.as_bytes(), true), "{name} in a folder");
        assert!(!holds_keys_by_name(name.as_bytes(), false), "{name} anywhere else");
    }
    for name in ["env", ".env.example", "p12", "a.p12.txt", "keystore/readme", "x.env"] {
        assert!(!holds_keys_by_name(name.as_bytes(), true), "{name}");
    }
}

// The search.

#[test]
fn every_match_of_a_text_is_told_at_once() {
    let tokens: Vec<Vec<u8>> = [36, 36, 36].iter().zip(["ghp_", "gho_", "ghr_"]).map(|(n, opens)| made(&format!("{opens}{{an:{n}}}"))).collect();
    let apart = text_of(&[b"one\n", &tokens[0], b"\ntwo\n\n", &tokens[1], b"\n", &tokens[2]]);
    let told = stopped(&apart);
    let lines: Vec<Place> = told.matches.iter().map(|one| one.place.clone()).collect();
    assert_eq!(lines, [2, 5, 6].map(|line| Place::Text { what: "the page".to_string(), line }), "three places");
    // On one line, where the mark that shuts one value is all that stands
    // before the next.
    let value = made("npm_{an:36}");
    let beside = text_of(&[&value, b",", &value, b" and ", &value, b")", &value]);
    assert_eq!(stopped(&beside).matches.len(), 4, "parted by a comma, by a word and by a bracket");
}

#[test]
fn a_text_in_parts_is_searched_as_one_and_no_match_is_told_twice() {
    let own = own();
    let whole = text_of(&[b"a line\nand ", &made("npm_{an:36}"), b".\n", b"\\n", &made("sk_live_{an:40}"), b"\n\npostgres://admin:", &made("{an:14}"), b"@db.example.net"]);
    let expected = found(&whole);
    assert_eq!(expected.iter().map(|one| one.line).collect::<Vec<_>>(), [2, 3, 5]);
    for cut in 0..=whole.len() {
        let parts = [&whole[..cut], &whole[cut..]];
        assert_eq!(in_parts(&own, &parts), expected, "cut at {cut}");
    }
    let bytes: Vec<&[u8]> = whole.chunks(1).collect();
    assert_eq!(in_parts(&own, &bytes), expected, "a byte at a time");
    // Far enough in that what stood before is let go, in parts of any length.
    let long = text_of(&[&b"words of a line\n".repeat(2000), &whole, &b"\nmore words".repeat(1000)]);
    let expected = found(&long);
    assert_eq!(expected.iter().map(|one| one.line).collect::<Vec<_>>(), [2002, 2003, 2005]);
    for width in [4095, 4096, 4097, 5000, 32_010] {
        let parts: Vec<&[u8]> = long.chunks(width).collect();
        assert_eq!(in_parts(&own, &parts), expected, "in parts of {width}");
    }
    let small: Vec<&[u8]> = long.chunks(7).collect();
    assert_eq!(by_the_list(own.beside(None), &small).expect("judged"), expected, "in parts too small to be searched each");
}

#[test]
fn a_value_longer_than_what_is_kept_of_a_part_is_one_match_all_the_same() {
    let own = own();
    let value = made("EAAC{an:9000}");
    let text = text_of(&[&b"x ".repeat(3000), &value, b", and on"]);
    for width in [1000, 4096, 7777] {
        let parts: Vec<&[u8]> = text.chunks(width).collect();
        let met = in_parts(&own, &parts);
        assert_eq!(met.iter().map(|one| one.secret.bytes().to_vec()).collect::<Vec<_>>(), std::slice::from_ref(&value), "in parts of {width}");
    }
}

/// A FILE THAT COMES IN AND A POLICY ARE JUDGED BY THE SAME LIST AS A PAGE.
#[test]
fn a_file_and_a_policy_are_judged_as_a_page_is() {
    let key = throwaway_key(KEYS[2]);
    let (first, rest) = key.split_once('\n').expect("lines");
    let (opening, closing) = key_lines();
    let mut texts = vec![
        (format!("{first}\n# All between -----BEGIN and -----END\n{rest}").into_bytes(), true),
        (text_of(&[&made("KEY=sk_live_{an:24}"), "x".repeat(24).as_bytes(), b"\n"]), true),
        (format!("KEY=ghp_{}\n", "x".repeat(36)).into_bytes(), false),
        (format!("{opening}\n...\n{closing}\n").into_bytes(), false),
    ];
    texts.extend(harmless_runs().into_iter().map(|(_, run)| (format!("{opening}\n# Not {run}\n{rest}").into_bytes(), true)));
    for (n, (text, met)) in texts.iter().enumerate() {
        let own = own();
        let mut look = FileLook::new(own.beside(None));
        text.chunks(100).for_each(|part| look.part(part));
        assert_eq!(!look.end().is_empty(), *met, "file {n}");
        assert_eq!(crate::ceremony::policy::look_through(text, &own, None, Lines::none).is_err(), *met, "policy {n}");
    }
}

// The client's own secrets.

/// A store with one device key in it, and its seed in digits.
pub(super) fn store_with_a_key(dir: &std::path::Path) -> (FileStore, String) {
    let store = FileStore::open(dir.join("store"));
    let id = store.generate(None).expect("a key");
    let seed = store.load(&store.key_path(&id.0)).expect("the key's file").seed_hex();
    (store, seed)
}

#[test]
fn a_seed_of_this_machine_is_met_in_each_form_it_is_printed_in() {
    let dir = tempfile::tempdir().expect("a folder");
    let (store, seed) = store_with_a_key(dir.path());
    let own = store.own_secrets();
    let session = crate::Token::parse(&String::from_utf8(made("{hx:32}")).expect("digits")).expect("a token");
    let kinds = |text: &str| by_the_list(own.beside(Some(&session)), &[text.as_bytes()]).expect("judged").into_iter().map(|one| (one.kind, one.secret.bytes().to_vec())).collect::<Vec<_>>();
    let grouped = group_hex(&seed);
    assert!(grouped.contains('\n') && grouped.contains(' '), "groups over two lines");
    for (form, spelled) in [("in one run", seed.clone()), ("in capitals", seed.to_uppercase()), ("in groups, as the sheet has it", grouped.clone()), ("in groups with a return at the line's end", grouped.replace('\n', "\r\n"))] {
        assert_eq!(kinds(&format!("seed: {spelled}.")), [(Kind::OwnKey, spelled.into_bytes())], "{form}");
    }
    let file = String::from_utf8(std::fs::read(store.list().expect("one key")[0].path.clone()).expect("its file")).expect("text");
    assert!(kinds(&file).iter().any(|(kind, _)| *kind == Kind::KeyFile), "its own file is told as one");
    assert_eq!(kinds(&format!("token={}", session.as_str())), [(Kind::OwnSession, session.as_str().as_bytes().to_vec())]);
    // Digits that are no secret of this machine's.
    let fingerprint = store.list().expect("one key")[0].fingerprint.to_hex();
    for other in [Seed::fresh().to_hex(), group_hex(&Seed::fresh().to_hex()), group_hex(&fingerprint), fingerprint, seed[..63].to_string()] {
        assert_eq!(kinds(&other), [], "a hash, or another's key, is none");
    }
    // Over the edge of two parts.
    let text = format!("a {grouped} b");
    for cut in 0..text.len() {
        let parts = [&text.as_bytes()[..cut], &text.as_bytes()[cut..]];
        assert_eq!(in_parts(&own, &parts).len(), 1, "cut at {cut}");
    }
}

#[test]
fn a_key_file_that_cannot_be_read_stops_an_act_and_is_named_with_the_way_on() {
    let dir = tempfile::tempdir().expect("a folder");
    let judged = |store: &FileStore| look(Matter::of_text("the page", b"plain words", &store.own_secrets()));
    let none = FileStore::open(dir.path().join("no store"));
    assert!(judged(&none).is_ok(), "a store that does not stand holds no key");
    assert!(!none.root().exists(), "and looking made none");

    let (store, _) = store_with_a_key(dir.path());
    assert!(judged(&store).is_ok());
    let keys = store.root().join("keys");
    std::fs::write(keys.join("later.key.tmp"), "{\"type\":").expect("written");
    assert!(judged(&store).is_ok(), "a key not published yet is none");

    std::fs::write(keys.join("cut.key"), "{\"type\":\"skep").expect("written");
    let cut = judged(&store).expect_err("it cannot be compared");
    assert_eq!(cut.matches, []);
    let words = cut.to_string();
    for clause in ["nothing was published", "`cut.key`", "compares what goes out with every key this machine holds", "aside, not deleted"] {
        assert!(words.contains(clause), "{clause:?} in {words}");
    }
    let path = keys.join("cut.key").display().to_string();
    assert!(!words.contains(&path) && cut.lines(Paths::Told).join("\n").contains(&path), "its path at the terminal alone");

    std::fs::write(keys.join("cut.key"), "{\"type\":\"skep-key\",\"v\":2}").expect("written");
    let newer = judged(&store).expect_err("nor can this one").to_string();
    assert!(newer.contains("upgrade skep") && !newer.contains("move"), "{newer}");

    std::fs::remove_file(keys.join("cut.key")).expect("gone");
    assert!(judged(&store).is_ok());
}

#[test]
fn a_key_file_whose_name_holds_a_secret_is_not_told_by_it() {
    let dir = tempfile::tempdir().expect("a folder");
    let (store, seed) = store_with_a_key(dir.path());
    let keys = store.root().join("keys");
    let session = crate::Token::parse(&String::from_utf8(made("{hx:32}")).expect("digits")).expect("a token");
    let service = String::from_utf8(token()).expect("letters");
    for secret in [service.as_str(), seed.as_str(), session.as_str()] {
        let path = keys.join(format!("{secret}.key"));
        std::fs::write(&path, "no key").expect("written");
        let own = store.own_secrets();
        let told = look(Matter::of_text("the page", b"plain words", &own).under(&session)).expect_err("it cannot be compared");
        assert_eq!(told.unjudged.len(), 1);
        for words in [told.to_string(), told.lines(Paths::Told).join("\n"), format!("{told:?}"), told.acts().join("\n")] {
            assert!(!words.contains(secret) && !words.contains(&secret[4..20]), "its name is told");
        }
        let words = told.lines(Paths::Told).join("\n");
        assert!(words.contains("whose name is not spelled here") && words.contains(&keys.display().to_string()), "{words}");
        std::fs::remove_file(path).expect("gone");
    }
}

#[cfg(unix)]
#[test]
fn a_folder_of_keys_that_refuses_the_read_stops_an_act() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("a folder");
    let (store, _) = store_with_a_key(dir.path());
    let keys = store.root().join("keys");
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o000)).expect("shut");
    let own = store.own_secrets();
    let unread: Vec<&str> = own.unread().iter().map(|key| key.name.as_deref().expect("a name that is no secret")).collect();
    let shut = std::fs::read_dir(&keys).is_err();
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700)).expect("opened");
    // A run as root reads it all the same.
    assert_eq!(unread, if shut { vec!["keys"] } else { vec![] });
}

// What is judged, and what the answer holds for.

/// An ispan of a draft, one of its trunk, and the draft's address.
pub(super) fn draft() -> Address {
    crate::address::parse_address("1.1.0.1.0.3").expect("an address")
}

fn trunk() -> Address {
    crate::address::parse_address("1.1.0.1.0.2").expect("an address")
}

fn bytes(text: &[u8]) -> Vec<Vec<u8>> {
    text.iter().map(|byte| vec![*byte]).collect()
}

/// A version of `parts`, each new or old text, as passages in their order.
pub(super) fn version(parts: &[(bool, &[u8])]) -> Vec<Passage> {
    let (mut at, mut passages) = (1, Vec::new());
    for (new, text) in parts {
        let width = text.len() as u64;
        let ispan = Ispan::new(if *new { draft() } else { trunk() }, at, width);
        passages.push(if *new { Passage::new_words(ispan, Some(at), &bytes(text)) } else { Passage::beside(ispan, Some(at), &bytes(text)) });
        at += width;
    }
    passages
}

/// A session's token, which nothing in these texts is.
pub(super) fn session() -> crate::Token {
    crate::Token::parse(&"0".repeat(32)).expect("a token")
}

#[test]
fn a_match_counts_where_it_touches_a_new_word() {
    let token = token();
    let (head, tail) = token.split_at(20);
    let judged = |parts: &[(bool, &[u8])]| look(Matter::of_version(&draft(), version(parts), &own(), &session()));
    let halves = judged(&[(false, b"old "), (false, head), (true, tail), (false, b" old")]).expect_err("half of it is new");
    assert_eq!(halves.matches[0].place, Place::Draft { draft: draft(), line: None, position: Some(5) }, "at its first value, which is old");
    assert_eq!(halves.matches[0].secret.bytes(), token);
    assert!(judged(&[(false, &token), (true, b" and new words")]).is_ok(), "one that is public already is let by");
    let mut parted = version(&[(true, head), (false, b"x"), (true, tail)]);
    parted[1] = Passage::withheld(Ispan::new(trunk(), 21, 1));
    let answer = look(Matter::of_version(&draft(), parted, &own(), &session())).expect("no text lies over what cannot be read");
    assert_eq!(answer.unlooked(), [Unlooked::Withheld(trunk())]);
}

/// TWO NEW STRETCHES WITH ONE EMPTY OLD LINE BETWEEN THEM ARE READ AS ONE: a
/// template typed above it and a long run typed below it make a key together,
/// be the run in a writing that begins as no key does. Farther apart they are
/// two, and a run that begins as no key is let by.
#[test]
fn new_words_on_both_sides_of_an_empty_line_are_judged_together() {
    let judged = |between: &[u8]| {
        let template = b"-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----";
        let run = format!("<Modulus>{}</Modulus>", "q7Zt".repeat(43));
        look(Matter::of_version(&draft(), version(&[(false, b"Set it up\n\n"), (true, template), (false, between), (true, run.as_bytes()), (false, b"\n")]), &own(), &session()))
            .map_or_else(|stopped| stopped.matches.into_iter().map(|one| one.kind).collect(), |_| Vec::new())
    };
    assert_eq!(judged(b"\n\n"), [Kind::PrivateKey]);
    assert_eq!(judged(b"\n"), [Kind::PrivateKey]);
    assert!(judged(b"\n\nand then\n\n").is_empty());
}

/// A HARMLESS EDIT BESIDE WHAT ONLY LOOKS LIKE A TOKEN GOES OUT: words put
/// against a filler that is public already, and one figure of a chart whose
/// numbers a notebook wrote in base64.
#[test]
fn an_edit_beside_a_public_filler_or_in_a_chart_stops_nothing() {
    let judged = |parts: &[(bool, &[u8])]| look(Matter::of_version(&draft(), version(parts), &own(), &session()));
    let filler = format!("export T={}{}", "ghp_", "x".repeat(36));
    for words in ["_replace_me", "-your-token", " # from the dashboard", "xxxx", "0"] {
        assert!(judged(&[(false, filler.as_bytes()), (true, words.as_bytes()), (false, b"\n")]).is_ok(), "{words}");
    }
    let typed = judged(&[(false, filler.as_bytes()), (true, &token()), (false, b"\n")]).expect_err("a token put there is met");
    assert_eq!(typed.matches.len(), 1);
    let chart = |last: u32| format!("{{\"dtype\":\"f8\",\"bdata\":\"{}\"}}\n", base64(&[12, 40, 33, 51, 47, 60, 72, 64, 58, 80, 91, last].into_iter().flat_map(|n: u32| f64::from(n).to_le_bytes()).collect::<Vec<u8>>()));
    let (was, is) = (chart(100), chart(104));
    let from = was.bytes().zip(is.bytes()).position(|(a, b)| a != b).expect("they differ");
    assert!(judged(&[(false, &is.as_bytes()[..from]), (true, &is.as_bytes()[from..from + 4]), (false, &is.as_bytes()[from + 4..])]).is_ok());
}

#[test]
fn a_judge_that_fails_on_one_text_refuses_the_act_and_judges_the_rest() {
    let mut passages = version(&[(true, b"the first text"), (true, b"the text it fails on"), (true, &token())]);
    // Something stands between them, so they are three texts.
    passages.insert(1, Passage::apart(Ispan::new(trunk(), 1, 3)));
    passages.insert(3, Passage::apart(Ispan::new(trunk(), 4, 3)));
    let fails = |own: Own<'_>, parts: &[&[u8]]| if parts.concat().starts_with(b"the text it fails") { Err(Failed) } else { by_the_list(own, parts) };
    let told = look_by(Matter::of_version(&draft(), passages, &own(), &session()), &fails, Lines::none).expect_err("refused");
    assert_eq!(told.unjudged, [Unjudged::Failed(Place::Draft { draft: draft(), line: None, position: Some(15) })], "its place");
    assert_eq!(told.matches.len(), 1, "the others are judged, and what they hold is told");
    let words = format!("{told}{told:?}");
    assert!(!words.contains("fails on"), "none of its words: {words}");
    let alone = look_by(Matter::of_text("the page", b"the text it fails on", &own()), &fails, Lines::none).expect_err("refused with no match at all");
    assert_eq!((alone.matches.len(), alone.unjudged.len()), (0, 1));
}

#[test]
fn a_new_cell_wants_its_file_and_a_blind_one_has_none() {
    let picture = b"\x89PNG\r\n\x1a\n and what a picture holds";
    let cell = Cell { hash: *blake3::hash(picture).as_bytes(), size: picture.len() as u64 };
    let value = skep_cell::encode(&cell).into_bytes();
    let own = own();
    let judged = |value: &[u8], files: &[File<'_>]| look(Matter::of_values("the page", [value], &own).with_files(files));
    let told = judged(&value, &[]).expect_err("its file was not handed in");
    assert_eq!(told.unjudged, [Unjudged::File { place: Place::Text { what: "the page".to_string(), line: 1 }, cell: cell.clone() }]);
    let words = told.to_string();
    for clause in ["was not handed", &format!("blake3:{}", crate::hex::encode(&cell.hash)), &format!("{} bytes", cell.size), "leave the cell"] {
        assert!(words.contains(clause), "{clause:?} in {words}");
    }
    let file = [File::of(picture)];
    let answer = judged(&value, &file).expect("the file holds none");
    assert!(answer.over_values([value.as_slice()], Vec::new()).is_ok());
    // A file with a secret in it stops the act by the file's own place.
    let page = text_of(&[b"first\n", &token()]);
    let named = skep_cell::encode(&Cell { hash: *blake3::hash(&page).as_bytes(), size: page.len() as u64 }).into_bytes();
    let told = judged(&named, &[File::of(&page)]).expect_err("the file holds one");
    assert!(matches!(&told.matches[0].place, Place::Text { what, line: 2 } if what.starts_with("the stored file blake3:")), "{told}");
    // A value that names the kind under no form this build reads.
    let malformed = format!("{{\"type\":\"{}\",\"size\":\"none\"}}", skep_cell::KIND).into_bytes();
    assert!(matches!(judged(&malformed, &[]).expect_err("it cannot be told what it names").unjudged[..], [Unjudged::Cell(_)]));
    // Any other composite value is looked through as it stands.
    let record = text_of(&[b"{\"note\":\"", &token(), b"\"}"]);
    assert_eq!(judged(&record, &[]).expect_err("it holds one").matches.len(), 1);
}

#[test]
fn an_answer_holds_for_its_words_their_order_and_no_others() {
    let own = own();
    let answer = look(Matter::of_text("the page", b"one two", &own)).expect("nothing stops it");
    let ispans = vec![frames::shot_ispan("1.1.0.1.0.3", "1", 7)];
    assert_eq!(answer.over_text(b"one two", ispans.clone()).expect("the same words").ispans(), ispans);
    for other in [&b"two one"[..], b"one two!", b"one tw", b""] {
        assert_eq!(answer.over_text(other, ispans.clone()).expect_err("other words"), Unanswered);
    }
    assert!(answer.over_values([&b"one two"[..]], ispans).is_err(), "one value is no seven");
}

#[test]
fn an_answer_for_a_version_holds_for_that_version_alone() {
    let passages = version(&[(false, b"old "), (true, b"new"), (false, b" old"), (true, b" and new")]);
    let ispans: Vec<Ispan> = passages.iter().map(|passage| passage.ispan.clone().expect("placed")).collect();
    let piece = |text: &[u8]| Piece::Values(bytes(text));
    let answer = look(Matter::of_version(&draft(), passages, &own(), &session())).expect("nothing stops it");
    let trunk = trunk();
    let sent = [piece(b"new"), piece(b" and new")];
    let over = |version: &[Ispan], carried: &[(&Ispan, &Piece)]| answer.over_version(version, Some(&trunk), carried.iter().copied()).map(|judged| judged.ispans().len());
    assert_eq!(over(&ispans, &[(&ispans[1], &sent[0]), (&ispans[3], &sent[1])]), Ok(2), "the two new ones, the old left where they stand");
    let old = piece(b"old ");
    assert_eq!(over(&ispans, &[(&ispans[0], &old), (&ispans[1], &sent[0]), (&ispans[3], &sent[1])]), Ok(3), "an old one sent again is public");
    assert_eq!(over(&ispans, &[(&ispans[3], &sent[1]), (&ispans[1], &sent[0])]), Err(Unanswered), "in another order");
    assert_eq!(over(&ispans, &[(&ispans[1], &sent[0])]), Err(Unanswered), "with one left out");
    assert_eq!(over(&ispans, &[(&ispans[1], &sent[1]), (&ispans[3], &sent[0])]), Err(Unanswered), "with other bytes");
    let mut beside = ispans.clone();
    beside[2] = Ispan::new(trunk.clone(), 90, 4);
    assert_eq!(over(&beside, &[(&beside[1], &sent[0]), (&beside[3], &sent[1])]), Err(Unanswered), "beside another neighbour");
    let theirs = Ispan::new(crate::address::parse_address("1.1.0.9.0.3").expect("an address"), 1, 3);
    let words = piece(b"any");
    let more: Vec<Ispan> = ispans.iter().cloned().chain([theirs.clone()]).collect();
    assert_eq!(over(&more, &[(&ispans[1], &sent[0]), (&ispans[3], &sent[1]), (&theirs, &words)]), Err(Unanswered), "with words the check never saw");
}

#[test]
fn a_text_in_utf16_is_read_as_its_letters_with_a_unit_over_two_buffers() {
    let text = format!("one\ntwo \u{1f41d} {}\n", String::from_utf8(token()).expect("letters"));
    for low_first in [true, false] {
        let unit = |unit: u16| if low_first { unit.to_le_bytes() } else { unit.to_be_bytes() };
        let file: Vec<u8> = std::iter::once(0xfeff).chain(text.encode_utf16()).flat_map(unit).collect();
        for cut in 2..file.len() {
            let own = own();
            let mut look = FileLook::new(own.beside(None));
            look.part(&file[..cut]);
            look.part(&file[cut..]);
            let finds = look.end();
            let met: Vec<(u64, &[u8])> = finds.found.iter().map(|one| (one.line, one.secret.bytes())).collect();
            assert_eq!(met, [(2, token().as_slice())], "low byte first: {low_first}, cut at {cut}");
        }
    }
}

// What is told.

#[test]
fn nothing_that_is_told_repeats_the_secret_or_how_it_is_known() {
    let secret = token();
    let told = stopped(&text_of(&[b"here: ", &secret]));
    let said = [format!("{told:?}"), told.to_string(), told.lines(Paths::Told).join("\n"), format!("{:?}", told.matches[0])];
    let text = String::from_utf8(secret.clone()).expect("letters");
    let hashes = [crate::hex::encode(blake3::hash(&secret).as_bytes()), crate::hex::encode(&<sha2::Sha256 as sha2::Digest>::digest(&secret))];
    let as_numbers = format!("{secret:?}");
    for words in said {
        assert!(words.contains("page"), "it is told: {words}");
        for hidden in [text.as_str(), &text[4..12], &text[text.len() - 8..], &hashes[0], &hashes[1], as_numbers.trim_matches(['[', ']']), "ghp_", "github-pat", "0-9a-zA-Z"] {
            assert!(!words.contains(hidden), "{words}");
        }
    }
    let own = own();
    let answer = look(Matter::of_text("the page", b"words not public yet", &own)).expect("nothing stops it");
    assert!(!format!("{answer:?}").contains("words not public"), "nor does an answer print what it judged");
}

#[test]
fn an_answer_names_its_list_and_says_what_was_looked_for_and_never_that_there_is_none() {
    let told = stopped(&token()).to_string();
    assert!(told.contains(LIST) && told.contains(VERSION), "{told}");
    let none = none_found();
    for kind in LOOKED_FOR {
        assert!(none.contains(kind), "{kind:?} in {none}");
    }
    assert!(none.contains("goes by unseen") && none.contains(LIST));
    for false_word in ["no secret", "no secrets", "safe", "clean"] {
        assert!(!none.contains(false_word), "{false_word:?} in {none}");
    }
    let mut withheld = stopped(&token());
    withheld.unlooked.push(Unlooked::Withheld(trunk()));
    assert!(withheld.to_string().contains("1.1.0.1.0.2"), "what was not looked into, by its address");
}

#[test]
fn what_can_be_done_is_said_in_order_and_an_agent_reports_first() {
    let told = stopped(&token());
    let acts = told.acts();
    assert_eq!(acts.len(), 3, "three acts, each in its place: {acts:?}");
    assert!(acts[0].contains("useless where it was issued") && acts[1].contains("take the secret out") && acts[2].contains("let that exact value pass"), "{acts:?}");
    assert!(acts[2].contains("the account's owner does, by `skep allow "), "it is said whose act it is: {acts:?}");
    let words = told.to_string();
    let at = |clause: &str| words.find(clause).unwrap_or_else(|| panic!("{clause:?} in {words}"));
    assert!(at("nothing was published") < at("the page, line 1") && at("the page, line 1") < at("an agent first reports"));
    assert!(at("an agent first reports") < at("useless where it was issued") && at("take the secret out") < at("or let that exact value pass"));

    let dir = tempfile::tempdir().expect("a folder");
    let (store, seed) = store_with_a_key(dir.path());
    let own = store.own_secrets();
    let key = look(Matter::of_text("the page", seed.as_bytes(), &own)).expect_err("a key of this machine's").acts();
    assert!(key[0].contains("retire the key") && key[0].contains("a new one first where it is the account's only key"), "{key:?}");
    assert_eq!(key.len(), 3);
    let session = crate::Token::parse(&String::from_utf8(made("{hx:32}")).expect("digits")).expect("a token");
    let token = look(Matter::of_text("the page", session.as_str().as_bytes(), &own).under(&session)).expect_err("the session's token").acts();
    assert!(token[0].contains("end that session") && token.len() == 3, "{token:?}");
}

#[test]
fn a_key_named_by_hand_from_another_folder_is_beside_the_store_and_changes_nothing_here() {
    // The key in use may lie outside the store: the store's own files are what
    // is compared.
    let dir = tempfile::tempdir().expect("a folder");
    let (store, seed) = store_with_a_key(dir.path());
    let facts = store.select(&KeySelector::Path(&store.list().expect("one")[0].path), crate::store::Purpose::Read).expect("its facts");
    let other = FileStore::open(dir.path().join("other"));
    let own = other.own_secrets();
    assert!(look(Matter::of_text("the page", seed.as_bytes(), &own)).is_ok(), "the other store holds no key: {}", facts.fingerprint);
}

// ── a record, in parts ────────────────────────────────────────────────────

/// A part of a record is let out by the answer over the whole, wherever it is cut,
/// and by it alone: another byte, the same words at another place, a part that runs
/// past the end, and words that were judged as public already are each refused.
#[cfg(feature = "tree")]
#[test]
fn a_part_of_a_record_goes_out_by_the_answer_over_the_whole() {
    let own = OwnSecrets::none();
    let place = |_: std::ops::Range<u64>| Place::Thing("the record".to_string());
    let things = || [(0, Thing::Value(b"{}"), true), (1, Thing::Text(b"name\n"), true), (6, Thing::Text(b"one two"), true), (13, Thing::Text(b"three"), true)];
    let answer = look(Matter::of_a_record(&place, things(), &own)).expect("nothing stops it");
    let whole: Vec<Option<u8>> = std::iter::once(None).chain(b"name\none twothree".iter().copied().map(Some)).collect();
    for from in 0..whole.len() {
        for upto in from + 1..=whole.len() {
            let text: Vec<u8> = whole[from..upto].iter().flatten().copied().collect();
            let mut part = Vec::new();
            if from == 0 {
                part.push(Thing::Value(b"{}"));
            }
            part.extend((!text.is_empty()).then_some(Thing::Text(&text)));
            assert!(answer.over_part(from as u64, part, Vec::new()).is_ok(), "{from}..{upto}");
            if let Some(last) = text.len().checked_sub(1) {
                let mut other = text.clone();
                other[last] ^= 1;
                let words = Vec::from_iter((from == 0).then_some(Thing::Value(b"{}")).into_iter().chain([Thing::Text(&other)]));
                assert_eq!(answer.over_part(from as u64, words, Vec::new()).err(), Some(Unanswered), "another byte: {from}..{upto}");
            }
        }
    }
    let refused = |from: u64, things: Vec<Thing<'_>>| assert_eq!(answer.over_part(from, things, Vec::new()).err(), Some(Unanswered));
    refused(2, vec![Thing::Text(b"name")]);
    refused(13, vec![Thing::Text(b"three more")]);
    refused(0, vec![Thing::Value(b"[]")]);
    refused(0, vec![Thing::Text(b"{}")]);

    let mut out = things();
    out[1].2 = false;
    let answer = look(Matter::of_a_record(&place, out, &own)).expect("nothing stops it");
    assert!(answer.over_part(6, [Thing::Text(b"one")], Vec::new()).is_ok());
    assert_eq!(answer.over_part(1, [Thing::Text(b"name")], Vec::new()).err(), Some(Unanswered), "what was judged as public is let out by nothing");
}

/// A secret that two things make between them is met once in the record, by the
/// places of both.
#[cfg(feature = "tree")]
#[test]
fn a_secret_between_two_things_of_a_record_is_told_by_both() {
    let own = OwnSecrets::none();
    let value = made("gh{}p_{an:36}");
    let (one, other) = value.split_at(18);
    let (first, second) = ([b"a ", one].concat(), [other, b" b"].concat());
    let cut = 2 + 18;
    let place = move |at: std::ops::Range<u64>| match (at.start < cut, at.end > cut) {
        (true, true) => Place::Between { first: "a.txt".to_string(), last: "b.txt".to_string(), commit: None },
        _ => Place::Thing("one of them".to_string()),
    };
    let stopped = look(Matter::of_a_record(&place, [(0, Thing::Text(&first), true), (cut, Thing::Text(&second), true)], &own)).expect_err("a token between them");
    assert_eq!(stopped.matches.len(), 1);
    assert!(matches!(&stopped.matches[0].place, Place::Between { first, last, .. } if first == "a.txt" && last == "b.txt"), "{:?}", stopped.matches);
    // No line of `skep allow` finds it, so none is told as a way past.
    let acts = stopped.acts();
    assert!(acts.len() == 2 && acts.iter().all(|act| !act.contains("skep allow")), "{acts:?}");
}
