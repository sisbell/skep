//! The check over made-up values, each put together as the test runs: no file
//! of this repository holds a whole one.

use super::kinds::{holds_keys_by_name, Failed, Found, SERVICES};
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

/// Puts a value together from its shape: letters as they stand, and `{an:36}`
/// for 36 characters of the set `an`. `{}` parts a shape whose letters alone
/// would be a value.
fn made(shape: &str) -> Vec<u8> {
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

fn own() -> OwnSecrets {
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

// The client's own secrets.

/// A store with one device key in it, and its seed in digits.
fn store_with_a_key(dir: &std::path::Path) -> (FileStore, String) {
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

#[cfg(unix)]
#[test]
fn a_folder_of_keys_that_refuses_the_read_stops_an_act() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("a folder");
    let (store, _) = store_with_a_key(dir.path());
    let keys = store.root().join("keys");
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o000)).expect("shut");
    let own = store.own_secrets();
    let unread: Vec<&str> = own.unread().iter().map(|key| key.name.as_str()).collect();
    let shut = std::fs::read_dir(&keys).is_err();
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700)).expect("opened");
    // A run as root reads it all the same.
    assert_eq!(unread, if shut { vec!["keys"] } else { vec![] });
}

// What is judged, and what the answer holds for.

/// An ispan of a draft, one of its trunk, and the draft's address.
fn draft() -> Address {
    crate::address::parse_address("1.1.0.1.0.3").expect("an address")
}

fn trunk() -> Address {
    crate::address::parse_address("1.1.0.1.0.2").expect("an address")
}

fn bytes(text: &[u8]) -> Vec<Vec<u8>> {
    text.iter().map(|byte| vec![*byte]).collect()
}

/// A version of `parts`, each new or old text, as passages in their order.
fn version(parts: &[(bool, &[u8])]) -> Vec<Passage> {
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
fn session() -> crate::Token {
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

#[test]
fn a_judge_that_fails_on_one_text_refuses_the_act_and_judges_the_rest() {
    let mut passages = version(&[(true, b"the first text"), (true, b"the text it fails on"), (true, &token())]);
    // Something stands between them, so they are three texts.
    passages.insert(1, Passage::apart(Ispan::new(trunk(), 1, 3)));
    passages.insert(3, Passage::apart(Ispan::new(trunk(), 4, 3)));
    let fails = |own: Own<'_>, parts: &[&[u8]]| if parts.concat().starts_with(b"the text it fails") { Err(Failed) } else { by_the_list(own, parts) };
    let told = look_by(Matter::of_version(&draft(), passages, &own(), &session()), &fails).expect_err("refused");
    assert_eq!(told.unjudged, [Unjudged::Failed(Place::Draft { draft: draft(), line: None, position: Some(15) })], "its place");
    assert_eq!(told.matches.len(), 1, "the others are judged, and what they hold is told");
    let words = format!("{told}{told:?}");
    assert!(!words.contains("fails on"), "none of its words: {words}");
    let alone = look_by(Matter::of_text("the page", b"the text it fails on", &own()), &fails).expect_err("refused with no match at all");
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
    assert_eq!(acts.len(), 2, "two acts and no third: {acts:?}");
    assert!(acts[0].contains("useless where it was issued") && acts[1].contains("take the secret out"), "{acts:?}");
    let words = told.to_string();
    let at = |clause: &str| words.find(clause).unwrap_or_else(|| panic!("{clause:?} in {words}"));
    assert!(at("nothing was published") < at("the page, line 1") && at("the page, line 1") < at("an agent first reports"));
    assert!(at("an agent first reports") < at("useless where it was issued") && at("take the secret out") < at(NONE_LET_BY));

    let dir = tempfile::tempdir().expect("a folder");
    let (store, seed) = store_with_a_key(dir.path());
    let own = store.own_secrets();
    let key = look(Matter::of_text("the page", seed.as_bytes(), &own)).expect_err("a key of this machine's").acts();
    assert!(key[0].contains("retire the key") && key[0].contains("a new one first where it is the account's only key"), "{key:?}");
    assert_eq!(key.len(), 2);
    let session = crate::Token::parse(&String::from_utf8(made("{hx:32}")).expect("digits")).expect("a token");
    let token = look(Matter::of_text("the page", session.as_str().as_bytes(), &own).under(&session)).expect_err("the session's token").acts();
    assert!(token[0].contains("end that session") && token.len() == 2, "{token:?}");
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
