//! The kinds of secret the check looks for, and the search for them.
//!
//! There are seven kinds ([`Kind`]), and the list of them stands in the program
//! alone: no document and no setting takes one out (PUB-2833). Five are told by
//! a form: a private key, skep's own key file, the key that an owner's lines are
//! made under (`LINES_KEY`), the token of a known service and
//! an address with a password in it. One, a secret this client itself holds, is
//! compared exactly ([`super::own_keys`]). The last, a file made to hold keys,
//! is told by its opening bytes and by its name.
//!
//! **Where the forms are from.** Those of the known services are taken from
//! gitleaks, 112 of them, and many were changed: `THIRD-PARTY.md` at this
//! crate's root holds its notice and says what was changed. A form here ends
//! where a value ends in prose, before a full stop, a comma or a bracket, and
//! opens at a word's edge or right after a line break written as `\n`, as a
//! string of code writes it.
//!
//! **What a form is never told by.** A match is told by its kind in plain words
//! ([`Kind::told`]), and never by a form's name or by how it is recognized
//! (PUB-2847).
//!
//! **What is let by though it has a form.** Three values that are written to be
//! read and not to be used: a plain filler of a service's form where it is a
//! word by itself (`filler`), the sample keys of AWS's manuals, and a password
//! that everyone writes in an example. Nothing else is let by for looking
//! harmless.
//!
//! **A private key** is an opening line with a long run of letters close behind
//! it, whatever that run is. What this lets by where the opening line is old
//! and the key new, `over_lines` looks for.
//!
//! **A text in parts** is searched as one (`Scan`): the end of each part is
//! kept for the next, so a value that lies over two parts is one match, told
//! once.
//!
//! **What a match is told by, and what of it is let pass.** A form knows a
//! secret by some of it: a private key by its opening line and its first run,
//! which an ordinary SSH key shares with every other of its type. So a value has
//! two extents. The first is the one it is met by, and by it alone is decided
//! whether a new word is a part of it and which of two is told. The second is
//! the whole secret (`Found::whole`, PUB-2996), over which the owner's line is
//! made. Where its end was not seen there is none, and no line lets it pass.
//!
//! **Where a value ends** is for good, since a line that stands was made over it:
//!
//! - a private key, at its closing line (`over_lines`);
//! - a token, where its word does: at the first character that is no letter, no
//!   digit, neither `_` nor `-`, and none of the signs that the values of its form
//!   are written with (`signs_of`). A full stop that ends it is the sentence's.
//!   So no longer token passes for one that it begins with;
//! - an address, where its server's name does (`address_end`). That is the first
//!   name behind an `@` that has a dot in it and a slash, a colon, a question mark
//!   or a hash behind it; and where there is none, the one behind the last `@` of
//!   what stands there with no space in it, up to the mark that closes the one right
//!   before the address, or up to the next address. A form ends a password at the
//!   first `@`, and a password may hold one: were the value cut there, a line for one
//!   password would let every other pass that begins like it;
//! - a file made to hold keys, at its own end.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::ops::Range;
use std::sync::OnceLock;

use regex::bytes::{Regex, RegexBuilder};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::own_keys::Own;
use super::{filler, over_lines};

/// The name of the list: the day its kinds and forms were last changed.
///
/// It is said beside the program's version wherever the check answers, so that
/// two answers can be told apart by what they were judged by.
pub const LIST: &str = "secrets-2026-12-28";

/// What the check looks for, each kind in the words it is told by where
/// nothing of it was found (PUB-2838).
pub const LOOKED_FOR: [&str; 7] = [
    "a private key",
    "a key file of skep's",
    "the key that the lines of `skep allow` are made under",
    "a token of a known service",
    "an address with a password in it",
    "a key or a session's token that this machine's skep holds",
    "a file made to hold keys",
];

/// A kind of secret, as a match of it is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A private key, by its opening line and the key after it.
    PrivateKey,
    /// A key file of skep's, an anchor's exported file among them.
    KeyFile,
    /// The key that an owner's lines are made under: whoever holds it can try
    /// guesses against each of them, for good (PUB-2833).
    LinesKey,
    /// A token, a key or a password that a known service issued, in the words
    /// it is told by.
    Service(&'static str),
    /// An address with a password in it.
    Address,
    /// The seed of a key that this machine's key store holds.
    OwnKey,
    /// The token of the session the act is made under.
    OwnSession,
    /// A file made to hold keys.
    KeyStore,
}

impl Kind {
    /// Returns the kind in plain words.
    pub fn told(self) -> &'static str {
        match self {
            Kind::PrivateKey => "a private key",
            Kind::KeyFile => "a key file of skep's",
            Kind::LinesKey => "the key that your lines of `skep allow` are made under",
            Kind::Service(told) => told,
            Kind::Address => "an address with a password in it",
            Kind::OwnKey => "a key that this machine's skep holds",
            Kind::OwnSession => "the token of a session of yours",
            Kind::KeyStore => "a file made to hold keys",
        }
    }
}

/// Which bytes of a form's match are the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Value {
    /// The whole match.
    Whole,
    /// The first group: what stands beside it says only where it begins or
    /// ends.
    Group,
}

/// A form of a known service's tokens.
pub(super) struct Form {
    /// The form's name in the list it was taken from, which is told to nobody.
    pub(super) name: &'static str,
    /// The kind, as a match is told.
    pub(super) told: &'static str,
    /// The floor the list sets: how evenly spread the characters of a value
    /// are at the least, in bits a character; 0 where it sets none.
    pub(super) floor: f64,
    /// Each way a plain filler of the form is written: the form's own letters,
    /// `*` where one character stands over and over, and `?` for any one.
    pub(super) filled: &'static [&'static str],
    /// Which bytes are the value.
    pub(super) value: Value,
    /// The form.
    pub(super) pattern: &'static str,
}

/// The forms of the known services.
///
/// One of them is itself a value of its form, since that form may end right
/// after its opening: it is written in two parts, so that this file holds no
/// match.
#[rustfmt::skip]
pub(super) const SERVICES: [Form; 112] = [
    Form { name: "1password-secret-key", told: "a secret key of 1Password's", floor: 3.8, filled: &["A3-*-*-*-*-*-*", "A3-*-*-*-*-*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(A3-[A-Z0-9]{6}-(?:(?:[A-Z0-9]{11})|(?:[A-Z0-9]{6}-[A-Z0-9]{5}))-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5})\b" },
    Form { name: "1password-service-account-token", told: "a token of 1Password's", floor: 4.0, filled: &["ops_eyJ*"], value: Value::Whole, pattern: r"ops_eyJ[a-zA-Z0-9+/]{250,}={0,3}" },
    Form { name: "adobe-client-secret", told: "a client's secret of Adobe's", floor: 2.0, filled: &["p8e-*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(p8e-(?i)[a-z0-9]{32})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "age-secret-key", told: "a secret key of age's", floor: 0.0, filled: &["AGE-SECRET-KEY-1*"], value: Value::Whole, pattern: r"AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}" },
    Form { name: "airtable-personnal-access-token", told: "a token of Airtable's", floor: 0.0, filled: &["pat*.*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(pat[[:alnum:]]{14}\.[a-f0-9]{64})\b" },
    Form { name: "alibaba-access-key-id", told: "an access key of Alibaba Cloud's", floor: 2.0, filled: &["LTAI*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(LTAI(?i)[a-z0-9]{20})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "anthropic-admin-api-key", told: "a key of Anthropic's", floor: 0.0, filled: &["sk-ant-admin01-*AA", "sk-ant-admin01-*-*AA"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(sk-ant-admin01-[a-zA-Z0-9_\-]{93}AA)(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "anthropic-api-key", told: "a key of Anthropic's", floor: 0.0, filled: &["sk-ant-api03-*AA", "sk-ant-api03-*-*AA"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(sk-ant-api03-[a-zA-Z0-9_\-]{93}AA)(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "artifactory-api-key", told: "a key of Artifactory's", floor: 4.5, filled: &["AKCp*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(AKCp[A-Za-z0-9]{69})\b" },
    Form { name: "artifactory-reference-token", told: "a token of Artifactory's", floor: 4.5, filled: &["cmVmd*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(cmVmd[A-Za-z0-9]{59})\b" },
    Form { name: "authress-service-client-access-key", told: "an access key of Authress's", floor: 2.0, filled: &["sc_*.*.acc-*.*", "ext_*.*.acc-*.*", "scauth_*.*.acc-*.*", "authress_*.*.acc-*.*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])((?:sc|ext|scauth|authress)_(?i)[a-z0-9]{5,30}\.[a-z0-9]{4,6}\.(?-i:acc)[_-][a-z0-9-]{10,32}\.[a-z0-9+/_=-]{30,120})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "aws-access-token", told: "an access key of AWS's", floor: 3.0, filled: &["AKIA*", "ASIA*", "ABIA*", "ACCA*", "A3T*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])((?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b" },
    Form { name: "aws-amazon-bedrock-api-key-long-lived", told: "a key of Amazon Bedrock's", floor: 3.0, filled: &["ABSK*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(ABSK[A-Za-z0-9+/]{109,269}={0,2})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "aws-amazon-bedrock-api-key-short-lived", told: "a key of Amazon Bedrock's", floor: 3.0, filled: &[concat!("bedrock-api-key-", "YmVkcm9jay5hbWF6b25hd3MuY29t*")], value: Value::Whole, pattern: concat!(r"bedrock-api-key-", r"YmVkcm9jay5hbWF6b25hd3MuY29t[A-Za-z0-9+/]*={0,2}") },
    Form { name: "azure-ad-client-secret", told: "a client's secret of Azure's", floor: 3.0, filled: &["*?Q~*"], value: Value::Group, pattern: r"(?:^|[^0-9A-Za-z_~.-])([a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.-]{31,34})(?:$|[^0-9A-Za-z_~-])" },
    Form { name: "clickhouse-cloud-api-secret-key", told: "a secret key of ClickHouse Cloud's", floor: 3.0, filled: &["4b1d*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(4b1d[A-Za-z0-9]{38})\b" },
    Form { name: "clojars-api-token", told: "a token of Clojars's", floor: 2.0, filled: &["CLOJARS_*"], value: Value::Whole, pattern: r"(?i)CLOJARS_[a-z0-9]{60}" },
    Form { name: "cloudflare-origin-ca-key", told: "a key of Cloudflare's", floor: 2.0, filled: &["v1.0-*-*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(v1\.0-[a-f0-9]{24}-[a-f0-9]{146})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "databricks-api-token", told: "a token of Databricks's", floor: 3.0, filled: &["dapi*", "dapi*-*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(dapi[a-f0-9]{32}(?:-\d)?)(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "digitalocean-access-token", told: "a token of DigitalOcean's", floor: 3.0, filled: &["doo_v1_*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(doo_v1_[a-f0-9]{64})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "digitalocean-pat", told: "a token of DigitalOcean's", floor: 3.0, filled: &["dop_v1_*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(dop_v1_[a-f0-9]{64})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "digitalocean-refresh-token", told: "a token of DigitalOcean's", floor: 0.0, filled: &["dor_v1_*"], value: Value::Group, pattern: r"(?i)(?:\b|\\[nrt])(dor_v1_[a-f0-9]{64})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "doppler-api-token", told: "a token of Doppler's", floor: 2.0, filled: &["dp.pt.*"], value: Value::Whole, pattern: r"dp\.pt\.(?i)[a-z0-9]{43}" },
    Form { name: "duffel-api-token", told: "a token of Duffel's", floor: 2.0, filled: &["duffel_live_*", "duffel_test_*"], value: Value::Whole, pattern: r"duffel_(?:test|live)_(?i)[a-z0-9_\-=]{43}" },
    Form { name: "dynatrace-api-token", told: "a token of Dynatrace's", floor: 4.0, filled: &["dt0c01.*.*"], value: Value::Whole, pattern: r"dt0c01\.(?i)[a-z0-9]{24}\.[a-z0-9]{64}" },
    Form { name: "easypost-api-token", told: "a key of EasyPost's", floor: 2.0, filled: &["EZAK*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(EZAK(?i)[a-z0-9]{54})\b" },
    Form { name: "easypost-test-api-token", told: "a key of EasyPost's", floor: 2.0, filled: &["EZTK*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(EZTK(?i)[a-z0-9]{54})\b" },
    Form { name: "facebook-access-token", told: "a token of Facebook's", floor: 3.0, filled: &["*|*", "*%*"], value: Value::Group, pattern: r"(?i)(?:\b|\\[nrt])(\d{15,16}(\||%)[0-9a-z\-_]{27,40})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "facebook-page-access-token", told: "a token of Facebook's", floor: 4.0, filled: &["EAAC*", "EAAM*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(EAA[MC](?i)[a-z0-9]{100,})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "flutterwave-encryption-key", told: "a key of Flutterwave's", floor: 2.0, filled: &["FLWSECK_TEST-*"], value: Value::Whole, pattern: r"FLWSECK_TEST-(?i)[a-h0-9]{12}" },
    Form { name: "flutterwave-public-key", told: "a key of Flutterwave's", floor: 2.0, filled: &["FLWPUBK_TEST-*-X"], value: Value::Whole, pattern: r"FLWPUBK_TEST-(?i)[a-h0-9]{32}-X" },
    Form { name: "flutterwave-secret-key", told: "a key of Flutterwave's", floor: 2.0, filled: &["FLWSECK_TEST-*-X"], value: Value::Whole, pattern: r"FLWSECK_TEST-(?i)[a-h0-9]{32}-X" },
    Form { name: "flyio-access-token", told: "a token of Fly.io's", floor: 4.0, filled: &["fo1_*", "fm1a_*", "fm1r_*", "fm2_*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])((?:fo1_[\w-]{43}|fm1[ar]_[a-zA-Z0-9+\/]{100,}={0,3}|fm2_[a-zA-Z0-9+\/]{100,}={0,3}))(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "frameio-api-token", told: "a token of Frame.io's", floor: 0.0, filled: &["fio-u-*"], value: Value::Whole, pattern: r"fio-u-(?i)[a-z0-9\-_=]{64}" },
    Form { name: "gcp-api-key", told: "a key of Google Cloud's", floor: 4.0, filled: &["AIza*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(AIza[\w-]{35})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "github-app-token", told: "a token of GitHub's", floor: 3.0, filled: &["ghu_*", "ghs_*"], value: Value::Whole, pattern: r"(?:ghu|ghs)_[0-9a-zA-Z]{36}" },
    Form { name: "github-fine-grained-pat", told: "a token of GitHub's", floor: 3.0, filled: &["github_pat_*_*"], value: Value::Whole, pattern: r"github_pat_\w{82}" },
    Form { name: "github-oauth", told: "a token of GitHub's", floor: 3.0, filled: &["gho_*"], value: Value::Whole, pattern: r"gho_[0-9a-zA-Z]{36}" },
    Form { name: "github-pat", told: "a token of GitHub's", floor: 3.0, filled: &["ghp_*"], value: Value::Whole, pattern: r"ghp_[0-9a-zA-Z]{36}" },
    Form { name: "github-refresh-token", told: "a token of GitHub's", floor: 3.0, filled: &["ghr_*"], value: Value::Whole, pattern: r"ghr_[0-9a-zA-Z]{36}" },
    Form { name: "gitlab-cicd-job-token", told: "a token of GitLab's", floor: 3.0, filled: &["glcbt-*_*"], value: Value::Whole, pattern: r"glcbt-[0-9a-zA-Z]{1,5}_[0-9a-zA-Z_-]{20}" },
    Form { name: "gitlab-deploy-token", told: "a token of GitLab's", floor: 3.0, filled: &["gldt-*"], value: Value::Whole, pattern: r"gldt-[0-9a-zA-Z_\-]{20}" },
    Form { name: "gitlab-feature-flag-client-token", told: "a token of GitLab's", floor: 3.0, filled: &["glffct-*"], value: Value::Whole, pattern: r"glffct-[0-9a-zA-Z_\-]{20}" },
    Form { name: "gitlab-feed-token", told: "a token of GitLab's", floor: 3.0, filled: &["glft-*"], value: Value::Whole, pattern: r"glft-[0-9a-zA-Z_\-]{20}" },
    Form { name: "gitlab-incoming-mail-token", told: "a token of GitLab's", floor: 3.0, filled: &["glimt-*"], value: Value::Whole, pattern: r"glimt-[0-9a-zA-Z_\-]{25}" },
    Form { name: "gitlab-kubernetes-agent-token", told: "a token of GitLab's", floor: 3.0, filled: &["glagent-*"], value: Value::Whole, pattern: r"glagent-[0-9a-zA-Z_\-]{50}" },
    Form { name: "gitlab-oauth-app-secret", told: "a secret of GitLab's", floor: 3.0, filled: &["gloas-*"], value: Value::Whole, pattern: r"gloas-[0-9a-zA-Z_\-]{64}" },
    Form { name: "gitlab-pat", told: "a token of GitLab's", floor: 3.0, filled: &["glpat-*"], value: Value::Whole, pattern: r"glpat-[\w-]{20}" },
    Form { name: "gitlab-pat-routable", told: "a token of GitLab's", floor: 4.0, filled: &["glpat-*.*", "glpat-*.??*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(glpat-[0-9a-zA-Z_-]{27,300}\.[0-9a-z]{2}[0-9a-z]{7})\b" },
    Form { name: "gitlab-ptt", told: "a token of GitLab's", floor: 3.0, filled: &["glptt-*"], value: Value::Whole, pattern: r"glptt-[0-9a-f]{40}" },
    Form { name: "gitlab-rrt", told: "a token of GitLab's", floor: 3.0, filled: &["GR1348941*"], value: Value::Whole, pattern: r"GR1348941[\w-]{20}" },
    Form { name: "gitlab-runner-authentication-token", told: "a token of GitLab's", floor: 3.0, filled: &["glrt-*", "glrt-t?_*"], value: Value::Whole, pattern: r"glrt-[0-9a-zA-Z_\-]{20}" },
    Form { name: "gitlab-runner-authentication-token-routable", told: "a token of GitLab's", floor: 4.0, filled: &["glrt-t?_*.*", "glrt-t?_*.??*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(glrt-t\d_[0-9a-zA-Z_\-]{27,300}\.[0-9a-z]{2}[0-9a-z]{7})\b" },
    Form { name: "gitlab-scim-token", told: "a token of GitLab's", floor: 3.0, filled: &["glsoat-*"], value: Value::Whole, pattern: r"glsoat-[0-9a-zA-Z_\-]{20}" },
    Form { name: "gitlab-session-cookie", told: "a session of GitLab's", floor: 3.0, filled: &["_gitlab_session=*"], value: Value::Whole, pattern: r"_gitlab_session=[0-9a-z]{32}" },
    Form { name: "grafana-api-key", told: "a key of Grafana's", floor: 3.0, filled: &["eyJrIjoi*"], value: Value::Group, pattern: r"(?i)(?:\b|\\[nrt])(eyJrIjoi[A-Za-z0-9]{70,400}={0,3})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "grafana-cloud-api-token", told: "a token of Grafana Cloud's", floor: 3.0, filled: &["glc_*"], value: Value::Group, pattern: r"(?i)(?:\b|\\[nrt])(glc_[A-Za-z0-9+/]{32,400}={0,3})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "grafana-service-account-token", told: "a token of Grafana's", floor: 3.0, filled: &["glsa_*_*"], value: Value::Group, pattern: r"(?i)(?:\b|\\[nrt])(glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "harness-api-key", told: "a key of Harness's", floor: 0.0, filled: &["pat.*.*.*", "sat.*.*.*"], value: Value::Whole, pattern: r"(?:pat|sat)\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9]{24}\.[a-zA-Z0-9]{20}" },
    Form { name: "hashicorp-tf-api-token", told: "a token of Terraform's", floor: 3.5, filled: &["*.atlasv1.*"], value: Value::Whole, pattern: r"(?i)[a-z0-9]{14}\.(?-i:atlasv1)\.[a-z0-9\-_=]{60,70}" },
    Form { name: "heroku-api-key-v2", told: "a key of Heroku's", floor: 4.0, filled: &["HRKU-AA*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(HRKU-AA[0-9a-zA-Z_-]{58})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "huggingface-access-token", told: "a token of Hugging Face's", floor: 2.0, filled: &["hf_*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(hf_(?i:[a-z]{34}))(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "huggingface-organization-api-token", told: "a token of Hugging Face's", floor: 2.0, filled: &["api_org_*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(api_org_(?i:[a-z]{34}))(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "infracost-api-token", told: "a token of Infracost's", floor: 3.0, filled: &["ico-*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(ico-[a-zA-Z0-9]{32})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "intra42-client-secret", told: "a client's secret of 42's", floor: 3.0, filled: &["s-s4t2ud-*", "s-s4t2af-*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(s-s4t2(?:ud|af)-(?i)[abcdef0123456789]{64})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "linear-api-key", told: "a key of Linear's", floor: 2.0, filled: &["lin_api_*"], value: Value::Whole, pattern: r"lin_api_(?i)[a-z0-9]{40}" },
    Form { name: "maxmind-license-key", told: "a licence key of MaxMind's", floor: 4.0, filled: &["*_*_mmk"], value: Value::Group, pattern: r"(?:\b|\\[nrt])([A-Za-z0-9]{6}_[A-Za-z0-9]{29}_mmk)(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "microsoft-teams-webhook", told: "an address that posts to Microsoft Teams", floor: 0.0, filled: &["https://*.webhook.office.com/webhookb2/*-*-*-*-*@*-*-*-*-*/IncomingWebhook/*/*-*-*-*-*"], value: Value::Whole, pattern: r"https://[a-z0-9]+\.webhook\.office\.com/webhookb2/[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}@[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}/IncomingWebhook/[a-z0-9]{32}/[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}" },
    Form { name: "notion-api-token", told: "a token of Notion's", floor: 4.0, filled: &["ntn_**"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(ntn_[0-9]{11}[A-Za-z0-9]{32}[A-Za-z0-9]{3})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "npm-access-token", told: "a token of npm's", floor: 2.0, filled: &["npm_*"], value: Value::Group, pattern: r"(?i)(?:\b|\\[nrt])(npm_[a-z0-9]{36})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "octopus-deploy-api-key", told: "a key of Octopus Deploy's", floor: 3.0, filled: &["API-*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(API-[A-Z0-9]{26})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "openai-api-key", told: "a key of OpenAI's", floor: 3.0, filled: &["sk-proj-*T3BlbkFJ*", "sk-svcacct-*T3BlbkFJ*", "sk-admin-*T3BlbkFJ*", "sk-*T3BlbkFJ*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(sk-(?:proj|svcacct|admin)-(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})T3BlbkFJ(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})\b|sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "openshift-user-token", told: "a token of OpenShift's", floor: 3.5, filled: &["sha256~*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(sha256~[\w-]{43})(?:[^\w-]|\z)" },
    Form { name: "perplexity-api-key", told: "a key of Perplexity's", floor: 4.0, filled: &["pplx-*"], value: Value::Group, pattern: r#"(?:\b|\\[nrt])(pplx-[a-zA-Z0-9]{48})(?:[\x60'"\s;]|\\[nr]|$|\b)"# },
    Form { name: "planetscale-api-token", told: "a token of PlanetScale's", floor: 3.0, filled: &["pscale_tkn_*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(pscale_tkn_(?i)[\w=\.-]{32,64})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "planetscale-oauth-token", told: "a token of PlanetScale's", floor: 3.0, filled: &["pscale_oauth_*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(pscale_oauth_[\w=\.-]{32,64})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "planetscale-password", told: "a password of PlanetScale's", floor: 3.0, filled: &["pscale_pw_*"], value: Value::Group, pattern: r"(?i)(?:\b|\\[nrt])(pscale_pw_(?i)[\w=\.-]{32,64})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "postman-api-token", told: "a key of Postman's", floor: 3.0, filled: &["PMAK-*-*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(PMAK-(?i)[a-f0-9]{24}\-[a-f0-9]{34})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "prefect-api-token", told: "a token of Prefect's", floor: 2.0, filled: &["pnu_*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(pnu_[a-zA-Z0-9]{36})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "pulumi-api-token", told: "a token of Pulumi's", floor: 2.0, filled: &["pul-*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(pul-[a-f0-9]{40})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "pypi-upload-token", told: "a token of PyPI's", floor: 3.0, filled: &["pypi-AgEIcHlwaS5vcmc*"], value: Value::Whole, pattern: r"pypi-AgEIcHlwaS5vcmc[\w-]{50,1000}" },
    Form { name: "readme-api-token", told: "a key of ReadMe's", floor: 2.0, filled: &["rdme_*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(rdme_[a-z0-9]{70})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "rubygems-api-token", told: "a key of RubyGems's", floor: 2.0, filled: &["rubygems_*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(rubygems_[a-f0-9]{48})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "scalingo-api-token", told: "a token of Scalingo's", floor: 2.0, filled: &["tk-us-*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(tk-us-[\w-]{48})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "sendgrid-api-token", told: "a key of SendGrid's", floor: 2.0, filled: &["SG.*", "SG.*.*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(SG\.(?i)[a-z0-9=_\-\.]{66})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "sendinblue-api-token", told: "a key of Brevo's", floor: 2.0, filled: &["xkeysib-*-*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(xkeysib-[a-f0-9]{64}\-(?i)[a-z0-9]{16})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "sentry-org-token", told: "a token of Sentry's", floor: 4.5, filled: &["sntrys_eyJpYXQiO*LCJyZWdpb25fdXJs*_*", "sntrys_eyJpYXQiO*InJlZ2lvbl91cmwi*_*", "sntrys_eyJpYXQiO*cmVnaW9uX3VybCI6*_*", "sntrys_eyJpYXQiO*LCJyZWdpb25fdXJs*=_*", "sntrys_eyJpYXQiO*InJlZ2lvbl91cmwi*=_*", "sntrys_eyJpYXQiO*cmVnaW9uX3VybCI6*=_*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(sntrys_eyJpYXQiO[a-zA-Z0-9+/]{10,200}(?:LCJyZWdpb25fdXJs|InJlZ2lvbl91cmwi|cmVnaW9uX3VybCI6)[a-zA-Z0-9+/]{10,200}={0,2}_[a-zA-Z0-9+/]{43})(?:[^a-zA-Z0-9+/]|\z)" },
    Form { name: "sentry-user-token", told: "a token of Sentry's", floor: 3.5, filled: &["sntryu_*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(sntryu_[a-f0-9]{64})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "settlemint-application-access-token", told: "a token of SettleMint's", floor: 3.0, filled: &["sm_aat_*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(sm_aat_[a-zA-Z0-9]{16})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "settlemint-personal-access-token", told: "a token of SettleMint's", floor: 3.0, filled: &["sm_pat_*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(sm_pat_[a-zA-Z0-9]{16})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "settlemint-service-access-token", told: "a token of SettleMint's", floor: 3.0, filled: &["sm_sat_*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(sm_sat_[a-zA-Z0-9]{16})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "shippo-api-token", told: "a token of Shippo's", floor: 2.0, filled: &["shippo_live_*", "shippo_test_*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(shippo_(?:live|test)_[a-fA-F0-9]{40})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "shopify-access-token", told: "a token of Shopify's", floor: 2.0, filled: &["shpat_*"], value: Value::Whole, pattern: r"shpat_[a-fA-F0-9]{32}" },
    Form { name: "shopify-custom-access-token", told: "a token of Shopify's", floor: 2.0, filled: &["shpca_*"], value: Value::Whole, pattern: r"shpca_[a-fA-F0-9]{32}" },
    Form { name: "shopify-private-app-access-token", told: "a token of Shopify's", floor: 2.0, filled: &["shppa_*"], value: Value::Whole, pattern: r"shppa_[a-fA-F0-9]{32}" },
    Form { name: "shopify-shared-secret", told: "a secret of Shopify's", floor: 2.0, filled: &["shpss_*"], value: Value::Whole, pattern: r"shpss_[a-fA-F0-9]{32}" },
    Form { name: "sidekiq-sensitive-url", told: "a name and password of Sidekiq's", floor: 0.0, filled: &["*:*"], value: Value::Group, pattern: r"(?i)(?:\b|\\[nrt])https?://([a-f0-9]{8}:[a-f0-9]{8})@(?:gems.contribsys.com|enterprise.contribsys.com)(?:[\/|\#|\?|:]|$)" },
    Form { name: "slack-app-token", told: "a token of Slack's", floor: 2.0, filled: &["xapp-?-*-*-*", "xapp-?-A*-*-*"], value: Value::Whole, pattern: r"(?i)xapp-\d-[A-Z0-9]+-\d+-[a-z0-9]+" },
    Form { name: "slack-bot-token", told: "a token of Slack's", floor: 3.0, filled: &["xoxb-*-*", "xoxb-*-*-*"], value: Value::Whole, pattern: r"xoxb-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*" },
    Form { name: "slack-config-access-token", told: "a token of Slack's", floor: 2.0, filled: &["xoxe.xoxb-?-*", "xoxe.xoxp-?-*"], value: Value::Whole, pattern: r"(?i)xoxe.xox[bp]-\d-[A-Z0-9]{163,166}" },
    Form { name: "slack-config-refresh-token", told: "a token of Slack's", floor: 2.0, filled: &["xoxe-?-*"], value: Value::Whole, pattern: r"(?i)xoxe-\d-[A-Z0-9]{146}" },
    Form { name: "slack-legacy-bot-token", told: "a token of Slack's", floor: 2.0, filled: &["xoxb-*-*"], value: Value::Whole, pattern: r"xoxb-[0-9]{8,14}-[a-zA-Z0-9]{18,26}" },
    Form { name: "slack-legacy-token", told: "a token of Slack's", floor: 2.0, filled: &["xoxo-*-*-*-*", "xoxs-*-*-*-*"], value: Value::Whole, pattern: r"xox[os]-\d+-\d+-\d+-[a-fA-F\d]+" },
    Form { name: "slack-legacy-workspace-token", told: "a token of Slack's", floor: 2.0, filled: &["xoxa-*", "xoxr-*", "xoxa-?-*", "xoxr-?-*"], value: Value::Whole, pattern: r"xox[ar]-(?:\d-)?[0-9a-zA-Z]{8,48}" },
    Form { name: "slack-user-token", told: "a token of Slack's", floor: 2.0, filled: &["xoxp-*-*-*-*", "xoxe-*-*-*-*"], value: Value::Whole, pattern: r"xox[pe](?:-[0-9]{10,13}){3}-[a-zA-Z0-9-]{28,34}" },
    Form { name: "slack-webhook-url", told: "an address that posts to Slack", floor: 0.0, filled: &["https://hooks.slack.com/services/*", "https://hooks.slack.com/workflows/*", "https://hooks.slack.com/triggers/*", "https://hooks.slack.com/services/T*/B*/*", "http://hooks.slack.com/services/*", "http://hooks.slack.com/workflows/*", "http://hooks.slack.com/triggers/*", "http://hooks.slack.com/services/T*/B*/*", "hooks.slack.com/services/*", "hooks.slack.com/workflows/*", "hooks.slack.com/triggers/*", "hooks.slack.com/services/T*/B*/*"], value: Value::Whole, pattern: r"(?:https?://)?hooks.slack.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{43,56}" },
    Form { name: "sourcegraph-access-token", told: "a token of Sourcegraph's", floor: 3.0, filled: &["sgp_*", "sgp_*_*", "sgp_local_*"], value: Value::Group, pattern: r"(?i)(?:\b|\\[nrt])(sgp_(?:(?:[a-f0-9]{16}|local)_)?[a-f0-9]{40})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "square-access-token", told: "a token of Square's", floor: 2.0, filled: &["EAAA*", "sq0atp-*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])((?:EAAA|sq0atp-)[\w-]{22,60})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "stripe-access-token", told: "a key of Stripe's", floor: 2.0, filled: &["sk_live_*", "sk_test_*", "sk_prod_*", "rk_live_*", "rk_test_*", "rk_prod_*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])((?:sk|rk)_(?:test|live|prod)_[a-zA-Z0-9]{10,99})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "twilio-api-key", told: "a key of Twilio's", floor: 3.0, filled: &["SK*"], value: Value::Whole, pattern: r"SK[0-9a-fA-F]{32}" },
    Form { name: "vault-batch-token", told: "a token of Vault's", floor: 4.0, filled: &["hvb.*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])(hvb\.[\w-]{138,300})(?:[^0-9A-Za-z_-]|$)" },
    Form { name: "vault-service-token", told: "a token of Vault's", floor: 3.5, filled: &["hvs.*", "s.*"], value: Value::Group, pattern: r"(?:\b|\\[nrt])((?:hvs\.[\w-]{90,120}|s\.(?i:[a-z0-9]{24})))(?:[^0-9A-Za-z_-]|$)" },
];

/// A private key: its opening line and, within 300 characters, a run of key.
const PRIVATE_KEY: &str = r"-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----(?s-u:.){0,300}?[A-Za-z0-9+/]{60,}";

/// A key file of skep's: its type and its seed in either order, in any white
/// space and escaped or not, as the file's own reader takes it.
pub(super) const KEY_FILE: &str = r#"\\?"type\\?"\s*:\s*\\?"skep-key\\?"[^}]{0,400}\\?"seed\\?"\s*:\s*\\?"[0-9a-fA-F]{64}|\\?"seed\\?"\s*:\s*\\?"[0-9a-fA-F]{64}\\?"[^}]{0,2000}\\?"type\\?"\s*:\s*\\?"skep-key"#;

/// How the key that an owner's lines are made under is written, ahead of its
/// digits.
///
/// It is permanent: a key that was written is read by it for good.
pub(crate) const LINES_KEY: &str = "skep-allow-key-v1:";

/// How many digits follow [`LINES_KEY`].
pub(crate) const LINES_KEY_DIGITS: usize = 64;

/// An address with a password in it, the password in the group.
///
/// What stands before the colon may be nothing: a Redis server knows no name, and
/// its address has none.
const ADDRESS: &str = r#"(?i)\b[a-z][a-z0-9+.-]{1,15}://[^\s/:@"'<>{}$]{0,64}:([^\s/@"'<>{}$]{3,100})@[a-z0-9.-]+"#;

/// How a file made to hold keys opens: PKCS #12, the two Java stores, KeePass
/// and PuTTY. Each is asked of a file's first bytes alone.
const OPENINGS: [&str; 4] = [
    r"(?s-u)^\x30[\x80-\x84].{0,4}\x02\x01\x03\x30",
    r"(?-u)^(?:\xFE\xED\xFE\xED|\xCE\xCE\xCE\xCE)\x00\x00\x00[\x01\x02]",
    r"(?-u)^\x03\xD9\xA2\x9A[\x65-\x67]\xFB\x4B\xB5",
    r"^PuTTY-User-Key-File-[0-9]+: ",
];

/// How a file made to hold keys is called: by what its name ends in.
#[cfg(any(feature = "tree", test))]
const ENDINGS: [&str; 6] = [".p12", ".pfx", ".jks", ".keystore", ".ppk", ".kdbx"];

/// The names under which a program keeps its secrets in a working folder.
#[cfg(any(feature = "tree", test))]
const IN_A_FOLDER: [&str; 4] = [".env", ".netrc", ".npmrc", ".pypirc"];

/// Returns whether a file called `path` is by its name one made to hold keys,
/// letters read in either case; one of a working folder, which
/// `in_a_folder` says it stands in, by a program's own name for such a file
/// too.
#[cfg(any(feature = "tree", test))]
pub(crate) fn holds_keys_by_name(path: &[u8], in_a_folder: bool) -> bool {
    let name = path.rsplit(|b| *b == b'/').next().unwrap_or(path).to_ascii_lowercase();
    ENDINGS.iter().any(|end| name.ends_with(end.as_bytes())) || in_a_folder && IN_A_FOLDER.iter().any(|known| name == known.as_bytes())
}

/// One form, ready to search by.
struct Ready {
    kind: Kind,
    value: Value,
    regex: Regex,
    /// Whether a value of the form is one that is let by.
    lets_by: fn(&[u8]) -> bool,
    /// The signs, beside letters, digits, `_` and `-`, that a longer value of the
    /// form goes on by.
    signs: Vec<u8>,
}

/// The whole list, ready to search by.
struct List {
    /// The forms asked of a whole text.
    forms: Vec<Ready>,
    /// The openings asked of a file's first bytes.
    openings: Vec<Regex>,
}

/// Returns whether a password is one that everyone writes in an example.
fn a_placeholder(password: &[u8]) -> bool {
    let all = |of: u8| password.iter().all(|b| b.eq_ignore_ascii_case(&of));
    password.eq_ignore_ascii_case(b"pass") || password.eq_ignore_ascii_case(b"password") || all(b'*') || all(b'x')
}

/// Returns whether an access key is one of AWS's own samples, which all end
/// so and stand in every manual of it.
fn a_sample(key: &[u8]) -> bool {
    key.ends_with(b"EXAMPLE")
}

/// Returns the form `pattern` ready, over bytes and with no letter outside
/// ASCII.
///
/// So a value right after an accented letter is found, and one in a file that
/// is no text.
pub(super) fn ready(pattern: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(pattern).unicode(false).build()
}

/// What may be left of a placeholder behind a token that was typed before it.
const LEFT: &str = "(?:x+|X+|0+)?";

/// Returns the pattern of a service's form, with [`LEFT`] let in before the
/// word's edge where it asks for one behind its value.
///
/// Such a form knows a token by its length, and an `x` left there would hide
/// it.
fn before_what_is_left(pattern: &str) -> String {
    let edge = if pattern.ends_with(r"\b") { pattern.rfind(r"\b") } else { pattern.rfind("(?:").filter(|_| pattern.ends_with(')')) };
    let (value, edge) = pattern.split_at(edge.unwrap_or(pattern.len()));
    if edge.is_empty() { value.to_string() } else { [value, LEFT, edge].concat() }
}

/// Returns the signs, beside letters, digits, `_` and `-`, that the values of the
/// form `pattern` are written with: those in its lists of characters, less the
/// lists of what may not follow a value, and the sign that fills up base64.
pub(super) fn signs_of(pattern: &str) -> Vec<u8> {
    let lists: Vec<&str> = pattern.split('[').skip(1).filter_map(|rest| rest.split_once(']')).map(|(list, _)| list).filter(|list| !list.starts_with('^')).collect();
    let holds = |sign: &u8| lists.iter().any(|list| list.as_bytes().contains(sign)) || *sign == b'=' && pattern.contains("={");
    b"+/=.~".iter().copied().filter(holds).collect()
}

/// Returns the list, made once in a process, or `None` where a form of it does
/// not compile and so nothing can be judged by it.
fn list() -> Option<&'static List> {
    static LIST: OnceLock<Option<List>> = OnceLock::new();
    LIST.get_or_init(|| compiled().ok()).as_ref()
}

fn compiled() -> Result<List, regex::Error> {
    let never: fn(&[u8]) -> bool = |_| false;
    let mut forms = vec![
        Ready { kind: Kind::PrivateKey, value: Value::Whole, regex: ready(PRIVATE_KEY)?, lets_by: never, signs: Vec::new() },
        Ready { kind: Kind::KeyFile, value: Value::Whole, regex: ready(KEY_FILE)?, lets_by: never, signs: Vec::new() },
        Ready { kind: Kind::LinesKey, value: Value::Whole, regex: ready(&format!("{LINES_KEY}[0-9a-fA-F]{{{LINES_KEY_DIGITS}}}"))?, lets_by: never, signs: Vec::new() },
        Ready { kind: Kind::Address, value: Value::Group, regex: ready(ADDRESS)?, lets_by: a_placeholder, signs: Vec::new() },
    ];
    for form in &SERVICES {
        let lets_by = if form.name == "aws-access-token" { a_sample } else { never };
        forms.push(Ready { kind: Kind::Service(form.told), value: form.value, regex: ready(&before_what_is_left(form.pattern))?, lets_by, signs: signs_of(form.pattern) });
    }
    Ok(List { forms, openings: OPENINGS.iter().map(|opening| ready(opening)).collect::<Result<_, _>>()? })
}

/// The exact bytes of a match.
///
/// They are a secret: they print as none of themselves and are wiped as the
/// match is dropped.
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Secret(Vec<u8>);

impl Secret {
    pub(crate) fn of(bytes: &[u8]) -> Secret {
        Secret(bytes.to_vec())
    }

    /// Returns it with `more` behind it, and nothing where that is longer than
    /// is kept of a file.
    pub(super) fn with(mut self, more: &[u8]) -> Option<Secret> {
        (self.0.len() + more.len() <= WHOLE_FILE).then(|| {
            self.0.extend_from_slice(more);
            self
        })
    }

    /// Returns the bytes.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(…)")
    }
}

/// A value found in a text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Found {
    /// The offset of its first byte in the text.
    pub(crate) at: u64,
    /// The line that byte stands on, the first being 1.
    pub(crate) line: u64,
    /// Its kind.
    pub(crate) kind: Kind,
    /// The bytes it was met by.
    pub(crate) secret: Secret,
    /// The whole secret and where it begins in the text; nothing where its end
    /// was not seen.
    pub(crate) whole: Option<(u64, Secret)>,
}

impl Found {
    /// Returns the offset one past its last byte.
    pub(crate) fn end(&self) -> u64 {
        self.at + self.secret.0.len() as u64
    }

    /// Returns where it stands in the text.
    pub(super) fn stands(&self) -> Range<usize> {
        self.at as usize..self.end() as usize
    }

    /// Returns where the whole of it stands, where its end was seen.
    pub(super) fn stands_whole(&self) -> Option<Range<u64>> {
        self.whole.as_ref().map(|(at, secret)| *at..*at + secret.0.len() as u64)
    }
}

/// A value met in a text: where, of which kind, and where the whole secret
/// stands, if that is known.
pub(super) struct Met {
    pub(super) at: Range<usize>,
    pub(super) kind: Kind,
    pub(super) whole: Option<Range<usize>>,
}

/// How far a secret goes past what it was met by.
enum Reach {
    /// Its whole is known.
    Ends(Range<usize>),
    /// It goes on for as far as the text was read: the whole of it, should the
    /// text end there.
    Open(Option<Range<usize>>),
    /// Its word goes on for longer than any token is.
    Past,
}

/// How much longer the word of a token may be than its form knows of it.
///
/// No service issues one of a tenth of this. A longer word is a row of tokens
/// with nothing between them, or a file written as one: each token in it would be
/// kept with all the rest of the word.
pub(super) const WIDEST_WORD: usize = 1 << 14;

/// The end of the word that the last token of a form stood in, for the next one,
/// which may stand in it too.
struct Word<'s> {
    signs: &'s [u8],
    read: Range<usize>,
}

impl Word<'_> {
    /// Returns how far the token goes that stands at `value`: as far as its word
    /// does, so that one that a longer one begins with is not the longer one.
    fn reach(&mut self, text: &[u8], value: Range<usize>) -> Reach {
        if !self.read.contains(&value.end) {
            let goes_on = |byte: &&u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-') || self.signs.contains(byte);
            self.read = value.end..value.end + text[value.end..].iter().take_while(goes_on).count();
        }
        let end = self.read.end;
        if end - value.end > WIDEST_WORD {
            return Reach::Past;
        }
        let stops = text[value.start..end].iter().rev().take_while(|byte| **byte == b'.').count();
        let whole = value.start..end - stops;
        if end == text.len() { Reach::Open(Some(whole)) } else { Reach::Ends(whole) }
    }
}

/// How far behind the first `@` of an address another is looked for. The form
/// takes no password of more than a hundred characters before its first one.
const WIDEST_PASSWORD: usize = 1 << 10;

/// The marks that a text puts around an address.
const MARKS: [u8; 3] = [b'"', b'\'', b'`'];

/// The mark that an address was opened by, right before it.
struct Opened {
    mark: u8,
    /// How often it stands there: three times around a text of Python's, twice around
    /// one of Markdown's or of a table's.
    row: usize,
    /// How many `\` stand before it.
    escapes: usize,
}

impl Opened {
    fn before(text: &[u8], start: usize) -> Option<Opened> {
        let mark = *text[..start].last().filter(|byte| MARKS.contains(byte))?;
        let row = text[..start].iter().rev().take_while(|byte| **byte == mark).count();
        Some(Opened { mark, row, escapes: escapes(text, start - row) })
    }

    /// Returns whether the mark at `at` closes what was opened, `from` being where the
    /// address was met to.
    ///
    /// One that stands there in another number, or behind another number of `\`, is a
    /// sign of the password's own; and so is one with the word going on right behind
    /// it, as a shell writes a mark within its own: by `'\''`, by `'"'"'`, or by the
    /// rest of the word with nothing around it.
    fn closes(&self, text: &[u8], from: usize, at: usize) -> bool {
        if text[at] != self.mark || text.get(at + 1) == Some(&self.mark) {
            return false;
        }
        let row = text[from..=at].iter().rev().take_while(|byte| **byte == self.mark).count();
        let in_number = if self.row == 1 { row % 2 == 1 } else { row >= self.row };
        let goes_on = |byte: &u8| !byte.is_ascii_whitespace() && !b",;:)]}>".contains(byte);
        in_number && escapes(text, at + 1 - row) == self.escapes && !text.get(at + 1).is_some_and(goes_on)
    }
}

/// Returns how many `\` stand right before `at`.
fn escapes(text: &[u8], at: usize) -> usize {
    text[..at].iter().rev().take_while(|byte| **byte == b'\\').count()
}

/// Returns where a server's name ends that stands at `at` in `text`, has a dot in it
/// and is followed by what stands behind a server's name in an address, a slash, a
/// colon, a question mark or a hash; `None` where no such name stands there.
fn a_servers_name(text: &[u8], at: usize, upto: usize) -> Option<usize> {
    let end = at + text[at..upto].iter().take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.')).count();
    let mut labels = 0;
    let named = text[at..end].split(|byte| *byte == b'.').all(|label| {
        labels += 1;
        matches!((label.first(), label.last()), (Some(first), Some(last)) if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric())
    });
    (named && labels > 1 && matches!(text.get(end), Some(b'/' | b':' | b'?' | b'#'))).then_some(end)
}

/// Returns how far all goes that is written of the address at `met`, its path and
/// what stands behind it with no space among it, and whether `text` was read as far
/// as that takes.
fn address_written(text: &[u8], met: &Range<usize>) -> (usize, bool) {
    let opened = Opened::before(text, met.start);
    let widest = text.len().min(met.end + WIDEST_PASSWORD);
    let closes = |at: usize| opened.as_ref().is_some_and(|opened| opened.closes(text, met.end, at));
    let upto = (met.end..widest).find(|at| text[*at].is_ascii_whitespace() || closes(*at)).unwrap_or(widest);
    // Whether a mark at the very end closes, only what follows tells.
    let seen = upto + 1 < text.len() || text.get(upto).is_some_and(u8::is_ascii_whitespace);
    (another_address(&text[met.end..upto]).map_or(upto, |at| met.end + at), seen)
}

/// Returns whether the address at `met`, whose value ends at `end`, may have a longer
/// password than its value holds: another `@` stands behind the server's name that it
/// was ended at (PUB-3017). Another password that begins like it would then pass by
/// the same line.
pub(super) fn may_go_on(text: &[u8], met: &Range<usize>, end: usize) -> bool {
    text.get(end..address_written(text, met).0).is_some_and(|rest| rest.contains(&b'@'))
}

/// Returns where the address ends that stands at `met` in `text` from its scheme to
/// its first `@`, and whether `text` was read as far as that takes.
///
/// **A password may hold an `@`**, so the server is the one behind the last `@` of all
/// that is written there with no space in it, but for what follows the mark that
/// closes the one right before the address, and but for another address. Its name goes
/// on to the first sign that ends one, less the signs of a sentence.
///
/// **In one shape the first is taken**: where a name with a dot in it stands behind an
/// `@`, and then what stands behind a server's name. A registry's scope, a version and
/// a mail's name stand behind such a one every day, `…@npm.example.net/@types/node`,
/// and each would else make another value of one password. A password can hold all of
/// that too, and nobody can tell the two apart: so two passwords that differ only
/// behind such a name share a value.
pub(super) fn address_end(text: &[u8], met: &Range<usize>) -> (usize, bool) {
    let (upto, seen) = address_written(text, met);
    let first = text[met.start..met.end].iter().rposition(|byte| *byte == b'@').map_or(met.end, |at| met.start + at);
    let signs = |from: usize| text[from..upto].iter().enumerate().filter(|(_, byte)| **byte == b'@').map(move |(at, _)| from + at + 1);
    if let Some(end) = signs(first.min(upto)).find_map(|at| a_servers_name(text, at, upto)) {
        return (end, true);
    }
    let host = signs(first.min(upto)).last().unwrap_or(met.end);
    let ends_one = |byte: &u8| !byte.is_ascii_graphic() || matches!(byte, b'/' | b'?' | b'#' | b':' | b',' | b';' | b'&' | b'|' | b'\\' | b'"' | b'\'' | b'`' | b'<' | b'>' | b'(' | b')' | b'[' | b']' | b'{' | b'}');
    let named = text[host..upto].iter().position(ends_one).unwrap_or(upto - host);
    let signs = text[host..host + named].iter().rev().take_while(|byte| !byte.is_ascii_alphanumeric()).count();
    (host + named - signs, seen)
}

/// Returns where another address begins in `text`: at a scheme behind a sign that
/// stands between two things in a row.
fn another_address(text: &[u8]) -> Option<usize> {
    let mut from = 0;
    while let Some(at) = text[from..].windows(3).position(|signs| signs == b"://").map(|at| from + at) {
        let scheme = text[..at].iter().rev().take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')).count();
        let begins = at - scheme;
        if scheme > 1 && text[begins].is_ascii_alphabetic() && begins.checked_sub(1).is_some_and(|before| b",;|&\"'`([{<>=\\".contains(&text[before])) {
            return Some(begins);
        }
        from = at + 3;
    }
    None
}

/// The check failed on a text, and did not judge it.
///
/// It holds nothing of the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Failed;

/// How many bytes of a part are kept for the next, and how far around new words
/// the ones already public are read with them.
///
/// The widest a form reaches before it is a match is 2,089 bytes, a key file
/// whose seed stands before its type, before any white space or escaped
/// quotation mark in it: this is about twice that.
pub(crate) const KEPT: usize = 4096;

/// How far back a value that still runs on at the end of a part is kept whole,
/// and how far from a new word the two lines of a private key are read for.
///
/// A longer one is told as it stands there. No service issues one of a tenth
/// of this, and an RSA key of 16,384 bits takes a fifth of it.
pub(crate) const LONGEST: usize = 1 << 16;

/// The most bytes searched at a time.
///
/// A part is copied to stand beside what is kept of the last, so this is what
/// the search of a large one costs in memory.
const PART: usize = 1 << 20;

/// How many new bytes are gathered before they are searched.
///
/// Each search goes over what is kept of the last part again, so a text that
/// comes in thousands of small parts is not searched at every one.
const GATHERED: usize = 1 << 15;

/// The most bytes of a file that is a secret as a whole which are kept, for the
/// owner's line to be made over. No line lets a longer one pass.
pub(super) const WHOLE_FILE: usize = 1 << 20;

/// The search of one text, which may come in parts.
pub(crate) struct Scan<'o> {
    own: Own<'o>,
    /// The end of the parts read, kept for the next, and its offset.
    held: Vec<u8>,
    base: u64,
    /// How many bytes of `held` were not searched yet, and how many are
    /// gathered first.
    fresh: usize,
    gather: usize,
    /// The line breaks before `held`.
    breaks: u64,
    /// Whether the text is a file whose opening was not looked at yet.
    opening: bool,
    /// The file from its start, once its opening said that it is made to hold
    /// keys; nothing in it once it is longer than is kept.
    store: Option<Option<Secret>>,
    /// Where each form goes on, and last the compare with the own secrets.
    on: Vec<u64>,
    found: Vec<Found>,
}

impl<'o> Scan<'o> {
    /// Returns the search of a text, the client's own secrets among what is
    /// looked for.
    pub(crate) fn of_text(own: Own<'o>) -> Scan<'o> {
        Scan { own, held: Vec::new(), base: 0, fresh: 0, gather: GATHERED, breaks: 0, opening: false, store: None, on: Vec::new(), found: Vec::new() }
    }

    /// Returns the search of a file, whose opening bytes are looked at too.
    pub(crate) fn of_file(own: Own<'o>) -> Scan<'o> {
        Scan { opening: true, ..Scan::of_text(own) }
    }

    /// Searches the next part.
    ///
    /// # Errors
    ///
    /// [`Failed`] where the list cannot be searched by.
    pub(crate) fn part(&mut self, bytes: &[u8]) -> Result<(), Failed> {
        for piece in bytes.chunks(PART) {
            if let Some(store) = &mut self.store {
                *store = store.take().and_then(|kept| kept.with(piece));
            }
            self.held.extend_from_slice(piece);
            self.fresh += piece.len();
            if self.fresh >= self.gather {
                self.over(false)?;
            }
        }
        Ok(())
    }

    /// Searches at every part, however small, so that a test can lay the edge
    /// of two anywhere.
    #[cfg(test)]
    pub(super) fn at_every_part(self) -> Scan<'o> {
        Scan { gather: 0, ..self }
    }

    /// Ends the text, and returns every value found in it, in order.
    ///
    /// # Errors
    ///
    /// As [`Scan::part`]'s.
    pub(crate) fn end(mut self) -> Result<Vec<Found>, Failed> {
        self.over(true)?;
        if let Some(store) = self.store.take() {
            let is_the_file = |found: &&mut Found| found.kind == Kind::KeyStore;
            self.found.iter_mut().filter(is_the_file).for_each(|found| found.whole = store.clone().map(|store| (0, store)));
        }
        Ok(told_once(self.found))
    }

    /// Returns all that was read of the text, where nothing of it could be
    /// searched and so none was let go.
    pub(super) fn all_unsearched(&self) -> Option<&[u8]> {
        (self.base == 0).then_some(&self.held[..])
    }

    /// Searches what is held: the last part where `last` says that nothing
    /// follows.
    fn over(&mut self, last: bool) -> Result<(), Failed> {
        let list = list().ok_or(Failed)?;
        self.fresh = 0;
        self.on.resize(list.forms.len() + 1, 0);
        // What stands before the first byte that a value may begin at is held
        // too, so that the word it stands in is seen.
        let first = self.base + if self.base > 0 { filler::BESIDE as u64 } else { 0 };
        let mut keep = self.held.len().saturating_sub(KEPT);
        let mut met: Vec<Met> = Vec::new();
        // ONE SEARCH A FORM, AND NEVER ONE OF ALL. The crate's own advice is to
        // join them, into one pattern or a `RegexSet`, and on a page that is
        // the faster way. On long prose it is 35 to 230 times as slow, since the
        // joined tables fill and are thrown away again and again, and no test
        // over a page would ever show it.
        for (form, on) in list.forms.iter().zip(&mut self.on) {
            let mut at = ((*on).max(first) - self.base) as usize;
            let mut word = Word { signs: &form.signs, read: 0..0 };
            while let Some(found) = (at <= self.held.len()).then(|| form.regex.captures_at(&self.held, at)).flatten() {
                let whole = found.get(0).expect("a match has its whole");
                // It may run on into the next part, or be shut there.
                if !last && whole.end() == self.held.len() && whole.len() < LONGEST {
                    keep = keep.min(whole.start());
                    break;
                }
                let value = match form.value {
                    Value::Whole => whole,
                    Value::Group => found.get(1).unwrap_or(whole),
                };
                let filler = matches!(form.kind, Kind::Service(_)) && filler::is_one(&self.held, &value.range());
                // The word it is may run on into the next part too.
                if filler && !last && filler::word_end(&self.held, value.end()) == self.held.len() && self.held.len() - whole.start() < LONGEST {
                    keep = keep.min(whole.start());
                    break;
                }
                if !filler && !(form.lets_by)(value.as_bytes()) {
                    let reach = match form.kind {
                        Kind::PrivateKey => over_lines::whole_key(&self.held, &whole.range()).map_or_else(|| Reach::Open(last.then(|| over_lines::key_with_no_end(&self.held, &whole.range())).flatten()), Reach::Ends),
                        Kind::Address => match address_end(&self.held, &(whole.start()..value.end() + 1)) {
                            (end, true) => Reach::Ends(whole.start()..end),
                            (end, false) => Reach::Open(Some(whole.start()..end)),
                        },
                        Kind::Service(_) => word.reach(&self.held, value.range()),
                        _ => Reach::Ends(value.range()),
                    };
                    let whole = match reach {
                        Reach::Ends(whole) => Some(whole),
                        // Nothing follows: it ends with the text.
                        Reach::Open(whole) if last => whole,
                        Reach::Open(_) if self.held.len() - whole.start() < LONGEST => {
                            keep = keep.min(whole.start());
                            break;
                        }
                        Reach::Open(_) | Reach::Past => None,
                    };
                    met.push(Met { at: value.range(), kind: form.kind, whole });
                }
                // From where the value ends, not the match: the mark that shut
                // it may open the next one.
                at = value.end().max(at + 1);
                *on = self.base + at as u64;
            }
        }
        let on = &mut self.on[list.forms.len()];
        for (range, kind) in self.own.among(&self.held, ((*on).max(self.base) - self.base) as usize) {
            *on = self.base + range.end as u64;
            met.push(Met { whole: Some(range.clone()), at: range, kind });
        }
        if self.opening && (last || self.held.len() >= KEPT) {
            self.opening = false;
            if let Some(opening) = list.openings.iter().find_map(|opening| opening.find(&self.held)) {
                met.push(Met { at: opening.range(), kind: Kind::KeyStore, whole: None });
                self.store = Some((self.held.len() <= WHOLE_FILE).then(|| Secret::of(&self.held)));
            }
        }
        let base = self.base;
        self.found.extend(placed(&self.held, met).into_iter().map(|found| Found { at: base + found.at, line: self.breaks + found.line, whole: found.whole.map(|(at, whole)| (base + at, whole)), ..found }));
        // Until its opening was looked at, a file is held from its start.
        let cut = if self.opening { 0 } else { keep.saturating_sub(filler::BESIDE) };
        self.breaks += line_breaks(&self.held[..cut]);
        self.base += cut as u64;
        self.held.drain(..cut);
        Ok(())
    }
}

/// Returns the values of `text` that were `met` in it, in order and each on its
/// line.
pub(super) fn placed(text: &[u8], mut met: Vec<Met>) -> Vec<Found> {
    met.sort_by_key(|one| one.at.start);
    let (mut line, mut counted) = (1, 0);
    let place = |Met { at, kind, whole }: Met| {
        line += line_breaks(&text[counted..at.start]);
        counted = at.start;
        let whole = whole.map(|whole| (whole.start as u64, Secret::of(&text[whole])));
        Found { at: at.start as u64, line, kind, secret: Secret::of(&text[at]), whole }
    };
    met.into_iter().map(place).collect()
}

/// Returns how many line breaks stand in `bytes`.
pub(crate) fn line_breaks(bytes: &[u8]) -> u64 {
    bytes.iter().filter(|b| **b == b'\n').count() as u64
}

/// Returns `found` in the order it stands in, less each value that another of
/// the same kind holds: two forms of one service can both know a token. The one
/// that holds it is let pass over all its bytes or not at all, so none is lost
/// from sight behind it.
fn told_once(mut found: Vec<Found>) -> Vec<Found> {
    found.sort_by_key(|one| (one.at, Reverse(one.end())));
    let mut reach: HashMap<Kind, u64> = HashMap::new();
    found.retain(|one| {
        let reach = reach.entry(one.kind).or_default();
        let held = one.end() <= *reach;
        *reach = one.end().max(*reach);
        !held
    });
    found
}
