//! New words put among old ones, by the whole check: each key is made for the
//! run that uses it.

use super::super::tests::{base64, draft, harmless_runs, key_lines, made, own, session, store_with_a_key, throwaway_key, version, KEYS};
use super::super::{look, Kind, Matter, OwnSecrets, Place};
use super::*;

/// The page that is public and the words put into it: `page` with `words` in
/// place of `was`.
struct Edit<'t> {
    page: &'t str,
    was: Range<usize>,
    words: &'t str,
}

impl Edit<'_> {
    /// What stops the edit, each by its kind and the position it is told at.
    fn told_beside(&self, own: &OwnSecrets) -> Vec<(Kind, Option<u64>)> {
        let parts = [(false, &self.page[..self.was.start]), (true, self.words), (false, &self.page[self.was.end..])];
        let parts: Vec<(bool, &[u8])> = parts.iter().filter(|(_, text)| !text.is_empty()).map(|(new, text)| (*new, text.as_bytes())).collect();
        let told = look(Matter::of_version(&draft(), version(&parts), own, &session())).map_or_else(|stopped| stopped.matches, |_| Vec::new());
        told.into_iter().map(|one| (one.kind, if let Place::Draft { position, .. } = one.place { position } else { None })).collect()
    }

    fn told(&self) -> Vec<Kind> {
        self.told_beside(&own()).into_iter().map(|(kind, _)| kind).collect()
    }
}

/// The kinds told where `words` of `page` alone are new, and what stood there
/// was a placeholder.
fn told_of(page: &str, words: Range<usize>) -> Vec<Kind> {
    let public = [&page[..words.start], "<here>", &page[words.end..]].concat();
    Edit { page: &public, was: words.start..words.start + 6, words: &page[words] }.told()
}

/// The kinds told where `words` are put at `at` in `page`.
fn told_with(page: &str, at: usize, words: &str) -> Vec<Kind> {
    Edit { page, was: at..at, words }.told()
}

/// The body of a key, line by line.
fn body_of(key: &str) -> Vec<&str> {
    key.lines().filter(|line| !line.starts_with("-----")).collect()
}

/// A KEY IS MET WHEREVER IN IT THE NEW WORDS STAND AND HOWEVER ITS LINES ARE
/// WRITTEN: each line alone, the body, a half of it or one character, behind
/// what a quote, a diff, a log or a page's tags put before every line.
#[test]
fn a_key_is_met_by_any_new_part_of_it_in_any_writing() {
    let writings = [
        ("\n", ""), ("\r\n", ""), ("\\n", ""), ("\n", "    "), ("\n", "> "), ("\n", "# "), ("\n", "// "), ("\n", "- "), ("\n", "-"), ("\n", "+"), ("\n", "\u{a0}\u{a0}"), ("\n", "\u{200b}"), ("\u{2028}", ""), ("<br>\n", ""),
        ("\n", "  12 | "), ("\n", "conf/server.pem:12:"), ("\n", "2026-12-25T10:11:12Z "), ("\n", "Dec 25 10:11:12 host app[4242]: "), ("</span>\n", "<span class=\"line\">"), ("</td></tr>\n", "<tr><td>"), ("\\n\" +\n", "    \""),
    ];
    for (made, (shut, open)) in KEYS.iter().flat_map(|made| writings.map(|writing| (made, writing))) {
        let key = throwaway_key(made);
        let (mut page, mut at) = ("Set it up\n\n".to_string(), Vec::new());
        for line in key.trim_end().lines() {
            page.push_str(open);
            at.push(page.len()..page.len() + line.len());
            page.push_str(line);
            page.push_str(shut);
        }
        page.push_str("\nThen start it.\n");
        let last = at.len() - 2;
        let middle = at[last.div_ceil(2)].clone();
        for (part, new) in [("its opening line", at[0].clone()), ("its first line", at[1].clone()), ("its body", at[1].start..at[last].end), ("a line in its middle", middle.clone()), ("one character", middle.start + 5..middle.start + 6), ("its second half", middle.start..at[last].end), ("its last line", at[last].clone())] {
            assert_eq!(told_of(&page, new), [Kind::PrivateKey], "{made}, {shut:?} and {open:?}: {part}");
        }
    }
}

/// Every writing of a private key's body, each by what its first line shows it
/// to be.
fn bodies() -> Vec<(&'static str, Vec<String>)> {
    let lines = |body: &str| body.as_bytes().chunks(64).map(|line| String::from_utf8(line.to_vec()).expect("letters")).collect::<Vec<_>>();
    let rest = made("{an:300}");
    let of = |head: &[u8]| lines(&base64(&[head, &rest].concat()));
    let whole = throwaway_key(KEYS[0]);
    let mut bodies: Vec<(&str, Vec<String>)> = [
        ("RSA", KEYS[0]),
        ("RSA by its own form", "genrsa -traditional 2048"),
        ("EC by its own form", KEYS[2]),
        ("EC", KEYS[3]),
        ("EC with its curve spelled", "ecparam -name prime256v1 -genkey -noout -param_enc explicit"),
        ("Ed25519", "genpkey -algorithm ED25519"),
        ("under a password", "genpkey -algorithm ED25519 -aes256 -pass pass:x"),
        ("under a password, the old way", "genrsa -traditional -aes256 -passout pass:x 2048"),
    ]
    .map(|(what, args)| (what, body_of(&throwaway_key(args)).into_iter().map(str::to_string).collect()))
    .to_vec();
    bodies.extend([
        ("OpenSSH", of(b"openssh-key-v1\0\0\0\0\x04none")),
        ("OpenPGP, RSA", of(&[0x95, 0x05, 0x81, 4, 0x67, 1, 2, 3, 1, 0x0c])),
        ("OpenPGP, Ed25519", of(&[0x94, 0x58, 4, 0x67, 1, 2, 3, 0x16, 9])),
        ("OpenPGP, by the newer length", of(&[0xc5, 0xc1, 0x18, 4, 0x67, 1, 2, 3, 1, 0x0c])),
        ("the whole key in base64 once more", vec![base64(whole.as_bytes())]),
        ("PuTTY's file", [vec!["PuTTY-User-Key-File-3: ssh-ed25519".to_string(), "Public-Lines: 1".to_string(), format!("AAAAC3NzaC1lZDI1NTE5AAAAI{}", "a1B2c3".repeat(6)), "Private-Lines: 1".to_string()], lines(&base64(&rest[..36])), vec![format!("Private-MAC: {}", "7d29b46e".repeat(8))]].concat()),
    ]);
    bodies
}

/// A KEY OF ANY KIND PUT INTO A PUBLIC PAGE IS MET IN THE PLACES PEOPLE PUT IT:
/// between the two lines, whatever hint stands above it and however long that
/// is; under the closing line; behind a name; and in a certificate's place.
#[test]
fn a_key_of_any_kind_is_met_in_the_place_of_a_placeholder() {
    let (opening, closing) = key_lines();
    let template = format!("{opening}\n...\n{closing}\n");
    let mut pages = vec![
        ("in its place", format!("{opening}\n<here>\n{closing}\n")),
        ("under a long hint", format!("{opening}\n{}<here>\n{closing}\n", "# Put the key of the server here, all of it.\n".repeat(12))),
        ("with no closing line", format!("{opening}\n<here>\n")),
        ("under the closing line", format!("{template}\nMine is this:\n\n<here>\n")),
        ("behind a name", format!("{template}KEY=<here>\n")),
        ("in a string of code", format!("{template}{{\"tls.key\": \"<here>\"}}\n")),
        ("in a certificate's place", format!("{template}-----BEGIN CERTIFICATE-----\n<here>\n-----END CERTIFICATE-----\n")),
        ("under a line with its dashes cut", format!("{opening}\nIt starts with -----BEGIN PRIVATE KEY\n<here>\n{closing}\n")),
    ];
    pages.extend(harmless_runs().into_iter().map(|(what, run)| (what, format!("{opening}\n# Not this one: {run}\n<here>\n{closing}\n"))));
    for (kind, body) in bodies() {
        for (place, page) in &pages {
            let at = page.find("<here>").expect("the place");
            let words = body.join(if place.contains("code") { "\\n" } else { "\n" });
            assert_eq!(Edit { page, was: at..at + 6, words: &words }.told(), [Kind::PrivateKey], "{kind}, {place}");
        }
    }
}

/// WHAT A PAGE ON KEYS GOES ON WITH IS NO KEY, under a template or behind an
/// opening line that prose names: it may be put there, a template may be put
/// above it, and every line of the page may be written on.
#[test]
fn a_page_on_keys_can_be_written_on() {
    let (opening, closing) = key_lines();
    let digest = |set: &str| String::from_utf8(made(set)).expect("letters");
    let mut runs = harmless_runs();
    runs.extend([
        ("a signature by itself on its line", digest("{an:86}") + "=="),
        ("a table of digests", (0..40).map(|n| format!("{}  file{n}.tar.gz\n", digest("{hx:64}"))).collect()),
        ("a long path", "/usr/local/share/certificates/example/internal/services/production/server/key".to_string()),
        ("a token of a session", format!("eyJ{}.eyJ{}.{}", digest("{an:33}"), digest("{an:90}"), digest("{an:86}"))),
    ]);
    for (what, run) in &runs {
        for template in [format!("{opening}\n<your key>\n{closing}\n"), format!("The file opens with `{opening}`. Never share it.\n")] {
            let page = format!("Keep it.\n\n{template}\nThe other is no secret:\n\n{run}\n\nThat is all.\n");
            for (part, words) in [("the run", run.as_str()), ("the template", template.as_str()), ("the placeholder", "<your key>")] {
                if let Some(at) = page.find(words) {
                    assert_eq!(told_of(&page, at..at + words.len()), [], "{what}: {part} is new");
                }
            }
            for (at, _) in page.match_indices('\n') {
                assert_eq!(told_with(&page, at, " again"), [], "{what}: a word at {at}");
            }
        }
    }
    let far = format!("It opens with {opening}.\n{}\n{}\nIt ends with {closing}.\n", "Words of a line.\n".repeat(20), digest("{an:86}"));
    let at = far.find(&digest("{an:86}")).expect("the run");
    assert_eq!(told_of(&far, at..at + 86), [], "between two lines that prose names, far from the first");
}

/// A KEY THAT IS PUBLIC ALREADY STOPS NOTHING WHERE NO NEW WORD TOUCHES IT: the
/// hint above its body may be written anew, on its lines or between them.
#[test]
fn a_public_key_stops_no_word_beside_it() {
    let (opening, closing) = key_lines();
    let body = body_of(&throwaway_key(KEYS[2])).join("\n");
    let page = format!("Like this:\n\n{opening}\n...\n{closing}\n\nMine:\n\n{body}\n");
    assert_eq!(told_of(&page, 12..12 + opening.len()), [], "a template's line above a body that is not in it");
    for made in KEYS {
        let key = throwaway_key(made);
        let page = format!("For tests alone:\n\n{}\nNever use it.\n", key.replacen('\n', "\n# a hint\n", 1));
        let opens = page.find("-----").expect("its opening line");
        let shuts = page.rfind("-----").expect("its closing line") + 5;
        for at in [0, 16, opens, page.find("# a").expect("the hint"), page.find(" hint").expect("the hint"), page.find("hint").expect("the hint") + 4, shuts, shuts + 1, page.len()] {
            assert_eq!(told_with(&page, at, " a word "), [], "{made}: at {at}");
        }
    }
}

/// THE LINES OF NEW WORDS ARE JUDGED BY THE LIST'S FORM AS THEY STAND: on one
/// line of code a word between the opening line and a run stops as it always
/// does there.
#[test]
fn a_key_on_the_new_words_own_line_is_judged_by_the_lists_form() {
    let (opening, closing) = key_lines();
    let run = String::from_utf8(made("{an:64}")).expect("letters");
    let page = format!("{{\"key\": \"{opening} {run} {closing}\"}}\n");
    let between = page.find(&run).expect("the run");
    assert_eq!(told_with(&page, between, "a word "), [Kind::PrivateKey]);
    let apart = page.replace(&format!(" {run}"), &format!("\n{run}"));
    assert_eq!(told_with(&apart, between - 1, " a word"), [], "and over a line's end it is the key's own words that count");
}

/// A KEY WITH NO CLOSING LINE IN SIGHT IS FOLLOWED LINE BY LINE, over what
/// stands before each, and not into the prose under it.
#[test]
fn a_body_with_no_closing_line_is_followed_as_far_as_it_goes() {
    let key = throwaway_key(KEYS[1]);
    let lines: Vec<&str> = key.trim_end().lines().collect();
    let page = lines[..lines.len() - 2].join("\n2026-12-25T10:11:12Z ") + "\nAnd so on.\n";
    let at = |line: &str| page.find(line).expect("a line");
    assert_eq!(told_of(&page, at(lines[20])..at(lines[20]) + 64), [Kind::PrivateKey]);
    assert_eq!(told_with(&page, at("And so"), "Words. "), []);
}

/// A KEY ENDS AT ITS CLOSING LINE, one in a writing that is not known here too:
/// what stands right under that is none of the key, though it be as long.
#[test]
fn what_stands_right_under_a_closing_line_is_none_of_the_key() {
    let (opening, closing) = key_lines();
    let full = String::from_utf8(made("{an:64}")).expect("letters");
    for body in bodies().into_iter().map(|(_, body)| body).chain([vec![full.clone(), full]]) {
        let page = format!("{opening}\n{}\n{closing}\n{}  file.tar.gz\n", body.join("\n"), "7d29b46e".repeat(8));
        let digest = page.len() - "7d29b46e".repeat(8).len() - "  file.tar.gz\n".len();
        assert_eq!(told_of(&page, digest..digest + 64), []);
    }
    // Under a template, in the place of a certificate, and with a last line
    // too short to be known as one.
    let body = body_of(&throwaway_key(KEYS[0])).join("\n");
    let (public, line) = (harmless_runs().remove(0).1, "-----BEGIN CERTIFICATE-----");
    let page = format!("{opening}\n...\n{closing}\n{line}\n{body}\n{}\n{public}", line.replace("BEGIN", "END"));
    let of_the_public = page.rfind("MIIB").expect("its first line");
    assert_eq!(told_of(&page, of_the_public..of_the_public + 64), []);
}

/// ONE KEY IS TOLD ONCE, by its opening line, and two are told as two.
#[test]
fn each_key_is_told_once_by_its_opening_line() {
    let key = throwaway_key(KEYS[3]);
    let page = format!("One\n{key}Two\n<here>");
    let at = page.len() - 6;
    let edit = Edit { page: &page, was: at..at + 6, words: &format!("{key}{key}") };
    assert_eq!(edit.told_beside(&own()), [(Kind::PrivateKey, Some(at as u64 + 1)), (Kind::PrivateKey, Some((at + key.len()) as u64 + 1))]);
}

/// THE OTHER SECRETS OF MORE THAN ONE LINE: a key file of skep's by its seed
/// alone, and a seed of this machine's by the second of the two lines that its
/// sheet prints.
#[test]
fn a_key_file_and_a_seed_are_met_by_the_line_that_is_new() {
    let digits = String::from_utf8(made("{hx:64}")).expect("digits");
    let file = format!("{{\n  \"type\": \"skep{}\",\n  \"seed\": \"{digits}\"\n}}\n", "-key");
    let at = file.find(&digits).expect("the seed");
    assert_eq!(told_of(&file, at..at + 64), [Kind::KeyFile]);

    let dir = tempfile::tempdir().expect("a folder");
    let (store, seed) = store_with_a_key(dir.path());
    let page = format!("The seed:\n{}\n", crate::sheet::group_hex(&seed));
    let second = page.trim_end().rfind('\n').expect("two lines") + 1;
    let words = &page[second..page.len() - 1];
    let public = [&page[..second], "<here>\n"].concat();
    let edit = Edit { page: &public, was: second..second + 6, words };
    assert_eq!(edit.told_beside(&store.own_secrets()).into_iter().map(|(kind, _)| kind).collect::<Vec<_>>(), [Kind::OwnKey]);
}
