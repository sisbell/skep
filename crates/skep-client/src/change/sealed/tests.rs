use super::says::{Counted, File, Moved};
use super::*;

fn a_seal() -> Says {
    let place = |at, width| Place { at, width };
    Says {
        maker: "1.0.1".to_string(),
        state: "1.0.1.0.64.0.2.9".to_string(),
        read_at: 412,
        title: place(2, 13),
        summary: place(17, 19),
        files: vec![File {
            path: "src/b.txt".to_string(),
            file: "1.0.1.0.66".to_string(),
            version: "1.0.1.0.66.1".to_string(),
            executable: true,
            lines: Counted { come: 2, go: 1, moved: 1, is_exact: true, moves: vec![Moved { from: 1, to: 3, count: 1 }] },
            parts: vec![Part::Kept(place(1, 6)), Part::New(place(38, 4)), Part::Public { address: "1.0.1.0.70.0.1.9".to_string(), width: 5 }],
        }],
        by: "skep-client 0.1.0 (of no commit)".to_string(),
    }
}

/// The form is the README's, word for word, and reads back as it was.
#[test]
fn a_statement_is_spelled_as_the_readme_shows_and_reads_back_the_same() {
    let readme = include_str!("../../../README.md");
    assert!(readme.contains(&format!("```json\n{}\n```\n", a_seal().value())), "{}", a_seal().value());
    assert_eq!(Says::of(a_seal().value().as_bytes()), Ok(a_seal()));
    let emptied = Says { files: vec![File { parts: Vec::new(), ..a_seal().files.remove(0) }], ..a_seal() };
    assert_eq!(Says::of(emptied.value().as_bytes()), Ok(emptied));
}

/// Whatever is not known in a seal is named, with the build that wrote it, and what is no
/// seal is told from one that is not known.
#[test]
fn what_is_not_known_in_a_seal_is_named_with_the_build_that_wrote_it() {
    let own = a_seal().value();
    let of = |from: &str, to: &str| {
        assert!(own.contains(from), "{from}");
        Says::of(own.replacen(from, to, 1).as_bytes()).unwrap_err()
    };
    for (from, to, words) in [
        (r#""schema":1"#, r#""schema":2"#, "its schema is `2`"),
        (r#""ran":"nothing""#, r#""ran":"nothing","flags":[]"#, "has a member `flags`"),
        (r#""ran":"nothing""#, r#""ran":"the gate""#, "was run over the change"),
        (r#""executable":true"#, r#""executable":true,"mode":7"#, "a file has a member `mode`"),
        (r#"["kept",1,6]"#, r#"["woven",1,6]"#, "a part of the kind `woven`"),
        (r#"["kept",1,6]"#, r#"["kept",0,6]"#, "a part of a file"),
        (r#""version":"1.0.1.0.66.1""#, r#""version":"1.0.1.0.67.1""#, "named by no address"),
        (r#""title":[2,13],"#, "", "lacks the member `title`"),
        (r#""type":"seal","#, r#""type":"seal","type":"seal","#, "spelled in another way"),
    ] {
        let fault = of(from, to);
        assert!(matches!(&fault, Fault::Unknown { by: Some(by), .. } if by.starts_with("skep-client")) && fault.to_string().contains(words) && fault.to_string().contains("It was written by skep-client"), "{words}: {fault}");
    }
    let two = Says { files: [a_seal().files, a_seal().files].concat(), ..a_seal() };
    assert!(matches!(Says::of(two.value().as_bytes()), Err(Fault::Unknown { met, .. }) if met == "a file that it names twice"));
    assert_eq!(of(r#""type":"seal""#, r#""type":"note""#), Fault::NoSeal);
    assert_eq!(Says::of(b"a page of words"), Err(Fault::NoSeal));
}

/// A file is put together of the version beneath, the seal's own page and what others
/// published, and a part that reaches past any of them gives none.
#[test]
fn a_file_is_put_together_of_its_parts() {
    let place = |at, width| Place { at, width };
    let public = [b"other".to_vec()];
    let parts = [Part::Kept(place(3, 2)), Part::New(place(4, 3)), Part::Public { address: "1.0.1.0.70.0.1.9".to_string(), width: 5 }];
    assert_eq!(put_together(&parts, b"abcdef", b"titlewords", &public).as_deref(), Some(&b"cdtleother"[..]));
    assert_eq!(put_together(&[], b"abcdef", b"", &[]).as_deref(), Some(&b""[..]));
    for past in [Part::Kept(place(6, 2)), Part::New(place(11, 2)), Part::New(place(1, 1)), Part::Public { address: "1.0.1.0.70.0.1.9".to_string(), width: 4 }] {
        assert_eq!(put_together(std::slice::from_ref(&past), b"abcdef", b"titlewords", &public), None, "{past:?}");
    }
}
