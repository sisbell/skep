use super::says::{Counted, Edited, File, Form, Gone, Moved, New, Sha256};
use super::*;

/// A seal of the first form, which knows edited files alone.
fn a_seal() -> Says {
    let place = |at, width| Place { at, width };
    Says {
        form: Form::First,
        maker: "1.0.1".to_string(),
        state: "1.0.1.0.64.0.2.9".to_string(),
        read_at: 412,
        title: place(2, 13),
        summary: place(17, 19),
        files: vec![File::Edited(Edited {
            path: "src/b.txt".to_string(),
            file: "1.0.1.0.66".to_string(),
            version: "1.0.1.0.66.1".to_string(),
            executable: true,
            sha256: None,
            lines: Counted { come: 2, go: 1, moved: 1, is_exact: true, moves: vec![Moved { from: 1, to: 3, count: 1 }] },
            parts: vec![Part::Kept(place(1, 6)), Part::New(place(38, 4)), Part::Public { address: "1.0.1.0.70.0.1.9".to_string(), width: 5 }],
        })],
        exclude: Vec::new(),
        per_byte: Vec::new(),
        by: "skep-client 0.1.0 (of no commit)".to_string(),
    }
}

/// One of the second: a file that goes, the one that comes at its path, an edited one and one
/// more that comes, of which a part was typed in skep.
fn a_seal_with_files() -> Says {
    let place = |at, width| Place { at, width };
    let edited = Edited { executable: false, sha256: Some(Sha256 { before: sha256(b"b\n"), after: sha256(b"bb\n") }), parts: vec![Part::Kept(place(1, 1)), Part::New(place(65, 2))], lines: Counted { come: 1, go: 1, moved: 0, is_exact: true, moves: Vec::new() }, ..a_seal().files[0].edited().unwrap().clone() };
    Says {
        form: Form::Second,
        files: vec![
            File::Gone(Gone { path: "logo.png".to_string(), file: "1.0.1.0.67".to_string(), version: "1.0.1.0.67.3".to_string(), sha256: sha256(b"\x89PNG") }),
            File::New(New { path: "logo.png".to_string(), executable: false, sha256: sha256(b"no picture\n"), parts: vec![Part::Imported(place(38, 11))] }),
            File::Edited(edited),
            File::New(New { path: "src/new.txt".to_string(), executable: false, sha256: sha256(b"brought, typed\n"), parts: vec![Part::Imported(place(49, 7)), Part::New(place(57, 7)), Part::Imported(place(56, 1))] }),
        ],
        ..a_seal()
    }
}

/// Each form is the README's, word for word, and reads back as it was.
#[test]
fn a_statement_is_spelled_as_the_readme_shows_and_reads_back_the_same() {
    let readme = include_str!("../../../README.md");
    for seal in [a_seal(), a_seal_with_files()] {
        assert!(readme.contains(&format!("```json\n{}\n```\n", seal.value())), "{}", seal.value());
        assert_eq!(Says::of(seal.value().as_bytes()), Ok(seal));
    }
    let emptied = Says { files: vec![File::Edited(Edited { parts: Vec::new(), ..a_seal().files[0].edited().unwrap().clone() })], ..a_seal() };
    assert_eq!(Says::of(emptied.value().as_bytes()), Ok(emptied));
    let told = Says { exclude: vec!["*.log".to_string()], per_byte: vec!["a".to_string(), "b".to_string()], ..a_seal_with_files() };
    assert_eq!(Says::of(told.value().as_bytes()), Ok(told));
    let seal = a_seal_with_files();
    assert_eq!((seal.paths().new, seal.paths().gone), (vec!["logo.png", "src/new.txt"], vec!["logo.png"]));
    assert_eq!(seal.paths().said(), "it brings in logo.png, src/new.txt, and it takes out logo.png");
    assert!(a_seal().paths().is_empty() && a_seal().form.silence().is_some() && seal.form.silence().is_none());
}

/// Whatever is not known in a seal is named, with the build that wrote it, and what is no
/// seal is told from one that is not known.
#[test]
fn what_is_not_known_in_a_seal_is_named_with_the_build_that_wrote_it() {
    let (first, second) = (a_seal().value(), a_seal_with_files().value());
    let of = |own: &str, from: &str, to: &str| {
        assert!(own.contains(from), "{from}");
        Says::of(own.replacen(from, to, 1).as_bytes()).unwrap_err()
    };
    for (from, to, words) in [
        (r#""schema":1"#, r#""schema":3"#, "its schema is `3`"),
        (r#""schema":1"#, r#""schema":2"#, "lacks the member `exclude`"),
        (r#""ran":"nothing""#, r#""ran":"nothing","flags":[]"#, "has a member `flags`"),
        (r#""ran":"nothing""#, r#""ran":"the gate""#, "was run over the change"),
        (r#""executable":true"#, r#""executable":true,"mode":7"#, "a file has a member `mode`"),
        (r#""path":"src/b.txt""#, r#""is":"edited","path":"src/b.txt""#, "a file has a member `is`"),
        (r#"["kept",1,6]"#, r#"["woven",1,6]"#, "a part of the kind `woven`"),
        (r#"["new",38,4]"#, r#"["imported",38,4]"#, "a part of the kind `imported`"),
        (r#"["kept",1,6]"#, r#"["kept",0,6]"#, "a part of a file"),
        (r#""version":"1.0.1.0.66.1""#, r#""version":"1.0.1.0.67.1""#, "named by no address"),
        (r#""title":[2,13],"#, "", "lacks the member `title`"),
        (r#""type":"seal","#, r#""type":"seal","type":"seal","#, "spelled in another way"),
    ] {
        let fault = of(&first, from, to);
        assert!(matches!(&fault, Fault::Unknown { by: Some(by), .. } if by.starts_with("skep-client")) && fault.to_string().contains(words) && fault.to_string().contains("It was written by skep-client"), "{words}: {fault}");
    }
    for (from, to, words) in [
        (r#""schema":2"#, r#""schema":1"#, "has a member `exclude`"),
        (r#""is":"gone""#, r#""is":"renamed""#, "a file that is `renamed`"),
        (r#""is":"gone","#, "", "does not say what becomes of it"),
        (r#""is":"gone""#, r#""is":"new""#, "a new file has a member `file`"),
        (r#""exclude":[]"#, r#""exclude":[7]"#, "of another kind"),
        (r#""exclude":[],"#, "", "lacks the member `exclude`"),
        (r#""sha256_before":""#, r#""sha256_before":"A"#, "a SHA-256 that does not read"),
        (r#""path":"src/new.txt""#, r#""path":"../new.txt""#, "a path that no project can have"),
        (r#"["imported",49,7]"#, r#"["kept",49,7]"#, "keeps words of a version"),
        (r#""path":"src/new.txt""#, r#""path":"logo.png""#, "a file that it names twice"),
        (r#""path":"src/new.txt""#, r#""path":"src/b.txt""#, "a file that it names twice"),
        (r#""file":"1.0.1.0.67","version":"1.0.1.0.67.3""#, r#""file":"1.0.1.0.66","version":"1.0.1.0.66.1""#, "a file that it names twice"),
    ] {
        let fault = of(&second, from, to);
        assert!(fault.to_string().contains(words), "{words}: {fault}");
    }
    let two = Says { files: [a_seal().files, a_seal().files].concat(), ..a_seal() };
    assert!(matches!(Says::of(two.value().as_bytes()), Err(Fault::Unknown { met, .. }) if met == "a file that it names twice"));
    assert_eq!(of(&first, r#""type":"seal""#, r#""type":"note""#), Fault::NoSeal);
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
    assert_eq!(put_together(&[Part::Imported(place(4, 3))], b"", b"titlewords", &[]).as_deref(), Some(&b"tle"[..]));
    for past in [Part::Kept(place(6, 2)), Part::New(place(11, 2)), Part::Imported(place(11, 2)), Part::New(place(1, 1)), Part::Public { address: "1.0.1.0.70.0.1.9".to_string(), width: 4 }] {
        assert_eq!(put_together(std::slice::from_ref(&past), b"abcdef", b"titlewords", &public), None, "{past:?}");
    }
}
