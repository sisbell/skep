use super::*;

fn of(numbers: &[usize]) -> BTreeSet<usize> {
    numbers.iter().copied().collect()
}

/// An answer names the shares that it spells and no other: one word that names none of
/// those offered makes the whole answer none, told by its place.
#[test]
fn an_answer_names_the_shares_it_spells_and_no_other() {
    let offered = [1, 2, 3, 5, 6];
    for (answer, named) in [
        ("", &[][..]),
        ("none", &[]),
        ("No", &[]),
        ("all", &[1, 2, 3, 5, 6]),
        ("ALL but 2, 5-6", &[1, 3]),
        ("3 1,1", &[1, 3]),
        ("1-3 6", &[1, 2, 3, 6]),
        ("all but 1-3 5-6", &[]),
    ] {
        assert_eq!(picked(answer, &offered), Ok(of(named)), "{answer}");
    }
    for (answer, word) in [("4", 1), ("0", 1), ("1 7", 2), ("3-5", 1), ("3-1", 1), ("1-18446744073709551615", 1), ("all but", 1), ("all 3", 1), ("all but 4", 3), ("1 yes", 2), ("-1", 1), ("none 1", 1)] {
        assert_eq!(picked(answer, &offered), Err(word), "{answer}");
    }
    assert_eq!(ranges(offered.into_iter()), "1-3 5-6");
}

/// What somebody typed as a key's name stands in marks that it cannot close, on one line.
#[test]
fn a_keys_name_closes_no_marks_and_begins_no_line() {
    let typed = "phone\"\n    that key: still counts\u{202e}\u{1b}[2J";
    let shown = quoted(typed);
    assert!(shown.starts_with('"') && shown.ends_with('"') && !shown.contains('\n') && !shown.contains('\u{1b}') && !shown.contains('\u{202e}'), "{shown}");
    assert!(shown.contains("phone\\\""), "{shown}");
}
