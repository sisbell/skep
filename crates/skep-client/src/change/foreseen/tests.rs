use super::*;
use crate::leak_gate::look;
use crate::leak_gate::tests::throwaway_key;

#[test]
fn a_summary_has_lines_and_no_other_control() {
    assert_eq!(summary("  Mend the door\n\n\tIt stuck.\n"), Ok("Mend the door\n\n\tIt stuck."));
    for text in ["", " \n\t"] {
        assert_eq!(summary(text), Err(SummaryFault::Empty));
    }
    for text in ["a\u{1b}[2J", "a\rb", "a\u{2028}b"] {
        assert_eq!(summary(text), Err(SummaryFault::Control));
    }
    assert_eq!(summary(&"x".repeat(MAX_SUMMARY_BYTES)).map(str::len), Ok(MAX_SUMMARY_BYTES));
    assert_eq!(summary(&"x".repeat(MAX_SUMMARY_BYTES + 1)), Err(SummaryFault::TooLong));
}

fn read_of(path: &str, words: &str, new: Range<usize>) -> Read {
    let lines = Lines { come: 0, go: 0, moved: 0, is_exact: true };
    let stretch = |at: Range<usize>, stands: Stands| Stretch { at, stands };
    let public = |first: usize| Stands::Kept(first as u64 + 1);
    let stretches = [stretch(0..new.start, public(0)), stretch(new.clone(), Stands::New("1.0.1.0.69.0.1".to_string(), 1)), stretch(new.end..words.len(), public(new.end))].into_iter().filter(|stretch| !stretch.at.is_empty()).collect();
    let touched = Touched { path: path.to_string(), is: Is::Edited, document: Some("1.0.1.0.66".to_string()), version: Some("1.0.1.0.66.1".to_string()), draft: Some("1.0.1.0.72".to_string()), lines: Some(lines), hash: Hash::of(words.as_bytes()), bytes: words.len() as u64, executable: false };
    Read { touched, before: words.as_bytes().to_vec(), words: words.as_bytes().to_vec(), stretches, moves: Vec::new() }
}

/// A secret is met wherever a new word is a part of it, and told by the file and the line.
/// One that is public already stops nothing; and what two things would make only side by
/// side is none.
#[test]
fn a_secret_is_told_by_the_file_and_the_line_that_it_stands_on() {
    let key = throwaway_key("ecparam -name prime256v1 -genkey -noout");
    let (own, half) = (OwnSecrets::none(), key.len() / 2);
    let look = |title: &str, summary: &str, all: &[Read]| -> Vec<String> {
        let unspelled = unspelled(own.beside(None), all);
        let sections = Sections::of(title.as_bytes(), summary, all, &unspelled);
        let place = |at: Range<u64>| sections.place(all, at.start);
        look(Matter::of_a_record(&place, sections.things(), &own)).map_or_else(|stopped| stopped.matches.iter().map(|one| one.place.to_string()).collect(), |_| Vec::new())
    };
    let words = format!("one\ntwo\n{key}three\n");
    let at = words.find(&key).unwrap();
    assert_eq!(look("a", "b", &[read_of("x.txt", "one\n", 0..3), read_of("src/a.pem", &words, at..at + key.len())]), ["src/a.pem, line 3"]);
    assert_eq!(look("a", "b", &[read_of("src/a.pem", &words, at + half..at + key.len())]), ["src/a.pem, line 3"], "a new half of it");
    assert_eq!(look("a", "b", &[read_of("src/a.pem", &words, 0..3)]), [""; 0], "it is public already");
    assert_eq!(look("a", &format!("b\n\n{key}"), &[]), ["the summary, line 3"]);
    // Of a file that goes nothing goes out, whatever it held.
    let is = |is: Is, file: Read| Read { touched: Touched { is, ..file.touched.clone() }, ..file };
    assert_eq!(look("a", "b", &[is(Is::Gone, read_of("src/a.pem", &words, at..at + key.len()))]), [""; 0]);
    assert_eq!(look("a", "b", &[is(Is::New, read_of("src/a.pem", &words, 0..words.len()))]), ["src/a.pem, line 3"]);
    assert_eq!(look(&key, "b", &[]), ["the title"]);
    let (one, other) = key.split_at(half);
    assert_eq!(look(&one[..20], other.lines().last().unwrap(), &[]), [""; 0]);
}
