//! The unit suite of a draft's text: the find, the trim, and the text a delivery
//! is read into, spliced and rearranged.

use std::time::Instant;

use super::*;
use crate::board::frames::MAX_DELIVERY_ITEMS;

/// The draft that these suites name.
pub(in crate::text) const DOC: &str = "1.0.1.0.64";

/// The position that their texts were read at.
pub(in crate::text) const READ_AT: u64 = 40;

/// The text the scripted drafts hold: each word an edit names stands once.
pub(in crate::text) const CODE: &str = "fn main() {\n    let total = add(left, right);\n    println!(\"{total}\");\n}\n";

/// Returns the content ordinal at which `word` begins in `text`.
pub(in crate::text) fn ordinal_of(text: &str, word: &str) -> u64 {
    text.find(word).unwrap_or_else(|| panic!("`{word}` stands in the text")) as u64 + 1
}

/// Returns the text a delivery's `items` hold.
pub(in crate::text) fn text_of(items: Value) -> Text {
    let mut text = Text::default();
    for item in items.as_array().expect("items") {
        text.push(item).expect("an item the text counts");
    }
    text
}

// ── the find ────────────────────────────────────────────────────────────

/// The old text is found once, or refused with how often it stands.
///
/// A word that stands once is found at its byte's ordinal; one that stands
/// nowhere is nowhere; one that stands twice is counted twice, and
/// overlapping places are each counted, so a text that could be taken two
/// ways is never taken the first way (the mutant that takes the first match
/// answers the first `total`'s ordinal).
#[test]
fn the_old_text_is_found_once_or_refused_with_how_often_it_stands() {
    let text = text_of(json!([{"content": CODE}]));
    assert_eq!(text.positions(), CODE.len() as u64);
    assert_eq!(text.find(b"add"), Found::Once(ordinal_of(CODE, "add")));
    assert_eq!(text.find(b"fn"), Found::Once(1), "at the draft's first byte");
    assert_eq!(text.find(b"}\n"), Found::Once(CODE.len() as u64 - 1), "at its last");
    assert_eq!(text.find(CODE.as_bytes()), Found::Once(1), "the whole text");
    assert_eq!(text.find(b"subtract"), Found::Nowhere);
    assert_eq!(text.find(b"total"), Found::Many(2));
    assert_eq!(text.find(b"t"), Found::Many(CODE.matches('t').count() as u64));
    let repeated = text_of(json!([{"content": "aaa"}]));
    assert_eq!(repeated.find(b"aa"), Found::Many(2), "overlapping places are two places");
    assert_eq!(repeated.find(b"aaaa"), Found::Nowhere, "longer than the text");
    assert_eq!(Text::default().find(b"a"), Found::Nowhere, "an empty draft holds nothing");
}

/// Every place a text stands is found, whatever its bytes repeat.
///
/// The scan is held to the plain one — a window at each offset — over every
/// needle of up to four bytes of a two-letter alphabet in a seeded text of
/// it, where a prefix of the needle ends it over and over.
#[test]
fn every_place_a_text_stands_is_found_whatever_its_bytes_repeat() {
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let hay: Vec<u8> = (0..512)
        .map(|_| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            b'a' + ((seed >> 33) % 2) as u8
        })
        .collect();
    for len in 1..=4usize {
        for bits in 0..(1u32 << len) {
            let needle: Vec<u8> = (0..len).map(|k| b'a' + ((bits >> k) & 1) as u8).collect();
            let mut found = Vec::new();
            each_occurrence(&hay, &needle, |at| found.push(at));
            let plain: Vec<usize> = hay.windows(len).enumerate().filter(|(_, window)| *window == needle.as_slice()).map(|(at, _)| at).collect();
            assert_eq!(found, plain, "{:?}", String::from_utf8_lossy(&needle));
        }
    }
    let mut found = Vec::new();
    each_occurrence(b"abc", b"", |at| found.push(at));
    assert!(found.is_empty(), "an empty needle stands nowhere");
}

// ── the trim ────────────────────────────────────────────────────────────

/// The trim leaves standing what the two texts share at either end.
///
/// A whole line quoted around one changed word is reduced to that word's
/// changed bytes, at the word's own ordinal; an edit that only adds or only
/// takes out removes or inserts nothing; and the same text twice is no edit
/// (the mutant that trims nothing removes and inserts the whole line). The
/// trim's own counts are held where it lives, in `text`'s suite.
#[test]
fn the_trim_leaves_standing_what_the_two_texts_share_at_either_end() {
    let line = "    let total = add(left, right);\n";
    let at = ordinal_of(CODE, line);
    let changed = line.replace("add", "sub");
    assert_eq!(Edit::of(at, line, &changed), Edit { ordinal: ordinal_of(CODE, "add"), removed: 3, inserted: "sub" }, "a whole line quoted, three bytes changed");
    assert_eq!(Edit::of(at, line, &line.replace("add", "addition")), Edit { ordinal: ordinal_of(CODE, "add") + 3, removed: 0, inserted: "ition" }, "only added: the bytes after the word kept");
    assert_eq!(Edit::of(at, line, &line.replace("total = ", "")), Edit { ordinal: ordinal_of(CODE, "total"), removed: 8, inserted: "" }, "only taken out");
    assert_eq!(Edit::of(at, line, line), Edit { ordinal: at + line.len() as u64, removed: 0, inserted: "" }, "the same text is no edit");
    assert_eq!(Edit::of(1, "add", "sub"), Edit { ordinal: 1, removed: 3, inserted: "sub" }, "nothing shared");
    assert_eq!(Edit::of(1, "abcabc", "abc"), Edit { ordinal: 4, removed: 3, inserted: "" }, "the start is taken first, and the end from what is left");
    assert_eq!(Edit::of(1, "axa", "aa"), Edit { ordinal: 2, removed: 1, inserted: "" });
}

/// The trim never splits a character between kept bytes and new ones.
///
/// Two characters that share their first bytes, or their last, are replaced
/// whole: the shared start is cut back to a character boundary and the
/// shared end forward to one, in each text (the mutant that trims by bytes
/// keeps half of `é` and inserts half of `è`).
#[test]
fn the_trim_never_splits_a_character() {
    for (old, new, lead, tail) in [
        ("é", "è", 0, 0),     // C3 A9 / C3 A8: the first byte shared
        ("é", "ĩ", 0, 0),     // C3 A9 / C4 A9: the last byte shared
        ("a€b", "a₭b", 1, 1), // E2 82 AC / E2 82 AD: two bytes shared
        ("😀", "😁", 0, 0),   // F0 9F 98 80 / F0 9F 98 81: three shared
        ("x😀", "y😀", 0, 4), // a whole character shared at the end
        ("né", "nè", 1, 0),
        ("éa", "ĩa", 0, 1),
        ("日本語", "日本誤", 6, 0), // E8 AA 9E / E8 AA A4: the last differs in its third byte
    ] {
        let edit = Edit::of(1, old, new);
        assert_eq!(edit.inserted, &new[lead..new.len() - tail], "{old:?} → {new:?}: whole characters inserted");
        assert!(old.is_char_boundary(lead) && old.is_char_boundary(lead + edit.removed as usize), "{old:?} → {new:?}: whole characters removed");
    }
}

// ── the text ────────────────────────────────────────────────────────────

/// An atom takes one position, and no text matches across it.
///
/// A match beside an atom stands at the byte's own ordinal — the atom
/// counted as the one position it takes, whatever its bytes — and a text
/// that reads across it is refused, naming the atom's ordinal; a text that
/// stands once in a stretch is found though it would also read across (the
/// mutant that counts an atom's bytes, or forgets its position, answers
/// another ordinal).
#[test]
fn an_atom_takes_one_position_and_no_text_matches_across_it() {
    let text = text_of(json!([{"content": "alpha "}, {"atom": "one indivisible value"}, {"content": " beta gamma"}]));
    assert_eq!(text.positions(), 18, "six bytes, one atom, eleven bytes");
    assert_eq!(text.find(b"alpha"), Found::Once(1));
    assert_eq!(text.find(b" beta"), Found::Once(8), "directly after the atom");
    assert_eq!(text.find(b"beta"), Found::Once(9));
    assert_eq!(text.find(b"gamma"), Found::Once(14));
    assert_eq!(text.find(b"alpha  beta"), Found::Across { ordinal: 7, kind: "atom".into() });
    assert_eq!(text.find(b"one indivisible value"), Found::Nowhere, "an atom's bytes are no text");
    let leading = text_of(json!([{"atom_hex": "00ff"}, {"content": "abc"}]));
    assert_eq!((leading.positions(), leading.find(b"abc")), (4, Found::Once(2)));
    let twice = text_of(json!([{"content": "xa"}, {"atom": "v"}, {"content": "b ab"}]));
    assert_eq!(twice.find(b"ab"), Found::Once(6), "once in a stretch, and the place across the atom is no place");
    let two = text_of(json!([{"content": "a"}, {"atom": "v"}, {"atom": "w"}, {"content": "b"}]));
    assert_eq!((two.positions(), two.find(b"b")), (4, Found::Once(4)), "two atoms are two positions");
    assert_eq!(two.find(b"ab"), Found::Across { ordinal: 2, kind: "atom".into() });
}

/// Every value that is no text takes the positions it says, and is a gap.
///
/// A withheld ispan and a kind this adapter does not know each take their
/// `width`, and a link position one, and an atom given by its length is the
/// atom it is, one position; a kind that carries no width it reads,
/// an item of two members and a text item whose value is no text are not
/// counted, and the edit is not made.
#[test]
fn every_value_that_is_no_text_takes_the_positions_it_says() {
    let text = text_of(
        json!([{"content": "ab"}, {"withheld": {"origin": "1.0.1.0.9", "width": "5"}}, {"content": "cd"}, {"future": {"width": 3, "more": true}}, {"ref": "1.0.1.0.64.0.2.1"}, {"content": "ef"}]),
    );
    assert_eq!(text.positions(), 15);
    assert_eq!((text.find(b"cd"), text.find(b"ef")), (Found::Once(8), Found::Once(14)));
    assert_eq!(text.find(b"bc"), Found::Across { ordinal: 3, kind: "withheld".into() });
    assert_eq!(text.find(b"de"), Found::Across { ordinal: 10, kind: "future".into() });
    let long = text_of(json!([{"content": "ab"}, {"long_value": {"bytes": 4_000_000, "width": "1"}}, {"content": "cd"}]));
    assert_eq!((long.positions(), long.find(b"cd"), long.find(b"bc")), (5, Found::Once(4), Found::Across { ordinal: 3, kind: "atom".into() }));
    for (item, kind) in [
        (json!({"future": {"origin": "1.0.1.0.9"}}), "future"),
        (json!({"future": "5"}), "future"),
        (json!({"withheld": {"origin": "1.0.1.0.9", "width": "0"}}), "withheld"),
        (json!({"content": 7}), "content"),
        (json!({"hex": "abc"}), "hex"),
        (json!({"hex": "zz"}), "hex"),
        (json!({"content": "a", "hex": "61"}), "item"),
        (json!("a"), "item"),
    ] {
        assert_eq!(Text::default().push(&item), Err(Uncounted { kind: kind.into() }), "{item}");
    }
}

/// A run a part boundary cut is one stretch, and hex is text.
///
/// A character cut between two parts turns each part's edge run to hex; the
/// two join into one stretch of the bytes the board holds, so the character
/// is found whole and a word that runs across the boundary at its own
/// ordinal. A run that is not UTF-8 at all is text by its bytes.
#[test]
fn a_run_a_part_boundary_cut_is_one_stretch_and_hex_is_text() {
    let mut text = text_of(json!([{"hex": "6162c3"}]));
    text.push(&json!({"hex": "a963"})).expect("the second part's edge run");
    text.push(&json!({"content": "d"})).expect("a later part");
    assert_eq!(text.positions(), 6);
    assert_eq!(text.find("é".as_bytes()), Found::Once(3));
    assert_eq!(text.find("abécd".as_bytes()), Found::Once(1), "one stretch across three parts");
    let raw = text_of(json!([{"hex": "ff00"}, {"atom": "v"}, {"hex": "c328"}]));
    assert_eq!((raw.find(&[0x00]), raw.find(&[0xc3, 0x28])), (Found::Once(2), Found::Once(4)));
    assert_eq!(hex::decode("00fF7a"), Some(vec![0x00, 0xff, 0x7a]));
    assert_eq!((hex::decode("0"), hex::decode("0g"), hex::decode("")), (None, None, Some(Vec::new())));
}

/// A text spliced reads as the draft will once the edit lands.
///
/// The bytes at a place give way to others: every byte and every gap past
/// it moves by the difference, the positions with them, so a text found
/// before the splice is found where it now stands and a gap is still named
/// by what it is; a stretch left with no byte is a stretch no longer, the
/// gaps either side of it side by side; and a splice no stretch holds
/// changes nothing (the mutants that move no gap, keep an emptied stretch,
/// or leave the text open past one answer another ordinal, or another
/// kind).
#[test]
fn a_text_spliced_reads_as_the_draft_will_once_the_edit_lands() {
    let mut text = text_of(json!([{"content": "alpha "}, {"atom": "v"}, {"content": "beta gamma"}, {"withheld": {"origin": "1.0.1.0.9", "width": "5"}}, {"content": "delta"}]));
    assert_eq!((text.positions(), text.find(b"beta"), text.find(b"delta")), (27, Found::Once(8), Found::Once(23)));
    text.splice(8, 4, b"be");
    assert_eq!((text.positions(), text.find(b"be"), text.find(b"gamma"), text.find(b"delta")), (25, Found::Once(8), Found::Once(11), Found::Once(21)));
    assert_eq!(text.find(b"alpha"), Found::Once(1), "what stands before the place stays");
    assert_eq!(text.find(b"gammadelta"), Found::Across { ordinal: 16, kind: "withheld".into() }, "the gap moved with the text after it, and is named still");
    assert_eq!(text.find(b"alpha be"), Found::Across { ordinal: 7, kind: "atom".into() }, "a gap before the place stays");
    text.splice(11, 5, b"gamma and more");
    assert_eq!((text.positions(), text.find(b"more"), text.find(b"delta")), (34, Found::Once(21), Found::Once(30)), "grown");
    assert_eq!(text.find(b"moredelta"), Found::Across { ordinal: 25, kind: "withheld".into() });
    text.splice(8, 17, b"");
    assert_eq!((text.positions(), text.find(b"delta"), text.stretches.len()), (17, Found::Once(13), 2), "the stretch between the two gaps is gone");
    assert_eq!(text.find(b"alpha delta"), Found::Across { ordinal: 7, kind: "atom".into() }, "the two gaps stand side by side, the atom first");
    assert_eq!(text.gaps.iter().map(|gap| (gap.ordinal, gap.kind.as_str())).collect::<Vec<_>>(), [(7, "atom"), (8, "withheld")]);
    text.splice(13, 5, b"");
    assert_eq!((text.positions(), text.find(b"delta"), text.stretches.len()), (12, Found::Nowhere, 1), "the last stretch emptied");
    text.push(&json!({"content": "tail"})).expect("text");
    assert_eq!((text.find(b"tail"), text.find(b"alpha tail")), (Found::Once(13), Found::Across { ordinal: 7, kind: "atom".into() }), "text read after it is a stretch of its own, past the gaps");
    let before = (text.bytes.clone(), text.stretches.clone(), text.gaps.clone(), text.positions());
    for (found, removed) in [(7, 1), (4, 9), (40, 1)] {
        text.splice(found, removed, b"x");
        assert_eq!((text.bytes.clone(), text.stretches.clone(), text.gaps.clone(), text.positions()), before, "{found}: no stretch holds the bytes");
    }
}

/// A text rearranged reads as the draft will once the cuts land.
///
/// Three cuts exchange the two regions between them and four the two outer
/// ones around the middle, as the wire's own examples over `abcde` have it;
/// what stands outside the cuts stays; a value that is no text goes with its
/// region, its positions with it and its kind kept; two runs of text a move
/// brings side by side are one stretch, so a word across the seam is found;
/// and any other count of cuts leaves the text as it reads (the mutants that
/// exchange the wrong pair, drop a gap's width, or leave two stretches side
/// by side answer another text, another ordinal or no match).
#[test]
fn a_text_rearranged_reads_as_the_draft_will_once_the_cuts_land() {
    let read = |text: &Text| String::from_utf8(text.bytes.clone()).expect("text");
    let abcde = text_of(json!([{"content": "abcde"}]));
    assert_eq!(read(&abcde.rearranged(&[2, 4, 6])), "adebc", "three cuts: wire.md's own example");
    assert_eq!(read(&abcde.rearranged(&[1, 2, 3, 4])), "cbade", "four cuts: wire.md's own example");
    assert_eq!(read(&abcde.rearranged(&[2, 3, 4])), "acbde", "what stands past the last cut stays");
    for cuts in [&[][..], &[2, 4][..], &[1, 2, 3, 4, 5][..]] {
        let same = abcde.rearranged(cuts);
        assert_eq!((read(&same), same.positions(), same.stretches.len()), ("abcde".to_string(), 5, 1), "{cuts:?}: no such rearrange");
    }
    let text = text_of(json!([{"content": "one\n"}, {"withheld": {"origin": "1.0.1.0.9", "width": "5"}}, {"content": "two\nthree\n"}, {"atom": "v"}, {"content": "four\n"}]));
    assert_eq!((text.positions(), text.find(b"three"), text.find(b"four")), (25, Found::Once(14), Found::Once(21)));
    // Line 2, the withheld ispan and `two`, moved to the end: [5, 14, 26).
    let moved = text.rearranged(&[5, 14, 26]);
    assert_eq!((moved.positions(), read(&moved)), (25, "one\nthree\nfour\ntwo\n".to_string()));
    assert_eq!(
        (moved.find(b"one\nthree"), moved.find(b"four"), moved.find(b"two")),
        (Found::Once(1), Found::Once(12), Found::Once(22)),
        "the text before the cuts and the text brought to it are one stretch"
    );
    assert_eq!(moved.gaps.iter().map(|gap| (gap.ordinal, gap.kind.as_str())).collect::<Vec<_>>(), [(11, "atom"), (17, "withheld")], "each gap with its region, its positions kept");
    assert_eq!(moved.find(b"four\ntwo"), Found::Across { ordinal: 17, kind: "withheld".into() }, "the withheld ispan stands before `two` still");
    assert_eq!(moved.stretches.len(), 3, "no two stretches side by side: {:?}", moved.stretches);
    // A cut inside a value that is no text tells it in two parts.
    let parted = text.rearranged(&[1, 7, 10]);
    assert_eq!((parted.positions(), parted.find(b"one"), parted.find(b"two")), (25, Found::Once(4), Found::Once(10)));
    assert_eq!(parted.gaps.iter().map(|gap| gap.ordinal).collect::<Vec<_>>(), [1, 8, 20], "three positions of the run, then two, then the atom");
}

/// A span set's content extent is read, and anything else is not one.
#[test]
fn a_span_sets_content_extent_is_read_and_anything_else_is_not_one() {
    assert_eq!(content_extent(&json!({"resp": "span_set", "set": []})), Some(0), "a registered-empty draft");
    assert_eq!(content_extent(&json!({"set": [{"start": "1.1", "width": "0.66"}]})), Some(66));
    assert_eq!(content_extent(&json!({"set": [{"start": "1.1", "width": "0.66"}, {"start": "2.1", "width": "0.3"}]})), Some(66), "content before links");
    assert_eq!(content_extent(&json!({"set": [{"start": "2.1", "width": "0.3"}]})), Some(0), "links alone");
    for unread in [json!({"resp": "rejected"}), json!({"set": [{"start": "1.1"}]}), json!({"set": [{"start": "1.1", "width": "0.x"}]}), json!({"set": "1.1"})] {
        assert_eq!(content_extent(&unread), None, "{unread}");
    }
}

/// Times the find and the trim over texts of three sizes.
///
/// A text of about 2 KB, 40 KB and 200 KB of numbered lines is read from
/// one delivery item a part, a word on its middle line found and the edit
/// trimmed, `SKEP_MEASURE_RUNS` times (15 unless set): the medians are
/// printed, the reading of the items apart from the find and the trim.
#[test]
#[ignore = "measurement - run by hand"]
fn measure_the_find_and_the_trim() {
    let runs: usize = std::env::var("SKEP_MEASURE_RUNS").ok().and_then(|n| n.parse().ok()).unwrap_or(15);
    for bytes in [2 * 1024, 40 * 1024, 200 * 1024] {
        let mut text = String::new();
        let mut line = 0;
        while text.len() < bytes {
            text.push_str(&format!("    let value_{line:06} = compute({line:06});\n"));
            line += 1;
        }
        let parts: Vec<Value> = text.as_bytes().chunks(MAX_DELIVERY_ITEMS as usize).map(|part| json!({"content": String::from_utf8_lossy(part)})).collect();
        let (old, new) = (format!("compute({:06})", line / 2), format!("combine({:06})", line / 2));
        let (mut reading, mut finding) = (Vec::new(), Vec::new());
        for _ in 0..runs {
            let began = Instant::now();
            let mut read = Text::default();
            for part in &parts {
                read.push(part).expect("text");
            }
            reading.push(began.elapsed());
            let began = Instant::now();
            let Found::Once(ordinal) = read.find(old.as_bytes()) else { panic!("the word stands once") };
            let edit = Edit::of(ordinal, &old, &new);
            finding.push(began.elapsed());
            assert_eq!((edit.removed, edit.inserted), (3, "bin"));
        }
        reading.sort_unstable();
        finding.sort_unstable();
        eprintln!(
            "{} bytes in {} parts: the items read into the text in {:.3} ms, the find and the trim in {:.3} ms (medians of {runs})",
            text.len(),
            parts.len(),
            reading[runs / 2].as_secs_f64() * 1e3,
            finding[runs / 2].as_secs_f64() * 1e3
        );
    }
}
