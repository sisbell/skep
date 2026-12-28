//! A whole draft looked at again, and what the look keeps apart.

use super::*;
use crate::publication::{look_again, Asked, DraftStretch};

/// The look a confirm of the whole of `inputs`' draft makes once it arranges `now`,
/// over the panel composed under `answers`.
fn looked(world: World, inputs: &Inputs, answers: BTreeMap<PartKey, OriginAnswer>, now: Vec<Ispan>) -> crate::publication::Look {
    let (dialer, _, _, _, p) = publisher_over(world);
    let e = Confirmed { answers, ..Confirmed::default() }.compose(inputs, &enumerate(&p, inputs).unwrap());
    let first = panel(&p, inputs, &e).unwrap();
    dialer.world().docs.get_mut(&inputs.draft.to_string()).unwrap().ispans = now;
    look_again(&p, inputs, Asked::Whole { again: false }, &e, &first, None).unwrap()
}

/// An answer stays with the words it was given for: under another number where words
/// were put ahead of them, at the one place of the two where they stood where they were
/// copied, and at none where words of the same document were put to them, which nobody
/// has answered for.
#[test]
fn an_answer_goes_with_its_words_where_the_draft_is_taken_again() {
    let (e, d) = (ispan(E, 1, 19), ispan(D, 1, 10));
    for (what, now, kept) in [
        ("words ahead", vec![ispan(D, 11, 2), e.clone(), d.clone(), ispan(O, 1, 5)], vec![part(3, 0)]),
        ("the passage twice", vec![e.clone(), d.clone(), ispan(O, 1, 5), ispan(O, 1, 5)], vec![part(2, 0)]),
        ("more of its document", vec![e.clone(), d.clone(), ispan(O, 1, 6)], vec![]),
    ] {
        let (mut world, _) = World::base();
        world.text(D, 11, "XY");
        world.text(O, 6, "z");
        let look = looked(world, &inputs(), BTreeMap::from([(part(2, 0), OriginAnswer::KeepPrivate)]), now.clone());
        assert_eq!(look.inputs.selection, now, "{what}: taken again as it stands");
        assert_eq!(look.enumeration.answers.keys().copied().collect::<Vec<_>>(), kept, "{what}");
        assert_eq!(look.restatement.expect("told").windows.len(), look.enumeration.windows.len(), "{what}: the windows, by the numbers they have now");
    }
}

/// A merge's record that a journal gained is none of its words: no publication carries
/// one, so it stops none, and beside a word that was put in with it the word alone is
/// told.
#[test]
fn a_merges_record_is_no_added_word() {
    let journal = |width: u64| journal_inputs(vec![ispan(J, 1, width)]);
    let world = |width: u64| {
        let mut world = journal_world();
        world.docs.get_mut(J).unwrap().ispans = vec![ispan(J, 1, width)];
        world
    };
    let look = looked(world(5), &journal(5), BTreeMap::new(), vec![ispan(J, 1, 6)]);
    assert_eq!((look.restatement, look.added), (None, vec![]), "the record alone");
    let look = looked(world(5), &journal(5), BTreeMap::new(), vec![ispan(J, 1, 7)]);
    assert_eq!(look.restatement.expect("told").added, vec![DraftStretch { ordinal: 7, width: 1, origin: a(J) }]);
}
