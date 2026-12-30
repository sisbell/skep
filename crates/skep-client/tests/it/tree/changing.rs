//! A change planned over the tree of [`Project`] by `skep_client::change`: which
//! branch a project follows is read off the record of its current state.

use skep_client::change::{plan, NoPlan};
use skep_client::tree::read::Reader;

use super::*;

/// A project that follows a branch takes no change; one that followed one once, by an
/// earlier state's record, and does so no more takes one (CODE-ORGANIZATION-1111); and
/// one whose record does not read is not known to follow none.
#[test]
fn a_change_goes_by_the_branch_of_the_current_states_record() {
    let project = Project::new();
    let (rig, tree) = (&project.rig, project.tree.as_str());
    let mut last = project.snapshots[2].clone();
    let holds: Vec<String> = rig.link(&last).to.iter().map(|span| span.start.clone()).collect();
    let mut state = |statement: Value| {
        let said = Said { record: rig.record(&statement, "x"), text: "x".to_string() };
        last = rig.names(tree, &[said.whole()], &holds.iter().map(String::as_str).collect::<Vec<_>>(), T_SNAPSHOT, Some(&last));
        last.clone()
    };
    let planned = || {
        let mut reader = Reader::new(rig.board, Some(&rig.token));
        let found = reader.current(tree).expect("the current state");
        plan(rig.board, &rig.token, &mut reader, ACCOUNT, &found, "a title").map(|plan| plan.state)
    };
    let of = |reference: Value| json!({statement::TYPE: statement::TYPE_SNAPSHOT, statement::ACT: statement::ACT_COMMIT, statement::COMMIT: COMMITS[0], statement::REF: reference});
    assert_eq!(planned(), Ok(project.snapshots[2].clone()));
    state(of(json!("refs/heads/main")));
    assert_eq!(planned(), Err(NoPlan::Follows { branch: b"refs/heads/main".to_vec() }));
    let ended = state(of(Value::Null));
    assert_eq!(planned(), Ok(ended));
    state(json!({statement::TYPE: "a kind of a later build"}));
    assert!(matches!(planned(), Err(NoPlan::Refused(_))), "{:?}", planned());
}
