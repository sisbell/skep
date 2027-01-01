//! `skep retire` (`client.md` §2.2): a device key retired from a full session.
//!
//! The session is one this command opens, and the retirement follows the
//! preview and a typed answer — a person door, and no flag stands for the
//! answer (AUTH-5.46). The walk says the next act where the retirement
//! ended its own session (AUTH-5.28), and behind that each share that still
//! stands (CLIENT-3113); the command prints what was retired.

use skep_client::ceremony::retire::{self as retire_walk, RetireOptions};
use skep_client::dial::plaintext_non_loopback_warning;

use super::{board_of, data, on_the_board, principal_or_bound, require_no_key_file, require_terminal, store_of, talk, Door, Stop};
use crate::args::{CommandLine, Usage};
use crate::terminal::Terminal;

pub fn retire(c: &CommandLine) -> Result<(), Stop> {
    let board = board_of(c)?;
    let store = store_of(c)?;
    let given = c.principal()?;
    let Some(fingerprint_prefix) = c.value("--fingerprint").map(str::to_owned) else { return Err(Usage("--fingerprint <fp-prefix> is required".into()).into()) };
    require_no_key_file(c)?;
    require_terminal(Door { form: "retire", moments: "the preview's typed confirmation" })?;
    let principal = principal_or_bound(given, &store, &board)?;
    if let Some(w) = plaintext_non_loopback_warning(board.dialed()) {
        talk(w);
    }
    talk(on_the_board(&board));
    let retired = retire_walk::retire(&board, &store, &mut Terminal, &RetireOptions { principal, fingerprint_prefix })?;
    for warning in &retired.warnings {
        talk(warning);
    }
    data(format!("retired {} at {}", retired.fingerprint, retired.account))?;
    retired.stopped.map_or(Ok(()), |halt| Err(Stop::Halt(halt)))
}
