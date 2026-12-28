//! What a published import is at, in the words that a person is told it by
//! ([`Seat::doing`](super::Seat::doing)).
//!
//! Some of its steps take long and have nothing to count: to read the source, to look
//! it through, to read the whole project back. A person who sees nothing meanwhile
//! cannot tell work from a stop, and the longest of these comes when every word is
//! public already: so each step says what it is at, and what is public by then.

/// A step of a run, as a person is told it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Doing {
    /// What it is at, a sentence or two.
    pub words: &'static str,
    /// Whether it is told as it begins, and not only where it takes long: whoever
    /// would interrupt it has to know by then that this keeps nothing in.
    pub at_once: bool,
}

/// While the plan is made.
pub(super) const PLANS: Doing = Doing { words: "The plan is being made: the files are read and looked through, and the board is asked what stands there. Nothing is sent or written meanwhile.", at_once: false };

/// While it is made afresh behind a yes.
pub(super) const PLANS_AGAIN: Doing = Doing { words: "The plan is being made afresh behind your yes, to be sure that nothing of it has moved. Nothing is sent or written meanwhile.", at_once: false };

/// While the folder of the proof is tried.
pub(super) const TRIES: Doing = Doing { words: "The folder that the project will be proven in is being tried. Nothing is sent or written yet.", at_once: false };

/// While the files that go by the upload are sent.
pub(super) const SENDS: Doing = Doing { words: "The files that go by the upload are being sent. None of this run's words is public yet.", at_once: false };

/// While the words that go out first are gathered.
pub(super) const GATHERS: Doing = Doing { words: "The words are being gathered in a private draft. None of this run's is public yet.", at_once: false };

/// While all the words of a folder are gathered.
pub(super) const GATHERS_ALL: Doing = Doing { words: "Every word of the folder is being gathered in a private draft, and none of this run's is public before the last of them is there. A file that changes before its own words are gathered stops the import.", at_once: false };

/// While all of it is judged again.
pub(super) const JUDGES: Doing = Doing { words: "All that would go out is being looked through for secrets once more, and your projects are looked at again. None of this run's words is public yet.", at_once: false };

/// While the record goes out.
pub(super) const PUBLISHES: Doing = Doing { words: "The words are going out, part by part, and each part is public for good.", at_once: false };

/// While the files get their pages.
pub(super) const PAGES: Doing = Doing { words: "Every word is public by now. Each file is being given its page.", at_once: false };

/// While the project is read back.
pub(super) const READS_BACK: Doing = Doing { words: "Every word is public by now. The whole project is being read back as a stranger reads it, and held to its source: this takes a while for a large one, and nothing is written meanwhile.", at_once: true };

/// While it is written out and proven.
pub(super) const PROVES: Doing = Doing { words: "Every word is public by now. The project is being written out into a folder of its own, as a stranger would, and held to its source.", at_once: false };

/// While a giving up is composed, or its answer.
pub(super) const GIVES_UP: Doing = Doing { words: "What the import left on the board is being read.", at_once: false };
