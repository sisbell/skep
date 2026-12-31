//! The one error family (`client.md` §1.1's `halt` row).
//!
//! `Halt` — a state a person must act on; `Refused` — the board's own
//! verdict, its token kept verbatim; `Blocked` — the handshake's `403
//! prefix_blocked`; `Dial` — transport. AUTH-5.66's one disposition rule
//! gives it its shape: every answer a client meets is an act it performs or
//! a halt it surfaces, never a retry, and the residue — every refusal no
//! state arms — is halt and surface. §2.3's exit codes are the binary's
//! mapping over this family ([`Halt::exit_code`]); the usage code, 2, is
//! the flag's shape alone and never a member here.
//!
//! A face about a file on this machine — the key store, a key file, an
//! anchor file, the search index — names it in [`Face::path`], beside its
//! words and never inside them ([`Halt::face_at`]): the terminal's block,
//! the face's `Display`, prints the path on a line of its own (§2.4;
//! AUTH-5.67's key-file cell), and a bridge renders the three words alone,
//! the path being native (§4b.3).

use std::fmt;
use std::path::PathBuf;

use serde_json::Value;

use crate::dial::DialError;

/// The family.
///
/// The variant named for the family is the halt-and-surface member: a state
/// a person must act on, faced as one block — the state, its cause as the
/// reads already made diagnose it, and the one act that clears it
/// (`client.md` §2.4) — and never a retry loop (AUTH-5.66).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Halt {
    /// Halt and surface — exit 3.
    Halt(Face),
    /// The board refused — exit 1, the token verbatim.
    ///
    /// The refusal is a `rejected` document, or a transport refusal: any
    /// status or `error` the exchange answers no other way, a
    /// `400 malformed_session_request` and a `413` among them.
    Refused(Refused),
    /// The handshake's `403 prefix_blocked` — exit 3.
    ///
    /// Halt and surface naming the block and the record address it carries
    /// (AUTH-5.25's blocked arm; AUTH-6.5), never a retry and never "busy".
    Blocked(Blocked),
    /// Transport — exit 4: the daemon unreachable, a timeout, a truncated body.
    ///
    /// It carries too an answer the wire does not give — a body that is not
    /// JSON, or one of a shape no read of this crate decodes.
    Dial(DialError),
}

/// A halt's one block (`client.md` §2.4).
///
/// The block is the state, its cause and the one act that clears it —
/// never a retry (AUTH-5.66), and where no act exists the face says so
/// plainly (P10). Its `Display` is the terminal's block: the state, the
/// path on a line of its own where the face names one, the cause, the act.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Face {
    /// What stands.
    pub state: String,
    /// Why, as diagnosed from the reads already made.
    pub cause: String,
    /// The one act that clears it — or that none exists.
    pub act: String,
    /// The file or directory the halt is about, where it names one.
    ///
    /// It is a path on this machine, so the three words never name it: a
    /// terminal prints it beside them (AUTH-5.67: the halt names the key
    /// file, its path and its state), and a bridge carries the words alone,
    /// its native window saying the path (§4b.3).
    pub path: Option<PathBuf>,
}

/// The board's own verdict, the token kept verbatim.
///
/// It is a `rejected` document's `code` and `detail` in the `code:detail`
/// convention of the daemon's own suite (`auth_wire`), or a transport-level
/// refusal's `error` with its `detail` — a `400 malformed_session_request`,
/// a `413 payload_too_large`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// The HTTP status the verdict rode: 200 for a `rejected` document.
    pub status: u16,
    /// The `code` (a `rejected` document) or the `error` (a non-200).
    ///
    /// A non-200 that names no `error` carries `http_error`, this client's
    /// own token for it.
    pub code: String,
    /// The `detail`, where one rode.
    pub detail: Option<String>,
    /// The op the rejection answers, where a `rejected` document names one.
    pub op: Option<String>,
    /// The answer whole, for a face that renders more than the token.
    pub body: Value,
}

/// The code by which a board says that it has halted its writes.
///
/// It is no refusal: the write at which the board halted can stand once it is started
/// again (SOURCE-CLIENT-1270).
pub const HALTED: &str = "poisoned";

/// The code of a refusal that names none.
pub(crate) const UNNAMED: &str = "http_error";

impl Refused {
    /// Returns whether the board was busy and took nothing of the request: a
    /// retry-class refusal, a `503` other than `index_failed`, which the same
    /// request may pass in a while (wire.md §HTTP status codes).
    pub fn is_busy(&self) -> bool {
        self.status == 503 && self.code != "index_failed"
    }

    /// Returns whether the board itself gave the verdict: one that names no
    /// `error` is another's between the two, a gateway's, and says nothing of
    /// what the board did.
    pub fn is_the_boards(&self) -> bool {
        self.code != UNNAMED
    }

    /// Returns whether it says that the board has halted ([`HALTED`]).
    pub fn is_halted(&self) -> bool {
        self.status == 200 && self.code == HALTED
    }

    /// Returns the token in the `code:detail` convention.
    ///
    /// The token is `code` alone where no detail rode.
    pub fn token(&self) -> String {
        match &self.detail {
            Some(d) => format!("{}:{d}", self.code),
            None => self.code.clone(),
        }
    }
}

/// The handshake's `403 prefix_blocked` (AUTH-6.5; RES-65).
///
/// The account sits at or under a prefix the board's operator has listed,
/// the nonce is spent and no re-challenge is owed. It carries the one datum
/// the answer carries — the takedown record's version address — and the
/// ground read as a guest where it could be read, with its provenance
/// ("this board named this address; read at ⟨board⟩"), else that it could
/// not (RES-73). The face names the lift as the act of the board's operator,
/// who alone makes it (AUTH-4.57 (g), CLIENT-1206).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocked {
    /// The takedown record's version address, as the refusal carried it.
    pub record: String,
    /// The board that named the address — the one dialed.
    pub named_by: String,
    /// The record's text as read at that board, where it could be read.
    ///
    /// It is `None` too where the walk reads no ground: the claim's bare
    /// binds and the hosted arm's take the block unread.
    pub ground: Option<String>,
}

/// Returns the longest prefix of `text` at most `max` bytes long.
///
/// The prefix ends on a character boundary — a board's text named in a face
/// without its whole length: a face is read by a person, and an answer may
/// run to megabytes.
pub(crate) fn clipped(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

impl Halt {
    /// Returns a halt-and-surface face from its three parts.
    ///
    /// The face names no path; one about a file is [`Halt::face_at`]'s.
    pub fn face(state: impl Into<String>, cause: impl Into<String>, act: impl Into<String>) -> Halt {
        Halt::Halt(Face { state: state.into(), cause: cause.into(), act: act.into(), path: None })
    }

    /// Returns a halt-and-surface face about the file or directory `path`.
    ///
    /// The three parts say what failed and what clears it without naming
    /// where: `path` rides beside them (§4b.3; AUTH-5.67).
    pub fn face_at(
        path: impl Into<PathBuf>,
        state: impl Into<String>,
        cause: impl Into<String>,
        act: impl Into<String>,
    ) -> Halt {
        Halt::Halt(Face { state: state.into(), cause: cause.into(), act: act.into(), path: Some(path.into()) })
    }

    /// Returns in one line what a request came to that the board did not carry
    /// out.
    ///
    /// What came in the place of the board's answer is no word of the board's,
    /// and a failure of the board's own refuses nothing.
    pub fn in_a_line(&self) -> String {
        match self {
            Halt::Refused(refused) if !refused.is_the_boards() => format!("in the place of the board's answer came a {} that is not its own", refused.status),
            Halt::Refused(refused) if refused.status >= 500 && !refused.is_busy() => format!("the board failed on a request: it answered {} `{}`", refused.status, refused.token()),
            halt => halt.to_string().lines().next().unwrap_or_default().to_string(),
        }
    }

    /// Returns §2.3's exit code for this member of the family.
    ///
    /// The code is 3 for a halt and for the block, 1 for the board's
    /// refusal, 4 for transport. A board that has halted, or is busy, has refused
    /// nothing, which is 3; and neither has one that failed on the request, or whose
    /// answer is another's between the two, which is no answer, 4 (CLIENT-2230,
    /// CLIENT-2233). It is the code of this one stop: what a run had sent before it
    /// is [`Sent::status`](crate::sent::Sent::status)'s to say.
    pub fn exit_code(&self) -> i32 {
        match self {
            Halt::Halt(_) | Halt::Blocked(_) => 3,
            Halt::Refused(refused) if refused.is_halted() => 3,
            Halt::Refused(refused) if !refused.is_the_boards() => 4,
            Halt::Refused(refused) if refused.is_busy() => 3,
            Halt::Refused(refused) if refused.status >= 500 => 4,
            Halt::Refused(_) => 1,
            Halt::Dial(_) => 4,
        }
    }
}

/// The terminal's block, the path on a line of its own after the state.
impl fmt::Display for Face {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.state)?;
        if let Some(path) = &self.path {
            write!(f, "\n  path: {}", path.display())?;
        }
        write!(f, "\n  cause: {}\n  act: {}", self.cause, self.act)
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // What is no refusal of the board's is not called one.
        let what = match self {
            _ if self.is_halted() => "the board has halted its writes",
            _ if !self.is_the_boards() => "what answered is no answer of a board's",
            _ if self.is_busy() => "the board is busy",
            _ if self.status >= 500 => "the board failed on the request",
            _ => "the board refused",
        };
        write!(f, "{what}: {}", self.token())?;
        if let Some(op) = &self.op {
            write!(f, " (op {op})")?;
        }
        if self.status != 200 {
            write!(f, " (HTTP {})", self.status)?;
        }
        Ok(())
    }
}

impl fmt::Display for Blocked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "this account is blocked at this board: the board named the takedown record {} \
             (prefix_blocked); the block stands until the board's operator lifts it",
            self.record
        )?;
        match &self.ground {
            Some(ground) => write!(
                f,
                "\n  ground: {ground}\n  provenance: this board ({}) named this address; read at {}",
                self.named_by, self.named_by
            ),
            None => write!(
                f,
                "\n  ground: the record at {} could not be read at {}, or does not answer for this account",
                self.record, self.named_by
            ),
        }
    }
}

impl fmt::Display for Halt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Halt::Halt(face) => write!(f, "{face}"),
            Halt::Refused(r) => write!(f, "{r}"),
            Halt::Blocked(b) => write!(f, "{b}"),
            Halt::Dial(d) => write!(f, "transport: {d}"),
        }
    }
}

impl std::error::Error for Halt {}

impl From<DialError> for Halt {
    fn from(e: DialError) -> Halt {
        Halt::Dial(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// §2.3's mapping over the family, and the token convention.
    #[test]
    fn the_exit_codes_and_the_token_convention() {
        assert_eq!(Halt::face("s", "c", "a").exit_code(), 3);
        let refused = Refused {
            status: 200,
            code: "credential_refused".into(),
            detail: Some("content_session".into()),
            op: Some("make_link".into()),
            body: Value::Null,
        };
        assert_eq!(refused.token(), "credential_refused:content_session");
        assert_eq!(Halt::Refused(refused).exit_code(), 1);
        let blocked = Blocked { record: "1.0.1.0.69.1".into(), named_by: "http://x".into(), ground: None };
        assert_eq!(Halt::Blocked(blocked).exit_code(), 3);
        assert_eq!(Halt::Dial(DialError::Connect("refused".into())).exit_code(), 4);
    }

    /// A 503 says that a board is busy, but for an index whose build failed:
    /// waiting brings that one back to nobody.
    #[test]
    fn a_busy_board_is_told_from_one_whose_index_failed() {
        let refused = |status, code: &str| Refused { status, code: code.into(), detail: None, op: None, body: Value::Null };
        assert!(refused(503, "fetch_busy").is_busy() && refused(503, "index_rebuilding").is_busy());
        assert!(!refused(503, "index_failed").is_busy() && !refused(410, "blob_missing").is_busy());
    }

    /// A face's path rides beside its three words, never inside them.
    ///
    /// The terminal's block prints it on a line of its own after the state
    /// (AUTH-5.67), and a face built without one prints no such line.
    #[test]
    fn a_faces_path_is_its_own_line_of_the_block_and_none_of_its_words() {
        let Halt::Halt(face) =
            Halt::face_at("/a/store/keys/x.key", "the key file is refused", "its contents", "point `--key` elsewhere")
        else {
            panic!("a face")
        };
        assert_eq!(face.path.as_deref(), Some(std::path::Path::new("/a/store/keys/x.key")));
        assert!([&face.state, &face.cause, &face.act].iter().all(|w| !w.contains("/a/store")), "{face:?}");
        assert_eq!(face.to_string(), "the key file is refused\n  path: /a/store/keys/x.key\n  cause: its contents\n  act: point `--key` elsewhere");
        let Halt::Halt(plain) = Halt::face("s", "c", "a") else { panic!("a face") };
        assert_eq!((plain.path.as_deref(), plain.to_string().as_str()), (None, "s\n  cause: c\n  act: a"));
    }

    /// A board's text clipped for a face: whole where it fits.
    ///
    /// Else it is cut on the last character boundary at or before the bound.
    #[test]
    fn a_clipped_text_ends_on_a_character_boundary() {
        assert_eq!(clipped("1.0.1", 64), "1.0.1");
        assert_eq!(clipped(&"9".repeat(100), 64).len(), 64);
        assert_eq!(clipped("aé", 2), "a", "the two-byte é does not fit beside the a");
        assert_eq!(clipped("é", 0), "");
    }
}
