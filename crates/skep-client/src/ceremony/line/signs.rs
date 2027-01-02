//! What the signs and the check are made from, the memory, and the signs.
//!
//! Both are made over one list of fields, each under a tag of its own
//! (CLIENT-3014, CLIENT-3017). The check is HMAC-SHA-256 under the line's
//! number. The signs are cut from scrypt's output over the frame, the line's
//! number its salt, at a cost that no option and no build lowers (CLIENT-3015,
//! CLIENT-3088): 128 MiB, and a quarter of a second and more.

use std::fmt;
use std::hint::black_box;
use std::sync::{Mutex, MutexGuard, PoisonError};

use hmac::{Hmac, Mac};
use sha2::Sha256;
use skep_identity::{framed, Tag, LINE_CHECK_TAG, LINE_SIGNS_TAG};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{spelling, Kind, Line, NUMBER_BYTES};

/// The cost of scrypt (RFC 7914; CLIENT-3015): N = 2^17 = 131,072, r = 8, p = 1.
const LOG2_N: u8 = 17;
const R: u32 = 8;
const P: u32 = 1;

/// What scrypt asks for at that cost: a block of 128 × r bytes for each of N
/// steps, and two more. With it some room for what asks beside it.
const MEMORY_BYTES: usize = 128 * R as usize * ((1 << LOG2_N) + 2) + (1 << 16);

/// The memory that the signs are worked out in, held from before anything is
/// made (CLIENT-3088).
///
/// scrypt's crate asks for its 128 MiB inside the call, where a refusal ends the
/// process and nothing can be said. So a run takes as much here first, where a
/// refusal is an answer, and writes every page of it, since a system may promise
/// what it does not have. It is given back at the call, and scrypt takes it up in
/// the same step.
///
/// Within one process nobody gets in between who goes by this module: to take
/// the memory and to work out signs is one turn at a time. Another program, or
/// another part of this one, could take memory in that moment.
pub struct Memory(Vec<u8>);

impl fmt::Debug for Memory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Memory({} bytes)", self.0.len())
    }
}

/// There is not the memory that the signs take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoMemory;

impl fmt::Display for NoMemory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("there is not enough free memory here: the signs take 128 MB, and no less is ever taken. Nothing was made, and no line was spent")
    }
}

impl std::error::Error for NoMemory {}

impl Memory {
    /// Takes the memory for one act's signs.
    ///
    /// # Errors
    ///
    /// The system refuses it. One that promises more than it has may end the
    /// process here instead, and then nothing was made.
    pub fn take() -> Result<Memory, NoMemory> {
        let _turn = turn();
        // Written in pieces that are not zero, so that no compiler turns it
        // into a promise of zeroed pages.
        const PIECE: [u8; 1 << 14] = [0xA5; 1 << 14];
        let mut block = Vec::new();
        block.try_reserve_exact(MEMORY_BYTES).map_err(|_| NoMemory)?;
        while block.len() < MEMORY_BYTES {
            block.extend_from_slice(&PIECE[..PIECE.len().min(MEMORY_BYTES - block.len())]);
        }
        Ok(Memory(black_box(block)))
    }
}

/// Waits until no other thread takes the memory or works in it.
fn turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Frames all that the line and the answer say under `tag`, but the line's
/// number and the moment it runs out (CLIENT-3014).
fn frame(tag: Tag, line: &Line, own: &[u8; NUMBER_BYTES], record: &[u8]) -> Vec<u8> {
    let principal = line.principal.to_string();
    let act = &line.act;
    framed(tag, &[act.kind().word().as_bytes(), line.origin.as_str().as_bytes(), line.account.as_bytes(), principal.as_bytes(), act.name().as_bytes(), own, record])
}

/// Returns the check, not yet finished: it is written into an answer, or held
/// against the one that an answer brings (CLIENT-3017).
pub(super) fn check(line: &Line, own: &[u8; NUMBER_BYTES], record: &[u8]) -> Hmac<Sha256> {
    let mut check = Hmac::<Sha256>::new_from_slice(&line.number.0).expect("HMAC takes a key of any length");
    check.update(&frame(LINE_CHECK_TAG, line, own, record));
    check
}

/// Works out the signs: those that are typed on the old machine, and the four
/// that are typed on the new one.
pub(super) fn work_out(line: &Line, own: &[u8; NUMBER_BYTES], record: &[u8], memory: Memory) -> (Signs, Signs) {
    let frame = frame(LINE_SIGNS_TAG, line, own, record);
    let cost = scrypt::Params::new(LOG2_N, R, P, 32).expect("the cost is one that scrypt has");
    let mut bytes = Zeroizing::new([0u8; 32]);
    let turn = turn();
    drop(memory);
    scrypt::scrypt(&frame, &line.number.0, &cost, &mut bytes[..]).expect("32 bytes are a length that scrypt gives");
    drop(turn);
    Signs::of(&bytes, line.kind())
}

/// Signs that one machine shows and a person types on the other.
///
/// They are shown by `Display`, in groups of four. The debug form shows none,
/// since a value that waits for them holds them too. Wiped on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Signs(String);

impl Signs {
    /// Cuts `bytes` into the signs that an act of `kind` has typed, from the
    /// first on, and the four behind the thirty-second (CLIENT-3016,
    /// CLIENT-3089, AUTH-1998).
    pub(super) fn of(bytes: &[u8; 32], kind: Kind) -> (Signs, Signs) {
        let all = Zeroizing::new(spelling::signs(bytes));
        (Signs(all[..kind.signs_to_type()].to_string()), Signs(all[32..36].to_string()))
    }

    /// Returns whether `typed` is all of these signs and nothing else.
    ///
    /// Small letters count as capitals, O as 0, and I and L as 1. Blanks and
    /// hyphens are left out, the blank that does not break too, which some
    /// keyboards give for a space; and so is the line end behind it. Nothing
    /// says how much of a wrong try was right (CLIENT-3019).
    pub(super) fn are(&self, typed: &str) -> bool {
        let left_out = |c: &char| matches!(c, ' ' | '\u{a0}' | '\u{202f}' | '-');
        let read = |c: char| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        let mut typed = typed.trim_end_matches(['\n', '\r']).chars().filter(|c| !left_out(c)).map(read);
        let differ = self.0.chars().fold(false, |differ, due| differ | (typed.next() != Some(due)));
        !differ && typed.next().is_none()
    }
}

impl fmt::Display for Signs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, sign) in self.0.chars().enumerate() {
            write!(f, "{}{sign}", if i > 0 && i % 4 == 0 { " " } else { "" })?;
        }
        Ok(())
    }
}

impl fmt::Debug for Signs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signs(…)")
    }
}
