//! The e-mail addresses in a run of bytes: what is taken for one, and where.
//!
//! The test reads bytes alone, whatever their encoding (TREE-RECORD-1704 to
//! TREE-RECORD-1707). An `@` makes an address with the name before it and the
//! host after it:
//!
//! - **The name** is one byte or more, as far back as they run, each an ASCII
//!   letter or digit, one of `.!#$%&'*+/=?^_{|}~-`, or a byte of 0x80 or above.
//! - **The host** is two labels or more with one dot between each, as far as
//!   the last that opens with neither a digit nor a hyphen. A label is one
//!   byte or more, each an ASCII letter or digit, a hyphen, or a byte of 0x80
//!   or above.
//! - **Between a `<` and a `>`** that enclose no space, no control byte and no
//!   other angle bracket, an `@` with a byte on each side makes all they
//!   enclose the address, since a host that git made up may have one label.
//!
//! Addresses that overlap are one. One in another form, its name in quotation
//! marks or its signs in words, is not found.
//!
//! [`Addresses`] takes the bytes a part at a time and holds none of them, so a
//! file of any length is searched as it is read; [`find`] answers where the
//! addresses of a text in hand stand.

use std::ops::Range;

/// The addresses of a run of bytes, found as its parts come.
///
/// No address holds a space, a control byte or an angle bracket, so each lies
/// inside one word, a run without any of them. What is kept from one byte to
/// the next is where things stand in the word, and never the word.
#[derive(Debug, Default)]
pub struct Addresses {
    /// The addresses of the words before this one.
    found: Vec<Range<u64>>,
    /// Those of the word under way, each with a name and a host.
    in_word: Vec<Range<u64>>,
    /// The offset of the next byte.
    at: u64,
    /// Where the word under way begins.
    word: u64,
    /// Whether a `<` stands right before it.
    opened: bool,
    /// Whether an `@` stands in it with a byte before it.
    signed: bool,
    /// Whether a byte stands after that `@` too.
    enclosed: bool,
    /// Where the run of a name's bytes that ends here begins.
    name: Option<u64>,
    /// The host under way, after an `@` that has a name.
    host: Option<Host>,
}

/// What stands so far after an `@` that has a name before it.
#[derive(Debug)]
struct Host {
    /// Where the name begins.
    from: u64,
    /// The labels begun.
    labels: u32,
    /// Whether the label under way opens as the last of a host may; `None`
    /// where the next byte would open one.
    last: Option<bool>,
    /// Where the address ends, once the two make one.
    end: Option<u64>,
}

impl Host {
    /// Takes the byte at `at`; whether the host goes on.
    fn take(&mut self, byte: u8, at: u64) -> bool {
        if byte == b'.' {
            return self.last.take().is_some();
        }
        if !of_host(byte) {
            return false;
        }
        let last = *self.last.get_or_insert_with(|| {
            self.labels += 1;
            !(byte.is_ascii_digit() || byte == b'-')
        });
        if last && self.labels > 1 {
            self.end = Some(at + 1);
        }
        true
    }
}

impl Addresses {
    /// Takes the next bytes of the run.
    pub fn take(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.take_one(*byte);
            self.at += 1;
        }
    }

    /// Returns how many addresses stand in the bytes taken, which end here.
    pub fn count(self) -> u64 {
        self.end().len() as u64
    }

    /// Returns where the addresses stand in the bytes taken, which end here.
    fn end(mut self) -> Vec<Range<u64>> {
        self.end_word(false);
        self.found
    }

    fn take_one(&mut self, byte: u8) {
        if matches!(byte, b' ' | b'<' | b'>') || byte.is_ascii_control() {
            self.end_word(byte == b'>');
            self.word = self.at + 1;
            self.opened = byte == b'<';
            return;
        }
        self.enclosed |= self.signed;
        let at = self.at;
        if !self.host.as_mut().is_some_and(|host| host.take(byte, at)) {
            self.end_host();
        }
        if byte == b'@' {
            self.signed |= at > self.word;
            self.host = self.name.take().map(|from| Host { from, labels: 0, last: None, end: None });
        } else if of_name(byte) {
            self.name.get_or_insert(at);
        } else {
            self.name = None;
        }
    }

    /// Ends the host under way, and keeps the address it makes with its name,
    /// as one with the address before it where the two overlap.
    fn end_host(&mut self) {
        let Some(Host { from, end: Some(end), .. }) = self.host.take() else { return };
        match self.in_word.last_mut() {
            Some(before) if from < before.end => before.end = end,
            _ => self.in_word.push(from..end),
        }
    }

    /// Ends the word under way; `closed` where a `>` stands right after it.
    fn end_word(&mut self, closed: bool) {
        self.end_host();
        if closed && self.opened && self.enclosed {
            self.in_word.clear();
            self.found.push(self.word..self.at);
        } else {
            self.found.append(&mut self.in_word);
        }
        (self.signed, self.enclosed, self.name) = (false, false, None);
    }
}

/// Returns where the addresses stand in `bytes`, in order.
pub fn find(bytes: &[u8]) -> Vec<Range<usize>> {
    let mut addresses = Addresses::default();
    addresses.take(bytes);
    // An offset into bytes in hand is a `usize`.
    addresses.end().into_iter().map(|found| found.start as usize..found.end as usize).collect()
}

/// Returns whether `byte` may stand in an address's name.
fn of_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte >= 0x80 || b".!#$%&'*+/=?^_{|}~-".contains(&byte)
}

/// Returns whether `byte` may stand in a label of an address's host.
fn of_host(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte >= 0x80 || byte == b'-'
}
