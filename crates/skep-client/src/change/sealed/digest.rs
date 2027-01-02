//! The digest of what was read of a seal: the one place that spells it.
//!
//! A judgment stands for good and says what it was given to, by a digest of all that its
//! writer read there (CHANGE-SETS-1478). Whoever makes that digest again, years later or
//! by another program, has to come out at the same one, so its spelling is held to one
//! worked example, that of the design.
//!
//! **What it is made over** (CHANGE-SETS-1479): the seal's address; the version that it was
//! published over; each place that its own publication filled, with the address and the
//! value there, the statement among them; and each file as it was and as it would be. No
//! signature is in it.
//!
//! **How it is spelled** (CHANGE-SETS-1480). SHA-256 over the bytes of
//! [`SEAL_READ_TAG`], and behind them fields, each with its length in four bytes ahead of
//! it, the highest first. A number that is a field fills eight. The fields in their order:
//!
//! 1. the seal's address;
//! 2. the base's address and its extent, both empty where there is none;
//! 3. how many places there are, and for each its number from 1, its address and its value;
//! 4. how many files there are, and for each its path; and then its bytes and one byte, 1
//!    where it may be run and 0 where not, as it was, and the same as it would be. Both are
//!    empty for the side on which the file is not there.
//!
//! **None is made where a path is taken** ([`Taken`], CHANGE-SETS-1517): a file that the
//! change brings in, at a path at which the state has one that the change does not take out.

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};
use skep_identity::SEAL_READ_TAG;

use crate::board::Image;
use crate::hex;

/// One side of a file.
#[derive(Debug, Clone, Copy)]
pub(super) struct Side<'r> {
    pub(super) bytes: &'r [u8],
    pub(super) executable: bool,
}

/// A file, as it was and as it would be; `None` for a side on which it is not there.
#[derive(Debug, Clone, Copy)]
pub(super) struct File<'r> {
    pub(super) path: &'r str,
    pub(super) before: Option<Side<'r>>,
    pub(super) after: Option<Side<'r>>,
}

/// All that was read of a seal.
///
/// Its places hold the statement and then the page, a byte each: `places` has as many
/// addresses as that, which [`look`](super::look) sees to.
#[derive(Debug, Clone)]
pub(super) struct Read<'r> {
    pub(super) seal: &'r str,
    pub(super) base: Option<(&'r str, u64)>,
    pub(super) places: &'r Image,
    pub(super) statement: &'r [u8],
    pub(super) page: &'r [u8],
    pub(super) files: Vec<File<'r>>,
    /// Each path at which the state beneath has something.
    pub(super) stands: BTreeSet<&'r str>,
}

/// That a file which the change brings in would take the place of one that stands, at this
/// path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Taken(pub(super) String);

/// Returns the digest of `read`, in 64 lowercase hexadecimal digits.
///
/// # Errors
///
/// [`Taken`]: a judge was shown as new what would take the place of a file that stands.
pub(super) fn of(read: &Read<'_>) -> Result<String, Taken> {
    let goes = |path: &str| read.files.iter().any(|file| file.path == path && file.before.is_some() && file.after.is_none());
    if let Some(file) = read.files.iter().find(|file| file.before.is_none() && read.stands.contains(file.path) && !goes(file.path)) {
        return Err(Taken(file.path.to_string()));
    }
    let mut hash = Sha256::new();
    spell(read, &mut |bytes| hash.update(bytes));
    Ok(hex::encode(&hash.finalize()))
}

/// Hands `put` the tag, and then each field behind its length.
fn spell(read: &Read<'_>, put: &mut dyn FnMut(&[u8])) {
    let Read { seal, base, places, statement, page, files, stands: _ } = read;
    put(SEAL_READ_TAG.as_bytes());
    field(put, seal.as_bytes());
    of_the_base(put, *base);
    number(put, places.extent());
    let mut values = std::iter::once(*statement).chain(page.chunks(1));
    for ispan in places.ispans() {
        for into in 0..ispan.width {
            number(put, ispan.ordinal + into);
            field(put, format!("{}.{}", ispan.prefix, ispan.first + into).as_bytes());
            field(put, values.next().unwrap_or_default());
        }
    }
    number(put, files.len() as u64);
    files.iter().for_each(|file| of_a_file(put, file));
}

/// Puts one field, as [`framed`](skep_identity::framed) spells one. They are not gathered
/// for that, since each word of the page is three of them.
///
/// # Panics
///
/// Where it is 4 GiB or longer: a cut length would let two seals have one digest. A value
/// and a file each have a bound far beneath.
fn field(put: &mut dyn FnMut(&[u8]), bytes: &[u8]) {
    put(&u32::try_from(bytes.len()).expect("a field shorter than 4 GiB").to_be_bytes());
    put(bytes);
}

fn number(put: &mut dyn FnMut(&[u8]), number: u64) {
    field(put, &number.to_be_bytes());
}

fn of_the_base(put: &mut dyn FnMut(&[u8]), base: Option<(&str, u64)>) {
    match base {
        Some((address, extent)) => {
            field(put, address.as_bytes());
            number(put, extent);
        }
        None => [&[]; 2].into_iter().for_each(|none| field(put, none)),
    }
}

fn of_a_file(put: &mut dyn FnMut(&[u8]), file: &File<'_>) {
    field(put, file.path.as_bytes());
    for side in [file.before, file.after] {
        match side {
            Some(Side { bytes, executable }) => {
                field(put, bytes);
                field(put, &[u8::from(executable)]);
            }
            None => [&[]; 2].into_iter().for_each(|none| field(put, none)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::says::{Part, Says};
    use super::super::{on, put_together};
    use super::*;

    /// The statement of the design's worked example (`judging.md`, «The digest, worked
    /// once»), 699 bytes.
    const STATEMENT: &str = r#"{"type":"seal","schema":1,"maker":"1.0.2","state":"1.0.1.0.64.0.2.9","read_at":412,"title":[2,2],"summary":[6,2],"files":[{"path":"a.txt","file":"1.0.1.0.66","version":"1.0.1.0.66.1","executable":false,"lines":{"in":1,"out":0,"moved":0,"exact":true,"moves":[]},"parts":[["public","1.0.3.0.66.0.1.4",2]]},{"path":"b.sh","file":"1.0.1.0.67","version":"1.0.1.0.67.1","executable":true,"lines":{"in":1,"out":1,"moved":0,"exact":true,"moves":[]},"parts":[["kept",1,3],["new",10,2],["kept",5,1]]},{"path":"c.txt","file":"1.0.1.0.68","version":"1.0.1.0.68.1","executable":false,"lines":{"in":0,"out":1,"moved":0,"exact":true,"moves":[]},"parts":[]}],"ran":"nothing","by":"skep-client 0.1.0 (of no commit)"}"#;
    const PAGE: &[u8] = b"ab\n\nok\n\n\xe8!";
    const BENEATH: [&[u8]; 3] = [b"", b"caf\xe9\n", b"x\n"];

    fn places() -> Image {
        let own = "1.0.2.0.70.0.1";
        let pieces = [(own, 13, 1), (own, 2, 2), (own, 14, 2), ("1.0.3.0.66.0.1", 7, 2), (own, 16, 4)];
        Image::tiled(pieces.map(|(chain, first, width)| (chain.to_string(), first, width))).unwrap()
    }

    fn worked<T>(with: impl FnOnce(Read<'_>) -> T) -> T {
        let says = Says::of(STATEMENT.as_bytes()).expect("a seal's statement");
        let after: Vec<Vec<u8>> = says.files.iter().zip(BENEATH).map(|(file, beneath)| put_together(file.parts(), beneath, PAGE, &[b"hi".to_vec()][..usize::from(matches!(file.parts().first(), Some(Part::Public { .. })))]).unwrap()).collect();
        assert_eq!((on(PAGE, says.title), on(PAGE, says.summary)), (&b"ab"[..], &b"ok"[..]));
        assert_eq!(after, [&b"hi"[..], b"caf\xe8!\n", b""]);
        let files = says.files.iter().zip(BENEATH).zip(&after).map(|((file, before), after)| File {
            path: file.path(),
            before: Some(Side { bytes: before, executable: false }),
            after: Some(Side { bytes: after, executable: file.edited().unwrap().executable }),
        });
        with(Read { seal: "1.0.2.0.70.2", base: Some(("1.0.2.0.70.1", 12)), places: &places(), statement: STATEMENT.as_bytes(), page: PAGE, files: files.collect(), stands: says.files.iter().map(|file| file.path()).collect() })
    }

    /// The design's worked example, whole: the bytes that go into the hash, and the digest.
    #[test]
    fn the_worked_example_gives_the_digest_of_the_design() {
        assert_eq!(STATEMENT.len(), 699);
        let spelled = worked(|read| {
            assert_eq!(of(&read).as_deref(), Ok("f97b5744720fe9a55b5a49d3a23ca8ffb423a650189fa058a5d2211a9ad47be9"));
            let mut spelled = Vec::new();
            spell(&read, &mut |bytes| spelled.extend_from_slice(bytes));
            spelled
        });
        assert_eq!(spelled.len(), 1292);
        assert!(hex::encode(&spelled).starts_with("736b65702d7365616c2d726561642d76310000000c312e302e322e302e37302e320000000c312e302e322e302e37302e3100000008000000000000000c00000008000000000000000b"));
        assert!(hex::encode(&spelled).ends_with("00000005632e74787400000002780a0000000100000000000000000100"));
    }

    /// What no seal of today can hold is spelled as the design's table has it: a file that is
    /// brought in, one that is taken out, no base, and a base of which nothing was copied.
    #[test]
    fn a_side_and_a_base_that_are_not_there_are_two_fields_with_nothing_in_them() {
        let spelled = |spell: &dyn Fn(&mut dyn FnMut(&[u8]))| {
            let mut all = Vec::new();
            spell(&mut |bytes| all.extend_from_slice(bytes));
            hex::encode(&all)
        };
        let side = |bytes, executable| Some(Side { bytes, executable });
        assert_eq!(spelled(&|put| of_a_file(put, &File { path: "n.txt", before: None, after: side(b"hi", false) })), "000000056e2e74787400000000000000000000000268690000000100");
        assert_eq!(spelled(&|put| of_a_file(put, &File { path: "g.sh", before: side(b"old", true), after: None })), "00000004672e7368000000036f6c6400000001010000000000000000");
        assert_eq!(spelled(&|put| of_the_base(put, None)), "0000000000000000");
        assert_eq!(spelled(&|put| of_the_base(put, Some(("1.0.2.0.70", 0)))), "0000000a312e302e322e302e3730000000080000000000000000");
    }

    /// A file that is called new takes the place of none that stands: there is no digest then,
    /// unless the change takes that one out.
    #[test]
    fn no_digest_is_made_where_a_new_file_has_a_path_that_is_taken() {
        let side = |bytes| Some(Side { bytes, executable: false });
        let of_files = |files: &[File<'static>]| worked(|mut read| {
            read.files.extend(files);
            read.stands.insert("n.txt");
            of(&read)
        });
        let new = |path| File { path, before: None, after: side(b"hi") };
        assert_eq!(of_files(&[new("n.txt")]), Err(Taken("n.txt".to_string())));
        assert_eq!(of_files(&[new("m.txt"), new("a.txt")]), Err(Taken("a.txt".to_string())), "one that the change alters stands all the same");
        assert!(of_files(&[new("m.txt")]).is_ok());
        assert!(of_files(&[File { path: "n.txt", before: side(b"old"), after: None }, new("n.txt")]).is_ok());
    }

    /// Each thing that goes in moves it, how a file was among them.
    #[test]
    fn whatever_was_read_otherwise_gives_another_digest() {
        let own = worked(|read| of(&read)).expect("a digest");
        let mut met = vec![own];
        let mut other = |alter: &dyn Fn(&mut Read<'_>)| {
            let digest = worked(|mut read| {
                alter(&mut read);
                of(&read)
            })
            .expect("a digest");
            assert!(!met.contains(&digest));
            met.push(digest);
        };
        other(&|read| read.seal = "1.0.2.0.70.3");
        other(&|read| read.base = None);
        other(&|read| read.base = Some(("1.0.2.0.70.1", 11)));
        other(&|read| read.page = b"ab\n\nok\n\n\xe8?");
        other(&|read| read.statement = b"{}");
        other(&|read| read.files[1].before = Some(Side { bytes: b"caf\xe9!\n", executable: false }));
        other(&|read| read.files[1].before = Some(Side { bytes: BENEATH[1], executable: true }));
        other(&|read| read.files[1].after = Some(Side { bytes: b"caf\xe8!\n", executable: false }));
        other(&|read| read.files.swap(0, 2));
        other(&|read| read.files[2].after = None);
    }
}
