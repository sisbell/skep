//! What kept a word from being told, as a clause for a person.
//!
//! An answer that rests on a signature says why it could not be told, and whoever reads it has
//! never seen this code: so each cause has words of its own, with the address or the position
//! that it is about. Names and words that somebody else chose are quoted, and none of them acts
//! on a terminal.

use std::fmt;

use super::{FileDiffers, KeyGap, Met, Other, RecordFault, WhatWasThere, Word};
use crate::sheet::shell_word;

/// Returns somebody else's word as one that is quoted.
fn quoted(text: &str) -> String {
    shell_word(text)
}

impl fmt::Display for Met {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Met::NoAddress => f.write_str("it is no address of a version or a link"),
            Met::NothingThere(at) => write!(f, "nothing stands at {at} for this reader"),
            Met::NotPutTogether(other) => write!(f, "this build does not judge {other}"),
            Met::UnknownOperation(op) => write!(f, "the board's row names an operation that this build does not know, {}", quoted(op)),
            Met::NoPosition(of) => write!(f, "the board gives no position for {of}"),
            Met::NoClaim { claimant: Some(claimant) } => write!(f, "no claim was found of {}, the account that the board names as the one that claimed it", quoted(claimant)),
            Met::NoClaim { claimant: None } => f.write_str("the board names no account that claimed it"),
            Met::NoFirstRecord => f.write_str("the board serves no first record of its own, which every signature names"),
            Met::NoRow(at) => write!(f, "the board serves no row for its position {at}"),
            Met::RowsBeingMade => f.write_str("the board is still making its rows again"),
            Met::RowOfAnother(at) => write!(f, "the board's row at the position {at} is another act's"),
            Met::RowCut(at) => write!(f, "the board's row at the position {at} is cut for this reader, and its signature with it"),
            Met::SignatureLost(at) => write!(f, "the board says that it had a signature at its position {at}, and has lost it"),
            Met::RecordLost(at) => write!(f, "the board's row at the position {at} lost its record, and shows no signature"),
            Met::RecordLostAndUnfit(at) => write!(f, "the board's row at the position {at} lost its record, and its signature does not fit what is left of the act"),
            Met::SignatureUnread(at) => write!(f, "the signature at the board's position {at} does not read as one"),
            Met::UnknownAlgorithm(name) => write!(f, "the signature is of a kind that this build does not know, {}", quoted(name)),
            Met::NoTerms(of) => write!(f, "the board does not have the terms by which {of} was published"),
            Met::TermsDisagree(of) => write!(f, "the terms of {of} do not fit what the board serves of it"),
            Met::OwnerElsewhere(account) => write!(f, "the board names {} as the owner, and the address stands under another account", quoted(account)),
            Met::PastTheBound => f.write_str("the act is larger than any that a board takes"),
            Met::TooMuch(of) => write!(f, "there is more to read than this build reads: {of}"),
            Met::Refused { what, code } => write!(f, "the board refuses to serve {what}, by the word {}", quoted(code)),
            Met::Withheld(at) => write!(f, "the board keeps the words at {at} from this reader"),
            Met::LinkMissing(what) => write!(f, "a link that has to stand there is not served ({what}), and the signature fits none of the rest"),
            Met::KeysNotKnown { account, from, record, why } => {
                write!(f, "which keys {account} has is not known from the position {from} on")?;
                match record {
                    Some(record) => write!(f, ", since {why}: {record}"),
                    None => write!(f, ", since {why}"),
                }
            }
            Met::OutOfOrder(at) => write!(f, "new words are served out of their order, from {at} on"),
            Met::BeginsTooLow(at) => write!(f, "new words begin at {at}, and the document had given that address, or a higher one, before"),
            Met::BeginsTooHigh { next, at } => write!(f, "the new words begin at {at}, and the next address was {next}"),
            Met::OneAddressTwoWords(at) => write!(f, "the board gives two different words at {at}"),
            Met::BaseAgainstAddress { base: Some(base) } => write!(f, "the base that is recorded, {base}, is not the version that stands before it"),
            Met::BaseAgainstAddress { base: None } => f.write_str("no base is recorded, and a version stands before it"),
            Met::AdditionBefore(at) => write!(f, "the seal stands over words that were added at {at}, which this build does not judge"),
            Met::NotAmongTheSigned { publication } => write!(f, "the link stands at the position of the publication {publication}, and is none of those that were signed with it"),
            Met::Disavowals(links) => write!(f, "the account has disavowed something in a form that this build does not know: {}", links.join(", ")),
            Met::DisavowalsNotLookedFor(why) => write!(f, "whether the account has disavowed it could not be looked for: {}", quoted(why)),
            Met::OperationLost(at) => write!(f, "the board's row at the position {at} lost its record and names no operation"),
            Met::NoReplaces(at) => write!(f, "no link is served that says which state the landing at the position {at} replaced"),
            Met::NoLinkToTheSeal(at) => write!(f, "no link is served from the record of the landing at the position {at} to what was sealed"),
            Met::NotOfTheLanding { state: Some(state) } => write!(f, "it stands at the position of the landing that made the state {state}, whose signature does not speak of it"),
            Met::NotOfTheLanding { state: None } => f.write_str("it stands at the position of a landing whose signature does not speak of it"),
            Met::RowLeavesOut(what) => write!(f, "the board's row of the landing does not name {what}"),
            Met::RowNamesToo(what) => write!(f, "the board's row of the landing names {what}, and nothing of the landing is served there"),
            Met::VersionAgainstBase { version, base: Some(base) } => write!(f, "the base that is recorded of {version}, {base}, is not the version that stands before it"),
            Met::VersionAgainstBase { version, base: None } => write!(f, "no base is recorded of {version}, and a version stands before it"),
            Met::NothingPinned(tree) => write!(f, "the project {tree} is private, and its states hold no text"),
            Met::NotInTheLine(state) => write!(f, "{state} is none of the states that lead to the project's newest one"),
            Met::StateNotRead { state, why } => write!(f, "the state {state} was not read: {why}"),
            Met::NoFile { state, path } => write!(f, "no file stands at {} in the state {state}", quoted(path)),
            Met::NotSigned { address, word } => write!(f, "{address} {word}"),
            Met::ServedOtherwise(at) => write!(f, "the board gave {at} otherwise once its signature was looked at"),
            Met::RecordDoesNotHold { state, why } => write!(f, "the record of {state} does not hold: {why}"),
            Met::NotAsRecorded { path, by, differs } => {
                let what = if differs.contains(&FileDiffers::TakenOut) { ", which has it taken out" } else if *differs == [FileDiffers::Mode] { ", in whether it may be run" } else { "" };
                write!(f, "{} is not as the record of {by} says{what}", quoted(path))
            }
            Met::NoRecordNames { path, beneath, .. } => write!(f, "no record names {}, and the state {beneath}, beneath the first landing, has it otherwise", quoted(path)),
            Met::BehindAnAct { state, act, .. } => {
                write!(f, "no record speaks of it as far back as the state {state}")?;
                match act {
                    Some(act) => write!(f, ", which was made by {}", quoted(act)),
                    None => Ok(()),
                }
            }
            Met::Unsaid { state, paths } => write!(f, "the state {state} holds otherwise than the one before it, and its record does not say so: {}", paths.iter().map(|path| quoted(path)).collect::<Vec<_>>().join(", ")),
            Met::TextNotRead { version, why } => write!(f, "the text of {version} did not come whole: {why}"),
        }
    }
}

impl fmt::Display for Other {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Other::Document => f.write_str("a document by its bare address, but each version of it"),
            Other::Word => f.write_str("a single word by its own address"),
            Other::Record => f.write_str("a record that carries its signature in itself"),
            Other::Operation(op) => write!(f, "an act by the operation {}", quoted(op)),
        }
    }
}

impl fmt::Display for KeyGap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyGap::Unread => "a record of its keys is none that this build can read",
            KeyGap::NotServed => "a record of its keys is not served",
            KeyGap::NoPosition => "the board gives no position for a record of its keys",
        })
    }
}

impl fmt::Display for RecordFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecordFault::AnotherThanRecorded { by } => write!(f, "it has not the SHA-256 that the record of {by} gives"),
            RecordFault::NoneThere => f.write_str("the state leads from no record, and the record after it says that it has one"),
            RecordFault::SaysNoneBeneath { beneath } => write!(f, "it says that the state {beneath} leads from no record, and that one does"),
            RecordFault::BaseIsNotTheReplaced { .. } => f.write_str("the state that it names as the one beneath is not the one that was replaced"),
            RecordFault::NoSnapshot => f.write_str("no state of the project stands at its address"),
            RecordFault::Misspelt(why) => write!(f, "its statement does not stand in the one spelling that counts, since {why}"),
            RecordFault::LaterForm(form) => write!(f, "it is of the form {form}, which this build does not know"),
        }
    }
}

impl fmt::Display for Word {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Word::Signed(_) => f.write_str("reads signed"),
            Word::BeforeAttestation => f.write_str("stands at or below the board's claim, where nothing was signed"),
            // An honest owner's landing reads so too where a board hides a link of it.
            Word::Unsigned(WhatWasThere::OverALanding(unfit)) if unfit.a_link_may_be_kept_back => f.write_str("reads unsigned: a signature is there, and no key of the account fits it. One of its links may have been kept back by the board"),
            Word::Unsigned(WhatWasThere::Nothing) => f.write_str("reads unsigned: no signature is there"),
            Word::Unsigned(_) => f.write_str("reads unsigned: a signature is there, and it does not fit"),
            Word::NotDeterminable(told) => write!(f, "cannot be told here: {}", told.met),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A cause is told in words, with where it is, and in no form of this program's; and a word
    /// that somebody else chose is quoted.
    #[test]
    fn a_cause_is_told_in_words_and_somebody_elses_word_is_quoted() {
        for (met, said) in [
            (Met::SignatureLost(990), "the board says that it had a signature at its position 990, and has lost it"),
            (Met::NoLinkToTheSeal(7), "no link is served from the record of the landing at the position 7 to what was sealed"),
            (Met::RecordDoesNotHold { state: "1.0.1.0.64.0.2.9".to_string(), why: RecordFault::LaterForm(2) }, "the record of 1.0.1.0.64.0.2.9 does not hold: it is of the form 2, which this build does not know"),
            (Met::KeysNotKnown { account: "1.0.2".to_string(), from: 4, record: Some("1.0.2.0.1.0.2.3".to_string()), why: KeyGap::NotServed }, "which keys 1.0.2 has is not known from the position 4 on, since a record of its keys is not served: 1.0.2.0.1.0.2.3"),
        ] {
            assert_eq!(met.to_string(), said);
        }
        let hostile = Met::Refused { what: "1.0.1.0.64".to_string(), code: "\u{1b}[2Jgone\u{202e}".to_string() }.to_string();
        assert!(!hostile.contains(['\u{1b}', '\u{202e}']) && hostile.contains("gone"), "{hostile}");
    }
}
