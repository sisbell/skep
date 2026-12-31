use curve25519_dalek::constants::EIGHT_TORSION;
use curve25519_dalek::traits::IsIdentity as _;
use curve25519_dalek::{EdwardsPoint, Scalar};

use super::*;
use crate::hooks::SeededRng06;
use crate::signer::HybridSigner;
use crate::{TAG_FNDSA512_PREVIEW_ED25519, TAG_MLDSA65_ED25519};

/// The first encoding `[y, 0, …, 0]` that decompresses to no point: an
/// Ed25519 half whose key [`key_decodes`] refuses, under either row.
fn no_point() -> [u8; 32] {
    (0..=u8::MAX)
        .map(|y| {
            let mut half = [0u8; 32];
            half[0] = y;
            half
        })
        .find(|half| EdVerifyingKey::from_bytes(half).is_err())
        .expect("about half of all encodings name no point")
}

/// The eight low-order points of edwards25519, each by its one canonical
/// encoding: the identity, the point of order 2, the two of order 4, the
/// four of order 8 (libsodium's small-order blocklist).
const LOW_ORDER: [&str; 8] = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
];

/// 32 bytes from 64 hex digits.
fn bytes32(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64, "64 hex digits: {hex}");
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex digits"))
}

/// Returns whether `fips204`, a second implementation of FIPS 204, verifies
/// `field` over `msg` under tag 1's `key`: what the refusals below are held
/// to, so that a refused field is one the standard refuses.
fn fips204_verifies(key: &PublicKey, msg: &[u8], field: &[u8]) -> bool {
    use fips204::traits::{SerDes, Verifier as _};
    fips204::ml_dsa_65::PublicKey::try_from_bytes(key.pq_half().try_into().expect("its width"))
        .expect("an ML-DSA-65 key decodes at its length")
        .verify(msg, field.try_into().expect("its width"), &[])
}

/// The post-quantum half's decode, alone: a derived key of either tag
/// decodes; a tag-3 key whose FN-DSA header byte is any of the 255 but
/// `0x09` does not (the fault the precheck's `undecodable_key` names on that
/// half); a tag-1 key of the right length always does (ML-DSA's encoding
/// admits every byte string of its length), which is why the Ed25519 half is
/// what carries that row's decode fault. And the courtesy, [`key_decodes`],
/// answers exactly as the two decodes [`verify`] runs.
#[test]
fn the_pq_half_decode_refuses_every_fn_dsa_key_header_byte_but_0x09() {
    let seed = [0x42u8; 32];
    for tag in [TAG_MLDSA65_ED25519, TAG_FNDSA512_PREVIEW_ED25519] {
        let signer = HybridSigner::from_seed(tag, &seed).unwrap();
        assert!(
            PqVerifier::decode(signer.public_key()).is_some(),
            "tag {tag}: a derived key decodes"
        );
    }
    let signer3 = HybridSigner::from_seed(TAG_FNDSA512_PREVIEW_ED25519, &seed).unwrap();
    let mut pq = signer3.public_key().pq_half().to_vec();
    assert_eq!(pq[0], 0x09, "fn-dsa 0.4.0's degree-512 key header byte");
    pq[0] = 0x0a;
    let bad =
        PublicKey::from_halves(signer3.public_key().alg(), &pq, signer3.public_key().ed25519_half())
            .expect("the row's widths");
    assert!(PqVerifier::decode(&bad).is_none(), "a bad header byte does not decode");
    // Every header byte: `0x09` alone decodes, and the courtesy agrees.
    for header in 0..=u8::MAX {
        let mut pq = signer3.public_key().pq_half().to_vec();
        pq[0] = header;
        let key = PublicKey::from_halves(
            signer3.public_key().alg(),
            &pq,
            signer3.public_key().ed25519_half(),
        )
        .expect("the row's widths");
        assert_eq!(PqVerifier::decode(&key).is_some(), header == 0x09, "header {header:#04x}");
        assert_eq!(key_decodes(&key), header == 0x09, "the courtesy, header {header:#04x}");
    }
    let signer1 = HybridSigner::from_seed(TAG_MLDSA65_ED25519, &seed).unwrap();
    let mut pq = signer1.public_key().pq_half().to_vec();
    pq[0] ^= 0xff;
    let still =
        PublicKey::from_halves(signer1.public_key().alg(), &pq, signer1.public_key().ed25519_half())
            .expect("the row's widths");
    assert!(PqVerifier::decode(&still).is_some(), "ML-DSA-65's encoding decodes at its length");
    assert!(!key_decodes(&bad) && key_decodes(&still), "the courtesy reads the same two decodes");
}

/// THE FN-DSA HALF'S COEFFICIENTS, AT q: `fn-dsa` 0.4.0 packs the key's 512
/// coefficients 14 bits each, four to every seven bytes after the header
/// byte, little-endian, and decodes one only below q = 12,289. A derived key
/// with any one of its 512 coefficients set to 12,288 still decodes; set to
/// 12,289 it does not, and the courtesy refuses it with the decode. Every
/// position, since `fn-dsa-comm`'s `modq_decode` checks coefficients 0 to 507
/// in a loop over eight-byte windows and the last four in a hand-written
/// tail, four lane checks each: the first and the last coefficient reach two
/// of those eight checks, and a decoder that dropped any of the other six
/// would pass them.
#[test]
fn the_pq_half_decode_refuses_an_fn_dsa_coefficient_of_q_at_every_position() {
    fn with_coefficient(pq: &[u8], i: usize, value: u16) -> Vec<u8> {
        let mut pq = pq.to_vec();
        let at = 1 + 7 * (i / 4);
        let shift = 14 * (i % 4);
        let mut word = [0u8; 8];
        word[..7].copy_from_slice(&pq[at..at + 7]);
        let x = (u64::from_le_bytes(word) & !(0x3fff_u64 << shift)) | (u64::from(value) << shift);
        pq[at..at + 7].copy_from_slice(&x.to_le_bytes()[..7]);
        pq
    }
    let signer3 = HybridSigner::from_seed(TAG_FNDSA512_PREVIEW_ED25519, &[0x42; 32]).unwrap();
    let key = signer3.public_key();
    for i in 0..512 {
        for (value, decodes) in [(12_288, true), (12_289, false)] {
            let pq = with_coefficient(key.pq_half(), i, value);
            let k = PublicKey::from_halves(key.alg(), &pq, key.ed25519_half())
                .expect("the row's widths");
            assert_eq!(PqVerifier::decode(&k).is_some(), decodes, "coefficient {i} at {value}");
            assert_eq!(key_decodes(&k), decodes, "the courtesy, coefficient {i} at {value}");
        }
    }
}

/// A KEY THAT DOES NOT DECODE ANSWERS `Signature`, whichever half fails
/// first: a tag-3 key whose FN-DSA header byte is not `0x09`, handed a
/// blob its own signer made over `signed`, answers `Signature` over
/// `signed` — its Ed25519 half passes, then its post-quantum half does not
/// decode — and over another message, where the Ed25519 half fails first.
/// The order `verify` checks the halves in moves no verdict, the variant
/// included; `WrongRow` is the row's answer alone. That such a half is
/// the KEY's fault and never its row's is the crate's tag sweep's to
/// show: every `SIG_ALGS` row has a rule here.
#[test]
fn a_key_that_does_not_decode_answers_signature_whichever_half_fails_first() {
    let seed = [0x42u8; 32];
    let signer3 = HybridSigner::from_seed(TAG_FNDSA512_PREVIEW_ED25519, &seed).unwrap();
    let signed = b"the entry frame";
    let sig = signer3.sign_with_rng(&mut SeededRng06::new([7; 32]), signed);
    let mut pq = signer3.public_key().pq_half().to_vec();
    pq[0] = 0x0a;
    let bad =
        PublicKey::from_halves(signer3.public_key().alg(), &pq, signer3.public_key().ed25519_half())
            .expect("the row's widths");
    let ed_key = decode_ed25519_half(&bad).expect("the premise: its Ed25519 half decodes");
    assert!(
        PqVerifier::decode(&bad).is_none(),
        "the premise: its post-quantum half does not decode"
    );
    let ed_sig = ed25519_dalek::Signature::from_bytes(sig.last_chunk().expect("an Ed25519 field"));
    for (msg, ed25519_half_passes) in [(&signed[..], true), (&b"other"[..], false)] {
        let over = String::from_utf8_lossy(msg);
        assert_eq!(
            ed_key.verify_strict(msg, &ed_sig).is_ok(),
            ed25519_half_passes,
            "the premise: which half fails first, over {over:?}"
        );
        assert_eq!(
            verify(TAG_FNDSA512_PREVIEW_ED25519, &bad, msg, &sig),
            Err(HybridFault::Signature),
            "over {over:?}"
        );
    }
}

/// THE COURTESY'S PROMISE ON THE OTHER HALF: a key of either tag whose
/// Ed25519 half is no curve point — the one decode fault a tag-1 key can
/// carry — answers `false` from [`key_decodes`], and [`verify`] answers
/// `Signature` past the row and the width, over a blob its own signer
/// made.
#[test]
fn a_key_whose_ed25519_half_is_no_point_does_not_decode_and_verifies_nothing() {
    let seed = [0x42u8; 32];
    let msg = b"the entry frame";
    let no_point = no_point();
    for tag in [TAG_MLDSA65_ED25519, TAG_FNDSA512_PREVIEW_ED25519] {
        let signer = HybridSigner::from_seed(tag, &seed).unwrap();
        let sig = signer.sign_with_rng(&mut SeededRng06::new([7; 32]), msg);
        let key = signer.public_key();
        let bad =
            PublicKey::from_halves(key.alg(), key.pq_half(), &no_point).expect("the row's widths");
        assert!(PqVerifier::decode(&bad).is_some(), "tag {tag}: the premise, its PQ half decodes");
        assert!(!key_decodes(&bad), "tag {tag}: the courtesy refuses it");
        assert_eq!(verify(tag, &bad, msg, &sig), Err(HybridFault::Signature), "tag {tag}");
    }
}

/// THE COURTESY'S `false`, BEHIND THE ROW AND THE WIDTH: against a key
/// [`key_decodes`] refuses — either tag's with its Ed25519 half no point, and
/// a tag-3 key with its FN-DSA header byte broken — [`verify`] answers, under
/// every tag and over each blob of a family (the source signer's own, the
/// other row's, one byte short, one byte long, the Ed25519 field alone, one
/// byte shorter than that, empty), what it answers against the key it was
/// broken from, save that a pass becomes `Signature`: the row, then the
/// width, are judged before either half is decoded.
#[test]
fn an_undecodable_key_answers_as_its_source_key_save_that_nothing_passes() {
    let msg = b"the entry frame";
    let signers: Vec<HybridSigner> = [TAG_MLDSA65_ED25519, TAG_FNDSA512_PREVIEW_ED25519]
        .into_iter()
        .map(|tag| HybridSigner::from_seed(tag, &[0x42; 32]).unwrap())
        .collect();
    let blobs: Vec<Vec<u8>> = signers
        .iter()
        .map(|signer| signer.sign_with_rng(&mut SeededRng06::new([7; 32]), msg))
        .collect();
    for (i, signer) in signers.iter().enumerate() {
        let key = signer.public_key();
        let own = &blobs[i];
        let mut broken = vec![PublicKey::from_halves(key.alg(), key.pq_half(), &no_point())
            .expect("the row's widths")];
        if signer.tag() == TAG_FNDSA512_PREVIEW_ED25519 {
            let mut pq = key.pq_half().to_vec();
            pq[0] = 0x0a;
            broken.push(
                PublicKey::from_halves(key.alg(), &pq, key.ed25519_half())
                    .expect("the row's widths"),
            );
        }
        let long = [&own[..], &[0u8]].concat();
        let family: [&[u8]; 7] = [
            &own[..],
            &blobs[1 - i][..],
            &own[1..],
            &long[..],
            &own[own.len() - 64..],
            &own[..63],
            &[],
        ];
        for bad in &broken {
            assert!(!key_decodes(bad), "the premise: the courtesy refuses it");
            for tag in 0..=u8::MAX {
                for blob in family {
                    let expected = match verify(tag, key, msg, blob) {
                        Ok(()) => Err(HybridFault::Signature),
                        refused => refused,
                    };
                    assert_eq!(
                        verify(tag, bad, msg, blob),
                        expected,
                        "tag {tag} against a broken tag-{} key, a {}-byte blob",
                        signer.tag(),
                        blob.len()
                    );
                }
            }
        }
    }
}

/// EACH HALF ANSWERS ON ITS OWN CARD: `PqVerifier::verify` judges the
/// blob's post-quantum field alone — it passes that field over the signed
/// message, with the Ed25519 field broken beside it, and refuses it over
/// another — while [`verify`] refuses the same blob, so "both halves
/// verify" is the hybrid's conjunction and no half vouches for the other.
#[test]
fn the_pq_half_verifies_its_own_field_and_the_hybrid_needs_both() {
    let seed = [0x42u8; 32];
    let msg = b"the entry frame";
    for tag in [TAG_MLDSA65_ED25519, TAG_FNDSA512_PREVIEW_ED25519] {
        let signer = HybridSigner::from_seed(tag, &seed).unwrap();
        let half = PqVerifier::decode(signer.public_key()).expect("a derived key decodes");
        let mut sig = signer.sign_with_rng(&mut SeededRng06::new([7; 32]), msg);
        let pq_sig_len = signer.public_key().sig_alg_row().pq_sig_len;
        sig[pq_sig_len] ^= 1;
        let (pq_sig, _) = sig.split_at(pq_sig_len);
        assert!(half.verify(msg, pq_sig), "tag {tag}: its own field");
        assert!(!half.verify(b"other", pq_sig), "tag {tag}: another message");
        assert_eq!(
            verify(tag, signer.public_key(), msg, &sig),
            Err(HybridFault::Signature),
            "tag {tag}: the hybrid refuses a broken Ed25519 field"
        );
    }
}

/// THE FROZEN RULE'S REFUSING EDGE, WHERE A DECODER DECIDES: one genuine
/// post-quantum field per tag, the low bit of one byte flipped at a time —
/// each byte of ML-DSA-65's hint (its last ω + k = 55 + 6 bytes, which FIPS
/// 204's HintBitUnpack admits in one encoding only) and of the FN-DSA-512
/// preview's header and compressed `s2` with its zero padding (byte 0, and
/// every byte past the 40-byte nonce) — and `PqVerifier::verify` refuses each
/// one. Each field carries bytes its decoder must read as zero — the hint's
/// unused index slots, the padding after `s2` — so a bump of a pinned crate
/// that stopped checking them fails here rather than widening a frozen tag.
#[test]
fn the_pq_half_refuses_each_low_bit_near_miss_where_a_decoder_decides() {
    let msg = b"the entry frame";
    for tag in [TAG_MLDSA65_ED25519, TAG_FNDSA512_PREVIEW_ED25519] {
        let signer = HybridSigner::from_seed(tag, &[0x42; 32]).unwrap();
        let half = PqVerifier::decode(signer.public_key()).expect("a derived key decodes");
        let pq_sig_len = signer.public_key().sig_alg_row().pq_sig_len;
        let blob = signer.sign_with_rng(&mut SeededRng06::new([7; 32]), msg);
        let field = &blob[..pq_sig_len];
        assert!(half.verify(msg, field), "tag {tag}: the premise, the field verifies");
        let decided: Vec<usize> = if tag == TAG_MLDSA65_ED25519 {
            // The hint's last byte counts its ones; fewer than ω leaves slots.
            assert!(field[pq_sig_len - 1] < 55, "the premise: the hint leaves index slots unused");
            (pq_sig_len - (55 + 6)..pq_sig_len).collect()
        } else {
            assert_eq!(field[pq_sig_len - 1], 0, "the premise: `s2` leaves zero padding");
            std::iter::once(0).chain(1 + 40..pq_sig_len).collect()
        };
        for at in decided {
            let mut near = field.to_vec();
            near[at] ^= 1;
            assert!(!half.verify(msg, &near), "tag {tag}: byte {at} flipped still verifies");
        }
    }
}

/// An FN-DSA-512 `s2` field of `len` bytes laid out as `fn-dsa` 0.4.0's
/// `comp_encode` lays it, low bit first: per magnitude (a multiple of 128,
/// sign 0) eight zero bits, `m / 128` zeros and a stop bit; zero bits after
/// the last.
fn s2_of(magnitudes: &[usize], len: usize) -> Vec<u8> {
    let mut field = vec![0u8; len];
    let mut at = 0;
    for m in magnitudes {
        at += 8 + m / 128;
        field[at / 8] |= 1 << (at % 8);
        at += 1;
    }
    field
}

/// THE DECODERS' PANIC GUARDS, AT THE INPUTS THAT WOULD TRIP THEM: behind a
/// genuine Ed25519 half — which any account holder makes with their own
/// enrolled key, so the post-quantum field beside it is theirs to choose —
/// [`verify`] hands a post-quantum decoder a field that stands on one guard
/// alone: ML-DSA-65's genuine `c̃` and `z` with a hint whose cuts decrease
/// (`HintBitUnpack` would slice `indices[2..1]`) or whose last cut is one
/// past ω (it would slice `indices[56..]`); the FN-DSA-512 preview's `s2`
/// running out of bytes at a coefficient's first byte or inside its run of
/// zeros (`comp_decode` would read `d[625]`). Each answers `Signature`. A
/// bump of either pinned crate that indexed before it checked panics here
/// rather than in a hostile session request.
#[test]
fn a_hostile_post_quantum_field_behind_a_genuine_ed25519_half_answers_signature() {
    let msg = b"the entry frame";
    for tag in [TAG_MLDSA65_ED25519, TAG_FNDSA512_PREVIEW_ED25519] {
        let signer = HybridSigner::from_seed(tag, &[0x42; 32]).unwrap();
        let key = signer.public_key();
        let pq_sig_len = key.sig_alg_row().pq_sig_len;
        let genuine = signer.sign_with_rng(&mut SeededRng06::new([7; 32]), msg);
        assert_eq!(verify(tag, key, msg, &genuine), Ok(()), "tag {tag}: the premise");
        let fields: Vec<(&str, Vec<u8>)> = if tag == TAG_MLDSA65_ED25519 {
            // The genuine `c̃` and `z`; the hint — the last ω + k = 55 + 6
            // bytes, its cuts the last 6 — replaced whole.
            let with_hint = |indices: &[u8], cuts: [u8; 6]| {
                let mut field = genuine[..pq_sig_len].to_vec();
                field[pq_sig_len - 61..].fill(0);
                field[pq_sig_len - 61..][..indices.len()].copy_from_slice(indices);
                field[pq_sig_len - 6..].copy_from_slice(&cuts);
                field
            };
            vec![
                ("cuts decreasing", with_hint(&[0, 1], [2, 1, 1, 1, 1, 1])),
                ("a cut one past ω", with_hint(&[], [0, 0, 0, 0, 0, 56])),
            ]
        } else {
            // The degree-512 header byte, a zero nonce, then `s2`. 333
            // coefficients of 15 bits fill it to bit 4,995, three bits into
            // its last byte, so the 334th coefficient's first byte lies past
            // its 625; 8 of 15 bits and 348 of 14 fill it to bit 4,992, so
            // the 357th coefficient's first byte is that last byte, zero, and
            // its run of zeros runs past it.
            let with_s2 = |magnitudes: &[usize]| {
                let mut field = vec![0x39_u8];
                field.extend([0u8; 40]);
                field.extend(s2_of(magnitudes, pq_sig_len - 41));
                field
            };
            vec![
                ("s2 runs out at a coefficient's first byte", with_s2(&[768_usize; 333])),
                (
                    "s2 runs out inside a run of zeros",
                    with_s2(&[vec![768_usize; 8], vec![640_usize; 348]].concat()),
                ),
            ]
        };
        for (what, field) in fields {
            let blob = [&field[..], &genuine[pq_sig_len..]].concat();
            assert_eq!(
                verify(tag, key, msg, &blob),
                Err(HybridFault::Signature),
                "tag {tag}: {what}"
            );
        }
    }
}

/// `comp_decode`'s walk of an FN-DSA-512 `s2` field, by position (`fn-dsa`
/// 0.4.0, low bit first): each of the 512 coefficients' start — its sign
/// bit — with its magnitude (seven low bits, then 128 per zero before the
/// stop bit), and the bit just past the last; `None` where the field runs
/// out first.
fn s2_walk(s2: &[u8]) -> Option<(Vec<(usize, usize)>, usize)> {
    let bit = |at: usize| s2.get(at / 8).map(|&byte| usize::from((byte >> (at % 8)) & 1));
    let mut coefficients = Vec::with_capacity(512);
    let mut at = 0;
    for _ in 0..512 {
        let start = at;
        let mut magnitude =
            (1..8).map(|b| Some(bit(start + b)? << (b - 1))).sum::<Option<usize>>()?;
        at += 8;
        while bit(at)? == 0 {
            magnitude += 128;
            at += 1;
        }
        coefficients.push((start, magnitude));
        at += 1;
    }
    Some((coefficients, at))
}

/// THE ONE-ENCODING DOORS THE BIT-0 SWEEP CANNOT REACH: four second
/// encodings of a genuine post-quantum field, each of which a decoder lax in
/// exactly one check would read as the very values the genuine field holds —
/// so that tag would verify two blobs for one signature with every golden
/// green: ML-DSA-65's hint with two of one polynomial's indices swapped and
/// with its first index repeated (FIPS 204's HintBitUnpack: strictly
/// increasing); the FN-DSA-512 preview's `s2` with a zero coefficient's sign
/// bit set (`comp_decode`'s "-0") and with the first bit past its last
/// coefficient set (its unused bits). `PqVerifier::verify` refuses each.
/// `the_pq_half_refuses_each_low_bit_near_miss_where_a_decoder_decides`
/// flips bit 0 alone, which reaches none of the four: a flipped hint index
/// moves the hint, which the arithmetic refuses under any decoder, and
/// `comp_decode` reads low bit first, so the unused bits are the last data
/// byte's HIGH bits and a sign bit sits at bit 0 only where a coefficient
/// starts on a byte.
#[test]
fn the_pq_half_refuses_a_second_encoding_of_a_genuine_field() {
    let msg = b"the entry frame";

    // Tag 1: the hint is the field's last ω + k = 55 + 6 bytes, its cuts the
    // last 6.
    let signer1 = HybridSigner::from_seed(TAG_MLDSA65_ED25519, &[0x42; 32]).unwrap();
    let half = PqVerifier::decode(signer1.public_key()).expect("a derived key decodes");
    let pq_sig_len = signer1.public_key().sig_alg_row().pq_sig_len;
    let field = signer1.sign_with_rng(&mut SeededRng06::new([7; 32]), msg)[..pq_sig_len].to_vec();
    assert!(half.verify(msg, &field), "the premise: tag 1's field verifies");
    let (indices_at, cuts_at) = (pq_sig_len - 61, pq_sig_len - 6);
    let used = usize::from(field[pq_sig_len - 1]);
    assert!(used < 55, "the premise: the hint leaves an index slot unused");
    let (poly, first) = (0..6)
        .map(|i| (i, if i == 0 { 0 } else { usize::from(field[cuts_at + i - 1]) }))
        .find(|&(i, first)| usize::from(field[cuts_at + i]) >= first + 2)
        .expect("the premise: some polynomial's hint holds two indices");
    let mut swapped = field.clone();
    swapped.swap(indices_at + first, indices_at + first + 1);
    let mut repeated = field.clone();
    repeated.copy_within(indices_at + first + 1..indices_at + used, indices_at + first + 2);
    repeated[indices_at + first + 1] = repeated[indices_at + first];
    for cut in &mut repeated[cuts_at + poly..] {
        *cut += 1;
    }
    assert!(!half.verify(msg, &swapped), "tag 1: two of a polynomial's hint indices swapped");
    assert!(!half.verify(msg, &repeated), "tag 1: a polynomial's first hint index repeated");
    let key = signer1.public_key();
    assert!(fips204_verifies(key, msg, &field), "the premise: `fips204` verifies the field");
    for second in [&swapped, &repeated] {
        assert!(!fips204_verifies(key, msg, second), "`fips204` refuses the second encoding");
    }

    // Tag 3: the first stream that signs with a zero coefficient and ends
    // mid-byte.
    let signer3 = HybridSigner::from_seed(TAG_FNDSA512_PREVIEW_ED25519, &[0x42; 32]).unwrap();
    let half = PqVerifier::decode(signer3.public_key()).expect("a derived key decodes");
    let pq_sig_len = signer3.public_key().sig_alg_row().pq_sig_len;
    let (field, zero_at, end) = (0..=u8::MAX)
        .find_map(|n| {
            let field =
                signer3.sign_with_rng(&mut SeededRng06::new([n; 32]), msg)[..pq_sig_len].to_vec();
            let (coefficients, end) = s2_walk(&field[41..])?;
            let &(zero_at, _) = coefficients.iter().find(|&&(_, magnitude)| magnitude == 0)?;
            (end % 8 != 0).then_some((field, zero_at, end))
        })
        .expect("the premise: a stream signs with a zero coefficient, ending mid-byte");
    assert!(half.verify(msg, &field), "the premise: tag 3's field verifies");
    for (at, what) in [
        (zero_at, "a zero coefficient's sign bit set"),
        (end, "the first unused bit set"),
    ] {
        let mut near = field.clone();
        near[41 + at / 8] |= 1 << (at % 8);
        assert!(!half.verify(msg, &near), "tag 3: {what}");
    }
}

/// THE FN-DSA SIGNATURE'S HEADER BYTE, AT EVERY VALUE: a genuine tag-3 field
/// with its header byte — `0x30 + logn`, `0x39` at degree 512 — set to each
/// of the 256 values verifies under `0x39` alone. The low-bit sweep reaches
/// one wrong value, `0x38`, whose degree nibble is wrong; a decoder that read
/// the degree nibble alone would refuse that one and admit the fifteen
/// headers whose high nibble differs — fifteen second encodings of every
/// genuine signature, a one-encoding door no bit-0 flip and no second
/// encoding of `s2` reaches.
#[test]
fn the_pq_half_refuses_every_fn_dsa_signature_header_byte_but_0x39() {
    let msg = b"the entry frame";
    let signer3 = HybridSigner::from_seed(TAG_FNDSA512_PREVIEW_ED25519, &[0x42; 32]).unwrap();
    let half = PqVerifier::decode(signer3.public_key()).expect("a derived key decodes");
    let pq_sig_len = signer3.public_key().sig_alg_row().pq_sig_len;
    let field = signer3.sign_with_rng(&mut SeededRng06::new([7; 32]), msg)[..pq_sig_len].to_vec();
    assert_eq!(field[0], 0x39, "the premise: fn-dsa 0.4.0's degree-512 signature header byte");
    for header in 0..=u8::MAX {
        let mut near = field.clone();
        near[0] = header;
        assert_eq!(half.verify(msg, &near), header == 0x39, "header {header:#04x}");
    }
}

/// ML-DSA-65's `z`, AT THE BOUND THE POST-QUANTUM HALF'S UNFORGEABILITY
/// RESTS ON — FIPS 204 Verify's ‖z‖∞ < γ1 − β, γ1 = 2^19 and β = τ·η = 196,
/// which `ml-dsa` 0.1.3 checks in its sigDecode — and at the ends of its
/// 20-bit range: a genuine tag-1 field with its first or its last `z`
/// coefficient re-encoded at γ1 − β − 1 still decodes, and at γ1 − β does
/// not, on the positive side and the negative alike; re-encoded as 0
/// (z = γ1) or as 2^20 − 1 (z = −(γ1 − 1): every bit `BitUnpack` reads set,
/// the value its `assert!` admits last) it is refused without a panic.
/// Behind a genuine Ed25519 half, which any key holder makes, [`verify`]
/// answers `Signature` to every one — past the bound at the decode, within
/// it at the arithmetic. Every other field the suite hands this decoder
/// keeps the genuine `z`, and every golden, round trip and differential
/// signs within the bound, so nothing else holds this edge: a bump of
/// `ml-dsa` that loosened or moved the bound, or a move of the
/// `module-lattice` (the unpack's mask) or `ctutils` (the bound's
/// comparison) it runs on, fails here — or panics here, rather than in a
/// key holder's session request.
#[test]
fn the_pq_half_refuses_an_ml_dsa_z_at_its_bound_and_its_range_ends() {
    const GAMMA1: u32 = 1 << 19;
    const BOUND: u32 = GAMMA1 - 196;
    let msg = b"the entry frame";
    let signer1 = HybridSigner::from_seed(TAG_MLDSA65_ED25519, &[0x42; 32]).unwrap();
    let key = signer1.public_key();
    let half = PqVerifier::decode(key).expect("a derived key decodes");
    let pq_sig_len = key.sig_alg_row().pq_sig_len;
    let genuine = signer1.sign_with_rng(&mut SeededRng06::new([7; 32]), msg);
    assert_eq!(verify(TAG_MLDSA65_ED25519, key, msg, &genuine), Ok(()), "the premise");
    // `z` is the five 640-byte polynomials between the 48-byte c̃ and the
    // 61-byte hint: 1,280 coefficients, two to every five bytes, 20 bits
    // each, little-endian, each encoded as γ1 − z.
    let z_at = pq_sig_len - (55 + 6) - 5 * 640;
    assert_eq!(z_at, 48, "the premise: c̃ is ML-DSA-65's 48 bytes");
    let with_z = |i: usize, encoded: u32| {
        let mut field = genuine[..pq_sig_len].to_vec();
        let (at, shift) = (z_at + 5 * (i / 2), 20 * (i % 2));
        let mut word = [0u8; 8];
        word[..5].copy_from_slice(&field[at..at + 5]);
        let x =
            (u64::from_le_bytes(word) & !(0xF_FFFF_u64 << shift)) | (u64::from(encoded) << shift);
        field[at..at + 5].copy_from_slice(&x.to_le_bytes()[..5]);
        field
    };
    for i in [0, 1279] {
        for (encoded, decodes, what) in [
            (GAMMA1 - (BOUND - 1), true, "γ1 − β − 1"),
            (GAMMA1 - BOUND, false, "γ1 − β"),
            (GAMMA1 + (BOUND - 1), true, "−(γ1 − β − 1)"),
            (GAMMA1 + BOUND, false, "−(γ1 − β)"),
            (0, false, "γ1, the range's top"),
            ((1 << 20) - 1, false, "−(γ1 − 1), every bit set"),
        ] {
            let field = with_z(i, encoded);
            assert_ne!(field[..], genuine[..pq_sig_len], "the premise: z[{i}] = {what} moves it");
            let enc = <&EncodedSignature<MlDsa65>>::try_from(&field[..]).expect("the row's width");
            assert_eq!(
                ml_dsa::Signature::<MlDsa65>::decode(enc).is_some(),
                decodes,
                "z[{i}] = {what}"
            );
            assert!(!half.verify(msg, &field), "z[{i}] = {what}");
            assert!(!fips204_verifies(key, msg, &field), "`fips204`, z[{i}] = {what}");
            let blob = [&field[..], &genuine[pq_sig_len..]].concat();
            assert_eq!(
                verify(TAG_MLDSA65_ED25519, key, msg, &blob),
                Err(HybridFault::Signature),
                "z[{i}] = {what}"
            );
        }
    }
}

/// THE ED25519 HALF IS `verify_strict`'s (AUTH-4.32), AGAINST A LOW-ORDER
/// KEY: each of the eight low-order Ed25519 halves is a point, which
/// [`key_decodes`] admits — as the decode admits a non-canonical encoding,
/// the identity's `y` written past p — and under each, beside either tag's
/// genuine post-quantum half, a blob whose post-quantum field the signer
/// made over a message and whose Ed25519 field is a forgery the cofactorless
/// check passes over that message — `S` = 0 and an `R` of low order, found
/// by that very check — answers `Signature`. A non-strict Ed25519 verify
/// passes every one, and the hybrid would stand on its post-quantum half
/// alone; the courtesy's `true` is a decode's, not a signature's.
#[test]
fn a_low_order_ed25519_half_verifies_no_forgery() {
    use ed25519_dalek::Verifier as _;
    let low_order = LOW_ORDER.map(bytes32);
    let points: Vec<EdVerifyingKey> = low_order
        .iter()
        .map(|a| EdVerifyingKey::from_bytes(a).expect("the premise: each encodes a point"))
        .collect();
    for (i, point) in points.iter().enumerate() {
        assert!(point.is_weak(), "the premise: encoding {i} is of low order");
        assert!(
            points[..i].iter().all(|other| other.to_edwards() != point.to_edwards()),
            "the premise: encoding {i} is a point the ones before it are not"
        );
    }
    // ZIP-215 decodes a non-canonical encoding too: 2^255 − 18 is y = 1
    // written past p, the identity's second encoding.
    let past_p = bytes32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    for tag in [TAG_MLDSA65_ED25519, TAG_FNDSA512_PREVIEW_ED25519] {
        let signer = HybridSigner::from_seed(tag, &[0x42; 32]).unwrap();
        let key = signer.public_key();
        let pq_sig_len = key.sig_alg_row().pq_sig_len;
        let second =
            PublicKey::from_halves(key.alg(), key.pq_half(), &past_p).expect("the row's widths");
        assert!(
            decode_ed25519_half(&second)
                .is_some_and(|vk| vk.to_edwards() == points[0].to_edwards())
                && key_decodes(&second),
            "tag {tag}: the decode admits the identity's non-canonical encoding, y = 1 past p"
        );
        for (a, point) in low_order.iter().zip(&points) {
            let weak =
                PublicKey::from_halves(key.alg(), key.pq_half(), a).expect("the row's widths");
            assert!(
                key_decodes(&weak),
                "tag {tag}: the Ed25519 half {a:02x?} is a point, so the courtesy admits it"
            );
            let (msg, forged) = (0..64)
                .map(|n| format!("the entry frame {n}").into_bytes())
                .find_map(|msg| {
                    let forged = low_order
                        .iter()
                        .map(|r| {
                            let mut sig = [0u8; 64];
                            sig[..32].copy_from_slice(r);
                            sig
                        })
                        .find(|sig| {
                            point.verify(&msg, &ed25519_dalek::Signature::from_bytes(sig)).is_ok()
                        })?;
                    Some((msg, forged))
                })
                .expect("the premise: the cofactorless check passes a forgery");
            let mut blob = signer.sign_with_rng(&mut SeededRng06::new([7; 32]), &msg);
            blob[pq_sig_len..].copy_from_slice(&forged);
            assert_eq!(
                verify(tag, &weak, &msg, &blob),
                Err(HybridFault::Signature),
                "tag {tag}, the Ed25519 half {a:02x?}"
            );
        }
    }
}

/// THE ED25519 HALF IS `verify_strict`'s, AGAINST AN UNREDUCED SCALAR: a
/// genuine blob whose Ed25519 `S` is raised by the group order ℓ — the same
/// scalar mod ℓ, so a second encoding of one signature — answers `Signature`
/// under both tags. A verify that admitted unreduced scalars
/// (`ed25519-dalek`'s `legacy_compatibility`, which a feature anywhere in a
/// build unifies in) passes it, and one signed frame would carry two blobs.
#[test]
fn an_ed25519_s_raised_by_the_group_order_is_refused() {
    // ℓ = 2^252 + 27742317777372353535851937790883648493, little-endian.
    const ELL: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let msg = b"the entry frame";
    for tag in [TAG_MLDSA65_ED25519, TAG_FNDSA512_PREVIEW_ED25519] {
        let signer = HybridSigner::from_seed(tag, &[0x42; 32]).unwrap();
        let mut blob = signer.sign_with_rng(&mut SeededRng06::new([7; 32]), msg);
        let s_at = blob.len() - 32;
        let mut carry = 0u16;
        for (byte, ell) in blob[s_at..].iter_mut().zip(ELL) {
            let sum = u16::from(*byte) + u16::from(ell) + carry;
            *byte = sum as u8;
            carry = sum >> 8;
        }
        assert!(
            carry == 0 && blob[blob.len() - 1] & 0xe0 == 0,
            "tag {tag}: the premise, S + ℓ is below 2^253 — a scalar whose top three bits are \
             clear, which the legacy check admits"
        );
        assert_eq!(
            verify(tag, signer.public_key(), msg, &blob),
            Err(HybridFault::Signature),
            "tag {tag}"
        );
    }
}

/// The Ed25519 signature (`r_point`, k·a + `r`) over `msg` by `ed`'s holder.
///
/// It is what RFC 8032's signer makes where `r_point` is r·B; its key's
/// holder, and nobody else, can make it over any other point too. The second
/// answer is what is left of the plain equation, R + k·A − S·B: the identity
/// where it holds, and a point of small order where only the equation
/// multiplied by 8 does.
fn signed_over(
    ed: &ed25519_dalek::SigningKey,
    msg: &[u8],
    r_point: EdwardsPoint,
    r: Scalar,
) -> ([u8; 64], EdwardsPoint) {
    use sha2::{Digest as _, Sha512};
    let (r_bytes, a) = (r_point.compress().to_bytes(), ed.verifying_key());
    let hashed = Sha512::new().chain_update(r_bytes).chain_update(a.as_bytes()).chain_update(msg);
    let k = Scalar::from_bytes_mod_order_wide(&hashed.finalize().into());
    let s = k * ed.to_scalar() + r;
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_bytes);
    sig[32..].copy_from_slice(&s.to_bytes());
    (sig, r_point + k * a.to_edwards() - EdwardsPoint::mul_base(&s))
}

/// THE EQUATION WITHOUT THE COFACTOR, UNDER A SOUND KEY (SIGNED-OPS-1033):
/// RFC 8032 section 5.1.7 lets a verifier multiply its equation by 8, and
/// then a signature whose `R` is off by a point of small order passes. The
/// key's holder makes one for each of the seven such points, under both tags
/// and beside a genuine post-quantum half; each passes that equation, fails
/// the plain one, and answers `Signature`. The same making with nothing added
/// to `R` verifies, so the added point is all that is refused. `R` itself is
/// of large order in each, so the small-order check refuses none of them.
#[test]
fn an_ed25519_signature_good_only_times_the_cofactor_is_refused() {
    let msg = b"the entry frame";
    for tag in [TAG_MLDSA65_ED25519, TAG_FNDSA512_PREVIEW_ED25519] {
        let signer = HybridSigner::from_seed(tag, &[0x42; 32]).unwrap();
        let ed = signer.ed25519_signing_key().0;
        assert!(!ed.verifying_key().is_weak(), "the premise: a sound key");
        let genuine = signer.sign_with_rng(&mut SeededRng06::new([7; 32]), msg);
        let r = Scalar::from(0x5eed_u64);
        for (i, small) in EIGHT_TORSION.into_iter().enumerate() {
            let r_point = EdwardsPoint::mul_base(&r) + small;
            assert!(!r_point.is_small_order(), "the premise: `R` is of large order");
            let (ed_sig, left) = signed_over(&ed, msg, r_point, r);
            assert!(left.is_small_order(), "the premise: it passes the equation times 8");
            assert_eq!(left.is_identity(), i == 0, "the premise: the plain one, point {i}");
            let mut blob = genuine.clone();
            blob[genuine.len() - 64..].copy_from_slice(&ed_sig);
            let expected = if i == 0 { Ok(()) } else { Err(HybridFault::Signature) };
            assert_eq!(verify(tag, signer.public_key(), msg, &blob), expected, "tag {tag}, {i}");
        }
    }
}

/// AN `R` OF SMALL ORDER, UNDER A SOUND KEY (SIGNED-OPS-1033): the key's
/// holder signs over each of the eight points of small order as `R`, under
/// both tags and beside a genuine post-quantum half, and each answers
/// `Signature`. The one over the identity passes the plain equation, and
/// `ed25519-dalek`'s own lenient `verify` with it, so the check of `R`'s
/// order alone refuses it.
#[test]
fn an_ed25519_signature_whose_r_is_of_small_order_is_refused() {
    use ed25519_dalek::Verifier as _;
    let msg = b"the entry frame";
    for tag in [TAG_MLDSA65_ED25519, TAG_FNDSA512_PREVIEW_ED25519] {
        let signer = HybridSigner::from_seed(tag, &[0x42; 32]).unwrap();
        let ed = signer.ed25519_signing_key().0;
        assert!(!ed.verifying_key().is_weak(), "the premise: a sound key");
        let genuine = signer.sign_with_rng(&mut SeededRng06::new([7; 32]), msg);
        for (i, small) in EIGHT_TORSION.into_iter().enumerate() {
            let (ed_sig, left) = signed_over(&ed, msg, small, Scalar::ZERO);
            assert!(left.is_small_order(), "the premise: it passes the equation times 8");
            let lenient = ed.verifying_key().verify(msg, &ed_sig.into()).is_ok();
            assert_eq!((left.is_identity(), lenient), (i == 0, i == 0), "the premise, point {i}");
            let mut blob = genuine.clone();
            blob[genuine.len() - 64..].copy_from_slice(&ed_sig);
            assert_eq!(
                verify(tag, signer.public_key(), msg, &blob),
                Err(HybridFault::Signature),
                "tag {tag}, point {i}"
            );
        }
    }
}

/// THE ROW CHECK, over every value a marker tag can take: a blob its own
/// signer made verifies under the key's own row's tag alone, and every
/// other tag — another row's, or one no row names — answers `WrongRow`,
/// ahead of any judgement of the blob's width: so does every blob of a wrong
/// width (one byte short, one byte long, the Ed25519 field alone, one byte
/// shorter than that, empty), each of which, under the key's own tag,
/// answers `Malformed`.
#[test]
fn every_tag_but_the_keys_own_answers_wrong_row() {
    let seed = [0x42u8; 32];
    let msg = b"the entry frame";
    for own in [TAG_MLDSA65_ED25519, TAG_FNDSA512_PREVIEW_ED25519] {
        let signer = HybridSigner::from_seed(own, &seed).unwrap();
        let sig = signer.sign_with_rng(&mut SeededRng06::new([7; 32]), msg);
        let long = [&sig[..], &[0u8]].concat();
        let blobs: [(&[u8], Result<(), HybridFault>); 6] = [
            (&sig[..], Ok(())),
            (&sig[1..], Err(HybridFault::Malformed)),
            (&long[..], Err(HybridFault::Malformed)),
            (&sig[sig.len() - 64..], Err(HybridFault::Malformed)),
            (&sig[..63], Err(HybridFault::Malformed)),
            (&[], Err(HybridFault::Malformed)),
        ];
        for tag in 0..=u8::MAX {
            for (blob, under_own) in blobs {
                let expected = if tag == own { under_own } else { Err(HybridFault::WrongRow) };
                assert_eq!(
                    verify(tag, signer.public_key(), msg, blob),
                    expected,
                    "tag {tag} against a tag-{own} key, a {}-byte blob",
                    blob.len()
                );
            }
        }
    }
}

/// The verify's refusal is an ERROR a caller propagates with `?` into
/// its own error type, and its text does not guess which half failed.
#[test]
fn a_verify_refusal_propagates_as_an_error() {
    fn propagate(
        r: Result<(), HybridFault>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        r?;
        Ok(())
    }
    for fault in [HybridFault::WrongRow, HybridFault::Malformed, HybridFault::Signature] {
        let e = propagate(Err(fault)).expect_err("a refusal propagates");
        assert_eq!(e.to_string(), fault.to_string());
    }
    let signature = HybridFault::Signature.to_string();
    assert!(!signature.contains("Ed25519") && !signature.contains("post-quantum"), "{signature}");
}
