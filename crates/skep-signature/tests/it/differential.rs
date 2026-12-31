//! THE TAG-1 DIFFERENTIAL: the pinned `ml-dsa` held to `fips204`, a second
//! pure-Rust FIPS 204 implementation — byte for byte in what it derives and
//! signs, over the fixed frames (`frames.rs`), and yes for yes and no for no
//! in what it verifies.

use skep_identity::{PublicKey, ALG_MLDSA65_ED25519};
use skep_signature::{derive_half_seeds, verify, HybridSigner};

use crate::frames::fixed_frames;

/// THE DIFFERENTIAL TEST for tag 1 (the PQ investigation §8.4 (4), §8.5
/// (ii)): `ml-dsa` 0.1.3's keys from ξ and its deterministic signatures are
/// byte-equal to `fips204` 0.5.2's, a second pure-Rust FIPS 204, over
/// sixteen seeds and the fifteen fixed frames — the gate every future bump
/// of the pinned crate must pass, since FIPS 204 fixes `KeyGen_internal(ξ)`
/// and the deterministic variant.
#[test]
fn tag_1_is_byte_equal_to_a_second_fips_204_implementation() {
    use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
    for i in 0..16u8 {
        let seed = [i; 32];
        let halves = derive_half_seeds(1, &seed).unwrap();
        // `ml-dsa`'s side: the PQ half of the hybrid key and its signature.
        let ours = HybridSigner::from_seed(1, &seed).unwrap();
        let our_pk = ours.public_key().pq_half().to_vec();
        // `fips204`'s side, from the same ξ.
        let (their_pk, their_sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&halves.pq);
        assert_eq!(our_pk, their_pk.clone().into_bytes().to_vec(), "seed {i}: the public key");
        for (name, frame) in fixed_frames(ALG_MLDSA65_ED25519) {
            let our_sig = ours.sign(&frame);
            let our_pq = &our_sig[..ours.public_key().sig_alg_row().pq_sig_len];
            let their_sig = their_sk.try_sign_with_seed(&[0u8; 32], &frame, &[]).unwrap();
            assert_eq!(our_pq, &their_sig[..], "seed {i}, `{name}`: the deterministic signature");
            assert!(their_pk.verify(&frame, &their_sig, &[]), "their verify of their own");
            let as_theirs: [u8; fips204::ml_dsa_65::SIG_LEN] = our_pq.try_into().unwrap();
            assert!(their_pk.verify(&frame, &as_theirs, &[]), "their verify of ours");
        }
    }
}

/// WHAT VERIFIES, BY BOTH: a genuine tag-1 field, and that field or its key
/// with one bit flipped, gets one verdict from [`verify`] and from `fips204`
/// — the genuine one a yes from both, each other a no. The flips fall on
/// every byte of the hint, and on bytes all along `c̃`, `z` and the key. Behind a genuine Ed25519 half, which signs the frame and not
/// the field, [`verify`]'s answer is the post-quantum half's own. A hint
/// written a second way and a `z` at its bound, which no single flip makes,
/// are in `src/verifier/tests.rs`, asked of `fips204` too.
#[test]
fn tag_1_verifies_what_a_second_fips_204_implementation_verifies() {
    use fips204::traits::{SerDes, Verifier};
    let signer = HybridSigner::from_seed(1, &[0x42; 32]).unwrap();
    let key = signer.public_key();
    let pq_sig_len = key.sig_alg_row().pq_sig_len;
    let (_, frame) = fixed_frames(ALG_MLDSA65_ED25519).into_iter().next().expect("a fixed frame");
    let genuine = signer.sign(&frame);
    // Both verdicts on the key and the blob, which must be one.
    let verdict = |pq_key: &[u8], blob: &[u8], what: &str| {
        let hybrid = PublicKey::from_halves(key.alg(), pq_key, key.ed25519_half())
            .expect("the row's widths");
        let ours = verify(1, &hybrid, &frame, blob).is_ok();
        let theirs = fips204::ml_dsa_65::PublicKey::try_from_bytes(pq_key.try_into().unwrap())
            .is_ok_and(|pk| pk.verify(&frame, blob[..pq_sig_len].try_into().unwrap(), &[]));
        assert_eq!(ours, theirs, "{what}: `verify` against `fips204`");
        ours
    };
    assert!(verdict(key.pq_half(), &genuine, "the genuine field"), "the premise: it verifies");
    let hint_at = pq_sig_len - (55 + 6);
    for at in (0..48).step_by(5).chain((48..hint_at).step_by(97)).chain(hint_at..pq_sig_len) {
        let mut blob = genuine.clone();
        blob[at] ^= 1 << (at % 8);
        let what = format!("byte {at} of the signature flipped");
        assert!(!verdict(key.pq_half(), &blob, &what), "{what} still verifies");
    }
    for at in (0..key.pq_half().len()).step_by(97) {
        let mut pq_key = key.pq_half().to_vec();
        pq_key[at] ^= 1 << (at % 8);
        let what = format!("byte {at} of the key flipped");
        assert!(!verdict(&pq_key, &genuine, &what), "{what} still verifies");
    }
}
