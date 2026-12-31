use super::*;
use crate::hooks::{Seed, SeededRng06};
use crate::{TAG_FNDSA512_PREVIEW_ED25519, TAG_MLDSA65_ED25519};

/// Returns `b` in lowercase hex, two digits a byte.
///
/// It is skep-util's `json::hex_string`'s output, which skep-core's codec
/// writes with, and the spelling
/// [`private_key_material_prints_none_of_itself`] looks for.
fn hex_string(b: &[u8]) -> String {
    b.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Checks that private-key material prints none of itself.
///
/// `{:?}` — what a log line, an assertion's message or a panic carries —
/// of `HalfSeeds`, a `HybridSigner` of either tag and the Ed25519 half it
/// hands out holds neither the seed, nor a half seed, nor the Ed25519
/// signing key, nor the FN-DSA signing key the tag-3 signer stores as
/// bytes, and of the fixtures' `SeededRng06` and `Seed` holds no seed, in
/// the decimal list a derived `Debug` prints or in hex. The hand-written
/// impls are all that stands between a `#[derive(Debug)]` and a
/// production key's ξ in a log.
#[test]
fn private_key_material_prints_none_of_itself() {
    let seed = [0x42u8; 32];
    let leaks = |printed: &str, secret: &[u8]| {
        printed.contains(&format!("{secret:?}")) || printed.contains(&hex_string(secret))
    };
    for tag in [TAG_MLDSA65_ED25519, TAG_FNDSA512_PREVIEW_ED25519] {
        let halves = derive_half_seeds(tag, &seed).unwrap();
        let signer = HybridSigner::from_seed(tag, &seed).unwrap();
        let mut secrets = vec![
            seed.to_vec(),
            halves.ed25519.to_vec(),
            halves.pq.to_vec(),
            signer.ed.to_bytes().to_vec(),
        ];
        if let PqSigner::FnDsa512Preview(sk) = &signer.pq {
            secrets.push(sk.to_vec());
        }
        let half = signer.ed25519_signing_key();
        for printed in [format!("{halves:?}"), format!("{signer:?}"), format!("{half:?}")] {
            for secret in &secrets {
                assert!(
                    !leaks(&printed, &secret[..]),
                    "tag {tag} prints private-key material: {printed}"
                );
            }
        }
    }
    for printed in
        [format!("{:?}", SeededRng06::new(seed)), format!("{:?}", Seed::from_bytes(&seed))]
    {
        assert!(!leaks(&printed, &seed[..]), "a fixture hook prints its seed: {printed}");
    }
}

/// Checks the PQ half on its own card.
///
/// `PqSigner::keygen` makes the public key's first half and
/// `PqSigner::sign_into` writes the blob's first field — the key pin and
/// the blob, the PQ half then the Ed25519 one — so `HybridSigner`
/// composes the two halves and holds no tag's arithmetic itself.
#[test]
fn the_pq_half_makes_the_keys_first_half_and_the_blobs_first_field() {
    let seed = [0x42u8; 32];
    let msg = b"the entry frame";
    for tag in [TAG_MLDSA65_ED25519, TAG_FNDSA512_PREVIEW_ED25519] {
        let signer = HybridSigner::from_seed(tag, &seed).unwrap();
        let halves = derive_half_seeds(tag, &seed).unwrap();
        let (pq, pq_pk) = PqSigner::keygen(Rule::of(tag).unwrap(), &halves.pq);
        assert_eq!(
            &pq_pk[..],
            signer.public_key().pq_half(),
            "tag {tag}: the key's first half"
        );
        let blob = signer.sign_with_rng(&mut SeededRng06::new([7; 32]), msg);
        let pq_sig_len = signer.public_key().sig_alg_row().pq_sig_len;
        let mut pq_sig = vec![0u8; pq_sig_len];
        pq.sign_into(&mut SeededRng06::new([7; 32]), msg, &mut pq_sig);
        assert_eq!(&blob[..pq_sig_len], &pq_sig[..], "tag {tag}: the blob's first field");
    }
}

/// Checks that `PqSigner::sign_into` writes its rule's width or nothing.
///
/// Handed a field one byte short or one byte long of the row's
/// post-quantum width, either tag's half panics where it writes — the
/// ML-DSA-65 copy, `fn-dsa`'s own width assertion — rather than fill part
/// of it: a row its pinned crate disagreed with makes `sign` panic, never
/// a blob.
#[test]
fn the_pq_half_refuses_a_field_of_any_width_but_its_rules() {
    let msg = b"the entry frame";
    for tag in [TAG_MLDSA65_ED25519, TAG_FNDSA512_PREVIEW_ED25519] {
        let halves = derive_half_seeds(tag, &[0x42; 32]).unwrap();
        let (pq, _) = PqSigner::keygen(Rule::of(tag).unwrap(), &halves.pq);
        let pq_sig_len = SigAlgRow::of_tag(tag).unwrap().pq_sig_len;
        for len in [pq_sig_len - 1, pq_sig_len + 1] {
            let written = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                pq.sign_into(&mut SeededRng06::new([7; 32]), msg, &mut vec![0u8; len]);
            }));
            assert!(written.is_err(), "tag {tag}: a {len}-byte field was signed into");
        }
    }
}

/// Checks `sign`'s draws, as its doc states them.
///
/// Tag 1 draws nothing — a stream handed to it is where it began, and two
/// `sign`s over one message are byte-equal — while tag 3 draws a fresh
/// per-signature seed from the OS at every `sign`: two blobs'
/// post-quantum fields differ (two 40-byte OS draws agree once in
/// 2^320), their Ed25519 fields agree (Ed25519 signs deterministically),
/// and both verify. A signer that drew tag 3's seed from anything fixed
/// would make the two equal.
#[test]
fn sign_draws_nothing_under_tag_1_and_a_fresh_os_seed_under_tag_3() {
    let msg = b"the entry frame";
    for tag in [TAG_MLDSA65_ED25519, TAG_FNDSA512_PREVIEW_ED25519] {
        let signer = HybridSigner::from_seed(tag, &[0x42; 32]).unwrap();
        let mut stream = SeededRng06::new([7; 32]);
        let _ = signer.sign_with_rng(&mut stream, msg);
        let untouched = rand_core_06::RngCore::next_u64(&mut stream)
            == rand_core_06::RngCore::next_u64(&mut SeededRng06::new([7; 32]));
        assert_eq!(untouched, tag == TAG_MLDSA65_ED25519, "tag {tag}: what its signing drew");
        let (first, second) = (signer.sign(msg), signer.sign(msg));
        for blob in [&first, &second] {
            assert_eq!(crate::verify(tag, signer.public_key(), msg, blob), Ok(()), "tag {tag}");
        }
        let pq_sig_len = signer.public_key().sig_alg_row().pq_sig_len;
        assert_eq!(
            first[pq_sig_len..],
            second[pq_sig_len..],
            "tag {tag}: Ed25519 signs deterministically"
        );
        assert_eq!(
            first[..pq_sig_len] == second[..pq_sig_len],
            tag == TAG_MLDSA65_ED25519,
            "tag {tag}: the post-quantum field repeats under tag 1 alone"
        );
    }
}

/// Checks what a dropped signer wipes, as [`HybridSigner`]'s doc states it.
///
/// Each type's `ZeroizeOnDrop` is read off in this very build: the
/// Ed25519 signing key, the FN-DSA key each tag-3 signature decodes, the
/// stored FN-DSA encoding it decodes from, the ML-DSA-65 key and the KDF's
/// half seeds wipe themselves; the KDF's working state does not —
/// Extract's HMAC, which buffers a copy of the seed, the `Output` the PRK
/// and each Expand's block are held in, and the `Hkdf` keyed by the PRK —
/// the KDF's part of the residue the doc names, the key libraries' part
/// sitting in call frames no probe of a type can see. A feature line or a
/// derive that moves any of the eight, or a key field the signer holds
/// whose type moves — each read off the signer's own field below — fails
/// here, so the doc moves with it.
#[test]
fn a_dropped_signer_wipes_both_keys_and_the_half_seeds_but_not_the_kdf_state() {
    use std::marker::PhantomData;
    use zeroize::ZeroizeOnDrop;
    /// `Probe::<T>::WIPES` is `true` exactly where `T: ZeroizeOnDrop`.
    ///
    /// The inherent const, which path resolution prefers, exists only
    /// then, and the trait's `false` answers everywhere else.
    struct Probe<T>(PhantomData<T>);
    trait Unwiped {
        const WIPES: bool = false;
    }
    impl<T> Unwiped for Probe<T> {}
    impl<T: ZeroizeOnDrop> Probe<T> {
        const WIPES: bool = true;
    }
    // Each private key type the signer holds, read off a signer's own
    // field — the Ed25519 key and the ML-DSA-65 key off a tag-1 signer, the
    // stored FN-DSA encoding off a tag-3 one: a field typed otherwise fails
    // to compile here, so the probes below ask about the types it holds.
    let signer1 = HybridSigner::from_seed(TAG_MLDSA65_ED25519, &[0x42; 32]).unwrap();
    let _: &EdSigningKey = &signer1.ed;
    let _: &ml_dsa::SigningKey<MlDsa65> = match &signer1.pq {
        PqSigner::MlDsa65(key) => key,
        PqSigner::FnDsa512Preview(_) => panic!("tag 1 holds ML-DSA-65's signing key"),
    };
    let signer3 = HybridSigner::from_seed(TAG_FNDSA512_PREVIEW_ED25519, &[0x42; 32]).unwrap();
    let _: &Zeroizing<Vec<u8>> = match &signer3.pq {
        PqSigner::FnDsa512Preview(stored) => stored,
        PqSigner::MlDsa65(_) => panic!("tag 3 stores its FN-DSA key as bytes"),
    };
    assert_eq!(
        [
            Probe::<EdSigningKey>::WIPES,
            Probe::<SigningKeyStandard>::WIPES,
            Probe::<Zeroizing<Vec<u8>>>::WIPES,
            Probe::<ml_dsa::SigningKey<MlDsa65>>::WIPES,
            Probe::<crate::kdf::HalfSeeds>::WIPES,
            Probe::<hkdf::HkdfExtract<sha2::Sha256>>::WIPES,
            Probe::<sha2::digest::Output<sha2::Sha256>>::WIPES,
            Probe::<hkdf::Hkdf<sha2::Sha256>>::WIPES,
        ],
        [true, true, true, true, true, false, false, false],
        "wiped on drop: the Ed25519 key, the decoded FN-DSA key and its stored encoding, the \
         ML-DSA-65 key and the half seeds; not the KDF's working state — Extract's HMAC with \
         its copy of the seed, the `Output` the PRK and each Expand's block are held in, the \
         `Hkdf` keyed by the PRK — which no crate in this build overwrites: `HybridSigner`'s \
         doc"
    );
}

/// Checks the Ed25519 signer against RFC 8032's own keys and signatures.
///
/// Section 7.1's five cases, message lengths 0, 1, 2, 64 and 1,023: each
/// secret key put in the place of a signer's Ed25519 half makes the RFC's
/// public key, and the last 64 bytes of the blob over the RFC's message are
/// the RFC's signature, under both tags. A signer can give its key away in
/// signatures that all verify, a nonce used twice among the ways, and no
/// round trip shows that; the bytes do (SIGNED-OPS-1043).
#[test]
fn the_ed25519_half_signs_rfc_8032s_values() {
    fn unhex(s: &str) -> Vec<u8> {
        let byte = |i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digits");
        (0..s.len()).step_by(2).map(byte).collect()
    }
    let cases: Vec<[&str; 5]> = include_str!("../../tests/vectors/rfc8032-ed25519.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split(' ').collect::<Vec<_>>().try_into().expect("five fields"))
        .collect();
    let mut lengths = Vec::new();
    for [name, secret, public, message, signature] in cases {
        let message = if message == "-" { Vec::new() } else { unhex(message) };
        lengths.push(message.len());
        for tag in [TAG_MLDSA65_ED25519, TAG_FNDSA512_PREVIEW_ED25519] {
            let derived = HybridSigner::from_seed(tag, &[0x42; 32]).unwrap();
            let ed = EdSigningKey::from_bytes(&unhex(secret).try_into().expect("32 bytes"));
            let ed_pk = ed.verifying_key().to_bytes();
            assert_eq!(ed_pk[..], unhex(public), "tag {tag}, {name}: the public key");
            let key = derived.public_key();
            let public = PublicKey::from_halves(key.alg(), key.pq_half(), &ed_pk).unwrap();
            let signer = HybridSigner { ed, public, ..derived };
            let blob = signer.sign(&message);
            assert_eq!(blob[blob.len() - 64..], unhex(signature), "tag {tag}, {name}");
        }
    }
    assert_eq!(lengths, [0, 1, 2, 1023, 64], "RFC 8032 section 7.1's five cases");
}

/// What a panic said, where it said a literal, as the programs' hooks read it.
fn literal(panicked: Box<dyn std::any::Any + Send>) -> &'static str {
    panicked.downcast_ref::<&'static str>().copied().expect("the message is a literal")
}

/// Checks that a wrong blob goes to nobody, wherever it is wrong.
///
/// Under both tags one bit is spoiled between the making and the check: in
/// the first, a middle and the last byte of either half. Each `sign` stops
/// and says so, and names neither half. The signer's next `sign` stops too,
/// before it draws or makes anything; so does another signer that asks the
/// same [`Stop`], under a key of its own (SIGNED-OPS-1845).
#[test]
fn a_wrong_blob_is_handed_to_nobody_and_nothing_is_signed_after_it() {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    let msg = b"the entry frame";
    for tag in [TAG_MLDSA65_ED25519, TAG_FNDSA512_PREVIEW_ED25519] {
        let row = SigAlgRow::of_tag(tag).unwrap();
        let (cut, end) = (row.pq_sig_len, row.sig_len());
        for at in [0, cut / 2, cut - 1, cut, cut + 32, end - 1] {
            let bad = HybridSigner::from_seed(tag, &[0x42; 32]).unwrap().spoiled_at(at);
            let other = HybridSigner::from_seed(tag, &[0x43; 32]).unwrap();
            assert!(!std::ptr::eq(bad.stop, other.stop), "the premise: a suite's own stop");
            let other = HybridSigner { stop: bad.stop, ..other };
            assert_eq!(other.sign(msg).len(), end, "the premise: it signs until then");

            let said = literal(catch_unwind(AssertUnwindSafe(|| bad.sign(msg))).unwrap_err());
            assert!(
                said.contains("made a wrong signature") && said.contains("nothing was sent"),
                "tag {tag}, byte {at}: {said}"
            );
            assert!(!said.contains("Ed25519") && !said.contains("post-quantum"), "{said}");

            for signer in [&bad, &other] {
                let mut stream = SeededRng06::new([7; 32]);
                let again = catch_unwind(AssertUnwindSafe(|| signer.sign_with_rng(&mut stream, msg)));
                let said = literal(again.unwrap_err());
                assert!(said.contains("signs nothing more"), "tag {tag}, byte {at}: {said}");
                assert_eq!(
                    rand_core_06::RngCore::next_u64(&mut stream),
                    rand_core_06::RngCore::next_u64(&mut SeededRng06::new([7; 32])),
                    "tag {tag}, byte {at}: it stopped before it drew"
                );
            }
        }
    }
}

/// Checks that every signer asks the process's one [`Stop`].
///
/// So a wrong signature under one key stops the signing under every key of
/// the process, whichever thread made it.
#[test]
fn every_signer_asks_the_processs_one_stop() {
    for tag in [TAG_MLDSA65_ED25519, TAG_FNDSA512_PREVIEW_ED25519] {
        for seed in [[0x42; 32], [0x43; 32]] {
            assert!(std::ptr::eq(HybridSigner::from_seed(tag, &seed).unwrap().stop, &STOP));
        }
    }
}
