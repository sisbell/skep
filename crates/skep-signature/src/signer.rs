//! Keygen from a seed and signing, per tag.
//!
//! The file holds [`HybridSigner`], which composes both halves into one key
//! and one blob, and `PqSigner`, which holds each tag's post-quantum keygen
//! and signature; and the two RNGs the FN-DSA preview draws through: the
//! exact bytes its keygen is fed (the KDF's half seed) and the OS draw a
//! signature's seed comes from. Compiled under `sign`, which skepd leaves
//! off, so the daemon's build holds none of it. Its own test hooks sit here,
//! beside the private fields they read, each gated on `test-hooks`.
//!
//! **Checked before it goes out** (SIGNED-OPS-1845). A blob is made in one
//! place, `HybridSigner::make`, and leaves it by one, `sign_drawing`, which
//! verifies it under the signer's own key first. One that fails goes to
//! nobody: the program stops, and signs nothing again (`Stop`).

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};

use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
use fn_dsa::{
    sign_key_size, vrfy_key_size, KeyPairGenerator, KeyPairGeneratorStandard, SigningKey as _,
    SigningKeyStandard, DOMAIN_NONE, FN_DSA_LOGN_512, HASH_ID_RAW,
};
use ml_dsa::{Keypair as _, MlDsa65, Signer as _};
use skep_identity::{PublicKey, SigAlgRow};
use zeroize::Zeroizing;

use crate::kdf::derive_half_seeds;
use crate::{verify, Rule};

/// An RNG that yields exactly the bytes it was given and then refuses.
///
/// It is what `fn-dsa` 0.4.0's keygen is fed, so that its one 32-byte draw is
/// the KDF's PQ half seed. A longer draw would be a keygen this build did not
/// pin, which derives another key from the same seed; refusing it makes that
/// loud, and the crate's root doc says when it is a new tag. It borrows the
/// bytes: this crate makes no copy of the KDF's half seed to feed the keygen
/// — the copy the keygen takes of its draw is its own, and [`HybridSigner`]'s
/// doc names it.
struct ExactBytes<'a> {
    bytes: &'a [u8],
    drawn: usize,
}

impl rand_core_06::RngCore for ExactBytes<'_> {
    fn next_u32(&mut self) -> u32 {
        rand_core_06::impls::next_u32_via_fill(self)
    }
    fn next_u64(&mut self) -> u64 {
        rand_core_06::impls::next_u64_via_fill(self)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let end = self.drawn + dest.len();
        assert!(
            end <= self.bytes.len(),
            "fn-dsa 0.4.0's keygen draws exactly {} bytes; a longer draw ({} so far) is a keygen \
             this build did not pin, and another key from the same seed: the crate's root doc \
             says when that is a new tag",
            self.bytes.len(),
            end
        );
        dest.copy_from_slice(&self.bytes[self.drawn..end]);
        self.drawn = end;
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core_06::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core_06::CryptoRng for ExactBytes<'_> {}

/// The crate's one OS RNG, fail-stop.
///
/// It is what a tag-3 signature draws its 40-byte seed from outside a seeded
/// fixture. Every draw comes from the OS (`getrandom`), so a signature's
/// seed is never a function of process state; it carries `rand_core` 0.6's
/// traits, which `fn-dsa` 0.4.0 draws through.
struct OsEntropy;

impl rand_core_06::RngCore for OsEntropy {
    fn next_u32(&mut self) -> u32 {
        rand_core_06::impls::next_u32_via_fill(self)
    }
    fn next_u64(&mut self) -> u64 {
        rand_core_06::impls::next_u64_via_fill(self)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        // Fail-stop: a signer that cannot draw OS entropy must not sign over
        // a seed from anything weaker.
        getrandom::fill(dest).expect("OS entropy unavailable");
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core_06::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core_06::CryptoRng for OsEntropy {}

/// Whether a wrong signature has been made here, after which nothing signs.
///
/// A panic ends the thread it is on, and a program may run on without that
/// thread; so what stops the program's signing is this, which each signer
/// asks before it makes a blob. It is set once and never cleared: a machine
/// that signed wrongly is not one to go on signing with, and the good
/// signature of a next try, beside the wrong one, can give a key away.
struct Stop(AtomicBool);

/// The process's one [`Stop`], which every signer of a shipped build asks.
static STOP: Stop = Stop::new();

impl Stop {
    const fn new() -> Stop {
        Stop(AtomicBool::new(false))
    }
}

/// The post-quantum half of a signer, per tag.
///
/// On this one card are both things its rule asks of it: keygen from the
/// KDF's PQ half seed (`PqSigner::keygen`) and the PQ signature
/// (`PqSigner::sign_into`).
enum PqSigner {
    /// Tag 1: `ml-dsa`'s ML-DSA-65 signing key from ξ.
    ///
    /// It is the expanded key that signs, beside the verifying key and ξ
    /// itself, which `ml-dsa` keeps in it.
    MlDsa65(ml_dsa::SigningKey<MlDsa65>),
    /// Tag 3: the FN-DSA-512 preview signing key in `fn-dsa` 0.4.0's encoding.
    ///
    /// It is `sign_key_size(FN_DSA_LOGN_512)` bytes — 1,345 at degree 9, its
    /// header byte, `f`, `g`, `F` and the hashed verifying key, which
    /// `sizes_and_timings_per_tag` pins — decoded afresh for each signature
    /// because the crate's `sign` takes `&mut self`. The decoded key wipes
    /// itself on drop (`fn-dsa`'s own), and so do these stored bytes
    /// (`Zeroizing`; see [`HybridSigner`]).
    FnDsa512Preview(Zeroizing<Vec<u8>>),
}

impl PqSigner {
    /// Runs the keygen of the post-quantum half under `rule`, from `half_seed`.
    ///
    /// `half_seed` is the KDF's PQ half seed, and the keygen is the pinned
    /// crate's own; it answers the signing half and its verifying key's
    /// encoding — the half the key pin puts first. ML-DSA-65's is
    /// `SigningKey::from_seed(ξ)`; the FN-DSA-512 preview's is `fn-dsa`
    /// 0.4.0's keygen fed `half_seed` through `ExactBytes`.
    ///
    /// # Panics
    ///
    /// Panics under tag 3 where `fn-dsa`'s keygen has not drawn all 32 bytes
    /// of `half_seed`, the check here; a longer draw is `ExactBytes`'s to
    /// refuse, inside the keygen.
    fn keygen(rule: Rule, half_seed: &[u8; 32]) -> (PqSigner, Vec<u8>) {
        match rule {
            Rule::MlDsa65Ed25519 => {
                // ξ lent as `ml-dsa`'s `&Seed` (`hybrid-array` borrows a
                // `&[u8; 32]` as a `&Array<u8, U32>`), so no second copy of it
                // is made here; `ml-dsa` keeps its own inside the key.
                let sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(half_seed.into());
                let pk = sk.verifying_key().encode();
                (PqSigner::MlDsa65(sk), pk.as_slice().to_vec())
            }
            Rule::FnDsa512PreviewEd25519 => {
                let mut rng = ExactBytes { bytes: half_seed, drawn: 0 };
                let mut sk = Zeroizing::new(vec![0u8; sign_key_size(FN_DSA_LOGN_512)]);
                let mut pk = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
                KeyPairGeneratorStandard::default().keygen(
                    FN_DSA_LOGN_512,
                    &mut rng,
                    &mut sk,
                    &mut pk,
                );
                assert_eq!(
                    rng.drawn, 32,
                    "fn-dsa 0.4.0's keygen draws the whole 32-byte half seed"
                );
                (PqSigner::FnDsa512Preview(sk), pk)
            }
        }
    }

    /// Writes the post-quantum signature over `msg` into `field`.
    ///
    /// The signature is under this half's rule, and `field` is the blob's
    /// first field, exactly this rule's width (`SigAlgRow::pq_sig_len`), the
    /// out-slice `fn-dsa`'s own `sign` takes: ML-DSA-65's deterministic
    /// variant with the empty `ctx`, drawing nothing; the FN-DSA-512
    /// preview's randomized signing with `DOMAIN_NONE` and `HASH_ID_RAW`, its
    /// per-signature seed drawn from `rng` and its key decoded from the stored
    /// bytes for this one signature (`fn-dsa`'s `sign` takes `&mut self`).
    ///
    /// # Panics
    ///
    /// Panics where `field` is of any other width, at the write — the
    /// ML-DSA-65 copy, `fn-dsa`'s own width assertion — so no blob is ever
    /// handed out at a width its crate did not sign. Such a `field` would
    /// mean the row and the pinned crate disagree, which
    /// `sizes_and_timings_per_tag` rules out.
    fn sign_into(&self, rng: &mut impl rand_core_06::CryptoRngCore, msg: &[u8], field: &mut [u8]) {
        match self {
            PqSigner::MlDsa65(sk) => field.copy_from_slice(sk.sign(msg).encode().as_slice()),
            PqSigner::FnDsa512Preview(sk_bytes) => {
                let mut sk = SigningKeyStandard::decode(sk_bytes)
                    .expect("this signer's own encoded key decodes");
                sk.sign(rng, &DOMAIN_NONE, &HASH_ID_RAW, msg, field)
                    .expect("a valid signing key signs");
            }
        }
    }
}

/// One hybrid signer: both halves derived from one seed under one tag.
///
/// Its public key is the `alg` and `key` of one key entry — one `ALGS` token
/// over one concatenated raw value (wire.md). It holds private-key material
/// and prints none of it.
///
/// **Dropping it wipes every private key it holds.** It wipes the Ed25519 key
/// (`ed25519-dalek`'s default `zeroize` feature); the ML-DSA-65 key — ξ and
/// the expanded key beside it (`ml-dsa`'s `zeroize` feature); and the stored
/// FN-DSA-512 encoding (a `Zeroizing` vector — the key each tag-3 signature
/// decodes from it wipes itself, its scratch included, `fn-dsa`'s own). The
/// half seeds [`HybridSigner::from_seed`] derives are wiped as they go out of
/// scope inside it, once each half has been handed to its keygen
/// (`HalfSeeds`).
///
/// **What is not wiped.** It is what the KDF and the three key libraries
/// compute from a secret inside a call, which each releases without
/// overwriting and this crate cannot reach. A library's `zeroize` feature
/// wipes the keys it holds; of what its calls compute from them, `ml-dsa`'s
/// wipes the SHAKE states it hashes in and the bytes it samples the secret
/// vectors from, and leaves what it squeezes otherwise. By name, the parts
/// that matter:
///
/// * At keygen, all released before `from_seed` returns. The KDF's working
///   state, released before either half's keygen runs — `hkdf` 0.12's, and
///   that of the `hmac` 0.12 and `digest` 0.10 it runs on: a copy of the
///   seed itself, as Extract's HMAC buffers it, the PRK, the HMAC state
///   keyed by it, and each Expand's output block, a copy of that half seed;
///   holding a copy of the seed, it tells no more than the seed does. Then
///   `ed25519-dalek`'s SHA-512 output over the Ed25519 half seed — the 64
///   bytes its expanded key is cut from, the expanded key itself wiping;
///   the seed ρ′ `ml-dsa` squeezes from ξ for the key's secret vectors; and
///   the copy `fn-dsa`'s keygen takes of its one 32-byte draw — the PQ half
///   seed itself — with the stream it seeds.
/// * At every signature, released as the call returns. `ed25519-dalek`'s
///   SHA-512 output again, re-derived from the Ed25519 key for each
///   signature and as good as that key, and the signature's nonce, which
///   beside the signature yields the secret scalar that signs; under tag 1,
///   `ml-dsa`'s private seed ρ″ and the masks it expands; under tag 3,
///   `fn-dsa`'s hedged per-signature seed and the sampler it seeds.
///
/// Each library's other intermediates are of the same kind, computed from
/// these and from the keys. And the caveat every wipe carries: a copy the
/// compiler makes when a value is moved is beyond any crate's reach. The
/// signer's wiping test holds the keys, the half seeds and the KDF's state to
/// the build, type by type; the libraries' own residue lives in their call
/// frames, read off their source at the versions the lock holds —
/// `ml-dsa` 0.1.3, `ed25519-dalek` 2.2.0 and `fn-dsa` 0.4.0, which
/// `tests/it/tidy.rs` holds there — and moves with them.
pub struct HybridSigner {
    ed: EdSigningKey,
    pq: PqSigner,
    public: PublicKey,
    /// What this signer asks before it signs: the process's own [`STOP`].
    stop: &'static Stop,
    /// The byte a suite has spoiled in every blob, between make and check.
    #[cfg(feature = "test-hooks")]
    spoiled: Option<usize>,
}

impl fmt::Debug for HybridSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HybridSigner(tag {}, {:?})", self.tag(), self.public)
    }
}

impl HybridSigner {
    /// Returns the signer `seed` derives under `tag`'s frozen rule.
    ///
    /// Keygen from seed: the KDF's two half seeds, the Ed25519 key from its
    /// half, the PQ key from its half by the pinned crate's own keygen
    /// (`PqSigner::keygen`), and the two public halves composed into one key
    /// by the key pin. `None` for a tag no row names or this build holds no
    /// rule for; on `Some`, the signer's [`tag`](HybridSigner::tag) is `tag`,
    /// and its key is a function of `tag` and `seed` alone — the same seed
    /// derives the same key every time, which is what lets one 64-hex seed
    /// back a key up.
    pub fn from_seed(tag: u8, seed: &[u8; 32]) -> Option<HybridSigner> {
        let row = SigAlgRow::of_tag(tag)?;
        let halves = derive_half_seeds(tag, seed)?;
        let ed = EdSigningKey::from_bytes(&halves.ed25519);
        let ed_pk = ed.verifying_key().to_bytes();
        let (pq, pq_pk) = PqSigner::keygen(Rule::of(tag)?, &halves.pq);
        let public = PublicKey::from_halves(row.token, &pq_pk, &ed_pk)
            .expect("the pinned crate's post-quantum key is the row's width");
        Some(HybridSigner {
            ed,
            pq,
            public,
            stop: &STOP,
            #[cfg(feature = "test-hooks")]
            spoiled: None,
        })
    }

    /// Returns this signer's public key.
    ///
    /// It is the `alg` and `key` of one key entry, one `ALGS` token over the
    /// two halves' concatenated raw value (wire.md).
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Returns the marker tag this signer signs under.
    ///
    /// It is its public key's row's, so the tag and the key never disagree.
    pub fn tag(&self) -> u8 {
        self.public.sig_alg_row().tag
    }

    /// TEST HOOK: returns the Ed25519 half's signing key, as a suite holds it.
    ///
    /// It has the `fuzz_support` standing: `#[doc(hidden)]`, not a stable
    /// API. The key makes the Ed25519 half of every blob this signer makes, a
    /// session's, an entry's and a record's alike; alone it opens nothing (no
    /// half opens a session alone). This crate's own tests read it (the
    /// Ed25519 half differs per tag), skepd's fixtures check that it differs
    /// from the raw seed and matches the enrolled key's Ed25519 half, and the
    /// suites' negative vector — a bare Ed25519 signature as the `sig`, the
    /// classical layout no served board admits — is made with it. Handed out
    /// as the suites' own
    /// [`Ed25519SigningKey`](crate::hooks::Ed25519SigningKey) — a copy of the
    /// half, wiped on drop as the original is — so no caller names
    /// `ed25519-dalek`'s type; and it is the one way a suite gets one, so
    /// every Ed25519 key a suite signs with is a hybrid's derived half and
    /// never a raw seed's.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn ed25519_signing_key(&self) -> crate::hooks::Ed25519SigningKey {
        crate::hooks::Ed25519SigningKey(self.ed.clone())
    }

    /// TEST HOOK: signs `msg` as `sign` does, tag 3's seed drawn from `rng`.
    ///
    /// It has the same standing. It is [`HybridSigner::sign`] with tag 3's
    /// per-signature seed drawn from `rng`, the fixtures' seeded stream, so a
    /// tag-3 golden is byte-stable (tag 1 draws nothing). The RNG comes first,
    /// as in every `sign_with_rng` a Rust caller already knows (`signature`'s
    /// `RandomizedSigner`, `fips204`'s `try_sign_with_rng`), and it is the
    /// fixtures' own stream rather than any `rand_core` 0.6 RNG, so the hook
    /// names no `rand_core` version. Compiled only under `test-hooks`, as
    /// every fixture hook here is: a shipped build signs through
    /// [`HybridSigner::sign`] alone, over the OS's draw.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn sign_with_rng(&self, rng: &mut crate::hooks::SeededRng06, msg: &[u8]) -> Vec<u8> {
        self.sign_drawing(rng, msg)
    }

    /// TEST HOOK: returns this signer with byte `at` of each blob spoiled.
    ///
    /// It has the same standing. One bit of that byte is flipped after the
    /// blob is made and before it is checked, as a machine that calculates
    /// wrongly would have it, so a suite can show what a caller does then: it
    /// sends nothing. The signer has a `Stop` of its own, so the suite's
    /// other signers sign on.
    ///
    /// # Panics
    ///
    /// Panics where `at` is past the blob's width.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn spoiled_at(self, at: usize) -> HybridSigner {
        assert!(at < self.public.sig_alg_row().sig_len(), "byte {at} is past the blob");
        let stop = Box::leak(Box::new(Stop::new()));
        HybridSigner { stop, spoiled: Some(at), ..self }
    }

    /// Signs `msg` under the tag's rule, answering the blob.
    ///
    /// The blob is the PQ signature then the Ed25519 signature over the same
    /// bytes, whichever carrier takes it: an entry's `attest`, a credential
    /// record's `sig`, a session's `sig`. Tag 1 is deterministic (FIPS 204's
    /// deterministic variant, empty `ctx`); tag 3 draws its per-signature seed
    /// from OS entropy. Whatever it draws, the blob is its row's `sig_len()`
    /// bytes and [`verify`](crate::verify) passes it under this signer's
    /// [`tag`](HybridSigner::tag) and [`public_key`](HybridSigner::public_key)
    /// over `msg` — the round trip every carrier rests on, and this signer has
    /// made it: a blob is answered only once `verify` has passed it
    /// (SIGNED-OPS-1845), so a caller has nothing left to check.
    ///
    /// # Panics
    ///
    /// Panics where the blob it made fails that check. The caller is handed
    /// no blob, so nothing can be sent under one; the blob is wiped, since a
    /// signature a fault spoiled can give the key away beside a good one over
    /// the same bytes; and from then on every `sign` in the process panics
    /// before it makes anything, on whichever thread and under whichever key,
    /// so no program that outlives the panic signs again.
    ///
    /// Panics under tag 3 where the OS refuses the draw: the draw is the
    /// crate's fail-stop OS source (`OsEntropy`), so a tag-3 signature is
    /// never made over a seed from anything weaker. Tag 1 draws nothing, so
    /// this panic is tag 3's alone.
    #[must_use = "sign returns the blob; the signer keeps no copy of it"]
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.sign_drawing(&mut OsEntropy, msg)
    }

    /// Signs `msg`, drawing tag 3's per-signature seed from `rng`.
    ///
    /// It is the one way a blob leaves this crate, over the RNG that seed is
    /// drawn from — the OS's for [`HybridSigner::sign`], a fixture's stream
    /// for the test hook `sign_with_rng` — private, so no shipped caller picks
    /// the draw. It makes the blob (`make`), verifies it under this signer's
    /// own key, and only then hands it on.
    ///
    /// # Panics
    ///
    /// As [`HybridSigner::sign`] says. Both messages are literals, so a
    /// program whose panic hook shows no formatted text shows them whole.
    fn sign_drawing(&self, rng: &mut impl rand_core_06::CryptoRngCore, msg: &[u8]) -> Vec<u8> {
        if self.stop.0.load(Ordering::SeqCst) {
            panic!(
                "this machine made a wrong signature earlier, so this program signs nothing more; \
                 nothing was sent under that signature, and none was made now"
            );
        }
        let mut blob = self.make(rng, msg);
        if verify(self.tag(), &self.public, msg, &blob).is_err() {
            self.stop.0.store(true, Ordering::SeqCst);
            panic!(
                "this machine made a wrong signature: it was checked before use and failed, and \
                 nothing was sent under it; this program signs nothing more, and the machine may \
                 be faulty"
            );
        }
        std::mem::take(&mut *blob)
    }

    /// Makes the blob over `msg`, unchecked: `sign_drawing`'s alone to call.
    ///
    /// It writes the blob at its row's width, parted where
    /// [`verify`](crate::verify) parts it: the PQ half's signature into the
    /// first field (`PqSigner::sign_into`), the Ed25519 signature into the
    /// last 64 bytes, over the same `msg`. The blob wipes on drop until the
    /// check has passed it, since a wrong one is as good as a secret.
    fn make(&self, rng: &mut impl rand_core_06::CryptoRngCore, msg: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut blob = Zeroizing::new(vec![0u8; self.public.sig_alg_row().sig_len()]);
        let (pq_field, ed_field) = blob
            .split_last_chunk_mut::<{ ed25519_dalek::SIGNATURE_LENGTH }>()
            .expect("a row's blob is its post-quantum field and the Ed25519 signature's 64 bytes");
        self.pq.sign_into(rng, msg, pq_field);
        *ed_field = self.ed.sign(msg).to_bytes();
        #[cfg(feature = "test-hooks")]
        if let Some(at) = self.spoiled {
            blob[at] ^= 1;
        }
        blob
    }
}

#[cfg(test)]
mod tests;
