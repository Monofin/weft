use core::convert::Infallible;

use rand_core::{TryCryptoRng, TryRng};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::hashes::hmac;

/// Bytes of entropy taken from the TRNG per (re)seed: 256 bits
/// (CORE-3.1-003).
const SEED_ENTROPY_BYTES: usize = 32;
/// Bytes of nonce at instantiation: half the security strength
/// (NIST 800-90A section 8.6.7).
const SEED_NONCE_BYTES: usize = 16;
/// Generate requests between reseeds. NIST 800-90A Table 2 allows up to
/// 2^48 for HMAC_DRBG; Weft reseeds far more often.
const RESEED_INTERVAL: u64 = 1 << 16;
/// Largest single request NIST 800-90A Table 2 allows: 2^19 bits.
const MAX_REQUEST_BYTES: usize = (1 << 19) / 8;

/// Crypto_DRBG (3.1): HMAC_DRBG with SHA-256 as defined in NIST 800-90A
/// section 10.1.2 (CORE-3.1-002).
///
/// The DRBG is seeded and reseeded from the operating system's entropy
/// source, which plays the role of Crypto_TRNG (3.2), with 256 bits of
/// entropy each time (CORE-3.1-003). Nothing else in Weft reads the OS
/// entropy source (CORE-3-001, CORE-3.2-001): all random values come
/// through a `Drbg` (CORE-3.1-001).
///
/// `Drbg` implements the `rand_core` RNG traits, so it is what the key
/// generation and signing code is given.
pub struct Drbg {
    k: [u8; 32],
    v: [u8; 32],
    reseed_counter: u64,
    /// Where (re)seed entropy comes from. `None` for known-answer tests,
    /// where entropy is supplied by the caller.
    trng: Option<fn(&mut [u8])>,
}

impl Zeroize for Drbg {
    fn zeroize(&mut self) {
        self.k.zeroize();
        self.v.zeroize();
    }
}

impl Drop for Drbg {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Drbg {}

/// Crypto_TRNG (3.2): the operating system's entropy source. Private to
/// this module (CORE-3.2-001).
fn os_trng(out: &mut [u8]) {
    // A failing OS entropy source leaves no safe way to produce random
    // values, so it is fatal.
    getrandom::fill(out).expect("operating system entropy source failed");
}

impl Drbg {
    /// A DRBG instantiated from the operating system's entropy source, with
    /// an optional personalization string.
    pub fn new(personalization: &[u8]) -> Self {
        let mut entropy = [0u8; SEED_ENTROPY_BYTES];
        let mut nonce = [0u8; SEED_NONCE_BYTES];
        os_trng(&mut entropy);
        os_trng(&mut nonce);
        let mut d = Self::instantiate(&entropy, &nonce, personalization);
        d.trng = Some(os_trng);
        entropy.zeroize();
        nonce.zeroize();
        d
    }

    /// HMAC_DRBG_Instantiate_algorithm (NIST 800-90A 10.1.2.3) with
    /// caller-supplied entropy; for known-answer tests only, as such a DRBG
    /// cannot reseed itself.
    pub fn instantiate(entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> Self {
        let mut d = Self {
            k: [0x00; 32],
            v: [0x01; 32],
            reseed_counter: 1,
            trng: None,
        };
        d.update(&[entropy, nonce, personalization]);
        d
    }

    /// HMAC_DRBG_Reseed_algorithm (10.1.2.4).
    pub fn reseed_with(&mut self, entropy: &[u8], additional: &[u8]) {
        self.update(&[entropy, additional]);
        self.reseed_counter = 1;
    }

    /// Reseeds from the operating system's entropy source.
    pub fn reseed(&mut self) {
        let trng = self
            .trng
            .expect("a DRBG with caller-supplied entropy cannot reseed itself");
        let mut entropy = [0u8; SEED_ENTROPY_BYTES];
        trng(&mut entropy);
        self.reseed_with(&entropy, &[]);
        entropy.zeroize();
    }

    /// HMAC_DRBG_Generate_algorithm (10.1.2.5). Reseeds first when the
    /// reseed interval has passed; requests larger than 800-90A allows are
    /// split.
    pub fn generate(&mut self, out: &mut [u8], additional: &[u8]) {
        for chunk in out.chunks_mut(MAX_REQUEST_BYTES) {
            if self.reseed_counter > RESEED_INTERVAL {
                self.reseed();
            }
            if !additional.is_empty() {
                self.update(&[additional]);
            }
            let mut filled = 0;
            while filled < chunk.len() {
                self.v = hmac(&self.k, &self.v);
                let n = (chunk.len() - filled).min(32);
                chunk[filled..filled + n].copy_from_slice(&self.v[..n]);
                filled += n;
            }
            self.update(&[additional]);
            self.reseed_counter += 1;
        }
    }

    /// HMAC_DRBG_Update (10.1.2.2); `provided` is the concatenation of the
    /// slices.
    fn update(&mut self, provided: &[&[u8]]) {
        let empty = provided.iter().all(|p| p.is_empty());
        for round in [0x00u8, 0x01] {
            if round == 0x01 && empty {
                break;
            }
            let mut msg = Vec::with_capacity(33 + provided.iter().map(|p| p.len()).sum::<usize>());
            msg.extend_from_slice(&self.v);
            msg.push(round);
            for p in provided {
                msg.extend_from_slice(p);
            }
            self.k = hmac(&self.k, &msg);
            msg.zeroize();
            self.v = hmac(&self.k, &self.v);
        }
    }
}

impl TryRng for Drbg {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.generate(&mut b, &[]);
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.generate(&mut b, &[]);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.generate(dst, &[]);
        Ok(())
    }
}

impl TryCryptoRng for Drbg {}
