use hmac::{Hmac, KeyInit, Mac};

use crate::{Error, HASH_LEN_BYTES, PBKDF_ITERATIONS_MAX, PBKDF_ITERATIONS_MIN};

pub use sha2::{Digest, Sha256, Sha384, Sha512};

/// Crypto_Hash (3.3): SHA-256 as defined in FIPS 180-4 (CORE-3.3-001).
pub fn hash(message: &[u8]) -> [u8; HASH_LEN_BYTES] {
    Sha256::digest(message).into()
}

/// Crypto_HMAC (3.4): HMAC-SHA256 as defined in FIPS 198-1 (CORE-3.4-001).
pub fn hmac(key: &[u8], message: &[u8]) -> [u8; HASH_LEN_BYTES] {
    let mut m =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(message);
    m.finalize().into_bytes().into()
}

/// Crypto_KDF (3.8): HKDF-Extract then HKDF-Expand with HMAC-SHA256
/// (CORE-3.8-002, CORE-3.8-003), writing `out.len()` bytes.
///
/// The spec gives the output length in bits and requires a multiple of 8
/// (CORE-3.8-001); a byte slice enforces that by construction.
pub fn kdf(input_key: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), Error> {
    hkdf::Hkdf::<Sha256>::new(Some(salt), input_key)
        .expand(info, out)
        .map_err(|_| Error::InvalidLength)
}

/// Crypto_PBKDFParameterSet (3.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PbkdfParams {
    /// PBKDF2 iteration count.
    pub iterations: u32,
    /// PBKDF2 salt, 16 to 32 bytes.
    pub salt: Vec<u8>,
}

impl PbkdfParams {
    /// Checks the ranges of 3.9: CRYPTO_PBKDF_ITERATIONS_MIN <= iterations
    /// <= CRYPTO_PBKDF_ITERATIONS_MAX, and a salt of 16 to 32 bytes.
    pub fn validate(&self) -> Result<(), Error> {
        if !(PBKDF_ITERATIONS_MIN..=PBKDF_ITERATIONS_MAX).contains(&self.iterations)
            || !(16..=32).contains(&self.salt.len())
        {
            return Err(Error::InvalidPbkdfParams);
        }
        Ok(())
    }
}

/// Crypto_PBKDF (3.9): PBKDF2 with HMAC-SHA256 as defined in NIST 800-132
/// (CORE-3.9-001), writing `out.len()` bytes.
pub fn pbkdf(input: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    pbkdf2::pbkdf2_hmac::<Sha256>(input, salt, iterations, out);
}
