use aes::Aes128;
use ccm::aead::{AeadInOut, KeyInit};
use ccm::consts::{U13, U16};
use ctr::cipher::{KeyIvInit, StreamCipher};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    AEAD_MIC_LENGTH_BYTES, AEAD_NONCE_LENGTH_BYTES, Error, PRIVACY_NONCE_LENGTH_BYTES,
    SYMMETRIC_KEY_LENGTH_BYTES,
};

/// A 128-bit AES key (CORE-3.6-003, CORE-3.7-002).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey(pub [u8; SYMMETRIC_KEY_LENGTH_BYTES]);

impl core::fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SymmetricKey(..)")
    }
}

/// AES-128-CCM with a 13-byte nonce (n = 13, so q = 15 - n = 2;
/// CORE-3.6-005, CORE-3.6-006) and a 16-byte MIC (CORE-3.6-004), per
/// NIST 800-38C (CORE-3.6-002).
type Ccm = ccm::Ccm<Aes128, U16, U13>;

/// Crypto_AEAD_GenerateEncrypt (3.6.1, CORE-3.6.1-001): returns the
/// ciphertext followed by the MIC.
pub fn aead_encrypt(
    key: &SymmetricKey,
    plaintext: &[u8],
    aad: &[u8],
    nonce: &[u8; AEAD_NONCE_LENGTH_BYTES],
) -> Vec<u8> {
    let cipher = Ccm::new(&key.0.into());
    let mut out = Vec::with_capacity(plaintext.len() + AEAD_MIC_LENGTH_BYTES);
    out.extend_from_slice(plaintext);
    let tag = cipher
        .encrypt_inout_detached(&(*nonce).into(), aad, out.as_mut_slice().into())
        // CCM with q = 2 bounds the payload at 2^16 - 1 bytes; Matter
        // messages are far smaller, so reaching it is a caller bug.
        .expect("AES-CCM payload within the q = 2 limit");
    out.extend_from_slice(&tag);
    out
}

/// Crypto_AEAD_DecryptVerify (3.6.2, CORE-3.6.2-001): `ciphertext` is the
/// encrypted payload followed by the MIC. Returns the payload, or
/// [`Error::AuthenticationFailed`]; no plaintext is released on failure.
pub fn aead_decrypt(
    key: &SymmetricKey,
    ciphertext: &[u8],
    aad: &[u8],
    nonce: &[u8; AEAD_NONCE_LENGTH_BYTES],
) -> Result<Vec<u8>, Error> {
    let split = ciphertext
        .len()
        .checked_sub(AEAD_MIC_LENGTH_BYTES)
        .ok_or(Error::AuthenticationFailed)?;
    let (body, tag) = ciphertext.split_at(split);
    let cipher = Ccm::new(&key.0.into());
    let mut out = body.to_vec();
    let tag: [u8; AEAD_MIC_LENGTH_BYTES] = tag.try_into().expect("split at the MIC length");
    match cipher.decrypt_inout_detached(
        &(*nonce).into(),
        aad,
        out.as_mut_slice().into(),
        &tag.into(),
    ) {
        Ok(()) => Ok(out),
        Err(_) => {
            out.zeroize();
            Err(Error::AuthenticationFailed)
        }
    }
}

/// AES-128 in counter mode with a big-endian 16-bit counter in the last two
/// bytes of the block.
type Ctr = ctr::Ctr128BE<Aes128>;

/// Crypto_Privacy_Encrypt (3.7.1, CORE-3.7-001, CORE-3.7.1-001): AES-CTR
/// with counter blocks from the CCM counter generation function of
/// NIST 800-38C Appendix A.3 with q = 2: `Ctr_i = flags || N || [i]_16`,
/// where flags = q - 1 = 0x01.
///
/// The keystream starts at `Ctr_1`, as it does for a CCM payload: 800-38C
/// reserves `Ctr_0` for the MIC. See the development notes.
pub fn privacy_encrypt(
    key: &SymmetricKey,
    message: &[u8],
    nonce: &[u8; PRIVACY_NONCE_LENGTH_BYTES],
) -> Vec<u8> {
    let mut block = [0u8; 16];
    block[0] = 0x01;
    block[1..14].copy_from_slice(nonce);
    block[15] = 0x01;
    let mut c = Ctr::new(&key.0.into(), &block.into());
    let mut out = message.to_vec();
    c.apply_keystream(&mut out);
    out
}

/// Crypto_Privacy_Decrypt (3.7.2, CORE-3.7.2-001): the inverse of
/// [`privacy_encrypt`].
pub fn privacy_decrypt(
    key: &SymmetricKey,
    ciphertext: &[u8],
    nonce: &[u8; PRIVACY_NONCE_LENGTH_BYTES],
) -> Vec<u8> {
    privacy_encrypt(key, ciphertext, nonce)
}
