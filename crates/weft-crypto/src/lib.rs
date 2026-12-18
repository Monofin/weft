//! Matter cryptographic primitives, as mapped in chapter 3 of the Matter
//! 1.6.1 Core Specification (Message Format version 1.0).
//!
//! | Primitive | Section | Here |
//! | --- | --- | --- |
//! | Crypto_DRBG / Crypto_TRNG | 3.1, 3.2 | [`Drbg`] (HMAC_DRBG with SHA-256, seeded from the OS) |
//! | Crypto_Hash | 3.3 | [`hash`] |
//! | Crypto_HMAC | 3.4 | [`hmac`] |
//! | Group, keys, ECDSA, ECDH | 3.5.1 to 3.5.4 | [`KeyPair`], [`PublicKey`], [`Signature`] |
//! | Crypto_AEAD_* | 3.6 | [`aead_encrypt`], [`aead_decrypt`] |
//! | Crypto_Privacy_* | 3.7 | [`privacy_encrypt`], [`privacy_decrypt`] |
//! | Crypto_KDF | 3.8 | [`kdf`] |
//! | Crypto_PBKDF | 3.9 | [`pbkdf`], [`PbkdfParams`] |
//! | SPAKE2+ | 3.10 | [`spake2p`] |
//!
//! Certificate path validation (3.5.5, 3.5.6) lives with the certificate
//! code in `weft-cert`.

#![forbid(unsafe_code)]

mod aead;
mod drbg;
mod ecc;
mod hashes;
pub mod spake2p;

pub use aead::{SymmetricKey, aead_decrypt, aead_encrypt, privacy_decrypt, privacy_encrypt};
pub use drbg::Drbg;
pub use ecc::{KeyPair, PublicKey, Signature};
pub use hashes::{Digest, PbkdfParams, Sha256, Sha384, Sha512, hash, hmac, kdf, pbkdf};

/// CRYPTO_HASH_LEN_BYTES (3.3).
pub const HASH_LEN_BYTES: usize = 32;
/// CRYPTO_GROUP_SIZE_BYTES (3.5.1).
pub const GROUP_SIZE_BYTES: usize = 32;
/// CRYPTO_PUBLIC_KEY_SIZE_BYTES (3.5.1): an uncompressed SEC 1 point.
pub const PUBLIC_KEY_SIZE_BYTES: usize = 2 * GROUP_SIZE_BYTES + 1;
/// CRYPTO_SYMMETRIC_KEY_LENGTH_BYTES (3.6).
pub const SYMMETRIC_KEY_LENGTH_BYTES: usize = 16;
/// CRYPTO_AEAD_MIC_LENGTH_BYTES (3.6).
pub const AEAD_MIC_LENGTH_BYTES: usize = 16;
/// CRYPTO_AEAD_NONCE_LENGTH_BYTES (3.6).
pub const AEAD_NONCE_LENGTH_BYTES: usize = 13;
/// CRYPTO_PRIVACY_NONCE_LENGTH_BYTES (3.7).
pub const PRIVACY_NONCE_LENGTH_BYTES: usize = 13;
/// CRYPTO_PBKDF_ITERATIONS_MIN (3.9).
pub const PBKDF_ITERATIONS_MIN: u32 = 1000;
/// CRYPTO_PBKDF_ITERATIONS_MAX (3.9).
pub const PBKDF_ITERATIONS_MAX: u32 = 100_000;

/// A failed cryptographic operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A public key is not a valid point on P-256, or is the identity.
    InvalidPublicKey,
    /// A private key is not a valid P-256 scalar.
    InvalidPrivateKey,
    /// A signature did not verify, or is malformed.
    BadSignature,
    /// AEAD tag verification failed.
    AuthenticationFailed,
    /// An input length is outside what the primitive accepts.
    InvalidLength,
    /// PBKDF parameters outside 3.9 (iterations, salt length).
    InvalidPbkdfParams,
    /// A SPAKE2+ key confirmation value did not match.
    ConfirmationFailed,
    /// A passcode outside 00000001..=99999998, or one of the trivial
    /// passcodes 5.1.7.1 forbids for PASE.
    InvalidPasscode,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            Self::InvalidPublicKey => "invalid public key",
            Self::InvalidPrivateKey => "invalid private key",
            Self::BadSignature => "signature verification failed",
            Self::AuthenticationFailed => "AEAD authentication failed",
            Self::InvalidLength => "invalid length",
            Self::InvalidPbkdfParams => "PBKDF parameters out of range",
            Self::ConfirmationFailed => "SPAKE2+ key confirmation failed",
            Self::InvalidPasscode => "passcode not allowed for PASE",
        };
        f.write_str(s)
    }
}

impl std::error::Error for Error {}
