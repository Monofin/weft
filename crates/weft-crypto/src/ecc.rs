use p256::SecretKey;
use p256::ecdsa::signature::{RandomizedSigner, Verifier};
use p256::ecdsa::{SigningKey, VerifyingKey};
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::ToSec1Point;
use zeroize::Zeroizing;

use crate::{Drbg, Error, GROUP_SIZE_BYTES, PUBLIC_KEY_SIZE_BYTES};

/// A P-256 public key (3.5.1, CORE-3.5.1-001).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey(p256::PublicKey);

impl PublicKey {
    /// Parses a SEC 1 encoded point (uncompressed, as Matter transmits
    /// public keys, or compressed). Points off the curve and the identity
    /// are refused.
    pub fn from_sec1(bytes: &[u8]) -> Result<Self, Error> {
        p256::PublicKey::from_sec1_bytes(bytes)
            .map(Self)
            .map_err(|_| Error::InvalidPublicKey)
    }

    /// The uncompressed SEC 1 encoding, CRYPTO_PUBLIC_KEY_SIZE_BYTES long.
    pub fn to_uncompressed(&self) -> [u8; PUBLIC_KEY_SIZE_BYTES] {
        let p = self.0.as_affine().to_sec1_point(false);
        let mut out = [0u8; PUBLIC_KEY_SIZE_BYTES];
        out.copy_from_slice(p.as_bytes());
        out
    }

    /// Crypto_Verify (3.5.3.2): ECDSA verification with SHA-256 as in
    /// SEC 1 section 4.1.4 (CORE-3.5.3.2-001).
    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<(), Error> {
        let sig =
            p256::ecdsa::Signature::from_slice(&signature.0).map_err(|_| Error::BadSignature)?;
        VerifyingKey::from(&self.0)
            .verify(message, &sig)
            .map_err(|_| Error::BadSignature)
    }
}

/// An ECDSA signature as `r || s`, each CRYPTO_GROUP_SIZE_BYTES (3.5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature(pub [u8; 2 * GROUP_SIZE_BYTES]);

/// A P-256 key pair (3.5.1).
#[derive(Clone)]
pub struct KeyPair {
    secret: SecretKey,
    public: PublicKey,
}

impl KeyPair {
    /// Crypto_GenerateKeyPair (3.5.2): a key pair as in SEC 1 section 3.2.1
    /// (CORE-3.5.2-001), with the private scalar drawn from the DRBG.
    pub fn generate(drbg: &mut Drbg) -> Self {
        let secret = SecretKey::generate_from_rng(drbg);
        let public = PublicKey(secret.public_key());
        Self { secret, public }
    }

    /// A key pair from a stored 32-byte big-endian private scalar.
    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let secret = SecretKey::from_slice(bytes).map_err(|_| Error::InvalidPrivateKey)?;
        let public = PublicKey(secret.public_key());
        Ok(Self { secret, public })
    }

    /// The private scalar, big-endian, for storage.
    pub fn private_bytes(&self) -> Zeroizing<[u8; GROUP_SIZE_BYTES]> {
        let mut out = Zeroizing::new([0u8; GROUP_SIZE_BYTES]);
        out.copy_from_slice(&self.secret.to_bytes());
        out
    }

    /// The public key.
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Crypto_Sign (3.5.3.1): ECDSA with SHA-256 as in SEC 1 section 4.1
    /// (CORE-3.5.3.1-001). The per-signature secret comes from RFC 6979
    /// with extra randomness from the DRBG mixed in (CORE-3.1-001).
    pub fn sign(&self, drbg: &mut Drbg, message: &[u8]) -> Signature {
        let sig: p256::ecdsa::Signature =
            SigningKey::from(&self.secret).sign_with_rng(drbg, message);
        let mut out = [0u8; 2 * GROUP_SIZE_BYTES];
        out.copy_from_slice(&sig.to_bytes());
        Signature(out)
    }

    /// Crypto_ECDH (3.5.4): the x-coordinate of the shared point as in
    /// SEC 1 section 3.3.1 (CORE-3.5.4-001).
    pub fn ecdh(&self, theirs: &PublicKey) -> Zeroizing<[u8; GROUP_SIZE_BYTES]> {
        let shared =
            p256::ecdh::diffie_hellman(self.secret.to_nonzero_scalar(), theirs.0.as_affine());
        let mut out = Zeroizing::new([0u8; GROUP_SIZE_BYTES]);
        out.copy_from_slice(shared.raw_secret_bytes());
        out
    }
}
