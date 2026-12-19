//! Matter certificates (Matter 1.6.1 Core Specification, chapter 6): the
//! Matter TLV operational certificate encoding and its X.509 form (6.5),
//! the DN and extension rules of each certificate type (6.5.6.3, 6.5.12),
//! and chain validation (3.5.5, 6.4.5).

#![forbid(unsafe_code)]

pub mod attestation;
pub mod cd;
pub mod cert;
pub mod chain;
pub mod csr;
pub mod der;
pub mod dn;
pub mod time;
pub mod vid;
pub mod x509;

pub use cert::{CertType, Extension, MatterCert};
pub use chain::{ChainTime, NodeIdentity, Validity, verify_noc_chain, verify_noc_chain_at};
pub use dn::Dn;

/// Why a certificate or chain was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertError {
    /// It breaks an encoding rule of 6.5 (6.5.14).
    Invalid(&'static str),
    /// It is over the size limits of 6.1.3.
    TooLarge,
    /// It carries a critical extension Weft does not understand
    /// (6.5.11.6).
    UnsupportedCriticalExtension,
    /// It is not the type of certificate expected in its place.
    WrongType,
    /// The signature does not verify.
    BadSignature,
    /// The chain does not link up.
    Chain(&'static str),
    /// Everything checks out except a validity period (3.5.6).
    Validity,
}

impl core::fmt::Display for CertError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CertError {}
