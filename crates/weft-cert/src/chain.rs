//! Crypto_VerifyChain for Matter operational certificates (3.5.5, 6.4.5):
//! RFC 5280 basic path validation over NOC, optional ICAC and a trusted
//! RCAC, with the Matter rules on top.

use weft_crypto::PUBLIC_KEY_SIZE_BYTES;

use crate::CertError;
use crate::cert::{CertType, MatterCert};

/// Who a verified NOC says its holder is (6.4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeIdentity {
    /// matter-node-id.
    pub node_id: u64,
    /// matter-fabric-id.
    pub fabric_id: u64,
    /// CASE Authenticated Tags, at most three.
    pub cats: Vec<u32>,
    /// The NOC's public key.
    pub public_key: [u8; PUBLIC_KEY_SIZE_BYTES],
    /// The trusted root's public key.
    pub root_public_key: [u8; PUBLIC_KEY_SIZE_BYTES],
}

/// Whether `at` (epoch-s) lies within the validity period; not-after 0
/// has no end (6.5.7).
pub fn within_validity(c: &MatterCert, at: u32) -> bool {
    at >= c.not_before && (c.not_after == 0 || at <= c.not_after)
}

/// When every certificate of a chain is valid at once: the latest
/// not-before and the earliest not-after, `None` when none ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Validity {
    /// The latest not-before, epoch-s.
    pub not_before: u32,
    /// The earliest not-after, epoch-s; `None` when no certificate ends.
    pub not_after: Option<u32>,
}

impl Validity {
    /// The span of the certificates given as Matter TLV.
    pub fn of(certs: &[&[u8]]) -> Result<Self, CertError> {
        let mut v = Self {
            not_before: 0,
            not_after: None,
        };
        for c in certs {
            let c = MatterCert::decode(c)?;
            v.not_before = v.not_before.max(c.not_before);
            if c.not_after != 0 {
                v.not_after = Some(v.not_after.map_or(c.not_after, |n| n.min(c.not_after)));
            }
        }
        Ok(v)
    }

    /// Whether `at` (epoch-s) lies within the span.
    pub fn contains(&self, at: u32) -> bool {
        at >= self.not_before && self.not_after.is_none_or(|n| at <= n)
    }
}

/// Checks a Root CA certificate on its own: an RCAC (6.5.6.3, 6.5.12),
/// self-issued, and self-signed.
pub fn check_root(rcac: &MatterCert) -> Result<(), CertError> {
    if rcac.cert_type()? != CertType::Rcac {
        return Err(CertError::WrongType);
    }
    if !rcac.issuer.matches(&rcac.subject) {
        return Err(CertError::Chain("root is not self-issued"));
    }
    rcac.verify_signed_by(&rcac.public_key())
}

/// Checks that `parent` issued `child` (RFC 5280 6.1.3): names chain, the
/// key identifiers chain, the parent is a CA allowed to sign certificates,
/// and the signature verifies.
fn check_link(child: &MatterCert, parent: &MatterCert) -> Result<(), CertError> {
    if !child.issuer.matches(&parent.subject) {
        return Err(CertError::Chain(
            "issuer does not match the issuing certificate's subject",
        ));
    }
    if child.authority_key_id() != parent.subject_key_id() {
        return Err(CertError::Chain("authority key identifier does not match"));
    }
    if parent.basic_constraints().map(|b| b.0) != Some(true) {
        return Err(CertError::Chain("issuer is not a CA"));
    }
    if parent
        .key_usage()
        .is_none_or(|k| k & crate::cert::key_usage::KEY_CERT_SIGN == 0)
    {
        return Err(CertError::Chain("issuer may not sign certificates"));
    }
    child.verify_signed_by(&parent.public_key())
}

/// Crypto_VerifyChain over a NOC, an optional ICAC and the trusted RCAC
/// (3.5.5, 6.4.5.1, 6.4.5.3), at `at` epoch-s: the current time as 3.5.6
/// defines it. Returns the NOC's identity.
///
/// Every other check runs before validity periods, so
/// [`CertError::Validity`] means the validity period was the only fault;
/// 3.5.6 lets a Node decide by policy whether to accept the path then.
pub fn verify_noc_chain(
    noc: &[u8],
    icac: Option<&[u8]>,
    rcac: &[u8],
    at: u32,
) -> Result<NodeIdentity, CertError> {
    let noc = MatterCert::decode(noc)?;
    let icac = icac.map(MatterCert::decode).transpose()?;
    let rcac = MatterCert::decode(rcac)?;
    if noc.cert_type()? != CertType::Noc {
        return Err(CertError::WrongType);
    }
    check_root(&rcac)?;
    let fabric_id = noc.subject.fabric_id().expect("NOC profile");
    match &icac {
        Some(i) => {
            if i.cert_type()? != CertType::Icac {
                return Err(CertError::WrongType);
            }
            // RFC 5280 6.1.4 (l): a path length of 0 at the root allows no
            // intermediate below it.
            if rcac.basic_constraints().and_then(|b| b.1) == Some(0) {
                return Err(CertError::Chain("path length constraint"));
            }
            check_link(i, &rcac)?;
            check_link(&noc, i)?;
        }
        None => check_link(&noc, &rcac)?,
    }
    // Fabric IDs in the CA certificates match the NOC's (6.5.6.3).
    for ca in icac.iter().chain([&rcac]) {
        if ca.subject.fabric_id().is_some_and(|f| f != fabric_id) {
            return Err(CertError::Chain("fabric ID differs within the chain"));
        }
    }
    if ![Some(&noc), icac.as_ref(), Some(&rcac)]
        .into_iter()
        .flatten()
        .all(|c| within_validity(c, at))
    {
        return Err(CertError::Validity);
    }
    Ok(NodeIdentity {
        node_id: noc.subject.node_id().expect("NOC profile"),
        fabric_id,
        cats: noc.subject.cats(),
        public_key: noc.public_key,
        root_public_key: rcac.public_key,
    })
}

/// The "current time" of 3.5.6 for chain validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainTime {
    /// A real-time clock trusted to be accurate, in epoch-s.
    Trusted(u32),
    /// The Last Known Good UTC Time (3.5.6.1), in epoch-s.
    LastKnownGood(u32),
}

/// Crypto_VerifyChain at the current time of 3.5.6.
///
/// The Last Known Good UTC Time is a lower bound on real time: a
/// certificate that expired before it has certainly expired, but one whose
/// notBefore is after it may well be valid now. When validity is the only
/// fault, Weft applies the policy 3.5.6 allows and accepts the path if
/// there is a time no earlier than the Last Known Good UTC Time at which
/// every certificate is valid (the development notes).
pub fn verify_noc_chain_at(
    noc: &[u8],
    icac: Option<&[u8]>,
    rcac: &[u8],
    time: ChainTime,
) -> Result<NodeIdentity, CertError> {
    match time {
        ChainTime::Trusted(at) => verify_noc_chain(noc, icac, rcac, at),
        ChainTime::LastKnownGood(at) => match verify_noc_chain(noc, icac, rcac, at) {
            Err(CertError::Validity) => {
                let mut t = at;
                for c in [Some(noc), icac, Some(rcac)].into_iter().flatten() {
                    t = t.max(MatterCert::decode(c)?.not_before);
                }
                // Every other check passed at `at`, so only validity can
                // fail at `t`.
                verify_noc_chain(noc, icac, rcac, t)
            }
            r => r,
        },
    }
}

/// Crypto_VerifyChain over an ICAC and the trusted RCAC alone, as AddICAC
/// of the Joint Fabric Administrator cluster asks (11.25.6.3): the ICAC is
/// an ICAC, the root issued it, and both are valid at `time` as
/// [`verify_noc_chain_at`] treats it. Returns the decoded ICAC.
pub fn verify_icac_chain_at(
    icac: &[u8],
    rcac: &[u8],
    time: ChainTime,
) -> Result<MatterCert, CertError> {
    let i = MatterCert::decode(icac)?;
    let r = MatterCert::decode(rcac)?;
    if i.cert_type()? != CertType::Icac {
        return Err(CertError::WrongType);
    }
    check_root(&r)?;
    if r.basic_constraints().and_then(|b| b.1) == Some(0) {
        return Err(CertError::Chain("path length constraint"));
    }
    check_link(&i, &r)?;
    if let (Some(a), Some(b)) = (i.subject.fabric_id(), r.subject.fabric_id())
        && a != b
    {
        return Err(CertError::Chain("fabric ID differs within the chain"));
    }
    let at = match time {
        ChainTime::Trusted(t) => t,
        // A lower bound on now: accept when some time no earlier than it
        // falls within both validity periods.
        ChainTime::LastKnownGood(t) => t.max(i.not_before).max(r.not_before),
    };
    if !within_validity(&i, at) || !within_validity(&r, at) {
        return Err(CertError::Validity);
    }
    Ok(i)
}
