//! The client side of TLS client certificate management (Core 14.3.1.2,
//! with the ClientCSR and ProvisionClientCertificate commands of 14.4).
//!
//! An administrator asks a node for a certificate signing request for a
//! TLS client key the node keeps, checks that the request is fresh and
//! made with one key, has the certificate issued by whatever CA it uses,
//! and installs it on the node under the identifier the node gave. The
//! commands carry the Large Message quality, so they go over TCP.

use weft_crypto::{Drbg, PublicKey, Signature};
use weft_node::clusters::tls::{CERTIFICATE_MANAGEMENT_ID, cert_cmd, parse_certificate};
use weft_tlv::{Element, Value};

use weft_im::engine::client::Command;

use crate::im::{command, field, fields};

/// The length of the freshness nonce.
pub const NONCE_LEN: usize = 32;

/// The largest CCDID (TLSCCDID, 14.4.4).
pub const MAX_CCDID: u16 = 65534;
/// The largest certificate or CSR, DER, the commands carry (14.4.6).
pub const MAX_DER: usize = 3000;
/// The most intermediate certificates ProvisionClientCertificate carries.
pub const MAX_INTERMEDIATES: usize = 10;

/// Why a ClientCSRResponse, or a certificate to install, was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CsrRefusal {
    /// A field is missing or of the wrong type.
    Malformed(&'static str),
    /// The CCDID is not the one asked to rotate.
    OtherCcdid,
    /// The PKCS #10 request does not parse or its own signature is bad.
    Csr,
    /// The NonceSignature does not verify over the nonce sent.
    NonceSignature,
    /// The certificate to install does not parse, or does not carry the
    /// key the node asked to have certified.
    Certificate,
    /// More intermediate certificates, or a larger one, than
    /// ProvisionClientCertificate carries.
    Chain,
}

/// One ClientCSR exchange in progress: the nonce sent and, when rotating,
/// the client certificate details named.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientCsr {
    endpoint: u16,
    nonce: [u8; NONCE_LEN],
    rotate: Option<u16>,
}

impl ClientCsr {
    /// A request to the TLS Certificate Management cluster on `endpoint`
    /// with a fresh random nonce. `rotate` names the CCDID whose key is to
    /// be replaced; `None` asks for new client certificate details.
    pub fn new(endpoint: u16, rotate: Option<u16>, drbg: &mut Drbg) -> Self {
        let mut nonce = [0u8; NONCE_LEN];
        drbg.generate(&mut nonce, &[]);
        Self {
            endpoint,
            nonce,
            rotate,
        }
    }

    /// The nonce this exchange sends.
    pub fn nonce(&self) -> &[u8; NONCE_LEN] {
        &self.nonce
    }

    /// The ClientCSR command: the nonce, and the CCDID when rotating.
    pub fn request(&self) -> Command {
        let ccdid = self
            .rotate
            .map_or(Value::Null, |c| Value::Unsigned(c.into()));
        command(
            self.endpoint,
            CERTIFICATE_MANAGEMENT_ID,
            cert_cmd::CLIENT_CSR,
            fields(vec![(0, Value::Bytes(self.nonce.to_vec())), (1, ccdid)]),
            Some(cert_cmd::CLIENT_CSR_RESPONSE),
        )
    }

    /// Checks the ClientCSRResponse fields: the PKCS #10 request's own
    /// signature, the NonceSignature over the nonce this exchange sent,
    /// and that both were made with the same key. When rotating, the
    /// response must name the CCDID asked for.
    pub fn verify(&self, response: &Value) -> Result<SignedCsr, CsrRefusal> {
        let ccdid = match field(response, 0) {
            Some(Value::Unsigned(n)) => u16::try_from(*n)
                .ok()
                .filter(|c| *c <= MAX_CCDID)
                .ok_or(CsrRefusal::Malformed("CCDID"))?,
            _ => return Err(CsrRefusal::Malformed("CCDID")),
        };
        if self.rotate.is_some_and(|r| r != ccdid) {
            return Err(CsrRefusal::OtherCcdid);
        }
        let Some(Value::Bytes(csr)) = field(response, 1) else {
            return Err(CsrRefusal::Malformed("CSR"));
        };
        if csr.len() > MAX_DER {
            return Err(CsrRefusal::Malformed("CSR"));
        }
        let Some(Value::Bytes(sig)) = field(response, 2) else {
            return Err(CsrRefusal::Malformed("NonceSignature"));
        };
        let sig: [u8; 64] = sig
            .as_slice()
            .try_into()
            .map_err(|_| CsrRefusal::Malformed("NonceSignature"))?;
        // The request's inner signature, and the key it was made with.
        let public_key = weft_cert::csr::verify(csr).map_err(|_| CsrRefusal::Csr)?;
        // The nonce signed with that very key: a fresh answer, and one key
        // behind both signatures.
        let key = PublicKey::from_sec1(&public_key).map_err(|_| CsrRefusal::Csr)?;
        key.verify(&self.nonce, &Signature(sig))
            .map_err(|_| CsrRefusal::NonceSignature)?;
        Ok(SignedCsr {
            endpoint: self.endpoint,
            ccdid,
            csr: csr.clone(),
            public_key,
        })
    }
}

/// A ClientCSRResponse that passed every check: the request to have
/// certified, and where the certificate goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCsr {
    endpoint: u16,
    /// The CCDID the node gave.
    pub ccdid: u16,
    /// The PKCS #10 request, DER.
    pub csr: Vec<u8>,
    /// The key to certify, uncompressed.
    pub public_key: [u8; 65],
}

impl SignedCsr {
    /// ProvisionClientCertificate for the certificate issued from this
    /// request (DER) and its intermediate chain, under the CCDID of the
    /// response. A certificate that does not certify the requested key, or
    /// a certificate or chain beyond what the command can carry, is
    /// refused here rather than sent.
    pub fn provision(&self, certificate: &[u8], chain: &[Vec<u8>]) -> Result<Command, CsrRefusal> {
        if certificate.len() > MAX_DER {
            return Err(CsrRefusal::Certificate);
        }
        if chain.len() > MAX_INTERMEDIATES || chain.iter().any(|c| c.len() > MAX_DER) {
            return Err(CsrRefusal::Chain);
        }
        let info = parse_certificate(certificate).ok_or(CsrRefusal::Certificate)?;
        if info.p256_key != Some(self.public_key) {
            return Err(CsrRefusal::Certificate);
        }
        let chain = Value::Array(
            chain
                .iter()
                .map(|c| Element::anonymous(Value::Bytes(c.clone())))
                .collect(),
        );
        Ok(command(
            self.endpoint,
            CERTIFICATE_MANAGEMENT_ID,
            cert_cmd::PROVISION_CLIENT_CERTIFICATE,
            fields(vec![
                (0, Value::Unsigned(self.ccdid.into())),
                (1, Value::Bytes(certificate.to_vec())),
                (2, chain),
            ]),
            None,
        ))
    }
}
