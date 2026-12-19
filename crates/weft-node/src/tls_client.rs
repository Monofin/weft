//! TLS client connections to provisioned TLS Endpoints (Core 14.2, 14.5).
//!
//! The node does not carry TLS itself: the application's TLS stack makes
//! the connection (a camera's uploads, say). What the node decides is the
//! policy of that connection, sans-I/O: [`crate::runtime::Node::tls_client`]
//! gives a [`TlsClient`] for an endpoint, which says what the stack is to
//! offer (TLS 1.3 only, cipher suites and key exchange modes with forward
//! secrecy, the endpoint's root as the only trust anchor, the client
//! certificate chain and key when the endpoint names one), and
//! [`TlsClient::check`] judges the handshake the stack completed. A
//! connection the check refuses is not to be used, and the application
//! closes it.
//!
//! Only client connections exist here (14.2.4): there is no way to have
//! the node accept a TLS connection, and a handshake in the server role is
//! refused. The node puts no limit on how many connections run at once,
//! so every fabric has at least the two that 14.3.3.2 asks for.

use weft_cert::der::{self, Reader, tag};
use weft_cert::x509::X509;
use weft_crypto::{KeyPair, PublicKey};

use crate::clusters::tls::{EndpointMaterial, fingerprint, parse_certificate};

/// TLS 1.3's version number on the wire (RFC 8446, 4.2.1).
pub const TLS_1_3: u16 = 0x0304;

/// The TLS 1.3 cipher suites (RFC 8446, B.4). In TLS 1.3 the key exchange
/// is not part of the suite; forward secrecy comes from the (EC)DHE key
/// exchange that [`KeyExchange`] covers.
pub const CIPHER_SUITES: [u16; 5] = [0x1301, 0x1302, 0x1303, 0x1304, 0x1305];

/// How a handshake agreed its keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyExchange {
    /// A full handshake with (EC)DHE on this named group.
    Ecdhe(u16),
    /// Resumption with a PSK and a fresh (EC)DHE (psk_dhe_ke).
    PskWithEcdhe(u16),
    /// Resumption with a PSK alone (psk_ke): no forward secrecy.
    PskOnly,
}

/// Which end of the connection the node was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The node connected out: a TLS Client Connection.
    Client,
    /// The node accepted the connection.
    Server,
}

/// What the application's TLS stack saw of a completed handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handshake {
    /// The node's side.
    pub side: Side,
    /// The negotiated version.
    pub version: u16,
    /// The negotiated cipher suite.
    pub cipher_suite: u16,
    /// The key exchange.
    pub key_exchange: KeyExchange,
    /// Whether the server sent a CertificateRequest.
    pub client_certificate_requested: bool,
    /// The server's certificate chain as sent, leaf first, DER.
    pub server_chain: Vec<Vec<u8>>,
}

/// Why a handshake is not acceptable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The node was the server (14.2.4).
    NotClient,
    /// A version before TLS 1.3 (14.2.1).
    Version,
    /// A cipher suite or key exchange without forward secrecy (14.2.1).
    NoForwardSecrecy,
    /// The server's chain does not lead to the endpoint's root
    /// (14.5.7.1).
    UntrustedServer,
    /// The endpoint has client certificate details, and the server did
    /// not ask for a client certificate (14.5.7.1).
    NoClientAuthentication,
}

/// How to connect to one TLS Endpoint, and the judge of the result.
#[derive(Clone)]
pub struct TlsClient {
    /// The fabric of the endpoint.
    pub fabric: u8,
    /// The TLSEndpointID.
    pub endpoint: u16,
    /// The host to connect to and name in SNI.
    pub hostname: Vec<u8>,
    /// The port.
    pub port: u16,
    /// The one trust anchor: the root of the endpoint's CAID, DER.
    pub trust_anchor: Vec<u8>,
    /// The client certificate chain (leaf first, DER) and key to
    /// authenticate with, when the endpoint names client certificate
    /// details.
    pub client: Option<(Vec<Vec<u8>>, KeyPair)>,
}

impl TlsClient {
    /// The connection plan for endpoint material.
    pub fn new(fabric: u8, endpoint: u16, m: EndpointMaterial) -> Self {
        Self {
            fabric,
            endpoint,
            hostname: m.hostname,
            port: m.port,
            trust_anchor: m.root,
            client: m.client,
        }
    }

    /// The versions to offer: TLS 1.3 alone.
    pub fn versions(&self) -> &'static [u16] {
        &[TLS_1_3]
    }

    /// The cipher suites to offer.
    pub fn cipher_suites(&self) -> &'static [u16] {
        &CIPHER_SUITES
    }

    /// Whether PSK resumption may be offered: only with (EC)DHE
    /// (psk_dhe_ke), never psk_ke.
    pub fn psk_dhe_only(&self) -> bool {
        true
    }

    /// Whether the server must ask for the client's certificate.
    pub fn requires_client_authentication(&self) -> bool {
        self.client.is_some()
    }

    /// Judges a completed handshake: `Ok` when the connection may be
    /// used.
    pub fn check(&self, h: &Handshake) -> Result<(), Refusal> {
        if h.side != Side::Client {
            return Err(Refusal::NotClient);
        }
        if h.version < TLS_1_3 {
            return Err(Refusal::Version);
        }
        if !CIPHER_SUITES.contains(&h.cipher_suite) || h.key_exchange == KeyExchange::PskOnly {
            return Err(Refusal::NoForwardSecrecy);
        }
        if !self.anchored(&h.server_chain) {
            return Err(Refusal::UntrustedServer);
        }
        if self.client.is_some() && !h.client_certificate_requested {
            return Err(Refusal::NoClientAuthentication);
        }
        Ok(())
    }

    /// Whether the server's chain leads from its leaf to the trust anchor:
    /// each certificate names the next one's subject as its issuer, and
    /// the walk reaches either the anchor itself or a certificate the
    /// anchor issued. Where a link is ECDSA with SHA-256 under a P-256
    /// key the signature is checked here too; links in other algorithms
    /// are left to the stack, which was given the anchor as its only
    /// root. A copy of the anchor sent along without a path to it from
    /// the leaf does not count.
    fn anchored(&self, chain: &[Vec<u8>]) -> bool {
        let anchor = fingerprint(&self.trust_anchor);
        let Some((_, root_subject)) = names(&self.trust_anchor) else {
            return false;
        };
        for (i, c) in chain.iter().enumerate() {
            if fingerprint(c) == anchor {
                return true;
            }
            let Some((issuer, _)) = names(c) else {
                return false;
            };
            if issuer == root_subject {
                return issued_by(c, &self.trust_anchor);
            }
            let Some(next) = chain.get(i + 1) else {
                return false;
            };
            if names(next).is_none_or(|(_, subject)| subject != issuer) || !issued_by(c, next) {
                return false;
            }
        }
        false
    }
}

/// Whether `issuer` signed `cert`, as far as can be told here: checked
/// when the link is ECDSA with SHA-256 under a P-256 key, taken as given
/// otherwise.
fn issued_by(cert: &[u8], issuer: &[u8]) -> bool {
    let key = parse_certificate(issuer).and_then(|i| i.p256_key);
    match (key, X509::parse(cert)) {
        (Some(k), Ok(c)) if c.ecdsa_sha256 => {
            PublicKey::from_sec1(&k).is_ok_and(|k| c.signed_by(&k))
        }
        _ => true,
    }
}

/// The issuer and subject Name elements of a DER certificate.
fn names(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    let cert = der::single(raw, tag::SEQUENCE).ok()?;
    let mut c = Reader::new(cert.contents);
    let tbs = c.expect(tag::SEQUENCE).ok()?;
    let mut t = Reader::new(tbs.contents);
    t.optional(tag::context_constructed(0)).ok()?;
    t.expect(tag::INTEGER).ok()?;
    t.expect(tag::SEQUENCE).ok()?;
    let issuer = t.expect(tag::SEQUENCE).ok()?;
    t.expect(tag::SEQUENCE).ok()?;
    let subject = t.expect(tag::SEQUENCE).ok()?;
    Some((issuer.raw, subject.raw))
}
