//! TLS Certificate Management (Core 14.4) and TLS Client Management
//! (Core 14.5) on the root endpoint.
//!
//! The node keeps, per fabric, the root CA certificates administrators
//! provision (each named by a CAID), client certificate details (a key
//! pair the node generates, and the certificate and intermediate chain
//! issued for it, named by a CCDID), and TLS Endpoints (a host and port
//! with the CAID that authenticates the server and the CCDID, if any, the
//! node authenticates itself with). Every command of both clusters has
//! the Large Message quality, so they run over TCP only.
//!
//! The node makes no TLS connection itself: whatever does (an application
//! cluster's server, the bridge) takes an endpoint's material from
//! [`crate::runtime::Node::tls_endpoint`] and holds the endpoint in use
//! with [`crate::runtime::Node::tls_endpoint_in_use`] while it does.

use std::net::IpAddr;

use weft_cert::der::{self, Reader, tag};
use weft_crypto::{Drbg, KeyPair, PUBLIC_KEY_SIZE_BYTES};
use weft_im::engine::model::{ClusterServer, Invoked, Request};
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, Privilege, Response, quality,
};
use weft_im::model::fabric::FABRIC_INDEX_TAG;
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

use super::{Shared, enum8, ev, f, lock};
use crate::fields;
use crate::persist::{Corrupt, Fields, c};

/// TLS Certificate Management cluster ID.
pub const CERTIFICATE_MANAGEMENT_ID: u32 = 0x0801;
/// TLS Client Management cluster ID.
pub const CLIENT_MANAGEMENT_ID: u32 = 0x0802;

/// The largest value of TLSCAID, TLSCCDID and TLSEndpointID.
pub const MAX_ID: u16 = 65534;

/// The port a TLS endpoint has when none is given (14.2.3.2).
pub const DEFAULT_PORT: u16 = 443;

/// TLS Certificate Management attribute IDs.
pub mod cert_attr {
    /// MaxRootCertificates.
    pub const MAX_ROOT_CERTIFICATES: u32 = 0x0000;
    /// ProvisionedRootCertificates.
    pub const PROVISIONED_ROOT_CERTIFICATES: u32 = 0x0001;
    /// MaxClientCertificates.
    pub const MAX_CLIENT_CERTIFICATES: u32 = 0x0002;
    /// ProvisionedClientCertificates.
    pub const PROVISIONED_CLIENT_CERTIFICATES: u32 = 0x0003;
}

/// TLS Certificate Management command IDs.
pub mod cert_cmd {
    /// ProvisionRootCertificate.
    pub const PROVISION_ROOT_CERTIFICATE: u32 = 0x00;
    /// ProvisionRootCertificateResponse.
    pub const PROVISION_ROOT_CERTIFICATE_RESPONSE: u32 = 0x01;
    /// FindRootCertificate.
    pub const FIND_ROOT_CERTIFICATE: u32 = 0x02;
    /// FindRootCertificateResponse.
    pub const FIND_ROOT_CERTIFICATE_RESPONSE: u32 = 0x03;
    /// LookupRootCertificate.
    pub const LOOKUP_ROOT_CERTIFICATE: u32 = 0x04;
    /// LookupRootCertificateResponse.
    pub const LOOKUP_ROOT_CERTIFICATE_RESPONSE: u32 = 0x05;
    /// RemoveRootCertificate.
    pub const REMOVE_ROOT_CERTIFICATE: u32 = 0x06;
    /// ClientCSR.
    pub const CLIENT_CSR: u32 = 0x07;
    /// ClientCSRResponse.
    pub const CLIENT_CSR_RESPONSE: u32 = 0x08;
    /// ProvisionClientCertificate.
    pub const PROVISION_CLIENT_CERTIFICATE: u32 = 0x09;
    /// FindClientCertificate.
    pub const FIND_CLIENT_CERTIFICATE: u32 = 0x0A;
    /// FindClientCertificateResponse.
    pub const FIND_CLIENT_CERTIFICATE_RESPONSE: u32 = 0x0B;
    /// LookupClientCertificate.
    pub const LOOKUP_CLIENT_CERTIFICATE: u32 = 0x0C;
    /// LookupClientCertificateResponse.
    pub const LOOKUP_CLIENT_CERTIFICATE_RESPONSE: u32 = 0x0D;
    /// RemoveClientCertificate.
    pub const REMOVE_CLIENT_CERTIFICATE: u32 = 0x0E;
}

/// TLS Client Management attribute IDs.
pub mod client_attr {
    /// MaxProvisioned.
    pub const MAX_PROVISIONED: u32 = 0x0000;
    /// ProvisionedEndpoints.
    pub const PROVISIONED_ENDPOINTS: u32 = 0x0001;
}

/// TLS Client Management command IDs.
pub mod client_cmd {
    /// ProvisionEndpoint.
    pub const PROVISION_ENDPOINT: u32 = 0x00;
    /// ProvisionEndpointResponse.
    pub const PROVISION_ENDPOINT_RESPONSE: u32 = 0x01;
    /// FindEndpoint.
    pub const FIND_ENDPOINT: u32 = 0x02;
    /// FindEndpointResponse.
    pub const FIND_ENDPOINT_RESPONSE: u32 = 0x03;
    /// RemoveEndpoint.
    pub const REMOVE_ENDPOINT: u32 = 0x04;
}

/// TLS Client Management's StatusCodeEnum (14.5.5.1).
pub mod status {
    /// EndpointAlreadyInstalled.
    pub const ENDPOINT_ALREADY_INSTALLED: u8 = 0x02;
    /// RootCertificateNotFound.
    pub const ROOT_CERTIFICATE_NOT_FOUND: u8 = 0x03;
    /// ClientCertificateNotFound.
    pub const CLIENT_CERTIFICATE_NOT_FOUND: u8 = 0x04;
    /// EndpointInUse.
    pub const ENDPOINT_IN_USE: u8 = 0x05;
    /// InvalidTime.
    pub const INVALID_TIME: u8 = 0x06;
}

// ----- definitions ------------------------------------------------------------

const fn st(kind: Kind, constraint: Constraint) -> DataType {
    DataType {
        kind,
        nullable: false,
        constraint,
    }
}

static ID16: DataType = st(Kind::UInt(2), Constraint::Range(0, MAX_ID as i128));
static ID16_NULL: DataType = st(Kind::UInt(2), Constraint::Range(0, MAX_ID as i128)).nullable();
static ID16_ANY_NULL: DataType = st(Kind::UInt(2), Constraint::All).nullable();
static DER_CERT: DataType = st(Kind::OctStr, Constraint::Max(3000));
static DER_CERT_NULL: DataType = st(Kind::OctStr, Constraint::Max(3000)).nullable();
static CHAIN: DataType = st(Kind::List(&DER_CERT), Constraint::Max(10));
static FINGERPRINT: DataType = st(Kind::OctStr, Constraint::Max(64));
static NONCE: DataType = st(Kind::OctStr, Constraint::Exact(32));
static NONCE_SIGNATURE: DataType = st(Kind::OctStr, Constraint::Max(128));
static HOSTNAME: DataType = st(Kind::OctStr, Constraint::Range(4, 253));
static PORT: DataType = st(Kind::UInt(2), Constraint::Range(1, 65535));
static REFERENCES: DataType = t::UINT8;
static MAX_ROOTS: DataType = st(Kind::UInt(1), Constraint::Range(5, 254));
static MAX_CLIENTS: DataType = st(Kind::UInt(1), Constraint::Range(2, 254));
static MAX_ENDPOINTS: DataType = st(Kind::UInt(1), Constraint::Range(5, 254));

static CERT_FIELDS: [Field; 2] = [
    f(0, "CAID", &ID16, "M"),
    f(1, "Certificate", &DER_CERT, "O"),
];
/// TLSCertStruct (14.4.4.3).
pub static CERT_STRUCT: StructDef = StructDef {
    name: "TLSCertStruct",
    fields: &CERT_FIELDS,
    fabric_scoped: true,
};
static CERT_ENTRY: DataType = st(Kind::Struct(&CERT_STRUCT), Constraint::All);
static CERT_LIST: DataType = st(Kind::List(&CERT_ENTRY), Constraint::Desc);
static CERT_DETAILS: DataType = st(Kind::List(&CERT_ENTRY), Constraint::Min(1));

static CCD_FIELDS: [Field; 3] = [
    f(0, "CCDID", &ID16, "M"),
    f(1, "ClientCertificate", &DER_CERT_NULL, "O"),
    f(2, "IntermediateCertificates", &CHAIN, "O"),
];
/// TLSClientCertificateDetailStruct (14.4.4.4).
pub static CCD_STRUCT: StructDef = StructDef {
    name: "TLSClientCertificateDetailStruct",
    fields: &CCD_FIELDS,
    fabric_scoped: true,
};
static CCD_ENTRY: DataType = st(Kind::Struct(&CCD_STRUCT), Constraint::All);
static CCD_LIST: DataType = st(Kind::List(&CCD_ENTRY), Constraint::Desc);
static CCD_DETAILS: DataType = st(Kind::List(&CCD_ENTRY), Constraint::Min(1));

static ENDPOINT_FIELDS: [Field; 6] = [
    f(0, "EndpointID", &ID16, "M"),
    f(1, "Hostname", &HOSTNAME, "M"),
    f(2, "Port", &PORT, "M"),
    f(3, "CAID", &ID16, "M"),
    f(4, "CCDID", &ID16_ANY_NULL, "M"),
    f(5, "ReferenceCount", &REFERENCES, "M"),
];
/// TLSEndpointStruct (14.5.4.2).
pub static ENDPOINT_STRUCT: StructDef = StructDef {
    name: "TLSEndpointStruct",
    fields: &ENDPOINT_FIELDS,
    fabric_scoped: true,
};
static ENDPOINT_ENTRY: DataType = st(Kind::Struct(&ENDPOINT_STRUCT), Constraint::All);
static ENDPOINT_LIST: DataType = st(Kind::List(&ENDPOINT_ENTRY), Constraint::Desc);

static STATUS_VALUES: [EnumValue; 5] = [
    ev(0x02, "EndpointAlreadyInstalled", "M"),
    ev(0x03, "RootCertificateNotFound", "M"),
    ev(0x04, "ClientCertificateNotFound", "M"),
    ev(0x05, "EndpointInUse", "M"),
    ev(0x06, "InvalidTime", "M"),
];
/// StatusCodeEnum (14.5.5.1).
pub static STATUS_CODE: DataType = enum8(&STATUS_VALUES);

const F: u16 = quality::FIXED;
const N: u16 = quality::NON_VOLATILE;

static CERT_ATTRIBUTES: [AttributeDef; 4] = [
    AttributeDef::ro(
        cert_attr::MAX_ROOT_CERTIFICATES,
        "MaxRootCertificates",
        &MAX_ROOTS,
        "M",
    )
    .q(F),
    AttributeDef::ro(
        cert_attr::PROVISIONED_ROOT_CERTIFICATES,
        "ProvisionedRootCertificates",
        &CERT_LIST,
        "M",
    )
    .fabric(true)
    .q(N),
    AttributeDef::ro(
        cert_attr::MAX_CLIENT_CERTIFICATES,
        "MaxClientCertificates",
        &MAX_CLIENTS,
        "M",
    )
    .q(F),
    AttributeDef::ro(
        cert_attr::PROVISIONED_CLIENT_CERTIFICATES,
        "ProvisionedClientCertificates",
        &CCD_LIST,
        "M",
    )
    .fabric(true)
    .q(N),
];

static PROVISION_ROOT_FIELDS: [Field; 2] = [
    f(0, "Certificate", &DER_CERT, "M"),
    f(1, "CAID", &ID16_NULL, "M"),
];
static CAID_FIELDS: [Field; 1] = [f(0, "CAID", &ID16, "M")];
static CAID_NULL_FIELDS: [Field; 1] = [f(0, "CAID", &ID16_NULL, "M")];
static FIND_ROOT_RESPONSE_FIELDS: [Field; 1] = [f(0, "CertificateDetails", &CERT_DETAILS, "M")];
static FINGERPRINT_FIELDS: [Field; 1] = [f(0, "Fingerprint", &FINGERPRINT, "M")];
static CLIENT_CSR_FIELDS: [Field; 2] = [f(0, "Nonce", &NONCE, "M"), f(1, "CCDID", &ID16_NULL, "M")];
static CLIENT_CSR_RESPONSE_FIELDS: [Field; 3] = [
    f(0, "CCDID", &ID16, "M"),
    f(1, "CSR", &DER_CERT, "M"),
    f(2, "NonceSignature", &NONCE_SIGNATURE, "M"),
];
static PROVISION_CLIENT_FIELDS: [Field; 3] = [
    f(0, "CCDID", &ID16, "M"),
    f(1, "ClientCertificate", &DER_CERT, "M"),
    f(2, "IntermediateCertificates", &CHAIN, "M"),
];
static CCDID_FIELDS: [Field; 1] = [f(0, "CCDID", &ID16, "M")];
static CCDID_NULL_FIELDS: [Field; 1] = [f(0, "CCDID", &ID16_NULL, "M")];
static FIND_CLIENT_RESPONSE_FIELDS: [Field; 1] = [f(0, "CertificateDetails", &CCD_DETAILS, "M")];

const A: Privilege = Privilege::Administer;
const O: Privilege = Privilege::Operate;

const fn req(
    id: u32,
    name: &'static str,
    response: Response,
    fields: &'static [Field],
    p: Privilege,
) -> CommandDef {
    CommandDef::request(id, name, response, fields, "M")
        .privilege(p)
        .fabric()
        .large()
}

const fn resp(id: u32, name: &'static str, fields: &'static [Field]) -> CommandDef {
    CommandDef::response(id, name, fields, "M").large()
}

static CERT_COMMANDS: [CommandDef; 15] = [
    req(
        cert_cmd::PROVISION_ROOT_CERTIFICATE,
        "ProvisionRootCertificate",
        Response::Command(cert_cmd::PROVISION_ROOT_CERTIFICATE_RESPONSE),
        &PROVISION_ROOT_FIELDS,
        A,
    ),
    resp(
        cert_cmd::PROVISION_ROOT_CERTIFICATE_RESPONSE,
        "ProvisionRootCertificateResponse",
        &CAID_FIELDS,
    ),
    req(
        cert_cmd::FIND_ROOT_CERTIFICATE,
        "FindRootCertificate",
        Response::Command(cert_cmd::FIND_ROOT_CERTIFICATE_RESPONSE),
        &CAID_NULL_FIELDS,
        O,
    ),
    resp(
        cert_cmd::FIND_ROOT_CERTIFICATE_RESPONSE,
        "FindRootCertificateResponse",
        &FIND_ROOT_RESPONSE_FIELDS,
    ),
    req(
        cert_cmd::LOOKUP_ROOT_CERTIFICATE,
        "LookupRootCertificate",
        Response::Command(cert_cmd::LOOKUP_ROOT_CERTIFICATE_RESPONSE),
        &FINGERPRINT_FIELDS,
        O,
    ),
    resp(
        cert_cmd::LOOKUP_ROOT_CERTIFICATE_RESPONSE,
        "LookupRootCertificateResponse",
        &CAID_FIELDS,
    ),
    req(
        cert_cmd::REMOVE_ROOT_CERTIFICATE,
        "RemoveRootCertificate",
        Response::Status,
        &CAID_FIELDS,
        A,
    ),
    req(
        cert_cmd::CLIENT_CSR,
        "ClientCSR",
        Response::Command(cert_cmd::CLIENT_CSR_RESPONSE),
        &CLIENT_CSR_FIELDS,
        A,
    ),
    resp(
        cert_cmd::CLIENT_CSR_RESPONSE,
        "ClientCSRResponse",
        &CLIENT_CSR_RESPONSE_FIELDS,
    ),
    req(
        cert_cmd::PROVISION_CLIENT_CERTIFICATE,
        "ProvisionClientCertificate",
        Response::Status,
        &PROVISION_CLIENT_FIELDS,
        A,
    ),
    req(
        cert_cmd::FIND_CLIENT_CERTIFICATE,
        "FindClientCertificate",
        Response::Command(cert_cmd::FIND_CLIENT_CERTIFICATE_RESPONSE),
        &CCDID_NULL_FIELDS,
        O,
    ),
    resp(
        cert_cmd::FIND_CLIENT_CERTIFICATE_RESPONSE,
        "FindClientCertificateResponse",
        &FIND_CLIENT_RESPONSE_FIELDS,
    ),
    req(
        cert_cmd::LOOKUP_CLIENT_CERTIFICATE,
        "LookupClientCertificate",
        Response::Command(cert_cmd::LOOKUP_CLIENT_CERTIFICATE_RESPONSE),
        &FINGERPRINT_FIELDS,
        O,
    ),
    resp(
        cert_cmd::LOOKUP_CLIENT_CERTIFICATE_RESPONSE,
        "LookupClientCertificateResponse",
        &CCDID_FIELDS,
    ),
    req(
        cert_cmd::REMOVE_CLIENT_CERTIFICATE,
        "RemoveClientCertificate",
        Response::Status,
        &CCDID_FIELDS,
        A,
    ),
];

/// The TLS Certificate Management cluster definition (14.4), revision 1.
pub static CERTIFICATE_MANAGEMENT_DEF: ClusterDef = ClusterDef {
    id: CERTIFICATE_MANAGEMENT_ID,
    name: "TLSCertificateManagement",
    revision: 1,
    classification: Classification::Utility,
    quality: 0,
    features: &[],
    attributes: &CERT_ATTRIBUTES,
    commands: &CERT_COMMANDS,
    events: &[],
};

static CLIENT_ATTRIBUTES: [AttributeDef; 2] = [
    AttributeDef::ro(
        client_attr::MAX_PROVISIONED,
        "MaxProvisioned",
        &MAX_ENDPOINTS,
        "M",
    )
    .q(F),
    AttributeDef::ro(
        client_attr::PROVISIONED_ENDPOINTS,
        "ProvisionedEndpoints",
        &ENDPOINT_LIST,
        "M",
    )
    .fabric(true)
    .q(N),
];

static PROVISION_ENDPOINT_FIELDS: [Field; 5] = [
    f(0, "Hostname", &HOSTNAME, "M"),
    f(1, "Port", &PORT, "M"),
    f(2, "CAID", &ID16, "M"),
    f(3, "CCDID", &ID16_ANY_NULL, "M"),
    f(4, "EndpointID", &ID16_ANY_NULL, "M"),
];
static ENDPOINT_ID_FIELDS: [Field; 1] = [f(0, "EndpointID", &ID16, "M")];
static ENDPOINT_STRUCT_TYPE: DataType = st(Kind::Struct(&ENDPOINT_STRUCT), Constraint::All);
static FIND_ENDPOINT_RESPONSE_FIELDS: [Field; 1] = [f(0, "Endpoint", &ENDPOINT_STRUCT_TYPE, "M")];

static CLIENT_COMMANDS: [CommandDef; 5] = [
    req(
        client_cmd::PROVISION_ENDPOINT,
        "ProvisionEndpoint",
        Response::Command(client_cmd::PROVISION_ENDPOINT_RESPONSE),
        &PROVISION_ENDPOINT_FIELDS,
        A,
    ),
    resp(
        client_cmd::PROVISION_ENDPOINT_RESPONSE,
        "ProvisionEndpointResponse",
        &ENDPOINT_ID_FIELDS,
    ),
    req(
        client_cmd::FIND_ENDPOINT,
        "FindEndpoint",
        Response::Command(client_cmd::FIND_ENDPOINT_RESPONSE),
        &ENDPOINT_ID_FIELDS,
        O,
    ),
    resp(
        client_cmd::FIND_ENDPOINT_RESPONSE,
        "FindEndpointResponse",
        &FIND_ENDPOINT_RESPONSE_FIELDS,
    ),
    req(
        client_cmd::REMOVE_ENDPOINT,
        "RemoveEndpoint",
        Response::Status,
        &ENDPOINT_ID_FIELDS,
        A,
    ),
];

/// The TLS Client Management cluster definition (14.5), revision 1.
pub static CLIENT_MANAGEMENT_DEF: ClusterDef = ClusterDef {
    id: CLIENT_MANAGEMENT_ID,
    name: "TLSClientManagement",
    revision: 1,
    classification: Classification::Utility,
    quality: 0,
    features: &[],
    attributes: &CLIENT_ATTRIBUTES,
    commands: &CLIENT_COMMANDS,
    events: &[],
};

// ----- configuration and state -------------------------------------------------

/// What the node offers. The clusters are on the root endpoint when
/// [`crate::clusters::RootConfig::tls`] is set, which needs Time
/// Synchronization with the NTPClient or TimeSyncClient feature
/// (14.3.1, 14.3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// MaxRootCertificates: root certificates per fabric, 5 to 254.
    pub max_root_certificates: u8,
    /// MaxClientCertificates: client certificate details per fabric, 2
    /// to 254.
    pub max_client_certificates: u8,
    /// MaxProvisioned of TLS Client Management: TLS Endpoints per fabric,
    /// 5 to 254. `None`: the node has TLS Certificate Management only.
    pub max_endpoints: Option<u8>,
}

impl Default for Config {
    /// The minimum of each, with TLS Client Management.
    fn default() -> Self {
        Self {
            max_root_certificates: 5,
            max_client_certificates: 2,
            max_endpoints: Some(5),
        }
    }
}

impl Config {
    /// Whether the numbers are within the attributes' constraints, which
    /// also meet the storage minimums of 14.3.3.
    pub fn valid(&self) -> bool {
        (5..=254).contains(&self.max_root_certificates)
            && (2..=254).contains(&self.max_client_certificates)
            && self.max_endpoints.is_none_or(|n| (5..=254).contains(&n))
    }
}

/// A provisioned root CA certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootCertificate {
    /// Its CAID.
    pub caid: u16,
    /// The fabric it belongs to.
    pub fabric: u8,
    /// The certificate, DER.
    pub der: Vec<u8>,
}

/// Provisioned client certificate details.
#[derive(Clone)]
pub struct ClientCertificate {
    /// Its CCDID.
    pub ccdid: u16,
    /// The fabric it belongs to.
    pub fabric: u8,
    /// The key pair the node generated for it.
    pub key: KeyPair,
    /// The certificate, DER; `None` until provisioned.
    pub der: Option<Vec<u8>>,
    /// The intermediate certificates up to the root, DER.
    pub intermediates: Vec<Vec<u8>>,
}

/// A provisioned TLS Endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsEndpoint {
    /// Its TLSEndpointID.
    pub id: u16,
    /// The fabric it belongs to.
    pub fabric: u8,
    /// The TLS Hostname: a domain name or an IP address.
    pub hostname: Vec<u8>,
    /// The TLS Port Number.
    pub port: u16,
    /// The root that authenticates the server.
    pub caid: u16,
    /// The client certificate details the node presents, if any.
    pub ccdid: Option<u16>,
    /// How many users hold the endpoint now. Never stored: users count
    /// themselves in again after a restart (CORE-14.5.4.2-007).
    pub references: u8,
}

/// What a TLS client connection to a provisioned endpoint uses
/// (14.5.7.1): the server's address, the root to authenticate it, and
/// the client's certificate chain and key when the endpoint has a CCDID.
/// Whoever connects must use TLS 1.3 or later with forward-secret key
/// exchange only (14.2.1), and must refuse a server that does not ask
/// for the client certificate when one is given.
#[derive(Clone)]
pub struct EndpointMaterial {
    /// The TLS Hostname.
    pub hostname: Vec<u8>,
    /// The port.
    pub port: u16,
    /// The root CA certificate, DER.
    pub root: Vec<u8>,
    /// The client certificate, then its intermediates, DER; and the key.
    pub client: Option<(Vec<Vec<u8>>, KeyPair)>,
}

/// Why a command failed.
enum Fail {
    Status(Status),
    Cluster(u8),
}

impl From<Fail> for Invoked {
    fn from(f: Fail) -> Self {
        Invoked::Status(match f {
            Fail::Status(s) => StatusIB::new(s),
            Fail::Cluster(c) => StatusIB::cluster(c),
        })
    }
}

/// The clusters' state, kept in the node core.
#[derive(Clone)]
pub struct Tls {
    /// The configuration.
    pub config: Config,
    roots: Vec<RootCertificate>,
    clients: Vec<ClientCertificate>,
    endpoints: Vec<TlsEndpoint>,
    next_caid: u16,
    next_ccdid: u16,
    next_endpoint: u16,
    changes: Vec<(u32, u32)>,
}

/// The next free identifier from `next`: counting up and wrapping past
/// [`MAX_ID`] to 0, skipping those in use (14.4.4.1, 14.4.4.2, 14.5.4.1).
/// `None` when all are in use.
pub fn allocate(next: &mut u16, used: impl Fn(u16) -> bool) -> Option<u16> {
    for _ in 0..=u32::from(MAX_ID) {
        let id = if *next > MAX_ID { 0 } else { *next };
        *next = if id == MAX_ID { 0 } else { id + 1 };
        if !used(id) {
            return Some(id);
        }
    }
    None
}

/// The X.509 certificate fingerprint (14.2.2.1): SHA-256 of the DER.
pub fn fingerprint(der: &[u8]) -> [u8; 32] {
    weft_crypto::hash(der)
}

/// What [`parse_certificate`] finds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateInfo {
    /// The subject's P-256 public key, uncompressed, when it is one.
    pub p256_key: Option<[u8; PUBLIC_KEY_SIZE_BYTES]>,
}

/// id-ecPublicKey and prime256v1.
const EC_PUBLIC_KEY: &[u8] = weft_cert::x509::oid::EC_PUBLIC_KEY;
const PRIME256V1: &[u8] = weft_cert::x509::oid::PRIME256V1;

/// Checks that `raw` is one X.509 v3 certificate in DER (14.2.2): the
/// RFC 5280 structure with version 3, the same signature algorithm inside
/// and out, valid times and well-formed extensions. Any key and signature
/// algorithm is taken: Web PKI roots are often RSA. The signature itself
/// is checked by the TLS handshake against the chain, not here.
pub fn parse_certificate(raw: &[u8]) -> Option<CertificateInfo> {
    let cert = der::single(raw, tag::SEQUENCE).ok()?;
    let mut c = Reader::new(cert.contents);
    let tbs = c.expect(tag::SEQUENCE).ok()?;
    let outer_alg = c.expect(tag::SEQUENCE).ok()?;
    let sig = c.expect(tag::BIT_STRING).ok()?;
    c.finish().ok()?;
    if sig.contents.first() != Some(&0) || sig.contents.len() < 2 {
        return None;
    }
    algorithm(outer_alg.contents)?;
    let mut t = Reader::new(tbs.contents);
    let version = t.expect(tag::context_constructed(0)).ok()?;
    if der::single(version.contents, tag::INTEGER).ok()?.contents != [2] {
        return None;
    }
    let serial = t.expect(tag::INTEGER).ok()?;
    if serial.contents.is_empty() {
        return None;
    }
    let inner_alg = t.expect(tag::SEQUENCE).ok()?;
    if inner_alg.raw != outer_alg.raw {
        return None;
    }
    t.expect(tag::SEQUENCE).ok()?; // issuer
    let validity = t.expect(tag::SEQUENCE).ok()?;
    let mut v = Reader::new(validity.contents);
    weft_cert::time::parse(&v.read().ok()?).ok()??;
    weft_cert::time::parse(&v.read().ok()?).ok()?;
    v.finish().ok()?;
    t.expect(tag::SEQUENCE).ok()?; // subject
    let spki = t.expect(tag::SEQUENCE).ok()?;
    let mut s = Reader::new(spki.contents);
    let alg = s.expect(tag::SEQUENCE).ok()?;
    let key = s.expect(tag::BIT_STRING).ok()?;
    s.finish().ok()?;
    let (alg_oid, param) = algorithm(alg.contents)?;
    let p256_key = match (alg_oid == EC_PUBLIC_KEY, param, key.contents) {
        (true, Some(p), [0, point @ ..])
            if p == PRIME256V1 && point.len() == PUBLIC_KEY_SIZE_BYTES && point[0] == 4 =>
        {
            Some(point.try_into().ok()?)
        }
        _ => None,
    };
    t.optional(tag::context_primitive(1)).ok()?;
    t.optional(tag::context_primitive(2)).ok()?;
    if let Some(e) = t.optional(tag::context_constructed(3)).ok()? {
        let list = der::single(e.contents, tag::SEQUENCE).ok()?;
        let mut l = Reader::new(list.contents);
        if l.is_empty() {
            return None;
        }
        while !l.is_empty() {
            let ext = l.expect(tag::SEQUENCE).ok()?;
            let mut x = Reader::new(ext.contents);
            x.expect(tag::OID).ok()?;
            if let Some(b) = x.optional(tag::BOOLEAN).ok()?
                && b.contents != [0xFF]
            {
                return None;
            }
            x.expect(tag::OCTET_STRING).ok()?;
            x.finish().ok()?;
        }
    }
    t.finish().ok()?;
    Some(CertificateInfo { p256_key })
}

/// An AlgorithmIdentifier: its OID, and a parameter that is an OID.
fn algorithm(contents: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    let mut a = Reader::new(contents);
    let oid = a.expect(tag::OID).ok()?.contents;
    let param = if a.is_empty() {
        None
    } else {
        let p = a.read().ok()?;
        (p.tag == tag::OID).then_some(p.contents)
    };
    a.finish().ok()?;
    Some((oid, param))
}

/// Whether `h` is a TLS Hostname (14.2.3.1): an IP address in text, or a
/// domain name of letters, digits and hyphens in dot-separated labels.
pub fn valid_hostname(h: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(h) else {
        return false;
    };
    if s.parse::<IpAddr>().is_ok() {
        return true;
    }
    let name = s.strip_suffix('.').unwrap_or(s);
    !name.is_empty()
        && name.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn fabric_field(i: u8) -> Element {
    Element::new(FABRIC_INDEX_TAG, Value::Unsigned(i.into()))
}

fn list(items: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(items.into_iter().map(Element::anonymous).collect())
}

fn nullable_u16(v: Option<&Value>) -> Result<Option<u16>, Fail> {
    match v {
        Some(Value::Null) => Ok(None),
        Some(Value::Unsigned(n)) => u16::try_from(*n)
            .map(Some)
            .map_err(|_| Fail::Status(Status::CONSTRAINT_ERROR)),
        _ => Err(Fail::Status(Status::INVALID_COMMAND)),
    }
}

fn required_u16(fv: &Value, id: u8) -> Result<u16, Fail> {
    fields::uint(fv, id)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(Fail::Status(Status::INVALID_COMMAND))
}

fn required_bytes(fv: &Value, id: u8) -> Result<&[u8], Fail> {
    fields::bytes(fv, id).ok_or(Fail::Status(Status::INVALID_COMMAND))
}

impl RootCertificate {
    fn value(&self, large: bool) -> Value {
        let mut m = vec![ctx(0, Value::Unsigned(self.caid.into()))];
        // Over a transport without Large Messages the certificate is left
        // out (14.4.4.3).
        if large {
            m.push(ctx(1, Value::Bytes(self.der.clone())));
        }
        m.push(fabric_field(self.fabric));
        Value::Structure(m)
    }
}

impl ClientCertificate {
    fn value(&self, large: bool) -> Value {
        let mut m = vec![ctx(0, Value::Unsigned(self.ccdid.into()))];
        // A certificate, or a chain that is not empty, is left out over a
        // transport without Large Messages (14.4.4.4); null and empty say
        // as much as they are.
        match (&self.der, large) {
            (None, _) => m.push(ctx(1, Value::Null)),
            (Some(d), true) => m.push(ctx(1, Value::Bytes(d.clone()))),
            (Some(_), false) => {}
        }
        if large || self.intermediates.is_empty() {
            m.push(ctx(
                2,
                list(self.intermediates.iter().cloned().map(Value::Bytes)),
            ));
        }
        m.push(fabric_field(self.fabric));
        Value::Structure(m)
    }
}

impl TlsEndpoint {
    fn value(&self) -> Value {
        Value::Structure(vec![
            ctx(0, Value::Unsigned(self.id.into())),
            ctx(1, Value::Bytes(self.hostname.clone())),
            ctx(2, Value::Unsigned(self.port.into())),
            ctx(3, Value::Unsigned(self.caid.into())),
            ctx(
                4,
                self.ccdid
                    .map_or(Value::Null, |c| Value::Unsigned(c.into())),
            ),
            ctx(5, Value::Unsigned(self.references.into())),
            fabric_field(self.fabric),
        ])
    }
}

impl Tls {
    /// Empty state for `config`.
    pub fn new(config: Config) -> Self {
        Self {
            config,
            roots: Vec::new(),
            clients: Vec::new(),
            endpoints: Vec::new(),
            next_caid: 0,
            next_ccdid: 0,
            next_endpoint: 0,
            changes: Vec::new(),
        }
    }

    /// The root certificates.
    pub fn roots(&self) -> &[RootCertificate] {
        &self.roots
    }

    /// The client certificate details.
    pub fn clients(&self) -> &[ClientCertificate] {
        &self.clients
    }

    /// The TLS Endpoints.
    pub fn endpoints(&self) -> &[TlsEndpoint] {
        &self.endpoints
    }

    /// Takes the attributes changed since the last call, as (cluster,
    /// attribute).
    pub fn take_changes(&mut self) -> Vec<(u32, u32)> {
        std::mem::take(&mut self.changes)
    }

    fn change(&mut self, cluster: u32, attribute: u32) {
        if !self.changes.contains(&(cluster, attribute)) {
            self.changes.push((cluster, attribute));
        }
    }

    fn roots_changed(&mut self) {
        self.change(
            CERTIFICATE_MANAGEMENT_ID,
            cert_attr::PROVISIONED_ROOT_CERTIFICATES,
        );
    }

    fn clients_changed(&mut self) {
        self.change(
            CERTIFICATE_MANAGEMENT_ID,
            cert_attr::PROVISIONED_CLIENT_CERTIFICATES,
        );
    }

    fn endpoints_changed(&mut self) {
        self.change(CLIENT_MANAGEMENT_ID, client_attr::PROVISIONED_ENDPOINTS);
    }

    /// The material for a TLS connection to endpoint `id` of `fabric`.
    pub fn material(&self, fabric: u8, id: u16) -> Option<EndpointMaterial> {
        let e = self
            .endpoints
            .iter()
            .find(|e| e.id == id && e.fabric == fabric)?;
        let root = self
            .roots
            .iter()
            .find(|r| r.caid == e.caid && r.fabric == fabric)?;
        let client = match e.ccdid {
            None => None,
            Some(cc) => {
                let d = self
                    .clients
                    .iter()
                    .find(|c| c.ccdid == cc && c.fabric == fabric)?;
                let mut chain = vec![d.der.clone()?];
                chain.extend(d.intermediates.iter().cloned());
                Some((chain, d.key.clone()))
            }
        };
        Some(EndpointMaterial {
            hostname: e.hostname.clone(),
            port: e.port,
            root: root.der.clone(),
            client,
        })
    }

    /// One more (`true`) or one fewer user of endpoint `id` of `fabric`.
    /// Whether the endpoint exists and the count could move.
    pub fn reference(&mut self, fabric: u8, id: u16, more: bool) -> bool {
        let Some(e) = self
            .endpoints
            .iter_mut()
            .find(|e| e.id == id && e.fabric == fabric)
        else {
            return false;
        };
        let next = if more {
            e.references.checked_add(1)
        } else {
            e.references.checked_sub(1)
        };
        match next {
            Some(n) => {
                e.references = n;
                self.endpoints_changed();
                true
            }
            None => false,
        }
    }

    /// A fabric was removed: everything it provisioned goes, keys
    /// included.
    pub fn fabric_removed(&mut self, fabric: u8) {
        let (r, c, e) = (self.roots.len(), self.clients.len(), self.endpoints.len());
        self.roots.retain(|x| x.fabric != fabric);
        self.clients.retain(|x| x.fabric != fabric);
        self.endpoints.retain(|x| x.fabric != fabric);
        if self.roots.len() != r {
            self.roots_changed();
        }
        if self.clients.len() != c {
            self.clients_changed();
        }
        if self.endpoints.len() != e {
            self.endpoints_changed();
        }
    }

    /// Factory reset: nothing provisioned, identifiers from 0 again.
    pub fn factory_reset(&mut self) {
        *self = Self::new(self.config);
        self.roots_changed();
        self.clients_changed();
        self.endpoints_changed();
    }

    // ----- commands (14.4.6, 14.5.7) ----------------------------------------

    fn provision_root(&mut self, fabric: u8, utc_known: bool, fv: &Value) -> Result<Invoked, Fail> {
        let cert = required_bytes(fv, 0)?;
        let caid = nullable_u16(fields::get(fv, 1))?;
        if !utc_known {
            return Err(Fail::Status(Status::INVALID_IN_STATE));
        }
        if parse_certificate(cert).is_none() {
            return Err(Fail::Status(Status::DYNAMIC_CONSTRAINT_ERROR));
        }
        let print = fingerprint(cert);
        if self
            .roots
            .iter()
            .any(|r| r.fabric == fabric && fingerprint(&r.der) == print)
        {
            return Err(Fail::Status(Status::ALREADY_EXISTS));
        }
        let id = match caid {
            None => {
                let mine = self.roots.iter().filter(|r| r.fabric == fabric).count();
                if mine >= usize::from(self.config.max_root_certificates) {
                    return Err(Fail::Status(Status::RESOURCE_EXHAUSTED));
                }
                let roots = &self.roots;
                let id = allocate(&mut self.next_caid, |id| roots.iter().any(|r| r.caid == id))
                    .ok_or(Fail::Status(Status::RESOURCE_EXHAUSTED))?;
                self.roots.push(RootCertificate {
                    caid: id,
                    fabric,
                    der: cert.to_vec(),
                });
                id
            }
            Some(id) => {
                let r = self
                    .roots
                    .iter_mut()
                    .find(|r| r.caid == id && r.fabric == fabric)
                    .ok_or(Fail::Status(Status::NOT_FOUND))?;
                r.der = cert.to_vec();
                id
            }
        };
        self.roots_changed();
        Ok(Invoked::Response(
            cert_cmd::PROVISION_ROOT_CERTIFICATE_RESPONSE,
            Value::Structure(vec![ctx(0, Value::Unsigned(id.into()))]),
        ))
    }

    fn find_root(&self, fabric: u8, fv: &Value) -> Result<Invoked, Fail> {
        let caid = nullable_u16(fields::get(fv, 0))?;
        let found: Vec<Value> = self
            .roots
            .iter()
            .filter(|r| r.fabric == fabric && caid.is_none_or(|c| c == r.caid))
            .map(|r| r.value(true))
            .collect();
        if found.is_empty() {
            return Err(Fail::Status(Status::NOT_FOUND));
        }
        Ok(Invoked::Response(
            cert_cmd::FIND_ROOT_CERTIFICATE_RESPONSE,
            Value::Structure(vec![ctx(0, list(found))]),
        ))
    }

    fn lookup_root(&self, fabric: u8, fv: &Value) -> Result<Invoked, Fail> {
        let print = required_bytes(fv, 0)?;
        let r = self
            .roots
            .iter()
            .find(|r| r.fabric == fabric && fingerprint(&r.der) == print)
            .ok_or(Fail::Status(Status::NOT_FOUND))?;
        Ok(Invoked::Response(
            cert_cmd::LOOKUP_ROOT_CERTIFICATE_RESPONSE,
            Value::Structure(vec![ctx(0, Value::Unsigned(r.caid.into()))]),
        ))
    }

    fn remove_root(&mut self, fabric: u8, fv: &Value) -> Result<Invoked, Fail> {
        let caid = required_u16(fv, 0)?;
        let i = self
            .roots
            .iter()
            .position(|r| r.caid == caid && r.fabric == fabric)
            .ok_or(Fail::Status(Status::NOT_FOUND))?;
        if self.endpoints.iter().any(|e| e.caid == caid) {
            return Err(Fail::Status(Status::INVALID_IN_STATE));
        }
        self.roots.remove(i);
        self.roots_changed();
        Ok(Invoked::Status(StatusIB::new(Status::SUCCESS)))
    }

    fn client_csr(
        &mut self,
        fabric: u8,
        fv: &Value,
        operational: &[[u8; PUBLIC_KEY_SIZE_BYTES]],
        drbg: &mut Drbg,
    ) -> Result<Invoked, Fail> {
        let nonce = required_bytes(fv, 0)?;
        let ccdid = nullable_u16(fields::get(fv, 1))?;
        let at = match ccdid {
            None => {
                let mine = self.clients.iter().filter(|c| c.fabric == fabric).count();
                if mine >= usize::from(self.config.max_client_certificates) {
                    return Err(Fail::Status(Status::RESOURCE_EXHAUSTED));
                }
                let key = KeyPair::generate(drbg);
                let public = key.public_key().to_uncompressed();
                let collides = operational.contains(&public)
                    || self
                        .clients
                        .iter()
                        .any(|c| c.key.public_key().to_uncompressed() == public);
                if collides {
                    return Err(Fail::Status(Status::DYNAMIC_CONSTRAINT_ERROR));
                }
                let clients = &self.clients;
                let id = allocate(&mut self.next_ccdid, |id| {
                    clients.iter().any(|c| c.ccdid == id)
                })
                .ok_or(Fail::Status(Status::RESOURCE_EXHAUSTED))?;
                self.clients.push(ClientCertificate {
                    ccdid: id,
                    fabric,
                    key,
                    der: None,
                    intermediates: Vec::new(),
                });
                self.clients_changed();
                self.clients.len() - 1
            }
            Some(id) => self
                .clients
                .iter()
                .position(|c| c.ccdid == id && c.fabric == fabric)
                .ok_or(Fail::Status(Status::NOT_FOUND))?,
        };
        let d = &self.clients[at];
        // The subject is the node's to choose (14.4.6.8); the operational
        // CSR form serves.
        let csr = weft_cert::csr::generate(&d.key, drbg);
        let signature = d.key.sign(drbg, nonce);
        Ok(Invoked::Response(
            cert_cmd::CLIENT_CSR_RESPONSE,
            Value::Structure(vec![
                ctx(0, Value::Unsigned(d.ccdid.into())),
                ctx(1, Value::Bytes(csr)),
                ctx(2, Value::Bytes(signature.0.to_vec())),
            ]),
        ))
    }

    fn provision_client(&mut self, fabric: u8, fv: &Value) -> Result<Invoked, Fail> {
        let ccdid = required_u16(fv, 0)?;
        let cert = required_bytes(fv, 1)?;
        let chain: Vec<Vec<u8>> = match fields::get(fv, 2) {
            Some(Value::Array(items)) => items
                .iter()
                .map(|e| match &e.value {
                    Value::Bytes(b) => Ok(b.clone()),
                    _ => Err(Fail::Status(Status::INVALID_COMMAND)),
                })
                .collect::<Result<_, _>>()?,
            _ => return Err(Fail::Status(Status::INVALID_COMMAND)),
        };
        if self.clients.is_empty() {
            return Err(Fail::Status(Status::NOT_FOUND));
        }
        let print = fingerprint(cert);
        if self.clients.iter().any(|c| {
            c.fabric == fabric && c.der.as_deref().is_some_and(|d| fingerprint(d) == print)
        }) {
            return Err(Fail::Status(Status::ALREADY_EXISTS));
        }
        let i = self
            .clients
            .iter()
            .position(|c| c.ccdid == ccdid && c.fabric == fabric)
            .ok_or(Fail::Status(Status::NOT_FOUND))?;
        let info = parse_certificate(cert).ok_or(Fail::Status(Status::DYNAMIC_CONSTRAINT_ERROR))?;
        if chain.iter().any(|c| parse_certificate(c).is_none()) {
            return Err(Fail::Status(Status::DYNAMIC_CONSTRAINT_ERROR));
        }
        if info.p256_key != Some(self.clients[i].key.public_key().to_uncompressed()) {
            return Err(Fail::Status(Status::DYNAMIC_CONSTRAINT_ERROR));
        }
        let c = &mut self.clients[i];
        c.der = Some(cert.to_vec());
        c.intermediates = chain;
        self.clients_changed();
        Ok(Invoked::Status(StatusIB::new(Status::SUCCESS)))
    }

    fn find_client(&self, fabric: u8, fv: &Value) -> Result<Invoked, Fail> {
        let ccdid = nullable_u16(fields::get(fv, 0))?;
        let found: Vec<Value> = self
            .clients
            .iter()
            .filter(|c| c.fabric == fabric && ccdid.is_none_or(|id| id == c.ccdid))
            .map(|c| c.value(true))
            .collect();
        if found.is_empty() {
            return Err(Fail::Status(Status::NOT_FOUND));
        }
        Ok(Invoked::Response(
            cert_cmd::FIND_CLIENT_CERTIFICATE_RESPONSE,
            Value::Structure(vec![ctx(0, list(found))]),
        ))
    }

    fn lookup_client(&self, fabric: u8, fv: &Value) -> Result<Invoked, Fail> {
        let print = required_bytes(fv, 0)?;
        let c = self
            .clients
            .iter()
            .find(|c| {
                c.fabric == fabric && c.der.as_deref().is_some_and(|d| fingerprint(d) == print)
            })
            .ok_or(Fail::Status(Status::NOT_FOUND))?;
        Ok(Invoked::Response(
            cert_cmd::LOOKUP_CLIENT_CERTIFICATE_RESPONSE,
            Value::Structure(vec![ctx(0, Value::Unsigned(c.ccdid.into()))]),
        ))
    }

    fn remove_client(&mut self, fabric: u8, fv: &Value) -> Result<Invoked, Fail> {
        let ccdid = required_u16(fv, 0)?;
        let i = self
            .clients
            .iter()
            .position(|c| c.ccdid == ccdid && c.fabric == fabric)
            .ok_or(Fail::Status(Status::NOT_FOUND))?;
        if self.endpoints.iter().any(|e| e.ccdid == Some(ccdid)) {
            return Err(Fail::Status(Status::INVALID_IN_STATE));
        }
        // The key pair goes with the entry.
        self.clients.remove(i);
        self.clients_changed();
        Ok(Invoked::Status(StatusIB::new(Status::SUCCESS)))
    }

    fn provision_endpoint(
        &mut self,
        fabric: u8,
        utc_known: bool,
        fv: &Value,
    ) -> Result<Invoked, Fail> {
        let hostname = required_bytes(fv, 0)?.to_vec();
        let port = required_u16(fv, 1)?;
        let caid = required_u16(fv, 2)?;
        let ccdid = nullable_u16(fields::get(fv, 3))?;
        let id = nullable_u16(fields::get(fv, 4))?;
        let max = self
            .config
            .max_endpoints
            .ok_or(Fail::Status(Status::UNSUPPORTED_CLUSTER))?;
        if !utc_known {
            return Err(Fail::Cluster(status::INVALID_TIME));
        }
        if !self
            .roots
            .iter()
            .any(|r| r.caid == caid && r.fabric == fabric)
        {
            return Err(Fail::Cluster(status::ROOT_CERTIFICATE_NOT_FOUND));
        }
        if let Some(cc) = ccdid
            && !self
                .clients
                .iter()
                .any(|c| c.ccdid == cc && c.fabric == fabric)
        {
            return Err(Fail::Cluster(status::CLIENT_CERTIFICATE_NOT_FOUND));
        }
        if !valid_hostname(&hostname) {
            return Err(Fail::Status(Status::CONSTRAINT_ERROR));
        }
        let same_target =
            |e: &TlsEndpoint| e.fabric == fabric && e.hostname == hostname && e.port == port;
        let id = match id {
            None => {
                let mine = self.endpoints.iter().filter(|e| e.fabric == fabric).count();
                if mine >= usize::from(max) {
                    return Err(Fail::Status(Status::RESOURCE_EXHAUSTED));
                }
                if self.endpoints.iter().any(same_target) {
                    return Err(Fail::Cluster(status::ENDPOINT_ALREADY_INSTALLED));
                }
                let endpoints = &self.endpoints;
                let id = allocate(&mut self.next_endpoint, |id| {
                    endpoints.iter().any(|e| e.id == id)
                })
                .ok_or(Fail::Status(Status::RESOURCE_EXHAUSTED))?;
                self.endpoints.push(TlsEndpoint {
                    id,
                    fabric,
                    hostname,
                    port,
                    caid,
                    ccdid,
                    references: 0,
                });
                id
            }
            Some(id) => {
                let i = self
                    .endpoints
                    .iter()
                    .position(|e| e.id == id && e.fabric == fabric)
                    .ok_or(Fail::Status(Status::NOT_FOUND))?;
                if self.endpoints.iter().any(|e| e.id != id && same_target(e)) {
                    return Err(Fail::Cluster(status::ENDPOINT_ALREADY_INSTALLED));
                }
                let e = &mut self.endpoints[i];
                e.hostname = hostname;
                e.port = port;
                e.caid = caid;
                e.ccdid = ccdid;
                id
            }
        };
        self.endpoints_changed();
        Ok(Invoked::Response(
            client_cmd::PROVISION_ENDPOINT_RESPONSE,
            Value::Structure(vec![ctx(0, Value::Unsigned(id.into()))]),
        ))
    }

    fn find_endpoint(&self, fabric: u8, fv: &Value) -> Result<Invoked, Fail> {
        let id = required_u16(fv, 0)?;
        let e = self
            .endpoints
            .iter()
            .find(|e| e.id == id && e.fabric == fabric)
            .ok_or(Fail::Status(Status::NOT_FOUND))?;
        Ok(Invoked::Response(
            client_cmd::FIND_ENDPOINT_RESPONSE,
            Value::Structure(vec![ctx(0, e.value())]),
        ))
    }

    fn remove_endpoint(&mut self, fabric: u8, fv: &Value) -> Result<Invoked, Fail> {
        let id = required_u16(fv, 0)?;
        let i = self
            .endpoints
            .iter()
            .position(|e| e.id == id && e.fabric == fabric)
            .ok_or(Fail::Status(Status::NOT_FOUND))?;
        if self.endpoints[i].references > 0 {
            return Err(Fail::Status(Status::INVALID_IN_STATE));
        }
        self.endpoints.remove(i);
        self.endpoints_changed();
        Ok(Invoked::Status(StatusIB::new(Status::SUCCESS)))
    }

    // ----- persistence ----------------------------------------------------

    /// The state as stored: everything but the reference counts.
    pub fn to_value(&self) -> Value {
        let roots = self.roots.iter().map(|r| {
            Value::Structure(vec![
                c(0, Value::Unsigned(r.caid.into())),
                c(1, Value::Unsigned(r.fabric.into())),
                c(2, Value::Bytes(r.der.clone())),
            ])
        });
        let clients = self.clients.iter().map(|d| {
            let mut m = vec![
                c(0, Value::Unsigned(d.ccdid.into())),
                c(1, Value::Unsigned(d.fabric.into())),
                c(2, Value::Bytes(d.key.private_bytes().to_vec())),
                c(4, list(d.intermediates.iter().cloned().map(Value::Bytes))),
            ];
            if let Some(der) = &d.der {
                m.push(c(3, Value::Bytes(der.clone())));
            }
            Value::Structure(m)
        });
        let endpoints = self.endpoints.iter().map(|e| {
            let mut m = vec![
                c(0, Value::Unsigned(e.id.into())),
                c(1, Value::Unsigned(e.fabric.into())),
                c(2, Value::Bytes(e.hostname.clone())),
                c(3, Value::Unsigned(e.port.into())),
                c(4, Value::Unsigned(e.caid.into())),
            ];
            if let Some(cc) = e.ccdid {
                m.push(c(5, Value::Unsigned(cc.into())));
            }
            Value::Structure(m)
        });
        Value::Structure(vec![
            c(0, Value::Unsigned(self.next_caid.into())),
            c(1, Value::Unsigned(self.next_ccdid.into())),
            c(2, Value::Unsigned(self.next_endpoint.into())),
            c(3, list(roots)),
            c(4, list(clients)),
            c(5, list(endpoints)),
        ])
    }

    /// Restores [`Tls::to_value`]. Reference counts start at 0: users
    /// count themselves in again (CORE-14.5.4.2-007).
    pub fn restore(&mut self, v: &Value) -> Result<(), Corrupt> {
        let m = Fields::of(v)?;
        let bytes_list = |v: Option<&Value>| -> Result<Vec<Vec<u8>>, Corrupt> {
            match v {
                Some(Value::Array(items)) => items
                    .iter()
                    .map(|e| match &e.value {
                        Value::Bytes(b) => Ok(b.clone()),
                        _ => Err(Corrupt("TLS chain")),
                    })
                    .collect(),
                _ => Err(Corrupt("TLS chain")),
            }
        };
        let mut roots = Vec::new();
        for e in m.array(3)? {
            let r = Fields::of(&e.value)?;
            roots.push(RootCertificate {
                caid: r.small(0)?,
                fabric: r.small(1)?,
                der: r.bytes(2)?.to_vec(),
            });
        }
        let mut clients = Vec::new();
        for e in m.array(4)? {
            let d = Fields::of(&e.value)?;
            clients.push(ClientCertificate {
                ccdid: d.small(0)?,
                fabric: d.small(1)?,
                key: KeyPair::from_private_bytes(d.bytes(2)?)
                    .map_err(|_| Corrupt("TLS client key"))?,
                der: d.opt_bytes(3)?.map(<[u8]>::to_vec),
                intermediates: bytes_list(d.get(4))?,
            });
        }
        let mut endpoints = Vec::new();
        for e in m.array(5)? {
            let x = Fields::of(&e.value)?;
            endpoints.push(TlsEndpoint {
                id: x.small(0)?,
                fabric: x.small(1)?,
                hostname: x.bytes(2)?.to_vec(),
                port: x.small(3)?,
                caid: x.small(4)?,
                ccdid: match x.get(5) {
                    Some(_) => Some(x.small(5)?),
                    None => None,
                },
                references: 0,
            });
        }
        self.next_caid = m.small(0)?;
        self.next_ccdid = m.small(1)?;
        self.next_endpoint = m.small(2)?;
        self.roots = roots;
        self.clients = clients;
        self.endpoints = endpoints;
        Ok(())
    }
}

// ----- servers -------------------------------------------------------------------

fn utc_known(c: &crate::core::NodeCore, req: &Request<'_>) -> bool {
    let now = crate::app::ms(req.now);
    c.time_sync
        .as_ref()
        .is_some_and(|ts| ts.utc_us(now).is_some())
}

/// The TLS Certificate Management server.
pub struct TlsCertificateManagement {
    core: Shared,
}

impl TlsCertificateManagement {
    /// A server over the node core.
    pub fn new(core: Shared) -> Self {
        Self { core }
    }
}

impl ClusterServer for TlsCertificateManagement {
    fn read(&self, req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        let c = lock(&self.core);
        let tls = c.tls.as_ref().ok_or(Status::UNSUPPORTED_CLUSTER)?;
        let large = req.large_transport;
        Ok(match attribute {
            cert_attr::MAX_ROOT_CERTIFICATES => {
                Value::Unsigned(tls.config.max_root_certificates.into())
            }
            cert_attr::PROVISIONED_ROOT_CERTIFICATES => {
                list(tls.roots.iter().map(|r| r.value(large)))
            }
            cert_attr::MAX_CLIENT_CERTIFICATES => {
                Value::Unsigned(tls.config.max_client_certificates.into())
            }
            cert_attr::PROVISIONED_CLIENT_CERTIFICATES => {
                list(tls.clients.iter().map(|d| d.value(large)))
            }
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn invoke(&mut self, req: &mut Request<'_>, command: u32, fv: &Value) -> Invoked {
        let Some(fabric) = req.accessing().fabric() else {
            return Invoked::Status(StatusIB::new(Status::UNSUPPORTED_ACCESS));
        };
        let c = &mut *lock(&self.core);
        let utc = utc_known(c, req);
        let operational: Vec<[u8; PUBLIC_KEY_SIZE_BYTES]> = c
            .fabrics
            .iter()
            .map(|f| f.key.public_key().to_uncompressed())
            .collect();
        let mut tls = match c.tls.take() {
            Some(t) => t,
            None => return Invoked::Status(StatusIB::new(Status::UNSUPPORTED_CLUSTER)),
        };
        let r = match command {
            cert_cmd::PROVISION_ROOT_CERTIFICATE => tls.provision_root(fabric, utc, fv),
            cert_cmd::FIND_ROOT_CERTIFICATE => tls.find_root(fabric, fv),
            cert_cmd::LOOKUP_ROOT_CERTIFICATE => tls.lookup_root(fabric, fv),
            cert_cmd::REMOVE_ROOT_CERTIFICATE => tls.remove_root(fabric, fv),
            cert_cmd::CLIENT_CSR => tls.client_csr(fabric, fv, &operational, c.drbg()),
            cert_cmd::PROVISION_CLIENT_CERTIFICATE => tls.provision_client(fabric, fv),
            cert_cmd::FIND_CLIENT_CERTIFICATE => tls.find_client(fabric, fv),
            cert_cmd::LOOKUP_CLIENT_CERTIFICATE => tls.lookup_client(fabric, fv),
            cert_cmd::REMOVE_CLIENT_CERTIFICATE => tls.remove_client(fabric, fv),
            _ => Err(Fail::Status(Status::UNSUPPORTED_COMMAND)),
        };
        c.tls = Some(tls);
        c.tls_flush();
        super::flush(c, req);
        r.unwrap_or_else(Invoked::from)
    }
}

/// The TLS Client Management server.
pub struct TlsClientManagement {
    core: Shared,
}

impl TlsClientManagement {
    /// A server over the node core.
    pub fn new(core: Shared) -> Self {
        Self { core }
    }
}

impl ClusterServer for TlsClientManagement {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        let c = lock(&self.core);
        let tls = c.tls.as_ref().ok_or(Status::UNSUPPORTED_CLUSTER)?;
        Ok(match attribute {
            client_attr::MAX_PROVISIONED => {
                Value::Unsigned(tls.config.max_endpoints.unwrap_or(0).into())
            }
            client_attr::PROVISIONED_ENDPOINTS => {
                list(tls.endpoints.iter().map(TlsEndpoint::value))
            }
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn invoke(&mut self, req: &mut Request<'_>, command: u32, fv: &Value) -> Invoked {
        let Some(fabric) = req.accessing().fabric() else {
            return Invoked::Status(StatusIB::new(Status::UNSUPPORTED_ACCESS));
        };
        let c = &mut *lock(&self.core);
        let utc = utc_known(c, req);
        let Some(tls) = c.tls.as_mut() else {
            return Invoked::Status(StatusIB::new(Status::UNSUPPORTED_CLUSTER));
        };
        let r = match command {
            client_cmd::PROVISION_ENDPOINT => tls.provision_endpoint(fabric, utc, fv),
            client_cmd::FIND_ENDPOINT => tls.find_endpoint(fabric, fv),
            client_cmd::REMOVE_ENDPOINT => tls.remove_endpoint(fabric, fv),
            _ => Err(Fail::Status(Status::UNSUPPORTED_COMMAND)),
        };
        c.tls_flush();
        super::flush(c, req);
        r.unwrap_or_else(Invoked::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Identifiers count up from 0, wrap past 65534 to 0, and skip those
    // in use.
    // req: CORE-14.4.4.1-001, CORE-14.4.4.1-002, CORE-14.4.4.1-003, CORE-14.4.4.1-004, CORE-14.4.4.2-001, CORE-14.4.4.2-002, CORE-14.4.4.2-003, CORE-14.4.4.2-004, CORE-14.5.4.1-001, CORE-14.5.4.1-002, CORE-14.5.4.1-003, CORE-14.5.4.1-004
    #[test]
    fn identifiers_count_up_wrap_and_skip_used() {
        let mut next = 0;
        assert_eq!(allocate(&mut next, |_| false), Some(0));
        assert_eq!(allocate(&mut next, |_| false), Some(1));
        let mut next = MAX_ID;
        assert_eq!(allocate(&mut next, |_| false), Some(MAX_ID));
        assert_eq!(allocate(&mut next, |_| false), Some(0));
        let mut next = MAX_ID - 1;
        let used = [MAX_ID - 1, MAX_ID, 0, 1];
        assert_eq!(allocate(&mut next, |i| used.contains(&i)), Some(2));
        assert_eq!(next, 3);
        let mut next = 7;
        assert_eq!(allocate(&mut next, |_| true), None);
    }

    // TLS Hostnames: domain names and IP addresses, nothing else.
    // req: CORE-14.2.3.1-001
    #[test]
    fn hostnames() {
        for ok in [
            "example.com",
            "cam-1.local",
            "a.io",
            "printer.local.",
            "192.0.2.7",
            "2001:db8::1",
        ] {
            assert!(valid_hostname(ok.as_bytes()), "{ok}");
        }
        for bad in [
            "exa mple.com",
            "-bad.com",
            "bad-.com",
            "a..b",
            "host:443",
            "https://x.com",
            "",
        ] {
            assert!(!valid_hostname(bad.as_bytes()), "{bad}");
        }
        assert!(!valid_hostname(&[0xC0, 0, 2, 7]));
    }
}
