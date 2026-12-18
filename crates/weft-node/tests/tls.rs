//! TLS Certificate Management (Core 14.4) and TLS Client Management
//! (Core 14.5) end to end: root certificates, client certificate details
//! from a node-generated key, TLS Endpoints, the Large Message transport
//! and time they need, fabric scoping, persistence, and what the node
//! hands to whatever makes the TLS connection.

mod support;

use std::time::Instant;

use support::wire::*;
use support::{IPK, NODE, b, field, fields, response, u};
use weft_cert::der::{self, tag};
use weft_crypto::{Drbg, KeyPair, PublicKey, Signature};
use weft_im::*;
use weft_message::SessionHandle;
use weft_message::layer::DEFAULT_MAX_TCP_MESSAGE_SIZE;
use weft_node::clusters::operational_credentials as oc;
use weft_node::clusters::time_synchronization::{self as ts, Granularity};
use weft_node::clusters::tls::{
    self, CERTIFICATE_MANAGEMENT_ID as CM, CLIENT_MANAGEMENT_ID as CL, cert_attr, cert_cmd,
    client_attr, client_cmd,
};
use weft_node::runtime::{Config as NodeConfig, MemoryStore, Node};
use weft_onboarding::CommissioningFlow;
use weft_session::fabric::{EpochKey, OperationalCredentials};
use weft_tlv::{Element, Value};

/// 2026-12-18 00:00:00 UTC in epoch-us.
const UTC: u64 = (1_797_552_000 - 946_684_800) * 1_000_000;
const CLUSTER_REVISION: u32 = 0xFFFD;
const FABRIC_INDEX: u8 = 0xFE;

// ----- certificates ---------------------------------------------------------

fn oid(arcs: &[u64]) -> Vec<u8> {
    der::wrap(tag::OID, &der::oid_contents(arcs))
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    der::wrap(tag::SEQUENCE, &parts.concat())
}

fn name(cn: &str) -> Vec<u8> {
    let atv = seq(&[
        &oid(&[2, 5, 4, 3]),
        &der::wrap(tag::UTF8_STRING, cn.as_bytes()),
    ]);
    seq(&[&der::wrap(tag::SET, &atv)])
}

/// The subject key of a test certificate.
enum Subject<'a> {
    /// A P-256 key, the certificate signed with ECDSA.
    P256(&'a [u8; 65]),
    /// An RSA key, the certificate with an RSA signature, as many Web PKI
    /// roots are.
    Rsa,
}

/// An X.509 v3 certificate in DER, signed by `signer` when ECDSA.
fn x509(serial: u64, cn: &str, subject: Subject<'_>, signer: &KeyPair, drbg: &mut Drbg) -> Vec<u8> {
    x509_version(2, serial, cn, subject, signer, drbg)
}

fn x509_version(
    version: u8,
    serial: u64,
    cn: &str,
    subject: Subject<'_>,
    signer: &KeyPair,
    drbg: &mut Drbg,
) -> Vec<u8> {
    let null = der::wrap(tag::NULL, &[]);
    let (alg, spki) = match subject {
        Subject::P256(point) => (
            seq(&[&oid(&[1, 2, 840, 10045, 4, 3, 2])]),
            weft_cert::cert::spki_der(point),
        ),
        Subject::Rsa => {
            let mut modulus = vec![0x00, 0xC3];
            modulus.extend((0..255u8).map(|i| i.wrapping_mul(31) | 1));
            let key = seq(&[
                &der::wrap(tag::INTEGER, &modulus),
                &der::wrap(tag::INTEGER, &[0x01, 0x00, 0x01]),
            ]);
            let mut bits = vec![0];
            bits.extend(key);
            (
                seq(&[&oid(&[1, 2, 840, 113549, 1, 1, 11]), &null]),
                seq(&[
                    &seq(&[&oid(&[1, 2, 840, 113549, 1, 1, 1]), &null]),
                    &der::wrap(tag::BIT_STRING, &bits),
                ]),
            )
        }
    };
    let rsa = alg.len() > 12;
    let ca = seq(&[
        &oid(&[2, 5, 29, 19]),
        &der::wrap(tag::BOOLEAN, &[0xFF]),
        &der::wrap(
            tag::OCTET_STRING,
            &seq(&[&der::wrap(tag::BOOLEAN, &[0xFF])]),
        ),
    ]);
    let tbs = seq(&[
        &der::wrap(
            tag::context_constructed(0),
            &der::wrap(tag::INTEGER, &[version]),
        ),
        &der::wrap(
            tag::INTEGER,
            &der::unsigned_integer_contents(&serial.to_be_bytes()),
        ),
        &alg,
        &name("Test CA"),
        &seq(&[
            &der::wrap(tag::UTC_TIME, b"200101000000Z"),
            &der::wrap(tag::UTC_TIME, b"491231235959Z"),
        ]),
        &name(cn),
        &spki,
        &der::wrap(tag::context_constructed(3), &seq(&[&ca])),
    ]);
    let mut sig = vec![0];
    if rsa {
        sig.extend([0x5A; 256]);
    } else {
        let s = signer.sign(drbg, &tbs);
        sig.extend(weft_cert::cert::ecdsa_sig_der(&s.0));
    }
    seq(&[&tbs, &alg, &der::wrap(tag::BIT_STRING, &sig)])
}

// ----- the world ---------------------------------------------------------------

fn node_config(tls: Option<tls::Config>, time_sync: Option<ts::Config>) -> NodeConfig {
    let mut cfg = NodeConfig::new("eth0");
    cfg.tcp = Some(DEFAULT_MAX_TCP_MESSAGE_SIZE);
    cfg.root.time_sync = time_sync;
    cfg.root.tls = tls;
    cfg
}

fn synced() -> Option<ts::Config> {
    Some(ts::Config {
        time_sync_client: true,
        ..Default::default()
    })
}

struct T {
    w: World,
    a: usize,
    /// CASE over UDP: no Large Messages.
    udp: SessionHandle,
    /// CASE over TCP.
    s: SessionHandle,
    ca: KeyPair,
}

type Answer = Result<Option<Value>, StatusIB>;

fn setup_with(c: tls::Config, set_time: bool) -> T {
    let mut w = World::configured(
        CommissioningFlow::Standard,
        node_config(Some(c), synced()),
        MemoryStore::default(),
        Instant::now(),
    );
    let a = w.admin();
    let (_, udp) = w.commission(a, NODE);
    let s = w.case_tcp(a, NODE).expect("CASE over TCP");
    let ca = KeyPair::generate(&mut w.drbg);
    let mut t = T { w, a, udp, s, ca };
    if set_time {
        t.set_time();
    }
    t
}

fn setup() -> T {
    setup_with(tls::Config::default(), true)
}

fn st(s: Status) -> StatusIB {
    StatusIB::new(s)
}

fn list(v: Vec<Value>) -> Value {
    Value::Array(v.into_iter().map(Element::anonymous).collect())
}

fn items(v: &Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a.iter().map(|e| e.value.clone()).collect(),
        _ => panic!("not a list: {v:?}"),
    }
}

fn num(v: Option<&Value>) -> u64 {
    match v {
        Some(Value::Unsigned(n)) => *n,
        _ => panic!("not an unsigned integer: {v:?}"),
    }
}

impl T {
    fn set_time(&mut self) {
        let (a, c) = (self.a, self.udp);
        let r = self
            .w
            .invoke(
                a,
                c,
                ts::ID,
                ts::cmd::SET_UTC_TIME,
                fields(&[(0, u(UTC)), (1, u(Granularity::Seconds as u64))]),
                None,
            )
            .unwrap();
        assert_eq!(support::status(&r), StatusIB::SUCCESS);
    }

    fn on(
        &mut self,
        s: SessionHandle,
        cluster: u32,
        cmd: u32,
        f: Value,
        resp: Option<u32>,
    ) -> Answer {
        let a = self.a;
        let r = self
            .w
            .invoke(a, s, cluster, cmd, f, resp)
            .expect("answered");
        match response(&r) {
            Ok((id, v)) => {
                assert_eq!(Some(id), resp, "the response command");
                Ok(Some(v))
            }
            Err(s) if s == StatusIB::SUCCESS => Ok(None),
            Err(s) => Err(s),
        }
    }

    fn call(&mut self, cluster: u32, cmd: u32, f: Value, resp: Option<u32>) -> Answer {
        let s = self.s;
        self.on(s, cluster, cmd, f, resp)
    }

    fn rd(&mut self, s: SessionHandle, cluster: u32, attr: u32) -> Value {
        let a = self.a;
        self.w.read(a, s, cluster, attr).expect("readable")
    }

    fn provision_root(&mut self, cert: &[u8], caid: Option<u16>) -> Result<u16, StatusIB> {
        let id = caid.map_or(Value::Null, |c| u(c.into()));
        self.call(
            CM,
            cert_cmd::PROVISION_ROOT_CERTIFICATE,
            fields(&[(0, b(cert)), (1, id)]),
            Some(cert_cmd::PROVISION_ROOT_CERTIFICATE_RESPONSE),
        )
        .map(|v| num(field(&v.unwrap(), 0)) as u16)
    }

    fn find_root(&mut self, caid: Option<u16>) -> Result<Vec<Value>, StatusIB> {
        let id = caid.map_or(Value::Null, |c| u(c.into()));
        self.call(
            CM,
            cert_cmd::FIND_ROOT_CERTIFICATE,
            fields(&[(0, id)]),
            Some(cert_cmd::FIND_ROOT_CERTIFICATE_RESPONSE),
        )
        .map(|v| items(field(&v.unwrap(), 0).unwrap()))
    }

    fn lookup(&mut self, cmd: u32, resp: u32, print: &[u8]) -> Result<u16, StatusIB> {
        self.call(CM, cmd, fields(&[(0, b(print))]), Some(resp))
            .map(|v| num(field(&v.unwrap(), 0)) as u16)
    }

    fn remove(&mut self, cluster: u32, cmd: u32, id: u16) -> Answer {
        self.call(cluster, cmd, fields(&[(0, u(id.into()))]), None)
    }

    /// ClientCSR: the CCDID, the CSR's key, and the nonce signature
    /// checked against that key.
    fn client_csr(&mut self, ccdid: Option<u16>) -> Result<(u16, [u8; 65]), StatusIB> {
        let nonce = [0x3C; 32];
        let id = ccdid.map_or(Value::Null, |c| u(c.into()));
        let v = self
            .call(
                CM,
                cert_cmd::CLIENT_CSR,
                fields(&[(0, b(&nonce)), (1, id)]),
                Some(cert_cmd::CLIENT_CSR_RESPONSE),
            )?
            .unwrap();
        let Some(Value::Bytes(csr)) = field(&v, 1) else {
            panic!("CSR")
        };
        // A PKCS #10 request, its own signature good.
        let key = weft_cert::csr::verify(csr).expect("a valid PKCS #10 CSR");
        let Some(Value::Bytes(sig)) = field(&v, 2) else {
            panic!("NonceSignature")
        };
        let sig = Signature(sig.as_slice().try_into().expect("64 octets"));
        PublicKey::from_sec1(&key)
            .unwrap()
            .verify(&nonce, &sig)
            .expect("the nonce signed by the CSR's key");
        Ok((num(field(&v, 0)) as u16, key))
    }

    fn provision_client(&mut self, ccdid: u16, cert: &[u8], chain: &[Vec<u8>]) -> Answer {
        self.call(
            CM,
            cert_cmd::PROVISION_CLIENT_CERTIFICATE,
            fields(&[
                (0, u(ccdid.into())),
                (1, b(cert)),
                (2, list(chain.iter().map(|c| b(c)).collect())),
            ]),
            None,
        )
    }

    fn find_client(&mut self, ccdid: Option<u16>) -> Result<Vec<Value>, StatusIB> {
        let id = ccdid.map_or(Value::Null, |c| u(c.into()));
        self.call(
            CM,
            cert_cmd::FIND_CLIENT_CERTIFICATE,
            fields(&[(0, id)]),
            Some(cert_cmd::FIND_CLIENT_CERTIFICATE_RESPONSE),
        )
        .map(|v| items(field(&v.unwrap(), 0).unwrap()))
    }

    fn provision_endpoint(
        &mut self,
        host: &str,
        port: u16,
        caid: u16,
        ccdid: Option<u16>,
        id: Option<u16>,
    ) -> Result<u16, StatusIB> {
        self.call(
            CL,
            client_cmd::PROVISION_ENDPOINT,
            fields(&[
                (0, b(host.as_bytes())),
                (1, u(port.into())),
                (2, u(caid.into())),
                (3, ccdid.map_or(Value::Null, |c| u(c.into()))),
                (4, id.map_or(Value::Null, |c| u(c.into()))),
            ]),
            Some(client_cmd::PROVISION_ENDPOINT_RESPONSE),
        )
        .map(|v| num(field(&v.unwrap(), 0)) as u16)
    }

    fn find_endpoint(&mut self, id: u16) -> Result<Value, StatusIB> {
        self.call(
            CL,
            client_cmd::FIND_ENDPOINT,
            fields(&[(0, u(id.into()))]),
            Some(client_cmd::FIND_ENDPOINT_RESPONSE),
        )
        .map(|v| field(&v.unwrap(), 0).unwrap().clone())
    }

    fn root_cert(&mut self, serial: u64) -> Vec<u8> {
        let key = KeyPair::generate(&mut self.w.drbg);
        let point = key.public_key().to_uncompressed();
        x509(
            serial,
            "Root",
            Subject::P256(&point),
            &key,
            &mut self.w.drbg,
        )
    }

    fn rsa_root(&mut self, serial: u64) -> Vec<u8> {
        x509(serial, "RSA Root", Subject::Rsa, &self.ca, &mut self.w.drbg)
    }

    /// A client certificate for `key`, and one intermediate.
    fn issue(&mut self, serial: u64, key: &[u8; 65]) -> (Vec<u8>, Vec<u8>) {
        let ca_point = self.ca.public_key().to_uncompressed();
        let ica = x509(
            serial + 1000,
            "ICA",
            Subject::P256(&ca_point),
            &self.ca,
            &mut self.w.drbg,
        );
        let cert = x509(
            serial,
            "client",
            Subject::P256(key),
            &self.ca,
            &mut self.w.drbg,
        );
        (cert, ica)
    }
}

fn fail(s: Status) -> Answer {
    Err(st(s))
}

// ----- tests ---------------------------------------------------------------------

// Both clusters are on the root endpoint, at revision 1, with the maxima
// configured (each at least the storage minimum); TLS needs Time
// Synchronization with a client feature, and TLS Client Management is
// left out when no endpoints are configured.
// req: CORE-14.3.1-001, CORE-14.3.1-002, CORE-14.3.1.1-001, CORE-14.3.1.2-001, CORE-14.3.2-001, CORE-14.3.3.1-001, CORE-14.3.3.1-002, CORE-14.3.3.2-001, CORE-14.4-001, CORE-14.4.1-001, CORE-14.4.5.1-001, CORE-14.4.5.3-001, CORE-14.5-001, CORE-14.5.1-001, CORE-14.5.6.1-001
#[test]
fn clusters_on_the_root_with_time_synchronization() {
    let mut t = setup_with(
        tls::Config {
            max_root_certificates: 7,
            max_client_certificates: 3,
            max_endpoints: Some(6),
        },
        false,
    );
    let s = t.udp;
    assert_eq!(t.rd(s, CM, CLUSTER_REVISION), u(1));
    assert_eq!(t.rd(s, CL, CLUSTER_REVISION), u(1));
    assert_eq!(t.rd(s, CM, cert_attr::MAX_ROOT_CERTIFICATES), u(7));
    assert_eq!(t.rd(s, CM, cert_attr::MAX_CLIENT_CERTIFICATES), u(3));
    assert_eq!(t.rd(s, CL, client_attr::MAX_PROVISIONED), u(6));
    for at in [
        cert_attr::PROVISIONED_ROOT_CERTIFICATES,
        cert_attr::PROVISIONED_CLIENT_CERTIFICATES,
    ] {
        assert_eq!(t.rd(s, CM, at), list(vec![]));
    }
    assert_eq!(
        t.rd(s, CL, client_attr::PROVISIONED_ENDPOINTS),
        list(vec![])
    );

    // Certificate management alone.
    let mut w = World::configured(
        CommissioningFlow::Standard,
        node_config(
            Some(tls::Config {
                max_endpoints: None,
                ..Default::default()
            }),
            synced(),
        ),
        MemoryStore::default(),
        Instant::now(),
    );
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    assert!(w.read(a, c, CM, cert_attr::MAX_ROOT_CERTIFICATES).is_ok());
    assert_eq!(
        w.read(a, c, CL, client_attr::MAX_PROVISIONED),
        Err(Status::UNSUPPORTED_CLUSTER)
    );

    // Refused configurations: no time client, or maxima below the minima.
    let start = |cfg: NodeConfig| {
        Node::new(
            factory(CommissioningFlow::Standard),
            cfg,
            MemoryStore::default(),
            Some(host()),
            Instant::now(),
        )
        .is_ok()
    };
    assert!(start(node_config(Some(Default::default()), synced())));
    assert!(!start(node_config(Some(Default::default()), None)));
    assert!(!start(node_config(
        Some(Default::default()),
        Some(ts::Config {
            ntp_server: true,
            ..Default::default()
        })
    )));
    for bad in [
        tls::Config {
            max_root_certificates: 4,
            ..Default::default()
        },
        tls::Config {
            max_client_certificates: 1,
            ..Default::default()
        },
        tls::Config {
            max_endpoints: Some(4),
            ..Default::default()
        },
    ] {
        assert!(!start(node_config(Some(bad), synced())));
    }
}

// Every command of both clusters has the Large Message quality: over UDP
// each is refused before it runs. Provisioning waits for the node to know
// the time.
// req: CORE-14.3.1-002, CORE-14.4.6.1-004, CORE-14.5.7.1-006
#[test]
fn commands_need_a_large_message_transport_and_the_time() {
    let mut t = setup_with(tls::Config::default(), false);
    let udp = t.udp;
    for (cluster, cmd) in [
        (CM, cert_cmd::PROVISION_ROOT_CERTIFICATE),
        (CM, cert_cmd::FIND_ROOT_CERTIFICATE),
        (CM, cert_cmd::LOOKUP_ROOT_CERTIFICATE),
        (CM, cert_cmd::REMOVE_ROOT_CERTIFICATE),
        (CM, cert_cmd::CLIENT_CSR),
        (CM, cert_cmd::PROVISION_CLIENT_CERTIFICATE),
        (CM, cert_cmd::FIND_CLIENT_CERTIFICATE),
        (CM, cert_cmd::LOOKUP_CLIENT_CERTIFICATE),
        (CM, cert_cmd::REMOVE_CLIENT_CERTIFICATE),
        (CL, client_cmd::PROVISION_ENDPOINT),
        (CL, client_cmd::FIND_ENDPOINT),
        (CL, client_cmd::REMOVE_ENDPOINT),
    ] {
        assert_eq!(
            t.on(udp, cluster, cmd, fields(&[]), None),
            fail(Status::INVALID_TRANSPORT_TYPE),
            "{cluster:#x}/{cmd:#x}"
        );
    }
    let root = t.root_cert(1);
    assert_eq!(
        t.provision_root(&root, None),
        Err(st(Status::INVALID_IN_STATE))
    );
    assert_eq!(
        t.provision_endpoint("example.com", 443, 0, None, None),
        Err(StatusIB::cluster(tls::status::INVALID_TIME))
    );
    assert_eq!(
        t.rd(udp, CM, cert_attr::PROVISIONED_ROOT_CERTIFICATES),
        list(vec![])
    );
    t.set_time();
    assert_eq!(t.provision_root(&root, None), Ok(0));
}

// Root certificates: provisioned by DER, named by CAIDs counted from 0,
// found, looked up by fingerprint, rotated, limited per fabric and
// removed; each step's failures in the order given.
// req: CORE-14.2.2-001, CORE-14.2.2-002, CORE-14.2.2.1-001, CORE-14.3.1.1-002, CORE-14.3.1.1-003, CORE-14.4.4.1-001, CORE-14.4.4.3-001, CORE-14.4.4.3-002, CORE-14.4.5.2-001, CORE-14.4.6.1-001, CORE-14.4.6.1-002, CORE-14.4.6.1-003, CORE-14.4.6.1-004, CORE-14.4.6.2-001, CORE-14.4.6.2-002, CORE-14.4.6.3-001, CORE-14.4.6.3-002, CORE-14.4.6.3-003, CORE-14.4.6.4-001, CORE-14.4.6.4-002, CORE-14.4.6.5-001, CORE-14.4.6.5-002, CORE-14.4.6.5-003, CORE-14.4.6.6-001, CORE-14.4.6.6-002, CORE-14.4.6.7-001, CORE-14.4.6.7-002, CORE-14.4.6.7-003
#[test]
fn root_certificates() {
    let mut t = setup();
    assert_eq!(t.find_root(None), Err(st(Status::NOT_FOUND)));
    assert_eq!(
        t.lookup(
            cert_cmd::LOOKUP_ROOT_CERTIFICATE,
            cert_cmd::LOOKUP_ROOT_CERTIFICATE_RESPONSE,
            &[0; 32]
        ),
        Err(st(Status::NOT_FOUND))
    );
    assert_eq!(
        t.remove(CM, cert_cmd::REMOVE_ROOT_CERTIFICATE, 0),
        fail(Status::NOT_FOUND)
    );
    let ec = t.root_cert(1);
    let rsa = t.rsa_root(2);
    assert_eq!(t.provision_root(&ec, None), Ok(0));
    assert_eq!(t.provision_root(&rsa, None), Ok(1));
    assert_eq!(t.provision_root(&ec, None), Err(st(Status::ALREADY_EXISTS)));
    // Not one X.509 v3 certificate in DER.
    let v1 = {
        let k = KeyPair::generate(&mut t.w.drbg);
        let p = k.public_key().to_uncompressed();
        x509_version(0, 3, "v1", Subject::P256(&p), &k, &mut t.w.drbg)
    };
    let mut trailing = t.root_cert(4);
    trailing.push(0);
    let mut cut = t.root_cert(5);
    cut.pop();
    for bad in [b"not a certificate".to_vec(), v1, trailing, cut] {
        assert_eq!(
            t.provision_root(&bad, None),
            Err(st(Status::DYNAMIC_CONSTRAINT_ERROR))
        );
    }

    let all = t.find_root(None).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(field(&all[0], 0), Some(&u(0)));
    assert_eq!(field(&all[0], 1), Some(&b(&ec)));
    assert_eq!(field(&all[1], 1), Some(&b(&rsa)));
    let one = t.find_root(Some(1)).unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(field(&one[0], 0), Some(&u(1)));
    assert_eq!(t.find_root(Some(9)), Err(st(Status::NOT_FOUND)));

    // The fingerprint is SHA-256 of the DER.
    let print = weft_crypto::hash(&rsa);
    assert_eq!(
        t.lookup(
            cert_cmd::LOOKUP_ROOT_CERTIFICATE,
            cert_cmd::LOOKUP_ROOT_CERTIFICATE_RESPONSE,
            &print
        ),
        Ok(1)
    );
    assert_eq!(
        t.lookup(
            cert_cmd::LOOKUP_ROOT_CERTIFICATE,
            cert_cmd::LOOKUP_ROOT_CERTIFICATE_RESPONSE,
            &weft_crypto::hash(b"other")
        ),
        Err(st(Status::NOT_FOUND))
    );

    // Rotation keeps the CAID.
    let next = t.rsa_root(6);
    assert_eq!(t.provision_root(&next, Some(1)), Ok(1));
    assert_eq!(field(&t.find_root(Some(1)).unwrap()[0], 1), Some(&b(&next)));
    let other = t.root_cert(7);
    assert_eq!(
        t.provision_root(&other, Some(9)),
        Err(st(Status::NOT_FOUND))
    );
    assert_eq!(
        t.provision_root(b"junk", Some(1)),
        Err(st(Status::DYNAMIC_CONSTRAINT_ERROR))
    );

    // The attribute lists them, certificates included over TCP.
    let s = t.s;
    let attr = items(&t.rd(s, CM, cert_attr::PROVISIONED_ROOT_CERTIFICATES));
    assert_eq!(attr.len(), 2);
    assert_eq!(field(&attr[1], 1), Some(&b(&next)));
    assert_eq!(field(&attr[1], FABRIC_INDEX), Some(&u(1)));

    // Five per fabric.
    for i in 0..3 {
        let c = t.root_cert(10 + i);
        assert_eq!(t.provision_root(&c, None), Ok(2 + i as u16));
    }
    let c = t.root_cert(20);
    assert_eq!(
        t.provision_root(&c, None),
        Err(st(Status::RESOURCE_EXHAUSTED))
    );

    assert_eq!(t.remove(CM, cert_cmd::REMOVE_ROOT_CERTIFICATE, 0), Ok(None));
    assert_eq!(
        t.remove(CM, cert_cmd::REMOVE_ROOT_CERTIFICATE, 0),
        fail(Status::NOT_FOUND)
    );
    assert_eq!(t.find_root(Some(0)), Err(st(Status::NOT_FOUND)));
    // A freed CAID is not taken again while the counter moves on.
    assert_eq!(t.provision_root(&ec, None), Ok(5));
}

// Without Large Messages the certificates are left out of the attribute
// lists: Certificate always, ClientCertificate when not null, the chain
// when not empty.
// req: CORE-14.4.4.3-003, CORE-14.4.4.3-004, CORE-14.4.4.4-003, CORE-14.4.4.4-004, CORE-14.4.4.4-006, CORE-14.4.4.4-007, CORE-14.4.5.2-002, CORE-14.4.5.4-002
#[test]
fn reads_without_large_messages_leave_certificates_out() {
    let mut t = setup();
    let root = t.root_cert(1);
    t.provision_root(&root, None).unwrap();
    let (pending, _) = t.client_csr(None).unwrap();
    let (done, key) = t.client_csr(None).unwrap();
    let (cert, ica) = t.issue(30, &key);
    assert_eq!(
        t.provision_client(done, &cert, std::slice::from_ref(&ica)),
        Ok(None)
    );
    let (udp, tcp) = (t.udp, t.s);

    let r = items(&t.rd(udp, CM, cert_attr::PROVISIONED_ROOT_CERTIFICATES));
    assert_eq!(field(&r[0], 0), Some(&u(0)));
    assert_eq!(field(&r[0], 1), None);
    let r = items(&t.rd(tcp, CM, cert_attr::PROVISIONED_ROOT_CERTIFICATES));
    assert_eq!(field(&r[0], 1), Some(&b(&root)));

    let c = items(&t.rd(udp, CM, cert_attr::PROVISIONED_CLIENT_CERTIFICATES));
    assert_eq!(c.len(), 2);
    // Not yet provisioned: null and empty are there.
    assert_eq!(field(&c[0], 0), Some(&u(pending.into())));
    assert_eq!(field(&c[0], 1), Some(&Value::Null));
    assert_eq!(field(&c[0], 2), Some(&list(vec![])));
    // Provisioned: neither the certificate nor the chain.
    assert_eq!(field(&c[1], 0), Some(&u(done.into())));
    assert_eq!(field(&c[1], 1), None);
    assert_eq!(field(&c[1], 2), None);
    let c = items(&t.rd(tcp, CM, cert_attr::PROVISIONED_CLIENT_CERTIFICATES));
    assert_eq!(field(&c[1], 1), Some(&b(&cert)));
    assert_eq!(field(&c[1], 2), Some(&list(vec![b(&ica)])));
}

// Client certificate details: the node makes a key pair and a PKCS #10
// CSR, signs the nonce with that key, takes the certificate issued for
// it with its chain, finds, looks up, rotates and removes them.
// req: CORE-14.2.2.1-001, CORE-14.2.2.5-001, CORE-14.3.1.2-002, CORE-14.3.1.2-003, CORE-14.4.4.2-001, CORE-14.4.4.4-001, CORE-14.4.4.4-002, CORE-14.4.4.4-005, CORE-14.4.5.4-001, CORE-14.4.6.8-001, CORE-14.4.6.8-002, CORE-14.4.6.8-003, CORE-14.4.6.8-004, CORE-14.4.6.8-005, CORE-14.4.6.9-001, CORE-14.4.6.9-002, CORE-14.4.6.9-003, CORE-14.4.6.9-004, CORE-14.4.6.10-001, CORE-14.4.6.10-002, CORE-14.4.6.10-003, CORE-14.4.6.10-004, CORE-14.4.6.10-005, CORE-14.4.6.11-001, CORE-14.4.6.11-002, CORE-14.4.6.11-003, CORE-14.4.6.12-001, CORE-14.4.6.12-002, CORE-14.4.6.13-001, CORE-14.4.6.13-002, CORE-14.4.6.13-003, CORE-14.4.6.14-001, CORE-14.4.6.14-002, CORE-14.4.6.15-001, CORE-14.4.6.15-002, CORE-14.4.6.15-003
#[test]
fn client_certificates() {
    let mut t = setup();
    assert_eq!(t.find_client(None), Err(st(Status::NOT_FOUND)));
    let stray = {
        let k = KeyPair::generate(&mut t.w.drbg)
            .public_key()
            .to_uncompressed();
        t.issue(1, &k).0
    };
    assert_eq!(t.provision_client(0, &stray, &[]), fail(Status::NOT_FOUND));
    assert_eq!(
        t.remove(CM, cert_cmd::REMOVE_CLIENT_CERTIFICATE, 0),
        fail(Status::NOT_FOUND)
    );

    let (id, key) = t.client_csr(None).unwrap();
    assert_eq!(id, 0);
    let d = t.find_client(Some(0)).unwrap();
    assert_eq!(d.len(), 1);
    assert_eq!(field(&d[0], 1), Some(&Value::Null));
    assert_eq!(field(&d[0], 2), Some(&list(vec![])));

    // A certificate for another key, and broken certificates, are refused.
    assert_eq!(
        t.provision_client(0, &stray, &[]),
        fail(Status::DYNAMIC_CONSTRAINT_ERROR)
    );
    let (cert, ica) = t.issue(2, &key);
    assert_eq!(
        t.provision_client(0, &cert, &[b"junk".to_vec()]),
        fail(Status::DYNAMIC_CONSTRAINT_ERROR)
    );
    assert_eq!(
        t.provision_client(0, b"junk", &[]),
        fail(Status::DYNAMIC_CONSTRAINT_ERROR)
    );
    assert_eq!(t.provision_client(7, &cert, &[]), fail(Status::NOT_FOUND));
    assert_eq!(
        t.provision_client(0, &cert, std::slice::from_ref(&ica)),
        Ok(None)
    );
    assert_eq!(
        t.provision_client(0, &cert, std::slice::from_ref(&ica)),
        fail(Status::ALREADY_EXISTS)
    );
    let d = t.find_client(None).unwrap();
    assert_eq!(field(&d[0], 1), Some(&b(&cert)));
    assert_eq!(field(&d[0], 2), Some(&list(vec![b(&ica)])));
    assert_eq!(field(&d[0], FABRIC_INDEX), Some(&u(1)));
    assert_eq!(
        t.lookup(
            cert_cmd::LOOKUP_CLIENT_CERTIFICATE,
            cert_cmd::LOOKUP_CLIENT_CERTIFICATE_RESPONSE,
            &weft_crypto::hash(&cert)
        ),
        Ok(0)
    );
    assert_eq!(
        t.lookup(
            cert_cmd::LOOKUP_CLIENT_CERTIFICATE,
            cert_cmd::LOOKUP_CLIENT_CERTIFICATE_RESPONSE,
            &weft_crypto::hash(&ica)
        ),
        Err(st(Status::NOT_FOUND))
    );

    // Rotation: a CSR for the same CCDID uses the same key, and the new
    // certificate replaces the old with no chain.
    assert_eq!(t.client_csr(Some(0)), Ok((0, key)));
    assert_eq!(t.client_csr(Some(5)), Err(st(Status::NOT_FOUND)));
    let (renewed, _) = t.issue(3, &key);
    assert_eq!(t.provision_client(0, &renewed, &[]), Ok(None));
    let d = t.find_client(Some(0)).unwrap();
    assert_eq!(field(&d[0], 1), Some(&b(&renewed)));
    assert_eq!(field(&d[0], 2), Some(&list(vec![])));
    let s = t.s;
    let attr = items(&t.rd(s, CM, cert_attr::PROVISIONED_CLIENT_CERTIFICATES));
    assert_eq!(attr.len(), 1);
    assert_eq!(field(&attr[0], 1), Some(&b(&renewed)));

    // Two per fabric, each with its own key.
    let (second, other_key) = t.client_csr(None).unwrap();
    assert_eq!(second, 1);
    assert_ne!(other_key, key);
    assert_eq!(t.client_csr(None), Err(st(Status::RESOURCE_EXHAUSTED)));
    assert_eq!(t.find_client(None).unwrap().len(), 2);

    assert_eq!(
        t.remove(CM, cert_cmd::REMOVE_CLIENT_CERTIFICATE, 1),
        Ok(None)
    );
    assert_eq!(
        t.remove(CM, cert_cmd::REMOVE_CLIENT_CERTIFICATE, 1),
        fail(Status::NOT_FOUND)
    );
    assert_eq!(t.client_csr(Some(1)), Err(st(Status::NOT_FOUND)));
    assert_eq!(t.find_client(None).unwrap().len(), 1);
    // The next CCDID follows on.
    assert_eq!(t.client_csr(None).unwrap().0, 2);
}

// TLS Endpoints: provisioned against a root and client details of the
// fabric, refused for a second entry to the same host and port, found,
// updated and removed; while one names them, a root or client details
// cannot go, and while the node uses an endpoint it cannot go either.
// The node hands the endpoint's material to whatever connects.
// req: CORE-14.2.3.1-001, CORE-14.3.2.1-001, CORE-14.3.2.1-002, CORE-14.4.6.7-003, CORE-14.4.6.15-003, CORE-14.5.4.1-001, CORE-14.5.4.2-001, CORE-14.5.4.2-002, CORE-14.5.4.2-003, CORE-14.5.4.2-004, CORE-14.5.4.2-005, CORE-14.5.4.2-006, CORE-14.5.6.2-001, CORE-14.5.7.1-001, CORE-14.5.7.1-002, CORE-14.5.7.1-003, CORE-14.5.7.1-004, CORE-14.5.7.1-005, CORE-14.5.7.1-006, CORE-14.5.7.2-001, CORE-14.5.7.3-001, CORE-14.5.7.3-002, CORE-14.5.7.3-003, CORE-14.5.7.4-001, CORE-14.5.7.5-001, CORE-14.5.7.5-002, CORE-14.5.7.5-003
#[test]
fn tls_endpoints() {
    let mut t = setup();
    assert_eq!(t.find_endpoint(0), Err(st(Status::NOT_FOUND)));
    assert_eq!(
        t.remove(CL, client_cmd::REMOVE_ENDPOINT, 0),
        fail(Status::NOT_FOUND)
    );
    assert_eq!(
        t.provision_endpoint("example.com", 443, 0, None, None),
        Err(StatusIB::cluster(tls::status::ROOT_CERTIFICATE_NOT_FOUND))
    );
    let root = t.root_cert(1);
    let caid = t.provision_root(&root, None).unwrap();
    assert_eq!(
        t.provision_endpoint("example.com", 443, caid, Some(0), None),
        Err(StatusIB::cluster(tls::status::CLIENT_CERTIFICATE_NOT_FOUND))
    );
    let (ccdid, key) = t.client_csr(None).unwrap();
    let (cert, ica) = t.issue(2, &key);
    t.provision_client(ccdid, &cert, std::slice::from_ref(&ica))
        .unwrap();
    for bad in ["no such host", "http://example.com", "a..b.com", "-x-.com"] {
        assert_eq!(
            t.provision_endpoint(bad, 443, caid, None, None),
            Err(st(Status::CONSTRAINT_ERROR)),
            "{bad}"
        );
    }

    assert_eq!(
        t.provision_endpoint("camera.example.com", 8443, caid, Some(ccdid), None),
        Ok(0)
    );
    assert_eq!(
        t.provision_endpoint("camera.example.com", 8443, caid, None, None),
        Err(StatusIB::cluster(tls::status::ENDPOINT_ALREADY_INSTALLED))
    );
    assert_eq!(
        t.provision_endpoint("2001:db8::7", 443, caid, None, None),
        Ok(1)
    );
    assert_eq!(
        t.provision_endpoint("camera.example.com", 8443, caid, None, Some(1)),
        Err(StatusIB::cluster(tls::status::ENDPOINT_ALREADY_INSTALLED))
    );
    assert_eq!(
        t.provision_endpoint("192.0.2.9", 443, caid, None, Some(9)),
        Err(st(Status::NOT_FOUND))
    );
    // An update: the same ID, the new values.
    assert_eq!(
        t.provision_endpoint("192.0.2.9", 4433, caid, None, Some(1)),
        Ok(1)
    );

    let e = t.find_endpoint(0).unwrap();
    assert_eq!(field(&e, 0), Some(&u(0)));
    assert_eq!(field(&e, 1), Some(&b(b"camera.example.com")));
    assert_eq!(field(&e, 2), Some(&u(8443)));
    assert_eq!(field(&e, 3), Some(&u(caid.into())));
    assert_eq!(field(&e, 4), Some(&u(ccdid.into())));
    assert_eq!(field(&e, 5), Some(&u(0)));
    let e = t.find_endpoint(1).unwrap();
    assert_eq!(field(&e, 1), Some(&b(b"192.0.2.9")));
    assert_eq!(field(&e, 2), Some(&u(4433)));
    assert_eq!(field(&e, 4), Some(&Value::Null));
    assert_eq!(t.find_endpoint(2), Err(st(Status::NOT_FOUND)));
    let udp = t.udp;
    let list_ = items(&t.rd(udp, CL, client_attr::PROVISIONED_ENDPOINTS));
    assert_eq!(list_.len(), 2);
    assert_eq!(field(&list_[0], FABRIC_INDEX), Some(&u(1)));

    // Named by an endpoint: the root and the client details stay.
    assert_eq!(
        t.remove(CM, cert_cmd::REMOVE_ROOT_CERTIFICATE, caid),
        fail(Status::INVALID_IN_STATE)
    );
    assert_eq!(
        t.remove(CM, cert_cmd::REMOVE_CLIENT_CERTIFICATE, ccdid),
        fail(Status::INVALID_IN_STATE)
    );

    // What a connection to endpoint 0 uses.
    let m = t.w.node.tls_endpoint(1, 0).expect("endpoint 0");
    assert_eq!(m.hostname, b"camera.example.com");
    assert_eq!(m.port, 8443);
    assert_eq!(m.root, root);
    let (chain, k) = m.client.expect("client authentication");
    assert_eq!(chain, vec![cert.clone(), ica.clone()]);
    assert_eq!(k.public_key().to_uncompressed(), key);
    assert!(t.w.node.tls_endpoint(1, 1).unwrap().client.is_none());
    assert!(t.w.node.tls_endpoint(2, 0).is_none(), "another fabric's");

    // In use: ReferenceCount counts the users and holds the endpoint.
    let now = t.w.now;
    assert!(t.w.node.tls_endpoint_in_use(1, 0, true, now).unwrap());
    assert!(t.w.node.tls_endpoint_in_use(1, 0, true, now).unwrap());
    assert_eq!(field(&t.find_endpoint(0).unwrap(), 5), Some(&u(2)));
    assert_eq!(
        t.remove(CL, client_cmd::REMOVE_ENDPOINT, 0),
        fail(Status::INVALID_IN_STATE)
    );
    assert!(t.w.node.tls_endpoint_in_use(1, 0, false, now).unwrap());
    assert!(t.w.node.tls_endpoint_in_use(1, 0, false, now).unwrap());
    assert!(!t.w.node.tls_endpoint_in_use(1, 0, false, now).unwrap());
    assert!(!t.w.node.tls_endpoint_in_use(1, 7, true, now).unwrap());
    assert_eq!(t.remove(CL, client_cmd::REMOVE_ENDPOINT, 0), Ok(None));
    assert_eq!(
        t.remove(CL, client_cmd::REMOVE_ENDPOINT, 0),
        fail(Status::NOT_FOUND)
    );
    assert_eq!(
        t.remove(CM, cert_cmd::REMOVE_CLIENT_CERTIFICATE, ccdid),
        Ok(None)
    );

    // Five per fabric; the next ID follows on from the last.
    for (i, host) in ["a.example", "b.example", "c.example", "d.example"]
        .into_iter()
        .enumerate()
    {
        assert_eq!(
            t.provision_endpoint(host, 443, caid, None, None),
            Ok(2 + i as u16)
        );
    }
    assert_eq!(
        t.provision_endpoint("e.example", 443, caid, None, None),
        Err(st(Status::RESOURCE_EXHAUSTED))
    );
}

// Each fabric sees and touches only its own entries, while the
// identifiers are unique across fabrics; removing a fabric takes all it
// provisioned.
// req: CORE-14.4.4.1-003, CORE-14.4.4.3-001, CORE-14.4.4.4-001, CORE-14.4.5.2-001, CORE-14.4.6.1-004, CORE-14.4.6.3-003, CORE-14.4.6.5-003, CORE-14.4.6.7-003, CORE-14.4.6.8-004, CORE-14.4.6.11-003, CORE-14.5.4.2-001, CORE-14.5.7.1-006, CORE-14.5.7.3-003, CORE-14.5.7.5-003
#[test]
fn fabrics_keep_their_own() {
    let mut t = setup();
    let root = t.root_cert(1);
    assert_eq!(t.provision_root(&root, None), Ok(0));
    let (ccdid, _) = t.client_csr(None).unwrap();
    assert_eq!(
        t.provision_endpoint("one.example", 443, 0, None, None),
        Ok(0)
    );

    // A second fabric, its administrator over TCP.
    let (a, c) = (t.a, t.udp);
    let r =
        t.w.invoke_timed(
            a,
            c,
            weft_node::clusters::administrator_commissioning::ID,
            weft_node::clusters::administrator_commissioning::cmd::OPEN_COMMISSIONING_WINDOW,
            ocw_fields(180, 34567890, 1234),
        )
        .unwrap();
    assert_eq!(support::status(&r), StatusIB::SUCCESS);
    let b2 = t.w.admin();
    let p = t.w.pase(b2, 34567890).unwrap();
    let other = OtherRoot::new(&mut t.w.drbg);
    let f2 = t.w.add_noc_other(b2, p, &other, NODE + 1);
    let key = KeyPair::generate(&mut t.w.drbg);
    let admin = t.w.admins[b2].node_id;
    let noc = other.issue(&key.public_key().to_uncompressed(), admin, &mut t.w.drbg);
    let creds = OperationalCredentials::new(
        1,
        other.rcac.clone(),
        None,
        noc,
        key,
        &[EpochKey {
            start_time: 0,
            key: IPK,
        }],
    )
    .unwrap();
    t.w.admins[b2].sm.set_fabrics(vec![creds]);
    let s2 = t.w.case_tcp(b2, NODE + 1).expect("CASE on fabric 2");
    assert_eq!(t.w.complete(b2, s2), 0);
    let one = (t.a, t.s);
    t.a = b2;
    t.s = s2;

    assert_eq!(t.find_root(None), Err(st(Status::NOT_FOUND)));
    assert_eq!(t.find_root(Some(0)), Err(st(Status::NOT_FOUND)));
    assert_eq!(
        t.lookup(
            cert_cmd::LOOKUP_ROOT_CERTIFICATE,
            cert_cmd::LOOKUP_ROOT_CERTIFICATE_RESPONSE,
            &weft_crypto::hash(&root)
        ),
        Err(st(Status::NOT_FOUND))
    );
    assert_eq!(
        t.remove(CM, cert_cmd::REMOVE_ROOT_CERTIFICATE, 0),
        fail(Status::NOT_FOUND)
    );
    assert_eq!(t.provision_root(&root, Some(0)), Err(st(Status::NOT_FOUND)));
    assert_eq!(t.client_csr(Some(ccdid)), Err(st(Status::NOT_FOUND)));
    assert_eq!(t.find_client(None), Err(st(Status::NOT_FOUND)));
    assert_eq!(
        t.provision_endpoint("two.example", 443, 0, None, None),
        Err(StatusIB::cluster(tls::status::ROOT_CERTIFICATE_NOT_FOUND))
    );
    assert_eq!(t.find_endpoint(0), Err(st(Status::NOT_FOUND)));
    assert_eq!(
        t.remove(CL, client_cmd::REMOVE_ENDPOINT, 0),
        fail(Status::NOT_FOUND)
    );
    // The same certificate on this fabric: a CAID of its own.
    assert_eq!(t.provision_root(&root, None), Ok(1));
    assert_eq!(
        t.provision_endpoint("two.example", 443, 0, Some(ccdid), None),
        Err(StatusIB::cluster(tls::status::ROOT_CERTIFICATE_NOT_FOUND))
    );
    assert_eq!(
        t.provision_endpoint("one.example", 443, 1, Some(ccdid), None),
        Err(StatusIB::cluster(tls::status::CLIENT_CERTIFICATE_NOT_FOUND))
    );
    // The same host and port as fabric 1's endpoint is fine here.
    assert_eq!(
        t.provision_endpoint("one.example", 443, 1, None, None),
        Ok(1)
    );
    let s = t.s;
    let roots = items(&t.rd(s, CM, cert_attr::PROVISIONED_ROOT_CERTIFICATES));
    assert_eq!(roots.len(), 1);
    assert_eq!(field(&roots[0], 0), Some(&u(1)));
    assert_eq!(field(&roots[0], FABRIC_INDEX), Some(&u(f2.into())));
    assert_eq!(
        items(&t.rd(s, CM, cert_attr::PROVISIONED_CLIENT_CERTIFICATES)),
        vec![]
    );
    assert_eq!(
        items(&t.rd(s, CL, client_attr::PROVISIONED_ENDPOINTS)).len(),
        1
    );

    // Fabric 1 removes fabric 2: its entries go, fabric 1's stay.
    (t.a, t.s) = one;
    let (a, c) = (t.a, t.udp);
    let r =
        t.w.invoke(
            a,
            c,
            oc::ID,
            oc::cmd::REMOVE_FABRIC,
            fields(&[(0, u(f2.into()))]),
            Some(oc::cmd::NOC_RESPONSE),
        )
        .unwrap();
    assert_eq!(field(&response(&r).unwrap().1, 0), Some(&u(0)));
    let core = t.w.node.core();
    let tls = core.tls.as_ref().unwrap();
    assert!(tls.roots().iter().all(|r| r.fabric == 1));
    assert_eq!(tls.roots().len(), 1);
    assert_eq!(tls.clients().len(), 1);
    assert_eq!(tls.endpoints().len(), 1);
    assert!(tls.endpoints().iter().all(|e| e.fabric == 1));
}

// What was provisioned survives a restart, keys included; ReferenceCount
// starts again from 0 for users to count themselves in; identifiers
// carry on from where they were.
// req: CORE-14.4.4.1-001, CORE-14.4.4.2-001, CORE-14.5.4.1-001, CORE-14.5.4.2-006, CORE-14.5.4.2-007
#[test]
fn provisioning_survives_a_restart() {
    let mut t = setup();
    let root = t.root_cert(1);
    t.provision_root(&root, None).unwrap();
    let (ccdid, key) = t.client_csr(None).unwrap();
    let (cert, ica) = t.issue(2, &key);
    t.provision_client(ccdid, &cert, &[ica]).unwrap();
    t.provision_endpoint("example.com", 443, 0, Some(ccdid), None)
        .unwrap();
    let now = t.w.now;
    t.w.node.tls_endpoint_in_use(1, 0, true, now).unwrap();
    let before = t.w.node.tls_endpoint(1, 0).unwrap();
    let ca = t.ca;

    let mut w = t.w.restart();
    {
        let core = w.node.core();
        let tls = core.tls.as_ref().unwrap();
        assert_eq!(tls.roots().len(), 1);
        assert_eq!(tls.clients().len(), 1);
        assert_eq!(tls.endpoints()[0].references, 0);
    }
    let after = w.node.tls_endpoint(1, 0).unwrap();
    assert_eq!(after.root, before.root);
    assert_eq!(
        after.client.as_ref().unwrap().0,
        before.client.as_ref().unwrap().0
    );
    assert_eq!(
        after.client.unwrap().1.public_key().to_uncompressed(),
        key,
        "the same key pair"
    );

    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let s = w.case_tcp(a, NODE).unwrap();
    let udp = w.case(a, NODE).unwrap();
    let mut t = T { w, a, udp, s, ca };
    t.set_time();
    assert_eq!(field(&t.find_endpoint(0).unwrap(), 5), Some(&u(0)));
    let next = t.root_cert(3);
    assert_eq!(t.provision_root(&next, None), Ok(1));
    assert_eq!(t.client_csr(None).unwrap().0, 1);
    assert_eq!(
        t.provision_endpoint("example.org", 443, 1, None, None),
        Ok(1)
    );
}

// A factory reset clears everything, keys included, and starts the
// identifiers from 0 again.
// req: CORE-14.4.4.1-001, CORE-14.4.4.2-001, CORE-14.5.4.1-001
#[test]
fn factory_reset_clears_everything() {
    let mut t = setup();
    let root = t.root_cert(1);
    t.provision_root(&root, None).unwrap();
    t.client_csr(None).unwrap();
    t.provision_endpoint("example.com", 443, 0, None, None)
        .unwrap();
    let mut core = t.w.node.core();
    core.factory_reset();
    let tls = core.tls.as_ref().unwrap();
    assert!(tls.roots().is_empty() && tls.clients().is_empty() && tls.endpoints().is_empty());
    assert_eq!(tls.to_value(), tls::Tls::new(tls.config).to_value());
}
