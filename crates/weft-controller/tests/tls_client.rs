//! TLS client certificate management from the administrator's side
//! (Core 14.3.1.2) against a Weft node that serves TLS Certificate
//! Management over TCP.

#[path = "../../weft-node/tests/support/mod.rs"]
mod support;

#[path = "dcl_support/mod.rs"]
mod dcl;

use std::time::Instant;

use support::wire::*;
use support::*;
use weft_cert::x509::oid;
use weft_controller::im::field;
use weft_controller::tls::{ClientCsr, CsrRefusal, MAX_DER, MAX_INTERMEDIATES, NONCE_LEN};
use weft_crypto::{Drbg, KeyPair};
use weft_im::engine::client::{ClientEvent, Command};
use weft_im::*;
use weft_message::SessionHandle;
use weft_message::layer::DEFAULT_MAX_TCP_MESSAGE_SIZE;
use weft_node::clusters::time_synchronization as ts;
use weft_node::clusters::tls;
use weft_node::runtime::Config as NodeConfig;
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

struct T {
    w: World,
    a: usize,
    s: SessionHandle,
}

fn setup() -> T {
    let mut nc = NodeConfig::new("eth0");
    nc.tcp = Some(DEFAULT_MAX_TCP_MESSAGE_SIZE);
    nc.root.tls = Some(tls::Config::default());
    // TLS Certificate Management needs a Time Synchronization client.
    nc.root.time_sync = Some(ts::Config {
        time_sync_client: true,
        ..Default::default()
    });
    let mut w = World::configured(
        CommissioningFlow::Standard,
        nc,
        Default::default(),
        Instant::now(),
    );
    let a = w.admin();
    w.commission(a, NODE);
    let s = w.case_tcp(a, NODE).expect("CASE over TCP");
    T { w, a, s }
}

impl T {
    fn invoke(&mut self, c: Command) -> Vec<ClientEvent> {
        let (a, s) = (self.a, self.s);
        self.w.invoke_commands(a, s, vec![c], None)
    }

    fn response(&mut self, c: Command) -> Value {
        let ev = self.invoke(c);
        ev.iter()
            .find_map(|e| match e {
                ClientEvent::InvokeResponse(_, InvokeResponse::Command(d)) => d.fields.clone(),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{ev:?}"))
    }

    fn status(&mut self, c: Command) -> Status {
        let ev = self.invoke(c);
        ev.iter()
            .find_map(|e| match e {
                ClientEvent::InvokeResponse(_, InvokeResponse::Status(s)) => Some(s.status.status),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{ev:?}"))
    }
}

/// A client certificate for `key`, issued by `ca`.
fn issue(key: &[u8; 65], ca: &KeyPair) -> Vec<u8> {
    let issuer = dcl::name(&[(oid::COMMON_NAME, "Home CA")]);
    let subject = dcl::name(&[(oid::COMMON_NAME, "bridge client")]);
    dcl::Cert::new(issuer, subject, *key, vec![dcl::skid_ext(key)]).build(ca)
}

fn replace(v: &Value, tag: u8, with: Value) -> Value {
    let Value::Structure(m) = v else { panic!() };
    Value::Structure(
        m.iter()
            .map(|e| {
                if e.tag == Tag::Context(tag) {
                    Element::new(Tag::Context(tag), with.clone())
                } else {
                    e.clone()
                }
            })
            .collect(),
    )
}

// Each exchange draws its own 32-octet nonce from the DRBG and sends it in
// ClientCSR; the response is accepted only when the CSR's own signature,
// the signature over that nonce and the single key behind both all check
// out; the certificate then goes in under the CCDID the node returned.
// req: CORE-14.3.1.2-004, CORE-14.3.1.2-005, CORE-14.3.1.2-007, CORE-14.3.1.2-008, CORE-14.3.1.2-009, CORE-14.3.1.2-010
#[test]
fn new_client_certificate() {
    let mut t = setup();
    let mut d = Drbg::new(b"tls client");
    let x = ClientCsr::new(0, None, &mut d);
    let y = ClientCsr::new(0, None, &mut d);
    assert_ne!(x.nonce(), y.nonce(), "a fresh nonce each time");
    assert_ne!(x.nonce(), &[0u8; NONCE_LEN]);
    let req = x.request();
    let f = req.data.fields.as_ref().unwrap();
    assert_eq!(field(f, 0), Some(&Value::Bytes(x.nonce().to_vec())));
    assert_eq!(field(f, 1), Some(&Value::Null), "no CCDID: new details");

    let resp = t.response(req);
    let signed = x.verify(&resp).expect("a good response");
    // The same response does not answer another exchange's nonce.
    assert_eq!(y.verify(&resp), Err(CsrRefusal::NonceSignature));

    // A broken CSR fails its inner signature.
    let Some(Value::Bytes(csr)) = field(&resp, 1) else {
        panic!()
    };
    let mut bad = csr.clone();
    let n = bad.len();
    bad[n - 3] ^= 0x01;
    assert_eq!(
        x.verify(&replace(&resp, 1, Value::Bytes(bad))),
        Err(CsrRefusal::Csr)
    );
    // A valid CSR made with another key than the one that signed the
    // nonce is refused.
    let other = KeyPair::generate(&mut d);
    let foreign = weft_cert::csr::generate(&other, &mut d);
    assert_eq!(
        x.verify(&replace(&resp, 1, Value::Bytes(foreign))),
        Err(CsrRefusal::NonceSignature)
    );
    // A nonce signature by the right key over another nonce is refused.
    let node_key = {
        let c = t.w.node.core();
        let cl = c.tls.as_ref().unwrap().clients();
        cl.iter()
            .find(|c| c.ccdid == signed.ccdid)
            .unwrap()
            .key
            .clone()
    };
    let wrong = node_key.sign(&mut d, &[0x11; NONCE_LEN]);
    assert_eq!(
        x.verify(&replace(&resp, 2, Value::Bytes(wrong.0.to_vec()))),
        Err(CsrRefusal::NonceSignature)
    );

    // Install the certificate for that key, with an intermediate.
    let ca = KeyPair::generate(&mut d);
    let cert = issue(&signed.public_key, &ca);
    assert_eq!(
        signed
            .provision(&issue(&dcl::point(&other), &ca), &[])
            .err(),
        Some(CsrRefusal::Certificate),
        "a certificate for another key is not sent"
    );
    let inter = issue(&dcl::point(&ca), &KeyPair::generate(&mut d));
    let cmd = signed
        .provision(&cert, std::slice::from_ref(&inter))
        .unwrap();
    assert_eq!(
        field(cmd.data.fields.as_ref().unwrap(), 0),
        Some(&Value::Unsigned(signed.ccdid.into()))
    );
    assert_eq!(t.status(cmd), Status::SUCCESS);
    let c = t.w.node.core();
    let held = c
        .tls
        .as_ref()
        .unwrap()
        .clients()
        .iter()
        .find(|c| c.ccdid == signed.ccdid)
        .unwrap()
        .clone();
    assert_eq!(held.der.as_deref(), Some(cert.as_slice()));
    assert_eq!(held.intermediates, vec![inter]);
}

// Rotation names the existing CCDID in ClientCSR, and only a response for
// that CCDID is taken.
// req: CORE-14.3.1.2-006, CORE-14.3.1.2-010
#[test]
fn rotation_names_the_ccdid() {
    let mut t = setup();
    let mut d = Drbg::new(b"tls rotate");
    let first = ClientCsr::new(0, None, &mut d);
    let resp = t.response(first.request());
    let signed = first.verify(&resp).unwrap();
    let ca = KeyPair::generate(&mut d);
    let cmd = signed
        .provision(&issue(&signed.public_key, &ca), &[])
        .unwrap();
    assert_eq!(t.status(cmd), Status::SUCCESS);

    let again = ClientCsr::new(0, Some(signed.ccdid), &mut d);
    let req = again.request();
    assert_eq!(
        field(req.data.fields.as_ref().unwrap(), 1),
        Some(&Value::Unsigned(signed.ccdid.into()))
    );
    let resp = t.response(req);
    let rotated = again.verify(&resp).unwrap();
    assert_eq!(rotated.ccdid, signed.ccdid);
    assert_eq!(rotated.public_key, signed.public_key);
    let other_id = Value::Unsigned(u64::from(signed.ccdid) + 1);
    assert_eq!(
        again.verify(&replace(&resp, 0, other_id)),
        Err(CsrRefusal::OtherCcdid)
    );
    let cert = issue(&rotated.public_key, &KeyPair::generate(&mut d));
    assert_eq!(
        t.status(rotated.provision(&cert, &[]).unwrap()),
        Status::SUCCESS
    );
}

// The response and the certificate are held to the field constraints of
// the commands: a CCDID beyond 65534 or an oversized CSR is not taken, and
// a certificate or chain the command cannot carry is not sent.
// req: CORE-14.3.1.2-007, CORE-14.3.1.2-010
#[test]
fn field_limits() {
    let mut t = setup();
    let mut d = Drbg::new(b"tls limits");
    let x = ClientCsr::new(0, None, &mut d);
    let resp = t.response(x.request());
    assert_eq!(
        x.verify(&replace(&resp, 0, Value::Unsigned(65535))),
        Err(CsrRefusal::Malformed("CCDID"))
    );
    assert_eq!(
        x.verify(&replace(&resp, 1, Value::Bytes(vec![0x30; MAX_DER + 1]))),
        Err(CsrRefusal::Malformed("CSR"))
    );
    let signed = x.verify(&resp).unwrap();
    let ca = KeyPair::generate(&mut d);
    let cert = issue(&signed.public_key, &ca);
    let inter = issue(&dcl::point(&ca), &KeyPair::generate(&mut d));
    let too_many = vec![inter.clone(); MAX_INTERMEDIATES + 1];
    assert_eq!(
        signed.provision(&cert, &too_many).err(),
        Some(CsrRefusal::Chain)
    );
    assert_eq!(
        signed.provision(&cert, &[vec![0x30; MAX_DER + 1]]).err(),
        Some(CsrRefusal::Chain)
    );
    assert_eq!(
        signed.provision(&vec![0x30; MAX_DER + 1], &[]).err(),
        Some(CsrRefusal::Certificate)
    );
    let ten = vec![inter; MAX_INTERMEDIATES];
    assert!(signed.provision(&cert, &ten).is_ok());
}
