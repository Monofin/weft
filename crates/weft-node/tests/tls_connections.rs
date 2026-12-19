//! TLS client connections to TLS Endpoints (Core 14.2, 14.3.3, 14.5.7.1):
//! the plan the node gives the application's TLS stack, and its judgement
//! of the handshake the stack completed.

use weft_cert::der::{self, tag};
use weft_crypto::{Drbg, KeyPair};
use weft_node::clusters::tls::EndpointMaterial;
use weft_node::tls_client::{
    CIPHER_SUITES, Handshake, KeyExchange, Refusal, Side, TLS_1_3, TlsClient,
};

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

/// An X.509 v3 certificate for `key`, named `subject`, issued by
/// `issuer` and signed with `signer`, ECDSA with SHA-256.
fn cert(subject: &str, key: &KeyPair, issuer: &str, signer: &KeyPair, d: &mut Drbg) -> Vec<u8> {
    let alg = seq(&[&oid(&[1, 2, 840, 10045, 4, 3, 2])]);
    let tbs = seq(&[
        &der::wrap(tag::context_constructed(0), &der::wrap(tag::INTEGER, &[2])),
        &der::wrap(tag::INTEGER, &[1]),
        &alg,
        &name(issuer),
        &seq(&[
            &der::wrap(tag::UTC_TIME, b"200101000000Z"),
            &der::wrap(tag::UTC_TIME, b"491231235959Z"),
        ]),
        &name(subject),
        &weft_cert::cert::spki_der(&key.public_key().to_uncompressed()),
    ]);
    let s = signer.sign(d, &tbs);
    let mut sig = vec![0];
    sig.extend(weft_cert::cert::ecdsa_sig_der(&s.0));
    seq(&[&tbs, &alg, &der::wrap(tag::BIT_STRING, &sig)])
}

struct Pki {
    root: Vec<u8>,
    /// A server chain under the root: leaf, intermediate.
    chain: Vec<Vec<u8>>,
    /// A server chain under another root of the same name.
    forged: Vec<Vec<u8>>,
    /// A server chain under an unrelated root.
    stranger: Vec<Vec<u8>>,
}

fn pki(d: &mut Drbg) -> Pki {
    let root_key = KeyPair::generate(d);
    let root = cert("Root", &root_key, "Root", &root_key, d);
    let ica_key = KeyPair::generate(d);
    let ica = cert("ICA", &ica_key, "Root", &root_key, d);
    let leaf_key = KeyPair::generate(d);
    let leaf = cert("server.example", &leaf_key, "ICA", &ica_key, d);
    let fake_key = KeyPair::generate(d);
    let fake_ica = cert("ICA", &ica_key, "Root", &fake_key, d);
    let other_key = KeyPair::generate(d);
    let other_leaf = cert("server.example", &leaf_key, "Other", &other_key, d);
    Pki {
        root,
        chain: vec![leaf.clone(), ica],
        forged: vec![leaf, fake_ica],
        stranger: vec![other_leaf],
    }
}

fn client(fabric: u8, id: u16, root: &[u8], with_cert: bool, d: &mut Drbg) -> TlsClient {
    let client = with_cert.then(|| {
        let key = KeyPair::generate(d);
        let ca = KeyPair::generate(d);
        let leaf = cert("camera", &key, "Client CA", &ca, d);
        let ica = cert("Client CA", &ca, "Client Root", &ca, d);
        (vec![leaf, ica], key)
    });
    TlsClient::new(
        fabric,
        id,
        EndpointMaterial {
            hostname: b"server.example".to_vec(),
            port: 443,
            root: root.to_vec(),
            client,
        },
    )
}

fn good(chain: &[Vec<u8>]) -> Handshake {
    Handshake {
        side: Side::Client,
        version: TLS_1_3,
        cipher_suite: 0x1301,
        key_exchange: KeyExchange::Ecdhe(0x0017),
        client_certificate_requested: false,
        server_chain: chain.to_vec(),
    }
}

// Only TLS 1.3 is offered, and a handshake on an earlier version is
// refused; only suites and key exchanges with forward secrecy pass.
// req: CORE-14.2.1-001, CORE-14.2.1-002
#[test]
fn tls_1_3_with_forward_secrecy_only() {
    let mut d = Drbg::new(b"tls connections");
    let p = pki(&mut d);
    let c = client(1, 0, &p.root, false, &mut d);
    assert_eq!(c.versions(), &[TLS_1_3]);
    assert!(c.cipher_suites().iter().all(|s| CIPHER_SUITES.contains(s)));
    assert!(c.psk_dhe_only());
    assert_eq!(c.check(&good(&p.chain)), Ok(()));
    for v in [0x0301, 0x0302, 0x0303] {
        let h = Handshake {
            version: v,
            ..good(&p.chain)
        };
        assert_eq!(c.check(&h), Err(Refusal::Version));
    }
    // A TLS 1.2 RSA key transport suite, and resumption without (EC)DHE.
    let h = Handshake {
        cipher_suite: 0x009C,
        ..good(&p.chain)
    };
    assert_eq!(c.check(&h), Err(Refusal::NoForwardSecrecy));
    let h = Handshake {
        key_exchange: KeyExchange::PskOnly,
        ..good(&p.chain)
    };
    assert_eq!(c.check(&h), Err(Refusal::NoForwardSecrecy));
    let h = Handshake {
        key_exchange: KeyExchange::PskWithEcdhe(0x001D),
        ..good(&p.chain)
    };
    assert_eq!(c.check(&h), Ok(()));
}

// A connection the node accepted is never a TLS connection of these
// clusters.
// req: CORE-14.2.4-001
#[test]
fn client_connections_only() {
    let mut d = Drbg::new(b"tls connections");
    let p = pki(&mut d);
    let c = client(1, 0, &p.root, false, &mut d);
    let h = Handshake {
        side: Side::Server,
        ..good(&p.chain)
    };
    assert_eq!(c.check(&h), Err(Refusal::NotClient));
}

// The endpoint's root is the only trust anchor: a chain leading to it
// passes, one leading elsewhere (or to a look-alike root) does not.
// req: CORE-14.5.7.1-007
#[test]
fn the_endpoints_root_authenticates_the_server() {
    let mut d = Drbg::new(b"tls connections");
    let p = pki(&mut d);
    let c = client(1, 0, &p.root, false, &mut d);
    assert_eq!(c.trust_anchor, p.root);
    assert_eq!(c.check(&good(&p.chain)), Ok(()));
    // The root sent along with the chain.
    let mut with_root = p.chain.clone();
    with_root.push(p.root.clone());
    assert_eq!(c.check(&good(&with_root)), Ok(()));
    assert_eq!(c.check(&good(&p.forged)), Err(Refusal::UntrustedServer));
    assert_eq!(c.check(&good(&p.stranger)), Err(Refusal::UntrustedServer));
    assert_eq!(c.check(&good(&[])), Err(Refusal::UntrustedServer));
    // The (public) root sent along with chains that do not lead to it:
    // a stranger's leaf, and a look-alike intermediate.
    for chain in [&p.stranger, &p.forged] {
        let mut padded = chain.clone();
        padded.push(p.root.clone());
        assert_eq!(c.check(&good(&padded)), Err(Refusal::UntrustedServer));
    }
    // A leaf followed by an intermediate that is not its issuer.
    let unlinked = vec![p.stranger[0].clone(), p.chain[1].clone(), p.root.clone()];
    assert_eq!(c.check(&good(&unlinked)), Err(Refusal::UntrustedServer));
}

// With client certificate details, the plan carries the client chain and
// key, and a server that does not ask for a client certificate is
// refused; without them, none is needed.
// req: CORE-14.5.7.1-008, CORE-14.5.7.1-009
#[test]
fn client_certificate_details_authenticate_the_node() {
    let mut d = Drbg::new(b"tls connections");
    let p = pki(&mut d);
    let c = client(1, 0, &p.root, true, &mut d);
    let (chain, _) = c.client.as_ref().expect("the client chain and key");
    assert_eq!(chain.len(), 2);
    assert!(c.requires_client_authentication());
    assert_eq!(
        c.check(&good(&p.chain)),
        Err(Refusal::NoClientAuthentication)
    );
    let h = Handshake {
        client_certificate_requested: true,
        ..good(&p.chain)
    };
    assert_eq!(c.check(&h), Ok(()));
    let plain = client(1, 1, &p.root, false, &mut d);
    assert!(!plain.requires_client_authentication());
    assert_eq!(plain.check(&good(&p.chain)), Ok(()));
}

// Two connections of one fabric at once, to two endpoints or to the same
// one: the node has no limit that would stop either.
// req: CORE-14.3.3.2-002
#[test]
fn two_connections_per_fabric_at_once() {
    let mut d = Drbg::new(b"tls connections");
    let p = pki(&mut d);
    let open = [
        client(1, 0, &p.root, false, &mut d),
        client(1, 1, &p.root, false, &mut d),
        client(1, 1, &p.root, false, &mut d),
        client(2, 0, &p.root, false, &mut d),
    ];
    assert!(open.iter().all(|c| c.check(&good(&p.chain)).is_ok()));
    assert_eq!(open.iter().filter(|c| c.fabric == 1).count(), 3);
}
