use weft_cert::ChainTime;
use weft_crypto::{Drbg, hmac};
use weft_tlv::{Element, Tag, Value};

use super::*;
use crate::fabric::{EpochKey, compressed_fabric_id, destination_id, operational_group_key};
use crate::testing::{AT, FABRIC_ID, IPK_EPOCH, node, node_with};

const A: u64 = 0xDEDE_DEDE_0000_000A;
const B: u64 = 0xDEDE_DEDE_0000_000B;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(char::is_ascii_hexdigit).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn none(_: &[u8; RESUMPTION_ID_LEN]) -> Option<ResumptionState> {
    None
}

fn local() -> SessionParameters {
    SessionParameters::local()
}

// The examples of 4.3.2.2 and 4.14.2.4.1: Compressed Fabric Identifier,
// IPK and destination identifier.
// req: CORE-4.3.2.2-001, CORE-4.3.2.2-002, CORE-4.17.2.1-001, CORE-4.14.2.3-011, CORE-4.14.2.6-001
#[test]
fn spec_examples() {
    let root: [u8; 65] = hex(
        "04:4a:9f:42:b1:ca:48:40:d3:72:92:bb:c7:f6:a7:e1:1e:22:20:0c:97:6f:c9:00:db:c9:8a:7a:38:3a:64:1c:
         b8:25:4a:2e:56:d4:e2:95:a8:47:94:3b:4e:38:97:c4:a7:73:e9:30:27:7b:4d:9f:be:de:8a:05:26:86:bf:ac:fa",
    )
    .try_into()
    .unwrap();
    let fabric = 0x2906_C908_D115_D362;
    let cfid = compressed_fabric_id(&root, fabric);
    assert_eq!(cfid.to_vec(), hex("87E1B004E235A130"));
    let ipk = operational_group_key(&IPK_EPOCH.key, &cfid);
    assert_eq!(
        ipk.to_vec(),
        hex("9b:c6:1c:d9:c6:2a:2d:f6:d6:4d:fc:aa:9d:c4:72:d4")
    );
    let random = hex(
        "7e:17:12:31:56:8d:fa:17:20:6b:3a:cc:f8:fa:ec:2f:4d:21:b5:80:11:31:96:f4:7c:7c:4d:eb:81:0a:73:dc",
    );
    let d = destination_id(&ipk, &random, &root, fabric, 0xCD55_44AA_7B13_EF14);
    assert_eq!(
        d.to_vec(),
        hex(
            "dc:35:dd:5f:c9:13:4c:c5:54:45:38:c9:c3:fc:42:97:c1:ec:33:70:c8:39:13:6a:80:e1:07:96:45:1d:4c:53"
        )
    );
    // The 4.17.2 example of an operational group key.
    let k = operational_group_key(
        &hex("23:5b:f7:e6:28:23:d3:58:dc:a4:ba:50:b1:53:5f:4b")
            .try_into()
            .unwrap(),
        &hex("87:e1:b0:04:e2:35:a1:30").try_into().unwrap(),
    );
    assert_eq!(
        k.to_vec(),
        hex("a6:f5:30:6b:af:6d:05:0a:f2:3b:a4:bd:6b:9d:d9:60")
    );
    assert_eq!(
        d,
        hmac(
            &ipk,
            &[
                &random[..],
                &root,
                &fabric.to_le_bytes(),
                &0xCD55_44AA_7B13_EF14u64.to_le_bytes()
            ]
            .concat()
        )
    );
}

/// A full CASE between `ini` (as A) and `res` (as B).
fn handshake(
    ini: &OperationalCredentials,
    res: &[OperationalCredentials],
    peer: u64,
    d: &mut Drbg,
) -> Result<(CaseEstablished, CaseEstablished), StatusReport> {
    let (mut i, msg1) = CaseInitiator::start(ini, peer, 0x1111, None, &local(), d);
    let (r, reply) = CaseResponder::on_sigma1(&msg1, 0x2222, res, none, &local(), d)?;
    assert_eq!(reply.opcode, opcode::CASE_SIGMA2);
    let msg3 = i.on_sigma2(&reply.payload, AT, d)?;
    let re = r.on_sigma3(&msg3, AT)?;
    let ie = i.on_finished(&sigma_finished())?;
    Ok((ie, re))
}

fn ok<T>(r: Result<T, StatusReport>) -> T {
    r.unwrap_or_else(|e| panic!("{e:?}"))
}

// req: CORE-4.14.2.3-008, CORE-4.14.2.3-012, CORE-4.14.2.3-016, CORE-4.14.2.3-022, CORE-4.14.2.3-023, CORE-4.14.2.3-024, CORE-4.14.2.3-026
// req: CORE-4.14.2.3-027, CORE-4.14.2.3-028, CORE-4.14.2.3-029, CORE-4.14.2.3-030, CORE-4.14.2.3-031, CORE-4.14.2.3-032, CORE-4.14.2.3-033, CORE-4.14.2.3-034
// req: CORE-4.14.2.3-035, CORE-4.14.2.3-036, CORE-4.14.2.3-037, CORE-4.14.2.3-038, CORE-4.14.2.3-039, CORE-4.14.2.3-043, CORE-4.14.2.3-046, CORE-4.14.2.3-047
// req: CORE-4.14.2.3-048, CORE-4.14.2.3-049, CORE-4.14.2.3-051, CORE-4.14.2.3-052, CORE-4.14.2.3-057, CORE-4.14.2.3-059, CORE-4.14.2.3-060, CORE-4.14.2.3-062
// req: CORE-4.14.2.3-063, CORE-4.14.2.3-064, CORE-4.14.2.3-065, CORE-4.14.2.3-066, CORE-4.14.2.3-067, CORE-4.14.2.3-068, CORE-4.14.2.3-069, CORE-4.14.2.3-072
// req: CORE-4.14.2.3-073, CORE-4.14.2.3-074, CORE-4.14.2.3-075, CORE-4.14.2.3-077, CORE-4.14.2.3-078, CORE-4.14.2.3-083, CORE-4.14.2.3-085, CORE-4.14.2.3-086, CORE-4.14.2.3-088
// req: CORE-4.14.2.6-002, CORE-4.14.2.6-005, CORE-4.14.2.6-006, CORE-4.14.2.6-007, CORE-4.14.2.6-008, CORE-4.14.2.6-011, CORE-4.14.2.6-012
// req: CORE-4.14.2.7-001, CORE-4.14.2.7-002, CORE-4.13.3.1-009, CORE-4.13.3.1-010, CORE-4.13.3.1-011
#[test]
fn full_handshake() {
    let mut d = Drbg::new(b"case");
    let a = node(1, A, &[0x0001_0002, 0x0003_0001, 0xABCD_0007], &mut d);
    let b = node(2, B, &[], &mut d);
    let (i, r) = ok(handshake(&a, &[b], B, &mut d));
    assert_eq!(i.keys.i2r, r.keys.i2r);
    assert_eq!(i.keys.r2i, r.keys.r2i);
    assert_ne!(i.keys.i2r, i.keys.r2i);
    assert_eq!(*i.keys.attestation_challenge, *r.keys.attestation_challenge);
    assert_eq!((i.local_session_id, i.peer_session_id), (0x1111, 0x2222));
    assert_eq!((r.local_session_id, r.peer_session_id), (0x2222, 0x1111));
    assert_eq!((i.fabric_index, i.local_node_id, i.peer_node_id), (1, A, B));
    assert_eq!((r.fabric_index, r.local_node_id, r.peer_node_id), (2, B, A));
    assert_eq!(r.peer_cats, vec![0x0001_0002, 0x0003_0001, 0xABCD_0007]);
    assert!(i.peer_cats.is_empty());
    assert_eq!(i.resumption.resumption_id, r.resumption.resumption_id);
    assert_eq!(*i.resumption.shared_secret, *r.resumption.shared_secret);
    assert_eq!(r.peer_params, Some(local()));
    assert_eq!(i.peer_params, Some(local()));
    assert!(!i.resumed && !r.resumed);
}

// With several fabrics and several IPK epoch keys the responder finds the
// one the initiator used: the second newest.
// req: CORE-4.14.2.3-021, CORE-4.14.2.6-004
#[test]
fn fabric_and_ipk_selection() {
    let mut d = Drbg::new(b"case");
    let k = |t, b| EpochKey {
        start_time: t,
        key: [b; 16],
    };
    let keys = [k(30, 3), k(10, 1), k(20, 2)];
    let a = node_with(1, A, &[], &keys, &mut d);
    let cfid = a.compressed_fabric_id();
    assert_eq!(*a.initiator_ipk(), operational_group_key(&[2; 16], &cfid));
    assert_eq!(a.ipks().len(), 3);
    let two = node_with(1, A, &[], &keys[..2], &mut d);
    assert_eq!(*two.initiator_ipk(), operational_group_key(&[1; 16], &cfid));
    let one = node_with(1, A, &[], &keys[2..], &mut d);
    assert_eq!(*one.initiator_ipk(), operational_group_key(&[2; 16], &cfid));
    let other = node_with(7, 0xDEDE_DEDE_0000_0099, &[], &[k(1, 9)], &mut d);
    let b = node_with(3, B, &[], &keys, &mut d);
    let (_, r) = ok(handshake(&a, &[other, b], B, &mut d));
    assert_eq!(r.fabric_index, 3);
}

// req: CORE-4.14.2.3-025
#[test]
fn no_shared_trust_root() {
    let mut d = Drbg::new(b"case");
    let a = node(1, A, &[], &mut d);
    let b = node(2, B, &[], &mut d);
    // A node B does not have.
    assert_eq!(
        handshake(&a, std::slice::from_ref(&b), 0xDEDE_DEDE_0000_0077, &mut d).err(),
        Some(no_shared_trust_roots())
    );
    // Another IPK.
    let c = node_with(
        1,
        A,
        &[],
        &[EpochKey {
            start_time: 1,
            key: [7; 16],
        }],
        &mut d,
    );
    assert_eq!(
        handshake(&c, &[b], B, &mut d).err(),
        Some(no_shared_trust_roots())
    );
}

fn resume_run(
    a: &OperationalCredentials,
    b: &OperationalCredentials,
    state_i: ResumptionState,
    state_r: Option<ResumptionState>,
    d: &mut Drbg,
) -> (Sigma1Reply, CaseInitiator, CaseResponder) {
    let (i, msg1) = CaseInitiator::start(a, B, 0x3333, Some(state_i), &local(), d);
    let (r, reply) = ok(CaseResponder::on_sigma1(
        &msg1,
        0x4444,
        std::slice::from_ref(b),
        |id| state_r.filter(|s| &s.resumption_id == id),
        &local(),
        d,
    ));
    (reply, i, r)
}

// req: CORE-4.14.2.2-003, CORE-4.14.2.2-004, CORE-4.14.2.3-014, CORE-4.14.2.3-018, CORE-4.14.2.3-019, CORE-4.14.2.3-093, CORE-4.14.2.3-095, CORE-4.14.2.3-096
// req: CORE-4.14.2.3-097, CORE-4.14.2.3-098, CORE-4.14.2.3-100, CORE-4.14.2.3-101, CORE-4.14.2.3-102, CORE-4.14.2.3-104, CORE-4.14.2.3-105, CORE-4.14.2.3-106
// req: CORE-4.14.2.3-107, CORE-4.14.2.3-108, CORE-4.14.2.3-110, CORE-4.14.2.3-111, CORE-4.14.2.3-115, CORE-4.14.2.6-009, CORE-4.14.2.6-010, CORE-4.14.2.6-016
// req: CORE-4.13.2.3-001, CORE-4.14.2.2-001
#[test]
fn resumption() {
    let mut d = Drbg::new(b"case");
    let a = node(1, A, &[0x0001_0001], &mut d);
    let b = node(2, B, &[], &mut d);
    let (i0, r0) = ok(handshake(&a, std::slice::from_ref(&b), B, &mut d));
    let (reply, i, r) = resume_run(
        &a,
        &b,
        i0.resumption.clone(),
        Some(r0.resumption.clone()),
        &mut d,
    );
    assert_eq!(reply.opcode, opcode::CASE_SIGMA2_RESUME);
    assert!(r.resuming());
    let initiator_random = i.random;
    let ie = ok(i.on_sigma2_resume(&reply.payload));
    let re = ok(r.on_finished(&sigma_finished()));
    assert_eq!(ie.keys.i2r, re.keys.i2r);
    assert_eq!(ie.keys.r2i, re.keys.r2i);
    // The keys are salted with the ResumptionID Sigma1 carried, the
    // previous session's, not the new one Sigma2_Resume hands out.
    let expected = crate::pase::session_keys(
        &i0.resumption.shared_secret[..],
        &[&initiator_random[..], &i0.resumption.resumption_id[..]].concat(),
        RSE_KEYS_INFO,
    );
    assert_eq!(ie.keys.i2r, expected.i2r);
    assert_eq!(ie.keys.r2i, expected.r2i);
    assert_ne!(ie.keys.i2r, i0.keys.i2r);
    assert_eq!(
        *ie.keys.attestation_challenge,
        *re.keys.attestation_challenge
    );
    assert!(ie.resumed && re.resumed);
    assert_eq!((ie.peer_session_id, re.peer_session_id), (0x4444, 0x3333));
    assert_eq!(
        (re.peer_node_id, re.peer_cats.clone()),
        (A, vec![0x0001_0001])
    );
    assert_eq!(ie.peer_node_id, B);
    // A new Resumption ID, the same SharedSecret.
    assert_eq!(ie.resumption.resumption_id, re.resumption.resumption_id);
    assert_ne!(ie.resumption.resumption_id, i0.resumption.resumption_id);
    assert_eq!(*ie.resumption.shared_secret, *i0.resumption.shared_secret);
    // The responder waits for SigmaFinished before the session is usable.
    let (reply, _, r) = resume_run(
        &a,
        &b,
        i0.resumption.clone(),
        Some(r0.resumption.clone()),
        &mut d,
    );
    assert_eq!(reply.opcode, opcode::CASE_SIGMA2_RESUME);
    assert!(r.on_finished(&invalid_parameter()).is_err());
}

// A responder that cannot resume carries on with Sigma2, which completes.
// req: CORE-4.14.2.2-002, CORE-4.14.2.3-020, CORE-4.14.2.3-094
#[test]
fn resumption_falls_back() {
    let mut d = Drbg::new(b"case");
    let a = node(1, A, &[], &mut d);
    let b = node(2, B, &[], &mut d);
    let (i0, r0) = ok(handshake(&a, std::slice::from_ref(&b), B, &mut d));
    // Unknown Resumption ID.
    let (reply, mut i, r) = resume_run(&a, &b, i0.resumption.clone(), None, &mut d);
    assert_eq!(reply.opcode, opcode::CASE_SIGMA2);
    let msg3 = ok(i.on_sigma2(&reply.payload, AT, &mut d));
    let re = ok(r.on_sigma3(&msg3, AT));
    let ie = ok(i.on_finished(&sigma_finished()));
    assert_eq!(ie.keys.i2r, re.keys.i2r);
    assert!(!re.resumed);
    // A wrong SharedSecret: the MIC fails.
    let mut wrong = r0.resumption.clone();
    wrong.shared_secret = Zeroizing::new([9; 32]);
    let (reply, ..) = resume_run(&a, &b, i0.resumption.clone(), Some(wrong), &mut d);
    assert_eq!(reply.opcode, opcode::CASE_SIGMA2);
}

fn sigma1_with(f: impl FnOnce(&mut Vec<Element>)) -> Vec<u8> {
    let mut d = Drbg::new(b"case");
    let a = node(1, A, &[], &mut d);
    let (_, msg1) = CaseInitiator::start(&a, B, 1, None, &local(), &mut d);
    let mut el = Element::decode(&msg1).unwrap();
    let Value::Structure(m) = &mut el.value else {
        panic!()
    };
    f(m);
    el.encode().unwrap()
}

// One resumption field without the other; unknown tags are ignored.
// req: CORE-4.14.2.3-017, CORE-4.14.2.3-013
#[test]
fn sigma1_fields() {
    let mut d = Drbg::new(b"case");
    let b = node(2, B, &[], &mut d);
    let run = |m: &[u8], d: &mut Drbg| {
        CaseResponder::on_sigma1(m, 2, std::slice::from_ref(&b), none, &local(), d)
            .map(|(_, r)| r.opcode)
    };
    let only_id = sigma1_with(|m| {
        m.push(Element {
            tag: Tag::Context(6),
            value: Value::Bytes(vec![0; 16]),
        })
    });
    assert_eq!(run(&only_id, &mut d).err(), Some(invalid_parameter()));
    let only_mic = sigma1_with(|m| {
        m.push(Element {
            tag: Tag::Context(7),
            value: Value::Bytes(vec![0; 16]),
        })
    });
    assert_eq!(run(&only_mic, &mut d).err(), Some(invalid_parameter()));
    let future = sigma1_with(|m| {
        m.push(Element {
            tag: Tag::Context(20),
            value: Value::Utf8("x".into()),
        })
    });
    assert_eq!(run(&future, &mut d).ok(), Some(opcode::CASE_SIGMA2));
    let zero_id = sigma1_with(|m| {
        for e in m.iter_mut() {
            if e.tag == Tag::Context(2) {
                e.value = Value::Unsigned(0);
            }
        }
    });
    assert_eq!(run(&zero_id, &mut d).err(), Some(invalid_parameter()));
}

fn flip(buf: &[u8], tag: u8) -> Vec<u8> {
    let mut el = Element::decode(buf).unwrap();
    let Value::Structure(m) = &mut el.value else {
        panic!()
    };
    for e in m.iter_mut() {
        if e.tag == Tag::Context(tag)
            && let Value::Bytes(b) = &mut e.value
        {
            b[0] ^= 1;
        }
    }
    el.encode().unwrap()
}

// Tampering anywhere ends the handshake with INVALID_PARAMETER.
// req: CORE-4.14.2.3-050, CORE-4.14.2.3-056, CORE-4.14.2.3-058, CORE-4.14.2.3-061, CORE-4.14.2.3-076, CORE-4.14.2.3-082, CORE-4.14.2.3-084, CORE-4.14.2.3-087, CORE-4.14.2.3-109
#[test]
fn tampering_is_invalid() {
    let mut d = Drbg::new(b"case");
    let a = node(1, A, &[], &mut d);
    let b = node(2, B, &[], &mut d);
    let fabrics = std::slice::from_ref(&b);
    // encrypted2, responderRandom and the ephemeral key.
    for tag in [1, 3, 4] {
        let (mut i, msg1) = CaseInitiator::start(&a, B, 1, None, &local(), &mut d);
        let (_, reply) = ok(CaseResponder::on_sigma1(
            &msg1,
            2,
            fabrics,
            none,
            &local(),
            &mut d,
        ));
        assert_eq!(
            i.on_sigma2(&flip(&reply.payload, tag), AT, &mut d).err(),
            Some(invalid_parameter())
        );
    }
    // encrypted3.
    let (mut i, msg1) = CaseInitiator::start(&a, B, 1, None, &local(), &mut d);
    let (r, reply) = ok(CaseResponder::on_sigma1(
        &msg1,
        2,
        fabrics,
        none,
        &local(),
        &mut d,
    ));
    let msg3 = ok(i.on_sigma2(&reply.payload, AT, &mut d));
    assert_eq!(
        r.on_sigma3(&flip(&msg3, 1), AT).err(),
        Some(invalid_parameter())
    );
    // Sigma2_Resume MIC.
    let (i0, r0) = ok(handshake(&a, fabrics, B, &mut d));
    let (reply, i, _) = resume_run(&a, &b, i0.resumption, Some(r0.resumption), &mut d);
    assert_eq!(
        i.on_sigma2_resume(&flip(&reply.payload, 2)).err(),
        Some(invalid_parameter())
    );
}

// The peer's chain must lead to this fabric's root at the current time,
// and the signature must be the NOC key's over this run's ephemeral keys.
// req: CORE-4.14.2.3-053, CORE-4.14.2.3-054, CORE-4.14.2.3-055, CORE-4.14.2.3-079, CORE-4.14.2.3-080, CORE-4.14.2.3-081
#[test]
fn peer_identity_checks() {
    let mut d = Drbg::new(b"case");
    let a = node(1, A, &[], &mut d);
    let b = node(2, B, &[0x0005_0001], &mut d);
    // Expired at the current time.
    let (mut i, msg1) = CaseInitiator::start(&a, B, 1, None, &local(), &mut d);
    let (_, reply) = ok(CaseResponder::on_sigma1(
        &msg1,
        2,
        std::slice::from_ref(&b),
        none,
        &local(),
        &mut d,
    ));
    let late = ChainTime::Trusted(u32::MAX - 1);
    assert_eq!(
        i.on_sigma2(&reply.payload, late, &mut d).err(),
        Some(invalid_parameter())
    );

    let (_, icac, noc) = b.certificates();
    let (pe, oe) = ([4u8; 65], [5u8; 65]);
    let sign = |k: &KeyPair, d: &mut Drbg| k.sign(d, &tbs(noc, icac, &pe, &oe));
    let t = |sig, noc: &[u8]| Tbe {
        noc: noc.to_vec(),
        icac: icac.map(<[u8]>::to_vec),
        signature: sig,
        resumption_id: None,
    };
    let good = t(sign(b.key(), &mut d), noc);
    let id = ok(verify_peer(&a, &good, &pe, &oe, AT));
    assert_eq!(
        (id.node_id, id.fabric_id, id.cats),
        (B, FABRIC_ID, vec![0x0005_0001])
    );
    // Signed over other ephemeral keys, or by another key.
    assert!(verify_peer(&a, &good, &oe, &pe, AT).is_err());
    let other = KeyPair::generate(&mut d);
    assert!(verify_peer(&a, &t(sign(&other, &mut d), noc), &pe, &oe, AT).is_err());
    // A NOC not issued by this fabric's ICAC.
    let mut forged = weft_cert::MatterCert::decode(noc).unwrap();
    forged.sign(&other, &mut d);
    let forged = forged.encode();
    assert!(verify_peer(&a, &t(sign(b.key(), &mut d), &forged), &pe, &oe, AT).is_err());
}
