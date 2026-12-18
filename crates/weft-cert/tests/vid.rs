//! Fabric Table Vendor ID Verification messages (6.4.10).

use weft_cert::vid::*;
use weft_crypto::{Drbg, KeyPair, Signature};

fn drbg() -> Drbg {
    Drbg::new(b"vid")
}

// The binding message and the statement have the layouts and lengths of
// 6.4.10.1 step 8 and 6.4.10.2; a statement is 85 octets.
// req: CORE-6.4.10.2-002, CORE-6.4.10.2-003
#[test]
fn layouts() {
    let root = [0x04; 65];
    let f = FabricReference {
        root_public_key: &root,
        fabric_id: 0x1234,
        vendor_id: 0xFFF1,
    };
    let b = binding_message(FABRIC_BINDING_VERSION_1, &f).unwrap();
    assert_eq!(b.len(), 76);
    assert_eq!(b[0], 1);
    assert_eq!(&b[66..74], &[0, 0, 0, 0, 0, 0, 0x12, 0x34]);
    assert_eq!(&b[74..], &[0xFF, 0xF1]);
    assert_eq!(binding_message(2, &f), Err(VidError::UnknownVersion));

    let mut d = drbg();
    let signer = KeyPair::generate(&mut d);
    let skid = [9; SKID_LEN];
    let s = Statement::sign(&signer, &skid, &f, &mut d);
    let enc = s.encode();
    assert_eq!(enc.len(), 85);
    assert_eq!(enc[0], 0x21);
    assert_eq!(Statement::parse(&enc).unwrap(), s);
    let tbs = statement_tbs(0x21, &b, &skid).unwrap();
    assert_eq!(tbs.len(), 1 + 76 + 20);
    assert!(signer.public_key().verify(&tbs, &s.signature).is_ok());
}

// The verifier's checks on a statement: known version, length, the
// signer's SKID, and the signature over the statement's own version and
// SKID.
// req: CORE-6.4.10.1-003, CORE-6.4.10.1-004
#[test]
fn statement_checks() {
    let mut d = drbg();
    let root = KeyPair::generate(&mut d).public_key().to_uncompressed();
    let f = FabricReference {
        root_public_key: &root,
        fabric_id: 1,
        vendor_id: 0xFFF1,
    };
    let signer = KeyPair::generate(&mut d);
    let skid = [3; SKID_LEN];
    let s = Statement::sign(&signer, &skid, &f, &mut d);
    assert!(s.verify(1, &f, &skid, signer.public_key()).is_ok());
    assert_eq!(
        s.verify(1, &f, &[4; 20], signer.public_key()),
        Err(VidError::SignerMismatch)
    );
    let other = FabricReference {
        vendor_id: 0xFFF2,
        ..f
    };
    assert_eq!(
        s.verify(1, &other, &skid, signer.public_key()),
        Err(VidError::BadSignature)
    );
    let wrong = KeyPair::generate(&mut d);
    assert_eq!(
        s.verify(1, &f, &skid, wrong.public_key()),
        Err(VidError::BadSignature)
    );

    let mut enc = s.encode();
    enc[0] = 0x22;
    assert_eq!(Statement::parse(&enc), Err(VidError::UnknownVersion));
    assert_eq!(Statement::parse(&s.encode()[..84]), Err(VidError::Length));
    assert_eq!(Statement::parse(&[]), Err(VidError::Length));
}

// The node signs vendor_id_verification_tbs with its NOC key; the verifier
// rebuilds it, with the statement appended when the fabric has one, and
// any change to an input breaks the signature.
#[test]
fn node_signature() {
    let mut d = drbg();
    let noc = KeyPair::generate(&mut d);
    let root = KeyPair::generate(&mut d).public_key().to_uncompressed();
    let stmt = [0x21; STATEMENT_LEN];
    let challenge = [5; CHALLENGE_LEN];
    let att = [6; 16];
    for statement in [None, Some(&stmt[..])] {
        let req = VerificationRequest {
            version: FABRIC_BINDING_VERSION_1,
            client_challenge: &challenge,
            attestation_challenge: &att,
            fabric_index: 2,
            fabric: FabricReference {
                root_public_key: &root,
                fabric_id: 0xAB,
                vendor_id: 0xFFF1,
            },
            statement,
        };
        let tbs = verification_tbs(&req).unwrap();
        assert_eq!(
            tbs.len(),
            1 + 32 + 16 + 1 + 76 + statement.map_or(0, <[u8]>::len)
        );
        let sig = sign_verification(&noc, &mut d, &req).unwrap();
        assert!(verify_verification(noc.public_key(), &req, &sig).is_ok());
        let moved = VerificationRequest {
            fabric_index: 3,
            ..req
        };
        assert_eq!(
            verify_verification(noc.public_key(), &moved, &sig),
            Err(VidError::BadSignature)
        );
        assert_eq!(
            verify_verification(noc.public_key(), &req, &Signature([0; 64])),
            Err(VidError::BadSignature)
        );
    }
}
