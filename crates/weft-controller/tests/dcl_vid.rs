//! The verifier's side of Fabric Table Vendor ID Verification against the
//! Operational Trust Anchors schema of the ledger.

#[path = "dcl_support/mod.rs"]
mod support;

use support::*;
use weft_cert::MatterCert;
use weft_cert::chain::ChainTime;
use weft_cert::dn;
use weft_cert::vid::{
    FABRIC_BINDING_VERSION_1, FabricReference, Statement, VerificationRequest, sign_verification,
};
use weft_controller::dcl::NocCertRecord;
use weft_controller::dcl::vid::{Candidate, Response, VidFailure, verify, verify_with_ledger};
use weft_crypto::KeyPair;

const FABRIC_ID: u64 = 0x1234_5678;
const VID: u16 = 0xFFF1;
const CLIENT: [u8; 32] = [0x5A; 32];
const ATTESTATION: [u8; 16] = [0xA5; 16];
const NOW: ChainTime = ChainTime::Trusted(800_000_000);

struct Fabric {
    root_key: KeyPair,
    noc_key: KeyPair,
    rcac: MatterCert,
    noc: MatterCert,
}

fn fabric(root: u8) -> Fabric {
    let root_key = key(root);
    let noc_key = key(root + 1);
    let r = vec![id(dn::RCAC_ID, 1), id(dn::FABRIC_ID, FABRIC_ID)];
    let rcac = matter_cert(r.clone(), r.clone(), &root_key, &root_key, "ca");
    let noc = matter_cert(
        r,
        vec![id(dn::NODE_ID, 0x10), id(dn::FABRIC_ID, FABRIC_ID)],
        &noc_key,
        &root_key,
        "noc",
    );
    Fabric {
        root_key,
        noc_key,
        rcac,
        noc,
    }
}

/// A VID Signer PKI: a root and a VVSC under it.
struct Signer {
    key: KeyPair,
    root: MatterCert,
    vvsc: MatterCert,
}

fn signer(n: u8) -> Signer {
    let root_key = key(n);
    let key = key(n + 1);
    let r = vec![cn_attr("VID Signer Root"), id(dn::RCAC_ID, 2)];
    let root = matter_cert(r.clone(), r.clone(), &root_key, &root_key, "ca");
    let vvsc = matter_cert(
        r,
        vec![cn_attr("VID Signer"), id(dn::VVS_ID, 3)],
        &key,
        &root_key,
        "leaf",
    );
    Signer { key, root, vvsc }
}

struct Run<'a> {
    f: &'a Fabric,
    root_pk: [u8; 65],
    rcac: Vec<u8>,
    noc: Vec<u8>,
    vvsc: Option<Vec<u8>>,
    statement: Option<Vec<u8>>,
    vendor_id: u16,
}

impl<'a> Run<'a> {
    fn new(f: &'a Fabric) -> Self {
        Self {
            f,
            root_pk: point(&f.root_key),
            rcac: f.rcac.encode(),
            noc: f.noc.encode(),
            vvsc: None,
            statement: None,
            vendor_id: VID,
        }
    }

    fn candidate(&self) -> Candidate<'_> {
        Candidate {
            fabric_index: 2,
            root_public_key: &self.root_pk,
            fabric_id: FABRIC_ID,
            vendor_id: self.vendor_id,
            statement: self.statement.as_deref(),
            noc: &self.noc,
            icac: None,
            vvsc: self.vvsc.as_deref(),
            rcac: &self.rcac,
        }
    }

    fn reference(&self) -> FabricReference<'_> {
        FabricReference {
            root_public_key: &self.root_pk,
            fabric_id: FABRIC_ID,
            vendor_id: self.vendor_id,
        }
    }

    /// The node's response, signed with `key`.
    fn response(&self, key: &KeyPair) -> Response {
        let req = VerificationRequest {
            version: FABRIC_BINDING_VERSION_1,
            client_challenge: &CLIENT,
            attestation_challenge: &ATTESTATION,
            fabric_index: 2,
            fabric: self.reference(),
            statement: self.statement.as_deref(),
        };
        Response {
            fabric_index: 2,
            fabric_binding_version: FABRIC_BINDING_VERSION_1,
            signature: sign_verification(key, &mut drbg(), &req).unwrap(),
        }
    }

    fn sign_statement(&mut self, s: &Signer, vendor_id: u16) {
        let skid = *s.vvsc.subject_key_id().unwrap();
        let fabric = FabricReference {
            root_public_key: &self.root_pk,
            fabric_id: FABRIC_ID,
            vendor_id,
        };
        self.statement = Some(
            Statement::sign(&s.key, &skid, &fabric, &mut drbg())
                .encode()
                .to_vec(),
        );
    }

    fn verify(&self, records: &[NocCertRecord]) -> Result<u16, VidFailure> {
        verify(
            &self.candidate(),
            &CLIENT,
            &ATTESTATION,
            &self.response(&self.f.noc_key),
            records,
            NOW,
        )
        .map(|v| v.vendor_id)
    }
}

// Without a statement, a fabric's Vendor ID stands only when its root is a
// ledger root under that Vendor ID; until then the claim is untrusted.
// The ledger records used are those of the claimed vendor, checked when
// used.
// req: CORE-11.18.4.5-005, CORE-11.18.6.14-010, CORE-11.23.6.13-001
#[test]
fn fabric_rooted_on_the_ledger() {
    let f = fabric(80);
    let run = Run::new(&f);
    let root = noc_record(&f.rcac.to_x509(), VID, 1);
    assert_eq!(run.verify(std::slice::from_ref(&root)), Ok(VID));
    assert_eq!(run.verify(&[]), Err(VidFailure::NoGlobalRoot));
    // Recorded under another vendor.
    let other = noc_record(&f.rcac.to_x509(), 0xFFF2, 1);
    assert_eq!(run.verify(&[other]), Err(VidFailure::NoGlobalRoot));
    // A record that fails its own checks is not used.
    let mut broken = root.clone();
    broken.subject_key_id = "00".into();
    assert_eq!(run.verify(&[broken]), Err(VidFailure::NoGlobalRoot));
    // Another root with the same vendor is not this fabric's.
    let g = fabric(90);
    let foreign = noc_record(&g.rcac.to_x509(), VID, 1);
    assert_eq!(run.verify(&[foreign]), Err(VidFailure::NoGlobalRoot));

    // The node must prove possession of the NOC key for this challenge.
    let c = run.candidate();
    let bad = run.response(&f.root_key);
    assert_eq!(
        verify(
            &c,
            &CLIENT,
            &ATTESTATION,
            &bad,
            std::slice::from_ref(&root),
            NOW
        ),
        Err(VidFailure::Signature)
    );
    let mut wrong_index = run.response(&f.noc_key);
    wrong_index.fabric_index = 3;
    assert_eq!(
        verify(
            &c,
            &CLIENT,
            &ATTESTATION,
            &wrong_index,
            std::slice::from_ref(&root),
            NOW
        ),
        Err(VidFailure::FabricIndex)
    );
    // The fabric's own chain must hold.
    let mut broken_chain = Run::new(&f);
    broken_chain.rcac = g.rcac.encode();
    assert!(matches!(
        broken_chain.verify(std::slice::from_ref(&root)),
        Err(VidFailure::Chain(_))
    ));

    // A verification speaks only for the fabric as it was.
    let v = verify(
        &c,
        &CLIENT,
        &ATTESTATION,
        &run.response(&f.noc_key),
        std::slice::from_ref(&root),
        NOW,
    )
    .unwrap();
    assert!(v.still_applies(&c));
    let mut changed = Run::new(&f);
    changed.vendor_id = 0xFFF2;
    assert!(!v.still_applies(&changed.candidate()));
    let mut changed = Run::new(&f);
    changed.statement = Some(vec![0x21; 85]);
    assert!(!v.still_applies(&changed.candidate()));

    // Reading the anchors through the Ledger trait.
    let mut ledger = MemLedger {
        noc: vec![root],
        ..Default::default()
    };
    let r = verify_with_ledger(
        &mut ledger,
        &c,
        &CLIENT,
        &ATTESTATION,
        &run.response(&f.noc_key),
        NOW,
    )
    .unwrap();
    assert_eq!(r.map(|v| v.vendor_id), Ok(VID));
}

// With a statement, the vendor's VID Signer vouches for the fabric: its
// VVSC, from the node or from the ledger, chains to a ledger root of the
// vendor, and signs this fabric's root key, Fabric ID and Vendor ID.
// req: CORE-11.18.4.5-005, CORE-11.23.6.13-001
#[test]
fn fabric_vouched_by_statement() {
    let f = fabric(100);
    let s = signer(110);
    let root = noc_record(&s.root.to_x509(), VID, 2);
    let vvsc = noc_record(&s.vvsc.to_x509(), VID, 2);
    let mut run = Run::new(&f);
    run.sign_statement(&s, VID);
    // The VVSC from the ledger.
    assert_eq!(run.verify(&[root.clone(), vvsc.clone()]), Ok(VID));
    assert_eq!(
        run.verify(std::slice::from_ref(&root)),
        Err(VidFailure::NoSigner)
    );
    // The VVSC from the node.
    run.vvsc = Some(s.vvsc.encode());
    assert_eq!(run.verify(std::slice::from_ref(&root)), Ok(VID));
    // Its root must be on the ledger under the vendor.
    assert_eq!(run.verify(&[]), Err(VidFailure::SignerPath));
    let elsewhere = noc_record(&s.root.to_x509(), 0xFFF2, 2);
    assert_eq!(run.verify(&[elsewhere]), Err(VidFailure::SignerPath));
    // A statement for another vendor's claim.
    let mut other = Run::new(&f);
    other.vvsc = Some(s.vvsc.encode());
    other.sign_statement(&s, 0xFFF2);
    assert_eq!(
        other.verify(std::slice::from_ref(&root)),
        Err(VidFailure::StatementSignature)
    );
    // A VVSC that is not the statement's signer.
    let t = signer(120);
    let mut mismatch = Run::new(&f);
    mismatch.sign_statement(&s, VID);
    mismatch.vvsc = Some(t.vvsc.encode());
    assert!(matches!(
        mismatch.verify(std::slice::from_ref(&root)),
        Err(VidFailure::Statement(_))
    ));
    // A malformed statement.
    let mut short = Run::new(&f);
    short.statement = Some(vec![0x21; 10]);
    assert!(matches!(
        short.verify(std::slice::from_ref(&root)),
        Err(VidFailure::Statement(_))
    ));
}
