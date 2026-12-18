//! The example certificates of 6.5.15, in both forms.

use weft_cert::cert::key_identifier;
use weft_cert::{CertError, CertType, MatterCert, verify_noc_chain};

fn v(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

// TLV to X.509 reproduces the DER of each example byte for byte, and the
// TLV re-encodes to itself.
// req: CORE-6.5.1-001, CORE-6.5.1.1-001, CORE-6.5.3-001, CORE-6.5.6.3-026, CORE-6.5.12-017
// req: CORE-6.5.12-024, CORE-6.4.5-001, CORE-6.1.4-001, CORE-6.1.4-002, CORE-6.1.4-003
#[test]
fn examples_convert_exactly() {
    for (name, t) in [
        ("rcac", CertType::Rcac),
        ("icac", CertType::Icac),
        ("noc", CertType::Noc),
    ] {
        let tlv = v(&format!("{name}.tlv"));
        let c = MatterCert::decode(&tlv).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(c.cert_type().unwrap(), t);
        assert_eq!(c.to_x509(), v(&format!("{name}.der")), "{name} X.509");
        assert_eq!(c.encode(), tlv, "{name} TLV");
        assert_eq!(c.subject_key_id(), Some(&key_identifier(&c.public_key)));
    }
}

#[test]
fn example_chain_verifies() {
    let (noc, icac, rcac) = (v("noc.tlv"), v("icac.tlv"), v("rcac.tlv"));
    // 2021-01-01 lies within every validity period.
    let at = 662_688_000;
    let id = verify_noc_chain(&noc, Some(&icac), &rcac, at).unwrap();
    assert_eq!(id.node_id, 0xDEDE_DEDE_0001_0001);
    assert_eq!(id.fabric_id, 0xFAB0_0000_0000_001D);
    assert!(id.cats.is_empty());
    // Without the ICAC the NOC does not chain to the root.
    assert!(matches!(
        verify_noc_chain(&noc, None, &rcac, at),
        Err(CertError::Chain(_))
    ));
    // Out of the validity period, and only that.
    assert_eq!(
        verify_noc_chain(&noc, Some(&icac), &rcac, 0),
        Err(CertError::Validity)
    );
    // A flipped signature bit.
    let mut bad = noc.clone();
    let n = bad.len();
    bad[n - 3] ^= 1;
    assert_eq!(
        verify_noc_chain(&bad, Some(&icac), &rcac, at),
        Err(CertError::BadSignature)
    );
    // Swapped roles.
    assert_eq!(
        verify_noc_chain(&icac, Some(&noc), &rcac, at),
        Err(CertError::WrongType)
    );
}
