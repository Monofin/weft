//! Operational credentials for tests: NOCs issued under the example
//! RCAC and ICAC of Core 6.5.15.

use weft_cert::cert::{Extension, key_identifier};
use weft_cert::der::{self, tag};
use weft_cert::dn::{self, AttrValue, Attribute};
use weft_cert::{ChainTime, MatterCert};
use weft_crypto::{Drbg, KeyPair};

use crate::fabric::{EpochKey, OperationalCredentials};

/// A time within the validity of the example certificates.
pub const AT: ChainTime = ChainTime::Trusted(662_688_000);

/// The example Fabric ID.
pub const FABRIC_ID: u64 = 0xFAB0_0000_0000_001D;

pub const IPK_EPOCH: EpochKey = EpochKey {
    start_time: 1,
    key: [
        0x4a, 0x71, 0xcd, 0xd7, 0xb2, 0xa3, 0xca, 0x90, 0x24, 0xf9, 0x6f, 0x3c, 0x96, 0xa1, 0x9d,
        0xee,
    ],
};

pub fn vector(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../weft-cert/tests/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// The private key in an EC PRIVATE KEY (RFC 5915) structure.
pub fn vector_key(name: &str) -> KeyPair {
    let k = vector(&format!("{name}.key.der"));
    let seq = der::single(&k, tag::SEQUENCE).unwrap();
    let mut r = der::Reader::new(seq.contents);
    r.expect(tag::INTEGER).unwrap();
    KeyPair::from_private_bytes(r.expect(tag::OCTET_STRING).unwrap().contents).unwrap()
}

/// A NOC for `node_id` with `cats`, issued by the example ICAC, and its
/// key.
pub fn issue_noc(node_id: u64, cats: &[u32], drbg: &mut Drbg) -> (Vec<u8>, KeyPair) {
    let key = KeyPair::generate(drbg);
    let mut c = MatterCert::decode(&vector("noc.tlv")).unwrap();
    c.subject.0.retain(|a| a.tag != dn::NOC_CAT);
    for a in c.subject.0.iter_mut() {
        if a.tag == dn::NODE_ID {
            a.value = AttrValue::Id(node_id);
        }
    }
    for cat in cats {
        c.subject.0.push(Attribute {
            tag: dn::NOC_CAT,
            value: AttrValue::Id((*cat).into()),
        });
    }
    c.public_key = key.public_key().to_uncompressed();
    for e in c.extensions.iter_mut() {
        if let Extension::SubjectKeyId(k) = e {
            *k = key_identifier(&c.public_key);
        }
    }
    c.sign(&vector_key("icac"), drbg);
    (c.encode(), key)
}

/// Credentials for `node_id` on the example fabric.
pub fn node(
    fabric_index: u8,
    node_id: u64,
    cats: &[u32],
    drbg: &mut Drbg,
) -> OperationalCredentials {
    node_with(fabric_index, node_id, cats, &[IPK_EPOCH], drbg)
}

pub fn node_with(
    fabric_index: u8,
    node_id: u64,
    cats: &[u32],
    epoch_keys: &[EpochKey],
    drbg: &mut Drbg,
) -> OperationalCredentials {
    let (noc, key) = issue_noc(node_id, cats, drbg);
    OperationalCredentials::new(
        fabric_index,
        vector("rcac.tlv"),
        Some(vector("icac.tlv")),
        noc,
        key,
        epoch_keys,
    )
    .unwrap()
}
