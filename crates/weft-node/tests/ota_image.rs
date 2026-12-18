//! The OTA Software Image file format (Core 11.21): building a file,
//! reading it whole or in pieces, and refusing malformed ones.

use weft_crypto::{Digest, Sha256, Sha384, Sha512};
use weft_node::ota_image::{
    self, DigestType, FILE_IDENTIFIER, ImageError, ImageHeader, PREFIX_LEN, Reader,
};
use weft_tlv::{Element, Tag, Value};

fn header() -> ImageHeader {
    ImageHeader {
        vendor_id: 0xFFF1,
        product_id: 0x8000,
        software_version: 9,
        software_version_string: "0.9".into(),
        payload_size: 0,
        min_applicable_version: Some(5),
        max_applicable_version: Some(8),
        release_notes_url: Some("https://example.com/notes/0.9".into()),
        image_digest_type: 1,
        image_digest: Vec::new(),
    }
}

fn payload(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + 3) as u8).collect()
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes(b.try_into().unwrap())
}

// req: CORE-11.21.1-001, CORE-11.21.2-001, CORE-11.21.2-002, CORE-11.21.2.1-001, CORE-11.21.2.2-001, CORE-11.21.2.2-002, CORE-11.21.2.2-003, CORE-11.21.2.2-004, CORE-11.21.2.3-001, CORE-11.21.2.4-001, CORE-11.21.2.4-002, CORE-11.21.2.4-005, CORE-11.21.2.4-010, CORE-11.21.2.4-011, CORE-11.21.2.4-017, CORE-11.21.2.4-018, CORE-11.21.2.4-019, CORE-11.21.2.4-020, CORE-11.21.2.4-021
#[test]
fn layout() {
    let p = payload(3000);
    let file = ota_image::build(header(), &p).unwrap();
    // FileIdentifier, TotalSize and HeaderSize, little-endian, in order.
    assert_eq!(le32(&file[0..4]), FILE_IDENTIFIER);
    assert_eq!(&file[0..4], &[0x1E, 0xF1, 0xEE, 0x1B]);
    let total = u64::from_le_bytes(file[4..12].try_into().unwrap());
    assert_eq!(total, file.len() as u64);
    let hlen = le32(&file[12..16]) as usize;
    // The header is an anonymous TLV structure of exactly HeaderSize
    // bytes, and the payload follows it to the end.
    let e = Element::decode(&file[PREFIX_LEN..PREFIX_LEN + hlen]).unwrap();
    assert_eq!(e.tag, Tag::Anonymous);
    let h = ImageHeader::from_value(&e.value).unwrap();
    assert_eq!(&file[PREFIX_LEN + hlen..], &p[..]);
    assert_eq!(total, (PREFIX_LEN + hlen + p.len()) as u64);
    assert_eq!(h.payload_size, p.len() as u64);
    assert_eq!(h.vendor_id, 0xFFF1);
    assert_eq!(h.software_version, 9);
    assert_eq!(h.software_version_string, "0.9");
    // Type 1 is sha-256 over the payload alone.
    assert_eq!(h.image_digest_type, 1);
    assert_eq!(h.image_digest, Sha256::digest(&p).to_vec());
    assert_eq!(h.total_size(), total);
    // The whole file checks.
    assert_eq!(ota_image::verify(&file).unwrap(), h);
    // Field tags 0 to 9 in order.
    let Value::Structure(m) = &e.value else {
        panic!()
    };
    let tags: Vec<_> = m.iter().map(|e| e.tag).collect();
    assert_eq!(tags, (0..=9).map(Tag::Context).collect::<Vec<_>>());
}

// req: CORE-11.21.2.4-017, CORE-11.21.2.4-018, CORE-11.21.2.4-019, CORE-11.21.2.4-020, CORE-11.21.2.4-021
#[test]
fn digest_types() {
    let p = payload(777);
    let full = Sha256::digest(&p).to_vec();
    for (id, len) in [
        (1, 32),
        (2, 16),
        (3, 15),
        (4, 12),
        (5, 8),
        (6, 4),
        (7, 48),
        (8, 64),
    ] {
        let mut h = header();
        h.image_digest_type = id;
        let file = ota_image::build(h, &p).unwrap();
        let got = ota_image::verify(&file).unwrap();
        assert_eq!(got.image_digest.len(), len, "type {id}");
        assert_eq!(DigestType::from_id(id).unwrap().len(), len);
        match id {
            1..=6 => assert_eq!(got.image_digest, full[..len]),
            7 => assert_eq!(got.image_digest, Sha384::digest(&p).to_vec()),
            _ => assert_eq!(got.image_digest, Sha512::digest(&p).to_vec()),
        }
    }
    // An identifier the node does not compute is refused, not guessed.
    let mut h = header();
    h.image_digest_type = 9;
    assert_eq!(
        ota_image::build(h, &p),
        Err(ImageError::UnsupportedDigest(9))
    );
}

// req: CORE-11.21.2.2-002, CORE-11.21.2.2-004, CORE-11.21.2.4-011, CORE-11.21.2.4-020, CORE-11.20.4.2-005, CORE-13.5-002
#[test]
fn malformed_files() {
    let p = payload(2000);
    let file = ota_image::build(header(), &p).unwrap();
    // Not an image.
    let mut bad = file.clone();
    bad[0] ^= 1;
    assert_eq!(ota_image::verify(&bad), Err(ImageError::NotAnImage));
    // A byte short, or a byte more than TotalSize.
    assert_eq!(
        ota_image::verify(&file[..file.len() - 1]),
        Err(ImageError::Truncated)
    );
    let mut long = file.clone();
    long.push(0);
    assert_eq!(ota_image::verify(&long), Err(ImageError::TotalSize));
    // A TotalSize that is not the sum of the parts.
    let mut sum = file.clone();
    let t = u64::from_le_bytes(sum[4..12].try_into().unwrap()) + 1;
    sum[4..12].copy_from_slice(&t.to_le_bytes());
    sum.push(0);
    assert_eq!(ota_image::verify(&sum), Err(ImageError::TotalSize));
    // HeaderSize of zero, or past the limit.
    let mut hs = file.clone();
    hs[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(ota_image::verify(&hs), Err(ImageError::HeaderSize));
    // One payload bit changed: the digest catches it.
    let mut tampered = file.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x80;
    assert_eq!(
        ota_image::verify(&tampered),
        Err(ImageError::DigestMismatch)
    );
}

// req: CORE-11.21.2.4-008, CORE-11.21.2.4-016
#[test]
fn header_fields_checked() {
    // ReleaseNotesURL takes only https.
    let mut h = header();
    h.release_notes_url = Some("http://example.com/notes".into());
    assert!(matches!(
        ota_image::build(h, &payload(10)),
        Err(ImageError::Header(_))
    ));
    // SoftwareVersionString of 1 to 64 bytes.
    let mut h = header();
    h.software_version_string = String::new();
    assert!(ota_image::build(h, &payload(10)).is_err());
    let mut h = header();
    h.software_version_string = "x".repeat(65);
    assert!(ota_image::build(h, &payload(10)).is_err());
    let mut h = header();
    h.software_version_string = "x".repeat(64);
    assert!(ota_image::build(h, &payload(10)).is_ok());
    // Fields out of order are refused.
    let v = Value::Structure(vec![
        Element::new(Tag::Context(1), Value::Unsigned(1)),
        Element::new(Tag::Context(0), Value::Unsigned(1)),
    ]);
    assert!(ImageHeader::from_value(&v).is_err());
}

// req: CORE-11.21.2.4-001, CORE-11.21.2.4-012, CORE-11.21.2.4-013
#[test]
fn applicability() {
    let h = header();
    assert!(h.applies_to(0xFFF1, 0x8000, 5));
    assert!(h.applies_to(0xFFF1, 0x8000, 8));
    assert!(!h.applies_to(0xFFF1, 0x8000, 4));
    assert!(!h.applies_to(0xFFF1, 0x8000, 9));
    assert!(!h.applies_to(0xFFF2, 0x8000, 6));
    assert!(!h.applies_to(0xFFF1, 0x8001, 6));
    // Without a range, any running version.
    let mut any = header();
    any.min_applicable_version = None;
    any.max_applicable_version = None;
    assert!(any.applies_to(0xFFF1, 0x8000, 0));
    assert!(any.applies_to(0xFFF1, 0x8000, u32::MAX));
}

// req: CORE-11.21.2-001, CORE-11.20.3.5-023
#[test]
fn read_in_pieces() {
    let p = payload(5000);
    let file = ota_image::build(header(), &p).unwrap();
    for step in [1, 7, 16, 100, 1024] {
        let mut r = Reader::new();
        for c in file.chunks(step) {
            r.feed(c).unwrap();
        }
        assert_eq!(r.total_size(), Some(file.len() as u64));
        assert_eq!(r.finish().unwrap(), ota_image::verify(&file).unwrap());
    }
    // The header, and so the size to expect, from the first bytes alone.
    assert_eq!(ota_image::peek_header(&file[..10]), Ok(None));
    let (h, total) = ota_image::peek_header(&file[..600]).unwrap().unwrap();
    assert_eq!(h.software_version, 9);
    assert_eq!(total, file.len() as u64);
}
