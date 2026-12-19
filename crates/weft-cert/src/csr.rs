//! The Node Operational Certificate Signing Request (6.4.6.1, 6.4.7): a
//! PKCS #10 CertificationRequest (RFC 2986) signed with the candidate Node
//! Operational Key Pair.

use weft_crypto::{Drbg, KeyPair, PUBLIC_KEY_SIZE_BYTES, PublicKey, Signature};

use crate::cert::{ecdsa_sig_der, spki_der};
use crate::der::{self, DerError, Reader, tag};
use crate::x509::{ecdsa_sig_raw, oid};

/// organizationalUnitName, 2.5.4.11.
const OU: &[u8] = &[0x55, 0x04, 0x0B];
/// extensionRequest, 1.2.840.113549.1.9.14.
const EXTENSION_REQUEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E];

/// Builds the CSR for `key`. The subject may be anything (6.4.6.1); Weft
/// uses OU=CSR, and an empty extension request as in the example of 6.4.7.
pub fn generate(key: &KeyPair, drbg: &mut Drbg) -> Vec<u8> {
    generate_with(&key.public_key().to_uncompressed(), |info| {
        key.sign(drbg, info)
    })
}

/// Builds a CSR for `public_key`, its CertificationRequestInfo signed by
/// `sign` with the matching private key, wherever that key is held: the
/// ICA CSR of Joint Fabric cross-signing (12.2.5.4) is signed with an
/// administrator's ICA key, which the node may not hold itself.
pub fn generate_with(
    public_key: &[u8; PUBLIC_KEY_SIZE_BYTES],
    sign: impl FnOnce(&[u8]) -> Signature,
) -> Vec<u8> {
    let mut atv = der::wrap(tag::OID, OU);
    atv.extend(der::wrap(tag::UTF8_STRING, b"CSR"));
    let subject = der::wrap(
        tag::SEQUENCE,
        &der::wrap(tag::SET, &der::wrap(tag::SEQUENCE, &atv)),
    );
    let mut attr = der::wrap(tag::OID, EXTENSION_REQUEST);
    attr.extend(der::wrap(tag::SET, &der::wrap(tag::SEQUENCE, &[])));
    let mut info = der::wrap(tag::INTEGER, &[0]);
    info.extend(subject);
    info.extend(spki_der(public_key));
    info.extend(der::wrap(
        tag::context_constructed(0),
        &der::wrap(tag::SEQUENCE, &attr),
    ));
    let info = der::wrap(tag::SEQUENCE, &info);
    let sig = sign(&info);
    let mut out = info;
    out.extend(der::wrap(
        tag::SEQUENCE,
        &der::wrap(tag::OID, oid::ECDSA_WITH_SHA256),
    ));
    let mut bits = vec![0];
    bits.extend(ecdsa_sig_der(&sig.0));
    out.extend(der::wrap(tag::BIT_STRING, &bits));
    der::wrap(tag::SEQUENCE, &out)
}

/// Parses a CSR and verifies its inner signature (6.4.6.1, RFC 2986 4.2).
/// Returns the requested public key.
pub fn verify(csr: &[u8]) -> Result<[u8; PUBLIC_KEY_SIZE_BYTES], DerError> {
    let req = der::single(csr, tag::SEQUENCE)?;
    let mut r = Reader::new(req.contents);
    let info = r.expect(tag::SEQUENCE)?;
    let alg = r.expect(tag::SEQUENCE)?;
    let bits = r.expect(tag::BIT_STRING)?.contents;
    r.finish()?;
    if der::single(alg.contents, tag::OID)?.contents != oid::ECDSA_WITH_SHA256 {
        return Err(DerError);
    }
    let (&0, sig) = bits.split_first().ok_or(DerError)? else {
        return Err(DerError);
    };
    let sig = ecdsa_sig_raw(sig)?;
    let mut i = Reader::new(info.contents);
    if i.expect(tag::INTEGER)?.contents != [0] {
        return Err(DerError);
    }
    i.expect(tag::SEQUENCE)?;
    let spki = i.expect(tag::SEQUENCE)?;
    i.expect(tag::context_constructed(0))?;
    i.finish()?;
    let mut s = Reader::new(spki.contents);
    let a = s.expect(tag::SEQUENCE)?;
    let key = s.expect(tag::BIT_STRING)?.contents;
    s.finish()?;
    let mut ar = Reader::new(a.contents);
    if ar.expect(tag::OID)?.contents != oid::EC_PUBLIC_KEY
        || ar.expect(tag::OID)?.contents != oid::PRIME256V1
    {
        return Err(DerError);
    }
    let point = match key {
        [0, p @ ..] if p.len() == PUBLIC_KEY_SIZE_BYTES => {
            <[u8; PUBLIC_KEY_SIZE_BYTES]>::try_from(p).expect("checked")
        }
        _ => return Err(DerError),
    };
    let pk = PublicKey::from_sec1(&point).map_err(|_| DerError)?;
    pk.verify(info.raw, &Signature(sig)).map_err(|_| DerError)?;
    Ok(point)
}
