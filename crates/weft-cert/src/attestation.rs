//! The Device Attestation PKI (6.2.2): Vendor and Product IDs in names,
//! the DAC, PAI and PAA profiles, and Crypto_VerifyChainDER over them.

use weft_crypto::PUBLIC_KEY_SIZE_BYTES;

use crate::cert::{KEY_ID_LEN, MAX_DER_CERT_LEN, key_usage};
use crate::der::{DerError, tag};
use crate::x509::{Name, X509, oid};

/// Why a Device Attestation certificate or chain was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttestationError {
    /// Not well-formed DER, or over 600 octets (6.1.3).
    Encoding,
    /// Breaks a profile rule of 6.2.2.3 to 6.2.2.5.
    Profile(&'static str),
    /// A Vendor ID or Product ID is badly encoded (6.2.2.2).
    VidPidEncoding,
    /// The certificates do not chain.
    Chain(&'static str),
    /// A signature does not verify.
    Signature,
    /// A validity period does not cover the DAC's notBefore (6.2.3.1).
    Validity,
}

impl From<DerError> for AttestationError {
    fn from(_: DerError) -> Self {
        Self::Encoding
    }
}

fn hex4(v: &[u8]) -> Option<u16> {
    if v.len() == 4
        && v.iter()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(b))
    {
        u16::from_str_radix(std::str::from_utf8(v).ok()?, 16).ok()
    } else {
        None
    }
}

/// The leftmost `prefix` followed by exactly four uppercase hexadecimal
/// characters (6.2.2.2 fallback method). `Err` when the prefix appears
/// but never correctly.
fn fallback(cn: &[u8], prefix: &[u8]) -> Result<Option<u16>, AttestationError> {
    let mut seen = false;
    for i in 0..cn.len() {
        if cn[i..].starts_with(prefix) {
            seen = true;
            let start = i + prefix.len();
            if let Some(v) = cn.get(start..start + 4).and_then(hex4) {
                return Ok(Some(v));
            }
        }
    }
    if seen {
        Err(AttestationError::VidPidEncoding)
    } else {
        Ok(None)
    }
}

/// Every Vendor ID and Product ID value in a name, by the method the name
/// uses (6.2.2.2): the Matter-specific attributes if either appears,
/// otherwise the `Mvid:` and `Mpid:` substrings of commonName.
pub fn vid_pid(name: &Name<'_>) -> Result<(Vec<u16>, Vec<u16>), AttestationError> {
    let string = |t: u8| t == tag::UTF8_STRING || t == tag::PRINTABLE_STRING;
    let preferred = name
        .attributes()
        .any(|a| a.oid == oid::MATTER_VID || a.oid == oid::MATTER_PID);
    let (mut vids, mut pids) = (Vec::new(), Vec::new());
    for a in name.attributes() {
        if preferred {
            let out = if a.oid == oid::MATTER_VID {
                &mut vids
            } else if a.oid == oid::MATTER_PID {
                &mut pids
            } else {
                continue;
            };
            if !string(a.tag) {
                return Err(AttestationError::VidPidEncoding);
            }
            out.push(hex4(a.value).ok_or(AttestationError::VidPidEncoding)?);
        } else if a.oid == oid::COMMON_NAME && string(a.tag) {
            vids.extend(fallback(a.value, b"Mvid:")?);
            pids.extend(fallback(a.value, b"Mpid:")?);
        }
    }
    Ok((vids, pids))
}

fn rdn_has(name: &Name<'_>, i: usize, o: &[u8]) -> bool {
    name.rdns
        .get(i)
        .is_some_and(|r| r.iter().any(|a| a.oid == o))
}

fn uses_matter_oids(name: &Name<'_>) -> bool {
    name.attributes()
        .any(|a| a.oid == oid::MATTER_VID || a.oid == oid::MATTER_PID)
}

/// MatterDACName (6.2.2): with the Matter-specific attributes, the second
/// to last RDN holds the Vendor ID and the last the Product ID.
fn dac_name_form(name: &Name<'_>) -> bool {
    let n = name.rdns.len();
    !uses_matter_oids(name)
        || (n >= 2
            && rdn_has(name, n - 2, oid::MATTER_VID)
            && rdn_has(name, n - 1, oid::MATTER_PID))
}

/// MatterPAName (6.2.2): the MatterDACName form, or the Vendor ID in the
/// last RDN.
fn pa_name_form(name: &Name<'_>) -> bool {
    let n = name.rdns.len();
    dac_name_form(name) || (n >= 1 && rdn_has(name, n - 1, oid::MATTER_VID))
}

/// Which certificate of the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Device Attestation Certificate.
    Dac,
    /// Product Attestation Intermediate.
    Pai,
    /// Product Attestation Authority.
    Paa,
}

/// A certificate checked against its profile, with its IDs.
#[derive(Clone, Debug)]
pub struct Checked<'a> {
    /// The parsed certificate.
    pub cert: X509<'a>,
    /// The subject's Vendor ID.
    pub vid: Option<u16>,
    /// The subject's Product ID.
    pub pid: Option<u16>,
    /// The issuer's Vendor ID.
    pub issuer_vid: Option<u16>,
    /// The issuer's Product ID.
    pub issuer_pid: Option<u16>,
}

fn at_most_one(v: &[u16], what: &'static str) -> Result<Option<u16>, AttestationError> {
    match v {
        [] => Ok(None),
        [x] => Ok(Some(*x)),
        _ => Err(AttestationError::Profile(what)),
    }
}

/// Parses `der` and checks it against the profile of `role` (6.2.2.3,
/// 6.2.2.4, 6.2.2.5).
pub fn check(der: &[u8], role: Role) -> Result<Checked<'_>, AttestationError> {
    use AttestationError::Profile;
    if der.len() > MAX_DER_CERT_LEN {
        return Err(AttestationError::Encoding);
    }
    let c = X509::parse(der)?;
    c.check_extensions()?;
    if c.version != 2 {
        return Err(Profile("version"));
    }
    if !c.ecdsa_sha256 {
        return Err(Profile("signature algorithm"));
    }
    if c.key().is_none() {
        return Err(Profile("public key"));
    }
    let (svid, spid) = vid_pid(&c.subject)?;
    let (ivid, ipid) = vid_pid(&c.issuer)?;
    let vid = at_most_one(&svid, "subject Vendor ID")?;
    let pid = at_most_one(&spid, "subject Product ID")?;
    let issuer_vid = at_most_one(&ivid, "issuer Vendor ID")?;
    let issuer_pid = at_most_one(&ipid, "issuer Product ID")?;
    let bc = c.basic_constraints()?.ok_or(Profile("basic constraints"))?;
    let ku = c.key_usage()?.ok_or(Profile("key usage"))?;
    let skid = c.subject_key_id()?;
    let akid = c.authority_key_id()?;
    // Key identifiers are 20 octets (6.1.2).
    if skid.is_some_and(|k| k.len() != KEY_ID_LEN) || akid.is_some_and(|k| k.len() != KEY_ID_LEN) {
        return Err(Profile("key identifier length"));
    }
    if !bc.0 || !ku.0 {
        return Err(Profile("basic constraints and key usage are critical"));
    }
    let ca_usage = |k: u16| {
        let need = key_usage::KEY_CERT_SIGN | key_usage::CRL_SIGN;
        k & need == need && k & !(need | key_usage::DIGITAL_SIGNATURE) == 0
    };
    match role {
        Role::Dac => {
            if !dac_name_form(&c.subject) || !pa_name_form(&c.issuer) {
                return Err(Profile("MatterDACName or MatterPAName form"));
            }
            if issuer_vid.is_none() {
                return Err(Profile("issuer Vendor ID"));
            }
            if vid.is_none() || pid.is_none() {
                return Err(Profile("subject Vendor ID and Product ID"));
            }
            if issuer_vid != vid {
                return Err(Profile("issuer and subject Vendor IDs differ"));
            }
            if issuer_pid.is_some() && issuer_pid != pid {
                return Err(Profile("issuer and subject Product IDs differ"));
            }
            if bc.1 || bc.2.is_some() {
                return Err(Profile("a DAC is not a CA"));
            }
            if ku.1 != key_usage::DIGITAL_SIGNATURE {
                return Err(Profile("DAC key usage"));
            }
            if akid.is_none() || skid.is_none() {
                return Err(Profile("key identifiers"));
            }
        }
        Role::Pai => {
            if !pa_name_form(&c.subject) {
                return Err(Profile("MatterPAName form"));
            }
            if vid.is_none() {
                return Err(Profile("subject Vendor ID"));
            }
            if issuer_vid.is_some() && issuer_vid != vid {
                return Err(Profile("issuer and subject Vendor IDs differ"));
            }
            if !bc.1 || bc.2 != Some(0) {
                return Err(Profile("PAI basic constraints"));
            }
            if !ca_usage(ku.1) {
                return Err(Profile("PAI key usage"));
            }
            if akid.is_none() || skid.is_none() {
                return Err(Profile("key identifiers"));
            }
        }
        Role::Paa => {
            if c.issuer.raw != c.subject.raw {
                return Err(Profile("PAA issuer and subject differ"));
            }
            if pid.is_some() || issuer_pid.is_some() {
                return Err(Profile("PAA Product ID"));
            }
            if !bc.1 || bc.2.is_some_and(|n| n != 1) {
                return Err(Profile("PAA basic constraints"));
            }
            if !ca_usage(ku.1) {
                return Err(Profile("PAA key usage"));
            }
            if skid.is_none() {
                return Err(Profile("subject key identifier"));
            }
        }
    }
    Ok(Checked {
        cert: c,
        vid,
        pid,
        issuer_vid,
        issuer_pid,
    })
}

/// What a verified DAC chain attests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DacInfo {
    /// The DAC's Vendor ID.
    pub vid: u16,
    /// The DAC's Product ID.
    pub pid: u16,
    /// The PAI's Product ID, if it is scoped to one.
    pub pai_pid: Option<u16>,
    /// The PAA's Vendor ID, if it has one.
    pub paa_vid: Option<u16>,
    /// The DAC's public key.
    pub public_key: [u8; PUBLIC_KEY_SIZE_BYTES],
    /// The PAA's subject key identifier.
    pub paa_skid: Vec<u8>,
}

/// Crypto_VerifyChainDER over exactly DAC, PAI and PAA (3.5.5, 6.2.2,
/// 6.2.3.1): each certificate's profile, names chained byte for byte, key
/// identifiers chained, signatures, the validity of every certificate at
/// the DAC's notBefore, and the Vendor and Product ID rules across the
/// chain. `paa` is the trust anchor the caller found in its root store.
pub fn verify_dac_chain(dac: &[u8], pai: &[u8], paa: &[u8]) -> Result<DacInfo, AttestationError> {
    use AttestationError::Chain;
    let dac = check(dac, Role::Dac)?;
    let pai = check(pai, Role::Pai)?;
    let paa = check(paa, Role::Paa)?;
    if dac.cert.issuer.raw != pai.cert.subject.raw {
        return Err(Chain("DAC issuer is not the PAI subject"));
    }
    if pai.cert.issuer.raw != paa.cert.subject.raw {
        return Err(Chain("PAI issuer is not the PAA subject"));
    }
    if dac.cert.authority_key_id()? != pai.cert.subject_key_id()? {
        return Err(Chain("DAC authority key identifier"));
    }
    if pai.cert.authority_key_id()? != paa.cert.subject_key_id()? {
        return Err(Chain("PAI authority key identifier"));
    }
    let pai_key = pai.cert.key().expect("checked");
    let paa_key = paa.cert.key().expect("checked");
    if !dac.cert.signed_by(&pai_key)
        || !pai.cert.signed_by(&paa_key)
        || !paa.cert.signed_by(&paa_key)
    {
        return Err(AttestationError::Signature);
    }
    let at = dac.cert.not_before;
    if ![&dac, &pai, &paa].iter().all(|c| c.cert.valid_at(&at)) {
        return Err(AttestationError::Validity);
    }
    if dac.vid != pai.vid {
        return Err(Chain("DAC and PAI Vendor IDs differ"));
    }
    if paa.vid.is_some() && paa.vid != pai.vid {
        return Err(Chain("PAA and PAI Vendor IDs differ"));
    }
    if pai.pid.is_some() && pai.pid != dac.pid {
        return Err(Chain("PAI and DAC Product IDs differ"));
    }
    Ok(DacInfo {
        vid: dac.vid.expect("checked"),
        pid: dac.pid.expect("checked"),
        pai_pid: pai.pid,
        paa_vid: paa.vid,
        public_key: dac.cert.public_key.expect("checked"),
        paa_skid: paa.cert.subject_key_id()?.expect("checked").to_vec(),
    })
}
