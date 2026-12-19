//! Software versions on the ledger (11.23.8, 11.23.10): choosing an OTA
//! update for a device, checking a downloaded image against its record,
//! and reading compliance records.

use weft_cert::cd::CertificationElements;

use super::schema::{Compliance, ModelVersion, SoftwareVersionCertificationStatus};
use super::{Fetch, FetchError, Invalid, Ledger, MATTER_CERTIFICATION};

/// The software a device runs, from its Basic Information cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Installed {
    /// VendorID.
    pub vendor_id: u16,
    /// ProductID.
    pub product_id: u16,
    /// SoftwareVersion.
    pub software_version: u32,
}

/// Which certification states an update may be in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificationPolicy {
    /// Only certified software (the default for production use).
    CertifiedOnly,
    /// Certified or provisional software.
    AllowProvisional,
    /// Any state but revoked, including development and test software and
    /// software with no compliance record (for test vendors).
    AnyNotRevoked,
}

/// Why a software version is not offered as an update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotApplicable {
    /// The record breaks a rule of its schema.
    Invalid(Invalid),
    /// The manufacturer has withdrawn the version (SoftwareVersionValid
    /// false).
    Withdrawn,
    /// Not newer than the installed version.
    NotNewer,
    /// The installed version is outside MinApplicableSoftwareVersion to
    /// MaxApplicableSoftwareVersion.
    NotApplicableFrom,
    /// The record names no OTA image.
    NoImage,
    /// The compliance record is missing, invalid, or in a state the policy
    /// does not allow.
    Certification(Option<SoftwareVersionCertificationStatus>),
}

/// Whether `candidate` may be offered to a device running `installed`
/// (11.23.8.8, 11.23.8.10, 11.23.8.11): a valid, unwithdrawn, newer
/// version whose applicable range covers the installed one, with an
/// image, and certified as `policy` asks.
pub fn applicable(
    installed: &Installed,
    candidate: &ModelVersion,
    compliance: Option<&Compliance>,
    policy: CertificationPolicy,
) -> Result<(), NotApplicable> {
    candidate
        .validate(
            installed.vendor_id,
            installed.product_id,
            candidate.software_version,
        )
        .map_err(NotApplicable::Invalid)?;
    if !candidate.software_version_valid {
        return Err(NotApplicable::Withdrawn);
    }
    if candidate.software_version <= installed.software_version {
        return Err(NotApplicable::NotNewer);
    }
    if !(candidate.min_applicable_software_version..=candidate.max_applicable_software_version)
        .contains(&installed.software_version)
    {
        return Err(NotApplicable::NotApplicableFrom);
    }
    if candidate.ota_url.is_none() {
        return Err(NotApplicable::NoImage);
    }
    let status = compliance.and_then(|c| {
        c.validate(
            installed.vendor_id,
            installed.product_id,
            candidate.software_version,
        )
        .ok()
        .and_then(|()| c.status())
    });
    use SoftwareVersionCertificationStatus as S;
    let ok = match (policy, status) {
        (_, Some(S::Revoked)) => false,
        (_, Some(S::Certified)) => true,
        (CertificationPolicy::AllowProvisional, Some(S::Provisional)) => true,
        (CertificationPolicy::AnyNotRevoked, _) => true,
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(NotApplicable::Certification(status))
    }
}

/// The newest software version on the ledger that may be offered to a
/// device running `installed`, by [`applicable`].
pub fn find_update<L: Ledger>(
    ledger: &mut L,
    installed: &Installed,
    policy: CertificationPolicy,
) -> Result<Option<ModelVersion>, L::Error> {
    let mut versions = ledger.model_versions(installed.vendor_id, installed.product_id)?;
    versions.sort_unstable_by(|a, b| b.cmp(a));
    versions.dedup();
    for v in versions {
        if v <= installed.software_version {
            break;
        }
        let Some(mv) = ledger.model_version(installed.vendor_id, installed.product_id, v)? else {
            continue;
        };
        let c = ledger.compliance(
            installed.vendor_id,
            installed.product_id,
            v,
            MATTER_CERTIFICATION,
        )?;
        if applicable(installed, &mv, c.as_ref(), policy).is_ok() {
            return Ok(Some(mv));
        }
    }
    Ok(None)
}

/// Why a downloaded OTA image is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImageRefusal {
    /// The record has no image, or no usable checksum.
    NoImage,
    /// The image could not be downloaded.
    Unavailable(FetchError),
    /// Its size is not OtaFileSize.
    Size,
    /// Its digest is not OtaChecksum.
    Checksum,
    /// Its header names another product or version than the record.
    Header(&'static str),
}

/// Checks a downloaded image file against its record (11.23.8.9): the
/// whole file's size is OtaFileSize, and its digest by OtaChecksumType is
/// OtaChecksum.
pub fn check_image(record: &ModelVersion, image: &[u8]) -> Result<(), ImageRefusal> {
    let (Some(size), Some(sum), Some(ty)) = (
        record.ota_file_size,
        record.ota_checksum.as_deref(),
        record.checksum_type(),
    ) else {
        return Err(ImageRefusal::NoImage);
    };
    if image.len() as u64 != size {
        return Err(ImageRefusal::Size);
    }
    if !ty.matches(sum, image) {
        return Err(ImageRefusal::Checksum);
    }
    Ok(())
}

/// The fields of an OTA image header (11.21.2.4) that restate the record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderFacts {
    /// VendorID.
    pub vendor_id: u16,
    /// ProductID.
    pub product_id: u16,
    /// SoftwareVersion.
    pub software_version: u32,
    /// SoftwareVersionString.
    pub software_version_string: String,
    /// MinApplicableVersion, when the header has it.
    pub min_applicable_version: Option<u32>,
    /// MaxApplicableVersion, when the header has it.
    pub max_applicable_version: Option<u32>,
}

/// Checks that an image's header describes the software of its record:
/// same product, same version and version string, and an applicable range
/// no wider than the record's.
pub fn check_header(record: &ModelVersion, h: &HeaderFacts) -> Result<(), ImageRefusal> {
    if (h.vendor_id, h.product_id) != (record.vendor_id, record.product_id) {
        return Err(ImageRefusal::Header("another product"));
    }
    if h.software_version != record.software_version {
        return Err(ImageRefusal::Header("another SoftwareVersion"));
    }
    if h.software_version_string != record.software_version_string {
        return Err(ImageRefusal::Header("another SoftwareVersionString"));
    }
    if h.min_applicable_version
        .is_some_and(|m| m < record.min_applicable_software_version)
        || h.max_applicable_version
            .is_some_and(|m| m > record.max_applicable_software_version)
    {
        return Err(ImageRefusal::Header("a wider applicable range"));
    }
    Ok(())
}

/// Downloads the record's image, refusing more than OtaFileSize octets,
/// and checks it with [`check_image`].
pub fn fetch_image(record: &ModelVersion, fetch: &mut impl Fetch) -> Result<Vec<u8>, ImageRefusal> {
    let url = record.ota_url.as_deref().ok_or(ImageRefusal::NoImage)?;
    let image = fetch
        .fetch(url, record.ota_file_size)
        .map_err(ImageRefusal::Unavailable)?;
    check_image(record, &image)?;
    Ok(image)
}

/// The version to show a user: always SoftwareVersionString, never the
/// number (11.23.8.3).
pub fn display_version(record: &ModelVersion) -> &str {
    &record.software_version_string
}

/// Why a compliance record and a Certification Declaration disagree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CdMismatch {
    /// certificate_id is not CDCertificateID.
    CertificateId,
    /// version_number is not CDVersionNumber.
    VersionNumber,
    /// The declaration's vendor_id or product_id_array do not cover the
    /// record.
    Product,
    /// certification_type does not correspond to the status, or the
    /// status is revoked.
    Status,
}

/// Cross-checks a compliance record with the Certification Declaration a
/// device presented (11.23.8.5, 11.23.10.1, 11.23.10.5).
pub fn compliance_matches_cd(c: &Compliance, cd: &CertificationElements) -> Result<(), CdMismatch> {
    if cd.certificate_id != c.cd_certificate_id {
        return Err(CdMismatch::CertificateId);
    }
    if cd.version_number != c.cd_version_number {
        return Err(CdMismatch::VersionNumber);
    }
    if cd.vendor_id != c.vendor_id || !cd.product_ids.contains(&c.product_id) {
        return Err(CdMismatch::Product);
    }
    match c.status().and_then(|s| s.cd_certification_type()) {
        Some(t) if t == cd.certification_type => Ok(()),
        _ => Err(CdMismatch::Status),
    }
}

/// Whether a software version record and its compliance record agree on
/// the CD Version Number of the certification that applies (11.23.8.5).
pub fn version_matches_compliance(v: &ModelVersion, c: &Compliance) -> bool {
    v.vendor_id == c.vendor_id
        && v.product_id == c.product_id
        && v.software_version == c.software_version
        && v.software_version_string == c.software_version_string
        && v.cd_version_number == c.cd_version_number
}

/// A product of a Certification Declaration whose DeviceModel record
/// names another primary device type than the declaration does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceTypeMismatch {
    /// The Product ID.
    pub product_id: u16,
    /// The declaration's device_type_id.
    pub declared: u32,
    /// The ledger's DeviceTypeID for the product.
    pub ledger: u32,
}

/// Compares a Certification Declaration's device_type_id with the
/// DeviceModel records of each Vendor ID and Product ID it covers (6.3.1).
/// The two are expected to agree; a difference is something to note, not
/// a reason to refuse the device. Products without a usable record are
/// passed over.
pub fn cd_device_type_mismatches<L: Ledger>(
    cd: &CertificationElements,
    ledger: &mut L,
) -> Result<Vec<DeviceTypeMismatch>, L::Error> {
    let mut out = Vec::new();
    for &pid in &cd.product_ids {
        let Some(m) = ledger.model(cd.vendor_id, pid)? else {
            continue;
        };
        if m.validate(cd.vendor_id, pid).is_ok() && m.device_type_id != cd.device_type_id {
            out.push(DeviceTypeMismatch {
                product_id: pid,
                declared: cd.device_type_id,
                ledger: m.device_type_id,
            });
        }
    }
    Ok(out)
}
