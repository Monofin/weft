//! The ledger's record schemas (11.23.3 to 11.23.11), as plain structures
//! the application fills from whatever form it reads the ledger in, and
//! the per-record rules.
//!
//! Every schema carries a SchemaVersion (11.23.2.1). A record written
//! before a schema had that field counts as version 0, so the application
//! fills 0 when the field is missing. A record of a later version than
//! this implementation knows is still used: the fields here are the ones
//! defined up to the version Weft knows, and anything newer is ignored.
//!
//! Certificate records are checked against their certificates in
//! [`super::pki`]; the checks here are the ones a record allows on its
//! own. Fields the spec marks deprecated are not modelled.

use super::digest::DigestType;
use super::hints::{
    self, CustomFlow, check_steps, check_uat, discovery, esf_options, pairing_hint,
};
use super::text::{Schemes, base64_decode, parse_hex_upper, url_field};
use super::{Invalid, invalid};

/// The newest SchemaVersion of each schema this implementation knows
/// (11.23.3.7, 11.23.4.4, 11.23.5.15, 11.23.6.14, 11.23.7.21, 11.23.8.13,
/// 11.23.9.1, 11.23.10.15, 11.23.11.13).
pub mod schema_version {
    /// Vendor Schema.
    pub const VENDOR: u32 = 0;
    /// Grant Schema.
    pub const GRANT: u32 = 0;
    /// PAA and PAI certificate schema.
    pub const DA_CERT: u32 = 0;
    /// Operational Trust Anchors Schema: 1 added CertificationType.
    pub const NOC_CERT: u32 = 1;
    /// DeviceModel Schema.
    pub const DEVICE_MODEL: u32 = 0;
    /// DeviceSoftwareVersionModel Schema.
    pub const MODEL_VERSION: u32 = 0;
    /// ComplianceHistoryItem Schema.
    pub const COMPLIANCE_HISTORY_ITEM: u32 = 0;
    /// DeviceSoftwareCompliance Schema: 1 added SpecificationVersion.
    pub const COMPLIANCE: u32 = 1;
    /// Revocation Distribution Points Schema.
    pub const REVOCATION_POINT: u32 = 0;
}

fn max_len(field: &'static str, s: &str, max: usize) -> Result<(), Invalid> {
    if s.len() > max {
        Err(invalid(field, "too long"))
    } else {
        Ok(())
    }
}

fn opt_max_len(field: &'static str, s: &Option<String>, max: usize) -> Result<(), Invalid> {
    s.as_deref().map_or(Ok(()), |s| max_len(field, s, max))
}

fn non_empty(field: &'static str, s: &str, max: usize) -> Result<(), Invalid> {
    if s.is_empty() {
        return Err(invalid(field, "empty"));
    }
    max_len(field, s, max)
}

/// The Vendor Schema (11.23.3).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct VendorInfo {
    /// VendorID.
    pub vendor_id: u16,
    /// VendorName: the name to display for the manufacturer.
    pub vendor_name: String,
    /// CompanyLegalName.
    pub company_legal_name: String,
    /// CompanyPreferredName.
    pub company_preferred_name: Option<String>,
    /// Creator.
    pub creator: String,
    /// VendorLandingPageUrl.
    pub vendor_landing_page_url: Option<String>,
    /// SchemaVersion.
    pub schema_version: u32,
}

impl VendorInfo {
    /// Checks the record as the answer to a query for `vendor_id`.
    pub fn validate(&self, vendor_id: u16) -> Result<(), Invalid> {
        if self.vendor_id != vendor_id {
            return Err(invalid("VendorID", "not the Vendor ID asked for"));
        }
        non_empty("VendorName", &self.vendor_name, 128)?;
        non_empty("CompanyLegalName", &self.company_legal_name, 256)?;
        opt_max_len("CompanyPreferredName", &self.company_preferred_name, 256)?;
        max_len("Creator", &self.creator, 90)?;
        url_field(
            "VendorLandingPageUrl",
            &self.vendor_landing_page_url,
            Schemes::HttpsOnly,
        )
    }

    /// The company name to show: the preferred name when the vendor gave
    /// one, otherwise the legal name.
    pub fn company_display_name(&self) -> &str {
        self.company_preferred_name
            .as_deref()
            .unwrap_or(&self.company_legal_name)
    }
}

/// The Grant Schema (11.23.4): one approval or rejection of a PAA.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Grant {
    /// Address: the ledger key of the granting entity.
    pub address: String,
    /// Time, epoch-s.
    pub time: u32,
    /// Info.
    pub info: Option<String>,
    /// SchemaVersion.
    pub schema_version: u32,
}

impl Grant {
    /// Checks the record.
    pub fn validate(&self) -> Result<(), Invalid> {
        non_empty("Address", &self.address, 90)?;
        opt_max_len("Info", &self.info, 4096)
    }
}

/// The Product Attestation Authority and Intermediate Certificate Schema
/// (11.23.5). Name and key identifier fields hold text forms of the
/// certificate's own values: names as base64 of their DER, key
/// identifiers as hexadecimal octets (with or without colons).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct DaCertRecord {
    /// PEMCert.
    pub pem_cert: String,
    /// SerialNumber: the serial number's octets.
    pub serial_number: Vec<u8>,
    /// Issuer: set only for a PAI.
    pub issuer: Option<String>,
    /// AuthorityKeyID: set only for a PAI.
    pub authority_key_id: Option<String>,
    /// RootSubject.
    pub root_subject: Option<String>,
    /// RootSubjectKeyID.
    pub root_subject_key_id: Option<String>,
    /// IsRoot: whether this is a PAA.
    pub is_root: bool,
    /// Owner.
    pub owner: String,
    /// Subject.
    pub subject: String,
    /// SubjectAsText.
    pub subject_as_text: String,
    /// SubjectKeyID.
    pub subject_key_id: String,
    /// Approvals: set only for a PAA.
    pub approvals: Vec<Grant>,
    /// Rejects: set only for a PAA.
    pub rejects: Vec<Grant>,
    /// VID.
    pub vid: u16,
    /// SchemaVersion.
    pub schema_version: u32,
}

/// The CertificationTypeEnum of the Operational Trust Anchors Schema
/// (11.23.6.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum CertificationType {
    /// 0: Device Attestation PKI (PAA/PAI).
    #[default]
    DeviceAttestationPki,
    /// 1: Operational PKI (RCAC/ICAC).
    OperationalPki,
    /// 2: Vendor ID Verification Signer Certificates (VVSC).
    VidSignerPki,
}

impl CertificationType {
    /// The enumeration value for `v`; other values are not defined.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::DeviceAttestationPki),
            1 => Some(Self::OperationalPki),
            2 => Some(Self::VidSignerPki),
            _ => None,
        }
    }
}

/// The Operational Trust Anchors Schema (11.23.6). Text forms as in
/// [`DaCertRecord`].
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct NocCertRecord {
    /// PEMCert.
    pub pem_cert: String,
    /// SerialNumber.
    pub serial_number: Vec<u8>,
    /// Issuer: set only for an ICAC.
    pub issuer: Option<String>,
    /// AuthorityKeyID: set only for an ICAC.
    pub authority_key_id: Option<String>,
    /// RootSubject.
    pub root_subject: Option<String>,
    /// RootSubjectKeyID.
    pub root_subject_key_id: Option<String>,
    /// IsRoot: whether this is an RCAC.
    pub is_root: bool,
    /// CertificationType, as its enumeration value.
    pub certification_type: u8,
    /// Owner.
    pub owner: String,
    /// Subject.
    pub subject: String,
    /// SubjectAsText.
    pub subject_as_text: String,
    /// SubjectKeyID.
    pub subject_key_id: String,
    /// VID.
    pub vid: u16,
    /// SchemaVersion.
    pub schema_version: u32,
}

/// The DeviceModel Schema (11.23.7).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct DeviceModel {
    /// VendorID.
    pub vendor_id: u16,
    /// ProductID.
    pub product_id: u16,
    /// DeviceTypeID: the primary device type.
    pub device_type_id: u32,
    /// ProductName.
    pub product_name: String,
    /// ProductLabel.
    pub product_label: String,
    /// PartNumber.
    pub part_number: String,
    /// DiscoveryCapabilitiesBitmask.
    pub discovery_capabilities_bitmask: Option<u8>,
    /// CommissioningCustomFlow.
    pub commissioning_custom_flow: u8,
    /// CommissioningCustomFlowUrl.
    pub commissioning_custom_flow_url: Option<String>,
    /// CommissioningModeInitialStepsHint.
    pub commissioning_mode_initial_steps_hint: u32,
    /// CommissioningModeInitialStepsInstruction.
    pub commissioning_mode_initial_steps_instruction: Option<String>,
    /// CommissioningModeSecondaryStepsHint.
    pub commissioning_mode_secondary_steps_hint: u32,
    /// CommissioningModeSecondaryStepsInstruction.
    pub commissioning_mode_secondary_steps_instruction: Option<String>,
    /// CommissioningFallbackUrl.
    pub commissioning_fallback_url: Option<String>,
    /// Creator.
    pub creator: String,
    /// UserManualUrl.
    pub user_manual_url: Option<String>,
    /// SupportUrl.
    pub support_url: Option<String>,
    /// ProductURL.
    pub product_url: Option<String>,
    /// LsfUrl.
    pub lsf_url: Option<String>,
    /// LsfRevision.
    pub lsf_revision: Option<u16>,
    /// SchemaVersion.
    pub schema_version: u32,
    /// EnhancedSetupFlowOptions.
    pub enhanced_setup_flow_options: Option<u16>,
    /// EnhancedSetupFlowTCUrl.
    pub enhanced_setup_flow_tc_url: Option<String>,
    /// EnhancedSetupFlowTCRevision.
    pub enhanced_setup_flow_tc_revision: Option<u16>,
    /// EnhancedSetupFlowTCDigest: base64 SHA-256 of the file.
    pub enhanced_setup_flow_tc_digest: Option<String>,
    /// EnhancedSetupFlowTCFileSize.
    pub enhanced_setup_flow_tc_file_size: Option<u32>,
    /// EnhancedSetupFlowMaintenanceUrl (MaintenanceUrl in the ledger).
    pub enhanced_setup_flow_maintenance_url: Option<String>,
    /// IcdUserActiveModeTriggerHint.
    pub icd_user_active_mode_trigger_hint: Option<u32>,
    /// IcdUserActiveModeTriggerInstruction.
    pub icd_user_active_mode_trigger_instruction: Option<String>,
    /// FactoryResetStepsHint.
    pub factory_reset_steps_hint: Option<u32>,
    /// FactoryResetStepsInstruction.
    pub factory_reset_steps_instruction: Option<String>,
}

impl DeviceModel {
    /// Checks the record as the answer to a query for `vendor_id` and
    /// `product_id`.
    pub fn validate(&self, vendor_id: u16, product_id: u16) -> Result<(), Invalid> {
        if self.vendor_id != vendor_id {
            return Err(invalid("VendorID", "not the Vendor ID asked for"));
        }
        if self.product_id != product_id {
            return Err(invalid("ProductID", "not the Product ID asked for"));
        }
        non_empty("ProductName", &self.product_name, 128)?;
        max_len("ProductLabel", &self.product_label, 256)?;
        max_len("PartNumber", &self.part_number, 32)?;
        max_len("Creator", &self.creator, 90)?;
        if let Some(d) = self.discovery_capabilities_bitmask {
            if d > discovery::MAX || d & discovery::RESERVED != 0 {
                return Err(invalid("DiscoveryCapabilitiesBitmask", "out of range"));
            }
        } else if self.commissioning_fallback_url.is_some() {
            return Err(invalid(
                "DiscoveryCapabilitiesBitmask",
                "required with CommissioningFallbackUrl",
            ));
        }
        let flow = CustomFlow::from_u8(self.commissioning_custom_flow)
            .ok_or(invalid("CommissioningCustomFlow", "out of range"))?;
        if flow == CustomFlow::Custom && self.commissioning_custom_flow_url.is_none() {
            return Err(invalid(
                "CommissioningCustomFlowUrl",
                "required with the custom flow",
            ));
        }
        for (f, u) in [
            (
                "CommissioningCustomFlowUrl",
                &self.commissioning_custom_flow_url,
            ),
            ("CommissioningFallbackUrl", &self.commissioning_fallback_url),
            ("UserManualUrl", &self.user_manual_url),
            ("SupportUrl", &self.support_url),
            ("ProductURL", &self.product_url),
            ("LsfUrl", &self.lsf_url),
            ("EnhancedSetupFlowTCUrl", &self.enhanced_setup_flow_tc_url),
            (
                "EnhancedSetupFlowMaintenanceUrl",
                &self.enhanced_setup_flow_maintenance_url,
            ),
        ] {
            url_field(f, u, Schemes::HttpsOnly)?;
        }
        self.check_initial_hint(flow)?;
        check_steps(
            "CommissioningModeInitialStepsHint",
            self.commissioning_mode_initial_steps_hint,
            "CommissioningModeInitialStepsInstruction",
            self.commissioning_mode_initial_steps_instruction.as_deref(),
        )?;
        if self.commissioning_mode_secondary_steps_hint & pairing_hint::ADMINISTRATOR == 0 {
            return Err(invalid(
                "CommissioningModeSecondaryStepsHint",
                "the Administrator bit is not set",
            ));
        }
        check_steps(
            "CommissioningModeSecondaryStepsHint",
            self.commissioning_mode_secondary_steps_hint,
            "CommissioningModeSecondaryStepsInstruction",
            self.commissioning_mode_secondary_steps_instruction
                .as_deref(),
        )?;
        match self.factory_reset_steps_hint {
            Some(h) => check_steps(
                "FactoryResetStepsHint",
                h,
                "FactoryResetStepsInstruction",
                self.factory_reset_steps_instruction.as_deref(),
            )?,
            None if self.factory_reset_steps_instruction.is_some() => {
                return Err(invalid(
                    "FactoryResetStepsInstruction",
                    "present without a hint",
                ));
            }
            None => {}
        }
        check_uat(
            self.icd_user_active_mode_trigger_hint,
            self.icd_user_active_mode_trigger_instruction.as_deref(),
        )?;
        if self.lsf_url.is_some() != self.lsf_revision.is_some() {
            return Err(invalid("LsfRevision", "present exactly when LsfUrl is"));
        }
        self.check_esf()
    }

    /// For a device in its factory reset state, the Power Cycle bit marks
    /// the Standard flow and the manufacturer URL bit the custom flow
    /// (Table 5, bits 0 and 1).
    fn check_initial_hint(&self, flow: CustomFlow) -> Result<(), Invalid> {
        let h = self.commissioning_mode_initial_steps_hint;
        let power_cycle = h & pairing_hint::POWER_CYCLE != 0;
        if power_cycle != (flow == CustomFlow::Standard) {
            return Err(invalid(
                "CommissioningModeInitialStepsHint",
                "the Power Cycle bit does not match the flow",
            ));
        }
        if flow == CustomFlow::Custom && h & pairing_hint::MANUFACTURER_URL == 0 {
            return Err(invalid(
                "CommissioningModeInitialStepsHint",
                "the custom flow needs the manufacturer URL bit",
            ));
        }
        Ok(())
    }

    /// The Enhanced Setup Flow fields (11.23.7.22 to 11.23.7.27).
    fn check_esf(&self) -> Result<(), Invalid> {
        let tc = self
            .enhanced_setup_flow_options
            .is_some_and(|o| o & esf_options::TC_ON_INITIAL != 0);
        if self.enhanced_setup_flow_tc_url.is_some() != tc {
            return Err(invalid(
                "EnhancedSetupFlowTCUrl",
                "present exactly when terms and conditions are required",
            ));
        }
        if self.enhanced_setup_flow_tc_revision.is_some() != tc {
            return Err(invalid(
                "EnhancedSetupFlowTCRevision",
                "present exactly when terms and conditions are required",
            ));
        }
        if self.enhanced_setup_flow_tc_digest.is_some() != tc {
            return Err(invalid(
                "EnhancedSetupFlowTCDigest",
                "present exactly when terms and conditions are required",
            ));
        }
        if self.enhanced_setup_flow_tc_file_size.is_some()
            != self.enhanced_setup_flow_tc_url.is_some()
        {
            return Err(invalid(
                "EnhancedSetupFlowTCFileSize",
                "present exactly when EnhancedSetupFlowTCUrl is",
            ));
        }
        if tc && self.enhanced_setup_flow_maintenance_url.is_none() {
            return Err(invalid(
                "EnhancedSetupFlowMaintenanceUrl",
                "required when terms and conditions are",
            ));
        }
        if let Some(d) = &self.enhanced_setup_flow_tc_digest
            && (d.len() > 128 || !DigestType::Sha256.well_formed(d))
        {
            return Err(invalid(
                "EnhancedSetupFlowTCDigest",
                "not a base64 SHA-256 digest",
            ));
        }
        Ok(())
    }

    /// The commissioning flow.
    pub fn custom_flow(&self) -> Option<CustomFlow> {
        CustomFlow::from_u8(self.commissioning_custom_flow)
    }

    /// The steps to put the device into commissioning mode, for a device
    /// not yet commissioned (`commissioned` false) or already commissioned
    /// (11.23.7.10 to 11.23.7.13).
    pub fn commissioning_steps(&self, commissioned: bool) -> Vec<hints::Step> {
        if commissioned {
            hints::steps(
                self.commissioning_mode_secondary_steps_hint,
                self.commissioning_mode_secondary_steps_instruction
                    .as_deref(),
            )
        } else {
            hints::steps(
                self.commissioning_mode_initial_steps_hint,
                self.commissioning_mode_initial_steps_instruction.as_deref(),
            )
        }
    }

    /// The steps to factory reset the device (11.23.7.30, 11.23.7.31).
    pub fn factory_reset_steps(&self) -> Vec<hints::Step> {
        self.factory_reset_steps_hint.map_or_else(Vec::new, |h| {
            hints::steps(h, self.factory_reset_steps_instruction.as_deref())
        })
    }
}

/// The DeviceSoftwareVersionModel Schema (11.23.8). The deprecated
/// SpecificationVersion field is not modelled.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ModelVersion {
    /// VendorID.
    pub vendor_id: u16,
    /// ProductID.
    pub product_id: u16,
    /// SoftwareVersion.
    pub software_version: u32,
    /// SoftwareVersionString.
    pub software_version_string: String,
    /// CDVersionNumber.
    pub cd_version_number: u16,
    /// Creator.
    pub creator: String,
    /// FirmwareInformation.
    pub firmware_information: Option<String>,
    /// SoftwareVersionValid: false once the manufacturer withdraws it.
    pub software_version_valid: bool,
    /// OtaUrl.
    pub ota_url: Option<String>,
    /// OtaFileSize.
    pub ota_file_size: Option<u64>,
    /// OtaChecksum: base64 digest of the whole image file.
    pub ota_checksum: Option<String>,
    /// OtaChecksumType: an IANA Named Information hash ID.
    pub ota_checksum_type: Option<u32>,
    /// MinApplicableSoftwareVersion.
    pub min_applicable_software_version: u32,
    /// MaxApplicableSoftwareVersion.
    pub max_applicable_software_version: u32,
    /// ReleaseNotesUrl.
    pub release_notes_url: Option<String>,
    /// SchemaVersion.
    pub schema_version: u32,
}

impl ModelVersion {
    /// Checks the record as the answer to a query for the given Vendor ID,
    /// Product ID and SoftwareVersion.
    pub fn validate(
        &self,
        vendor_id: u16,
        product_id: u16,
        software_version: u32,
    ) -> Result<(), Invalid> {
        if self.vendor_id != vendor_id {
            return Err(invalid("VendorID", "not the Vendor ID asked for"));
        }
        if self.product_id != product_id {
            return Err(invalid("ProductID", "not the Product ID asked for"));
        }
        if self.software_version != software_version {
            return Err(invalid(
                "SoftwareVersion",
                "not the software version asked for",
            ));
        }
        non_empty("SoftwareVersionString", &self.software_version_string, 64)?;
        max_len("Creator", &self.creator, 90)?;
        opt_max_len("FirmwareInformation", &self.firmware_information, 512)?;
        url_field("OtaUrl", &self.ota_url, Schemes::HttpsOnly)?;
        url_field(
            "ReleaseNotesUrl",
            &self.release_notes_url,
            Schemes::HttpsOnly,
        )?;
        if self.ota_url.is_some() {
            if self.ota_file_size.is_none() {
                return Err(invalid("OtaFileSize", "required with OtaUrl"));
            }
            if self.ota_checksum.is_none() {
                return Err(invalid("OtaChecksum", "required with OtaUrl"));
            }
            if self.ota_checksum_type.is_none() {
                return Err(invalid("OtaChecksumType", "required with OtaUrl"));
            }
        }
        if let Some(t) = self.ota_checksum_type {
            let t = DigestType::from_id(t)
                .map_err(|_| invalid("OtaChecksumType", "not an allowed digest"))?;
            if let Some(c) = &self.ota_checksum
                && (c.len() > 88 || !t.well_formed(c))
            {
                return Err(invalid("OtaChecksum", "not a base64 digest of its type"));
            }
        }
        if self.min_applicable_software_version > self.max_applicable_software_version {
            return Err(invalid(
                "MinApplicableSoftwareVersion",
                "above MaxApplicableSoftwareVersion",
            ));
        }
        Ok(())
    }

    /// The digest algorithm of the OTA checksum, when the record is valid
    /// and has an image.
    pub fn checksum_type(&self) -> Option<DigestType> {
        self.ota_checksum_type
            .and_then(|t| DigestType::from_id(t).ok())
    }
}

/// The SoftwareVersionCertificationStatusEnum (11.23.10.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum SoftwareVersionCertificationStatus {
    /// 0: development and test.
    #[default]
    DevTest,
    /// 1: provisional, while certification runs.
    Provisional,
    /// 2: certified.
    Certified,
    /// 3: certification revoked.
    Revoked,
}

impl SoftwareVersionCertificationStatus {
    /// The status for an enumeration value.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::DevTest),
            1 => Some(Self::Provisional),
            2 => Some(Self::Certified),
            3 => Some(Self::Revoked),
            _ => None,
        }
    }

    /// The certification_type of a Certification Declaration this status
    /// corresponds to; a revoked status has none.
    pub fn cd_certification_type(self) -> Option<u8> {
        match self {
            Self::DevTest => Some(0),
            Self::Provisional => Some(1),
            Self::Certified => Some(2),
            Self::Revoked => None,
        }
    }
}

/// Whether `s` is an RFC 3339 date-time: `YYYY-MM-DDTHH:MM:SS`, optional
/// fraction, then `Z` or a numeric offset. Field ranges are checked;
/// leap seconds (second 60) are allowed as RFC 3339 does.
pub fn rfc3339_date_time(s: &str) -> bool {
    let b = s.as_bytes();
    let num = |r: std::ops::Range<usize>| -> Option<u32> {
        let d = b.get(r)?;
        if !d.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(d).ok()?.parse().ok()
    };
    let at = |i: usize, c: &[u8]| b.get(i).is_some_and(|x| c.contains(x));
    let (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(sec)) = (
        num(0..4),
        num(5..7),
        num(8..10),
        num(11..13),
        num(14..16),
        num(17..19),
    ) else {
        return false;
    };
    if !(at(4, b"-") && at(7, b"-") && at(10, b"Tt") && at(13, b":") && at(16, b":")) {
        return false;
    }
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let mdays = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&mo)
        || d == 0
        || d > mdays[mo as usize - 1]
        || h > 23
        || mi > 59
        || sec > 60
    {
        return false;
    }
    let mut i = 19;
    if at(i, b".") {
        i += 1;
        let start = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    match b.get(i) {
        Some(b'Z' | b'z') => i + 1 == b.len(),
        Some(b'+' | b'-') => {
            i + 6 == b.len()
                && at(i + 3, b":")
                && num(i + 1..i + 3).is_some_and(|h| h <= 23)
                && num(i + 4..i + 6).is_some_and(|m| m <= 59)
        }
        _ => false,
    }
}

/// The ComplianceHistoryItem Schema (11.23.9).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ComplianceHistoryItem {
    /// SoftwareVersionCertificationStatus, as its enumeration value.
    pub software_version_certification_status: u8,
    /// Date, RFC 3339.
    pub date: String,
    /// Reason.
    pub reason: Option<String>,
    /// CDVersionNumber.
    pub cd_version_number: u16,
    /// SchemaVersion.
    pub schema_version: u32,
}

impl ComplianceHistoryItem {
    /// Checks the record.
    pub fn validate(&self) -> Result<(), Invalid> {
        SoftwareVersionCertificationStatus::from_u8(self.software_version_certification_status)
            .ok_or(invalid(
                "SoftwareVersionCertificationStatus",
                "out of range",
            ))?;
        if !rfc3339_date_time(&self.date) {
            return Err(invalid("Date", "not an RFC 3339 date-time"));
        }
        opt_max_len("Reason", &self.reason, 20480)
    }
}

/// The certification programs a compliance record may name (11.23.10.2).
pub const CERTIFICATION_PROGRAMS: [&str; 3] = ["zigbee", "matter", "aliro"];
/// The certification routes 11.23.10.9 names. The list may grow, so other
/// values are kept rather than refused.
pub const CERTIFICATION_ROUTES: [&str; 7] = [
    "fullTested",
    "similarity",
    "rapid-recert",
    "fastTrack",
    "ctp",
    "family",
    "portfolio",
];
/// The transports 11.23.10.11 names.
pub const TRANSPORTS: [&str; 5] = ["thread", "wi-fi", "ethernet", "bluetooth", "nfc"];
/// The program types 11.23.10.16 names.
pub const PROGRAM_TYPES: [&str; 3] = ["endProduct", "softwareComponent", "compliantPlatform"];
/// The ParentChild values 11.23.10.14 names.
pub const PARENT_CHILD: [&str; 2] = ["parent", "child"];

/// The DeviceSoftwareCompliance Schema (11.23.10). The deprecated fields
/// (CompliantPlatformUsed, CompliantPlatformVersion,
/// CertificationIdOfSoftwareComponent, OSVersion) are not modelled.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Compliance {
    /// VendorID.
    pub vendor_id: u16,
    /// ProductID.
    pub product_id: u16,
    /// SoftwareVersion.
    pub software_version: u32,
    /// SoftwareVersionString.
    pub software_version_string: String,
    /// CDVersionNumber.
    pub cd_version_number: u16,
    /// CDCertificateID.
    pub cd_certificate_id: String,
    /// CertificationType: the certification program.
    pub certification_type: String,
    /// SpecificationVersion.
    pub specification_version: u32,
    /// SoftwareVersionCertificationStatus, as its enumeration value.
    pub software_version_certification_status: u8,
    /// Date, RFC 3339.
    pub date: String,
    /// Owner.
    pub owner: String,
    /// History.
    pub history: Vec<ComplianceHistoryItem>,
    /// CertificationRoute.
    pub certification_route: Option<String>,
    /// Reason.
    pub reason: Option<String>,
    /// Transport: a comma-separated list.
    pub transport: Option<String>,
    /// FamilyID.
    pub family_id: Option<String>,
    /// SupportedClusters: hexadecimal cluster IDs, comma-separated.
    pub supported_clusters: Option<String>,
    /// ProgramType.
    pub program_type: Option<String>,
    /// ProgramTypeVersion.
    pub program_type_version: Option<String>,
    /// ParentChild.
    pub parent_child: Option<String>,
    /// SchemaVersion.
    pub schema_version: u32,
}

impl Compliance {
    /// Checks the record as the answer to a query for the given Vendor ID,
    /// Product ID and SoftwareVersion.
    pub fn validate(
        &self,
        vendor_id: u16,
        product_id: u16,
        software_version: u32,
    ) -> Result<(), Invalid> {
        if self.vendor_id != vendor_id {
            return Err(invalid("VendorID", "not the Vendor ID asked for"));
        }
        if self.product_id != product_id {
            return Err(invalid("ProductID", "not the Product ID asked for"));
        }
        if self.software_version != software_version {
            return Err(invalid(
                "SoftwareVersion",
                "not the software version asked for",
            ));
        }
        non_empty("SoftwareVersionString", &self.software_version_string, 64)?;
        if self.cd_certificate_id.len() != weft_cert::cd::CERTIFICATE_ID_LEN {
            return Err(invalid("CDCertificateID", "not 19 characters"));
        }
        if !CERTIFICATION_PROGRAMS.contains(&self.certification_type.as_str()) {
            return Err(invalid("CertificationType", "not a certification program"));
        }
        self.status().ok_or(invalid(
            "SoftwareVersionCertificationStatus",
            "out of range",
        ))?;
        if !rfc3339_date_time(&self.date) {
            return Err(invalid("Date", "not an RFC 3339 date-time"));
        }
        max_len("Owner", &self.owner, 90)?;
        for h in &self.history {
            h.validate()?;
        }
        opt_max_len("CertificationRoute", &self.certification_route, 64)?;
        opt_max_len("Reason", &self.reason, 20480)?;
        if let Some(t) = &self.transport {
            max_len("Transport", t, 64)?;
            if !t.split(',').all(|x| TRANSPORTS.contains(&x)) {
                return Err(invalid("Transport", "not a comma-separated transport list"));
            }
        }
        opt_max_len("FamilyID", &self.family_id, 64)?;
        if let Some(c) = &self.supported_clusters {
            max_len("SupportedClusters", c, 256)?;
            if self.supported_cluster_ids().is_none() {
                return Err(invalid(
                    "SupportedClusters",
                    "not comma-separated hexadecimal cluster IDs",
                ));
            }
        }
        if let Some(p) = &self.program_type
            && !PROGRAM_TYPES.contains(&p.as_str())
        {
            return Err(invalid("ProgramType", "not a program type"));
        }
        if let Some(v) = &self.program_type_version {
            max_len("ProgramTypeVersion", v, 64)?;
            if self.program_type.is_none() {
                return Err(invalid("ProgramTypeVersion", "present without ProgramType"));
            }
        }
        if let Some(p) = &self.parent_child
            && !PARENT_CHILD.contains(&p.as_str())
        {
            return Err(invalid("ParentChild", "neither parent nor child"));
        }
        Ok(())
    }

    /// The certification status.
    pub fn status(&self) -> Option<SoftwareVersionCertificationStatus> {
        SoftwareVersionCertificationStatus::from_u8(self.software_version_certification_status)
    }

    /// The cluster IDs of SupportedClusters, `0x`-prefixed hexadecimal.
    pub fn supported_cluster_ids(&self) -> Option<Vec<u32>> {
        let s = self.supported_clusters.as_deref()?;
        s.split(',')
            .map(|c| {
                let h = c.strip_prefix("0x").or_else(|| c.strip_prefix("0X"))?;
                if h.is_empty() || h.len() > 8 {
                    return None;
                }
                u32::from_str_radix(h, 16).ok()
            })
            .collect()
    }
}

/// The Device Attestation PKI Revocation Distribution Points Schema
/// (11.23.11).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct RevocationPoint {
    /// VendorID.
    pub vendor_id: u16,
    /// ProductID.
    pub product_id: Option<u16>,
    /// IsPAA.
    pub is_paa: bool,
    /// Label.
    pub label: String,
    /// CRLSignerDelegator, PEM.
    pub crl_signer_delegator: Option<String>,
    /// CRLSignerCertificate, PEM.
    pub crl_signer_certificate: String,
    /// IssuerSubjectKeyID: uppercase hexadecimal.
    pub issuer_subject_key_id: String,
    /// DataUrl.
    pub data_url: String,
    /// DataFileSize.
    pub data_file_size: Option<u64>,
    /// DataDigest: base64.
    pub data_digest: Option<String>,
    /// DataDigestType: an IANA Named Information hash ID.
    pub data_digest_type: Option<u32>,
    /// RevocationType.
    pub revocation_type: u32,
    /// SchemaVersion.
    pub schema_version: u32,
}

/// RevocationType 1: an RFC 5280 CRL.
pub const REVOCATION_TYPE_CRL: u32 = 1;

impl RevocationPoint {
    /// Checks the record on its own. The certificates are checked when
    /// the revocation set is built ([`super::revocation`]).
    pub fn validate(&self) -> Result<(), Invalid> {
        non_empty("Label", &self.label, 64)?;
        if self.is_paa && self.product_id.is_some() {
            return Err(invalid("ProductID", "only for a PAI"));
        }
        max_len("CRLSignerCertificate", &self.crl_signer_certificate, 2048)?;
        opt_max_len("CRLSignerDelegator", &self.crl_signer_delegator, 2048)?;
        if self.issuer_subject_key_id.len() > 64
            || parse_hex_upper(&self.issuer_subject_key_id).is_none()
        {
            return Err(invalid(
                "IssuerSubjectKeyID",
                "not uppercase hexadecimal octets",
            ));
        }
        super::text::check_url(
            &self.data_url,
            Schemes::HttpOrHttps,
            super::text::MAX_URL_LEN,
        )
        .map_err(|why| invalid("DataUrl", why))?;
        match self.revocation_type {
            0 => return Err(invalid("RevocationType", "undefined")),
            REVOCATION_TYPE_CRL if self.data_file_size.is_some() => {
                return Err(invalid("DataFileSize", "not used for a CRL"));
            }
            _ => {}
        }
        if self.data_digest.is_some() != self.data_file_size.is_some() {
            return Err(invalid(
                "DataDigest",
                "present exactly when DataFileSize is",
            ));
        }
        if self.data_digest_type.is_some() != self.data_digest.is_some() {
            return Err(invalid(
                "DataDigestType",
                "present exactly when DataDigest is",
            ));
        }
        if let (Some(t), Some(d)) = (self.data_digest_type, &self.data_digest) {
            let t = DigestType::from_id(t)
                .map_err(|_| invalid("DataDigestType", "not an allowed digest"))?;
            if d.len() > 128 || !t.well_formed(d) {
                return Err(invalid("DataDigest", "not a base64 digest of its type"));
            }
        }
        Ok(())
    }

    /// The issuer's subject key identifier octets.
    pub fn issuer_key_id(&self) -> Option<Vec<u8>> {
        parse_hex_upper(&self.issuer_subject_key_id)
    }

    /// For a revocation type with no signatures of its own, whether the
    /// downloaded file is the one the record describes: its size and
    /// digest (11.23.11.9 to 11.23.11.11). Records without a digest pass.
    pub fn file_matches(&self, data: &[u8]) -> bool {
        if self.data_file_size.is_some_and(|n| n != data.len() as u64) {
            return false;
        }
        match (self.data_digest_type, &self.data_digest) {
            (Some(t), Some(d)) => DigestType::from_id(t).is_ok_and(|t| t.matches(d, data)),
            _ => true,
        }
    }
}

/// Base64 of a DER value, the text form the certificate schemas use for
/// names.
pub(crate) fn name_text_matches(text: &str, der: &[u8]) -> bool {
    base64_decode(text).is_some_and(|d| d == der)
}
