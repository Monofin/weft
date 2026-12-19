//! Using DeviceModel and software records with a live device: comparing
//! them with what the device reports, what it advertises while
//! commissionable, and keeping a Localized String File current (11.23.7,
//! 11.23.8, 11.23.10).

use super::hints::{CustomFlow, pairing_hint};
use super::schema::{Compliance, DeviceModel, ModelVersion};
use super::text::base64_decode;

/// What a device's Basic Information cluster reports, for comparison with
/// its ledger records. Optional attributes the device lacks are `None`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct BasicInformation {
    /// VendorID.
    pub vendor_id: u16,
    /// ProductID.
    pub product_id: u16,
    /// ProductName.
    pub product_name: String,
    /// ProductLabel.
    pub product_label: Option<String>,
    /// PartNumber.
    pub part_number: Option<String>,
    /// ProductURL.
    pub product_url: Option<String>,
    /// SoftwareVersion.
    pub software_version: u32,
    /// SoftwareVersionString.
    pub software_version_string: String,
    /// SpecificationVersion.
    pub specification_version: Option<u32>,
}

/// A field where a device and its ledger record disagree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mismatch {
    /// VendorID (a rule).
    VendorId,
    /// ProductID (a rule).
    ProductId,
    /// ProductName (a recommendation).
    ProductName,
    /// ProductLabel (a recommendation).
    ProductLabel,
    /// PartNumber (a rule).
    PartNumber,
    /// ProductURL (a rule).
    ProductUrl,
    /// SoftwareVersion (a rule).
    SoftwareVersion,
    /// SoftwareVersionString (a rule).
    SoftwareVersionString,
    /// SpecificationVersion (a rule).
    SpecificationVersion,
    /// FirmwareInformation (a rule).
    FirmwareInformation,
}

impl Mismatch {
    /// Whether the spec only recommends that the field match.
    pub fn advisory(self) -> bool {
        matches!(self, Self::ProductName | Self::ProductLabel)
    }
}

/// The fields of a DeviceModel record that do not match the device
/// (11.23.7.1, 11.23.7.2, 11.23.7.4 to 11.23.7.6, 11.23.7.18).
pub fn compare_model(m: &DeviceModel, d: &BasicInformation) -> Vec<Mismatch> {
    let mut out = Vec::new();
    if m.vendor_id != d.vendor_id {
        out.push(Mismatch::VendorId);
    }
    if m.product_id != d.product_id {
        out.push(Mismatch::ProductId);
    }
    if m.product_name != d.product_name {
        out.push(Mismatch::ProductName);
    }
    if d.product_label
        .as_ref()
        .is_some_and(|l| *l != m.product_label)
    {
        out.push(Mismatch::ProductLabel);
    }
    if d.part_number.as_ref().is_some_and(|p| *p != m.part_number) {
        out.push(Mismatch::PartNumber);
    }
    if m.product_url.is_some() && d.product_url.is_some() && m.product_url != d.product_url {
        out.push(Mismatch::ProductUrl);
    }
    out
}

/// The fields of a software version record that do not match the device
/// running that software (11.23.8.3, 11.23.8.4).
pub fn compare_version(v: &ModelVersion, d: &BasicInformation) -> Vec<Mismatch> {
    let mut out = Vec::new();
    if v.vendor_id != d.vendor_id {
        out.push(Mismatch::VendorId);
    }
    if v.product_id != d.product_id {
        out.push(Mismatch::ProductId);
    }
    if v.software_version != d.software_version {
        out.push(Mismatch::SoftwareVersion);
    }
    if v.software_version_string != d.software_version_string {
        out.push(Mismatch::SoftwareVersionString);
    }
    out
}

/// The fields of a compliance record that do not match the device running
/// the certified software (11.23.10.3).
pub fn compare_compliance(c: &Compliance, d: &BasicInformation) -> Vec<Mismatch> {
    let mut out = Vec::new();
    if c.vendor_id != d.vendor_id {
        out.push(Mismatch::VendorId);
    }
    if c.product_id != d.product_id {
        out.push(Mismatch::ProductId);
    }
    if c.software_version != d.software_version {
        out.push(Mismatch::SoftwareVersion);
    }
    if d.specification_version
        .is_some_and(|s| s != c.specification_version)
    {
        out.push(Mismatch::SpecificationVersion);
    }
    out
}

/// Whether the FirmwareInformation of a software version record matches
/// the firmware_information a device put in its attestation elements
/// (11.23.8.7). The record holds the octets as base64. A record without
/// the field matches anything.
pub fn firmware_information_matches(v: &ModelVersion, attested: Option<&[u8]>) -> bool {
    match &v.firmware_information {
        None => true,
        Some(f) => base64_decode(f).is_some_and(|b| Some(b.as_slice()) == attested),
    }
}

/// Whether a commissionable device's advertised pairing hint and
/// instruction are the ones its record gives for its state: the initial
/// steps before it is commissioned, the secondary steps after
/// (11.23.7.10 to 11.23.7.13).
pub fn advertisement_matches(
    m: &DeviceModel,
    commissioned: bool,
    pairing_hint: Option<u32>,
    pairing_instruction: Option<&str>,
) -> bool {
    let (h, i) = if commissioned {
        (
            m.commissioning_mode_secondary_steps_hint,
            m.commissioning_mode_secondary_steps_instruction.as_deref(),
        )
    } else {
        (
            m.commissioning_mode_initial_steps_hint,
            m.commissioning_mode_initial_steps_instruction.as_deref(),
        )
    };
    pairing_hint == Some(h) && pairing_instruction == i
}

/// Where a commissioner sends the user before commissioning, when the
/// device needs the manufacturer's custom flow (11.23.7.9, 5.7.3).
pub fn custom_flow_url(m: &DeviceModel) -> Option<&str> {
    match m.custom_flow() {
        Some(CustomFlow::Custom) => m.commissioning_custom_flow_url.as_deref(),
        _ if m.commissioning_mode_initial_steps_hint & pairing_hint::MANUFACTURER_URL != 0 => {
            m.commissioning_custom_flow_url.as_deref()
        }
        _ => None,
    }
}

/// Where a commissioner sends the user when commissioning fails
/// (11.23.7.14, 5.7.5).
pub fn fallback_url(m: &DeviceModel) -> Option<&str> {
    m.commissioning_fallback_url.as_deref()
}

/// The Localized String File revision a client holds for a product
/// (11.23.7.20).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct LsfCache {
    revision: Option<u16>,
}

impl LsfCache {
    /// A cache holding `revision`, or nothing.
    pub fn new(revision: Option<u16>) -> Self {
        Self { revision }
    }

    /// The revision held.
    pub fn revision(&self) -> Option<u16> {
        self.revision
    }

    /// The URL to download from when the record announces a newer file
    /// than the one held.
    pub fn needs_download<'a>(&self, m: &'a DeviceModel) -> Option<(&'a str, u16)> {
        let url = m.lsf_url.as_deref()?;
        let rev = m.lsf_revision?;
        if self.revision.is_none_or(|r| rev > r) {
            Some((url, rev))
        } else {
            None
        }
    }

    /// Records that the file of `revision` was downloaded.
    pub fn stored(&mut self, revision: u16) {
        self.revision = Some(revision);
    }
}

/// Whether the record's DiscoveryCapabilitiesBitmask is the one the
/// product's QR code or NFC tag carries (11.23.7.7). A record without the
/// field says nothing either way.
pub fn discovery_matches_payload(m: &DeviceModel, payload_capabilities: u8) -> bool {
    m.discovery_capabilities_bitmask
        .is_none_or(|d| d == payload_capabilities)
}
