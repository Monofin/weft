//! What the manufacturer configures: the device's identity, attestation
//! credentials and commissioning setup.

use weft_crypto::spake2p::VerifierValues;
use weft_crypto::{KeyPair, PbkdfParams};
use weft_onboarding::{Capabilities, CommissioningFlow, Discriminator};

/// ProductFinishEnum and ColorEnum of the ProductAppearance attribute
/// (11.1.4.3): the finish and the primary color, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProductAppearance {
    /// Finish.
    pub finish: u8,
    /// PrimaryColor; `None` for no representative color.
    pub primary_color: Option<u8>,
}

/// The fixed attributes of the Basic Information cluster (11.1.5).
#[derive(Clone, Debug)]
pub struct DeviceInfo {
    /// VendorName, at most 32 bytes.
    pub vendor_name: String,
    /// VendorID.
    pub vendor_id: u16,
    /// ProductName, at most 32 bytes.
    pub product_name: String,
    /// ProductID; never 0 (CORE-2.5.3-004).
    pub product_id: u16,
    /// HardwareVersion.
    pub hardware_version: u16,
    /// HardwareVersionString, 1 to 64 bytes.
    pub hardware_version_string: String,
    /// SoftwareVersion.
    pub software_version: u32,
    /// SoftwareVersionString, 1 to 64 bytes.
    pub software_version_string: String,
    /// ManufacturingDate: YYYYMMDD and up to 8 vendor characters.
    pub manufacturing_date: Option<String>,
    /// PartNumber, at most 32 bytes.
    pub part_number: Option<String>,
    /// ProductURL: an https URL of at most 256 characters.
    pub product_url: Option<String>,
    /// ProductLabel, at most 64 bytes.
    pub product_label: Option<String>,
    /// SerialNumber, at most 32 bytes.
    pub serial_number: Option<String>,
    /// ProductAppearance.
    pub product_appearance: Option<ProductAppearance>,
    /// Whether the node exposes LocalConfigDisabled (it has an on-node
    /// configuration interface).
    pub local_config: bool,
    /// The build time of the firmware in epoch-s: the out-of-box Last
    /// Known Good UTC Time (CORE-3.5.6.1-004).
    pub build_time: u32,
}

/// Why a configuration was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError(pub &'static str);

impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ConfigError {}

fn max(s: &str, n: usize, what: &'static str) -> Result<(), ConfigError> {
    if s.len() > n {
        Err(ConfigError(what))
    } else {
        Ok(())
    }
}

/// Whether `s` is an https URL with a host (RFC 1738 syntax, 11.1.5.14).
pub fn valid_product_url(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    s.len() <= 256
        && s.is_ascii()
        && !host.is_empty()
        && !s
            .chars()
            .any(|c| c.is_ascii_whitespace() || c.is_ascii_control())
}

/// Whether the first 8 characters are a real date as YYYYMMDD (ISO 8601).
fn valid_date(s: &str) -> bool {
    if !(8..=16).contains(&s.len()) || !s.is_char_boundary(8) {
        return false;
    }
    let d = &s[..8];
    if !d.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let y: u32 = d[..4].parse().unwrap_or(0);
    let m: u32 = d[4..6].parse().unwrap_or(0);
    let day: u32 = d[6..].parse().unwrap_or(0);
    let leap = (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&day)
}

impl DeviceInfo {
    /// Checks the constraints of 11.1.5 and 2.5.3.
    pub fn validate(&self) -> Result<(), ConfigError> {
        max(&self.vendor_name, 32, "VendorName exceeds 32 bytes")?;
        max(&self.product_name, 32, "ProductName exceeds 32 bytes")?;
        if self.product_id == 0 {
            return Err(ConfigError("Product ID 0 is never assigned to a product"));
        }
        for (s, what) in [
            (
                &self.hardware_version_string,
                "HardwareVersionString must be 1 to 64 bytes",
            ),
            (
                &self.software_version_string,
                "SoftwareVersionString must be 1 to 64 bytes",
            ),
        ] {
            if !(1..=64).contains(&s.len()) {
                return Err(ConfigError(what));
            }
        }
        if let Some(d) = &self.manufacturing_date
            && !valid_date(d)
        {
            return Err(ConfigError(
                "ManufacturingDate must start with a YYYYMMDD date",
            ));
        }
        if let Some(p) = &self.part_number {
            max(p, 32, "PartNumber exceeds 32 bytes")?;
        }
        if let Some(u) = &self.product_url
            && !valid_product_url(u)
        {
            return Err(ConfigError(
                "ProductURL must be an https URL of at most 256 characters",
            ));
        }
        if let Some(l) = &self.product_label {
            max(l, 64, "ProductLabel exceeds 64 bytes")?;
        }
        if let Some(s) = &self.serial_number {
            max(s, 32, "SerialNumber exceeds 32 bytes")?;
        }
        if let Some(a) = self.product_appearance
            && (a.finish > 5 || a.primary_color.is_some_and(|c| c > 20))
        {
            return Err(ConfigError("ProductAppearance value out of range"));
        }
        Ok(())
    }
}

/// A secure subsystem kept apart from the node's software, in hardware or
/// software, that holds the Device Attestation private key and measures
/// the boot chain (6.3.2). With one, the node's attestation elements carry
/// its Firmware Information and it signs them; without one, the node
/// signs with [`Attestation::dac_key`] and reports no Firmware
/// Information.
pub trait SecureSubsystem: Send {
    /// The Firmware Information: the digests of the firmware layers
    /// measured at boot (or of their signed manifests, or one digest of
    /// them all), as one opaque octet string the subsystem formats. `None`
    /// when it reports none, as with a single firmware component and no
    /// boot ROM measurement.
    fn firmware_information(&mut self) -> Option<Vec<u8>>;

    /// Signs `elements` followed by `challenge` with the attestation key,
    /// after checking the request (that the elements carry its own
    /// Firmware Information, for one); `None` when it refuses.
    fn sign_attestation(&mut self, elements: &[u8], challenge: &[u8; 16]) -> Option<[u8; 64]>;

    /// Signs NOCSR `elements` followed by `challenge` with the attestation
    /// key (CSRRequest), after its own checks; `None` when it refuses.
    fn sign_nocsr(&mut self, elements: &[u8], challenge: &[u8; 16]) -> Option<[u8; 64]>;
}

/// The device attestation credentials (6.2): the DAC and PAI in DER, the
/// DAC's private key, and the Certification Declaration.
#[derive(Clone)]
pub struct Attestation {
    /// The Device Attestation Certificate, DER.
    pub dac: Vec<u8>,
    /// The Product Attestation Intermediate certificate, DER.
    pub pai: Vec<u8>,
    /// The Device Attestation private key.
    pub dac_key: KeyPair,
    /// The Certification Declaration as provisioned, CMS-encoded; a node
    /// stores and transmits it and never generates one (CORE-6.3.1-023).
    pub certification_declaration: Vec<u8>,
}

/// How the node takes part in initial commissioning.
#[derive(Clone)]
pub struct Commissioning {
    /// The Custom Flow of the onboarding payload (5.7).
    pub flow: CommissioningFlow,
    /// Discovery capabilities for the onboarding payload.
    pub capabilities: Capabilities,
    /// The discriminator.
    pub discriminator: Discriminator,
    /// The PAKE verifier of the device's passcode: the device keeps the
    /// verifier, not the passcode (CORE-5.1.7-009).
    pub verifier: VerifierValues,
    /// The PBKDF parameters the verifier was made with.
    pub pbkdf: PbkdfParams,
    /// FailSafeExpiryLengthSeconds of BasicCommissioningInfo.
    pub fail_safe_expiry_length: u16,
    /// MaxCumulativeFailsafeSeconds: at least the expiry length.
    pub max_cumulative_failsafe: u16,
    /// How long the initial and Basic commissioning windows stay open, in
    /// seconds: 3 to 15 minutes (5.4.2.3.1).
    pub announcement_duration: u16,
    /// LocationCapability (11.10.6.4): IndoorOutdoor (2) for a node
    /// without radio interfaces.
    pub location_capability: u8,
    /// Whether the node supports the Basic Commissioning Method.
    pub basic_commissioning: bool,
    /// SupportedFabrics: 5 to 254.
    pub supported_fabrics: u8,
}

impl Commissioning {
    /// Checks the constraints of 11.10.5.4, 11.18.5.3 and 5.4.2.3.1.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.max_cumulative_failsafe < self.fail_safe_expiry_length {
            return Err(ConfigError(
                "MaxCumulativeFailsafeSeconds is below FailSafeExpiryLengthSeconds",
            ));
        }
        if !(180..=900).contains(&self.announcement_duration) {
            return Err(ConfigError("commissioning windows last 3 to 15 minutes"));
        }
        // Weft is Ethernet only, so IndoorOutdoor (CORE-11.10.6.4-001).
        if self.location_capability != 2 {
            return Err(ConfigError(
                "an Ethernet-only node's LocationCapability is IndoorOutdoor",
            ));
        }
        if !(5..=254).contains(&self.supported_fabrics) {
            return Err(ConfigError("SupportedFabrics must be 5 to 254"));
        }
        Ok(())
    }
}
