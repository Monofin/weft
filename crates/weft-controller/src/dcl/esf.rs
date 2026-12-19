//! Enhanced Setup Flow data from a DeviceModel record (11.23.7.22 to
//! 11.23.7.27): obtaining and checking the Terms and Conditions file, the
//! cached-acknowledgement rules its options set, and the maintenance URL.

use super::digest::DigestType;
use super::hints::esf_options;
use super::schema::DeviceModel;
use super::{Fetch, FetchError};

/// Why a Terms and Conditions file may not be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TcRefusal {
    /// The model does not ask for Terms and Conditions.
    NotRequired,
    /// The file could not be downloaded, or was larger than announced.
    Unavailable(FetchError),
    /// The file is larger than EnhancedSetupFlowTCFileSize.
    Size,
    /// The file's SHA-256 is not EnhancedSetupFlowTCDigest.
    Digest,
}

/// Whether a model asks for Terms and Conditions on initial commissioning.
pub fn tc_required(m: &DeviceModel) -> bool {
    m.enhanced_setup_flow_options
        .is_some_and(|o| o & esf_options::TC_ON_INITIAL != 0)
}

/// Checks a downloaded Terms and Conditions file against its record: no
/// larger than EnhancedSetupFlowTCFileSize, and its SHA-256 equal to
/// EnhancedSetupFlowTCDigest.
pub fn check_tc_file(m: &DeviceModel, file: &[u8]) -> Result<(), TcRefusal> {
    let (Some(size), Some(digest)) = (
        m.enhanced_setup_flow_tc_file_size,
        m.enhanced_setup_flow_tc_digest.as_deref(),
    ) else {
        return Err(TcRefusal::NotRequired);
    };
    if !tc_required(m) {
        return Err(TcRefusal::NotRequired);
    }
    if file.len() as u64 > u64::from(size) {
        return Err(TcRefusal::Size);
    }
    if !DigestType::Sha256.matches(digest, file) {
        return Err(TcRefusal::Digest);
    }
    Ok(())
}

/// Downloads the Terms and Conditions file, reading no more than its
/// announced size, and checks it with [`check_tc_file`].
pub fn fetch_tc_file(m: &DeviceModel, fetch: &mut impl Fetch) -> Result<Vec<u8>, TcRefusal> {
    let url = m
        .enhanced_setup_flow_tc_url
        .as_deref()
        .filter(|_| tc_required(m))
        .ok_or(TcRefusal::NotRequired)?;
    let file = fetch
        .fetch(url, m.enhanced_setup_flow_tc_file_size.map(u64::from))
        .map_err(TcRefusal::Unavailable)?;
    check_tc_file(m, &file)?;
    Ok(file)
}

/// The Terms and Conditions a user acknowledged, as a commissioner caches
/// them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acknowledged {
    /// The product's Vendor ID.
    pub vendor_id: u16,
    /// The product's Product ID.
    pub product_id: u16,
    /// EnhancedSetupFlowTCRevision of the file acknowledged.
    pub revision: u16,
    /// EnhancedSetupFlowTCDigest of the file acknowledged.
    pub digest: String,
}

/// Whether cached responses to required (`required`) or non-required
/// terms may be reused for `m`, given what was acknowledged before: never
/// across Vendor IDs or for different terms (another revision or digest),
/// and otherwise as EnhancedSetupFlowOptions allows (Table 84).
pub fn may_reuse(m: &DeviceModel, before: &Acknowledged, required: bool) -> bool {
    let Some(o) = m.enhanced_setup_flow_options else {
        return false;
    };
    if before.vendor_id != m.vendor_id {
        return false;
    }
    if Some(before.revision) != m.enhanced_setup_flow_tc_revision
        || Some(before.digest.as_str()) != m.enhanced_setup_flow_tc_digest.as_deref()
    {
        return false;
    }
    if o & esf_options::NO_REUSE_REQUIRED != 0 {
        return false;
    }
    if !required && o & esf_options::NO_REUSE_OPTIONAL != 0 {
        return false;
    }
    if before.product_id != m.product_id && o & esf_options::NO_REUSE_ACROSS_PIDS != 0 {
        return false;
    }
    true
}

/// Where to send the user when the device answers
/// TERMS_AND_CONDITIONS_CHANGED (11.23.7.27).
pub fn maintenance_url(m: &DeviceModel) -> Option<&str> {
    m.enhanced_setup_flow_maintenance_url.as_deref()
}
