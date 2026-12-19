//! The Distributed Compliance Ledger (Core 11.23) from a controller's side.
//!
//! The ledger is read over the network by the application; Weft never
//! opens a connection itself. The application implements [`Ledger`] for
//! record queries (over a ledger node, an observer, a REST gateway or a
//! cache) and [`Fetch`] for the files ledger records point at (CRLs, OTA
//! images, Terms and Conditions files, Localized String Files). Records
//! come in as the plain structures of [`schema`]; every rule the spec puts
//! on a record is checked by that record's `validate`, and data that
//! breaks a rule is not used.
//!
//! On top of the records:
//!
//! - [`pki`]: attestation roots from the PAA/PAI schema, operational trust
//!   anchors, and X.509 path validation over ledger certificates.
//! - [`revocation`] and [`crl`]: the revocation set built from the
//!   revocation distribution points (11.23.11, 6.2.4).
//! - [`software`]: OTA update selection and image checks (11.23.8), and
//!   compliance records against Certification Declarations (11.23.10).
//! - [`model`]: commissioning hints and other DeviceModel data (11.23.7),
//!   the Basic Information cross-checks, and Localized String File
//!   revisions.
//! - [`esf`]: Enhanced Setup Flow Terms and Conditions file checks.
//! - [`vid`]: the ledger side of Fabric Table Vendor ID Verification
//!   (6.4.10.1 step 12).

pub mod crl;
pub mod digest;
pub mod esf;
pub mod hints;
pub mod model;
pub mod pki;
pub mod revocation;
pub mod schema;
pub mod software;
pub mod text;
pub mod vid;

pub use schema::{
    CertificationType, Compliance, ComplianceHistoryItem, DaCertRecord, DeviceModel, Grant,
    ModelVersion, NocCertRecord, RevocationPoint, SoftwareVersionCertificationStatus, VendorInfo,
};

/// A ledger record or file that breaks a rule of the spec.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Invalid {
    /// The field at fault, by its schema name.
    pub field: &'static str,
    /// What is wrong with it.
    pub why: &'static str,
}

impl core::fmt::Display for Invalid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: {}", self.field, self.why)
    }
}

impl std::error::Error for Invalid {}

pub(crate) fn invalid(field: &'static str, why: &'static str) -> Invalid {
    Invalid { field, why }
}

/// The certification program a compliance query names (11.23.10.2).
pub const MATTER_CERTIFICATION: &str = "matter";

/// Read access to the ledger, as the application provides it. Each method
/// mirrors one of the queries 11.23 lists; `Ok(None)` or an empty list
/// means the ledger has no such record.
pub trait Ledger {
    /// Why a query failed: the ledger or a cache of it was unreachable.
    type Error;

    /// GET_VENDOR_INFO.
    fn vendor(&mut self, vendor_id: u16) -> Result<Option<VendorInfo>, Self::Error>;

    /// GET_MODEL.
    fn model(
        &mut self,
        vendor_id: u16,
        product_id: u16,
    ) -> Result<Option<DeviceModel>, Self::Error>;

    /// The SoftwareVersion values of every DeviceSoftwareVersionModel of a
    /// model (GET_ALL_MODEL_VERSIONS).
    fn model_versions(&mut self, vendor_id: u16, product_id: u16) -> Result<Vec<u32>, Self::Error>;

    /// GET_MODEL_VERSION.
    fn model_version(
        &mut self,
        vendor_id: u16,
        product_id: u16,
        software_version: u32,
    ) -> Result<Option<ModelVersion>, Self::Error>;

    /// GET_COMPLIANCE_INFO for a certification program.
    fn compliance(
        &mut self,
        vendor_id: u16,
        product_id: u16,
        software_version: u32,
        certification_type: &str,
    ) -> Result<Option<Compliance>, Self::Error>;

    /// GET_ALL_DA_CERTS: every approved PAA and PAI.
    fn da_certificates(&mut self) -> Result<Vec<DaCertRecord>, Self::Error>;

    /// GET_NOC_ROOT_BY_VID and GET_NOC_ICA_BY_VID together: every
    /// operational trust anchor and intermediate under a Vendor ID.
    fn noc_certificates(&mut self, vendor_id: u16) -> Result<Vec<NocCertRecord>, Self::Error>;

    /// GET_ALL_PKI_REVOCATION_DISTRIBUTION_POINT.
    fn revocation_points(&mut self) -> Result<Vec<RevocationPoint>, Self::Error>;
}

/// Why a file could not be obtained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchError {
    /// The resource could not be reached, or answered with an error.
    Unavailable,
    /// The resource is larger than the caller allowed.
    TooLarge,
}

/// Fetching the file at a URL a ledger record names, as the application
/// provides it.
pub trait Fetch {
    /// The whole content at `url`. When `max_len` is given, a larger
    /// content is refused with [`FetchError::TooLarge`] rather than read
    /// in full.
    fn fetch(&mut self, url: &str, max_len: Option<u64>) -> Result<Vec<u8>, FetchError>;
}
