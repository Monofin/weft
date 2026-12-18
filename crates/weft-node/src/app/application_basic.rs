//! The Application Basic cluster (App 6.3): who made a Content App, what
//! it is called, which catalog lists it and whether it is running.
//!
//! Everything but Status is fixed by the configuration. Status is the
//! application's: it reports the running state of the app as it changes
//! (after an Application Launcher command, say), and the node never
//! guesses it.

use weft_im::Status;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, InstanceConfig, Privilege, quality,
};
use weft_im::model::types::{Constraint, DataType, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::{Out, Part, ctx};
use crate::clusters::{enum8, ev, f, string};

/// Cluster ID.
pub const ID: u32 = 0x050D;
/// ClusterRevision (App 6.3.1).
pub const REVISION: u16 = 1;

/// Attribute IDs (App 6.3.5).
pub mod attr {
    #![allow(missing_docs)]
    pub const VENDOR_NAME: u32 = 0x0000;
    pub const VENDOR_ID: u32 = 0x0001;
    pub const APPLICATION_NAME: u32 = 0x0002;
    pub const PRODUCT_ID: u32 = 0x0003;
    pub const APPLICATION: u32 = 0x0004;
    pub const STATUS: u32 = 0x0005;
    pub const APPLICATION_VERSION: u32 = 0x0006;
    pub const ALLOWED_VENDOR_LIST: u32 = 0x0007;
}

/// ApplicationStatusEnum (App 6.3.4.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum ApplicationStatus {
    /// Not running.
    #[default]
    Stopped = 0,
    /// Running, visible and taking input.
    ActiveVisibleFocus = 1,
    /// Running, not visible.
    ActiveHidden = 2,
    /// Running and visible, not taking input.
    ActiveVisibleNotFocus = 3,
}

impl ApplicationStatus {
    /// The status of an enum value.
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::Stopped,
            1 => Self::ActiveVisibleFocus,
            2 => Self::ActiveHidden,
            3 => Self::ActiveVisibleNotFocus,
            _ => return None,
        })
    }
}

/// An application in a catalog (ApplicationStruct, App 6.3.4.2 and
/// 6.4.5.2): the catalog's vendor ID (0 for the DIAL registry) and the
/// application's ID in it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Application {
    /// CatalogVendorID.
    pub catalog_vendor_id: u16,
    /// ApplicationID.
    pub application_id: String,
}

impl Application {
    /// An application of a catalog.
    pub fn new(catalog_vendor_id: u16, application_id: &str) -> Self {
        Self {
            catalog_vendor_id,
            application_id: application_id.into(),
        }
    }

    pub(crate) fn encode(&self) -> Value {
        Value::Structure(vec![
            ctx(0, Value::Unsigned(self.catalog_vendor_id.into())),
            ctx(1, Value::Utf8(self.application_id.clone())),
        ])
    }

    pub(crate) fn decode(v: &Value) -> Option<Self> {
        Some(Self {
            catalog_vendor_id: u16::try_from(crate::fields::uint(v, 0)?).ok()?,
            application_id: crate::fields::string(v, 1)?.into(),
        })
    }
}

static STATUS_VALUES: [weft_im::model::types::EnumValue; 4] = [
    ev(0, "Stopped", "M"),
    ev(1, "ActiveVisibleFocus", "M"),
    ev(2, "ActiveHidden", "M"),
    ev(3, "ActiveVisibleNotFocus", "M"),
];
static STATUS: DataType = enum8(&STATUS_VALUES).constrained(Constraint::Desc);

pub(crate) static APPLICATION_FIELDS: [Field; 2] = [
    f(0, "CatalogVendorID", &t::UINT16, "M"),
    f(1, "ApplicationID", &t::STRING, "M"),
];
pub(crate) static APPLICATION_STRUCT: StructDef = StructDef {
    name: "ApplicationStruct",
    fields: &APPLICATION_FIELDS,
    fabric_scoped: false,
};
pub(crate) static APPLICATION: DataType = DataType {
    kind: Kind::Struct(&APPLICATION_STRUCT),
    nullable: false,
    constraint: Constraint::Desc,
};
static NAME32: DataType = string(32);
static NAME256: DataType = string(256);
static VENDORS: DataType = DataType {
    kind: Kind::List(&t::VENDOR_ID),
    nullable: false,
    constraint: Constraint::All,
};

const F: u16 = quality::FIXED;

static ATTRIBUTES: [AttributeDef; 8] = [
    AttributeDef::ro(attr::VENDOR_NAME, "VendorName", &NAME32, "O").q(F),
    AttributeDef::ro(attr::VENDOR_ID, "VendorID", &t::VENDOR_ID, "O").q(F),
    AttributeDef::ro(attr::APPLICATION_NAME, "ApplicationName", &NAME256, "M").q(F),
    AttributeDef::ro(attr::PRODUCT_ID, "ProductID", &t::UINT16, "O").q(F),
    AttributeDef::ro(attr::APPLICATION, "Application", &APPLICATION, "M").q(F),
    AttributeDef::ro(attr::STATUS, "Status", &STATUS, "M"),
    AttributeDef::ro(
        attr::APPLICATION_VERSION,
        "ApplicationVersion",
        &NAME32,
        "M",
    )
    .q(F),
    AttributeDef::ro(
        attr::ALLOWED_VENDOR_LIST,
        "AllowedVendorList",
        &VENDORS,
        "M",
    )
    .q(F)
    .access(Some(Privilege::Administer), None),
];

/// The cluster definition (App 6.3).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Application Basic",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &[],
};

/// An Application Basic cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// VendorName, at most 32 bytes, if served.
    pub vendor_name: Option<String>,
    /// VendorID, if served.
    pub vendor_id: Option<u16>,
    /// ApplicationName, at most 256 bytes.
    pub application_name: String,
    /// ProductID, if served.
    pub product_id: Option<u16>,
    /// Application: the app's catalog and ID in it.
    pub application: Application,
    /// Status at start.
    pub status: ApplicationStatus,
    /// ApplicationVersion, at most 32 bytes.
    pub application_version: String,
    /// AllowedVendorList.
    pub allowed_vendors: Vec<u16>,
}

impl Config {
    /// An app with a name, version and catalog entry, stopped, with no
    /// optional attributes and no allowed vendors.
    pub fn new(application_name: &str, version: &str, application: Application) -> Self {
        Self {
            vendor_name: None,
            vendor_id: None,
            application_name: application_name.into(),
            product_id: None,
            application,
            status: ApplicationStatus::Stopped,
            application_version: version.into(),
            allowed_vendors: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub(crate) struct ApplicationBasic {
    config: Config,
    status: ApplicationStatus,
}

impl Part for ApplicationBasic {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig::default();
        let c = &self.config;
        for (id, on) in [
            (attr::VENDOR_NAME, c.vendor_name.is_some()),
            (attr::VENDOR_ID, c.vendor_id.is_some()),
            (attr::PRODUCT_ID, c.product_id.is_some()),
        ] {
            if on {
                i.attributes.insert(id);
            }
        }
        i
    }

    /// The strings within their limits.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let ok = c.vendor_name.as_ref().is_none_or(|n| n.len() <= 32)
            && c.application_name.len() <= 256
            && c.application_version.len() <= 32;
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let c = &self.config;
        match attribute {
            attr::VENDOR_NAME => c.vendor_name.clone().map(Value::Utf8),
            attr::VENDOR_ID => c.vendor_id.map(|v| Value::Unsigned(v.into())),
            attr::APPLICATION_NAME => Some(Value::Utf8(c.application_name.clone())),
            attr::PRODUCT_ID => c.product_id.map(|v| Value::Unsigned(v.into())),
            attr::APPLICATION => Some(c.application.encode()),
            attr::STATUS => Some(Value::Unsigned(self.status as u64)),
            attr::APPLICATION_VERSION => Some(Value::Utf8(c.application_version.clone())),
            attr::ALLOWED_VENDOR_LIST => Some(Value::Array(
                c.allowed_vendors
                    .iter()
                    .map(|v| Element::anonymous(Value::Unsigned((*v).into())))
                    .collect(),
            )),
            _ => None,
        }
        .ok_or(Status::UNSUPPORTED_ATTRIBUTE)
    }

    /// Status, as the app's state changes.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if attribute != attr::STATUS {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        let s = super::uint(value)
            .and_then(|n| u8::try_from(n).ok())
            .and_then(ApplicationStatus::from_u8)
            .ok_or(Status::CONSTRAINT_ERROR)?;
        if s != self.status {
            self.status = s;
            out.changed.push((ID, attr::STATUS));
        }
        Ok(())
    }
}

impl super::Device {
    /// With an Application Basic cluster (App 6.3), for an endpoint that
    /// stands for a Content App.
    pub fn with_application_basic(self, config: Config) -> Self {
        self.with_part(ApplicationBasic {
            status: config.status,
            config,
        })
    }
}
