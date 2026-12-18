//! The Application Launcher cluster (App 6.4): launch, stop or hide an
//! app, the one the endpoint stands for or (ApplicationPlatform) any app
//! of the catalogs the platform supports, and which app is in focus.
//!
//! Launching is the platform's to do, so each command comes to the
//! application as a [`DeviceCommand`](super::DeviceCommand) and is
//! answered with [`crate::runtime::Node::complete_command_response`] and
//! a LauncherResponse made by [`launcher_response`]. The node answers
//! AppNotAvailable itself for an app of a catalog not in CatalogList.
//! CurrentApp, and the Status of the apps' Application Basic clusters,
//! change as the application reports them, never by the command alone.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Response,
    quality,
};
use weft_im::model::types::{Constraint, DataType, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::application_basic::APPLICATION;
pub use super::application_basic::Application;
use super::{Call, Out, Part, ctx, status};
use crate::clusters::{enum8, ev, f};

/// Cluster ID.
pub const ID: u32 = 0x050C;
/// ClusterRevision (App 6.4.1).
pub const REVISION: u16 = 2;

/// Feature bits (App 6.4.4).
pub mod feature {
    /// ApplicationPlatform (AP).
    pub const APPLICATION_PLATFORM: u32 = 1 << 0;
}

/// Attribute IDs (App 6.4.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const CATALOG_LIST: u32 = 0x0000;
    pub const CURRENT_APP: u32 = 0x0001;
}

/// Command IDs (App 6.4.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const LAUNCH_APP: u32 = 0x00;
    pub const STOP_APP: u32 = 0x01;
    pub const HIDE_APP: u32 = 0x02;
    pub const LAUNCHER_RESPONSE: u32 = 0x03;
}

/// StatusEnum (App 6.4.5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum LauncherStatus {
    /// Done.
    Success = 0,
    /// No such app.
    AppNotAvailable = 1,
    /// The platform cannot do it now.
    SystemBusy = 2,
    /// The user has yet to approve downloading the app.
    PendingUserApproval = 3,
    /// The app is being downloaded.
    Downloading = 4,
    /// The app is being installed.
    Installing = 5,
}

/// An app with the endpoint that stands for it, if any
/// (ApplicationEPStruct, App 6.4.5.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationEp {
    /// Application.
    pub application: Application,
    /// Endpoint, when the app has a Content App endpoint.
    pub endpoint: Option<u16>,
}

impl ApplicationEp {
    fn encode(&self) -> Value {
        let mut v = vec![ctx(0, self.application.encode())];
        if let Some(e) = self.endpoint {
            v.push(ctx(1, Value::Unsigned(e.into())));
        }
        Value::Structure(v)
    }

    fn decode(v: &Value) -> Option<Self> {
        let endpoint = match crate::fields::get(v, 1) {
            None => None,
            Some(e) => Some(
                super::uint(e)
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|n| *n != 0xFFFF)?,
            ),
        };
        Some(Self {
            application: Application::decode(crate::fields::get(v, 0)?)?,
            endpoint,
        })
    }
}

/// The fields of a LauncherResponse: the status and, optionally, data of
/// the app's own.
pub fn launcher_response(status: LauncherStatus, data: Option<&[u8]>) -> Value {
    let mut v = vec![ctx(0, Value::Unsigned(status as u64))];
    if let Some(d) = data {
        v.push(ctx(1, Value::Bytes(d.to_vec())));
    }
    Value::Structure(v)
}

static FEATURES: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "AP",
    name: "ApplicationPlatform",
    conformance: "O",
}];

static STATUS_VALUES: [weft_im::model::types::EnumValue; 6] = [
    ev(0, "Success", "M"),
    ev(1, "AppNotAvailable", "M"),
    ev(2, "SystemBusy", "M"),
    ev(3, "PendingUserApproval", "M"),
    ev(4, "Downloading", "M"),
    ev(5, "Installing", "M"),
];
static STATUS: DataType = enum8(&STATUS_VALUES);

static EP_FIELDS: [Field; 2] = [
    f(0, "Application", &APPLICATION, "M"),
    f(1, "Endpoint", &t::ENDPOINT_NO, "O"),
];
static EP_STRUCT: StructDef = StructDef {
    name: "ApplicationEPStruct",
    fields: &EP_FIELDS,
    fabric_scoped: false,
};
static CURRENT: DataType = DataType {
    kind: Kind::Struct(&EP_STRUCT),
    nullable: true,
    constraint: Constraint::Desc,
};
static CATALOGS: DataType = DataType {
    kind: Kind::List(&t::UINT16),
    nullable: false,
    constraint: Constraint::All,
};

static ATTRIBUTES: [AttributeDef; 2] = [
    AttributeDef::ro(attr::CATALOG_LIST, "CatalogList", &CATALOGS, "AP").q(quality::NON_VOLATILE),
    AttributeDef::ro(attr::CURRENT_APP, "CurrentApp", &CURRENT, "O"),
];

static LAUNCH_FIELDS: [Field; 2] = [
    f(0, "Application", &APPLICATION, "AP"),
    f(1, "Data", &t::OCTSTR, "O"),
];
static APP_FIELDS: [Field; 1] = [f(0, "Application", &APPLICATION, "AP")];
static RESPONSE_FIELDS: [Field; 2] = [f(0, "Status", &STATUS, "M"), f(1, "Data", &t::OCTSTR, "O")];

static COMMANDS: [CommandDef; 4] = [
    CommandDef::request(
        cmd::LAUNCH_APP,
        "LaunchApp",
        Response::Command(cmd::LAUNCHER_RESPONSE),
        &LAUNCH_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::STOP_APP,
        "StopApp",
        Response::Command(cmd::LAUNCHER_RESPONSE),
        &APP_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::HIDE_APP,
        "HideApp",
        Response::Command(cmd::LAUNCHER_RESPONSE),
        &APP_FIELDS,
        "M",
    ),
    CommandDef::response(
        cmd::LAUNCHER_RESPONSE,
        "LauncherResponse",
        &RESPONSE_FIELDS,
        "M",
    ),
];

/// The cluster definition (App 6.4).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Application Launcher",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// An Application Launcher cluster's configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// ApplicationPlatform: the catalogs (by vendor ID, 0 for DIAL) whose
    /// apps the platform can launch; `None` to launch the endpoint's own
    /// app only.
    pub catalogs: Option<Vec<u16>>,
    /// CurrentApp, if served: the app in focus at start, or `None`.
    pub current_app: Option<Option<ApplicationEp>>,
}

#[derive(Clone)]
pub(crate) struct ApplicationLauncher {
    config: Config,
    catalogs: Vec<u16>,
    current: Option<ApplicationEp>,
    /// The last command was answered by the node itself.
    answered: bool,
}

impl Part for ApplicationLauncher {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig::default();
        if self.config.catalogs.is_some() {
            i.feature_map |= feature::APPLICATION_PLATFORM;
        }
        if self.config.current_app.is_some() {
            i.attributes.insert(attr::CURRENT_APP);
        }
        i
    }

    /// Asked after the command ran: whether the platform is to answer it.
    fn defers_command(&self, _command: u32) -> bool {
        !self.answered
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        match attribute {
            attr::CATALOG_LIST if self.config.catalogs.is_some() => Ok(Value::Array(
                self.catalogs
                    .iter()
                    .map(|c| Element::anonymous(Value::Unsigned((*c).into())))
                    .collect(),
            )),
            attr::CURRENT_APP if self.config.current_app.is_some() => {
                Ok(self.current.as_ref().map_or(Value::Null, |a| a.encode()))
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// With ApplicationPlatform, an app of a catalog the platform does
    /// not support is not available; any other request is the
    /// platform's.
    fn invoke(&mut self, command: u32, fields: &Value, _call: &Call, _out: &mut Out) -> Invoked {
        self.answered = false;
        if !matches!(command, cmd::LAUNCH_APP | cmd::STOP_APP | cmd::HIDE_APP) {
            return status(Status::UNSUPPORTED_COMMAND);
        }
        if self.config.catalogs.is_some() {
            let Some(app) = crate::fields::get(fields, 0).and_then(Application::decode) else {
                return status(Status::INVALID_COMMAND);
            };
            if !self.catalogs.contains(&app.catalog_vendor_id) {
                self.answered = true;
                return Invoked::Response(
                    cmd::LAUNCHER_RESPONSE,
                    launcher_response(LauncherStatus::AppNotAvailable, None),
                );
            }
        }
        Invoked::Response(
            cmd::LAUNCHER_RESPONSE,
            launcher_response(LauncherStatus::Success, None),
        )
    }

    /// CurrentApp as the focus moves; CatalogList as the platform's
    /// catalogs change.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::CURRENT_APP if self.config.current_app.is_some() => {
                let a = match value {
                    Value::Null => None,
                    v => Some(ApplicationEp::decode(v).ok_or(Status::CONSTRAINT_ERROR)?),
                };
                if a != self.current {
                    self.current = a;
                    out.changed.push((ID, attribute));
                }
                Ok(())
            }
            attr::CATALOG_LIST if self.config.catalogs.is_some() => {
                let Value::Array(items) = value else {
                    return Err(Status::CONSTRAINT_ERROR);
                };
                let list = items
                    .iter()
                    .map(|e| super::uint(&e.value).and_then(|n| u16::try_from(n).ok()))
                    .collect::<Option<Vec<u16>>>()
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                if list != self.catalogs {
                    self.catalogs = list;
                    out.changed.push((ID, attribute));
                    out.persist = true;
                }
                Ok(())
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn save(&self) -> Option<Value> {
        self.config.catalogs.as_ref()?;
        Some(Value::Array(
            self.catalogs
                .iter()
                .map(|c| Element::anonymous(Value::Unsigned((*c).into())))
                .collect(),
        ))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        if let Value::Array(items) = saved
            && self.config.catalogs.is_some()
            && let Some(list) = items
                .iter()
                .map(|e| super::uint(&e.value).and_then(|n| u16::try_from(n).ok()))
                .collect::<Option<Vec<u16>>>()
        {
            self.catalogs = list;
        }
        Ok(())
    }
}

impl super::Device {
    /// With an Application Launcher cluster (App 6.4).
    pub fn with_application_launcher(self, config: Config) -> Self {
        self.with_part(ApplicationLauncher {
            catalogs: config.catalogs.clone().unwrap_or_default(),
            current: config.current_app.clone().flatten(),
            answered: false,
            config,
        })
    }
}
