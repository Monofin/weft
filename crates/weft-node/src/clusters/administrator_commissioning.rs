//! The Administrator Commissioning cluster (11.19).

use weft_im::engine::model::{ClusterServer, Invoked, Request};
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, Privilege, Response,
};
use weft_im::model::types::{DataType, EnumValue, Field, t};
use weft_im::{Status, StatusIB};
use weft_tlv::Value;

use super::{Shared, ctx, enum8, ev, f, flush, lock, refused};
use crate::fields;

/// Cluster ID.
pub const ID: u32 = 0x003C;
/// ClusterRevision (11.19.1).
pub const REVISION: u16 = 1;

/// Feature bits (11.19.4).
pub mod feature {
    /// BC: Basic.
    pub const BASIC: u32 = 1 << 0;
}

/// Attribute IDs (11.19.7).
pub mod attr {
    /// WindowStatus.
    pub const WINDOW_STATUS: u32 = 0x0000;
    /// AdminFabricIndex.
    pub const ADMIN_FABRIC_INDEX: u32 = 0x0001;
    /// AdminVendorId.
    pub const ADMIN_VENDOR_ID: u32 = 0x0002;
}

/// Command IDs (11.19.8).
pub mod cmd {
    /// OpenCommissioningWindow.
    pub const OPEN_COMMISSIONING_WINDOW: u32 = 0x00;
    /// OpenBasicCommissioningWindow.
    pub const OPEN_BASIC_COMMISSIONING_WINDOW: u32 = 0x01;
    /// RevokeCommissioning.
    pub const REVOKE_COMMISSIONING: u32 = 0x02;
}

static WINDOW_STATUS_VALUES: [EnumValue; 3] = [
    ev(0, "WindowNotOpen", "M"),
    ev(1, "EnhancedWindowOpen", "M"),
    ev(2, "BasicWindowOpen", "BC"),
];
static WINDOW_STATUS: DataType = enum8(&WINDOW_STATUS_VALUES);
static FABRIC_IDX_N: DataType = t::FABRIC_IDX.nullable();
static VENDOR_N: DataType = t::VENDOR_ID.nullable();

static ATTRIBUTES: [AttributeDef; 3] = [
    AttributeDef::ro(attr::WINDOW_STATUS, "WindowStatus", &WINDOW_STATUS, "M"),
    AttributeDef::ro(
        attr::ADMIN_FABRIC_INDEX,
        "AdminFabricIndex",
        &FABRIC_IDX_N,
        "M",
    ),
    AttributeDef::ro(attr::ADMIN_VENDOR_ID, "AdminVendorId", &VENDOR_N, "M"),
];

// The PAKE parameters, the discriminator and the timeout are declared
// without their constraints: the cluster gives PAKEParameterError and
// INVALID_COMMAND for them, which the server answers itself
// (the development notes).
static U16: DataType = t::UINT16;
static U32: DataType = t::UINT32;
static OCT: DataType = t::OCTSTR;
static OPEN_FIELDS: [Field; 5] = [
    f(0, "CommissioningTimeout", &U16, "M"),
    f(1, "PAKEPasscodeVerifier", &OCT, "M"),
    f(2, "Discriminator", &U16, "M"),
    f(3, "Iterations", &U32, "M"),
    f(4, "Salt", &OCT, "M"),
];
static OPEN_BASIC_FIELDS: [Field; 1] = [f(0, "CommissioningTimeout", &U16, "M")];
static NO_FIELDS: [Field; 0] = [];

static COMMANDS: [CommandDef; 3] = [
    CommandDef::request(
        cmd::OPEN_COMMISSIONING_WINDOW,
        "OpenCommissioningWindow",
        Response::Status,
        &OPEN_FIELDS,
        "M",
    )
    .privilege(Privilege::Administer)
    .timed(),
    CommandDef::request(
        cmd::OPEN_BASIC_COMMISSIONING_WINDOW,
        "OpenBasicCommissioningWindow",
        Response::Status,
        &OPEN_BASIC_FIELDS,
        "BC",
    )
    .privilege(Privilege::Administer)
    .timed(),
    CommandDef::request(
        cmd::REVOKE_COMMISSIONING,
        "RevokeCommissioning",
        Response::Status,
        &NO_FIELDS,
        "M",
    )
    .privilege(Privilege::Administer)
    .timed(),
];

static FEATURES: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "BC",
    name: "Basic",
    conformance: "O",
}];

/// The cluster definition (11.19).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "AdministratorCommissioning",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// The FeatureMap a node with this core has.
pub fn feature_map(core: &Shared) -> u32 {
    if lock(core).commissioning.basic_commissioning {
        feature::BASIC
    } else {
        0
    }
}

/// The Administrator Commissioning server.
pub struct AdministratorCommissioning {
    core: Shared,
}

impl AdministratorCommissioning {
    /// A server over the node core.
    pub fn new(core: Shared) -> Self {
        Self { core }
    }
}

impl ClusterServer for AdministratorCommissioning {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        let c = lock(&self.core);
        // Both are null while WindowStatus is WindowNotOpen (11.19.7.2,
        // 11.19.7.3).
        let admin = c.window().filter(|_| c.window_status() != 0);
        let n = |v: Option<u64>| v.map_or(Value::Null, Value::Unsigned);
        Ok(match attribute {
            attr::WINDOW_STATUS => Value::Unsigned(c.window_status().into()),
            attr::ADMIN_FABRIC_INDEX => n(admin.and_then(|w| w.admin_fabric).map(u64::from)),
            attr::ADMIN_VENDOR_ID => n(admin.and_then(|w| w.admin_vendor).map(u64::from)),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn invoke(&mut self, req: &mut Request<'_>, command: u32, fv: &Value) -> Invoked {
        let x = ctx(req);
        let c = &mut *lock(&self.core);
        let res = match command {
            cmd::OPEN_COMMISSIONING_WINDOW => c.open_commissioning_window(
                &x,
                fields::uint(fv, 0)
                    .unwrap_or(0)
                    .try_into()
                    .unwrap_or(u16::MAX),
                fields::bytes(fv, 1).unwrap_or(&[]),
                fields::uint(fv, 2)
                    .unwrap_or(0)
                    .try_into()
                    .unwrap_or(u16::MAX),
                fields::uint(fv, 3)
                    .unwrap_or(0)
                    .try_into()
                    .unwrap_or(u32::MAX),
                fields::bytes(fv, 4).unwrap_or(&[]),
            ),
            cmd::OPEN_BASIC_COMMISSIONING_WINDOW => c.open_basic_commissioning_window(
                &x,
                fields::uint(fv, 0)
                    .unwrap_or(0)
                    .try_into()
                    .unwrap_or(u16::MAX),
            ),
            cmd::REVOKE_COMMISSIONING => c.revoke_commissioning(),
            _ => return Invoked::Status(StatusIB::new(Status::UNSUPPORTED_COMMAND)),
        };
        flush(c, req);
        Invoked::Status(res.map_or_else(refused, |()| StatusIB::SUCCESS))
    }
}
