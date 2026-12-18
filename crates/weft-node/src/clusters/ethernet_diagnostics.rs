//! The Ethernet Network Diagnostics cluster (11.16), on the root endpoint
//! when the node has it: the state and counters of the Ethernet interface
//! Matter runs on, counted from start-up or ResetCounts.

use weft_im::engine::model::{ClusterServer, Invoked, Request};
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, Privilege, Response, quality,
};
use weft_im::model::types::{DataType, EnumValue, t};
use weft_im::{Status, StatusIB};
use weft_tlv::Value;

use super::{Shared, enum8, ev, lock};
use crate::diagnostics::EthernetFeatures;

/// Cluster ID.
pub const ID: u32 = 0x0037;
/// ClusterRevision (11.16.1).
pub const REVISION: u16 = 1;

/// Feature bits (11.16.4).
pub mod feature {
    /// PacketCounts.
    pub const PKTCNT: u32 = 1 << 0;
    /// ErrorCounts.
    pub const ERRCNT: u32 = 1 << 1;
}

/// Attribute IDs (11.16.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const PHY_RATE: u32 = 0x0000;
    pub const FULL_DUPLEX: u32 = 0x0001;
    pub const PACKET_RX_COUNT: u32 = 0x0002;
    pub const PACKET_TX_COUNT: u32 = 0x0003;
    pub const TX_ERR_COUNT: u32 = 0x0004;
    pub const COLLISION_COUNT: u32 = 0x0005;
    pub const OVERRUN_COUNT: u32 = 0x0006;
    pub const CARRIER_DETECT: u32 = 0x0007;
    pub const TIME_SINCE_RESET: u32 = 0x0008;
}

/// Command IDs (11.16.7).
pub mod cmd {
    /// ResetCounts.
    pub const RESET_COUNTS: u32 = 0x00;
}

static FEATURES: [FeatureDef; 2] = [
    FeatureDef {
        bit: 0,
        code: "PKTCNT",
        name: "PacketCounts",
        conformance: "O",
    },
    FeatureDef {
        bit: 1,
        code: "ERRCNT",
        name: "ErrorCounts",
        conformance: "O",
    },
];

static RATE_VALUES: [EnumValue; 10] = [
    ev(0, "Rate10M", "M"),
    ev(1, "Rate100M", "M"),
    ev(2, "Rate1G", "M"),
    ev(3, "Rate2_5G", "M"),
    ev(4, "Rate5G", "M"),
    ev(5, "Rate10G", "M"),
    ev(6, "Rate40G", "M"),
    ev(7, "Rate100G", "M"),
    ev(8, "Rate200G", "M"),
    ev(9, "Rate400G", "M"),
];
static RATE: DataType = enum8(&RATE_VALUES).nullable();
static NBOOL: DataType = t::BOOL.nullable();
static U64: DataType = t::UINT64;

const C: u16 = quality::CHANGES_OMITTED;

static ATTRIBUTES: [AttributeDef; 9] = [
    AttributeDef::ro(attr::PHY_RATE, "PHYRate", &RATE, "O"),
    AttributeDef::ro(attr::FULL_DUPLEX, "FullDuplex", &NBOOL, "O"),
    AttributeDef::ro(attr::PACKET_RX_COUNT, "PacketRxCount", &U64, "PKTCNT").q(C),
    AttributeDef::ro(attr::PACKET_TX_COUNT, "PacketTxCount", &U64, "PKTCNT").q(C),
    AttributeDef::ro(attr::TX_ERR_COUNT, "TxErrCount", &U64, "ERRCNT").q(C),
    AttributeDef::ro(attr::COLLISION_COUNT, "CollisionCount", &U64, "ERRCNT").q(C),
    AttributeDef::ro(attr::OVERRUN_COUNT, "OverrunCount", &U64, "ERRCNT").q(C),
    AttributeDef::ro(attr::CARRIER_DETECT, "CarrierDetect", &NBOOL, "O").q(C),
    AttributeDef::ro(attr::TIME_SINCE_RESET, "TimeSinceReset", &U64, "O").q(C),
];

static COMMANDS: [CommandDef; 1] = [CommandDef::request(
    cmd::RESET_COUNTS,
    "ResetCounts",
    Response::Status,
    &[],
    "PKTCNT | ERRCNT",
)
.privilege(Privilege::Manage)];

/// The cluster definition (11.16).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "EthernetNetworkDiagnostics",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// The FeatureMap and optional attributes of a configuration.
pub fn config(e: &EthernetFeatures) -> (u32, Vec<u32>) {
    let mut a = Vec::new();
    let mut fm = 0;
    if e.packet_counts {
        fm |= feature::PKTCNT;
    }
    if e.error_counts {
        fm |= feature::ERRCNT;
    }
    for (on, id) in [
        (e.phy_rate, attr::PHY_RATE),
        (e.full_duplex, attr::FULL_DUPLEX),
        (e.carrier_detect, attr::CARRIER_DETECT),
        (e.time_since_reset, attr::TIME_SINCE_RESET),
    ] {
        if on {
            a.push(id);
        }
    }
    (fm, a)
}

/// The Ethernet Network Diagnostics server.
pub struct EthernetDiagnostics {
    core: Shared,
}

impl EthernetDiagnostics {
    /// A server over the node core.
    pub fn new(core: Shared) -> Self {
        Self { core }
    }
}

impl ClusterServer for EthernetDiagnostics {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        let mut c = lock(&self.core);
        let now = c.now();
        let d = &mut c.diagnostics;
        d.refresh_ethernet(now);
        let e = &d.ethernet;
        let s = &e.stats;
        let [rx, tx, tx_err, collisions, overruns] = e.counts();
        let opt_bool = |b: Option<bool>| b.map_or(Value::Null, Value::Bool);
        Ok(match attribute {
            attr::PHY_RATE => s
                .phy_rate
                .map_or(Value::Null, |r| Value::Unsigned(r.into())),
            attr::FULL_DUPLEX => opt_bool(s.full_duplex),
            attr::PACKET_RX_COUNT => Value::Unsigned(rx),
            attr::PACKET_TX_COUNT => Value::Unsigned(tx),
            attr::TX_ERR_COUNT => Value::Unsigned(tx_err),
            attr::COLLISION_COUNT => Value::Unsigned(collisions),
            attr::OVERRUN_COUNT => Value::Unsigned(overruns),
            attr::CARRIER_DETECT => opt_bool(s.carrier),
            attr::TIME_SINCE_RESET => Value::Unsigned(e.minutes_since_reset(d.boot, now)),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn invoke(&mut self, _req: &mut Request<'_>, command: u32, _fv: &Value) -> Invoked {
        match command {
            cmd::RESET_COUNTS => {
                let mut c = lock(&self.core);
                let now = c.now();
                let d = &mut c.diagnostics;
                d.refresh_ethernet(now);
                d.ethernet.reset_counts();
                Invoked::Status(StatusIB::new(Status::SUCCESS))
            }
            _ => Invoked::Status(StatusIB::new(Status::UNSUPPORTED_COMMAND)),
        }
    }
}
