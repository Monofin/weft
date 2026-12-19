//! The Thread Network Diagnostics cluster (Core 11.14) of a Thread
//! interface the application runs, such as the radio of a border router
//! (DEV 15.3.6.3): its network, its role, its tables and its counters.
//!
//! The radio is the application's, so nearly every value is what it
//! reports with [`crate::runtime::Node::report_attribute`], checked
//! against the attribute's type; the events come with it: a change of
//! ActiveNetworkFaultsList raises NetworkFaultChange, and ConnectionStatus
//! comes by [`crate::runtime::Node::report_event`]. Beside a Thread
//! Border Router Management cluster the values the router's datasets
//! hold (channel, names, prefixes, timestamps, security policy, channel
//! mask, which components there are) come from those datasets, so that
//! the two clusters describe the same interface. Counters are not kept
//! across a restart. ExtAddress and Rloc16 are provisional: with the
//! `provisional` feature every instance has them (null until the radio
//! reports them), without it they do not exist.

use std::collections::BTreeMap;

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, FeatureDef, InstanceConfig,
    Privilege, Response, quality,
};
use weft_im::model::conformance::{Context, Value as CValue};
use weft_im::model::types::{Check, Constraint, DataType, Field, Kind, StructDef, t};
use weft_tlv::{Element, Tag, Value};

use super::thread_dataset::{Dataset, tlv};
use super::{Call, Effect, Out, Part, ctx, status};
use crate::clusters::basic_information::event_def;
use crate::clusters::{enum8, ev, f, octstr, string};

/// Cluster ID.
pub const ID: u32 = 0x0035;
/// ClusterRevision (Core 11.14.1).
pub const REVISION: u16 = 3;

/// Feature bits (Core 11.14.4).
pub mod feature {
    #![allow(missing_docs)]
    pub const PACKET_COUNTS: u32 = 1 << 0;
    pub const ERROR_COUNTS: u32 = 1 << 1;
    pub const MLE_COUNTS: u32 = 1 << 2;
    pub const MAC_COUNTS: u32 = 1 << 3;
}

/// Attribute IDs (Core 11.14.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const CHANNEL: u32 = 0x0000;
    pub const ROUTING_ROLE: u32 = 0x0001;
    pub const NETWORK_NAME: u32 = 0x0002;
    pub const PAN_ID: u32 = 0x0003;
    pub const EXTENDED_PAN_ID: u32 = 0x0004;
    pub const MESH_LOCAL_PREFIX: u32 = 0x0005;
    pub const OVERRUN_COUNT: u32 = 0x0006;
    pub const NEIGHBOR_TABLE: u32 = 0x0007;
    pub const ROUTE_TABLE: u32 = 0x0008;
    pub const PARTITION_ID: u32 = 0x0009;
    pub const WEIGHTING: u32 = 0x000A;
    pub const DATA_VERSION: u32 = 0x000B;
    pub const STABLE_DATA_VERSION: u32 = 0x000C;
    pub const LEADER_ROUTER_ID: u32 = 0x000D;
    /// The first of the MLE counters, DetachedRoleCount.
    pub const DETACHED_ROLE_COUNT: u32 = 0x000E;
    /// The last of the MLE counters, ParentChangeCount.
    pub const PARENT_CHANGE_COUNT: u32 = 0x0015;
    /// The first of the MAC counters, TxTotalCount.
    pub const TX_TOTAL_COUNT: u32 = 0x0016;
    /// The last of the MAC counters, RxErrOtherCount.
    pub const RX_ERR_OTHER_COUNT: u32 = 0x0037;
    pub const ACTIVE_TIMESTAMP: u32 = 0x0038;
    pub const PENDING_TIMESTAMP: u32 = 0x0039;
    pub const DELAY: u32 = 0x003A;
    pub const SECURITY_POLICY: u32 = 0x003B;
    pub const CHANNEL_PAGE0_MASK: u32 = 0x003C;
    pub const OPERATIONAL_DATASET_COMPONENTS: u32 = 0x003D;
    pub const ACTIVE_NETWORK_FAULTS_LIST: u32 = 0x003E;
    /// Provisional: present only with the `provisional` feature.
    #[cfg(feature = "provisional")]
    pub const EXT_ADDRESS: u32 = 0x003F;
    /// Provisional: present only with the `provisional` feature.
    #[cfg(feature = "provisional")]
    pub const RLOC16: u32 = 0x0040;
}

/// Command IDs (Core 11.14.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const RESET_COUNTS: u32 = 0x00;
}

/// Event IDs (Core 11.14.8).
pub mod event {
    #![allow(missing_docs)]
    pub const CONNECTION_STATUS: u32 = 0x00;
    pub const NETWORK_FAULT_CHANGE: u32 = 0x01;
}

/// RoutingRoleEnum (Core 11.14.5.3).
pub mod role {
    #![allow(missing_docs)]
    pub const UNSPECIFIED: u8 = 0;
    pub const UNASSIGNED: u8 = 1;
    pub const SLEEPY_END_DEVICE: u8 = 2;
    pub const END_DEVICE: u8 = 3;
    pub const REED: u8 = 4;
    pub const ROUTER: u8 = 5;
    pub const LEADER: u8 = 6;
}

/// NetworkFaultEnum (Core 11.14.5.1).
pub mod fault {
    #![allow(missing_docs)]
    pub const UNSPECIFIED: u8 = 0;
    pub const LINK_DOWN: u8 = 1;
    pub const HARDWARE_FAILURE: u8 = 2;
    pub const NETWORK_JAMMED: u8 = 3;
}

static FEATURES: [FeatureDef; 4] = [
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
    FeatureDef {
        bit: 2,
        code: "MLECNT",
        name: "MLECounts",
        conformance: "O",
    },
    FeatureDef {
        bit: 3,
        code: "MACCNT",
        name: "MACCounts",
        conformance: "O",
    },
];

static FAULT_VALUES: [weft_im::model::types::EnumValue; 4] = [
    ev(0, "Unspecified", "M"),
    ev(1, "LinkDown", "M"),
    ev(2, "HardwareFailure", "M"),
    ev(3, "NetworkJammed", "M"),
];
static FAULT_T: DataType = enum8(&FAULT_VALUES);
static FAULTS_T: DataType = DataType {
    kind: Kind::List(&FAULT_T),
    nullable: false,
    constraint: Constraint::Max(4),
};
static STATUS_VALUES: [weft_im::model::types::EnumValue; 2] =
    [ev(0, "Connected", "M"), ev(1, "NotConnected", "M")];
static STATUS_T: DataType = enum8(&STATUS_VALUES);
static ROLE_VALUES: [weft_im::model::types::EnumValue; 7] = [
    ev(0, "Unspecified", "M"),
    ev(1, "Unassigned", "M"),
    ev(2, "SleepyEndDevice", "M"),
    ev(3, "EndDevice", "M"),
    ev(4, "REED", "M"),
    ev(5, "Router", "M"),
    ev(6, "Leader", "M"),
];
static ROLE_T: DataType = enum8(&ROLE_VALUES).nullable();

static U16_N: DataType = t::UINT16.nullable();
static U32_N: DataType = t::UINT32.nullable();
static U64_N: DataType = t::UINT64.nullable();
static RSSI_N: DataType = t::INT8.constrained(Constraint::Range(-128, 0)).nullable();
static PERCENT_T: DataType = t::UINT8.constrained(Constraint::Range(0, 100));
static NAME_N: DataType = string(16).nullable();
static PREFIX_N: DataType = t::IPV6PRE.nullable();
static U16_255_N: DataType = t::UINT16.constrained(Constraint::Max(255)).nullable();
static ROUTER_ID_N: DataType = t::UINT8.constrained(Constraint::Max(62)).nullable();
static MASK_N: DataType = octstr(Constraint::Exact(4)).nullable();

static NEIGHBOR_FIELDS: [Field; 14] = [
    f(0, "ExtAddress", &t::UINT64, "M"),
    f(1, "Age", &t::UINT32, "M"),
    f(2, "Rloc16", &t::UINT16, "M"),
    f(3, "LinkFrameCounter", &t::UINT32, "M"),
    f(4, "MleFrameCounter", &t::UINT32, "M"),
    f(5, "LQI", &t::UINT8, "M"),
    f(6, "AverageRssi", &RSSI_N, "M"),
    f(7, "LastRssi", &RSSI_N, "M"),
    f(8, "FrameErrorRate", &PERCENT_T, "M"),
    f(9, "MessageErrorRate", &PERCENT_T, "M"),
    f(10, "RxOnWhenIdle", &t::BOOL, "M"),
    f(11, "FullThreadDevice", &t::BOOL, "M"),
    f(12, "FullNetworkData", &t::BOOL, "M"),
    f(13, "IsChild", &t::BOOL, "M"),
];
static NEIGHBOR_STRUCT: StructDef = StructDef {
    name: "NeighborTableStruct",
    fields: &NEIGHBOR_FIELDS,
    fabric_scoped: false,
};
static NEIGHBOR_T: DataType = DataType {
    kind: Kind::Struct(&NEIGHBOR_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static NEIGHBORS_T: DataType = DataType {
    kind: Kind::List(&NEIGHBOR_T),
    nullable: false,
    constraint: Constraint::All,
};

static ROUTE_FIELDS: [Field; 10] = [
    f(0, "ExtAddress", &t::UINT64, "M"),
    f(1, "Rloc16", &t::UINT16, "M"),
    f(2, "RouterId", &t::UINT8, "M"),
    f(3, "NextHop", &t::UINT8, "M"),
    f(4, "PathCost", &t::UINT8, "M"),
    f(5, "LQIIn", &t::UINT8, "M"),
    f(6, "LQIOut", &t::UINT8, "M"),
    f(7, "Age", &t::UINT8, "M"),
    f(8, "Allocated", &t::BOOL, "M"),
    f(9, "LinkEstablished", &t::BOOL, "M"),
];
static ROUTE_STRUCT: StructDef = StructDef {
    name: "RouteTableStruct",
    fields: &ROUTE_FIELDS,
    fabric_scoped: false,
};
static ROUTE_T: DataType = DataType {
    kind: Kind::Struct(&ROUTE_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static ROUTES_T: DataType = DataType {
    kind: Kind::List(&ROUTE_T),
    nullable: false,
    constraint: Constraint::All,
};

static POLICY_FIELDS: [Field; 2] = [
    f(0, "RotationTime", &t::UINT16, "M"),
    f(1, "Flags", &t::UINT16, "M"),
];
static POLICY_STRUCT: StructDef = StructDef {
    name: "SecurityPolicy",
    fields: &POLICY_FIELDS,
    fabric_scoped: false,
};
static POLICY_N: DataType = DataType {
    kind: Kind::Struct(&POLICY_STRUCT),
    nullable: true,
    constraint: Constraint::All,
};

static COMPONENT_FIELDS: [Field; 12] = [
    f(0, "ActiveTimestampPresent", &t::BOOL, "M"),
    f(1, "PendingTimestampPresent", &t::BOOL, "M"),
    f(2, "MasterKeyPresent", &t::BOOL, "M"),
    f(3, "NetworkNamePresent", &t::BOOL, "M"),
    f(4, "ExtendedPanIdPresent", &t::BOOL, "M"),
    f(5, "MeshLocalPrefixPresent", &t::BOOL, "M"),
    f(6, "DelayPresent", &t::BOOL, "M"),
    f(7, "PanIdPresent", &t::BOOL, "M"),
    f(8, "ChannelPresent", &t::BOOL, "M"),
    f(9, "PskcPresent", &t::BOOL, "M"),
    f(10, "SecurityPolicyPresent", &t::BOOL, "M"),
    f(11, "ChannelMaskPresent", &t::BOOL, "M"),
];
static COMPONENTS_STRUCT: StructDef = StructDef {
    name: "OperationalDatasetComponents",
    fields: &COMPONENT_FIELDS,
    fabric_scoped: false,
};
static COMPONENTS_N: DataType = DataType {
    kind: Kind::Struct(&COMPONENTS_STRUCT),
    nullable: true,
    constraint: Constraint::All,
};

const C: u16 = quality::CHANGES_OMITTED;

const fn ro(
    id: u32,
    name: &'static str,
    ty: &'static DataType,
    conf: &'static str,
) -> AttributeDef {
    AttributeDef::ro(id, name, ty, conf)
}

static ATTRIBUTES: &[AttributeDef] = &[
    ro(attr::CHANNEL, "Channel", &U16_N, "M"),
    ro(attr::ROUTING_ROLE, "RoutingRole", &ROLE_T, "M"),
    ro(attr::NETWORK_NAME, "NetworkName", &NAME_N, "M"),
    ro(attr::PAN_ID, "PanId", &U16_N, "M"),
    ro(attr::EXTENDED_PAN_ID, "ExtendedPanId", &U64_N, "M"),
    ro(attr::MESH_LOCAL_PREFIX, "MeshLocalPrefix", &PREFIX_N, "M"),
    ro(attr::OVERRUN_COUNT, "OverrunCount", &t::UINT64, "ERRCNT").q(C),
    ro(attr::NEIGHBOR_TABLE, "NeighborTable", &NEIGHBORS_T, "M"),
    ro(attr::ROUTE_TABLE, "RouteTable", &ROUTES_T, "M"),
    ro(attr::PARTITION_ID, "PartitionId", &U32_N, "M"),
    ro(attr::WEIGHTING, "Weighting", &U16_255_N, "M"),
    ro(attr::DATA_VERSION, "DataVersion", &U16_255_N, "M"),
    ro(
        attr::STABLE_DATA_VERSION,
        "StableDataVersion",
        &U16_255_N,
        "M",
    ),
    ro(attr::LEADER_ROUTER_ID, "LeaderRouterId", &ROUTER_ID_N, "M"),
    ro(0x000E, "DetachedRoleCount", &t::UINT16, "[MLECNT]").q(C),
    ro(0x000F, "ChildRoleCount", &t::UINT16, "[MLECNT]").q(C),
    ro(0x0010, "RouterRoleCount", &t::UINT16, "[MLECNT]").q(C),
    ro(0x0011, "LeaderRoleCount", &t::UINT16, "[MLECNT]").q(C),
    ro(0x0012, "AttachAttemptCount", &t::UINT16, "[MLECNT]").q(C),
    ro(0x0013, "PartitionIdChangeCount", &t::UINT16, "[MLECNT]").q(C),
    ro(
        0x0014,
        "BetterPartitionAttachAttemptCount",
        &t::UINT16,
        "[MLECNT]",
    )
    .q(C),
    ro(0x0015, "ParentChangeCount", &t::UINT16, "[MLECNT]").q(C),
    ro(0x0016, "TxTotalCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x0017, "TxUnicastCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x0018, "TxBroadcastCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x0019, "TxAckRequestedCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x001A, "TxAckedCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x001B, "TxNoAckRequestedCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x001C, "TxDataCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x001D, "TxDataPollCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x001E, "TxBeaconCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x001F, "TxBeaconRequestCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x0020, "TxOtherCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x0021, "TxRetryCount", &t::UINT32, "[MACCNT]").q(C),
    ro(
        0x0022,
        "TxDirectMaxRetryExpiryCount",
        &t::UINT32,
        "[MACCNT]",
    )
    .q(C),
    ro(
        0x0023,
        "TxIndirectMaxRetryExpiryCount",
        &t::UINT32,
        "[MACCNT]",
    )
    .q(C),
    ro(0x0024, "TxErrCcaCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x0025, "TxErrAbortCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x0026, "TxErrBusyChannelCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x0027, "RxTotalCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x0028, "RxUnicastCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x0029, "RxBroadcastCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x002A, "RxDataCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x002B, "RxDataPollCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x002C, "RxBeaconCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x002D, "RxBeaconRequestCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x002E, "RxOtherCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x002F, "RxAddressFilteredCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x0030, "RxDestAddrFilteredCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x0031, "RxDuplicatedCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x0032, "RxErrNoFrameCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x0033, "RxErrUnknownNeighborCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x0034, "RxErrInvalidSrcAddrCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x0035, "RxErrSecCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x0036, "RxErrFcsCount", &t::UINT32, "[MACCNT]").q(C),
    ro(0x0037, "RxErrOtherCount", &t::UINT32, "[MACCNT]").q(C),
    ro(attr::ACTIVE_TIMESTAMP, "ActiveTimestamp", &U64_N, "O"),
    ro(attr::PENDING_TIMESTAMP, "PendingTimestamp", &U64_N, "O"),
    ro(attr::DELAY, "Delay", &U32_N, "O"),
    ro(attr::SECURITY_POLICY, "SecurityPolicy", &POLICY_N, "M"),
    ro(attr::CHANNEL_PAGE0_MASK, "ChannelPage0Mask", &MASK_N, "M"),
    ro(
        attr::OPERATIONAL_DATASET_COMPONENTS,
        "OperationalDatasetComponents",
        &COMPONENTS_N,
        "M",
    ),
    ro(
        attr::ACTIVE_NETWORK_FAULTS_LIST,
        "ActiveNetworkFaultsList",
        &FAULTS_T,
        "M",
    ),
    #[cfg(feature = "provisional")]
    ro(attr::EXT_ADDRESS, "ExtAddress", &U64_N, "P, M"),
    #[cfg(feature = "provisional")]
    ro(attr::RLOC16, "Rloc16", &U16_N, "P, M"),
];

static COMMANDS: [CommandDef; 1] = [CommandDef::request(
    cmd::RESET_COUNTS,
    "ResetCounts",
    Response::Status,
    &[],
    "ERRCNT",
)
.privilege(Privilege::Manage)];

static STATUS_FIELDS: [Field; 1] = [f(0, "ConnectionStatus", &STATUS_T, "M")];
static FAULT_FIELDS: [Field; 2] = [
    f(0, "Current", &FAULTS_T, "M"),
    f(1, "Previous", &FAULTS_T, "M"),
];
static EVENTS: [EventDef; 2] = [
    event_def(
        event::CONNECTION_STATUS,
        "ConnectionStatus",
        Priority::Info,
        &STATUS_FIELDS,
        "O",
    ),
    event_def(
        event::NETWORK_FAULT_CHANGE,
        "NetworkFaultChange",
        Priority::Info,
        &FAULT_FIELDS,
        "O",
    ),
];

/// The cluster definition (Core 11.14).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Thread Network Diagnostics",
    revision: REVISION,
    classification: Classification::Utility,
    // Diagnostics (K), Core 11.14.2.
    quality: quality::DIAGNOSTICS,
    features: &FEATURES,
    attributes: ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// A Thread Network Diagnostics cluster's configuration: its features
/// and optional elements.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// PacketCounts.
    pub packet_counts: bool,
    /// ErrorCounts: OverrunCount and ResetCounts.
    pub error_counts: bool,
    /// MLECounts, with every MLE counter.
    pub mle_counts: bool,
    /// MACCounts, with every MAC counter.
    pub mac_counts: bool,
    /// ActiveTimestamp, PendingTimestamp and Delay.
    pub timestamps: bool,
    /// The ConnectionStatus event.
    pub connection_status: bool,
    /// The NetworkFaultChange event.
    pub network_fault_change: bool,
}

impl Config {
    /// Every feature and optional element.
    pub fn full() -> Self {
        Self {
            packet_counts: true,
            error_counts: true,
            mle_counts: true,
            mac_counts: true,
            timestamps: true,
            connection_status: true,
            network_fault_change: true,
        }
    }

    fn feature_map(&self) -> u32 {
        [
            (self.packet_counts, feature::PACKET_COUNTS),
            (self.error_counts, feature::ERROR_COUNTS),
            (self.mle_counts, feature::MLE_COUNTS),
            (self.mac_counts, feature::MAC_COUNTS),
        ]
        .iter()
        .filter(|(on, _)| *on)
        .fold(0, |m, (_, b)| m | b)
    }

    /// Whether the instance has an attribute.
    fn has(&self, id: u32) -> bool {
        match id {
            attr::OVERRUN_COUNT => self.error_counts,
            attr::DETACHED_ROLE_COUNT..=attr::PARENT_CHANGE_COUNT => self.mle_counts,
            attr::TX_TOTAL_COUNT..=attr::RX_ERR_OTHER_COUNT => self.mac_counts,
            attr::ACTIVE_TIMESTAMP | attr::PENDING_TIMESTAMP | attr::DELAY => self.timestamps,
            _ => ATTRIBUTES.iter().any(|a| a.id == id),
        }
    }
}

/// The attributes a border router's datasets give.
const FROM_DATASETS: [u32; 11] = [
    attr::CHANNEL,
    attr::NETWORK_NAME,
    attr::PAN_ID,
    attr::EXTENDED_PAN_ID,
    attr::MESH_LOCAL_PREFIX,
    attr::ACTIVE_TIMESTAMP,
    attr::PENDING_TIMESTAMP,
    attr::DELAY,
    attr::SECURITY_POLICY,
    attr::CHANNEL_PAGE0_MASK,
    attr::OPERATIONAL_DATASET_COMPONENTS,
];

struct Features(u32);

impl Context for Features {
    fn feature(&self, name: &str) -> Option<bool> {
        FEATURES
            .iter()
            .find(|f| f.code == name)
            .map(|f| self.0 >> f.bit & 1 == 1)
    }
    fn element(&self, _name: &str) -> bool {
        true
    }
    fn value(&self, _name: &str) -> Option<CValue> {
        None
    }
    fn revision(&self) -> u16 {
        REVISION
    }
}

#[derive(Clone)]
pub(crate) struct ThreadNetworkDiagnostics {
    config: Config,
    values: BTreeMap<u32, Value>,
    follows: bool,
    border_router: bool,
    /// The router's active and pending datasets as last seen.
    datasets: (Option<Vec<u8>>, Option<Vec<u8>>),
}

fn list(items: Vec<Value>) -> Value {
    Value::Array(
        items
            .into_iter()
            .map(|v| Element::new(Tag::Anonymous, v))
            .collect(),
    )
}

fn bytes_u64(b: &[u8]) -> u64 {
    b.iter().fold(0, |n, x| n << 8 | u64::from(*x))
}

impl ThreadNetworkDiagnostics {
    pub(crate) fn new(config: Config) -> Self {
        let mut values = BTreeMap::new();
        for a in ATTRIBUTES.iter().filter(|a| config.has(a.id)) {
            values.insert(a.id, a.ty.fallback());
        }
        Self {
            config,
            values,
            follows: false,
            border_router: false,
            datasets: (None, None),
        }
    }

    fn set(&mut self, id: u32, v: Value, out: &mut Out) {
        if !self.config.has(id) {
            return;
        }
        if self.values.get(&id) != Some(&v) {
            self.values.insert(id, v);
            out.changed.push((ID, id));
        }
    }

    /// The values the router's datasets give, or null without an active
    /// dataset.
    fn take_datasets(&mut self, out: &mut Out) {
        let active = self.datasets.0.as_deref().and_then(Dataset::parse);
        let pending = self.datasets.1.as_deref().and_then(Dataset::parse);
        let Some(a) = active else {
            for id in FROM_DATASETS {
                self.set(id, Value::Null, out);
            }
            return;
        };
        let u = |v: Option<u64>| v.map_or(Value::Null, Value::Unsigned);
        let raw = |ty| a.get(ty);
        self.set(attr::CHANNEL, u(a.channel().map(u64::from)), out);
        let name = a
            .network_name()
            .map_or(Value::Null, |n| Value::Utf8(n.into()));
        self.set(attr::NETWORK_NAME, name, out);
        self.set(attr::PAN_ID, u(raw(tlv::PAN_ID).map(bytes_u64)), out);
        self.set(
            attr::EXTENDED_PAN_ID,
            u(raw(tlv::EXTENDED_PAN_ID).map(bytes_u64)),
            out,
        );
        let prefix = raw(tlv::MESH_LOCAL_PREFIX).map_or(Value::Null, |p| {
            let mut v = vec![64];
            v.extend_from_slice(p);
            Value::Bytes(v)
        });
        self.set(attr::MESH_LOCAL_PREFIX, prefix, out);
        self.set(attr::ACTIVE_TIMESTAMP, u(a.active_timestamp()), out);
        let pt = pending.as_ref().and_then(Dataset::pending_timestamp);
        self.set(attr::PENDING_TIMESTAMP, u(pt), out);
        let delay = pending
            .as_ref()
            .and_then(|p| p.get(tlv::DELAY_TIMER))
            .map(bytes_u64);
        self.set(attr::DELAY, u(delay), out);
        let policy = raw(tlv::SECURITY_POLICY).map_or(Value::Null, |p| {
            let rotation = u64::from(u16::from_be_bytes([p[0], p[1]]));
            let flags = u64::from(p[2]) << 8 | u64::from(p.get(3).copied().unwrap_or(0));
            Value::Structure(vec![
                ctx(0, Value::Unsigned(rotation)),
                ctx(1, Value::Unsigned(flags)),
            ])
        });
        self.set(attr::SECURITY_POLICY, policy, out);
        self.set(
            attr::CHANNEL_PAGE0_MASK,
            page0_mask(raw(tlv::CHANNEL_MASK)),
            out,
        );
        let has = |d: Option<&Dataset>, ty| Value::Bool(d.is_some_and(|d| d.get(ty).is_some()));
        let p = pending.as_ref();
        let components = Value::Structure(vec![
            ctx(0, has(Some(&a), tlv::ACTIVE_TIMESTAMP)),
            ctx(1, has(p, tlv::PENDING_TIMESTAMP)),
            ctx(2, has(Some(&a), tlv::NETWORK_KEY)),
            ctx(3, has(Some(&a), tlv::NETWORK_NAME)),
            ctx(4, has(Some(&a), tlv::EXTENDED_PAN_ID)),
            ctx(5, has(Some(&a), tlv::MESH_LOCAL_PREFIX)),
            ctx(6, has(p, tlv::DELAY_TIMER)),
            ctx(7, has(Some(&a), tlv::PAN_ID)),
            ctx(8, has(Some(&a), tlv::CHANNEL)),
            ctx(9, has(Some(&a), tlv::PSKC)),
            ctx(10, has(Some(&a), tlv::SECURITY_POLICY)),
            ctx(11, has(Some(&a), tlv::CHANNEL_MASK)),
        ]);
        self.set(attr::OPERATIONAL_DATASET_COMPONENTS, components, out);
    }
}

/// The page 0 entry of a Channel Mask sub-TLV, as four bytes.
fn page0_mask(v: Option<&[u8]>) -> Value {
    let mut v = v.unwrap_or_default();
    while let [page, len, rest @ ..] = v {
        let len = usize::from(*len);
        if *page == 0 && len == 4 && rest.len() >= 4 {
            return Value::Bytes(rest[..4].to_vec());
        }
        v = rest.get(len..).unwrap_or_default();
    }
    Value::Null
}

fn faults(v: &Value) -> Vec<u64> {
    match v {
        Value::Array(l) => l.iter().filter_map(|e| super::uint(&e.value)).collect(),
        _ => Vec::new(),
    }
}

impl Part for ThreadNetworkDiagnostics {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut events = std::collections::BTreeSet::new();
        if self.config.connection_status {
            events.insert(event::CONNECTION_STATUS);
        }
        if self.config.network_fault_change {
            events.insert(event::NETWORK_FAULT_CHANGE);
        }
        InstanceConfig {
            feature_map: self.config.feature_map(),
            attributes: ATTRIBUTES
                .iter()
                .map(|a| a.id)
                .filter(|id| self.config.has(*id))
                .collect(),
            events,
            ..Default::default()
        }
    }

    fn built(&mut self, endpoint_clusters: &[u32], _supported_fabrics: u8) {
        self.border_router = endpoint_clusters.contains(&super::thread_border_router::ID);
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let v = self
            .values
            .get(&attribute)
            .ok_or(Status::UNSUPPORTED_ATTRIBUTE)?;
        Ok(v.clone())
    }

    fn invoke(&mut self, command: u32, _fields: &Value, _call: &Call, out: &mut Out) -> Invoked {
        if command != cmd::RESET_COUNTS || !self.config.error_counts {
            return status(Status::UNSUPPORTED_COMMAND);
        }
        out.effects.push(Effect::ResetCounts { cluster: ID });
        // The radio, told to, counts OverrunCount from 0 again; on a
        // following device the count shows when it reports.
        if !self.follows {
            self.set(attr::OVERRUN_COUNT, Value::Unsigned(0), out);
        }
        status(Status::SUCCESS)
    }

    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if !self.config.has(attribute) {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        let def = ATTRIBUTES
            .iter()
            .find(|a| a.id == attribute)
            .ok_or(Status::UNSUPPORTED_ATTRIBUTE)?;
        let features = Features(self.config.feature_map());
        def.ty
            .validate(value, &Check { ctx: &features })
            .map_err(|_| Status::CONSTRAINT_ERROR)?;
        match attribute {
            attr::ACTIVE_NETWORK_FAULTS_LIST => {
                let now = faults(value);
                let mut seen = now.clone();
                seen.sort_unstable();
                seen.dedup();
                if seen.len() != now.len() {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                let before = self.values.get(&attribute).cloned().unwrap_or(list(vec![]));
                let mut was = faults(&before);
                was.sort_unstable();
                if was == seen {
                    return Ok(());
                }
                self.set(attribute, value.clone(), out);
                if self.config.network_fault_change {
                    out.events.push((
                        ID,
                        event::NETWORK_FAULT_CHANGE,
                        Priority::Info,
                        Value::Structure(vec![ctx(0, value.clone()), ctx(1, before)]),
                    ));
                }
            }
            _ => self.set(attribute, value.clone(), out),
        }
        Ok(())
    }

    fn occurred(
        &mut self,
        event: u32,
        fields: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if event != event::CONNECTION_STATUS || !self.config.connection_status {
            return Err(Status::UNSUPPORTED_EVENT);
        }
        let s = super::member(fields, 0)
            .and_then(super::uint)
            .filter(|s| *s <= 1)
            .ok_or(Status::CONSTRAINT_ERROR)?;
        out.events.push((
            ID,
            event::CONNECTION_STATUS,
            Priority::Info,
            Value::Structure(vec![ctx(0, Value::Unsigned(s))]),
        ));
        Ok(())
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }

    fn watches_all(&self) -> Vec<(u32, u32)> {
        if self.border_router {
            vec![
                (
                    super::thread_border_router::ID,
                    super::thread_border_router::OWN_NETWORK,
                ),
                (
                    super::thread_border_router::ID,
                    super::thread_border_router::OWN_PENDING,
                ),
            ]
        } else {
            Vec::new()
        }
    }

    fn watched_at(&mut self, _cluster: u32, attribute: u32, value: &Value, out: &mut Out) {
        let v = match value {
            Value::Bytes(b) => Some(b.clone()),
            _ => None,
        };
        let slot = if attribute == super::thread_border_router::OWN_NETWORK {
            &mut self.datasets.0
        } else {
            &mut self.datasets.1
        };
        if *slot != v {
            *slot = v;
            self.take_datasets(out);
        }
    }
}

impl super::Device {
    /// With a Thread Network Diagnostics cluster (Core 11.14) for a
    /// Thread interface the application runs.
    pub fn with_thread_network_diagnostics(self, config: Config) -> Self {
        self.with_part(ThreadNetworkDiagnostics::new(config))
    }
}
