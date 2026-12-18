//! The General Diagnostics cluster (11.12), on the root endpoint
//! (DEV 2.1.5).

use weft_im::engine::model::{ClusterServer, Invoked, Request};
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, FeatureDef, Privilege,
    Response, quality,
};
use weft_im::model::event::{NewEvent, Timestamp};
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

use super::{Shared, enum8, ev, f, lock};
use crate::diagnostics::{FaultKind, NetworkInterface};
use crate::fields;

/// Cluster ID.
pub const ID: u32 = 0x0033;
/// ClusterRevision (11.12.1).
pub const REVISION: u16 = 3;

/// Feature bits (11.12.4).
pub mod feature {
    /// DataModelTest.
    pub const DMTEST: u32 = 1 << 0;
}

/// Attribute IDs (11.12.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const NETWORK_INTERFACES: u32 = 0x0000;
    pub const REBOOT_COUNT: u32 = 0x0001;
    pub const UP_TIME: u32 = 0x0002;
    pub const TOTAL_OPERATIONAL_HOURS: u32 = 0x0003;
    pub const BOOT_REASON: u32 = 0x0004;
    pub const ACTIVE_HARDWARE_FAULTS: u32 = 0x0005;
    pub const ACTIVE_RADIO_FAULTS: u32 = 0x0006;
    pub const ACTIVE_NETWORK_FAULTS: u32 = 0x0007;
    pub const TEST_EVENT_TRIGGERS_ENABLED: u32 = 0x0008;
    pub const DEVICE_LOAD_STATUS: u32 = 0x000A;
}

/// Command IDs (11.12.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const TEST_EVENT_TRIGGER: u32 = 0x00;
    pub const TIME_SNAPSHOT: u32 = 0x01;
    pub const TIME_SNAPSHOT_RESPONSE: u32 = 0x02;
    pub const PAYLOAD_TEST_REQUEST: u32 = 0x03;
    pub const PAYLOAD_TEST_RESPONSE: u32 = 0x04;
}

/// Event IDs (11.12.8).
pub mod event {
    #![allow(missing_docs)]
    pub const HARDWARE_FAULT_CHANGE: u32 = 0x00;
    pub const RADIO_FAULT_CHANGE: u32 = 0x01;
    pub const NETWORK_FAULT_CHANGE: u32 = 0x02;
    pub const BOOT_REASON: u32 = 0x03;
}

static FEATURES: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "DMTEST",
    name: "DataModelTest",
    conformance: "desc",
}];

const fn st(kind: Kind, constraint: Constraint) -> DataType {
    DataType {
        kind,
        nullable: false,
        constraint,
    }
}

static HW_VALUES: [EnumValue; 11] = [
    ev(0, "Unspecified", "M"),
    ev(1, "Radio", "O"),
    ev(2, "Sensor", "O"),
    ev(3, "ResettableOverTemp", "O"),
    ev(4, "NonResettableOverTemp", "O"),
    ev(5, "PowerSource", "O"),
    ev(6, "VisualDisplayFault", "O"),
    ev(7, "AudioOutputFault", "O"),
    ev(8, "UserInterfaceFault", "O"),
    ev(9, "NonVolatileMemoryError", "O"),
    ev(10, "TamperDetected", "O"),
];
static HW: DataType = enum8(&HW_VALUES);
static RADIO_VALUES: [EnumValue; 7] = [
    ev(0, "Unspecified", "M"),
    ev(1, "WiFiFault", "O"),
    ev(2, "CellularFault", "O"),
    ev(3, "ThreadFault", "O"),
    ev(4, "NFCFault", "O"),
    ev(5, "BLEFault", "O"),
    ev(6, "EthernetFault", "O"),
];
static RADIO: DataType = enum8(&RADIO_VALUES);
static NET_VALUES: [EnumValue; 4] = [
    ev(0, "Unspecified", "M"),
    ev(1, "HardwareFailure", "O"),
    ev(2, "NetworkJammed", "O"),
    ev(3, "ConnectionFailed", "O"),
];
static NET: DataType = enum8(&NET_VALUES);
static IF_VALUES: [EnumValue; 5] = [
    ev(0, "Unspecified", "M"),
    ev(1, "WiFi", "O"),
    ev(2, "Ethernet", "O"),
    ev(3, "Cellular", "O"),
    ev(4, "Thread", "O"),
];
static IF_TYPE: DataType = enum8(&IF_VALUES);
static BOOT_VALUES: [EnumValue; 7] = [
    ev(0, "Unspecified", "M"),
    ev(1, "PowerOnReboot", "M"),
    ev(2, "BrownOutReset", "M"),
    ev(3, "SoftwareWatchdogReset", "M"),
    ev(4, "HardwareWatchdogReset", "M"),
    ev(5, "SoftwareUpdateCompleted", "M"),
    ev(6, "SoftwareReset", "M"),
];
static BOOT: DataType = enum8(&BOOT_VALUES);

static HW_LIST: DataType = st(Kind::List(&HW), Constraint::Max(11));
static RADIO_LIST: DataType = st(Kind::List(&RADIO), Constraint::Max(7));
static NET_LIST: DataType = st(Kind::List(&NET), Constraint::Max(4));

static NAME32: DataType = st(Kind::String(None), Constraint::Max(32));
static BOOL: DataType = t::BOOL;
static NBOOL: DataType = t::BOOL.nullable();
static HWADR: DataType = t::HWADR;
static IPV4: DataType = t::IPV4ADR;
static IPV6: DataType = t::IPV6ADR;
static IPV4_LIST: DataType = st(Kind::List(&IPV4), Constraint::Max(4));
static IPV6_LIST: DataType = st(Kind::List(&IPV6), Constraint::Max(8));
static IF_FIELDS: [Field; 8] = [
    f(0, "Name", &NAME32, "M"),
    f(1, "IsOperational", &BOOL, "M"),
    f(2, "OffPremiseServicesReachableIPv4", &NBOOL, "M"),
    f(3, "OffPremiseServicesReachableIPv6", &NBOOL, "M"),
    f(4, "HardwareAddress", &HWADR, "M"),
    f(5, "IPv4Addresses", &IPV4_LIST, "M"),
    f(6, "IPv6Addresses", &IPV6_LIST, "M"),
    f(7, "Type", &IF_TYPE, "M"),
];
/// NetworkInterface (11.12.5.6).
pub static NETWORK_INTERFACE: StructDef = StructDef {
    name: "NetworkInterface",
    fields: &IF_FIELDS,
    fabric_scoped: false,
};
static IF: DataType = st(Kind::Struct(&NETWORK_INTERFACE), Constraint::All);
static IF_LIST: DataType = st(Kind::List(&IF), Constraint::Max(8));

static U16: DataType = t::UINT16;
static U32: DataType = t::UINT32;
static U64: DataType = t::UINT64;
static LOAD_FIELDS: [Field; 5] = [
    f(0, "CurrentSubscriptions", &U16, "M"),
    f(1, "CurrentSubscriptionsForFabric", &U16, "M"),
    f(2, "TotalSubscriptionsEstablished", &U32, "M"),
    f(3, "TotalInteractionModelMessagesSent", &U32, "M"),
    f(4, "TotalInteractionModelMessagesReceived", &U32, "M"),
];
/// DeviceLoadStruct (11.12.5.7).
pub static DEVICE_LOAD: StructDef = StructDef {
    name: "DeviceLoadStruct",
    fields: &LOAD_FIELDS,
    fabric_scoped: false,
};
static LOAD: DataType = st(Kind::Struct(&DEVICE_LOAD), Constraint::All);

static ATTRIBUTES: [AttributeDef; 10] = [
    AttributeDef::ro(attr::NETWORK_INTERFACES, "NetworkInterfaces", &IF_LIST, "M"),
    AttributeDef::ro(attr::REBOOT_COUNT, "RebootCount", &U16, "M").q(quality::NON_VOLATILE),
    AttributeDef::ro(attr::UP_TIME, "UpTime", &U64, "M").q(quality::CHANGES_OMITTED),
    AttributeDef::ro(
        attr::TOTAL_OPERATIONAL_HOURS,
        "TotalOperationalHours",
        &U32,
        "O",
    )
    .q(quality::CHANGES_OMITTED | quality::NON_VOLATILE),
    AttributeDef::ro(attr::BOOT_REASON, "BootReason", &BOOT, "O"),
    AttributeDef::ro(
        attr::ACTIVE_HARDWARE_FAULTS,
        "ActiveHardwareFaults",
        &HW_LIST,
        "O",
    ),
    AttributeDef::ro(
        attr::ACTIVE_RADIO_FAULTS,
        "ActiveRadioFaults",
        &RADIO_LIST,
        "O",
    ),
    AttributeDef::ro(
        attr::ACTIVE_NETWORK_FAULTS,
        "ActiveNetworkFaults",
        &NET_LIST,
        "O",
    ),
    AttributeDef::ro(
        attr::TEST_EVENT_TRIGGERS_ENABLED,
        "TestEventTriggersEnabled",
        &BOOL,
        "M",
    ),
    AttributeDef::ro(
        attr::DEVICE_LOAD_STATUS,
        "DeviceLoadStatus",
        &LOAD,
        "Rev >= v3",
    )
    .q(quality::CHANGES_OMITTED),
];

static KEY: DataType = st(Kind::OctStr, Constraint::Exact(16));
static TRIGGER_FIELDS: [Field; 2] = [
    f(0, "EnableKey", &KEY, "M"),
    f(1, "EventTrigger", &U64, "M"),
];
static SYSTIME: DataType = t::SYSTIME_MS;
static POSIX: DataType = t::POSIX_MS.nullable();
static SNAPSHOT_FIELDS: [Field; 2] = [
    f(0, "SystemTimeMs", &SYSTIME, "M"),
    f(1, "PosixTimeMs", &POSIX, "M"),
];
static U8: DataType = t::UINT8;
static COUNT: DataType = st(Kind::UInt(2), Constraint::Max(2048));
static PAYLOAD_REQUEST_FIELDS: [Field; 3] = [
    f(0, "EnableKey", &KEY, "M"),
    f(1, "Value", &U8, "M"),
    f(2, "Count", &COUNT, "M"),
];
static PAYLOAD: DataType = st(Kind::OctStr, Constraint::Max(2048));
static PAYLOAD_RESPONSE_FIELDS: [Field; 1] = [f(0, "Payload", &PAYLOAD, "M")];

static COMMANDS: [CommandDef; 5] = [
    CommandDef::request(
        cmd::TEST_EVENT_TRIGGER,
        "TestEventTrigger",
        Response::Status,
        &TRIGGER_FIELDS,
        "M",
    )
    .privilege(Privilege::Manage),
    CommandDef::request(
        cmd::TIME_SNAPSHOT,
        "TimeSnapshot",
        Response::Command(cmd::TIME_SNAPSHOT_RESPONSE),
        &[],
        "M",
    )
    .privilege(Privilege::Operate),
    CommandDef::response(
        cmd::TIME_SNAPSHOT_RESPONSE,
        "TimeSnapshotResponse",
        &SNAPSHOT_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::PAYLOAD_TEST_REQUEST,
        "PayloadTestRequest",
        Response::Command(cmd::PAYLOAD_TEST_RESPONSE),
        &PAYLOAD_REQUEST_FIELDS,
        "DMTEST",
    )
    .privilege(Privilege::Manage),
    CommandDef::response(
        cmd::PAYLOAD_TEST_RESPONSE,
        "PayloadTestResponse",
        &PAYLOAD_RESPONSE_FIELDS,
        "DMTEST",
    ),
];

static HW_CHANGE: [Field; 2] = [
    f(0, "Current", &HW_LIST, "M"),
    f(1, "Previous", &HW_LIST, "M"),
];
static RADIO_CHANGE: [Field; 2] = [
    f(0, "Current", &RADIO_LIST, "M"),
    f(1, "Previous", &RADIO_LIST, "M"),
];
static NET_CHANGE: [Field; 2] = [
    f(0, "Current", &NET_LIST, "M"),
    f(1, "Previous", &NET_LIST, "M"),
];
static BOOT_FIELDS: [Field; 1] = [f(0, "BootReason", &BOOT, "M")];

const fn event(id: u32, name: &'static str, fields: &'static [Field], c: &'static str) -> EventDef {
    EventDef {
        id,
        name,
        priority: Priority::Critical,
        read: Privilege::View,
        fabric_sensitive: false,
        fields,
        conformance: c,
    }
}

static EVENTS: [EventDef; 4] = [
    event(
        event::HARDWARE_FAULT_CHANGE,
        "HardwareFaultChange",
        &HW_CHANGE,
        "O",
    ),
    event(
        event::RADIO_FAULT_CHANGE,
        "RadioFaultChange",
        &RADIO_CHANGE,
        "O",
    ),
    event(
        event::NETWORK_FAULT_CHANGE,
        "NetworkFaultChange",
        &NET_CHANGE,
        "O",
    ),
    event(event::BOOT_REASON, "BootReason", &BOOT_FIELDS, "M"),
];

/// The cluster definition (11.12).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "GeneralDiagnostics",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// The optional attributes the node supports: all of them.
pub const OPTIONAL_ATTRIBUTES: [u32; 5] = [
    attr::TOTAL_OPERATIONAL_HOURS,
    attr::BOOT_REASON,
    attr::ACTIVE_HARDWARE_FAULTS,
    attr::ACTIVE_RADIO_FAULTS,
    attr::ACTIVE_NETWORK_FAULTS,
];

/// The events the node records: all of them.
pub const EVENTS_SUPPORTED: [u32; 4] = [
    event::HARDWARE_FAULT_CHANGE,
    event::RADIO_FAULT_CHANGE,
    event::NETWORK_FAULT_CHANGE,
    event::BOOT_REASON,
];

/// The FeatureMap: DataModelTest exactly when MaxPathsPerInvoke is above 1
/// (11.12.4.1).
pub fn feature_map(max_paths_per_invoke: u16) -> u32 {
    if max_paths_per_invoke > 1 {
        feature::DMTEST
    } else {
        0
    }
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn list(items: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(items.into_iter().map(Element::anonymous).collect())
}

fn enums(v: &[u8]) -> Value {
    list(v.iter().map(|x| Value::Unsigned((*x).into())))
}

/// HardwareAddress (11.12.5.6): 64 bits, a shorter address after two
/// zero bytes.
pub fn hardware_address(a: &[u8]) -> Vec<u8> {
    match a.len() {
        8 => a.to_vec(),
        6 => [&[0, 0][..], a].concat(),
        _ => vec![0; 8],
    }
}

fn interface(i: &NetworkInterface, operational: bool) -> Value {
    let nb = |b: Option<bool>| b.map_or(Value::Null, Value::Bool);
    let mut name = i.name.clone();
    while name.len() > 32 {
        name.pop();
    }
    Value::Structure(vec![
        ctx(0, Value::Utf8(name)),
        ctx(1, Value::Bool(operational)),
        ctx(2, nb(i.off_premise_ipv4)),
        ctx(3, nb(i.off_premise_ipv6)),
        ctx(4, Value::Bytes(hardware_address(&i.hardware_address))),
        ctx(
            5,
            list(i.ipv4.iter().take(4).map(|a| Value::Bytes(a.to_vec()))),
        ),
        ctx(
            6,
            list(
                i.ipv6
                    .iter()
                    .filter(|a| a[0] != 0xFF)
                    .take(8)
                    .map(|a| Value::Bytes(a.to_vec())),
            ),
        ),
        ctx(7, Value::Unsigned(i.kind as u64)),
    ])
}

/// The NetworkInterfaces value: an interface is operational when it is up,
/// it is the one the node advertises itself on, and the node has a fabric
/// to be operational in (11.12.5.6).
pub fn network_interfaces(c: &crate::core::NodeCore) -> Value {
    let d = &c.diagnostics;
    let commissioned = !c.fabrics.is_empty();
    list(d.interfaces.iter().take(8).map(|i| {
        let op = i.up && commissioned && i.name == d.matter_interface;
        interface(i, op)
    }))
}

/// A fault change event (11.12.8.1 to 11.12.8.3).
pub fn fault_event(
    kind: FaultKind,
    current: &[u8],
    previous: &[u8],
    timestamp: Timestamp,
) -> NewEvent {
    let id = match kind {
        FaultKind::Hardware => event::HARDWARE_FAULT_CHANGE,
        FaultKind::Radio => event::RADIO_FAULT_CHANGE,
        FaultKind::Network => event::NETWORK_FAULT_CHANGE,
    };
    NewEvent {
        priority: Priority::Critical,
        endpoint: super::ROOT,
        cluster: ID,
        event: id,
        timestamp,
        fabric: None,
        data: Value::Structure(vec![ctx(0, enums(current)), ctx(1, enums(previous))]),
    }
}

/// The attribute of a kind of fault.
pub fn fault_attribute(kind: FaultKind) -> u32 {
    match kind {
        FaultKind::Hardware => attr::ACTIVE_HARDWARE_FAULTS,
        FaultKind::Radio => attr::ACTIVE_RADIO_FAULTS,
        FaultKind::Network => attr::ACTIVE_NETWORK_FAULTS,
    }
}

/// The BootReason event (11.12.8.4).
pub fn boot_reason_event(reason: crate::diagnostics::BootReason, timestamp: Timestamp) -> NewEvent {
    NewEvent {
        priority: Priority::Critical,
        endpoint: super::ROOT,
        cluster: ID,
        event: event::BOOT_REASON,
        timestamp,
        fabric: None,
        data: Value::Structure(vec![ctx(0, Value::Unsigned(reason as u64))]),
    }
}

/// The General Diagnostics server.
pub struct GeneralDiagnostics {
    core: Shared,
}

impl GeneralDiagnostics {
    /// A server over the node core.
    pub fn new(core: Shared) -> Self {
        Self { core }
    }
}

fn ms(t: Timestamp) -> u64 {
    match t {
        Timestamp::System(ms) | Timestamp::Posix(ms) => ms,
    }
}

impl ClusterServer for GeneralDiagnostics {
    fn read(&self, req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        let c = lock(&self.core);
        let d = &c.diagnostics;
        let now = c.now();
        Ok(match attribute {
            attr::NETWORK_INTERFACES => network_interfaces(&c),
            attr::REBOOT_COUNT => Value::Unsigned(d.reboot_count.into()),
            // The engine's event clock: System Time (11.12.6.3).
            attr::UP_TIME => Value::Unsigned(ms(req.now) / 1000),
            attr::TOTAL_OPERATIONAL_HOURS => Value::Unsigned(d.operational_hours(now).into()),
            attr::BOOT_REASON => Value::Unsigned(d.config.boot_reason as u64),
            attr::ACTIVE_HARDWARE_FAULTS => enums(&d.faults.hardware),
            attr::ACTIVE_RADIO_FAULTS => enums(&d.faults.radio),
            attr::ACTIVE_NETWORK_FAULTS => enums(&d.faults.network),
            attr::TEST_EVENT_TRIGGERS_ENABLED => Value::Bool(d.config.triggers_enabled()),
            attr::DEVICE_LOAD_STATUS => {
                let l = &d.load;
                let fabric = req.accessing().fabric().unwrap_or(0);
                let clamp = |n: usize| u16::try_from(n).unwrap_or(u16::MAX);
                let for_fabric = if fabric == 0 {
                    0
                } else {
                    l.subscriptions.iter().filter(|f| **f == fabric).count()
                };
                Value::Structure(vec![
                    ctx(0, Value::Unsigned(clamp(l.subscriptions.len()).into())),
                    ctx(1, Value::Unsigned(clamp(for_fabric).into())),
                    ctx(2, Value::Unsigned(l.established.into())),
                    ctx(3, Value::Unsigned(l.sent.into())),
                    ctx(4, Value::Unsigned(l.received.into())),
                ])
            }
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn invoke(&mut self, req: &mut Request<'_>, command: u32, fv: &Value) -> Invoked {
        let status = |s: Status| Invoked::Status(StatusIB::new(s));
        let c = &mut *lock(&self.core);
        let d = &mut c.diagnostics;
        let key_ok = || {
            let key = fields::bytes(fv, 0).unwrap_or_default();
            // All zeroes is no key; a key the node is not configured with
            // does not match (11.12.7.1).
            d.config.triggers_enabled() && key == d.config.test_enable_key
        };
        match command {
            cmd::TEST_EVENT_TRIGGER => {
                if !key_ok() {
                    return status(Status::CONSTRAINT_ERROR);
                }
                let trigger = fields::uint(fv, 1).unwrap_or(0);
                if !d.config.test_triggers.contains(&trigger) {
                    return status(Status::INVALID_COMMAND);
                }
                d.triggers.push(trigger);
                status(Status::SUCCESS)
            }
            cmd::TIME_SNAPSHOT => {
                // PosixTimeMs is null exactly when the node has no UTC:
                // without the Time Synchronization cluster, or with its
                // UTCTime null (11.12.7.3).
                let sys = ms(req.now);
                let posix = c
                    .time_sync
                    .as_ref()
                    .and_then(|t| t.posix_ms(sys))
                    .map_or(Value::Null, Value::Unsigned);
                Invoked::Response(
                    cmd::TIME_SNAPSHOT_RESPONSE,
                    Value::Structure(vec![ctx(0, Value::Unsigned(sys)), ctx(1, posix)]),
                )
            }
            cmd::PAYLOAD_TEST_REQUEST => {
                if !key_ok() {
                    return status(Status::CONSTRAINT_ERROR);
                }
                let value = fields::uint(fv, 1)
                    .and_then(|v| u8::try_from(v).ok())
                    .unwrap_or(0);
                let count = fields::uint(fv, 2).unwrap_or(0) as usize;
                // A response too large for a message becomes
                // RESOURCE_EXHAUSTED in the engine (11.12.7.4).
                Invoked::Response(
                    cmd::PAYLOAD_TEST_RESPONSE,
                    Value::Structure(vec![ctx(0, Value::Bytes(vec![value; count]))]),
                )
            }
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }
}
