//! Information blocks of chapter 10 (10.6.3 to 10.6.16).

use weft_tlv::{Tag, Value, Writer};

use crate::DecodeError;
use crate::codec::{Fields, U8, U16, U32, U64, ctx};
use crate::path::{AttributePath, ClusterPath, CommandPath, EventPath};
use crate::status::StatusIB;

/// DataVersionFilterIB (10.6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataVersionFilter {
    /// The cluster instance; SHALL be concrete (8.9.2.10).
    pub path: ClusterPath,
    /// The data version the client holds.
    pub data_version: u32,
}

impl DataVersionFilter {
    pub(crate) fn write(&self, tag: Tag, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.start_structure(tag)?;
        self.path.write(ctx(0), w)?;
        w.unsigned(ctx(1), self.data_version.into())?;
        w.end_container()
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, DecodeError> {
        let f = Fields::structure(v, "DataVersionFilterIB")?;
        Ok(Self {
            path: ClusterPath::from_value(f.required(0, "DataVersionFilterIB.Path")?)?,
            data_version: f.uint_req(1, U32, "DataVersionFilterIB.DataVersion")? as u32,
        })
    }
}

/// AttributeDataIB (10.6.4).
#[derive(Clone, Debug, PartialEq)]
pub struct AttributeData {
    /// DataVersion of the cluster instance.
    pub data_version: Option<u32>,
    /// The path; Cluster and Attribute SHALL be present (10.6.4.2).
    pub path: AttributePath,
    /// The value, encoded per the attribute's schema.
    pub data: Value,
}

impl AttributeData {
    pub(crate) fn write(&self, tag: Tag, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.start_structure(tag)?;
        if let Some(v) = self.data_version {
            w.unsigned(ctx(0), v.into())?;
        }
        self.path.write(ctx(1), w)?;
        self.data.write(ctx(2), w)?;
        w.end_container()
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, DecodeError> {
        let f = Fields::structure(v, "AttributeDataIB")?;
        let path = AttributePath::from_value(f.required(1, "AttributeDataIB.Path")?)?;
        // CORE-10.6.4.2-001: Attribute and Cluster SHALL always be present.
        // Under tag compression they may come from the anchor path, so the
        // check waits for resolution in that case.
        if !path.enable_tag_compression && (path.cluster.is_none() || path.attribute.is_none()) {
            return Err(DecodeError::Invalid(
                "AttributeDataIB path without Cluster and Attribute",
            ));
        }
        Ok(Self {
            data_version: f
                .uint(0, U32, "AttributeDataIB.DataVersion")?
                .map(|v| v as u32),
            path,
            data: f.required(2, "AttributeDataIB.Data")?.clone(),
        })
    }
}

/// AttributeStatusIB (10.6.16).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttributeStatus {
    /// The concrete path the status is for.
    pub path: AttributePath,
    /// The status.
    pub status: StatusIB,
}

impl AttributeStatus {
    pub(crate) fn write(&self, tag: Tag, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.start_structure(tag)?;
        self.path.write(ctx(0), w)?;
        self.status.write(ctx(1), w)?;
        w.end_container()
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, DecodeError> {
        let f = Fields::structure(v, "AttributeStatusIB")?;
        Ok(Self {
            path: AttributePath::from_value(f.required(0, "AttributeStatusIB.Path")?)?,
            status: StatusIB::from_value(f.required(1, "AttributeStatusIB.Status")?)?,
        })
    }
}

/// AttributeReportIB (10.6.5): exactly one of a status or data (8.9.2.9).
#[derive(Clone, Debug, PartialEq)]
pub enum AttributeReport {
    /// AttributeStatus.
    Status(AttributeStatus),
    /// AttributeData.
    Data(AttributeData),
}

impl AttributeReport {
    pub(crate) fn write(&self, tag: Tag, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.start_structure(tag)?;
        match self {
            Self::Status(s) => s.write(ctx(0), w)?,
            Self::Data(d) => d.write(ctx(1), w)?,
        }
        w.end_container()
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, DecodeError> {
        let f = Fields::structure(v, "AttributeReportIB")?;
        match (f.get(0), f.get(1)) {
            (Some(s), None) => Ok(Self::Status(AttributeStatus::from_value(s)?)),
            (None, Some(d)) => Ok(Self::Data(AttributeData::from_value(d)?)),
            _ => Err(DecodeError::Invalid(
                "AttributeReportIB needs exactly one field",
            )),
        }
    }
}

/// EventFilterIB (10.6.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventFilter {
    /// Node; `None` is the server's own node.
    pub node: Option<u64>,
    /// The lowest event number wanted.
    pub event_min: u64,
}

impl EventFilter {
    pub(crate) fn write(&self, tag: Tag, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.start_structure(tag)?;
        if let Some(n) = self.node {
            w.unsigned(ctx(0), n)?;
        }
        w.unsigned(ctx(1), self.event_min)?;
        w.end_container()
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, DecodeError> {
        let f = Fields::structure(v, "EventFilterIB")?;
        Ok(Self {
            node: f.uint(0, U64, "EventFilterIB.Node")?,
            event_min: f.uint_req(1, U64, "EventFilterIB.EventMin")?,
        })
    }
}

/// Event priority (7.14).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Priority {
    /// DEBUG (0).
    Debug = 0,
    /// INFO (1).
    Info = 1,
    /// CRITICAL (2).
    Critical = 2,
}

impl Priority {
    /// The priority with this wire value.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Debug),
            1 => Some(Self::Info),
            2 => Some(Self::Critical),
            _ => None,
        }
    }
}

/// The timestamp of an EventDataIB: exactly one of four tags (10.6.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventTimestamp {
    /// EpochTimestamp: UTC, milliseconds since the Matter epoch (posix-ms).
    Epoch(u64),
    /// SystemTimestamp: milliseconds since boot (systime-ms).
    System(u64),
    /// DeltaEpochTimestamp: same units as Epoch, relative to the prior event
    /// in the stream (CORE-10.6.9.1-002).
    DeltaEpoch(u64),
    /// DeltaSystemTimestamp: same units as System, relative to the prior
    /// event (CORE-10.6.9.2-002).
    DeltaSystem(u64),
}

/// EventDataIB (10.6.9).
#[derive(Clone, Debug, PartialEq)]
pub struct EventData {
    /// The event's path. In a report it may be compressed (10.7.3.1).
    pub path: EventPath,
    /// EventNumber; may be omitted when exactly one greater than the
    /// previous event's (10.7.3.1).
    pub event_number: Option<u64>,
    /// Priority.
    pub priority: Priority,
    /// The timestamp.
    pub timestamp: EventTimestamp,
    /// The event's payload: a structure, empty when the event defines no
    /// fields (CORE-10.6.9.3-002).
    pub data: Value,
}

impl EventData {
    pub(crate) fn write(&self, tag: Tag, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.start_structure(tag)?;
        self.path.write(ctx(0), w)?;
        if let Some(n) = self.event_number {
            w.unsigned(ctx(1), n)?;
        }
        w.unsigned(ctx(2), self.priority as u64)?;
        // CORE-10.6.9.1-001 / CORE-10.6.9.2-001: with a delta tag present,
        // all other timestamp tags are omitted; the enum makes it one of four.
        match self.timestamp {
            EventTimestamp::Epoch(t) => w.unsigned(ctx(3), t)?,
            EventTimestamp::System(t) => w.unsigned(ctx(4), t)?,
            EventTimestamp::DeltaEpoch(t) => w.unsigned(ctx(5), t)?,
            EventTimestamp::DeltaSystem(t) => w.unsigned(ctx(6), t)?,
        }
        self.data.write(ctx(7), w)?;
        w.end_container()
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, DecodeError> {
        let f = Fields::structure(v, "EventDataIB")?;
        let ts = [
            f.uint(3, U64, "EventDataIB.EpochTimestamp")?
                .map(EventTimestamp::Epoch),
            f.uint(4, U64, "EventDataIB.SystemTimestamp")?
                .map(EventTimestamp::System),
            f.uint(5, U64, "EventDataIB.DeltaEpochTimestamp")?
                .map(EventTimestamp::DeltaEpoch),
            f.uint(6, U64, "EventDataIB.DeltaSystemTimestamp")?
                .map(EventTimestamp::DeltaSystem),
        ];
        let mut present = ts.iter().flatten();
        let timestamp = *present
            .next()
            .ok_or(DecodeError::Missing("EventDataIB timestamp"))?;
        if present.next().is_some() {
            return Err(DecodeError::Invalid(
                "EventDataIB with more than one timestamp",
            ));
        }
        let p = f.uint_req(2, U8, "EventDataIB.Priority")? as u8;
        Ok(Self {
            path: EventPath::from_value(f.required(0, "EventDataIB.Path")?)?,
            event_number: f.uint(1, U64, "EventDataIB.EventNumber")?,
            priority: Priority::from_u8(p)
                .ok_or(DecodeError::OutOfRange("EventDataIB.Priority"))?,
            timestamp,
            data: f.required(7, "EventDataIB.Data")?.clone(),
        })
    }
}

/// EventStatusIB (10.6.15).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventStatus {
    /// The concrete path the status is for.
    pub path: EventPath,
    /// The status.
    pub status: StatusIB,
}

impl EventStatus {
    pub(crate) fn write(&self, tag: Tag, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.start_structure(tag)?;
        self.path.write(ctx(0), w)?;
        self.status.write(ctx(1), w)?;
        w.end_container()
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, DecodeError> {
        let f = Fields::structure(v, "EventStatusIB")?;
        Ok(Self {
            path: EventPath::from_value(f.required(0, "EventStatusIB.Path")?)?,
            status: StatusIB::from_value(f.required(1, "EventStatusIB.Status")?)?,
        })
    }
}

/// EventReportIB (10.6.10): exactly one of a status or data (8.9.3.5).
#[derive(Clone, Debug, PartialEq)]
pub enum EventReport {
    /// EventStatus.
    Status(EventStatus),
    /// EventData.
    Data(EventData),
}

impl EventReport {
    pub(crate) fn write(&self, tag: Tag, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.start_structure(tag)?;
        match self {
            Self::Status(s) => s.write(ctx(0), w)?,
            Self::Data(d) => d.write(ctx(1), w)?,
        }
        w.end_container()
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, DecodeError> {
        let f = Fields::structure(v, "EventReportIB")?;
        match (f.get(0), f.get(1)) {
            (Some(s), None) => Ok(Self::Status(EventStatus::from_value(s)?)),
            (None, Some(d)) => Ok(Self::Data(EventData::from_value(d)?)),
            _ => Err(DecodeError::Invalid(
                "EventReportIB needs exactly one field",
            )),
        }
    }
}

/// Resolves the compressions of the EventReports list of one Report Data
/// action (10.7.3.1): path tags taken from the previous path, an omitted
/// EventNumber one more than the previous, and delta timestamps.
#[derive(Clone, Debug, Default)]
pub struct EventReportTracker {
    path: Option<EventPath>,
    number: Option<u64>,
    epoch: Option<u64>,
    system: Option<u64>,
}

impl EventReportTracker {
    /// A tracker for a new action.
    pub fn new() -> Self {
        Self::default()
    }

    /// Resolves one EventDataIB in place: afterwards its path carries every
    /// tag the anchor gave, its number is present and its timestamp is
    /// absolute. Fails when a compressed field has nothing to come from.
    pub fn resolve(&mut self, e: &mut EventData) -> Result<(), DecodeError> {
        // CORE-10.7.3.1-002: compression applies only to Node, Endpoint,
        // Cluster and Event.
        if let Some(a) = self.path {
            e.path.node = e.path.node.or(a.node);
            e.path.endpoint = e.path.endpoint.or(a.endpoint);
            e.path.cluster = e.path.cluster.or(a.cluster);
            e.path.event = e.path.event.or(a.event);
        }
        self.path = Some(e.path);
        let n = match (e.event_number, self.number) {
            (Some(n), _) => n,
            (None, Some(prev)) => prev
                .checked_add(1)
                .ok_or(DecodeError::OutOfRange("EventNumber"))?,
            (None, None) => return Err(DecodeError::Missing("EventDataIB.EventNumber")),
        };
        e.event_number = Some(n);
        self.number = Some(n);
        e.timestamp = match e.timestamp {
            EventTimestamp::Epoch(t) => {
                self.epoch = Some(t);
                EventTimestamp::Epoch(t)
            }
            EventTimestamp::System(t) => {
                self.system = Some(t);
                EventTimestamp::System(t)
            }
            EventTimestamp::DeltaEpoch(d) => {
                let t = self
                    .epoch
                    .ok_or(DecodeError::Missing("prior EpochTimestamp"))?
                    .checked_add(d)
                    .ok_or(DecodeError::OutOfRange("DeltaEpochTimestamp"))?;
                self.epoch = Some(t);
                EventTimestamp::Epoch(t)
            }
            EventTimestamp::DeltaSystem(d) => {
                let t = self
                    .system
                    .ok_or(DecodeError::Missing("prior SystemTimestamp"))?
                    .checked_add(d)
                    .ok_or(DecodeError::OutOfRange("DeltaSystemTimestamp"))?;
                self.system = Some(t);
                EventTimestamp::System(t)
            }
        };
        Ok(())
    }
}

/// CommandDataIB (10.6.12).
#[derive(Clone, Debug, PartialEq)]
pub struct CommandData {
    /// The command's path.
    pub path: CommandPath,
    /// The arguments: a structure with each argument under its field ID
    /// (CORE-10.6.12.1-003). May be omitted when there are none.
    pub fields: Option<Value>,
    /// CommandRef, correlating responses with requests (10.6.12.2).
    pub command_ref: Option<u16>,
}

impl CommandData {
    pub(crate) fn write(&self, tag: Tag, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.start_structure(tag)?;
        self.path.write(ctx(0), w)?;
        if let Some(v) = &self.fields {
            v.write(ctx(1), w)?;
        }
        if let Some(r) = self.command_ref {
            w.unsigned(ctx(2), r.into())?;
        }
        w.end_container()
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, DecodeError> {
        let f = Fields::structure(v, "CommandDataIB")?;
        let fields = match f.get(1) {
            None => None,
            Some(s @ Value::Structure(_)) => Some(s.clone()),
            // CORE-10.6.12.1-003: the arguments are a TLV structure.
            Some(_) => return Err(DecodeError::WrongType("CommandDataIB.CommandFields")),
        };
        Ok(Self {
            path: CommandPath::from_value(f.required(0, "CommandDataIB.CommandPath")?)?,
            fields,
            command_ref: f
                .uint(2, U16, "CommandDataIB.CommandRef")?
                .map(|v| v as u16),
        })
    }
}

/// CommandStatusIB (10.6.14).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommandStatus {
    /// The concrete path the status is for.
    pub path: CommandPath,
    /// The status.
    pub status: StatusIB,
    /// CommandRef from the request (10.6.14.1).
    pub command_ref: Option<u16>,
}

impl CommandStatus {
    pub(crate) fn write(&self, tag: Tag, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.start_structure(tag)?;
        self.path.write(ctx(0), w)?;
        self.status.write(ctx(1), w)?;
        if let Some(r) = self.command_ref {
            w.unsigned(ctx(2), r.into())?;
        }
        w.end_container()
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, DecodeError> {
        let f = Fields::structure(v, "CommandStatusIB")?;
        Ok(Self {
            path: CommandPath::from_value(f.required(0, "CommandStatusIB.CommandPath")?)?,
            status: StatusIB::from_value(f.required(1, "CommandStatusIB.Status")?)?,
            command_ref: f
                .uint(2, U16, "CommandStatusIB.CommandRef")?
                .map(|v| v as u16),
        })
    }
}

/// InvokeResponseIB (10.6.13): exactly one of a command or a status
/// (8.9.4.4).
#[derive(Clone, Debug, PartialEq)]
pub enum InvokeResponse {
    /// A response command.
    Command(CommandData),
    /// A status.
    Status(CommandStatus),
}

impl InvokeResponse {
    /// The CommandRef of the response.
    pub fn command_ref(&self) -> Option<u16> {
        match self {
            Self::Command(c) => c.command_ref,
            Self::Status(s) => s.command_ref,
        }
    }

    pub(crate) fn write(&self, tag: Tag, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.start_structure(tag)?;
        match self {
            Self::Command(c) => c.write(ctx(0), w)?,
            Self::Status(s) => s.write(ctx(1), w)?,
        }
        w.end_container()
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, DecodeError> {
        let f = Fields::structure(v, "InvokeResponseIB")?;
        match (f.get(0), f.get(1)) {
            (Some(c), None) => Ok(Self::Command(CommandData::from_value(c)?)),
            (None, Some(s)) => Ok(Self::Status(CommandStatus::from_value(s)?)),
            _ => Err(DecodeError::Invalid(
                "InvokeResponseIB needs exactly one field",
            )),
        }
    }
}
