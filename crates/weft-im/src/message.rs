//! Interaction Model messages (10.2, 10.7).

use weft_tlv::{Element, Tag, Value, Writer};

use crate::DecodeError;
use crate::codec::{Fields, U8, U16, U32, ctx, each};
use crate::ib::{
    AttributeData, AttributeReport, AttributeStatus, CommandData, DataVersionFilter, EventFilter,
    EventReport, InvokeResponse,
};
use crate::path::{AttributePath, EventPath};
use crate::status::Status;

/// The InteractionModelRevision Weft sends: the highest revision in the
/// 8.1.1 revision history of Matter 1.6.1.
pub const INTERACTION_MODEL_REVISION: u8 = 13;

/// The context tag of InteractionModelRevision in every action message
/// (10.2.2.2).
pub const REVISION_TAG: u8 = 0xFF;

/// Protocol opcodes of PROTOCOL_ID_INTERACTION_MODEL (10.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Opcode {
    /// Status Response.
    StatusResponse = 0x01,
    /// Read Request.
    ReadRequest = 0x02,
    /// Subscribe Request.
    SubscribeRequest = 0x03,
    /// Subscribe Response.
    SubscribeResponse = 0x04,
    /// Report Data.
    ReportData = 0x05,
    /// Write Request.
    WriteRequest = 0x06,
    /// Write Response.
    WriteResponse = 0x07,
    /// Invoke Request.
    InvokeRequest = 0x08,
    /// Invoke Response.
    InvokeResponse = 0x09,
    /// Timed Request.
    TimedRequest = 0x0A,
}

impl Opcode {
    /// The opcode with this value.
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0x01 => Self::StatusResponse,
            0x02 => Self::ReadRequest,
            0x03 => Self::SubscribeRequest,
            0x04 => Self::SubscribeResponse,
            0x05 => Self::ReportData,
            0x06 => Self::WriteRequest,
            0x07 => Self::WriteResponse,
            0x08 => Self::InvokeRequest,
            0x09 => Self::InvokeResponse,
            0x0A => Self::TimedRequest,
            _ => return None,
        })
    }
}

/// An action message: its opcode and payload codec.
pub trait ActionMessage: Sized {
    /// The message's opcode.
    const OPCODE: Opcode;

    /// Writes the message's own fields into an open anonymous structure.
    fn write_fields(&self, w: &mut Writer) -> Result<(), weft_tlv::Error>;

    /// Reads the message's own fields.
    fn read_fields(f: &Fields<'_>) -> Result<Self, DecodeError>;

    /// Encodes the message payload, with InteractionModelRevision
    /// (CORE-10.2.2.2-001).
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        let r: Result<Vec<u8>, weft_tlv::Error> = (|| {
            w.start_structure(Tag::Anonymous)?;
            self.write_fields(&mut w)?;
            w.unsigned(ctx(REVISION_TAG), INTERACTION_MODEL_REVISION.into())?;
            w.end_container()?;
            core::mem::take(&mut w).finish()
        })();
        // Every field is written by this crate in a valid shape; the writer
        // can only fail on a misuse of its API.
        r.expect("IM message encodes")
    }

    /// Decodes a message payload. The payload SHALL carry
    /// InteractionModelRevision (CORE-10.2.2.2-001); its value is not
    /// otherwise checked, since a peer may be certified to any revision.
    fn decode(payload: &[u8]) -> Result<Self, DecodeError> {
        let e = Element::decode(payload)?;
        if e.tag != Tag::Anonymous {
            return Err(DecodeError::Invalid("message payload is not anonymous"));
        }
        let f = Fields::structure(&e.value, "message")?;
        f.uint_req(REVISION_TAG, U8, "InteractionModelRevision")?;
        Self::read_fields(&f)
    }
}

/// The InteractionModelRevision a payload carries, if it has one, as an
/// [`effective_revision`].
pub fn peer_revision(payload: &[u8]) -> Option<u8> {
    let e = Element::decode(payload).ok()?;
    let f = Fields::structure(&e.value, "message").ok()?;
    f.uint(REVISION_TAG, U8, "InteractionModelRevision")
        .ok()?
        .map(|v| effective_revision(v as u8))
}

/// The revision to compare against the 8.1.1 history: Matter 1.0 sent
/// revision 1, which SHALL be considered equivalent to revision 10
/// (CORE-8.1.1-001).
pub fn effective_revision(revision: u8) -> u8 {
    if revision == 1 { 10 } else { revision }
}

fn write_array<T>(
    w: &mut Writer,
    tag: u8,
    items: &[T],
    f: impl Fn(&T, Tag, &mut Writer) -> Result<(), weft_tlv::Error>,
) -> Result<(), weft_tlv::Error> {
    w.start_array(ctx(tag))?;
    for i in items {
        f(i, Tag::Anonymous, w)?;
    }
    w.end_container()
}

/// StatusResponseMessage (10.7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusResponse {
    /// The status.
    pub status: Status,
}

impl ActionMessage for StatusResponse {
    const OPCODE: Opcode = Opcode::StatusResponse;

    fn write_fields(&self, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.unsigned(ctx(0), self.status.0.into())
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            status: Status(f.uint_req(0, U8, "StatusResponse.Status")? as u8),
        })
    }
}

/// ReadRequestMessage (10.7.2).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReadRequest {
    /// AttributeRequests; absent is empty (CORE-10.7.2.1-001).
    pub attribute_requests: Vec<AttributePath>,
    /// EventRequests; absent is empty (CORE-10.7.2.2-001).
    pub event_requests: Vec<EventPath>,
    /// EventFilters; absent is empty (CORE-10.7.2.3-001).
    pub event_filters: Vec<EventFilter>,
    /// FabricFiltered.
    pub fabric_filtered: bool,
    /// DataVersionFilters; absent is empty (CORE-10.7.2.4-001).
    pub data_version_filters: Vec<DataVersionFilter>,
}

impl ActionMessage for ReadRequest {
    const OPCODE: Opcode = Opcode::ReadRequest;

    fn write_fields(&self, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        if !self.attribute_requests.is_empty() {
            write_array(w, 0, &self.attribute_requests, |p, t, w| p.write(t, w))?;
        }
        if !self.event_requests.is_empty() {
            write_array(w, 1, &self.event_requests, |p, t, w| p.write(t, w))?;
        }
        if !self.event_filters.is_empty() {
            write_array(w, 2, &self.event_filters, |p, t, w| p.write(t, w))?;
        }
        w.bool(ctx(3), self.fabric_filtered)?;
        if !self.data_version_filters.is_empty() {
            write_array(w, 4, &self.data_version_filters, |p, t, w| p.write(t, w))?;
        }
        Ok(())
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            attribute_requests: each(f.array(0, "AttributeRequests")?, AttributePath::from_value)?,
            event_requests: each(f.array(1, "EventRequests")?, EventPath::from_value)?,
            event_filters: each(f.array(2, "EventFilters")?, EventFilter::from_value)?,
            fabric_filtered: f
                .boolean(3, "FabricFiltered")?
                .ok_or(DecodeError::Missing("FabricFiltered"))?,
            data_version_filters: each(
                f.array(4, "DataVersionFilters")?,
                DataVersionFilter::from_value,
            )?,
        })
    }
}

/// ReportDataMessage (10.7.3).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReportData {
    /// SubscriptionID, in a Subscribe interaction.
    pub subscription_id: Option<u32>,
    /// AttributeReports.
    pub attribute_reports: Vec<AttributeReport>,
    /// EventReports.
    pub event_reports: Vec<EventReport>,
    /// MoreChunkedMessages.
    pub more_chunked_messages: bool,
    /// SuppressResponse.
    pub suppress_response: bool,
}

impl ActionMessage for ReportData {
    const OPCODE: Opcode = Opcode::ReportData;

    fn write_fields(&self, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        if let Some(id) = self.subscription_id {
            w.unsigned(ctx(0), id.into())?;
        }
        if !self.attribute_reports.is_empty() {
            write_array(w, 1, &self.attribute_reports, |r, t, w| r.write(t, w))?;
        }
        if !self.event_reports.is_empty() {
            write_array(w, 2, &self.event_reports, |r, t, w| r.write(t, w))?;
        }
        if self.more_chunked_messages {
            w.bool(ctx(3), true)?;
        }
        // CORE-10.7.3-004: with more chunks to come, SuppressResponse is
        // false, so the receiver acknowledges each chunk.
        if self.suppress_response && !self.more_chunked_messages {
            w.bool(ctx(4), true)?;
        }
        Ok(())
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            subscription_id: f.uint(0, U32, "SubscriptionID")?.map(|v| v as u32),
            attribute_reports: each(f.array(1, "AttributeReports")?, AttributeReport::from_value)?,
            event_reports: each(f.array(2, "EventReports")?, EventReport::from_value)?,
            more_chunked_messages: f.boolean(3, "MoreChunkedMessages")?.unwrap_or(false),
            suppress_response: f.boolean(4, "SuppressResponse")?.unwrap_or(false),
        })
    }
}

/// SubscribeRequestMessage (10.7.4).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SubscribeRequest {
    /// KeepSubscriptions.
    pub keep_subscriptions: bool,
    /// MinIntervalFloor, seconds.
    pub min_interval_floor: u16,
    /// MaxIntervalCeiling, seconds.
    pub max_interval_ceiling: u16,
    /// AttributeRequests.
    pub attribute_requests: Vec<AttributePath>,
    /// EventRequests.
    pub event_requests: Vec<EventPath>,
    /// EventFilters; only sent with EventRequests.
    pub event_filters: Vec<EventFilter>,
    /// FabricFiltered.
    pub fabric_filtered: bool,
    /// DataVersionFilters; only sent with AttributeRequests.
    pub data_version_filters: Vec<DataVersionFilter>,
}

impl ActionMessage for SubscribeRequest {
    const OPCODE: Opcode = Opcode::SubscribeRequest;

    fn write_fields(&self, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.bool(ctx(0), self.keep_subscriptions)?;
        w.unsigned(ctx(1), self.min_interval_floor.into())?;
        w.unsigned(ctx(2), self.max_interval_ceiling.into())?;
        if !self.attribute_requests.is_empty() {
            write_array(w, 3, &self.attribute_requests, |p, t, w| p.write(t, w))?;
        }
        if !self.event_requests.is_empty() {
            write_array(w, 4, &self.event_requests, |p, t, w| p.write(t, w))?;
            if !self.event_filters.is_empty() {
                write_array(w, 5, &self.event_filters, |p, t, w| p.write(t, w))?;
            }
        }
        w.bool(ctx(7), self.fabric_filtered)?;
        if !self.attribute_requests.is_empty() && !self.data_version_filters.is_empty() {
            write_array(w, 8, &self.data_version_filters, |p, t, w| p.write(t, w))?;
        }
        Ok(())
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            keep_subscriptions: f
                .boolean(0, "KeepSubscriptions")?
                .ok_or(DecodeError::Missing("KeepSubscriptions"))?,
            min_interval_floor: f.uint_req(1, U16, "MinIntervalFloor")? as u16,
            max_interval_ceiling: f.uint_req(2, U16, "MaxIntervalCeiling")? as u16,
            attribute_requests: each(f.array(3, "AttributeRequests")?, AttributePath::from_value)?,
            event_requests: each(f.array(4, "EventRequests")?, EventPath::from_value)?,
            event_filters: each(f.array(5, "EventFilters")?, EventFilter::from_value)?,
            fabric_filtered: f
                .boolean(7, "FabricFiltered")?
                .ok_or(DecodeError::Missing("FabricFiltered"))?,
            data_version_filters: each(
                f.array(8, "DataVersionFilters")?,
                DataVersionFilter::from_value,
            )?,
        })
    }
}

/// SubscribeResponseMessage (10.7.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubscribeResponse {
    /// SubscriptionID.
    pub subscription_id: u32,
    /// The final MaxInterval, seconds.
    pub max_interval: u16,
}

impl ActionMessage for SubscribeResponse {
    const OPCODE: Opcode = Opcode::SubscribeResponse;

    fn write_fields(&self, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.unsigned(ctx(0), self.subscription_id.into())?;
        w.unsigned(ctx(2), self.max_interval.into())
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            subscription_id: f.uint_req(0, U32, "SubscriptionID")? as u32,
            max_interval: f.uint_req(2, U16, "MaxInterval")? as u16,
        })
    }
}

/// WriteRequestMessage (10.7.6).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WriteRequest {
    /// SuppressResponse.
    pub suppress_response: bool,
    /// TimedRequest.
    pub timed_request: bool,
    /// WriteRequests.
    pub write_requests: Vec<AttributeData>,
    /// MoreChunkedMessages.
    pub more_chunked_messages: bool,
}

impl ActionMessage for WriteRequest {
    const OPCODE: Opcode = Opcode::WriteRequest;

    fn write_fields(&self, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        // CORE-10.7.6.1-001: with more chunks, SuppressResponse is false.
        if self.suppress_response && !self.more_chunked_messages {
            w.bool(ctx(0), true)?;
        }
        w.bool(ctx(1), self.timed_request)?;
        write_array(w, 2, &self.write_requests, |d, t, w| d.write(t, w))?;
        if self.more_chunked_messages {
            w.bool(ctx(3), true)?;
        }
        Ok(())
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            suppress_response: f.boolean(0, "SuppressResponse")?.unwrap_or(false),
            timed_request: f
                .boolean(1, "TimedRequest")?
                .ok_or(DecodeError::Missing("TimedRequest"))?,
            write_requests: each(
                Some(
                    f.array(2, "WriteRequests")?
                        .ok_or(DecodeError::Missing("WriteRequests"))?,
                ),
                AttributeData::from_value,
            )?,
            more_chunked_messages: f.boolean(3, "MoreChunkedMessages")?.unwrap_or(false),
        })
    }
}

/// WriteResponseMessage (10.7.7).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WriteResponse {
    /// WriteResponses.
    pub write_responses: Vec<AttributeStatus>,
}

impl ActionMessage for WriteResponse {
    const OPCODE: Opcode = Opcode::WriteResponse;

    fn write_fields(&self, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        write_array(w, 0, &self.write_responses, |s, t, w| s.write(t, w))
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            write_responses: each(f.array(0, "WriteResponses")?, AttributeStatus::from_value)?,
        })
    }
}

/// TimedRequestMessage (10.7.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimedRequest {
    /// Timeout, milliseconds.
    pub timeout_ms: u16,
}

impl ActionMessage for TimedRequest {
    const OPCODE: Opcode = Opcode::TimedRequest;

    fn write_fields(&self, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.unsigned(ctx(0), self.timeout_ms.into())
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            timeout_ms: f.uint_req(0, U16, "Timeout")? as u16,
        })
    }
}

/// InvokeRequestMessage (10.7.9).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct InvokeRequest {
    /// SuppressResponse.
    pub suppress_response: bool,
    /// TimedRequest.
    pub timed_request: bool,
    /// InvokeRequests.
    pub invoke_requests: Vec<CommandData>,
}

impl ActionMessage for InvokeRequest {
    const OPCODE: Opcode = Opcode::InvokeRequest;

    fn write_fields(&self, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.bool(ctx(0), self.suppress_response)?;
        w.bool(ctx(1), self.timed_request)?;
        write_array(w, 2, &self.invoke_requests, |c, t, w| c.write(t, w))
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            suppress_response: f
                .boolean(0, "SuppressResponse")?
                .ok_or(DecodeError::Missing("SuppressResponse"))?,
            timed_request: f
                .boolean(1, "TimedRequest")?
                .ok_or(DecodeError::Missing("TimedRequest"))?,
            invoke_requests: each(
                Some(
                    f.array(2, "InvokeRequests")?
                        .ok_or(DecodeError::Missing("InvokeRequests"))?,
                ),
                CommandData::from_value,
            )?,
        })
    }
}

/// InvokeResponseMessage (10.7.10).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct InvokeResponseMessage {
    /// SuppressResponse; has no effect (8.8.3.1).
    pub suppress_response: bool,
    /// InvokeResponses.
    pub invoke_responses: Vec<InvokeResponse>,
    /// MoreChunkedMessages.
    pub more_chunked_messages: bool,
}

impl ActionMessage for InvokeResponseMessage {
    const OPCODE: Opcode = Opcode::InvokeResponse;

    fn write_fields(&self, w: &mut Writer) -> Result<(), weft_tlv::Error> {
        w.bool(
            ctx(0),
            self.suppress_response && !self.more_chunked_messages,
        )?;
        // CORE-10.7.10.2-001: always carry InvokeResponses.
        write_array(w, 1, &self.invoke_responses, |r, t, w| r.write(t, w))?;
        // MoreChunkedMessages only when set: a response to a single
        // request SHALL NOT contain it (CORE-10.7.10.2-001), and the last
        // chunk of a series has it false (CORE-10.7.10.3-001), which absence
        // conveys.
        if self.more_chunked_messages {
            w.bool(ctx(2), true)?;
        }
        Ok(())
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            suppress_response: f.boolean(0, "SuppressResponse")?.unwrap_or(false),
            invoke_responses: each(f.array(1, "InvokeResponses")?, InvokeResponse::from_value)?,
            more_chunked_messages: f.boolean(2, "MoreChunkedMessages")?.unwrap_or(false),
        })
    }
}

/// Any IM message, decoded by opcode.
#[derive(Clone, Debug, PartialEq)]
#[allow(missing_docs)]
pub enum Message {
    StatusResponse(StatusResponse),
    ReadRequest(ReadRequest),
    SubscribeRequest(SubscribeRequest),
    SubscribeResponse(SubscribeResponse),
    ReportData(ReportData),
    WriteRequest(WriteRequest),
    WriteResponse(WriteResponse),
    InvokeRequest(InvokeRequest),
    InvokeResponse(InvokeResponseMessage),
    TimedRequest(TimedRequest),
}

impl Message {
    /// Decodes a payload for the given opcode.
    pub fn decode(opcode: Opcode, payload: &[u8]) -> Result<Self, DecodeError> {
        Ok(match opcode {
            Opcode::StatusResponse => Self::StatusResponse(StatusResponse::decode(payload)?),
            Opcode::ReadRequest => Self::ReadRequest(ReadRequest::decode(payload)?),
            Opcode::SubscribeRequest => Self::SubscribeRequest(SubscribeRequest::decode(payload)?),
            Opcode::SubscribeResponse => {
                Self::SubscribeResponse(SubscribeResponse::decode(payload)?)
            }
            Opcode::ReportData => Self::ReportData(ReportData::decode(payload)?),
            Opcode::WriteRequest => Self::WriteRequest(WriteRequest::decode(payload)?),
            Opcode::WriteResponse => Self::WriteResponse(WriteResponse::decode(payload)?),
            Opcode::InvokeRequest => Self::InvokeRequest(InvokeRequest::decode(payload)?),
            Opcode::InvokeResponse => Self::InvokeResponse(InvokeResponseMessage::decode(payload)?),
            Opcode::TimedRequest => Self::TimedRequest(TimedRequest::decode(payload)?),
        })
    }

    /// The message's opcode.
    pub fn opcode(&self) -> Opcode {
        match self {
            Self::StatusResponse(_) => Opcode::StatusResponse,
            Self::ReadRequest(_) => Opcode::ReadRequest,
            Self::SubscribeRequest(_) => Opcode::SubscribeRequest,
            Self::SubscribeResponse(_) => Opcode::SubscribeResponse,
            Self::ReportData(_) => Opcode::ReportData,
            Self::WriteRequest(_) => Opcode::WriteRequest,
            Self::WriteResponse(_) => Opcode::WriteResponse,
            Self::InvokeRequest(_) => Opcode::InvokeRequest,
            Self::InvokeResponse(_) => Opcode::InvokeResponse,
            Self::TimedRequest(_) => Opcode::TimedRequest,
        }
    }

    /// Encodes the payload.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::StatusResponse(m) => m.encode(),
            Self::ReadRequest(m) => m.encode(),
            Self::SubscribeRequest(m) => m.encode(),
            Self::SubscribeResponse(m) => m.encode(),
            Self::ReportData(m) => m.encode(),
            Self::WriteRequest(m) => m.encode(),
            Self::WriteResponse(m) => m.encode(),
            Self::InvokeRequest(m) => m.encode(),
            Self::InvokeResponse(m) => m.encode(),
            Self::TimedRequest(m) => m.encode(),
        }
    }
}

/// The encoded size of a value under a context tag, for chunking decisions.
pub fn encoded_len(v: &Value) -> usize {
    let mut w = Writer::new();
    let _ = w.start_structure(Tag::Anonymous);
    let _ = v.write(ctx(0), &mut w);
    w.len() - 1
}
