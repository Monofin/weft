//! Interaction Model client policy: what a controller does with the
//! requests and reports its IM client carries.
//!
//! * Subscribe requests that suit the publisher (8.5.2.2).
//! * Whole Report Data actions out of chunked reports, and a cache of
//!   attribute values and data versions that takes reports in any number
//!   (7.7.8, 9.2.11).
//! * Commands a server accepts and invoke batching (7.11, 11.1.5.23).
//! * Data types as a client reads and writes them: strings with an
//!   INFORMATION SEPARATOR 1 (7.19.2.40) and enumerations (7.19.2.19).
//! * The client's part of an atomic write (7.15).

use std::collections::BTreeMap;

use weft_im::engine::client::{ClientEvent, Command, Interaction};
use weft_im::model::cluster::{ClusterDef, global};
use weft_im::model::conformance::{Conformance, Context, Status as Conf, Value as CValue};
use weft_im::model::types::{DataType, EnumValue, Kind, textual};
use weft_im::{
    AttributeData, AttributePath, AttributeReport, CommandData, CommandPath, EventPath,
    EventReport, Status, SubscribeRequest,
};
use weft_tlv::{Element, Tag, Value};

// ----- subscriptions ---------------------------------------------------------

/// A Subscribe Request for `attributes` and `events`, with the floor the
/// client wants unless the publisher is intermittently connected, when the
/// floor is 0 so the ICD reports as soon as it is awake
/// (CORE-8.5.2.2-006).
pub fn subscribe_request(
    attributes: Vec<AttributePath>,
    events: Vec<EventPath>,
    publisher_is_icd: bool,
    min_interval_floor: u16,
    max_interval_ceiling: u16,
) -> SubscribeRequest {
    SubscribeRequest {
        keep_subscriptions: true,
        min_interval_floor: if publisher_is_icd {
            0
        } else {
            min_interval_floor
        },
        max_interval_ceiling: max_interval_ceiling.max(min_interval_floor),
        attribute_requests: attributes,
        event_requests: events,
        event_filters: Vec::new(),
        fabric_filtered: true,
        data_version_filters: Vec::new(),
    }
}

// ----- whole reports ---------------------------------------------------------

/// One whole Report Data action: every chunk of it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Report {
    /// The Read or priming interaction it answers, if any.
    pub interaction: Option<Interaction>,
    /// The subscription it belongs to, if any.
    pub subscription: Option<u32>,
    /// Attribute reports, in order.
    pub attributes: Vec<AttributeReport>,
    /// Event reports, in order.
    pub events: Vec<EventReport>,
}

/// Joins the chunks of each Report Data action, so that a client acts only
/// on a whole report (CORE-9.2.11-006).
#[derive(Default)]
pub struct ReportAssembler {
    pending: BTreeMap<(Option<Interaction>, Option<u32>), Report>,
}

impl ReportAssembler {
    /// An assembler with nothing pending.
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes one client event: the whole report when `e` is the last chunk
    /// of one.
    pub fn push(&mut self, e: &ClientEvent) -> Option<Report> {
        let ClientEvent::Report {
            interaction,
            subscription,
            attributes,
            events,
            more,
        } = e
        else {
            if let ClientEvent::SubscriptionEnded(id) = e {
                self.pending.retain(|(_, s), _| *s != Some(*id));
            }
            return None;
        };
        let key = (*interaction, *subscription);
        let r = self.pending.entry(key).or_insert_with(|| Report {
            interaction: *interaction,
            subscription: *subscription,
            ..Default::default()
        });
        r.attributes.extend(attributes.iter().cloned());
        r.events.extend(events.iter().cloned());
        if *more {
            None
        } else {
            self.pending.remove(&key)
        }
    }

    /// Whether part of a report is waiting for its remaining chunks.
    pub fn partial(&self) -> bool {
        !self.pending.is_empty()
    }
}

/// A concrete attribute: endpoint, cluster, attribute.
pub type AttrKey = (u16, u32, u32);

/// Attribute values and cluster data versions as a client last saw them.
///
/// A report replaces what it carries, whatever the number of reports: a
/// client takes reports more often than an attribute's description says
/// it changes, as older cluster revisions may send them
/// (CORE-7.7.8-003).
#[derive(Clone, Debug, Default)]
pub struct AttributeCache {
    values: BTreeMap<AttrKey, Value>,
    versions: BTreeMap<(u16, u32), u32>,
    updates: u64,
}

impl AttributeCache {
    /// An empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies a report; returns the attributes whose value changed.
    pub fn apply(&mut self, reports: &[AttributeReport]) -> Vec<AttrKey> {
        let mut changed = Vec::new();
        for r in reports {
            let AttributeReport::Data(d) = r else {
                continue;
            };
            let (Some(e), Some(c), Some(a)) = (d.path.endpoint, d.path.cluster, d.path.attribute)
            else {
                continue;
            };
            self.updates += 1;
            if let Some(v) = d.data_version {
                self.versions.insert((e, c), v);
            }
            let new = if d.path.list_append {
                let mut l = match self.values.get(&(e, c, a)) {
                    Some(Value::Array(l)) => l.clone(),
                    _ => Vec::new(),
                };
                l.push(Element::new(Tag::Anonymous, d.data.clone()));
                Value::Array(l)
            } else {
                d.data.clone()
            };
            if self.values.get(&(e, c, a)) != Some(&new) {
                changed.push((e, c, a));
                self.values.insert((e, c, a), new);
            }
        }
        changed
    }

    /// The value last reported.
    pub fn get(&self, endpoint: u16, cluster: u32, attribute: u32) -> Option<&Value> {
        self.values.get(&(endpoint, cluster, attribute))
    }

    /// The cluster's data version last reported.
    pub fn data_version(&self, endpoint: u16, cluster: u32) -> Option<u32> {
        self.versions.get(&(endpoint, cluster)).copied()
    }

    /// How many attribute data reports were applied.
    pub fn updates(&self) -> u64 {
        self.updates
    }

    /// The endpoints any value is held for.
    pub fn endpoints(&self) -> Vec<u16> {
        let mut v: Vec<u16> = self.values.keys().map(|k| k.0).collect();
        v.dedup();
        v
    }

    /// Forgets everything about an endpoint.
    pub fn remove_endpoint(&mut self, endpoint: u16) {
        self.values.retain(|k, _| k.0 != endpoint);
        self.versions.retain(|k, _| k.0 != endpoint);
    }

    /// A write of `data` that applies only if the cluster is still at the
    /// data version this cache holds (8.7.2.4), so that an administrator
    /// does not overwrite a change it has not seen (CORE-9.10.7-002).
    pub fn conditional_write(&self, path: AttributePath, data: Value) -> AttributeData {
        let version = match (path.endpoint, path.cluster) {
            (Some(e), Some(c)) => self.data_version(e, c),
            _ => None,
        };
        AttributeData {
            data_version: version,
            path,
            data,
        }
    }
}

// ----- commands --------------------------------------------------------------

/// Whether a server's AcceptedCommandList holds `command`. A client
/// supports what it needs of a cluster: an optional command, or one of an
/// optional feature, is sent only where the server accepts it
/// (CORE-7.11-009).
pub fn accepts(accepted_command_list: &Value, command: u32) -> bool {
    match accepted_command_list {
        Value::Array(l) => l
            .iter()
            .any(|e| matches!(e.value, Value::Unsigned(c) if c == u64::from(command))),
        _ => false,
    }
}

/// The paths per Invoke a node takes: its MaxPathsPerInvoke, or 1 when the
/// attribute is absent or zero (CORE-11.1.5.23-003).
pub fn max_paths_per_invoke(value: Option<&Value>) -> usize {
    match value {
        Some(Value::Unsigned(n)) if *n > 0 => usize::try_from(*n).unwrap_or(usize::MAX),
        _ => 1,
    }
}

/// Splits commands into Invoke Requests of at most `max_paths` each,
/// giving every command of a batch its own CommandRef when a batch holds
/// more than one.
pub fn batch_commands(commands: Vec<Command>, max_paths: usize) -> Vec<Vec<Command>> {
    let n = max_paths.max(1);
    let mut out: Vec<Vec<Command>> = Vec::new();
    for c in commands {
        match out.last_mut() {
            Some(b) if b.len() < n => b.push(c),
            _ => out.push(vec![c]),
        }
    }
    for b in out.iter_mut().filter(|b| b.len() > 1) {
        for (i, c) in b.iter_mut().enumerate() {
            c.data.command_ref = Some(i as u16);
        }
    }
    out
}

/// Marks every path that sets WildcardPathFlags with the
/// ConfigurationVersion the client last read from the server's Basic
/// Information, so the server can tell when the flags were chosen against
/// an older configuration and stop applying them (8.9.2.3, 8.9.2.4). A
/// version already given is kept.
pub fn filter_against(paths: &mut [AttributePath], configuration_version: u32) {
    for p in paths {
        if p.flags() != 0 && p.wildcard_filter_configuration_version.is_none() {
            p.wildcard_filter_configuration_version = Some(configuration_version);
        }
    }
}

/// A command on `endpoint` with `fields`, expecting `response` (a response
/// command ID, or `None` for a status).
pub fn command(
    endpoint: u16,
    cluster: u32,
    id: u32,
    fields: Value,
    response: Option<u32>,
) -> Command {
    Command {
        data: CommandData {
            path: CommandPath::new(endpoint, cluster, id),
            fields: Some(fields),
            command_ref: None,
        },
        response,
    }
}

/// A structure of context-tagged fields.
pub fn fields(f: Vec<(u8, Value)>) -> Value {
    Value::Structure(
        f.into_iter()
            .map(|(t, v)| Element::new(Tag::Context(t), v))
            .collect(),
    )
}

/// A context-tagged field of a structure.
pub fn field(v: &Value, tag: u8) -> Option<&Value> {
    match v {
        Value::Structure(m) => m
            .iter()
            .find(|e| e.tag == Tag::Context(tag))
            .map(|e| &e.value),
        _ => None,
    }
}

/// An unsigned field.
pub fn field_u64(v: &Value, tag: u8) -> Option<u64> {
    match field(v, tag) {
        Some(Value::Unsigned(n)) => Some(*n),
        _ => None,
    }
}

/// A boolean field.
pub fn field_bool(v: &Value, tag: u8) -> Option<bool> {
    match field(v, tag) {
        Some(Value::Bool(b)) => Some(*b),
        _ => None,
    }
}

/// A string field.
pub fn field_str(v: &Value, tag: u8) -> Option<&str> {
    match field(v, tag) {
        Some(Value::Utf8(s)) => Some(s),
        _ => None,
    }
}

/// The entries of a list.
pub fn entries(v: &Value) -> &[Element] {
    match v {
        Value::Array(l) | Value::List(l) => l,
        _ => &[],
    }
}

// ----- data types ------------------------------------------------------------

/// The text a client shows and works with: the part of a string before
/// any INFORMATION SEPARATOR 1 (CORE-7.19.2.40-004).
pub fn display_text(s: &str) -> &str {
    textual(s)
}

/// Whether two strings carry the same text, comparing only what comes
/// before the first INFORMATION SEPARATOR 1 (CORE-7.19.2.40-005).
pub fn same_text(a: &str, b: &str) -> bool {
    textual(a) == textual(b)
}

/// An enumeration value as a client reads it.
#[derive(Clone, Copy, Debug)]
pub enum EnumReading {
    /// A value the cluster defines.
    Known(&'static EnumValue),
    /// A value this client's revision does not define: kept, not
    /// rejected, for a newer server may send it.
    Unknown(u64),
}

impl EnumReading {
    /// The value's name, if defined.
    pub fn name(&self) -> Option<&'static str> {
        match self {
            Self::Known(v) => Some(v.name),
            Self::Unknown(_) => None,
        }
    }
}

/// Reads an enumeration value of type `ty`. Every value the type defines
/// is understood, whatever its conformance (CORE-7.19.2.19-004); `None`
/// when `ty` is no enumeration or `v` no unsigned integer.
pub fn read_enum(ty: &'static DataType, v: &Value) -> Option<EnumReading> {
    let Kind::Enum { values, .. } = ty.kind else {
        return None;
    };
    let Value::Unsigned(n) = v else { return None };
    Some(
        values
            .iter()
            .find(|e| u64::from(e.value) == *n)
            .map_or(EnumReading::Unknown(*n), EnumReading::Known),
    )
}

/// What a client knows of a server cluster instance, from its global
/// attributes, for evaluating conformance as the server would.
pub struct ServerCluster<'a> {
    /// The cluster definition.
    pub def: &'a ClusterDef,
    /// FeatureMap.
    pub feature_map: u32,
    /// AttributeList.
    pub attributes: Vec<u32>,
    /// AcceptedCommandList.
    pub accepted: Vec<u32>,
    /// ClusterRevision.
    pub revision: u16,
}

impl<'a> ServerCluster<'a> {
    /// From the values of the global attributes in `cache`.
    pub fn from_cache(def: &'a ClusterDef, cache: &AttributeCache, endpoint: u16) -> Option<Self> {
        let ids = |a| -> Vec<u32> {
            cache
                .get(endpoint, def.id, a)
                .map(entries)
                .unwrap_or_default()
                .iter()
                .filter_map(|e| match e.value {
                    Value::Unsigned(n) => u32::try_from(n).ok(),
                    _ => None,
                })
                .collect()
        };
        let feature_map = match cache.get(endpoint, def.id, global::FEATURE_MAP)? {
            Value::Unsigned(n) => *n as u32,
            _ => return None,
        };
        let revision = match cache.get(endpoint, def.id, global::CLUSTER_REVISION) {
            Some(Value::Unsigned(n)) => *n as u16,
            _ => def.revision,
        };
        Some(Self {
            def,
            feature_map,
            attributes: ids(global::ATTRIBUTE_LIST),
            accepted: ids(global::ACCEPTED_COMMAND_LIST),
            revision,
        })
    }
}

impl Context for ServerCluster<'_> {
    fn feature(&self, name: &str) -> Option<bool> {
        self.def
            .features
            .iter()
            .find(|f| f.code == name)
            .map(|f| self.feature_map >> f.bit & 1 == 1)
    }
    fn element(&self, name: &str) -> bool {
        self.def
            .attributes
            .iter()
            .any(|a| a.name == name && self.attributes.contains(&a.id))
            || self
                .def
                .commands
                .iter()
                .any(|c| c.name == name && self.accepted.contains(&c.id))
    }
    fn value(&self, _name: &str) -> Option<CValue> {
        None
    }
    fn revision(&self) -> u16 {
        self.revision
    }
}

/// The values of enumeration `ty` the server supports, by their
/// conformance against its features: the only values a strict client
/// sends (CORE-7.19.2.19-007).
pub fn strict_values(ty: &'static DataType, server: &ServerCluster<'_>) -> Vec<&'static EnumValue> {
    let Kind::Enum { values, .. } = ty.kind else {
        return Vec::new();
    };
    values
        .iter()
        .filter(|v| {
            match Conformance::parse(v.conformance)
                .ok()
                .and_then(|c| c.evaluate(server))
            {
                None => true,
                Some(s) => matches!(s, Conf::Mandatory | Conf::Optional(_)),
            }
        })
        .collect()
}

// ----- atomic writes ---------------------------------------------------------

/// AtomicRequest (7.15.6) and AtomicResponse command IDs.
pub mod atomic_cmd {
    /// AtomicRequest.
    pub const REQUEST: u32 = 0xFE;
    /// AtomicResponse.
    pub const RESPONSE: u32 = 0xFD;
}

/// AtomicRequestTypeEnum (7.15.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtomicRequestType {
    /// BeginWrite.
    Begin = 0,
    /// CommitWrite.
    Commit = 1,
    /// RollbackWrite.
    Rollback = 2,
}

/// The server's answer to a BeginWrite.
#[derive(Clone, Debug, PartialEq)]
pub struct BeginAnswer {
    /// The overall status.
    pub status: Status,
    /// Each attribute's status.
    pub attributes: Vec<(u32, Status)>,
    /// The timeout the server grants, in milliseconds, if it named one.
    pub timeout_ms: Option<u16>,
}

/// What the client does next in an atomic write.
#[derive(Clone, Debug, PartialEq)]
pub enum AtomicNext {
    /// Go on with the writes.
    Write,
    /// Cancel: send this RollbackWrite.
    Rollback(Command),
    /// The begin failed outright; there is nothing to roll back.
    Failed(Status),
}

/// The client's side of one atomic write (7.15.1) on a cluster instance.
#[derive(Clone, Debug)]
pub struct AtomicWrite {
    /// Endpoint.
    pub endpoint: u16,
    /// Cluster.
    pub cluster: u32,
    /// The attributes written together.
    pub attributes: Vec<u32>,
    /// The timeout asked for, milliseconds.
    pub timeout_ms: u16,
}

impl AtomicWrite {
    fn request(&self, kind: AtomicRequestType) -> Command {
        let mut f = vec![
            (0, Value::Unsigned(kind as u64)),
            (
                1,
                Value::Array(
                    self.attributes
                        .iter()
                        .map(|a| Element::new(Tag::Anonymous, Value::Unsigned((*a).into())))
                        .collect(),
                ),
            ),
        ];
        if kind == AtomicRequestType::Begin {
            f.push((2, Value::Unsigned(self.timeout_ms.into())));
        }
        command(
            self.endpoint,
            self.cluster,
            atomic_cmd::REQUEST,
            fields(f),
            Some(atomic_cmd::RESPONSE),
        )
    }

    /// The BeginWrite request.
    pub fn begin(&self) -> Command {
        self.request(AtomicRequestType::Begin)
    }

    /// The CommitWrite request.
    pub fn commit(&self) -> Command {
        self.request(AtomicRequestType::Commit)
    }

    /// The RollbackWrite request.
    pub fn rollback(&self) -> Command {
        self.request(AtomicRequestType::Rollback)
    }

    /// Reads an AtomicResponse.
    pub fn answer(fields: &Value) -> Option<BeginAnswer> {
        let status = Status(u8::try_from(field_u64(fields, 0)?).ok()?);
        let attributes = entries(field(fields, 1)?)
            .iter()
            .filter_map(|e| {
                Some((
                    u32::try_from(field_u64(&e.value, 0)?).ok()?,
                    Status(u8::try_from(field_u64(&e.value, 1)?).ok()?),
                ))
            })
            .collect();
        let timeout_ms = field_u64(fields, 2).and_then(|t| u16::try_from(t).ok());
        Some(BeginAnswer {
            status,
            attributes,
            timeout_ms,
        })
    }

    /// Decides on the server's answer to BeginWrite. A begin the server
    /// refused left no state to cancel. Otherwise `accept` judges the
    /// statuses and the timeout granted, and a client that does not accept
    /// them cancels with a RollbackWrite (CORE-7.15.1-001).
    pub fn after_begin(
        &self,
        answer: &BeginAnswer,
        accept: impl Fn(&BeginAnswer) -> bool,
    ) -> AtomicNext {
        if answer.status != Status::SUCCESS {
            return AtomicNext::Failed(answer.status);
        }
        if accept(answer) {
            AtomicNext::Write
        } else {
            AtomicNext::Rollback(self.rollback())
        }
    }

    /// The usual judgement: every attribute succeeded and the server
    /// granted at least `min_ms`.
    pub fn granted(answer: &BeginAnswer, min_ms: u16) -> bool {
        answer.attributes.iter().all(|(_, s)| *s == Status::SUCCESS)
            && answer.timeout_ms.is_none_or(|t| t >= min_ms)
    }
}
