//! Atomic writes (Core 7.15) for the application clusters with attributes
//! of the Atomic quality (Core 7.7.11).
//!
//! An Atomic Write State ties a client, by its Atomic Writer ID and
//! accessing fabric, to a set of attributes of one cluster instance. The
//! client's writes to those attributes are pended in the state: the
//! cluster checks each against the pending values, only the writer reads
//! them back, and they act on nothing until the client commits them all
//! at once, or they are rolled back on request or when the state's
//! timeout passes.

use std::collections::BTreeMap;

use weft_im::Status;
use weft_im::engine::model::{Invoked, WriteOp};
use weft_im::model::cluster::{CommandDef, Privilege, Response};
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_tlv::Value;

use super::{Call, Out, ctx, status};
use crate::clusters::{enum8, ev, f};

/// AtomicRequest (Core 7.13.7).
pub const ATOMIC_REQUEST: u32 = 0xFE;
/// AtomicResponse (Core 7.13.8).
pub const ATOMIC_RESPONSE: u32 = 0xFD;

/// AtomicRequestTypeEnum (Core 7.15.4).
pub mod request {
    #![allow(missing_docs)]
    pub const BEGIN_WRITE: u8 = 0;
    pub const COMMIT_WRITE: u8 = 1;
    pub const ROLLBACK_WRITE: u8 = 2;
}

static REQUEST_TYPE_VALUES: [EnumValue; 3] = [
    ev(0, "BeginWrite", "M"),
    ev(1, "CommitWrite", "M"),
    ev(2, "RollbackWrite", "M"),
];
static REQUEST_TYPE: DataType = enum8(&REQUEST_TYPE_VALUES);
static ATTRIBUTE_IDS: DataType = DataType {
    kind: Kind::List(&t::ATTRIB_ID),
    nullable: false,
    constraint: Constraint::All,
};
static REQUEST_FIELDS: [Field; 3] = [
    f(0, "RequestType", &REQUEST_TYPE, "M"),
    f(1, "AttributeRequests", &ATTRIBUTE_IDS, "M"),
    // desc: present for BeginWrite only (Core 7.15.6.3).
    f(2, "Timeout", &t::UINT16, "O"),
];
static STATUS_FIELDS: [Field; 2] = [
    f(0, "AttributeID", &t::ATTRIB_ID, "M"),
    f(1, "StatusCode", &t::STATUS, "M"),
];
static STATUS_STRUCT: DataType = DataType {
    kind: Kind::Struct(&StructDef {
        name: "AtomicAttributeStatusStruct",
        fields: &STATUS_FIELDS,
        fabric_scoped: false,
    }),
    nullable: false,
    constraint: Constraint::All,
};
static STATUSES: DataType = DataType {
    kind: Kind::List(&STATUS_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static RESPONSE_FIELDS: [Field; 3] = [
    f(0, "StatusCode", &t::STATUS, "M"),
    f(1, "AttributeStatus", &STATUSES, "M"),
    f(2, "Timeout", &t::UINT16, "O"),
];

/// The AtomicRequest command of a cluster with Atomic attributes, which
/// it supports under `conformance` (Core 7.13.7).
pub const fn request_def(conformance: &'static str) -> CommandDef {
    CommandDef::request(
        ATOMIC_REQUEST,
        "AtomicRequest",
        Response::Command(ATOMIC_RESPONSE),
        &REQUEST_FIELDS,
        conformance,
    )
}

/// The AtomicResponse command (Core 7.13.8).
pub const fn response_def(conformance: &'static str) -> CommandDef {
    CommandDef::response(
        ATOMIC_RESPONSE,
        "AtomicResponse",
        &RESPONSE_FIELDS,
        conformance,
    )
}

/// The client of a request, as an Atomic Write State knows it: its
/// accessing fabric and Atomic Writer ID (Core 7.15.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Writer {
    pub fabric: u8,
    pub node: u64,
}

impl Writer {
    /// The writer of a request: none without an accessing fabric or a
    /// Peer Node ID that is an Operational Node ID (Core 7.15.2).
    pub fn of(fabric: Option<u8>, node: Option<u64>) -> Option<Self> {
        let fabric = fabric.filter(|&f| f != 0)?;
        let node = node.filter(|&n| (1..=0xFFFF_FFEF_FFFF_FFFF).contains(&n))?;
        Some(Self { fabric, node })
    }
}

/// Pending values by attribute.
pub(crate) type Pending = BTreeMap<u32, Value>;

/// An Atomic Write State (Core 7.15.3); the endpoint is the device's.
#[derive(Clone)]
pub(crate) struct State {
    cluster: u32,
    writer: Writer,
    attributes: Vec<u32>,
    deadline: u64,
    pending: Pending,
}

/// What a cluster with Atomic attributes does in an atomic write.
pub(crate) trait Atomic {
    /// Whether the instance has the attribute.
    fn supports(&self, attribute: u32) -> bool;
    /// The attributes it writes atomically.
    fn atomic_attributes(&self) -> Vec<u32>;
    /// The privilege a write to an attribute needs.
    fn write_privilege(&self, attribute: u32) -> Option<Privilege>;
    /// Checks one write against the pending values and pends it.
    fn pend(&mut self, attribute: u32, op: WriteOp, pending: &mut Pending) -> Result<(), Status>;
    /// Applies the pending values: the status of each attribute, and the
    /// atomic status when any is not SUCCESS or they collectively break a
    /// constraint (Core 7.15.6.4, Commit Write).
    fn commit(&mut self, pending: Pending, now: u64, out: &mut Out) -> Result<(), Committed>;
}

/// A commit that failed: the atomic status and each attribute's.
pub(crate) struct Committed {
    pub status: Status,
    pub attributes: Vec<(u32, Status)>,
}

/// The Atomic Write States of a device's clusters.
#[derive(Default, Clone)]
pub(crate) struct States {
    states: Vec<State>,
}

impl States {
    /// The pending value a writer reads back, when it wrote one (Core
    /// 7.15.3).
    pub fn read(&self, cluster: u32, attribute: u32, writer: Option<Writer>) -> Option<&Value> {
        let w = writer?;
        self.states
            .iter()
            .find(|s| s.cluster == cluster && s.writer == w)
            .and_then(|s| s.pending.get(&attribute))
    }

    /// A write to an Atomic attribute: pended in the writer's state, or
    /// INVALID_IN_STATE without one holding the attribute (Core 7.15.3).
    pub fn write(
        &mut self,
        cluster: u32,
        attribute: u32,
        op: WriteOp,
        writer: Option<Writer>,
        c: &mut dyn Atomic,
    ) -> Result<(), Status> {
        let s = writer
            .and_then(|w| {
                self.states.iter_mut().find(|s| {
                    s.cluster == cluster && s.writer == w && s.attributes.contains(&attribute)
                })
            })
            .ok_or(Status::INVALID_IN_STATE)?;
        let mut pending = s.pending.clone();
        c.pend(attribute, op, &mut pending)?;
        s.pending = pending;
        Ok(())
    }

    /// The next state timeout.
    pub fn next_due(&self) -> Option<u64> {
        self.states.iter().map(|s| s.deadline).min()
    }

    /// Discards the states whose timeout passed (Core 7.15.6.4, Begin
    /// Write e.iii).
    pub fn tick(&mut self, now: u64) {
        self.states.retain(|s| s.deadline > now);
    }

    /// A fabric left: its writers' states go.
    pub fn remove_fabric(&mut self, fabric: u8) {
        self.states.retain(|s| s.writer.fabric != fabric);
    }

    /// Whether any state holds the attribute.
    pub fn busy(&self, cluster: u32, attribute: u32) -> bool {
        self.states
            .iter()
            .any(|s| s.cluster == cluster && s.attributes.contains(&attribute))
    }

    /// AtomicRequest (Core 7.15.6.4).
    pub fn invoke(
        &mut self,
        cluster: u32,
        fields: &Value,
        call: &Call,
        c: &mut dyn Atomic,
        out: &mut Out,
    ) -> Invoked {
        let (Some(kind), Some(Value::Array(ids))) = (
            crate::fields::uint(fields, 0),
            crate::fields::get(fields, 1),
        ) else {
            return status(Status::INVALID_COMMAND);
        };
        let timeout = crate::fields::uint(fields, 2);
        let Some(writer) = Writer::of(call.fabric, call.writer) else {
            return status(Status::INVALID_COMMAND);
        };
        let ids: Vec<u32> = ids
            .iter()
            .filter_map(|e| super::uint(&e.value).and_then(|n| u32::try_from(n).ok()))
            .collect();
        let supported = c.atomic_attributes();
        let mut seen = ids.clone();
        seen.sort_unstable();
        seen.dedup();
        if ids.is_empty() || seen.len() != ids.len() || ids.iter().any(|&a| !c.supports(a)) {
            return status(Status::INVALID_COMMAND);
        }
        let mine = self
            .states
            .iter()
            .position(|s| s.cluster == cluster && s.writer == writer);
        match u8::try_from(kind).unwrap_or(u8::MAX) {
            request::BEGIN_WRITE => {
                if mine.is_some() {
                    return status(Status::INVALID_IN_STATE);
                }
                let Some(timeout) = timeout else {
                    return status(Status::INVALID_COMMAND);
                };
                let statuses: Vec<(u32, Status)> = ids
                    .iter()
                    .map(|&a| {
                        let s = if !supported.contains(&a) {
                            Status::INVALID_COMMAND
                        } else if !c
                            .write_privilege(a)
                            .is_some_and(|p| call.granted.contains(p))
                        {
                            Status::UNSUPPORTED_ACCESS
                        } else if self.busy(cluster, a) {
                            Status::BUSY
                        } else {
                            Status::SUCCESS
                        };
                        (a, s)
                    })
                    .collect();
                // Core 7.15.7.3-002: the Timeout answers every BeginWrite.
                if statuses.iter().any(|(_, s)| *s != Status::SUCCESS) {
                    return answer(Status::FAILURE, &statuses, Some(timeout));
                }
                self.states.push(State {
                    cluster,
                    writer,
                    attributes: ids,
                    deadline: call.now + timeout,
                    pending: Pending::new(),
                });
                // The server takes the requested timeout (Core 7.15.6.4,
                // Begin Write e.ii).
                answer(Status::SUCCESS, &statuses, Some(timeout))
            }
            k @ (request::COMMIT_WRITE | request::ROLLBACK_WRITE) => {
                let Some(i) = mine.filter(|&i| {
                    let mut held = self.states[i].attributes.clone();
                    held.sort_unstable();
                    held == seen
                }) else {
                    return status(Status::INVALID_IN_STATE);
                };
                let s = self.states.remove(i);
                // Core 7.15.7.2-002: a status for each attribute of the
                // request, but for a commit that succeeded, whose list is
                // empty (Core 7.15.6.4, Commit Write 6.b.iii).
                let each = |given: &[(u32, Status)]| -> Vec<(u32, Status)> {
                    ids.iter()
                        .map(|&a| {
                            let s = given
                                .iter()
                                .find(|g| g.0 == a)
                                .map_or(Status::SUCCESS, |g| g.1);
                            (a, s)
                        })
                        .collect()
                };
                if k == request::ROLLBACK_WRITE {
                    return answer(Status::SUCCESS, &each(&[]), None);
                }
                match c.commit(s.pending, call.now, out) {
                    Ok(()) => answer(Status::SUCCESS, &[], None),
                    Err(e) => answer(e.status, &each(&e.attributes), None),
                }
            }
            _ => status(Status::INVALID_COMMAND),
        }
    }
}

fn answer(s: Status, statuses: &[(u32, Status)], timeout: Option<u64>) -> Invoked {
    let list = statuses
        .iter()
        .map(|&(a, s)| {
            weft_tlv::Element::anonymous(Value::Structure(vec![
                ctx(0, Value::Unsigned(a.into())),
                ctx(1, Value::Unsigned(u64::from(s.0))),
            ]))
        })
        .collect();
    let mut v = vec![
        ctx(0, Value::Unsigned(u64::from(s.0))),
        ctx(1, Value::Array(list)),
    ];
    if let Some(t) = timeout {
        v.push(ctx(2, Value::Unsigned(t)));
    }
    Invoked::Response(ATOMIC_RESPONSE, Value::Structure(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    // An atomic write belongs to an operational node on a fabric: no
    // writer without both (Core 7.15.2).
    // req: CORE-7.15.2-001, CORE-7.15.2-002, CORE-7.15.2-003, CORE-7.15.6.4-001, CORE-7.15.6.4-002, CORE-7.15.6.4-003
    #[test]
    fn writers_are_operational_nodes() {
        assert_eq!(
            Writer::of(Some(1), Some(0x1B669)),
            Some(Writer {
                fabric: 1,
                node: 0x1B669
            })
        );
        assert_eq!(Writer::of(None, Some(0x1B669)), None);
        assert_eq!(Writer::of(Some(0), Some(0x1B669)), None);
        assert_eq!(Writer::of(Some(1), None), None);
        assert_eq!(Writer::of(Some(1), Some(0)), None);
        assert_eq!(Writer::of(Some(1), Some(0xFFFF_FFF0_0000_0000)), None);
        assert!(Writer::of(Some(1), Some(0xFFFF_FFEF_FFFF_FFFF)).is_some());
    }
}
