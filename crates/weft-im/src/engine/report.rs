//! Shaping attribute values for a report (8.4.3.2 step 3.b, 7.19.1.8) and
//! packing reports into messages (10.2.3, 10.6.4.3.1, 10.7.3).

use std::collections::VecDeque;

use weft_tlv::{Element, Value};

use crate::ib::{
    AttributeData, AttributeReport, AttributeStatus, CommandStatus, EventReport, EventStatus,
    InvokeResponse,
};
use crate::message::{ActionMessage, InvokeResponseMessage, ReportData};
use crate::model::fabric::{self, Accessing};
use crate::model::types::{DataType, Kind};
use crate::status::{Status, StatusIB};

/// Shapes a value read from a cluster server for a report: every
/// fabric-scoped list, at any depth, becomes fabric-filtered when
/// `filtered`, else unfiltered with each entry as a fabric-sensitive
/// struct (CORE-8.4.3.2-020 to -022); fabric-sensitive fields of other
/// fabrics' entries are left out (CORE-8.4.3.3-002).
pub(crate) fn shape(v: Value, ty: &DataType, accessing: Accessing, filtered: bool) -> Value {
    match (&ty.kind, v) {
        (Kind::List(entry), Value::Array(items)) => {
            if let Kind::Struct(sd) = entry.kind
                && sd.fabric_scoped
            {
                let kept = fabric::read_list(&items, sd, accessing, filtered);
                Value::Array(
                    kept.into_iter()
                        .map(|e| {
                            Element::anonymous(shape_fields(e, sd.fields, accessing, filtered))
                        })
                        .collect(),
                )
            } else {
                Value::Array(
                    items
                        .into_iter()
                        .map(|e| Element::anonymous(shape(e.value, entry, accessing, filtered)))
                        .collect(),
                )
            }
        }
        (Kind::Struct(sd), v @ Value::Structure(_)) => {
            shape_fields(v, sd.fields, accessing, filtered)
        }
        (_, v) => v,
    }
}

fn shape_fields(
    v: Value,
    fields: &[crate::model::types::Field],
    accessing: Accessing,
    filtered: bool,
) -> Value {
    let Value::Structure(m) = v else { return v };
    Value::Structure(
        m.into_iter()
            .map(|e| {
                let def = crate::model::mei::field_id(e.tag)
                    .and_then(|id| fields.iter().find(|f| f.id == id));
                match def {
                    Some(f) => Element {
                        tag: e.tag,
                        value: shape(e.value, f.ty, accessing, filtered),
                    },
                    None => e,
                }
            })
            .collect(),
    )
}

/// The size of a message's payload.
fn size<M: ActionMessage>(m: &M) -> usize {
    m.encode().len()
}

/// Packs attribute and event reports into ReportDataMessages of at most
/// `budget` bytes each (10.2.3). A list too large for one message is sent
/// as a REPLACE with the entries that fit, then one ADD per remaining
/// entry (CORE-10.6.4.3.1-007). Every message but the last has
/// MoreChunkedMessages (CORE-10.7.3-001); the last carries `suppress`.
/// Each message carries `subscription` (CORE-8.5-003).
pub(crate) fn pack_report(
    attributes: Vec<AttributeReport>,
    events: Vec<EventReport>,
    budget: usize,
    subscription: Option<u32>,
    suppress: bool,
) -> VecDeque<ReportData> {
    let empty = || ReportData {
        subscription_id: subscription,
        ..ReportData::default()
    };
    let mut out = VecDeque::new();
    let mut cur = empty();
    // MoreChunkedMessages adds a field to every message but the last;
    // account for it on every message.
    let fits = |m: &ReportData| {
        let mut t = m.clone();
        t.more_chunked_messages = true;
        size(&t) <= budget
    };
    let mut queue: VecDeque<AttributeReport> = attributes.into();
    while let Some(r) = queue.pop_front() {
        cur.attribute_reports.push(r);
        if fits(&cur) {
            continue;
        }
        let r = cur.attribute_reports.pop().expect("just pushed");
        if !cur.attribute_reports.is_empty() {
            out.push_back(std::mem::replace(&mut cur, empty()));
            queue.push_front(r);
            continue;
        }
        // Alone it does not fit: split a list, else report the path as
        // exhausting resources.
        match r {
            AttributeReport::Data(d)
                if matches!(d.data, Value::Array(_)) && !d.path.list_append =>
            {
                let AttributeData {
                    data_version,
                    path,
                    data,
                } = d;
                let Value::Array(items) = data else {
                    unreachable!()
                };
                let mut head = AttributeData {
                    data: Value::Array(Vec::new()),
                    data_version,
                    path,
                };
                let mut n = 0;
                while n < items.len() {
                    let Value::Array(h) = &mut head.data else {
                        unreachable!()
                    };
                    h.push(items[n].clone());
                    let probe = ReportData {
                        attribute_reports: vec![AttributeReport::Data(head.clone())],
                        ..empty()
                    };
                    if !fits(&probe) {
                        let Value::Array(h) = &mut head.data else {
                            unreachable!()
                        };
                        h.pop();
                        break;
                    }
                    n += 1;
                }
                let mut rest: Vec<AttributeReport> = items[n..]
                    .iter()
                    .map(|e| {
                        AttributeReport::Data(AttributeData {
                            data: e.value.clone(),
                            path: path.append(),
                            data_version,
                        })
                    })
                    .collect();
                rest.insert(0, AttributeReport::Data(head));
                for x in rest.into_iter().rev() {
                    queue.push_front(x);
                }
                // The REPLACE with what fits now goes into the empty
                // message on the next turn.
                let first = queue.pop_front().expect("head");
                cur.attribute_reports.push(first);
            }
            AttributeReport::Data(d) => {
                cur.attribute_reports
                    .push(AttributeReport::Status(AttributeStatus {
                        path: d.path,
                        status: StatusIB::new(Status::RESOURCE_EXHAUSTED),
                    }));
            }
            s @ AttributeReport::Status(_) => cur.attribute_reports.push(s),
        }
    }
    for e in events {
        cur.event_reports.push(e);
        if fits(&cur) {
            continue;
        }
        let e = cur.event_reports.pop().expect("just pushed");
        if !cur.attribute_reports.is_empty() || !cur.event_reports.is_empty() {
            out.push_back(std::mem::replace(&mut cur, empty()));
        }
        cur.event_reports.push(e);
        if !fits(&cur) {
            let path = match cur.event_reports.pop().expect("just pushed") {
                EventReport::Data(d) => d.path,
                EventReport::Status(s) => s.path,
            };
            cur.event_reports.push(EventReport::Status(EventStatus {
                path,
                status: StatusIB::new(Status::RESOURCE_EXHAUSTED),
            }));
        }
    }
    out.push_back(cur);
    let n = out.len();
    for (i, m) in out.iter_mut().enumerate() {
        m.more_chunked_messages = i + 1 < n;
        m.suppress_response = i + 1 == n && suppress;
    }
    out
}

/// Packs invoke responses. A response to a single request is one message
/// without MoreChunkedMessages (CORE-10.7.10.2-001); otherwise messages of
/// at most `budget` bytes, all but the last with MoreChunkedMessages
/// (CORE-10.7.10.3-001). A response too large for a message alone becomes
/// RESOURCE_EXHAUSTED for its path.
pub(crate) fn pack_invoke(
    responses: Vec<InvokeResponse>,
    budget: usize,
    single: bool,
    suppress: bool,
) -> VecDeque<InvokeResponseMessage> {
    let mut out = VecDeque::new();
    let mut cur = InvokeResponseMessage::default();
    let fits = |m: &InvokeResponseMessage| {
        let mut t = m.clone();
        t.more_chunked_messages = !single;
        size(&t) <= budget
    };
    for r in responses {
        cur.invoke_responses.push(r);
        if fits(&cur) {
            continue;
        }
        let r = cur.invoke_responses.pop().expect("just pushed");
        if single {
            // Only one message may answer a single request: what does not
            // fit is dropped, and the client reports NO_COMMAND_RESPONSE
            // for a missing response (CORE-8.8.3.3-006).
            if cur.invoke_responses.is_empty() {
                cur.invoke_responses.push(too_large(&r));
            }
            continue;
        }
        if !cur.invoke_responses.is_empty() {
            out.push_back(std::mem::take(&mut cur));
        }
        cur.invoke_responses.push(r);
        if !fits(&cur) {
            let r = cur.invoke_responses.pop().expect("just pushed");
            cur.invoke_responses.push(too_large(&r));
        }
    }
    out.push_back(cur);
    let n = out.len();
    for (i, m) in out.iter_mut().enumerate() {
        m.more_chunked_messages = i + 1 < n;
        m.suppress_response = i + 1 == n && suppress;
    }
    out
}

fn too_large(r: &InvokeResponse) -> InvokeResponse {
    match r {
        InvokeResponse::Command(c) => InvokeResponse::Status(CommandStatus {
            path: c.path,
            status: StatusIB::new(Status::RESOURCE_EXHAUSTED),
            command_ref: c.command_ref,
        }),
        s => s.clone(),
    }
}
