//! Event records, numbering and buffering (7.14).

use std::collections::VecDeque;

use weft_tlv::{Element, Value};

use super::fabric::{Accessing, FABRIC_INDEX_TAG};
use crate::ib::{EventData, EventTimestamp, Priority};
use crate::message::encoded_len;
use crate::path::EventPath;

/// An event record's timestamp: System Time or POSIX Time in milliseconds
/// (CORE-7.14.1.2-002), fixed when the record is created
/// (CORE-7.14.1.2-001).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Timestamp {
    /// systime-ms.
    System(u64),
    /// posix-ms.
    Posix(u64),
}

/// An event record (7.14.1).
#[derive(Clone, Debug, PartialEq)]
pub struct EventRecord {
    /// Event number, unique and increasing for the life of the node.
    pub number: u64,
    /// Priority, which may override the defined one (CORE-7.14-001).
    pub priority: Priority,
    /// Endpoint.
    pub endpoint: u16,
    /// Cluster.
    pub cluster: u32,
    /// Event ID.
    pub event: u32,
    /// Timestamp.
    pub timestamp: Timestamp,
    /// The associated fabric of a fabric-sensitive event; `None` for an
    /// event that is not (CORE-7.14.4-001).
    pub fabric: Option<u8>,
    /// The event's fields as a structure, with FabricIndex for a
    /// fabric-sensitive event (CORE-7.14.4-004).
    pub data: Value,
}

impl EventRecord {
    /// Whether a read by `accessing` may report this record: records with
    /// no fabric are never fabric-filtered (CORE-7.14.4-002); others only
    /// to their own fabric (CORE-7.14.4-003).
    pub fn visible_to(&self, accessing: Accessing) -> bool {
        self.fabric.is_none() || accessing.is(self.fabric)
    }

    /// The record as an EventDataIB, uncompressed.
    pub fn to_ib(&self) -> EventData {
        EventData {
            path: EventPath::new(self.endpoint, self.cluster, self.event),
            event_number: Some(self.number),
            priority: self.priority,
            timestamp: match self.timestamp {
                Timestamp::System(t) => EventTimestamp::System(t),
                Timestamp::Posix(t) => EventTimestamp::Epoch(t),
            },
            data: self.data.clone(),
        }
    }

    fn size(&self) -> usize {
        // Path, number, priority and timestamp, plus the payload.
        32 + encoded_len(&self.data)
    }
}

/// A new event to log.
#[derive(Clone, Debug, PartialEq)]
pub struct NewEvent {
    /// Priority.
    pub priority: Priority,
    /// Endpoint.
    pub endpoint: u16,
    /// Cluster.
    pub cluster: u32,
    /// Event ID.
    pub event: u32,
    /// Timestamp at creation.
    pub timestamp: Timestamp,
    /// For a fabric-sensitive event, its associated fabric.
    pub fabric: Option<u8>,
    /// Fields (a structure; an empty one when the event has none).
    pub data: Value,
}

/// What happened to a logged event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Logged {
    /// The event number, or `None` if every stored record outranked it and
    /// there was no room.
    pub number: Option<u64>,
    /// A value the caller SHALL make persistent before the number is
    /// exposed, so numbers stay monotonic across restarts.
    pub persist: Option<u64>,
    /// Records evicted to make room.
    pub evicted: Vec<u64>,
}

/// The node's event log: numbering (7.14.1.1) and a bounded buffer with
/// priority eviction (7.14.2).
///
/// Numbering follows the strategy of 7.14.1.1: on start, the persisted
/// value is the first number, and `start + step` is persisted before any
/// number is used; when the counter reaches that reservation, the next one
/// is persisted.
#[derive(Debug)]
pub struct EventLog {
    next: u64,
    reserved: u64,
    step: u64,
    capacity: usize,
    used: usize,
    records: VecDeque<EventRecord>,
}

impl EventLog {
    /// A log resuming from the persisted counter (0 on first boot) with a
    /// reservation step and a buffer capacity in bytes. Returns the log and
    /// the value to persist before processing any message.
    pub fn new(persisted: u64, step: u64, capacity: usize) -> (Self, u64) {
        let step = step.max(1);
        let reserved = persisted.saturating_add(step);
        let log = Self {
            next: persisted,
            reserved,
            step,
            capacity,
            used: 0,
            records: VecDeque::new(),
        };
        (log, reserved)
    }

    /// The number the next event will get.
    pub fn next_number(&self) -> u64 {
        self.next
    }

    /// Logs an event.
    pub fn log(&mut self, e: NewEvent) -> Logged {
        let mut data = e.data;
        if let (Some(f), Value::Structure(m)) = (e.fabric, &mut data) {
            m.retain(|x| x.tag != FABRIC_INDEX_TAG);
            m.push(Element {
                tag: FABRIC_INDEX_TAG,
                value: Value::Unsigned(f.into()),
            });
        }
        let mut rec = EventRecord {
            number: 0,
            priority: e.priority,
            endpoint: e.endpoint,
            cluster: e.cluster,
            event: e.event,
            timestamp: e.timestamp,
            fabric: e.fabric,
            data,
        };
        let size = rec.size();
        let mut evicted = Vec::new();
        // CORE-7.14.2-003: overwrite only when there is not room for both.
        while self.used + size > self.capacity {
            // CORE-7.14.2-001 / -002: the oldest record of the lowest
            // priority not above the new one's goes first.
            let victim = self
                .records
                .iter()
                .enumerate()
                .filter(|(_, r)| r.priority <= rec.priority)
                .min_by_key(|(_, r)| (r.priority, r.number))
                .map(|(i, _)| i);
            match victim {
                Some(i) => {
                    let r = self.records.remove(i).expect("index from iter");
                    self.used -= r.size();
                    evicted.push(r.number);
                }
                None => {
                    return Logged {
                        number: None,
                        persist: None,
                        evicted,
                    };
                }
            }
        }
        // CORE-7.14.1.1-003: exactly one greater than the last.
        rec.number = self.next;
        self.next += 1;
        let mut persist = None;
        if self.next >= self.reserved {
            self.reserved = self.next.saturating_add(self.step);
            persist = Some(self.reserved);
        }
        self.used += size;
        let n = rec.number;
        self.records.push_back(rec);
        Logged {
            number: Some(n),
            persist,
            evicted,
        }
    }

    /// Bytes of buffer in use.
    pub fn used(&self) -> usize {
        self.used
    }

    /// Records with a number of at least `min`, in number order.
    pub fn since(&self, min: u64) -> impl Iterator<Item = &EventRecord> {
        self.records.iter().filter(move |r| r.number >= min)
    }

    /// All buffered records, in number order.
    pub fn records(&self) -> impl Iterator<Item = &EventRecord> {
        self.records.iter()
    }

    /// Drops every buffered record. Numbering goes on from where it was,
    /// so numbers stay monotonic (CORE-7.14.1.1-003).
    pub fn clear(&mut self) {
        self.records.clear();
        self.used = 0;
    }
}
