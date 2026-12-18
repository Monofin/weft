//! Event records, numbering and buffering (7.14).

use weft_im::Priority;
use weft_im::model::event::*;
use weft_im::model::fabric::{Accessing, FABRIC_INDEX_TAG};
use weft_tlv::Value;

fn ev(priority: Priority, fabric: Option<u8>) -> NewEvent {
    NewEvent {
        priority,
        endpoint: 1,
        cluster: 0x28,
        event: 0,
        timestamp: Timestamp::System(1000),
        fabric,
        data: Value::Structure(vec![]),
    }
}

// req: CORE-7.14.1.1-001, CORE-7.14.1.1-002, CORE-7.14.1.1-003, CORE-7.14.1.1-004
#[test]
fn numbers_increase_by_one_and_survive_restarts() {
    let (mut log, persist) = EventLog::new(0, 4, 1 << 16);
    assert_eq!(persist, 4);
    let mut stored = persist;
    let mut last = None;
    for _ in 0..10 {
        let l = log.log(ev(Priority::Info, None));
        let n = l.number.unwrap();
        if let Some(p) = l.persist {
            stored = p;
        }
        if let Some(prev) = last {
            assert_eq!(n, prev + 1);
        }
        // The stored value is always beyond every number handed out.
        assert!(stored > n);
        last = Some(n);
    }
    // Restart from what was stored: numbers keep increasing.
    let (mut log2, _) = EventLog::new(stored, 4, 1 << 16);
    assert!(log2.log(ev(Priority::Info, None)).number.unwrap() > last.unwrap());
}

// req: CORE-7.14-001, CORE-7.14.1-001, CORE-7.14.1.2-001, CORE-7.14.1.2-002
#[test]
fn records_keep_their_priority_and_creation_time() {
    let (mut log, _) = EventLog::new(0, 100, 1 << 16);
    let mut e = ev(Priority::Critical, None);
    e.timestamp = Timestamp::Posix(1_700_000_000_000);
    log.log(e);
    let r = log.records().next().unwrap();
    assert_eq!(r.priority, Priority::Critical);
    let ib = r.to_ib();
    assert_eq!(ib.event_number, Some(0));
    assert_eq!(
        ib.timestamp,
        weft_im::EventTimestamp::Epoch(1_700_000_000_000)
    );
    assert_eq!(ib.priority, Priority::Critical);
}

// req: CORE-7.14.2-001, CORE-7.14.2-002, CORE-7.14.2-003
#[test]
fn buffering_favours_priority_then_recency() {
    // Room for four records.
    let size = {
        let (mut probe, _) = EventLog::new(0, 100, 1 << 16);
        probe.log(ev(Priority::Debug, None));
        probe.used()
    };
    let (mut log, _) = EventLog::new(0, 100, 4 * size);
    for p in [
        Priority::Debug,
        Priority::Info,
        Priority::Critical,
        Priority::Debug,
    ] {
        assert!(log.log(ev(p, None)).evicted.is_empty());
    }
    // Full: a new Info event evicts the oldest Debug record.
    let l = log.log(ev(Priority::Info, None));
    assert_eq!(l.evicted, vec![0]);
    // A Debug event evicts the remaining (older) Debug record.
    let l = log.log(ev(Priority::Debug, None));
    assert_eq!(l.evicted, vec![3]);
    // Critical evicts the oldest of the lowest priority present.
    let l = log.log(ev(Priority::Critical, None));
    assert_eq!(l.evicted, vec![5]);
    // Now Info, Critical, Info, Critical remain: a Debug event cannot
    // displace them and is dropped.
    let l = log.log(ev(Priority::Debug, None));
    assert_eq!(l.number, None);
    let mut kept: Vec<u64> = log.records().map(|r| r.number).collect();
    kept.sort_unstable();
    assert_eq!(kept, vec![1, 2, 4, 6]);
    assert_eq!(log.since(4).count(), 2);
}

// req: CORE-7.14.4-001, CORE-7.14.4-002, CORE-7.14.4-003, CORE-7.14.4-004
#[test]
fn fabric_sensitive_events_are_filtered_by_fabric() {
    let (mut log, _) = EventLog::new(0, 100, 1 << 16);
    log.log(ev(Priority::Info, None));
    log.log(ev(Priority::Info, Some(2)));
    let rs: Vec<_> = log.records().collect();
    assert!(rs[0].visible_to(Accessing(1)) && rs[0].visible_to(Accessing::NONE));
    assert!(!rs[1].visible_to(Accessing(1)) && rs[1].visible_to(Accessing(2)));
    assert!(!rs[1].visible_to(Accessing::NONE));
    let Value::Structure(m) = &rs[1].data else {
        panic!()
    };
    assert_eq!(
        m.iter()
            .find(|e| e.tag == FABRIC_INDEX_TAG)
            .map(|e| &e.value),
        Some(&Value::Unsigned(2))
    );
    let Value::Structure(m) = &rs[0].data else {
        panic!()
    };
    assert!(m.is_empty());
}
