//! ICD Management (Core 9.16.7) when the node's store cannot be written:
//! RegisterClient and UnregisterClient answer only once their change is
//! stored, and answer FAILURE, with the change undone, when it is not;
//! and the Check-In encryption procedure's failure (Core 4.22.4.1).

mod support;

use std::time::{Duration, Instant};

use support::wire::*;
use support::*;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::clusters::icd_management::{self as icdm, attr, cmd};
use weft_node::icd::IcdConfig;
use weft_node::icd::check_in;
use weft_node::runtime::{Config as NodeConfig, MemoryStore};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Tag, Value};

const KEY: [u8; 16] = [0x11; 16];
const KEY2: [u8; 16] = [0x22; 16];

fn world(store: MemoryStore) -> World {
    let mut c = IcdConfig::long_idle_time();
    c.idle_mode_duration = 600;
    c.maximum_check_in_backoff = 600;
    c.slow_polling = Duration::from_secs(600);
    c.clients_per_fabric = 2;
    let mut nc = NodeConfig::new("eth0");
    nc.icd = Some(c);
    World::configured(CommissioningFlow::Standard, nc, store, Instant::now())
}

fn register(
    w: &mut World,
    a: usize,
    s: SessionHandle,
    node: u64,
    subject: u64,
    key: [u8; 16],
    client_type: u64,
) -> Result<(), Status> {
    let f = vec![
        (0, u(node)),
        (1, u(subject)),
        (2, b(&key)),
        (4, u(client_type)),
    ];
    let r = w
        .invoke(
            a,
            s,
            icdm::ID,
            cmd::REGISTER_CLIENT,
            fields(&f),
            Some(cmd::REGISTER_CLIENT_RESPONSE),
        )
        .unwrap();
    match response(&r) {
        Ok((c, _)) => {
            assert_eq!(c, cmd::REGISTER_CLIENT_RESPONSE);
            Ok(())
        }
        Err(st) => Err(st.status),
    }
}

fn unregister(w: &mut World, a: usize, s: SessionHandle, node: u64) -> Status {
    let r = w
        .invoke(
            a,
            s,
            icdm::ID,
            cmd::UNREGISTER_CLIENT,
            fields(&[(0, u(node))]),
            None,
        )
        .unwrap();
    status(&r).status
}

/// RegisteredClients as (CheckInNodeID, MonitoredSubject, ClientType).
fn clients(w: &mut World, a: usize, s: SessionHandle) -> Vec<(u64, u64, u64)> {
    let Value::Array(items) = w.read(a, s, icdm::ID, attr::REGISTERED_CLIENTS).unwrap() else {
        panic!("a list")
    };
    let uint = |v: &Value, t: u8| match v {
        Value::Structure(f) => f.iter().find_map(|e| match (&e.tag, &e.value) {
            (Tag::Context(n), Value::Unsigned(x)) if *n == t => Some(*x),
            _ => None,
        }),
        _ => None,
    };
    items
        .iter()
        .map(|Element { value, .. }| {
            (
                uint(value, 1).unwrap(),
                uint(value, 2).unwrap(),
                uint(value, 4).unwrap(),
            )
        })
        .collect()
}

/// The registrations a restarted node finds in the store.
fn after_restart(w: World) -> Vec<(u64, u64, u64)> {
    let w = w.restart();
    let c = w.node.core();
    c.icd
        .as_ref()
        .unwrap()
        .registrations()
        .iter()
        .map(|r| (r.check_in_node, r.monitored_subject, r.client_type as u64))
        .collect()
}

// A new registration that cannot be stored is answered FAILURE and is not
// kept; one that is stored is answered with RegisterClientResponse.
// req: CORE-9.16.7.1-028
#[test]
fn a_new_registration_that_cannot_be_stored_fails() {
    let store = MemoryStore::default();
    let mut w = world(store.clone());
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    store.refuse_saves(1);
    assert_eq!(
        register(&mut w, a, c, ADMIN, ADMIN, KEY, 0),
        Err(Status::FAILURE)
    );
    assert_eq!(clients(&mut w, a, c), vec![]);
    // The store works again: the same command succeeds and the entry
    // survives a restart.
    assert_eq!(register(&mut w, a, c, ADMIN, ADMIN, KEY, 0), Ok(()));
    assert_eq!(clients(&mut w, a, c), vec![(ADMIN, ADMIN, 0)]);
    assert_eq!(after_restart(w), vec![(ADMIN, ADMIN, 0)]);
}

// An update of an existing entry that cannot be stored is answered
// FAILURE (by a status, not RegisterClientResponse) and the entry stays as
// it was, in memory and in the store.
// req: CORE-9.16.7.1-024, CORE-9.16.7.1-025
#[test]
fn an_update_that_cannot_be_stored_fails() {
    let store = MemoryStore::default();
    let mut w = world(store.clone());
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    assert_eq!(register(&mut w, a, c, ADMIN, ADMIN, KEY, 0), Ok(()));
    store.refuse_saves(1);
    assert_eq!(
        register(&mut w, a, c, ADMIN, 0x7777, KEY2, 1),
        Err(Status::FAILURE)
    );
    assert_eq!(clients(&mut w, a, c), vec![(ADMIN, ADMIN, 0)]);
    assert_eq!(after_restart(w), vec![(ADMIN, ADMIN, 0)]);
}

// A removal that cannot be stored is answered FAILURE and the entry stays.
// req: CORE-9.16.7.3-029, CORE-9.16.7.3-030
#[test]
fn a_removal_that_cannot_be_stored_fails() {
    let store = MemoryStore::default();
    let mut w = world(store.clone());
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    assert_eq!(register(&mut w, a, c, ADMIN, ADMIN, KEY, 0), Ok(()));
    store.refuse_saves(1);
    assert_eq!(unregister(&mut w, a, c, ADMIN), Status::FAILURE);
    assert_eq!(clients(&mut w, a, c), vec![(ADMIN, ADMIN, 0)]);
    assert_eq!(unregister(&mut w, a, c, ADMIN), Status::SUCCESS);
    assert_eq!(clients(&mut w, a, c), vec![]);
    assert_eq!(after_restart(w), vec![]);
}

// The encryption procedure fails, and gives no message, for a plaintext
// AES-CCM cannot take; at the limit it still succeeds.
// req: CORE-4.22.4.1-008
#[test]
fn check_in_encryption_failure() {
    let most = check_in::MAX_PLAINTEXT - 4;
    let sealed = check_in::seal(&KEY, 3, &vec![7; most]).expect("at the limit");
    let opened = check_in::open(&KEY, &sealed).unwrap();
    assert_eq!(opened.counter, 3);
    assert_eq!(opened.application_data.len(), most);
    assert_eq!(check_in::seal(&KEY, 3, &vec![7; most + 1]), None);
}
