//! Last Known Good UTC Time (Core 3.5.6.1): a node that accepted a CASE
//! peer while it had only the Last Known Good UTC Time checks again once
//! it has real time, closing sessions with peers whose certificates are
//! not valid then, and forgetting their Session Resumption State.

mod support;

use std::time::{Duration, Instant, UNIX_EPOCH};

use support::wire::*;
use support::*;
use weft_cert::MatterCert;
use weft_cert::cert::{Extension, key_identifier};
use weft_cert::dn::{self, AttrValue};
use weft_crypto::KeyPair;
use weft_node::clusters::time_synchronization::Config as TsConfig;
use weft_node::runtime::{Config as NodeConfig, MemoryStore};
use weft_onboarding::CommissioningFlow;
use weft_session::SessionEvent;
use weft_session::fabric::{EpochKey, OperationalCredentials};

/// Seconds from the Unix epoch to the Matter epoch (2000-01-01).
const MATTER_EPOCH: u64 = 946_684_800;

fn world() -> World {
    let mut cfg = NodeConfig::new("eth0");
    cfg.root.time_sync = Some(TsConfig {
        time_zone: None,
        ntp_client: None,
        ntp_server: false,
        time_sync_client: false,
        drift_ppm: 0,
    });
    World::configured(
        CommissioningFlow::Standard,
        cfg,
        MemoryStore::default(),
        Instant::now(),
    )
}

/// Operational credentials on the example fabric for admin `a`, with a
/// NOC that is valid only until `not_after` (Matter epoch-s).
fn join_until(w: &mut World, a: usize, not_after: u32) {
    let key = KeyPair::generate(&mut w.drbg);
    let node_id = w.admins[a].node_id;
    let mut c = MatterCert::decode(&vector("noc.tlv")).unwrap();
    c.subject.0.retain(|x| x.tag != dn::NOC_CAT);
    for x in c.subject.0.iter_mut() {
        if x.tag == dn::NODE_ID {
            x.value = AttrValue::Id(node_id);
        }
    }
    c.public_key = key.public_key().to_uncompressed();
    for e in c.extensions.iter_mut() {
        if let Extension::SubjectKeyId(k) = e {
            *k = key_identifier(&c.public_key);
        }
    }
    c.not_after = not_after;
    c.sign(&vector_key("icac"), &mut w.drbg);
    let creds = OperationalCredentials::new(
        1,
        rcac(),
        Some(icac()),
        c.encode(),
        key,
        &[EpochKey {
            start_time: 0,
            key: IPK,
        }],
    )
    .unwrap();
    w.admins[a].sm.set_fabrics(vec![creds.clone()]);
    w.admins[a].creds = Some(creds);
}

fn has_session(w: &mut World, peer: u64) -> bool {
    w.node
        .sessions()
        .sessions()
        .any(|(_, i)| i.peer_node_id == peer)
}

fn closed(w: &World, a: usize) -> bool {
    w.admins[a]
        .events
        .iter()
        .any(|e| matches!(e, SessionEvent::SessionClosed { .. }))
}

// req: CORE-3.5.6.1-006
#[test]
fn time_achieved_after_last_known_good_rechecks_peers() {
    let mut w = world();
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    // The node has no real time: it judges certificates by its Last Known
    // Good UTC Time, which commissioning moved to the NOC's not-before at
    // least.
    let lkg = w.node.core().last_known_good;
    assert!(w.node.core().utc_s().is_none());
    // A second administrator whose NOC ends a day after that.
    let b = w.admin();
    let end = lkg + 86_400;
    join_until(&mut w, b, end);
    let b_node = w.admins[b].node_id;
    let sb = w
        .case(b, NODE)
        .expect("accepted on the Last Known Good time");
    assert!(has_session(&mut w, b_node));
    w.admins[b].events.clear();
    w.admins[a].events.clear();
    // Real time arrives, past the end of b's NOC.
    let utc = UNIX_EPOCH + Duration::from_secs(MATTER_EPOCH + u64::from(end) + 3600);
    let now = w.now;
    w.node.set_wall_clock(Some((utc, 0)), now).unwrap();
    w.pump();
    assert!(w.node.core().utc_s().is_some());
    // b's session is gone, on both ends; a's (valid) is kept.
    assert!(!has_session(&mut w, b_node));
    assert!(closed(&w, b));
    assert!(w.admins[b].sm.session_info(sb).is_none());
    assert!(!closed(&w, a));
    let basic = weft_node::clusters::basic_information::ID;
    assert!(w.read(a, c, basic, 0x0001).is_ok());
    // b cannot come back: not by resumption (the node forgot it), and not
    // by a full CASE (its NOC has ended).
    w.admins[b].events.clear();
    assert!(w.case(b, NODE).is_none());
    assert!(!has_session(&mut w, b_node));
    // A time that moves on while trusted changes nothing more.
    let now = w.now + Duration::from_secs(10);
    let utc = utc + Duration::from_secs(10);
    w.advance(Duration::from_secs(10));
    w.node.set_wall_clock(Some((utc, 0)), now).unwrap();
    w.pump();
    assert!(w.read(a, c, basic, 0x0001).is_ok());
}
