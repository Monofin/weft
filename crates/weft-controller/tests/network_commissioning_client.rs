//! The commissioner's duties toward a Network Commissioning server (Core
//! 11.9.7.8): it re-arms the fail-safe before ConnectNetwork so that the
//! connection fits in it, and does not give up on the ConnectNetwork
//! before the interface's ConnectMaxTimeSeconds.

mod support;

use std::time::Duration;

use support::fake::{Fake, Side};
use support::*;
use weft_controller::commissioner::{Event, Target};
use weft_controller::commissioning::{
    Commissioning, Input, NetworkCredentials, Output, Request, transport_margin,
};
use weft_controller::discovery::{Discriminator, Filter};
use weft_controller::fields;
use weft_controller::ids::{general_commissioning as gc, network_commissioning as nc};
use weft_im::engine::model::Endpoint;
use weft_node::app::Device;
use weft_node::app::network_commissioning::Config as NcConfig;
use weft_node::app::thread_dataset::{encode, tlv};
use weft_tlv::Value;

const XPAN: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

/// A complete active dataset.
fn dataset() -> Vec<u8> {
    encode(&[
        (tlv::ACTIVE_TIMESTAMP, &1u64.to_be_bytes()),
        (tlv::CHANNEL, &[0, 0, 15]),
        (tlv::CHANNEL_MASK, &[0, 4, 0x07, 0xFF, 0xF8, 0x00]),
        (tlv::EXTENDED_PAN_ID, &XPAN),
        (tlv::NETWORK_KEY, &[0x11; 16]),
        (tlv::MESH_LOCAL_PREFIX, &[0xFD, 0, 0, 0, 0, 0, 0, 0]),
        (tlv::NETWORK_NAME, b"Home"),
        (tlv::PAN_ID, &[0x12, 0x34]),
        (tlv::PSKC, &[0x22; 16]),
        (tlv::SECURITY_POLICY, &[0x02, 0xA0, 0xF7, 0xF8]),
    ])
}

/// The ArmFailSafe sent last before the ConnectNetwork to `ep`: its
/// expiry.
fn rearm_before_connect(dev: &Fake, ep: u16) -> u64 {
    let c = dev
        .sent
        .iter()
        .position(|s| s.endpoint == ep && s.cluster == nc::ID && s.command == nc::CONNECT_NETWORK)
        .expect("ConnectNetwork");
    let arm = &dev.sent[c - 1];
    assert_eq!((arm.cluster, arm.command), (gc::ID, gc::ARM_FAIL_SAFE));
    fields::uint(&arm.fields, 0).expect("ExpiryLengthSeconds")
}

// Before ConnectNetwork the fail-safe is armed again for the usual expiry
// plus the interface's ConnectMaxTimeSeconds, within the commissionee's
// MaxCumulativeFailsafeSeconds; the dataset goes as the octets given.
// req: CORE-11.9.7.8-017, CORE-11.9.7.4-005
#[test]
fn the_fail_safe_is_rearmed_for_the_connection() {
    let mut s = Side::new();
    let mut dev =
        Fake::new().with_interfaces(&[(0, nc::FEATURE_ETHERNET), (1, nc::FEATURE_THREAD)]);
    dev.set(1, nc::ID, nc::CONNECT_MAX_TIME_SECONDS, Value::Unsigned(90));
    let mut p = s.params();
    p.network = Some(NetworkCredentials::Thread { dataset: dataset() });
    let mut f = Commissioning::new(p.clone());
    let o = s.run(&mut f, &mut dev, Input::Start);
    assert!(matches!(o, Output::Done(_)), "{o:?}");
    // FailSafeExpiryLengthSeconds 60 + 90.
    assert_eq!(rearm_before_connect(&dev, 1), 150);
    let add = dev
        .sent
        .iter()
        .find(|s| s.command == nc::ADD_OR_UPDATE_THREAD_NETWORK)
        .expect("added");
    assert_eq!(fields::bytes(&add.fields, 0), Some(&dataset()[..]));
    // The flow waits for the ConnectNetworkResponse that long at least.
    let connect = Request::Invoke {
        endpoint: 1,
        cluster: nc::ID,
        command: nc::CONNECT_NETWORK,
        fields: Value::Structure(vec![]),
        response: Some(nc::CONNECT_NETWORK_RESPONSE),
        timed: false,
        wait: true,
    };
    assert_eq!(
        f.response_wait(&connect),
        Some(Duration::from_secs(90) + transport_margin())
    );

    // Capped by MaxCumulativeFailsafeSeconds.
    let mut dev = Fake::new().with_interfaces(&[(0, nc::FEATURE_THREAD)]);
    dev.set(
        0,
        nc::ID,
        nc::CONNECT_MAX_TIME_SECONDS,
        Value::Unsigned(255),
    );
    dev.set(
        0,
        gc::ID,
        gc::BASIC_COMMISSIONING_INFO,
        Value::Structure(vec![
            weft_tlv::Element::new(weft_tlv::Tag::Context(0), Value::Unsigned(60)),
            weft_tlv::Element::new(weft_tlv::Tag::Context(1), Value::Unsigned(200)),
        ]),
    );
    let mut f = Commissioning::new(p);
    s.run(&mut f, &mut dev, Input::Start);
    assert_eq!(rearm_before_connect(&dev, 0), 200);
}

// A Weft node with a Thread interface whose radio never answers the
// ConnectNetwork: the commissioner does not give up on it before the
// interface's ConnectMaxTimeSeconds (here 200 s, beyond the 30 s it gives
// any response).
// req: CORE-11.9.7.8-008
#[test]
fn connect_network_gets_connect_max_time() {
    let mut w = World::new();
    let (_, clusters) = w
        .node
        .device(Device::new().with_network_commissioning(NcConfig {
            connect_max_time_s: 200,
            ..NcConfig::thread(0, 4)
        }))
        .unwrap();
    let mut e = Endpoint {
        device_types: vec![(0x0019, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"thread", e, now).unwrap();
    let mut p = w.c().params(ADMIN_VENDOR);
    p.network = Some(NetworkCredentials::Thread { dataset: dataset() });
    let filter = Filter {
        discriminator: Discriminator::Long(DISCRIMINATOR),
        vendor_product: Some((0xFFF1, 0x8000)),
    };
    assert!(w.c().commission(Target::Discover(filter), PASSCODE, p, now));
    // Until the radio has the ConnectNetwork (and never answers it).
    let start = w.now;
    loop {
        let c = w.node.take_commands();
        if c.iter()
            .any(|(_, c)| c.cluster == nc::ID && c.command == nc::CONNECT_NETWORK)
        {
            break;
        }
        assert!(w.now - start < Duration::from_secs(60), "no ConnectNetwork");
        w.advance(Duration::from_millis(50));
    }
    let sent = w.now;
    let ended = |e: &Event| matches!(e, Event::Question(_) | Event::Done(_));
    assert!(w.until(0, Duration::from_secs(195), ended).is_none());
    assert!(w.until(0, Duration::from_secs(60), ended).is_some());
    let waited = w.now - sent;
    assert!(
        waited >= Duration::from_secs(200),
        "gave up after {waited:?}"
    );
}

// Commissioning configures the network without scanning; a scan the
// application asks of the commissionee is waited for as long as the
// interface's ScanMaxTimeSeconds.
// req: CORE-11.9.7.1-004, CORE-11.9.7.1-009
#[test]
fn scans_are_left_to_need_and_given_their_time() {
    let mut s = Side::new();
    let mut dev = Fake::new().with_interfaces(&[(0, nc::FEATURE_WIFI)]);
    dev.set(0, nc::ID, nc::SCAN_MAX_TIME_SECONDS, Value::Unsigned(45));
    let mut p = s.params();
    p.network = Some(NetworkCredentials::WiFi {
        ssid: b"home".to_vec(),
        credentials: b"passphrase".to_vec(),
    });
    let mut f = Commissioning::new(p);
    let o = s.run(&mut f, &mut dev, Input::Start);
    assert!(matches!(o, Output::Done(_)), "{o:?}");
    assert!(
        !dev.sent
            .iter()
            .any(|s| s.cluster == nc::ID && s.command == nc::SCAN_NETWORKS)
    );
    let scan = Request::Invoke {
        endpoint: 0,
        cluster: nc::ID,
        command: nc::SCAN_NETWORKS,
        fields: Value::Structure(vec![]),
        response: Some(0x01),
        timed: false,
        wait: true,
    };
    assert_eq!(
        f.response_wait(&scan),
        Some(Duration::from_secs(45) + transport_margin())
    );
}

// Beyond ScanMaxTimeSeconds the client allows for the message layer's
// retries of the request and of the response: every MRP transmission at
// the default idle interval with the largest jitter, both ways.
// req: CORE-11.9.7.1-005
#[test]
fn scans_get_time_for_retries() {
    use weft_message::mrp::{MRP_MAX_TRANSMISSIONS, MrpParameters, backoff};
    let idle = MrpParameters::default().idle_interval;
    let least: Duration = (0..MRP_MAX_TRANSMISSIONS)
        .map(|n| backoff(idle, n, 0.0))
        .sum();
    let m = transport_margin();
    assert!(m >= 2 * least, "{m:?}");
    assert!(m <= Duration::from_secs(15), "{m:?}");
    let mut s = Side::new();
    let mut dev = Fake::new().with_interfaces(&[(0, nc::FEATURE_WIFI)]);
    dev.set(0, nc::ID, nc::SCAN_MAX_TIME_SECONDS, Value::Unsigned(10));
    let mut p = s.params();
    p.network = Some(NetworkCredentials::WiFi {
        ssid: b"home".to_vec(),
        credentials: b"passphrase".to_vec(),
    });
    let mut f = Commissioning::new(p);
    s.run(&mut f, &mut dev, Input::Start);
    let scan = Request::Invoke {
        endpoint: 0,
        cluster: nc::ID,
        command: nc::SCAN_NETWORKS,
        fields: Value::Structure(vec![]),
        response: Some(0x01),
        timed: false,
        wait: true,
    };
    let w = f.response_wait(&scan).unwrap();
    assert!(w > Duration::from_secs(10) && w == Duration::from_secs(10) + m);
}

// Without concurrent connection the ConnectNetwork goes unanswered; the
// client then looks for the node on the operational network for the
// interface's ConnectMaxTimeSeconds and, beyond it, the fail-safe expiry
// it armed for the discovery: not for ConnectMaxTimeSeconds alone.
// req: CORE-11.9.7.8-009
#[test]
fn non_concurrent_connect_allows_for_discovery() {
    let mut s = Side::new();
    let mut dev = Fake::new().with_interfaces(&[(0, nc::FEATURE_WIFI)]);
    dev.set(0, nc::ID, nc::CONNECT_MAX_TIME_SECONDS, Value::Unsigned(40));
    dev.set(
        0,
        gc::ID,
        gc::SUPPORTS_CONCURRENT_CONNECTION,
        Value::Bool(false),
    );
    let mut p = s.params();
    p.network = Some(NetworkCredentials::WiFi {
        ssid: b"home".to_vec(),
        credentials: b"passphrase".to_vec(),
    });
    let mut f = Commissioning::new(p.clone());
    assert_eq!(f.case_wait(), None);
    s.run(&mut f, &mut dev, Input::Start);
    assert!(!f.concurrent());
    // FailSafeExpiryLengthSeconds 60 beyond ConnectMaxTimeSeconds 40.
    assert_eq!(f.case_wait(), Some(Duration::from_secs(100)));
    // With concurrent connection the response tells.
    let mut dev = Fake::new().with_interfaces(&[(0, nc::FEATURE_WIFI)]);
    let mut f = Commissioning::new(p);
    s.run(&mut f, &mut dev, Input::Start);
    assert_eq!(f.case_wait(), None);
}
