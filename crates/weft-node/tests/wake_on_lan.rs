//! Wake On LAN (App 1.12) on an application endpoint, end to end.

mod support;

use support::NODE;
use support::wire::*;
use weft_im::*;
use weft_node::app::wake_on_lan::{self as wol, Config, attr};
use weft_node::app::{Device, DeviceError};
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

const CLUSTER_REVISION: u32 = 0xFFFD;
const ATTRIBUTE_LIST: u32 = 0xFFFB;

const LL: [u8; 16] = [
    0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x55,
];

fn setup(d: Device) -> (World, usize, weft_message::SessionHandle, u16) {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    // A Basic Video Player has On/Off, Media Playback and Keypad Input
    // besides (DEV 10.2.4).
    let d = d
        .with_on_off(weft_node::app::on_off::Config {
            features: 0,
            on: true,
        })
        .with_media_playback(weft_node::app::media_playback::Config::new(0))
        .with_keypad_input(Default::default());
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0x0028, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"tv", e, now).unwrap();
    (w, a, c, n)
}

fn ids(v: Value) -> Vec<u64> {
    let Value::Array(m) = v else { panic!() };
    m.into_iter()
        .map(|e| match e.value {
            Value::Unsigned(n) => n,
            _ => panic!(),
        })
        .collect()
}

// Both addresses read back as configured: the MAC address as twelve
// upper-case hex digits, the link-local IPv6 address as 16 bytes; both
// are Fixed, so the thing cannot report them changed.
// req: APP-1.12.1-001, APP-1.12.4.1-001, APP-1.12.4.1-002, APP-1.12.4.1-003, APP-1.12.4.2-001, APP-1.12.4.2-002
#[test]
fn addresses_read_as_configured() {
    let mac = Config::mac([0x12, 0x34, 0x56, 0x78, 0xab, 0xcd]);
    assert_eq!(mac, "12345678ABCD");
    let cfg = Config {
        mac_address: Some(mac.clone()),
        link_local_address: Some(LL),
    };
    let (mut w, a, c, n) = setup(Device::new().with_wake_on_lan(cfg));
    assert_eq!(
        w.read_at(a, c, n, wol::ID, CLUSTER_REVISION).unwrap(),
        Value::Unsigned(1)
    );
    assert_eq!(
        w.read_at(a, c, n, wol::ID, attr::MAC_ADDRESS).unwrap(),
        Value::Utf8(mac)
    );
    assert_eq!(
        w.read_at(a, c, n, wol::ID, attr::LINK_LOCAL_ADDRESS)
            .unwrap(),
        Value::Bytes(LL.to_vec())
    );
    let now = w.now;
    assert!(
        w.node
            .report_attribute(
                b"tv",
                wol::ID,
                attr::MAC_ADDRESS,
                Value::Utf8("AABBCCDDEEFF".into()),
                now
            )
            .is_err()
    );
}

// Either address may be left out; the attribute list shows which.
// req: APP-1.12.4.1-001
#[test]
fn addresses_are_optional() {
    let cfg = Config {
        mac_address: Some("0011223344AA".into()),
        link_local_address: None,
    };
    let (mut w, a, c, n) = setup(Device::new().with_wake_on_lan(cfg));
    let list = ids(w.read_at(a, c, n, wol::ID, ATTRIBUTE_LIST).unwrap());
    assert!(list.contains(&0));
    assert!(!list.contains(&1));
    assert_eq!(
        w.read_at(a, c, n, wol::ID, attr::LINK_LOCAL_ADDRESS),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
}

// A MAC address that is not 48 bits in upper-case hex, or an IPv6
// address that is not link-local, is refused when the device is built.
// req: APP-1.12.4.1-002, APP-1.12.4.1-003, APP-1.12.4.2-002
#[test]
fn bad_addresses_are_refused() {
    let w = World::new(CommissioningFlow::Standard);
    let bad = |cfg: Config| {
        matches!(
            w.node.device(Device::new().with_wake_on_lan(cfg)),
            Err(DeviceError::Setting(wol::ID))
        )
    };
    for mac in [
        "12345678abcd",
        "12345678ABC",
        "1234567890ABCDEF",
        "12:34:56:78",
    ] {
        assert!(bad(Config {
            mac_address: Some(mac.into()),
            link_local_address: None,
        }));
    }
    let mut global = LL;
    global[0] = 0x20;
    global[1] = 0x01;
    assert!(bad(Config {
        mac_address: None,
        link_local_address: Some(global),
    }));
}
