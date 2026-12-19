//! Network Commissioning (Core 11.9) for a Wi-Fi or Thread interface on a
//! Secondary Network Interface endpoint (DEV 2.8), and beside a Thread
//! Border Router (DEV 15.4.4), end to end.

mod support;

use std::time::Duration;

use support::wire::*;
use support::{NODE, b, field, fields, response, u};
use weft_im::engine::client::{ClientEvent, Interaction};
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::network_commissioning::{
    self as nc, Action, Config, Network, ScanResult, networking,
};
use weft_node::app::thread_border_router as tbr;
use weft_node::app::thread_dataset::{encode, tlv};
use weft_node::app::{Device, DeviceCommand, Effect};
use weft_node::clusters::general_commissioning as gc;
use weft_node::clusters::network_commissioning::{attr, cmd, feature};
use weft_node::device_types::Violation;
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

const CLUSTER_REVISION: u32 = 0xFFFD;
const FEATURE_MAP: u32 = 0xFFFC;
const ACCEPTED: u32 = 0xFFF9;
const SNI: u32 = 0x0019;

/// A complete active dataset.
fn dataset(xpan: [u8; 8], ts: u64) -> Vec<u8> {
    encode(&[
        (tlv::ACTIVE_TIMESTAMP, &ts.to_be_bytes()),
        (tlv::CHANNEL, &[0, 0, 15]),
        (tlv::CHANNEL_MASK, &[0, 4, 0x07, 0xFF, 0xF8, 0x00]),
        (tlv::EXTENDED_PAN_ID, &xpan),
        (tlv::NETWORK_KEY, &[0x11; 16]),
        (tlv::MESH_LOCAL_PREFIX, &[0xFD, 0, 0, 0, 0, 0, 0, 0]),
        (tlv::NETWORK_NAME, b"Home"),
        (tlv::PAN_ID, &[0x12, 0x34]),
        (tlv::PSKC, &[0x22; 16]),
        (tlv::SECURITY_POLICY, &[0x02, 0xA0, 0xF7, 0xF8]),
    ])
}

const XPAN: [u8; 8] = [0xDE, 0xAD, 0x00, 0xBE, 0xEF, 0x00, 0xCA, 0xFE];
const XPAN2: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

fn thread(max: u8) -> Config {
    Config {
        max_networks: max,
        ..Config::thread(0b1_1010, 4)
    }
}

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn expose(w: &mut World, key: &[u8], d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(SNI, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(key, e, now).unwrap()
}

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = expose(&mut w, b"radio", d);
    w.node.take_effects();
    T { w, a, c, n }
}

impl T {
    fn rd(&mut self, attribute: u32) -> Value {
        self.w
            .read_at(self.a, self.c, self.n, nc::ID, attribute)
            .unwrap()
    }

    fn rd_err(&mut self, attribute: u32) -> Status {
        self.w
            .read_at(self.a, self.c, self.n, nc::ID, attribute)
            .unwrap_err()
    }

    fn call(&mut self, command: u32, f: Value, resp: u32) -> Result<(u32, Value), StatusIB> {
        let r = self
            .w
            .invoke_at(self.a, self.c, self.n, nc::ID, command, f, Some(resp))
            .unwrap();
        response(&r)
    }

    /// A NetworkConfigResponse: (NetworkingStatus, NetworkIndex).
    fn config(&mut self, command: u32, f: Value) -> Result<(u64, Option<u64>), StatusIB> {
        let (id, f) = self.call(command, f, cmd::NETWORK_CONFIG_RESPONSE)?;
        assert_eq!(id, cmd::NETWORK_CONFIG_RESPONSE);
        let Some(Value::Unsigned(st)) = field(&f, 0) else {
            panic!("NetworkingStatus")
        };
        let index = match field(&f, 2) {
            Some(Value::Unsigned(i)) => Some(*i),
            None => None,
            _ => panic!("NetworkIndex"),
        };
        Ok((*st, index))
    }

    fn add_thread(&mut self, raw: &[u8], breadcrumb: Option<u64>) -> (u64, Option<u64>) {
        let mut f = vec![(0, b(raw))];
        if let Some(bc) = breadcrumb {
            f.push((1, u(bc)));
        }
        self.config(cmd::ADD_OR_UPDATE_THREAD_NETWORK, fields(&f))
            .unwrap()
    }

    fn add_wifi(&mut self, ssid: &[u8], creds: &[u8]) -> (u64, Option<u64>) {
        self.config(
            cmd::ADD_OR_UPDATE_WIFI_NETWORK,
            fields(&[(0, b(ssid)), (1, b(creds))]),
        )
        .unwrap()
    }

    fn remove(&mut self, id: &[u8]) -> (u64, Option<u64>) {
        self.config(cmd::REMOVE_NETWORK, fields(&[(0, b(id))]))
            .unwrap()
    }

    fn reorder(&mut self, id: &[u8], index: u64) -> (u64, Option<u64>) {
        self.config(cmd::REORDER_NETWORK, fields(&[(0, b(id)), (1, u(index))]))
            .unwrap()
    }

    fn start(&mut self, command: u32, f: Value, resp: u32) -> Interaction {
        self.w
            .start_invoke_at(self.a, self.c, self.n, nc::ID, command, f, Some(resp))
    }

    fn handed(&mut self) -> DeviceCommand {
        let mut c = self.w.node.take_commands();
        assert_eq!(c.len(), 1, "one command handed over");
        c.remove(0).1
    }

    fn answer(&mut self, i: Interaction) -> Option<Result<(u32, Value), StatusIB>> {
        self.w
            .events_of(self.a, i)
            .into_iter()
            .find_map(|e| match e {
                ClientEvent::InvokeResponse(_, r) => Some(response(&r)),
                _ => None,
            })
    }

    fn rep(&mut self, cluster: u32, attribute: u32, v: Value) -> bool {
        let now = self.w.now;
        self.w
            .node
            .report_attribute(b"radio", cluster, attribute, v, now)
            .is_ok()
    }

    fn arm(&mut self, seconds: u64) {
        let r = self
            .w
            .invoke(
                self.a,
                self.c,
                gc::ID,
                gc::cmd::ARM_FAIL_SAFE,
                fields(&[(0, u(seconds)), (1, u(7))]),
                Some(gc::cmd::ARM_FAIL_SAFE_RESPONSE),
            )
            .unwrap();
        let (_, f) = response(&r).unwrap();
        assert_eq!(field(&f, 0), Some(&u(0)));
    }

    fn breadcrumb(&mut self) -> Value {
        self.w
            .read_at(self.a, self.c, 0, gc::ID, gc::attr::BREADCRUMB)
            .unwrap()
    }

    fn effects(&mut self) -> Vec<Effect> {
        self.w
            .node
            .take_effects()
            .into_iter()
            .filter(|(n, _)| *n == self.n)
            .map(|(_, e)| e)
            .collect()
    }

    /// The Networks list: (NetworkID, Connected).
    fn networks(&mut self) -> Vec<(Vec<u8>, bool)> {
        let Value::Array(l) = self.rd(attr::NETWORKS) else {
            panic!("Networks")
        };
        l.into_iter()
            .map(|e| {
                let (Some(Value::Bytes(id)), Some(Value::Bool(c))) =
                    (field(&e.value, 0), field(&e.value, 1))
                else {
                    panic!("NetworkInfoStruct")
                };
                (id.clone(), *c)
            })
            .collect()
    }

    fn last(&mut self) -> (Value, Value, Value) {
        (
            self.rd(attr::LAST_NETWORKING_STATUS),
            self.rd(attr::LAST_NETWORK_ID),
            self.rd(attr::LAST_CONNECT_ERROR_VALUE),
        )
    }
}

fn st(s: u8) -> u64 {
    s.into()
}

// ----- attributes -----------------------------------------------------------

// A Thread interface: revision 2, the TH feature, its Thread attributes,
// none of Wi-Fi's, the commands of TH, and nothing configured or tried yet.
// req: CORE-11.9.1-001, CORE-11.9.4-001, CORE-11.9.6.1-001, CORE-11.9.6.10-001, CORE-11.9.6.11-001, CORE-11.9.6.11-002, CORE-11.9.6.6-002, CORE-11.9.6.7-002, CORE-11.9.6.8-002, CORE-11.9.6.5-001, CORE-11.9.6.5-002, CORE-11.9.7.4-001
#[test]
fn thread_interface_reads() {
    let mut t = setup(Device::new().with_network_commissioning(thread(1)));
    assert_eq!(t.rd(CLUSTER_REVISION), u(2));
    assert_eq!(t.rd(FEATURE_MAP), u(feature::THREAD.into()));
    assert_eq!(t.rd(attr::MAX_NETWORKS), u(1));
    assert!(t.networks().is_empty());
    assert_eq!(t.rd(attr::SCAN_MAX_TIME_SECONDS), u(30));
    assert_eq!(t.rd(attr::CONNECT_MAX_TIME_SECONDS), u(60));
    assert_eq!(t.rd(attr::INTERFACE_ENABLED), Value::Bool(true));
    assert_eq!(t.last(), (Value::Null, Value::Null, Value::Null));
    assert_eq!(t.rd(attr::SUPPORTED_THREAD_FEATURES), u(0b1_1010));
    // Thread 1.3.0 is Version TLV value 4.
    assert_eq!(t.rd(attr::THREAD_VERSION), u(4));
    assert_eq!(
        t.rd_err(attr::SUPPORTED_WIFI_BANDS),
        Status::UNSUPPORTED_ATTRIBUTE
    );
    let Value::Array(accepted) = t.rd(ACCEPTED) else {
        panic!()
    };
    let accepted: Vec<Value> = accepted.into_iter().map(|e| e.value).collect();
    assert_eq!(accepted, [u(0), u(3), u(4), u(6), u(8)]);
}

// A Wi-Fi interface lists its bands and takes AddOrUpdateWiFiNetwork,
// not the Thread command.
// req: CORE-11.9.4-001, CORE-11.9.6.9-001, CORE-11.9.7.3-001
#[test]
fn wifi_interface_reads() {
    let mut t = setup(Device::new().with_network_commissioning(Config::wifi(&[0, 2], 4)));
    assert_eq!(t.rd(FEATURE_MAP), u(feature::WIFI.into()));
    let Value::Array(bands) = t.rd(attr::SUPPORTED_WIFI_BANDS) else {
        panic!()
    };
    assert_eq!(
        bands.into_iter().map(|e| e.value).collect::<Vec<_>>(),
        [u(0), u(2)]
    );
    assert_eq!(
        t.rd_err(attr::THREAD_VERSION),
        Status::UNSUPPORTED_ATTRIBUTE
    );
    let Value::Array(accepted) = t.rd(ACCEPTED) else {
        panic!()
    };
    let accepted: Vec<Value> = accepted.into_iter().map(|e| e.value).collect();
    assert_eq!(accepted, [u(0), u(2), u(4), u(6), u(8)]);
}

// Configurations the cluster cannot have fail the build.
// req: CORE-11.9.6.1-002, CORE-11.9.6.9-001
#[test]
fn unsound_configurations_fail() {
    let w = World::new(CommissioningFlow::Standard);
    let bad = |c: Config| {
        w.node
            .device(Device::new().with_network_commissioning(c))
            .is_err()
    };
    assert!(bad(Config {
        max_networks: 0,
        ..thread(1)
    }));
    let net = Network::thread(&dataset(XPAN, 1)).unwrap();
    let other = Network::thread(&dataset(XPAN2, 1)).unwrap();
    assert!(bad(Config {
        networks: vec![net.clone(), other.clone()],
        ..thread(1)
    }));
    assert!(bad(Config {
        networks: vec![net.clone(), net.clone()],
        ..thread(2)
    }));
    assert!(
        !w.node
            .device(Device::new().with_network_commissioning(Config {
                networks: vec![net, other],
                ..thread(2)
            }))
            .is_err()
    );
    assert!(bad(Config::wifi(&[], 1)));
    assert!(bad(Config {
        networks: vec![Network::wifi(b"x", b"abc")],
        ..Config::wifi(&[0], 1)
    }));
    assert!(Network::thread(b"\x01\x02").is_none());
}

// Off the root node a Network Commissioning cluster is on a Secondary
// Network Interface endpoint; such an endpoint takes it with Thread
// Network Diagnostics. The node commissions concurrently.
// req: CORE-11.9.8.1-001, CORE-11.9.8.1-002, CORE-11.9.8.1-003, CORE-11.9.8.1-004, DEV-2.8-001, DEV-2.8.3-001, DEV-2.8.3-T001, DEV-2.8.3-T002
#[test]
fn a_secondary_interface_is_its_own_device_type() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let (_, clusters) = w
        .node
        .device(Device::new().with_network_commissioning(thread(1)))
        .unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    match w.node.expose(b"x", e, now) {
        Err(ExposeError::DeviceType(v)) => {
            assert!(v.contains(&Violation::ClusterNeedsDeviceType {
                cluster: nc::ID,
                device_type: SNI
            }))
        }
        r => panic!("{r:?}"),
    }
    let n = expose(
        &mut w,
        b"radio",
        Device::new()
            .with_network_commissioning(thread(1))
            .with_thread_network_diagnostics(
                weft_node::app::thread_network_diagnostics::Config::full(),
            ),
    );
    assert!(n > 0);
    // The root keeps the primary (Ethernet) interface.
    assert_eq!(
        w.read_at(a, c, 0, nc::ID, FEATURE_MAP),
        Ok(u(feature::ETHERNET.into()))
    );
    assert_eq!(
        w.read_at(a, c, 0, gc::ID, gc::attr::SUPPORTS_CONCURRENT_CONNECTION),
        Ok(Value::Bool(true))
    );
}

// ----- the fail-safe --------------------------------------------------------

// Every command but the responses needs an armed fail-safe.
// req: CORE-11.9.7.1-003, CORE-11.9.7.4-002, CORE-11.9.7.6-003, CORE-11.9.7.8-003, CORE-11.9.7.3-002
#[test]
fn commands_need_the_fail_safe() {
    let mut t = setup(Device::new().with_network_commissioning(thread(1)));
    let raw = dataset(XPAN, 1);
    let tries = [
        (cmd::SCAN_NETWORKS, fields(&[]), cmd::SCAN_NETWORKS_RESPONSE),
        (
            cmd::ADD_OR_UPDATE_THREAD_NETWORK,
            fields(&[(0, b(&raw))]),
            cmd::NETWORK_CONFIG_RESPONSE,
        ),
        (
            cmd::REMOVE_NETWORK,
            fields(&[(0, b(&XPAN))]),
            cmd::NETWORK_CONFIG_RESPONSE,
        ),
        (
            cmd::CONNECT_NETWORK,
            fields(&[(0, b(&XPAN))]),
            cmd::CONNECT_NETWORK_RESPONSE,
        ),
        (
            cmd::REORDER_NETWORK,
            fields(&[(0, b(&XPAN)), (1, u(0))]),
            cmd::NETWORK_CONFIG_RESPONSE,
        ),
    ];
    for (c, f, r) in tries {
        assert_eq!(
            t.call(c, f, r).unwrap_err().status,
            Status::FAILSAFE_REQUIRED,
            "{c}"
        );
    }
    assert!(t.w.node.take_commands().is_empty());
    let mut t = setup(Device::new().with_network_commissioning(Config::wifi(&[0], 2)));
    let r = t.call(
        cmd::ADD_OR_UPDATE_WIFI_NETWORK,
        fields(&[(0, b(b"home")), (1, b(b"passphrase"))]),
        cmd::NETWORK_CONFIG_RESPONSE,
    );
    assert_eq!(r.unwrap_err().status, Status::FAILSAFE_REQUIRED);
}

// ----- AddOrUpdateThreadNetwork, RemoveNetwork ------------------------------

// An addition goes at the end, an update keeps its place; the response
// says where, and LastNetworkingStatus and LastNetworkID follow each
// response. The radio hears the list; the Breadcrumb is set on success
// only. The NetworkID is the Extended PAN ID.
// req: CORE-11.9.7.4-001, CORE-11.9.7.4-003, CORE-11.9.7.4-004, CORE-11.9.7.5-001, CORE-11.9.7.5-003, CORE-11.9.7.5-004, CORE-11.9.7.5-006, CORE-11.9.7.5-007, CORE-11.9.7.7-001, CORE-11.9.7.7-002, CORE-11.9.7.7-003, CORE-11.9.7.7-004, CORE-11.9.7.1-013, CORE-11.9.7.1-014, CORE-11.9.6.2-001, CORE-11.9.6.1-002, CORE-11.9.6.6-001, CORE-11.9.6.7-001, CORE-11.9.8.3-001, CORE-11.9.8.3-003
#[test]
fn add_and_update_thread_networks() {
    let mut t = setup(Device::new().with_network_commissioning(thread(2)));
    t.arm(60);
    let one = dataset(XPAN, 1);
    assert_eq!(
        t.add_thread(&one, Some(11)),
        (st(networking::SUCCESS), Some(0))
    );
    assert_eq!(t.breadcrumb(), u(11));
    assert_eq!(t.networks(), [(XPAN.to_vec(), false)]);
    assert_eq!(t.last(), (u(0), b(&XPAN), Value::Null),);
    assert_eq!(
        t.effects(),
        [Effect::NetworkCommissioning(Action::Configure(vec![
            Network::thread(&one).unwrap()
        ]))]
    );
    let two = dataset(XPAN2, 1);
    assert_eq!(t.add_thread(&two, None), (st(networking::SUCCESS), Some(1)));
    // An update keeps the place.
    let one_b = dataset(XPAN, 2);
    assert_eq!(
        t.add_thread(&one_b, Some(12)),
        (st(networking::SUCCESS), Some(0))
    );
    assert_eq!(
        t.networks(),
        [(XPAN.to_vec(), false), (XPAN2.to_vec(), false)]
    );
    let effects = t.effects();
    assert_eq!(
        effects.last(),
        Some(&Effect::NetworkCommissioning(Action::Configure(vec![
            Network::thread(&one_b).unwrap(),
            Network::thread(&two).unwrap()
        ])))
    );
    // Full: a third network is refused, the Breadcrumb unchanged.
    let three = dataset([3; 8], 1);
    assert_eq!(
        t.add_thread(&three, Some(13)),
        (st(networking::BOUNDS_EXCEEDED), None)
    );
    assert_eq!(t.breadcrumb(), u(12));
    assert_eq!(t.last(), (u(2), b(&[3; 8]), Value::Null));
    // An update of a listed network is still taken when full.
    assert_eq!(t.add_thread(&one, None), (st(networking::SUCCESS), Some(0)));
    assert_eq!(t.networks().len(), 2);
}

// A dataset that is not one is refused with a status other than Success,
// as an addition or an update.
// req: CORE-11.9.7.5-002, CORE-11.9.7.5-005
#[test]
fn bad_datasets_are_refused() {
    let mut t = setup(Device::new().with_network_commissioning(thread(2)));
    t.arm(60);
    // No sub-TLVs to speak of.
    assert_eq!(
        t.add_thread(&[0x01, 0x05, 0x00], Some(3)),
        (st(networking::OUT_OF_RANGE), None)
    );
    assert_eq!(t.last().1, Value::Null);
    // Too long for the command.
    assert_eq!(
        t.add_thread(&[0u8; 255], None),
        (st(networking::OUT_OF_RANGE), None)
    );
    // An Extended PAN ID but no network key: not a network to join.
    let partial = encode(&[(tlv::EXTENDED_PAN_ID, &XPAN), (tlv::CHANNEL, &[0, 0, 15])]);
    assert_eq!(
        t.add_thread(&partial, None),
        (st(networking::OUT_OF_RANGE), None)
    );
    assert_eq!(t.last().1, b(&XPAN));
    assert!(t.networks().is_empty());
    assert_eq!(
        t.add_thread(&dataset(XPAN, 1), None).0,
        st(networking::SUCCESS)
    );
    // The update with a broken dataset leaves the entry.
    assert_eq!(
        t.add_thread(&partial, None),
        (st(networking::OUT_OF_RANGE), None)
    );
    assert_eq!(t.networks(), [(XPAN.to_vec(), false)]);
    assert_eq!(t.breadcrumb(), u(7));
}

// RemoveNetwork takes the entry out and leaves the others in order; an
// unknown or malformed NetworkID is refused.
// req: CORE-11.9.7.6-001, CORE-11.9.7.6-002, CORE-11.9.7.6-004, CORE-11.9.7.6-005, CORE-11.9.7.6-006, CORE-11.9.7.7-004, CORE-11.9.6.7-001
#[test]
fn remove_network() {
    let mut t = setup(Device::new().with_network_commissioning(thread(3)));
    t.arm(60);
    for x in [XPAN, XPAN2, [3; 8]] {
        t.add_thread(&dataset(x, 1), None);
    }
    assert_eq!(
        t.remove(&[9; 8]),
        (st(networking::NETWORK_ID_NOT_FOUND), None)
    );
    assert_eq!(t.last().1, b(&[9; 8]));
    assert_eq!(t.remove(&[]), (st(networking::OUT_OF_RANGE), None));
    assert_eq!(t.remove(&[1; 33]), (st(networking::OUT_OF_RANGE), None));
    t.effects();
    assert_eq!(t.remove(&XPAN2), (st(networking::SUCCESS), Some(1)));
    assert_eq!(
        t.networks(),
        [(XPAN.to_vec(), false), ([3; 8].to_vec(), false)]
    );
    assert_eq!(t.last().1, b(&XPAN2));
    assert!(matches!(
        t.effects().as_slice(),
        [Effect::NetworkCommissioning(Action::Configure(l))] if l.len() == 2
    ));
}

// ----- Wi-Fi ----------------------------------------------------------------

// AddOrUpdateWiFiNetwork keeps the credentials to itself: the list shows
// the SSID only, as octets. Credentials of a length or form 11.9.7.3
// does not list, and SSIDs that are empty or too long, are refused.
// req: CORE-11.9.7.3-001, CORE-11.9.7.3-003, CORE-11.9.5.5-001, CORE-11.9.7.5-001, CORE-11.9.7.5-002, CORE-11.9.7.5-003, CORE-11.9.7.5-004, CORE-11.9.6.2-001
#[test]
fn add_wifi_networks() {
    let mut t = setup(Device::new().with_network_commissioning(Config::wifi(&[0, 2], 3)));
    t.arm(60);
    let ssid = [0xC3, 0x28, b'n', b'e', b't'];
    assert_eq!(
        t.add_wifi(&ssid, b"correct horse"),
        (st(networking::SUCCESS), Some(0))
    );
    assert_eq!(t.networks(), [(ssid.to_vec(), false)]);
    assert_eq!(t.add_wifi(b"open", b""), (st(networking::SUCCESS), Some(1)));
    assert_eq!(
        t.add_wifi(b"wep", b"abcde"),
        (st(networking::SUCCESS), Some(2))
    );
    assert_eq!(
        t.add_wifi(b"more", b"12345678"),
        (st(networking::BOUNDS_EXCEEDED), None)
    );
    assert_eq!(t.remove(b"wep").0, st(networking::SUCCESS));
    for creds in [&b"abc"[..], b"abcdef", &[b'g'; 64], &[b'a'; 65]] {
        assert_eq!(
            t.add_wifi(b"x", creds),
            (st(networking::OUT_OF_RANGE), None)
        );
    }
    assert_eq!(
        t.add_wifi(b"", b"12345678"),
        (st(networking::OUT_OF_RANGE), None)
    );
    assert_eq!(
        t.add_wifi(&[b'a'; 33], b"12345678"),
        (st(networking::OUT_OF_RANGE), None)
    );
    // A raw PSK of 64 hex digits.
    assert_eq!(
        t.add_wifi(b"psk", &[b'a'; 64]),
        (st(networking::SUCCESS), Some(2))
    );
    let e = t.effects();
    let Some(Effect::NetworkCommissioning(Action::Configure(l))) = e.last() else {
        panic!("{e:?}")
    };
    assert_eq!(l[0], Network::wifi(&ssid, b"correct horse"));
}

// ReorderNetwork as in the examples of 11.9.7.10; an index past the end
// is OutOfRange, an unknown NetworkID NetworkIdNotFound, the same place a
// success that changes nothing.
// req: CORE-11.9.7.10-001, CORE-11.9.7.10-002, CORE-11.9.7.10-003, CORE-11.9.7.10-004, CORE-11.9.7.10-005, CORE-11.9.7.10-006, CORE-11.9.7.10-007, CORE-11.9.7.10-008, CORE-11.9.7.10-009, CORE-11.9.6.2-003, CORE-11.9.6.2-004, CORE-11.9.8.3-001
#[test]
fn reorder_networks() {
    let mut t = setup(Device::new().with_network_commissioning(Config::wifi(&[0], 4)));
    t.arm(60);
    let names: [&[u8]; 4] = [b"FancyCat", b"BlueDolphin", b"Home-Guest", b"WillowTree"];
    for n in names {
        t.add_wifi(n, b"passphrase");
    }
    let ids = |t: &mut T| t.networks().into_iter().map(|(i, _)| i).collect::<Vec<_>>();
    let v = |l: &[&[u8]]| l.iter().map(|s| s.to_vec()).collect::<Vec<_>>();
    assert_eq!(
        t.reorder(b"Home-Guest", 0),
        (st(networking::SUCCESS), Some(0))
    );
    assert_eq!(
        ids(&mut t),
        v(&[b"Home-Guest", b"FancyCat", b"BlueDolphin", b"WillowTree"])
    );
    assert_eq!(
        t.reorder(b"FancyCat", 3),
        (st(networking::SUCCESS), Some(3))
    );
    assert_eq!(
        ids(&mut t),
        v(&[b"Home-Guest", b"BlueDolphin", b"WillowTree", b"FancyCat"])
    );
    assert_eq!(
        t.reorder(b"FancyCat", 4),
        (st(networking::OUT_OF_RANGE), None)
    );
    assert_eq!(
        t.reorder(b"Nobody", 0),
        (st(networking::NETWORK_ID_NOT_FOUND), None)
    );
    t.effects();
    let version =
        t.w.node
            .engine
            .model
            .cluster(t.n, nc::ID)
            .unwrap()
            .instance
            .data_version;
    assert_eq!(
        t.reorder(b"BlueDolphin", 1),
        (st(networking::SUCCESS), Some(1))
    );
    assert!(t.effects().is_empty());
    assert_eq!(
        ids(&mut t),
        v(&[b"Home-Guest", b"BlueDolphin", b"WillowTree", b"FancyCat"])
    );
    // Only the Last* attributes moved, not the list: the data version
    // moves for them, the list is unchanged.
    let now =
        t.w.node
            .engine
            .model
            .cluster(t.n, nc::ID)
            .unwrap()
            .instance
            .data_version;
    assert!(now >= version);
}

// ----- ScanNetworks ----------------------------------------------------------

fn thread_result(xpan: u64, lqi: u8) -> ScanResult {
    ScanResult::Thread {
        pan_id: 0x1234,
        extended_pan_id: xpan,
        network_name: "Home".into(),
        channel: 15,
        version: 4,
        extended_address: [7; 8],
        rssi: -60,
        lqi,
    }
}

// A Thread scan goes to the radio with the command, which answers when
// the radio is done; the node sets LastNetworkingStatus first and puts
// the strongest (by LQI) first. A second scan meanwhile is BUSY; the SSID
// field means nothing to a Thread interface.
// req: CORE-11.9.7.1-001, CORE-11.9.7.1-006, CORE-11.9.7.1-012, CORE-11.9.7.1-013, CORE-11.9.7.2-001, CORE-11.9.7.2-002, CORE-11.9.7.2-003, CORE-11.9.7.2-006, CORE-11.9.7.2-007, CORE-11.9.6.6-001
#[test]
fn thread_scan() {
    let mut t = setup(Device::new().with_network_commissioning(thread(1)));
    t.arm(60);
    let i = t.start(
        cmd::SCAN_NETWORKS,
        fields(&[(0, b(b"ignored")), (1, u(21))]),
        cmd::SCAN_NETWORKS_RESPONSE,
    );
    let c = t.handed();
    assert_eq!(
        t.effects(),
        [Effect::NetworkCommissioning(Action::Scan { ssid: None })]
    );
    assert_eq!(
        t.call(cmd::SCAN_NETWORKS, fields(&[]), cmd::SCAN_NETWORKS_RESPONSE)
            .unwrap_err()
            .status,
        Status::BUSY
    );
    let now = t.w.now;
    let f = nc::scan_response(
        networking::SUCCESS,
        None,
        &[
            thread_result(1, 10),
            thread_result(2, 200),
            thread_result(3, 90),
        ],
    );
    assert!(
        t.w.node
            .complete_command_response(c.ticket, f, now)
            .unwrap()
    );
    let (id, f) = t.answer(i).unwrap().unwrap();
    assert_eq!(id, cmd::SCAN_NETWORKS_RESPONSE);
    assert_eq!(field(&f, 0), Some(&u(0)));
    let Some(Value::Array(r)) = field(&f, 3) else {
        panic!("{f:?}")
    };
    let order: Vec<&Value> = r.iter().filter_map(|e| field(&e.value, 1)).collect();
    assert_eq!(order, [&u(2), &u(3), &u(1)]);
    assert_eq!(t.rd(attr::LAST_NETWORKING_STATUS), u(0));
    assert_eq!(t.breadcrumb(), u(21));
    // A failed scan: its status, no results, the Breadcrumb left.
    let i = t.start(
        cmd::SCAN_NETWORKS,
        fields(&[(1, u(22))]),
        cmd::SCAN_NETWORKS_RESPONSE,
    );
    let c = t.handed();
    let f = nc::scan_response(
        networking::REGULATORY_ERROR,
        Some("no domain"),
        &[thread_result(1, 1)],
    );
    let now = t.w.now;
    t.w.node
        .complete_command_response(c.ticket, f, now)
        .unwrap();
    let (_, f) = t.answer(i).unwrap().unwrap();
    assert_eq!(field(&f, 0), Some(&u(st(networking::REGULATORY_ERROR))));
    assert_eq!(field(&f, 3), Some(&Value::Array(vec![])));
    assert_eq!(t.rd(attr::LAST_NETWORKING_STATUS), u(6));
    assert_eq!(t.breadcrumb(), u(21));
    // A radio that cannot scan at all fails the command; the next is taken.
    let i = t.start(cmd::SCAN_NETWORKS, fields(&[]), cmd::SCAN_NETWORKS_RESPONSE);
    let c = t.handed();
    let now = t.w.now;
    t.w.node
        .complete_command(c.ticket, Err(Status::BUSY), now)
        .unwrap();
    assert_eq!(t.answer(i).unwrap().unwrap_err().status, Status::BUSY);
    t.start(cmd::SCAN_NETWORKS, fields(&[]), cmd::SCAN_NETWORKS_RESPONSE);
    t.handed();
}

fn wifi_result(ssid: &[u8], rssi: Option<i8>) -> ScanResult {
    ScanResult::WiFi {
        security: 0b1000,
        ssid: ssid.to_vec(),
        bssid: [1, 2, 3, 4, 5, 6],
        channel: 6,
        band: Some(0),
        rssi,
    }
}

// A directed Wi-Fi scan names its SSID to the radio and gets only that
// SSID back, the strongest first; a malformed SSID is OutOfRange at once;
// no SSID (or null) scans for all.
// req: CORE-11.9.7.1-001, CORE-11.9.7.1-002, CORE-11.9.7.1-010, CORE-11.9.7.1-011, CORE-11.9.7.2-002, CORE-11.9.7.2-004, CORE-11.9.7.2-005, CORE-11.9.5.6-001
#[test]
fn wifi_scan() {
    let mut t = setup(Device::new().with_network_commissioning(Config::wifi(&[0, 2], 2)));
    t.arm(60);
    let i = t.start(
        cmd::SCAN_NETWORKS,
        fields(&[(0, b(b"home"))]),
        cmd::SCAN_NETWORKS_RESPONSE,
    );
    let c = t.handed();
    assert_eq!(
        t.effects(),
        [Effect::NetworkCommissioning(Action::Scan {
            ssid: Some(b"home".to_vec())
        })]
    );
    let f = nc::scan_response(
        networking::SUCCESS,
        None,
        &[
            wifi_result(b"home", None),
            wifi_result(b"other", Some(-30)),
            wifi_result(b"home", Some(-50)),
            wifi_result(b"home", Some(-40)),
        ],
    );
    let now = t.w.now;
    t.w.node
        .complete_command_response(c.ticket, f, now)
        .unwrap();
    let (_, f) = t.answer(i).unwrap().unwrap();
    let Some(Value::Array(r)) = field(&f, 2) else {
        panic!("{f:?}")
    };
    let seen: Vec<(Value, Option<Value>)> = r
        .iter()
        .map(|e| {
            (
                field(&e.value, 1).unwrap().clone(),
                field(&e.value, 5).cloned(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            (b(b"home"), Some(Value::Signed(-40))),
            (b(b"home"), Some(Value::Signed(-50))),
            (b(b"home"), None),
        ]
    );
    for bad in [b(b""), b(&[b'a'; 33])] {
        let (_, f) = t
            .call(
                cmd::SCAN_NETWORKS,
                fields(&[(0, bad)]),
                cmd::SCAN_NETWORKS_RESPONSE,
            )
            .unwrap();
        assert_eq!(field(&f, 0), Some(&u(st(networking::OUT_OF_RANGE))));
        assert_eq!(t.rd(attr::LAST_NETWORKING_STATUS), u(1));
    }
    assert!(t.w.node.take_commands().is_empty());
    t.start(
        cmd::SCAN_NETWORKS,
        fields(&[(0, Value::Null)]),
        cmd::SCAN_NETWORKS_RESPONSE,
    );
    t.handed();
    assert_eq!(
        t.effects(),
        [Effect::NetworkCommissioning(Action::Scan { ssid: None })]
    );
}

// ----- ConnectNetwork --------------------------------------------------------

fn connect(t: &mut T, id: &[u8], breadcrumb: u64) -> (Interaction, DeviceCommand) {
    let i = t.start(
        cmd::CONNECT_NETWORK,
        fields(&[(0, b(id)), (1, u(breadcrumb))]),
        cmd::CONNECT_NETWORK_RESPONSE,
    );
    (i, t.handed())
}

// ConnectNetwork goes to the radio with the network's configuration; its
// outcome sets the Last* attributes and the Connected flags before the
// response goes. A failure carries the radio's error value; a success
// none. A second attempt meanwhile is BUSY; unknown networks are refused
// at once.
// req: CORE-11.9.7.8-001, CORE-11.9.7.8-002, CORE-11.9.7.8-005, CORE-11.9.7.8-006, CORE-11.9.7.8-007, CORE-11.9.7.8-010, CORE-11.9.7.8-011, CORE-11.9.7.8-012, CORE-11.9.7.8-018, CORE-11.9.7.9-001, CORE-11.9.7.9-002, CORE-11.9.7.9-003, CORE-11.9.7.9-005, CORE-11.9.6.6-001, CORE-11.9.6.7-001, CORE-11.9.6.8-001, CORE-11.9.6.8-003, CORE-11.9.5.5-002, CORE-11.9.7.1-006
#[test]
fn connect_network() {
    let mut t = setup(Device::new().with_network_commissioning(thread(2)));
    t.arm(60);
    let one = dataset(XPAN, 1);
    t.add_thread(&one, None);
    t.add_thread(&dataset(XPAN2, 1), None);
    // Unknown, malformed.
    let (_, f) = t
        .call(
            cmd::CONNECT_NETWORK,
            fields(&[(0, b(&[5; 8]))]),
            cmd::CONNECT_NETWORK_RESPONSE,
        )
        .unwrap();
    assert_eq!(field(&f, 0), Some(&u(st(networking::NETWORK_ID_NOT_FOUND))));
    assert_eq!(field(&f, 2), Some(&Value::Null));
    assert_eq!(t.last(), (u(3), b(&[5; 8]), Value::Null));
    let (_, f) = t
        .call(
            cmd::CONNECT_NETWORK,
            fields(&[(0, b(&[]))]),
            cmd::CONNECT_NETWORK_RESPONSE,
        )
        .unwrap();
    assert_eq!(field(&f, 0), Some(&u(st(networking::OUT_OF_RANGE))));
    // A failure: AuthFailure with the radio's code.
    t.effects();
    let (i, c) = connect(&mut t, &XPAN2, 30);
    assert_eq!(
        t.effects(),
        [Effect::NetworkCommissioning(Action::Connect(
            Network::thread(&dataset(XPAN2, 1)).unwrap()
        ))]
    );
    // Busy meanwhile, for a connection and for a scan.
    let busy = t.call(
        cmd::CONNECT_NETWORK,
        fields(&[(0, b(&XPAN))]),
        cmd::CONNECT_NETWORK_RESPONSE,
    );
    assert_eq!(busy.unwrap_err().status, Status::BUSY);
    let busy = t.call(cmd::SCAN_NETWORKS, fields(&[]), cmd::SCAN_NETWORKS_RESPONSE);
    assert_eq!(busy.unwrap_err().status, Status::BUSY);
    let now = t.w.now;
    let f = nc::connect_response(networking::AUTH_FAILURE, Some("bad key"), Some(15));
    t.w.node
        .complete_command_response(c.ticket, f, now)
        .unwrap();
    let (id, f) = t.answer(i).unwrap().unwrap();
    assert_eq!(id, cmd::CONNECT_NETWORK_RESPONSE);
    assert_eq!(field(&f, 0), Some(&u(7)));
    assert_eq!(field(&f, 2), Some(&Value::Signed(15)));
    assert_eq!(t.last(), (u(7), b(&XPAN2), Value::Signed(15)));
    assert_eq!(
        t.networks(),
        [(XPAN.to_vec(), false), (XPAN2.to_vec(), false)]
    );
    assert_eq!(t.breadcrumb(), u(7));
    // A success: that entry is the connected one, the error value null
    // whatever the radio gave.
    let (i, c) = connect(&mut t, &XPAN, 31);
    let now = t.w.now;
    let f = nc::connect_response(networking::SUCCESS, None, Some(99));
    t.w.node
        .complete_command_response(c.ticket, f, now)
        .unwrap();
    let (_, f) = t.answer(i).unwrap().unwrap();
    assert_eq!(field(&f, 0), Some(&u(0)));
    assert_eq!(field(&f, 2), Some(&Value::Null));
    assert_eq!(t.last(), (u(0), b(&XPAN), Value::Null));
    assert_eq!(
        t.networks(),
        [(XPAN.to_vec(), true), (XPAN2.to_vec(), false)]
    );
    assert_eq!(t.breadcrumb(), u(31));
    // Completed plainly: the node's success.
    let (i, c) = connect(&mut t, &XPAN2, 32);
    let now = t.w.now;
    t.w.node.complete_command(c.ticket, Ok(()), now).unwrap();
    let (_, f) = t.answer(i).unwrap().unwrap();
    assert_eq!(field(&f, 0), Some(&u(0)));
    // The order did not change; only the connected entry did.
    assert_eq!(
        t.networks(),
        [(XPAN.to_vec(), false), (XPAN2.to_vec(), true)]
    );
}

// Before connecting, the other interfaces drop connections to networks
// they no longer list.
// req: CORE-11.9.7.8-004
#[test]
fn other_interfaces_drop_unlisted_connections() {
    let mut t = setup(Device::new().with_network_commissioning(Config::wifi(&[0], 1)));
    let other = expose(
        &mut t.w,
        b"thread",
        Device::new().with_network_commissioning(thread(1)),
    );
    t.arm(60);
    t.add_wifi(b"home", b"passphrase");
    // The Wi-Fi interface is on "home"; the network is then removed,
    // the connection stays.
    assert!(t.rep(nc::ID, attr::NETWORKS, b(b"home")));
    assert_eq!(t.networks(), [(b"home".to_vec(), true)]);
    t.remove(b"home");
    t.w.node.take_effects();
    // A connection on the Thread interface.
    let (a, c) = (t.a, t.c);
    let raw = dataset(XPAN, 1);
    t.w.invoke_at(
        a,
        c,
        other,
        nc::ID,
        cmd::ADD_OR_UPDATE_THREAD_NETWORK,
        fields(&[(0, b(&raw))]),
        Some(cmd::NETWORK_CONFIG_RESPONSE),
    )
    .unwrap();
    t.w.start_invoke_at(
        a,
        c,
        other,
        nc::ID,
        cmd::CONNECT_NETWORK,
        fields(&[(0, b(&XPAN))]),
        Some(cmd::CONNECT_NETWORK_RESPONSE),
    );
    let e = t.w.node.take_effects();
    assert!(e.contains(&(t.n, Effect::NetworkCommissioning(Action::Disconnect))));
    assert!(
        !e.iter()
            .any(|(n, x)| *n == other && *x == Effect::NetworkCommissioning(Action::Disconnect))
    );
    // A listed connection is left alone.
    let mut t = setup(Device::new().with_network_commissioning(Config::wifi(&[0], 1)));
    let other = expose(
        &mut t.w,
        b"thread",
        Device::new().with_network_commissioning(thread(1)),
    );
    t.arm(60);
    t.add_wifi(b"home", b"passphrase");
    assert!(t.rep(nc::ID, attr::NETWORKS, b(b"home")));
    let (a, c) = (t.a, t.c);
    t.w.invoke_at(
        a,
        c,
        other,
        nc::ID,
        cmd::ADD_OR_UPDATE_THREAD_NETWORK,
        fields(&[(0, b(&raw))]),
        Some(cmd::NETWORK_CONFIG_RESPONSE),
    )
    .unwrap();
    t.w.node.take_effects();
    t.w.start_invoke_at(
        a,
        c,
        other,
        nc::ID,
        cmd::CONNECT_NETWORK,
        fields(&[(0, b(&XPAN))]),
        Some(cmd::CONNECT_NETWORK_RESPONSE),
    );
    assert!(
        !t.w.node
            .take_effects()
            .iter()
            .any(|(_, x)| *x == Effect::NetworkCommissioning(Action::Disconnect))
    );
}

// ----- tentative configuration ------------------------------------------------

// What the fail-safe context changed goes back when it expires: the list
// as it was before, the radio told to revert, a connection still waiting
// ended with TIMEOUT.
// req: CORE-11.9.8.3-002, CORE-11.9.8.3-006, CORE-11.9.7.8-013
#[test]
fn the_fail_safe_expiring_reverts() {
    let one = Network::thread(&dataset(XPAN, 1)).unwrap();
    let mut t = setup(Device::new().with_network_commissioning(Config {
        networks: vec![one.clone()],
        ..thread(2)
    }));
    t.arm(30);
    t.add_thread(&dataset(XPAN2, 1), None);
    t.remove(&XPAN);
    assert_eq!(t.networks(), [(XPAN2.to_vec(), false)]);
    let (i, _) = connect(&mut t, &XPAN2, 1);
    t.w.node.take_effects();
    t.w.advance(Duration::from_secs(31));
    assert_eq!(t.answer(i).unwrap().unwrap_err().status, Status::TIMEOUT);
    assert_eq!(t.networks(), [(XPAN.to_vec(), false)]);
    assert_eq!(
        t.effects(),
        [Effect::NetworkCommissioning(Action::Revert(vec![one]))]
    );
}

// CommissioningComplete commits the configuration: a later expiry of a
// new fail-safe does not undo it, and it is what a restart finds. What a
// context left uncommitted is not saved.
// req: CORE-11.9.8.3-002, CORE-11.9.8.3-005
#[test]
fn commissioning_complete_commits() {
    let mut t = setup(Device::new().with_network_commissioning(thread(2)));
    t.arm(60);
    t.add_thread(&dataset(XPAN, 1), None);
    let (i, c) = connect(&mut t, &XPAN, 1);
    let now = t.w.now;
    t.w.node.complete_command(c.ticket, Ok(()), now).unwrap();
    t.answer(i);
    let (a, s) = (t.a, t.c);
    assert_eq!(t.w.complete(a, s), 0);
    t.arm(5);
    t.add_thread(&dataset(XPAN2, 1), None);
    t.w.advance(Duration::from_secs(6));
    assert_eq!(t.networks(), [(XPAN.to_vec(), true)]);
    // A tentative change, then a restart: the committed list comes back.
    t.arm(60);
    t.add_thread(&dataset(XPAN2, 1), None);
    let T { w, .. } = t;
    let mut w = w.restart();
    let n = expose(
        &mut w,
        b"radio",
        Device::new().with_network_commissioning(thread(2)),
    );
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).expect("CASE");
    let Value::Array(l) = w.read_at(a, c, n, nc::ID, attr::NETWORKS).unwrap() else {
        panic!()
    };
    assert_eq!(l.len(), 1);
    assert_eq!(field(&l[0].value, 0), Some(&b(&XPAN)));
}

// ----- the radio's reports ----------------------------------------------------

// The radio reports the network it is on and the outcome of attempts of
// its own; InterfaceEnabled is written to the radio and reported back.
// req: CORE-11.9.6.6-001, CORE-11.9.6.7-001, CORE-11.9.6.8-001, CORE-11.9.6.8-003, CORE-11.9.6.5-001, CORE-11.9.5.5-002
#[test]
fn the_radio_reports() {
    let mut t = setup(Device::new().with_network_commissioning(thread(1)));
    t.arm(60);
    t.add_thread(&dataset(XPAN, 1), None);
    assert!(t.rep(nc::ID, attr::NETWORKS, b(&XPAN)));
    assert_eq!(t.networks(), [(XPAN.to_vec(), true)]);
    // Lost, and a failed attempt to get back.
    assert!(t.rep(nc::ID, attr::NETWORKS, Value::Null));
    assert!(t.rep(nc::ID, attr::LAST_NETWORKING_STATUS, u(9)));
    assert!(t.rep(nc::ID, attr::LAST_NETWORK_ID, b(&XPAN)));
    assert!(t.rep(nc::ID, attr::LAST_CONNECT_ERROR_VALUE, Value::Signed(-3)));
    assert_eq!(t.networks(), [(XPAN.to_vec(), false)]);
    assert_eq!(t.last(), (u(9), b(&XPAN), Value::Signed(-3)));
    // A success clears the error value; an error value with a success
    // standing is refused.
    assert!(t.rep(nc::ID, attr::LAST_NETWORKING_STATUS, u(0)));
    assert_eq!(t.last(), (u(0), b(&XPAN), Value::Null));
    assert!(!t.rep(nc::ID, attr::LAST_CONNECT_ERROR_VALUE, Value::Signed(1)));
    assert!(!t.rep(nc::ID, attr::LAST_NETWORKING_STATUS, u(13)));
    assert!(!t.rep(nc::ID, attr::MAX_NETWORKS, u(2)));
    // InterfaceEnabled.
    let (a, c, n) = (t.a, t.c, t.n);
    let path = AttributePath::new(n, nc::ID, attr::INTERFACE_ENABLED);
    assert_eq!(
        t.w.write(a, c, path, Value::Bool(false)).unwrap(),
        [Status::SUCCESS]
    );
    assert_eq!(t.rd(attr::INTERFACE_ENABLED), Value::Bool(false));
    assert!(t.effects().contains(&Effect::Written {
        cluster: nc::ID,
        attribute: attr::INTERFACE_ENABLED,
        value: Value::Bool(false)
    }));
    assert!(t.rep(nc::ID, attr::INTERFACE_ENABLED, Value::Bool(true)));
    assert_eq!(t.rd(attr::INTERFACE_ENABLED), Value::Bool(true));
}

// ----- a device that follows its radio ----------------------------------------

// On a device that follows its radio's reports, a change of the list is
// the node's once the radio took it (and so its Breadcrumb); nothing
// shows before. A refusal the node gives alone stands at once.
// req: CORE-11.9.7.5-003, CORE-11.9.7.1-013, CORE-11.9.7.7-001
#[test]
fn following_device_changes_on_completion() {
    let mut t = setup(
        Device::new()
            .with_network_commissioning(thread(1))
            .following_reports(),
    );
    t.arm(60);
    let raw = dataset(XPAN, 1);
    let i = t.start(
        cmd::ADD_OR_UPDATE_THREAD_NETWORK,
        fields(&[(0, b(&raw)), (1, u(40))]),
        cmd::NETWORK_CONFIG_RESPONSE,
    );
    let c = t.handed();
    assert_eq!(
        c.effects,
        [Effect::NetworkCommissioning(Action::Configure(vec![
            Network::thread(&raw).unwrap()
        ]))]
    );
    assert!(t.networks().is_empty());
    assert_eq!(t.last().0, Value::Null);
    assert_eq!(t.breadcrumb(), u(7));
    let now = t.w.now;
    t.w.node.complete_command(c.ticket, Ok(()), now).unwrap();
    let (_, f) = t.answer(i).unwrap().unwrap();
    assert_eq!(field(&f, 2), Some(&u(0)));
    assert_eq!(t.networks(), [(XPAN.to_vec(), false)]);
    assert_eq!(t.last().0, u(0));
    assert_eq!(t.breadcrumb(), u(40));
    // Full: refused by the node itself, at once.
    let (s, _) = t.add_thread(&dataset(XPAN2, 1), None);
    assert_eq!(s, st(networking::BOUNDS_EXCEEDED));
    assert!(t.w.node.take_commands().is_empty());
    assert_eq!(t.last().0, u(2));
    // A connection: the flags change with the radio's outcome.
    let (i, c) = connect(&mut t, &XPAN, 41);
    assert_eq!(t.networks(), [(XPAN.to_vec(), false)]);
    let now = t.w.now;
    t.w.node
        .complete_command_response(c.ticket, nc::connect_response(0, None, None), now)
        .unwrap();
    t.answer(i);
    assert_eq!(t.networks(), [(XPAN.to_vec(), true)]);
    assert_eq!(t.breadcrumb(), u(41));
}

// ----- beside a Thread Border Router (DEV 15.4.4) -----------------------------

fn tbr_config() -> tbr::Config {
    tbr::Config {
        pan_change: true,
        border_router_name: "ACME Router (74be)._meshcop._udp".into(),
        border_agent_id: [0xA5; 16],
        thread_version: 4,
        interface_enabled: false,
        active_dataset: None,
        pending_dataset: None,
    }
}

fn router(nc: Config) -> Device {
    Device::new()
        .with_thread_border_router_management(tbr_config())
        .with_thread_network_diagnostics(weft_node::app::thread_network_diagnostics::Config::full())
        .with_network_commissioning(nc)
}

fn expose_router(w: &mut World, d: Device) -> Result<u16, ExposeError> {
    let (_, clusters) = w.node.device(d).map_err(|_| ExposeError::NotExposed)?;
    let mut e = Endpoint {
        device_types: vec![(0x0091, 2), (SNI, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"radio", e, now)
}

// Beside a border router there is room for one network only.
// req: DEV-15.4.4-002
#[test]
fn a_border_router_interface_has_one_network() {
    let w = World::new(CommissioningFlow::Standard);
    assert!(w.node.device(router(thread(2))).is_err());
    assert!(w.node.device(router(thread(1))).is_ok());
    let wifi_beside = Device::new()
        .with_thread_border_router_management(tbr_config())
        .with_network_commissioning(Config::wifi(&[0], 3));
    assert!(w.node.device(wifi_beside).is_ok());
}

// The border router's network is the list: what its radio reports shows
// here, and what is added or removed here is set on the border router.
// req: DEV-15.4.4-001, DEV-15.4.4-002, CORE-11.9.6.2-001
#[test]
fn the_border_router_and_its_interface_are_one() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = expose_router(&mut w, router(thread(1))).unwrap();
    w.node.take_effects();
    let mut t = T { w, a, c, n };
    assert_eq!(t.rd(attr::MAX_NETWORKS), u(1));
    assert!(t.networks().is_empty());
    // The radio has a network: it shows on both.
    let raw = dataset(XPAN, 5);
    assert!(t.rep(tbr::ID, tbr::attr::ACTIVE_DATASET_TIMESTAMP, b(&raw)));
    assert!(t.rep(tbr::ID, tbr::attr::INTERFACE_ENABLED, Value::Bool(true)));
    assert_eq!(t.networks(), [(XPAN.to_vec(), true)]);
    assert_eq!(t.rd(attr::INTERFACE_ENABLED), Value::Bool(true));
    // Removed here: the border router leaves it.
    t.arm(60);
    assert_eq!(t.remove(&XPAN), (st(networking::SUCCESS), Some(0)));
    assert!(
        t.effects()
            .contains(&Effect::ThreadBorderRouter(tbr::Action::Abandon))
    );
    let (a, c, n) = (t.a, t.c, t.n);
    assert_eq!(
        t.w.read_at(a, c, n, tbr::ID, tbr::attr::ACTIVE_DATASET_TIMESTAMP),
        Ok(Value::Null)
    );
    assert!(t.networks().is_empty());
    // Added here: the border router takes it.
    let other = dataset(XPAN2, 9);
    assert_eq!(
        t.add_thread(&other, None),
        (st(networking::SUCCESS), Some(0))
    );
    assert!(
        t.effects()
            .contains(&Effect::ThreadBorderRouter(tbr::Action::SetActiveDataset(
                other.clone()
            )))
    );
    assert_eq!(
        t.w.read_at(a, c, n, tbr::ID, tbr::attr::ACTIVE_DATASET_TIMESTAMP),
        Ok(u(9))
    );
    assert_eq!(t.networks(), [(XPAN2.to_vec(), true)]);
    // One network: another is out of bounds.
    assert_eq!(
        t.add_thread(&dataset([3; 8], 1), None),
        (st(networking::BOUNDS_EXCEEDED), None)
    );
    // The fail-safe expiring takes the border router back to the network
    // it had before.
    t.w.advance(Duration::from_secs(61));
    assert!(
        t.effects()
            .contains(&Effect::ThreadBorderRouter(tbr::Action::SetActiveDataset(
                raw.clone()
            )))
    );
    assert_eq!(t.networks(), [(XPAN.to_vec(), true)]);
    assert_eq!(
        t.w.read_at(a, c, n, tbr::ID, tbr::attr::ACTIVE_DATASET_TIMESTAMP),
        Ok(u(5))
    );
}

// On a following border router, a change here goes to the radio and shows
// on both once the radio reports it.
// req: DEV-15.4.4-001
#[test]
fn a_following_border_router_shows_what_its_radio_reports() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = expose_router(&mut w, router(thread(1)).following_reports()).unwrap();
    w.node.take_effects();
    let mut t = T { w, a, c, n };
    t.arm(60);
    let raw = dataset(XPAN, 3);
    let i = t.start(
        cmd::ADD_OR_UPDATE_THREAD_NETWORK,
        fields(&[(0, b(&raw))]),
        cmd::NETWORK_CONFIG_RESPONSE,
    );
    let c = t.handed();
    assert_eq!(
        c.effects,
        [Effect::ThreadBorderRouter(tbr::Action::SetActiveDataset(
            raw.clone()
        ))]
    );
    assert!(t.networks().is_empty());
    assert!(t.rep(tbr::ID, tbr::attr::ACTIVE_DATASET_TIMESTAMP, b(&raw)));
    let now = t.w.now;
    t.w.node.complete_command(c.ticket, Ok(()), now).unwrap();
    let (_, f) = t.answer(i).unwrap().unwrap();
    assert_eq!(field(&f, 0), Some(&u(0)));
    assert_eq!(t.networks(), [(XPAN.to_vec(), false)]);
    // Written beside the border router, the interface follows the radio.
    assert!(!t.rep(nc::ID, attr::INTERFACE_ENABLED, Value::Bool(true)));
}

// ----- review fixes ------------------------------------------------------------

/// A ConnectNetwork that the radio fails with AuthFailure and error 15.
fn failed_connect(t: &mut T, id: &[u8]) {
    let (i, c) = connect(t, id, 1);
    let now = t.w.now;
    let f = nc::connect_response(networking::AUTH_FAILURE, None, Some(15));
    t.w.node
        .complete_command_response(c.ticket, f, now)
        .unwrap();
    t.answer(i);
    assert_eq!(t.last(), (u(7), b(id), Value::Signed(15)));
}

// Once no network is configured any more, the outcome of earlier attempts
// is gone: removing the last network, or a fail-safe expiry that leaves
// none, takes the three Last* attributes back to null.
// req: CORE-11.9.6.6-002, CORE-11.9.6.7-002, CORE-11.9.6.8-002
#[test]
fn no_network_configured_leaves_no_last_attempt() {
    let mut t = setup(Device::new().with_network_commissioning(thread(2)));
    t.arm(60);
    t.add_thread(&dataset(XPAN, 1), None);
    t.add_thread(&dataset(XPAN2, 1), None);
    failed_connect(&mut t, &XPAN);
    // One left: the attempt stands.
    assert_eq!(t.remove(&XPAN2), (st(networking::SUCCESS), Some(1)));
    assert_eq!(t.last(), (u(0), b(&XPAN2), Value::Null));
    // None left: nothing stands.
    assert_eq!(t.remove(&XPAN), (st(networking::SUCCESS), Some(0)));
    assert!(t.networks().is_empty());
    assert_eq!(t.last(), (Value::Null, Value::Null, Value::Null));

    // The fail-safe expiring back to an empty list.
    let mut t = setup(Device::new().with_network_commissioning(thread(1)));
    t.arm(5);
    t.add_thread(&dataset(XPAN, 1), None);
    failed_connect(&mut t, &XPAN);
    t.w.advance(Duration::from_secs(6));
    assert!(t.networks().is_empty());
    assert_eq!(t.last(), (Value::Null, Value::Null, Value::Null));
}

// LastConnectErrorValue is null whenever LastNetworkingStatus is Success,
// whichever response set it.
// req: CORE-11.9.6.8-003, CORE-11.9.7.7-001, CORE-11.9.7.2-002
#[test]
fn a_success_leaves_no_error_value() {
    let mut t = setup(Device::new().with_network_commissioning(thread(2)));
    t.arm(60);
    t.add_thread(&dataset(XPAN, 1), None);
    failed_connect(&mut t, &XPAN);
    // An update that succeeds.
    assert_eq!(
        t.add_thread(&dataset(XPAN, 2), None),
        (st(networking::SUCCESS), Some(0))
    );
    assert_eq!(t.last(), (u(0), b(&XPAN), Value::Null));
    // A scan that succeeds.
    failed_connect(&mut t, &XPAN);
    let i = t.start(cmd::SCAN_NETWORKS, fields(&[]), cmd::SCAN_NETWORKS_RESPONSE);
    let c = t.handed();
    let now = t.w.now;
    t.w.node
        .complete_command_response(c.ticket, nc::scan_response(0, None, &[]), now)
        .unwrap();
    t.answer(i);
    assert_eq!(t.last(), (u(0), b(&XPAN), Value::Null));
}

// The radio's debug text goes out within the 512 bytes ScanNetworksResponse
// allows, cut between characters.
// req: CORE-11.9.7.2-001
#[test]
fn scan_debug_text_is_bounded() {
    let mut t = setup(Device::new().with_network_commissioning(thread(1)));
    t.arm(60);
    let i = t.start(cmd::SCAN_NETWORKS, fields(&[]), cmd::SCAN_NETWORKS_RESPONSE);
    let c = t.handed();
    let now = t.w.now;
    let long = "\u{e9}".repeat(300);
    t.w.node
        .complete_command_response(
            c.ticket,
            nc::scan_response(networking::UNKNOWN_ERROR, Some(&long), &[]),
            now,
        )
        .unwrap();
    let (_, f) = t.answer(i).unwrap().unwrap();
    assert_eq!(field(&f, 0), Some(&u(st(networking::UNKNOWN_ERROR))));
    let Some(Value::Utf8(d)) = field(&f, 1) else {
        panic!("DebugText")
    };
    assert_eq!(d.len(), 512);
    assert!(d.chars().all(|c| c == '\u{e9}'));
}

// Beside a border router, InterfaceEnabled written here is the border
// router's InterfaceEnabled too, and goes to the radio.
// req: DEV-15.4.4-001, CORE-11.9.6.5-001
#[test]
fn the_border_router_interface_is_enabled_on_both() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = expose_router(&mut w, router(thread(1))).unwrap();
    w.node.take_effects();
    let mut t = T { w, a, c, n };
    assert!(t.rep(
        tbr::ID,
        tbr::attr::ACTIVE_DATASET_TIMESTAMP,
        b(&dataset(XPAN, 5))
    ));
    assert!(t.rep(tbr::ID, tbr::attr::INTERFACE_ENABLED, Value::Bool(true)));
    assert_eq!(t.networks(), [(XPAN.to_vec(), true)]);
    let path = AttributePath::new(n, nc::ID, attr::INTERFACE_ENABLED);
    assert_eq!(
        t.w.write(a, c, path, Value::Bool(false)).unwrap(),
        [Status::SUCCESS]
    );
    assert!(t.effects().contains(&Effect::Written {
        cluster: nc::ID,
        attribute: attr::INTERFACE_ENABLED,
        value: Value::Bool(false)
    }));
    assert_eq!(t.rd(attr::INTERFACE_ENABLED), Value::Bool(false));
    assert_eq!(
        t.w.read_at(a, c, n, tbr::ID, tbr::attr::INTERFACE_ENABLED),
        Ok(Value::Bool(false))
    );
    assert_eq!(t.networks(), [(XPAN.to_vec(), false)]);
    // And back.
    assert_eq!(
        t.w.write(a, c, path, Value::Bool(true)).unwrap(),
        [Status::SUCCESS]
    );
    assert_eq!(
        t.w.read_at(a, c, n, tbr::ID, tbr::attr::INTERFACE_ENABLED),
        Ok(Value::Bool(true))
    );
    assert_eq!(t.networks(), [(XPAN.to_vec(), true)]);
}
