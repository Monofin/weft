//! Network infrastructure (App 10.2 to 10.4; DEV 15) on an application
//! endpoint, end to end.

mod support;

use std::time::Duration;

use support::wire::*;
use support::{NODE, PASSCODE, b, field, fields, response, u};
use weft_im::engine::client::{ClientEvent, Interaction};
use weft_im::engine::model::{Cluster, Endpoint};
use weft_im::model::cluster::{ClusterInstance, InstanceConfig};
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::thread_border_router::{self as tbr, Action};
use weft_node::app::thread_dataset::{encode, tlv};
use weft_node::app::thread_network_directory as tnd;
use weft_node::app::wifi_network_management::{self as wifi, Network};
use weft_node::app::{Device, DeviceError, Effect};
use weft_node::clusters::general_commissioning as gc;
use weft_node::device_types::Violation;
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

const CLUSTER_REVISION: u32 = 0xFFFD;
const FEATURE_MAP: u32 = 0xFFFC;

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

/// A pending dataset.
fn pending(ts: u64) -> Vec<u8> {
    let mut d = dataset([9; 8], ts + 1);
    d.extend(encode(&[
        (tlv::PENDING_TIMESTAMP, &ts.to_be_bytes()),
        (tlv::DELAY_TIMER, &30_000u32.to_be_bytes()),
    ]));
    d
}

const XPAN: [u8; 8] = [0xDE, 0xAD, 0x00, 0xBE, 0xEF, 0x00, 0xCA, 0xFE];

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

fn wifi_config() -> wifi::Config {
    wifi::Config {
        network: Some(Network {
            ssid: b"home-net".to_vec(),
            passphrase: b"correct horse".to_vec(),
        }),
        surrogate_start: 0x1234_5678,
    }
}

fn tnd_config(size: u8) -> tnd::Config {
    tnd::Config {
        table_size: size,
        prefer_first: false,
    }
}

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn expose(w: &mut World, d: Device) -> u16 {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    w.node.expose(b"router", e, now).unwrap()
}

fn setup(d: Device) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let n = expose(&mut w, d);
    T { w, a, c, n }
}

/// Commissioning over PASE stopped after AddNOC, with the endpoint
/// exposed: the PASE session.
fn setup_pase(d: Device) -> (T, SessionHandle) {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let p = w.pase(a, PASSCODE).expect("PASE");
    w.add_noc(a, p, NODE);
    let n = expose(&mut w, d);
    (T { w, a, c: p, n }, p)
}

impl T {
    fn rd(&mut self, cluster: u32, attribute: u32) -> Value {
        self.w
            .read_at(self.a, self.c, self.n, cluster, attribute)
            .unwrap()
    }

    fn call(
        &mut self,
        cluster: u32,
        cmd: u32,
        f: Value,
        resp: Option<u32>,
    ) -> Result<(u32, Value), StatusIB> {
        let r = self
            .w
            .invoke_at(self.a, self.c, self.n, cluster, cmd, f, resp)
            .unwrap();
        response(&r)
    }

    fn timed(&mut self, cluster: u32, cmd: u32, f: Value) -> StatusIB {
        let r = self
            .w
            .invoke_timed_at(self.a, self.c, self.n, cluster, cmd, f, None)
            .unwrap();
        support::status(&r)
    }

    fn rep(&mut self, cluster: u32, attribute: u32, v: Value) -> bool {
        let now = self.w.now;
        self.w
            .node
            .report_attribute(b"router", cluster, attribute, v, now)
            .is_ok()
    }

    fn write(&mut self, cluster: u32, attribute: u32, v: Value) -> Status {
        self.w
            .write(
                self.a,
                self.c,
                AttributePath::new(self.n, cluster, attribute),
                v,
            )
            .unwrap()[0]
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

    fn set_active(&mut self, raw: &[u8], breadcrumb: Option<u64>) -> StatusIB {
        let mut f = vec![(0, b(raw))];
        if let Some(bc) = breadcrumb {
            f.push((1, u(bc)));
        }
        self.timed(tbr::ID, tbr::cmd::SET_ACTIVE_DATASET_REQUEST, fields(&f))
    }

    fn start_set_active(&mut self, raw: &[u8], breadcrumb: u64) -> Interaction {
        let f = fields(&[(0, b(raw)), (1, u(breadcrumb))]);
        self.w.start_invoke_timed_at(
            self.a,
            self.c,
            self.n,
            tbr::ID,
            tbr::cmd::SET_ACTIVE_DATASET_REQUEST,
            f,
            None,
        )
    }

    fn get_dataset(&mut self, cmd: u32) -> Result<Vec<u8>, StatusIB> {
        let (id, f) = self.call(tbr::ID, cmd, fields(&[]), Some(tbr::cmd::DATASET_RESPONSE))?;
        assert_eq!(id, tbr::cmd::DATASET_RESPONSE);
        match field(&f, 0) {
            Some(Value::Bytes(d)) => Ok(d.clone()),
            _ => panic!("Dataset"),
        }
    }

    fn outcome(&mut self, i: Interaction) -> Option<Status> {
        self.w
            .events_of(self.a, i)
            .into_iter()
            .find_map(|e| match e {
                ClientEvent::InvokeResponse(_, r) => Some(support::status(&r).status),
                _ => None,
            })
    }
}

fn networks(v: Value) -> Vec<([u8; 8], String, u64, u64)> {
    let Value::Array(list) = v else { panic!() };
    list.into_iter()
        .map(|e| {
            let v = e.value;
            let Some(Value::Bytes(x)) = field(&v, 0) else {
                panic!()
            };
            let Some(Value::Utf8(name)) = field(&v, 1) else {
                panic!()
            };
            let Some(Value::Unsigned(ch)) = field(&v, 2) else {
                panic!()
            };
            let Some(Value::Unsigned(ts)) = field(&v, 3) else {
                panic!()
            };
            (x.as_slice().try_into().unwrap(), name.clone(), *ch, *ts)
        })
        .collect()
}

// ----- Wi-Fi Network Management ---------------------------------------------

// The SSID and the surrogate read as configured; the credential comes
// only in the response to NetworkPassphraseRequest, over CASE.
// req: APP-10.2.1-001, APP-10.2.4.1-001, APP-10.2.4.2-001, APP-10.2.5.1-003, APP-10.2.5.2-001, APP-10.2.5.2-002, APP-10.2.5.2.1-001
#[test]
fn wifi_credential_is_served_on_request() {
    let mut t = setup(Device::new().with_wifi_network_management(wifi_config()));
    assert_eq!(t.rd(wifi::ID, CLUSTER_REVISION), u(1));
    assert_eq!(t.rd(wifi::ID, wifi::attr::SSID), b(b"home-net"));
    assert_eq!(
        t.rd(wifi::ID, wifi::attr::PASSPHRASE_SURROGATE),
        u(0x1234_5678)
    );
    let (id, f) = t
        .call(
            wifi::ID,
            wifi::cmd::NETWORK_PASSPHRASE_REQUEST,
            fields(&[]),
            Some(wifi::cmd::NETWORK_PASSPHRASE_RESPONSE),
        )
        .unwrap();
    assert_eq!(id, wifi::cmd::NETWORK_PASSPHRASE_RESPONSE);
    assert_eq!(field(&f, 0), Some(&b(b"correct horse")));
}

// Without a primary network both attributes are null and the request
// is refused; the network appears once the access point reports both
// its SSID and its credential.
// req: APP-10.2.4.1-002, APP-10.2.4.2-002, APP-10.2.5.1-002
#[test]
fn wifi_without_a_network() {
    let cfg = wifi::Config {
        network: None,
        surrogate_start: 7,
    };
    let mut t = setup(Device::new().with_wifi_network_management(cfg));
    assert_eq!(t.rd(wifi::ID, wifi::attr::SSID), Value::Null);
    assert_eq!(
        t.rd(wifi::ID, wifi::attr::PASSPHRASE_SURROGATE),
        Value::Null
    );
    let r = t.call(
        wifi::ID,
        wifi::cmd::NETWORK_PASSPHRASE_REQUEST,
        fields(&[]),
        Some(wifi::cmd::NETWORK_PASSPHRASE_RESPONSE),
    );
    assert_eq!(r.unwrap_err().status, Status::INVALID_IN_STATE);
    assert!(t.rep(wifi::ID, wifi::attr::SSID, b(b"new-net")));
    // An SSID alone is not a network yet.
    assert_eq!(t.rd(wifi::ID, wifi::attr::SSID), Value::Null);
    assert!(t.rep(
        wifi::ID,
        wifi::attr::PASSPHRASE_SURROGATE,
        b(b"a fine passphrase")
    ));
    assert_eq!(t.rd(wifi::ID, wifi::attr::SSID), b(b"new-net"));
    let Value::Unsigned(_) = t.rd(wifi::ID, wifi::attr::PASSPHRASE_SURROGATE) else {
        panic!()
    };
    // Gone again.
    assert!(t.rep(wifi::ID, wifi::attr::SSID, Value::Null));
    assert_eq!(t.rd(wifi::ID, wifi::attr::SSID), Value::Null);
    assert_eq!(
        t.rd(wifi::ID, wifi::attr::PASSPHRASE_SURROGATE),
        Value::Null
    );
}

// A new credential moves the surrogate on, as a counter, while the
// node runs and across a restart where the credential changed meanwhile;
// subscribers hear of it.
// req: APP-10.2.4.2-001, APP-10.2.4.2-003
#[test]
fn wifi_surrogate_counts_credential_changes() {
    let mut t = setup(Device::new().with_wifi_network_management(wifi_config()));
    let path = AttributePath::new(t.n, wifi::ID, wifi::attr::PASSPHRASE_SURROGATE);
    t.w.subscribe_attributes(t.a, t.c, vec![path], 1);
    t.w.take_attribute_reports(t.a);
    // The same credential again changes nothing.
    assert!(t.rep(
        wifi::ID,
        wifi::attr::PASSPHRASE_SURROGATE,
        b(b"correct horse")
    ));
    assert_eq!(
        t.rd(wifi::ID, wifi::attr::PASSPHRASE_SURROGATE),
        u(0x1234_5678)
    );
    assert!(t.rep(
        wifi::ID,
        wifi::attr::PASSPHRASE_SURROGATE,
        b(b"battery staple")
    ));
    assert_eq!(
        t.rd(wifi::ID, wifi::attr::PASSPHRASE_SURROGATE),
        u(0x1234_5679)
    );
    t.w.advance(Duration::from_secs(2));
    let reports = t.w.take_attribute_reports(t.a);
    assert!(reports.iter().flatten().any(|(_, v)| *v == u(0x1234_5679)));
    // Restart with the credential the access point has now: the count
    // goes on from where it was.
    let T { w, .. } = t;
    let mut w = w.restart();
    let mut cfg = wifi_config();
    cfg.network.as_mut().unwrap().passphrase = b"battery staple".to_vec();
    let n = expose(
        &mut w,
        Device::new().with_wifi_network_management(cfg.clone()),
    );
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c, n };
    assert_eq!(
        t.rd(wifi::ID, wifi::attr::PASSPHRASE_SURROGATE),
        u(0x1234_5679)
    );
    // And again, the credential having changed while the node was off.
    let T { w, .. } = t;
    let mut w = w.restart();
    cfg.network.as_mut().unwrap().passphrase = b"another secret".to_vec();
    let n = expose(&mut w, Device::new().with_wifi_network_management(cfg));
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c, n };
    assert_eq!(
        t.rd(wifi::ID, wifi::attr::PASSPHRASE_SURROGATE),
        u(0x1234_567A)
    );
}

// The credential is a passphrase of 8 to 63 bytes or a PSK of 64 hex
// digits; anything else is refused, in the configuration and from the
// access point. The SSID is 1 to 32 octets of any encoding.
// req: APP-10.2.5.2.1-001, APP-10.2.5.2.1-002, APP-10.2.4.1-001
#[test]
fn wifi_credential_forms() {
    assert!(wifi::passphrase_ok(b"12345678"));
    assert!(wifi::passphrase_ok(&[b'a'; 63]));
    assert!(wifi::passphrase_ok(&[b'F'; 64]));
    assert!(!wifi::passphrase_ok(&[b'G'; 64]));
    assert!(!wifi::passphrase_ok(b"1234567"));
    assert!(!wifi::passphrase_ok(&[b'a'; 65]));
    let w = World::new(CommissioningFlow::Standard);
    let mut cfg = wifi_config();
    cfg.network.as_mut().unwrap().passphrase = vec![b'z'; 64];
    assert!(matches!(
        w.node
            .device(Device::new().with_wifi_network_management(cfg)),
        Err(DeviceError::Setting(wifi::ID))
    ));
    let mut t = setup(Device::new().with_wifi_network_management(wifi_config()));
    let psk = b"00112233445566778899aabbccddeeff00112233445566778899AABBCCDDEEFF";
    assert!(t.rep(wifi::ID, wifi::attr::PASSPHRASE_SURROGATE, b(psk)));
    assert!(!t.rep(wifi::ID, wifi::attr::PASSPHRASE_SURROGATE, b(b"short")));
    // Latin-1 octets are kept as they are.
    assert!(t.rep(wifi::ID, wifi::attr::SSID, b(&[0x43, 0x61, 0x66, 0xE9])));
    assert_eq!(
        t.rd(wifi::ID, wifi::attr::SSID),
        b(&[0x43, 0x61, 0x66, 0xE9])
    );
    assert!(!t.rep(wifi::ID, wifi::attr::SSID, b(&[0x41; 33])));
    let (_, f) = t
        .call(
            wifi::ID,
            wifi::cmd::NETWORK_PASSPHRASE_REQUEST,
            fields(&[]),
            Some(wifi::cmd::NETWORK_PASSPHRASE_RESPONSE),
        )
        .unwrap();
    assert_eq!(field(&f, 0), Some(&b(psk)));
}

// Over PASE the credentials and datasets stay hidden.
// req: APP-10.2.5.1-001, APP-10.3.6.1-002, APP-10.3.6.2-002, APP-10.3.6.3.1-005, APP-10.3.6.3.1-018, APP-10.4.6.1.2-010
#[test]
fn credentials_need_case() {
    let d = Device::new()
        .with_wifi_network_management(wifi_config())
        .with_thread_border_router_management(tbr_config())
        .with_thread_network_directory(tnd_config(10));
    let (mut t, _) = setup_pase(d);
    let r = t.call(
        wifi::ID,
        wifi::cmd::NETWORK_PASSPHRASE_REQUEST,
        fields(&[]),
        Some(wifi::cmd::NETWORK_PASSPHRASE_RESPONSE),
    );
    assert_eq!(r.unwrap_err().status, Status::UNSUPPORTED_ACCESS);
    for c in [
        tbr::cmd::GET_ACTIVE_DATASET_REQUEST,
        tbr::cmd::GET_PENDING_DATASET_REQUEST,
    ] {
        assert_eq!(
            t.get_dataset(c).unwrap_err().status,
            Status::UNSUPPORTED_ACCESS
        );
    }
    // The fail-safe is armed for this PASE session's fabric.
    assert_eq!(
        t.set_active(&dataset(XPAN, 1), None).status,
        Status::UNSUPPORTED_ACCESS
    );
    let f = fields(&[(0, b(&pending(5)))]);
    assert_eq!(
        t.timed(tbr::ID, tbr::cmd::SET_PENDING_DATASET_REQUEST, f)
            .status,
        Status::UNSUPPORTED_ACCESS
    );
    let r = t.call(
        tnd::ID,
        tnd::cmd::GET_OPERATIONAL_DATASET,
        fields(&[(0, b(&XPAN))]),
        Some(tnd::cmd::OPERATIONAL_DATASET_RESPONSE),
    );
    assert_eq!(r.unwrap_err().status, Status::UNSUPPORTED_ACCESS);
}

// ----- Thread Border Router Management --------------------------------------

// The router's identity and state read as configured; with no datasets
// the timestamps are null and the datasets come back empty.
// req: APP-10.3.1-001, APP-10.3.4-001, APP-10.3.5.1-001, APP-10.3.5.2-001, APP-10.3.5.3-001, APP-10.3.5.3-002, APP-10.3.5.4-001, APP-10.3.5.5-001, APP-10.3.5.6-001, APP-10.3.6.1-001, APP-10.3.6.1-004, APP-10.3.6.2-001, APP-10.3.6.2-004, APP-10.3.6.3-001, APP-10.3.6.3.1-001
#[test]
fn border_router_reads() {
    let mut cfg = tbr_config();
    cfg.pan_change = false;
    let mut t = setup(Device::new().with_thread_border_router_management(cfg));
    assert_eq!(t.rd(tbr::ID, CLUSTER_REVISION), u(1));
    assert_eq!(t.rd(tbr::ID, FEATURE_MAP), u(0));
    assert_eq!(
        t.rd(tbr::ID, tbr::attr::BORDER_ROUTER_NAME),
        Value::Utf8("ACME Router (74be)._meshcop._udp".into())
    );
    assert_eq!(t.rd(tbr::ID, tbr::attr::BORDER_AGENT_ID), b(&[0xA5; 16]));
    assert_eq!(t.rd(tbr::ID, tbr::attr::THREAD_VERSION), u(4));
    assert_eq!(
        t.rd(tbr::ID, tbr::attr::INTERFACE_ENABLED),
        Value::Bool(false)
    );
    assert_eq!(
        t.rd(tbr::ID, tbr::attr::ACTIVE_DATASET_TIMESTAMP),
        Value::Null
    );
    assert_eq!(
        t.rd(tbr::ID, tbr::attr::PENDING_DATASET_TIMESTAMP),
        Value::Null
    );
    assert_eq!(
        t.get_dataset(tbr::cmd::GET_ACTIVE_DATASET_REQUEST),
        Ok(vec![])
    );
    assert_eq!(
        t.get_dataset(tbr::cmd::GET_PENDING_DATASET_REQUEST),
        Ok(vec![])
    );
    // Without PANChange there is no SetPendingDatasetRequest.
    let f = fields(&[(0, b(&pending(5)))]);
    assert_eq!(
        t.timed(tbr::ID, tbr::cmd::SET_PENDING_DATASET_REQUEST, f)
            .status,
        Status::UNSUPPORTED_COMMAND
    );
    // ThreadVersion is fixed; the name and ID may be reported.
    assert!(!t.rep(tbr::ID, tbr::attr::THREAD_VERSION, u(5)));
    assert!(t.rep(
        tbr::ID,
        tbr::attr::BORDER_ROUTER_NAME,
        Value::Utf8("B (1)".into())
    ));
    assert!(!t.rep(tbr::ID, tbr::attr::BORDER_AGENT_ID, b(&[1; 15])));
    // The name's 63 is a length in bytes: 32 two-byte characters are 64.
    let long = "é".repeat(32);
    assert!(!t.rep(tbr::ID, tbr::attr::BORDER_ROUTER_NAME, Value::Utf8(long)));
    let fits = format!("{}a", "é".repeat(31));
    assert!(t.rep(tbr::ID, tbr::attr::BORDER_ROUTER_NAME, Value::Utf8(fits)));
}

// SetActiveDatasetRequest needs the requester's fail-safe and a sound
// dataset, and works only while there is no active dataset; on a device
// that runs it itself it is in place at once, with the Breadcrumb.
// req: APP-10.3.6.3.1-003, APP-10.3.6.3.1-004, APP-10.3.6.3.1-006, APP-10.3.6.3.1-007, APP-10.3.6.3.1-008, APP-10.3.6.3.1-009, APP-10.3.6.3.1-013, APP-10.3.6.3.1-014, APP-10.3.5.5-001, APP-10.3.5.5-002, APP-10.3.6.1-001, APP-10.3.6.1-004, APP-10.3.6.3.1-002
#[test]
fn set_active_dataset() {
    let mut t = setup(Device::new().with_thread_border_router_management(tbr_config()));
    let raw = dataset(XPAN, 0x0000_0001_0000_0000);
    assert_eq!(
        t.set_active(&raw, Some(3)).status,
        Status::FAILSAFE_REQUIRED
    );
    t.arm(60);
    let mut broken = raw.clone();
    broken.pop();
    assert_eq!(
        t.set_active(&broken, Some(3)).status,
        Status::INVALID_COMMAND
    );
    // Without a network key it is no active dataset.
    let partial = encode(&[(tlv::ACTIVE_TIMESTAMP, &1u64.to_be_bytes())]);
    assert_eq!(t.set_active(&partial, None).status, Status::INVALID_COMMAND);
    t.w.node.take_effects();
    assert_eq!(t.set_active(&raw, Some(3)).status, Status::SUCCESS);
    assert_eq!(
        t.w.node.take_effects(),
        vec![(
            t.n,
            Effect::ThreadBorderRouter(Action::SetActiveDataset(raw.clone()))
        )]
    );
    assert_eq!(
        t.rd(tbr::ID, tbr::attr::ACTIVE_DATASET_TIMESTAMP),
        u(0x0000_0001_0000_0000)
    );
    assert_eq!(
        t.rd(tbr::ID, tbr::attr::INTERFACE_ENABLED),
        Value::Bool(true)
    );
    assert_eq!(t.breadcrumb(), u(3));
    assert_eq!(t.get_dataset(tbr::cmd::GET_ACTIVE_DATASET_REQUEST), Ok(raw));
    // Now that there is one, the pending dataset is the way to change it.
    assert_eq!(
        t.set_active(&dataset(XPAN, 0x2_0000_0000), None).status,
        Status::INVALID_IN_STATE
    );
}

// On a device that follows the radio, the command waits for it: a second
// one meanwhile is BUSY, and the state is what the radio reports.
// req: APP-10.3.6.3.1-009, APP-10.3.6.3.1-010, APP-10.3.6.3.1-013, APP-10.3.6.3.1-014, APP-10.3.6.3.1-016, APP-10.3.5.5-002
#[test]
fn set_active_dataset_waits_for_the_radio() {
    let d = Device::new()
        .with_thread_border_router_management(tbr_config())
        .following_reports();
    let mut t = setup(d);
    t.arm(60);
    let raw = dataset(XPAN, 0x5_0000_0000);
    let i = t.start_set_active(&raw, 9);
    let cmds = t.w.node.take_commands();
    assert_eq!(cmds.len(), 1);
    let command = cmds[0].1.clone();
    assert_eq!(
        command.effects,
        vec![Effect::ThreadBorderRouter(Action::SetActiveDataset(
            raw.clone()
        ))]
    );
    // Nothing shows before the radio reports, the Breadcrumb included.
    assert_eq!(
        t.rd(tbr::ID, tbr::attr::ACTIVE_DATASET_TIMESTAMP),
        Value::Null
    );
    // (7 is the one ArmFailSafe set.)
    assert_eq!(t.breadcrumb(), u(7));
    assert_eq!(t.set_active(&raw, None).status, Status::BUSY);
    assert!(t.rep(tbr::ID, tbr::attr::INTERFACE_ENABLED, Value::Bool(true)));
    assert!(t.rep(tbr::ID, tbr::attr::ACTIVE_DATASET_TIMESTAMP, b(&raw)));
    // The radio has it, but the command is not complete yet.
    assert_eq!(t.breadcrumb(), u(7));
    let now = t.w.now;
    assert!(
        t.w.node
            .complete_command(command.ticket, Ok(()), now)
            .unwrap()
    );
    assert_eq!(t.outcome(i), Some(Status::SUCCESS));
    assert_eq!(t.breadcrumb(), u(9));
    assert_eq!(
        t.rd(tbr::ID, tbr::attr::ACTIVE_DATASET_TIMESTAMP),
        u(0x5_0000_0000)
    );
    assert_eq!(
        t.rd(tbr::ID, tbr::attr::INTERFACE_ENABLED),
        Value::Bool(true)
    );
    assert_eq!(t.set_active(&raw, None).status, Status::INVALID_IN_STATE);
}

// A radio that fails ends the command with its status, and the next
// request is taken.
// req: APP-10.3.6.3.1-009, APP-10.3.6.3.1-016
#[test]
fn a_failed_activation_frees_the_router() {
    let d = Device::new()
        .with_thread_border_router_management(tbr_config())
        .following_reports();
    let mut t = setup(d);
    t.arm(60);
    let raw = dataset(XPAN, 7);
    let i = t.start_set_active(&raw, 1);
    let (_, command) = t.w.node.take_commands().remove(0);
    let now = t.w.now;
    t.w.node
        .complete_command(command.ticket, Err(Status::FAILURE), now)
        .unwrap();
    assert_eq!(t.outcome(i), Some(Status::FAILURE));
    assert_eq!(t.breadcrumb(), u(7));
    let i = t.start_set_active(&raw, 2);
    assert_eq!(t.w.node.take_commands().len(), 1);
    assert_eq!(t.outcome(i), None);
}

// The fail-safe expiring before the radio is done ends the command with
// TIMEOUT, and the radio is told to go back to no active dataset.
// req: APP-10.3.6.3.1-010, APP-10.3.6.3.1-011, APP-10.3.6.3.1-012
#[test]
fn activation_times_out_with_the_fail_safe() {
    let d = Device::new()
        .with_thread_border_router_management(tbr_config())
        .following_reports();
    let mut t = setup(d);
    t.arm(5);
    let raw = dataset(XPAN, 7);
    let i = t.start_set_active(&raw, 4);
    let (_, command) = t.w.node.take_commands().remove(0);
    t.w.node.take_effects();
    t.w.advance(Duration::from_secs(6));
    assert_eq!(t.outcome(i), Some(Status::TIMEOUT));
    assert_eq!(
        t.w.node.take_effects(),
        vec![(t.n, Effect::ThreadBorderRouter(Action::Abandon))]
    );
    // Too late for the radio to complete it.
    let now = t.w.now;
    assert!(
        !t.w.node
            .complete_command(command.ticket, Ok(()), now)
            .unwrap()
    );
    assert_eq!(t.breadcrumb(), u(0));
    assert_eq!(
        t.rd(tbr::ID, tbr::attr::ACTIVE_DATASET_TIMESTAMP),
        Value::Null
    );
}

// With PANChange a pending dataset can be set, over CASE and without a
// fail-safe; a broken one is refused. The router reports it, and later
// the move to it, and the attributes follow.
// req: APP-10.3.4.1-001, APP-10.3.6.3.1-017, APP-10.3.6.3.1-019, APP-10.3.6.3.1-020, APP-10.3.6.3.1-021, APP-10.3.6.3.1-022, APP-10.3.5.6-001, APP-10.3.5.6-002, APP-10.3.5.5-002, APP-10.3.6.2-001, APP-10.3.6.2-004, APP-10.3.6.3.1-002
#[test]
fn set_pending_dataset() {
    let mut cfg = tbr_config();
    cfg.active_dataset = Some(dataset(XPAN, 3));
    let mut t = setup(Device::new().with_thread_border_router_management(cfg));
    assert_eq!(t.rd(tbr::ID, FEATURE_MAP), u(1));
    assert_eq!(t.rd(tbr::ID, tbr::attr::ACTIVE_DATASET_TIMESTAMP), u(3));
    let raw = pending(0x40);
    let bad = dataset(XPAN, 9);
    let set = |t: &mut T, d: &[u8]| {
        t.timed(
            tbr::ID,
            tbr::cmd::SET_PENDING_DATASET_REQUEST,
            fields(&[(0, b(d))]),
        )
        .status
    };
    assert_eq!(set(&mut t, &bad), Status::INVALID_COMMAND);
    t.w.node.take_effects();
    assert_eq!(set(&mut t, &raw), Status::SUCCESS);
    assert_eq!(
        t.w.node.take_effects(),
        vec![(
            t.n,
            Effect::ThreadBorderRouter(Action::SetPendingDataset(raw.clone()))
        )]
    );
    assert_eq!(t.rd(tbr::ID, tbr::attr::PENDING_DATASET_TIMESTAMP), u(0x40));
    assert_eq!(
        t.get_dataset(tbr::cmd::GET_PENDING_DATASET_REQUEST),
        Ok(raw.clone())
    );
    // The delay ends: the network moves, as the router reports.
    let moved = dataset([9; 8], 0x41);
    assert!(t.rep(tbr::ID, tbr::attr::PENDING_DATASET_TIMESTAMP, Value::Null));
    assert!(t.rep(tbr::ID, tbr::attr::ACTIVE_DATASET_TIMESTAMP, b(&moved)));
    assert_eq!(
        t.rd(tbr::ID, tbr::attr::PENDING_DATASET_TIMESTAMP),
        Value::Null
    );
    assert_eq!(t.rd(tbr::ID, tbr::attr::ACTIVE_DATASET_TIMESTAMP), u(0x41));
    assert_eq!(
        t.get_dataset(tbr::cmd::GET_ACTIVE_DATASET_REQUEST),
        Ok(moved)
    );
    // A report that is no dataset is refused.
    assert!(!t.rep(tbr::ID, tbr::attr::ACTIVE_DATASET_TIMESTAMP, b(&[1, 2])));
}

// On a following device the pending dataset goes to the radio and shows
// only once it reports it.
// req: APP-10.3.6.3.1-022, APP-10.3.5.6-002
#[test]
fn set_pending_dataset_waits_for_the_radio() {
    let d = Device::new()
        .with_thread_border_router_management(tbr_config())
        .following_reports();
    let mut t = setup(d);
    let raw = pending(0x50);
    let i = t.w.start_invoke_timed_at(
        t.a,
        t.c,
        t.n,
        tbr::ID,
        tbr::cmd::SET_PENDING_DATASET_REQUEST,
        fields(&[(0, b(&raw))]),
        None,
    );
    let (_, command) = t.w.node.take_commands().remove(0);
    assert_eq!(
        t.rd(tbr::ID, tbr::attr::PENDING_DATASET_TIMESTAMP),
        Value::Null
    );
    assert!(t.rep(tbr::ID, tbr::attr::PENDING_DATASET_TIMESTAMP, b(&raw)));
    let now = t.w.now;
    t.w.node
        .complete_command(command.ticket, Ok(()), now)
        .unwrap();
    assert_eq!(t.outcome(i), Some(Status::SUCCESS));
    assert_eq!(t.rd(tbr::ID, tbr::attr::PENDING_DATASET_TIMESTAMP), u(0x50));
}

// The datasets and the interface state are kept across a restart.
// req: APP-10.3.5.4-001, APP-10.3.5.5-001
#[test]
fn border_router_state_survives_a_restart() {
    let mut t = setup(Device::new().with_thread_border_router_management(tbr_config()));
    let raw = dataset(XPAN, 0x77);
    assert!(t.rep(tbr::ID, tbr::attr::ACTIVE_DATASET_TIMESTAMP, b(&raw)));
    assert!(t.rep(tbr::ID, tbr::attr::INTERFACE_ENABLED, Value::Bool(true)));
    let T { w, .. } = t;
    let mut w = w.restart();
    let n = expose(
        &mut w,
        Device::new().with_thread_border_router_management(tbr_config()),
    );
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c, n };
    assert_eq!(t.rd(tbr::ID, tbr::attr::ACTIVE_DATASET_TIMESTAMP), u(0x77));
    assert_eq!(
        t.rd(tbr::ID, tbr::attr::INTERFACE_ENABLED),
        Value::Bool(true)
    );
    assert_eq!(t.get_dataset(tbr::cmd::GET_ACTIVE_DATASET_REQUEST), Ok(raw));
}

// ----- Thread Network Directory ---------------------------------------------

fn add(t: &mut T, raw: &[u8]) -> Status {
    t.timed(tnd::ID, tnd::cmd::ADD_NETWORK, fields(&[(0, b(raw))]))
        .status
}

fn remove(t: &mut T, xpan: &[u8]) -> Status {
    t.timed(tnd::ID, tnd::cmd::REMOVE_NETWORK, fields(&[(0, b(xpan))]))
        .status
}

fn get(t: &mut T, xpan: &[u8]) -> Result<Vec<u8>, Status> {
    let r = t.call(
        tnd::ID,
        tnd::cmd::GET_OPERATIONAL_DATASET,
        fields(&[(0, b(xpan))]),
        Some(tnd::cmd::OPERATIONAL_DATASET_RESPONSE),
    );
    match r {
        Ok((id, f)) => {
            assert_eq!(id, tnd::cmd::OPERATIONAL_DATASET_RESPONSE);
            let Some(Value::Bytes(d)) = field(&f, 0) else {
                panic!()
            };
            Ok(d.clone())
        }
        Err(s) => Err(s.status),
    }
}

// Networks are added from their datasets, listed by what the datasets
// say, and served back whole; a newer dataset of the same network
// replaces the old one, an older or equal one is refused.
// req: APP-10.4.1-001, APP-10.4.4.1.1-001, APP-10.4.4.1.2-001, APP-10.4.4.1.3-001, APP-10.4.4.1.4-001, APP-10.4.5.2-001, APP-10.4.6.1.1-001, APP-10.4.6.1.1-002, APP-10.4.6.1.2-001, APP-10.4.6.1.2-002, APP-10.4.6.1.2-003, APP-10.4.6.1.2-004, APP-10.4.6.1.2-005, APP-10.4.6.1.2-012
#[test]
fn directory_adds_and_serves_networks() {
    let mut t = setup(Device::new().with_thread_network_directory(tnd_config(10)));
    assert_eq!(t.rd(tnd::ID, CLUSTER_REVISION), u(1));
    assert!(networks(t.rd(tnd::ID, tnd::attr::THREAD_NETWORKS)).is_empty());
    let mut raw = dataset(XPAN, 0x10);
    // An unknown sub-TLV is no error, and is kept.
    raw.extend_from_slice(&[0x99, 2, 0xAB, 0xCD]);
    assert_eq!(add(&mut t, &raw), Status::SUCCESS);
    assert_eq!(
        networks(t.rd(tnd::ID, tnd::attr::THREAD_NETWORKS)),
        vec![(XPAN, "Home".to_string(), 15, 0x10)]
    );
    assert_eq!(get(&mut t, &XPAN), Ok(raw.clone()));
    // Every required sub-TLV is needed.
    for missing in thread_dataset_required() {
        let parts: Vec<(u8, Vec<u8>)> = parse_items(&dataset([3; 8], 1))
            .into_iter()
            .filter(|(ty, _)| *ty != missing)
            .collect();
        let refs: Vec<(u8, &[u8])> = parts.iter().map(|(t, v)| (*t, v.as_slice())).collect();
        assert_eq!(add(&mut t, &encode(&refs)), Status::CONSTRAINT_ERROR);
    }
    let mut cut = dataset([3; 8], 1);
    cut.pop();
    assert_eq!(add(&mut t, &cut), Status::CONSTRAINT_ERROR);
    // The same network, not newer.
    assert_eq!(add(&mut t, &dataset(XPAN, 0x10)), Status::INVALID_IN_STATE);
    assert_eq!(add(&mut t, &dataset(XPAN, 0x0F)), Status::INVALID_IN_STATE);
    // Newer: replaced in place.
    let newer = dataset(XPAN, 0x11);
    assert_eq!(add(&mut t, &newer), Status::SUCCESS);
    assert_eq!(
        networks(t.rd(tnd::ID, tnd::attr::THREAD_NETWORKS)),
        vec![(XPAN, "Home".to_string(), 15, 0x11)]
    );
    assert_eq!(get(&mut t, &XPAN), Ok(newer));
    // Another network is added.
    assert_eq!(add(&mut t, &dataset([4; 8], 1)), Status::SUCCESS);
    assert_eq!(networks(t.rd(tnd::ID, tnd::attr::THREAD_NETWORKS)).len(), 2);
}

fn thread_dataset_required() -> Vec<u8> {
    weft_node::app::thread_dataset::COMPLETE.to_vec()
}

fn parse_items(raw: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let len = raw[i + 1] as usize;
        out.push((raw[i], raw[i + 2..i + 2 + len].to_vec()));
        i += 2 + len;
    }
    out
}

// The table holds ThreadNetworkTableSize networks, at least twice the
// node's SupportedFabrics.
// req: APP-10.4.5.3-001, APP-10.4.6.1.2-006
#[test]
fn directory_table_is_bounded() {
    let w = World::new(CommissioningFlow::Standard);
    // The test node supports five fabrics.
    assert!(matches!(
        w.node
            .device(Device::new().with_thread_network_directory(tnd_config(9))),
        Err(DeviceError::Setting(tnd::ID))
    ));
    let mut t = setup(Device::new().with_thread_network_directory(tnd_config(10)));
    assert_eq!(t.rd(tnd::ID, tnd::attr::THREAD_NETWORK_TABLE_SIZE), u(10));
    for i in 0..10u8 {
        assert_eq!(add(&mut t, &dataset([i; 8], 1)), Status::SUCCESS);
    }
    assert_eq!(
        add(&mut t, &dataset([0xEE; 8], 1)),
        Status::RESOURCE_EXHAUSTED
    );
    // Replacing one still works.
    assert_eq!(add(&mut t, &dataset([0; 8], 2)), Status::SUCCESS);
}

// The preferred network is one in the list, or none; it cannot be
// removed while preferred. RemoveNetwork removes others.
// req: APP-10.4.5.1-001, APP-10.4.5.1-002, APP-10.4.5.1-003, APP-10.4.6.1.2-007, APP-10.4.6.1.2-008, APP-10.4.6.1.2-009
#[test]
fn directory_preferred_network() {
    let mut t = setup(Device::new().with_thread_network_directory(tnd_config(10)));
    let p = tnd::attr::PREFERRED_EXTENDED_PAN_ID;
    assert_eq!(t.rd(tnd::ID, p), Value::Null);
    assert_eq!(t.write(tnd::ID, p, b(&XPAN)), Status::CONSTRAINT_ERROR);
    assert_eq!(add(&mut t, &dataset(XPAN, 1)), Status::SUCCESS);
    assert_eq!(add(&mut t, &dataset([4; 8], 1)), Status::SUCCESS);
    assert_eq!(t.write(tnd::ID, p, b(&[1, 2, 3])), Status::CONSTRAINT_ERROR);
    assert_eq!(t.write(tnd::ID, p, b(&XPAN)), Status::SUCCESS);
    assert_eq!(t.rd(tnd::ID, p), b(&XPAN));
    assert_eq!(remove(&mut t, &[7; 8]), Status::NOT_FOUND);
    assert_eq!(remove(&mut t, &XPAN), Status::CONSTRAINT_ERROR);
    assert_eq!(remove(&mut t, &[4; 8]), Status::SUCCESS);
    assert_eq!(
        networks(t.rd(tnd::ID, tnd::attr::THREAD_NETWORKS))
            .into_iter()
            .map(|n| n.0)
            .collect::<Vec<_>>(),
        vec![XPAN]
    );
    assert_eq!(t.write(tnd::ID, p, Value::Null), Status::SUCCESS);
    assert_eq!(remove(&mut t, &XPAN), Status::SUCCESS);
    assert!(networks(t.rd(tnd::ID, tnd::attr::THREAD_NETWORKS)).is_empty());
}

// The directory is the node's own on a device that follows its thing
// too: the preferred network takes a write at once, and the thing is
// handed nothing.
// req: APP-10.4.5.1-001, APP-10.4.5.1-002, APP-10.4.5.1-003
#[test]
fn directory_preferred_network_on_a_following_device() {
    let d = Device::new()
        .with_thread_network_directory(tnd_config(10))
        .following_reports();
    let mut t = setup(d);
    let p = tnd::attr::PREFERRED_EXTENDED_PAN_ID;
    assert_eq!(add(&mut t, &dataset(XPAN, 1)), Status::SUCCESS);
    assert_eq!(t.write(tnd::ID, p, b(&[4; 8])), Status::CONSTRAINT_ERROR);
    t.w.node.take_effects();
    assert_eq!(t.write(tnd::ID, p, b(&XPAN)), Status::SUCCESS);
    assert_eq!(t.rd(tnd::ID, p), b(&XPAN));
    assert!(t.w.node.take_effects().is_empty());
    assert!(t.w.node.take_commands().is_empty());
    assert_eq!(remove(&mut t, &XPAN), Status::CONSTRAINT_ERROR);
    assert_eq!(t.write(tnd::ID, p, Value::Null), Status::SUCCESS);
    assert_eq!(t.rd(tnd::ID, p), Value::Null);
}

// With prefer_first, the first network added becomes the preferred one.
// req: APP-10.4.5.1-001, APP-10.4.5.1-002
#[test]
fn directory_may_prefer_the_first_network() {
    let cfg = tnd::Config {
        table_size: 10,
        prefer_first: true,
    };
    let mut t = setup(Device::new().with_thread_network_directory(cfg));
    assert_eq!(add(&mut t, &dataset(XPAN, 1)), Status::SUCCESS);
    assert_eq!(add(&mut t, &dataset([4; 8], 1)), Status::SUCCESS);
    assert_eq!(
        t.rd(tnd::ID, tnd::attr::PREFERRED_EXTENDED_PAN_ID),
        b(&XPAN)
    );
}

// GetOperationalDataset of an unknown network is NOT_FOUND.
// req: APP-10.4.6.1.2-011
#[test]
fn directory_unknown_network() {
    let mut t = setup(Device::new().with_thread_network_directory(tnd_config(10)));
    assert_eq!(get(&mut t, &XPAN), Err(Status::NOT_FOUND));
}

// Beside a border router, the router's own network is in the list as
// the router reports it, and a place is kept for it.
// req: APP-10.4.5.2-002
#[test]
fn directory_lists_the_routers_network() {
    let d = Device::new()
        .with_thread_border_router_management(tbr_config())
        .with_thread_network_directory(tnd_config(10));
    let mut t = setup(d);
    // Nine places for clients while the router has no network.
    for i in 0..9u8 {
        assert_eq!(add(&mut t, &dataset([i; 8], 1)), Status::SUCCESS);
    }
    assert_eq!(
        add(&mut t, &dataset([0xEE; 8], 1)),
        Status::RESOURCE_EXHAUSTED
    );
    let own = dataset(XPAN, 0x30);
    assert!(t.rep(tbr::ID, tbr::attr::ACTIVE_DATASET_TIMESTAMP, b(&own)));
    let list = networks(t.rd(tnd::ID, tnd::attr::THREAD_NETWORKS));
    assert_eq!(list.len(), 10);
    assert!(list.contains(&(XPAN, "Home".into(), 15, 0x30)));
    assert_eq!(get(&mut t, &XPAN), Ok(own));
    // The router moves to a newer dataset: the entry follows.
    let newer = dataset(XPAN, 0x31);
    assert!(t.rep(tbr::ID, tbr::attr::ACTIVE_DATASET_TIMESTAMP, b(&newer)));
    assert_eq!(get(&mut t, &XPAN), Ok(newer));
}

// The router's network stays listed: a client that removes it sees it
// back at once, and a newer dataset a client gives for it stays until
// the router moves past it.
// req: APP-10.4.5.2-002, APP-10.4.6.1.2-003
#[test]
fn directory_keeps_the_routers_network() {
    let d = Device::new()
        .with_thread_border_router_management(tbr_config())
        .with_thread_network_directory(tnd_config(10));
    let mut t = setup(d);
    let own = dataset(XPAN, 0x30);
    assert!(t.rep(tbr::ID, tbr::attr::ACTIVE_DATASET_TIMESTAMP, b(&own)));
    assert_eq!(remove(&mut t, &XPAN), Status::SUCCESS);
    let list = networks(t.rd(tnd::ID, tnd::attr::THREAD_NETWORKS));
    assert_eq!(list, vec![(XPAN, "Home".into(), 15, 0x30)]);
    assert_eq!(get(&mut t, &XPAN), Ok(own));
    let newer = dataset(XPAN, 0x40);
    assert_eq!(add(&mut t, &newer), Status::SUCCESS);
    assert_eq!(get(&mut t, &XPAN), Ok(newer));
    let newest = dataset(XPAN, 0x41);
    assert!(t.rep(tbr::ID, tbr::attr::ACTIVE_DATASET_TIMESTAMP, b(&newest)));
    assert_eq!(get(&mut t, &XPAN), Ok(newest));
}

// A border router on another endpoint of the node has its network in
// the directory too.
// req: APP-10.4.5.2-002
#[test]
fn directory_lists_a_router_elsewhere_on_the_node() {
    let mut t = setup(Device::new().with_thread_network_directory(tnd_config(10)));
    let router = Device::new()
        .with_thread_border_router_management(tbr_config())
        .with_thread_network_diagnostics(diagnostics());
    expose_typed(&mut t.w, b"other router", 0x0091, router, vec![]).unwrap();
    assert!(networks(t.rd(tnd::ID, tnd::attr::THREAD_NETWORKS)).is_empty());
    let own = dataset(XPAN, 0x30);
    let now = t.w.now;
    t.w.node
        .report_attribute(
            b"other router",
            tbr::ID,
            tbr::attr::ACTIVE_DATASET_TIMESTAMP,
            b(&own),
            now,
        )
        .unwrap();
    assert_eq!(get(&mut t, &XPAN), Ok(own));
}

// The directory is kept across a restart and cleared by a factory
// reset.
// req: APP-10.4.5.1-005, APP-10.4.5.2-003
#[test]
fn directory_persists_and_factory_reset_clears_it() {
    let mut t = setup(Device::new().with_thread_network_directory(tnd_config(10)));
    assert_eq!(add(&mut t, &dataset(XPAN, 1)), Status::SUCCESS);
    let p = tnd::attr::PREFERRED_EXTENDED_PAN_ID;
    assert_eq!(t.write(tnd::ID, p, b(&XPAN)), Status::SUCCESS);
    let T { w, .. } = t;
    let mut w = w.restart();
    let n = expose(
        &mut w,
        Device::new().with_thread_network_directory(tnd_config(10)),
    );
    let now = w.now;
    w.node.exposure_restored(now).unwrap();
    let a = w.admin();
    let mut d = support::drbg();
    w.admins[a].join_fabric(&mut d);
    let c = w.case(a, NODE).expect("case");
    let mut t = T { w, a, c, n };
    assert_eq!(t.rd(tnd::ID, p), b(&XPAN));
    assert_eq!(get(&mut t, &XPAN), Ok(dataset(XPAN, 1)));
    let now = t.w.now;
    t.w.node.factory_reset(now).unwrap();
    t.w.node.open_window_by_user(now).unwrap();
    let b2 = t.w.admin();
    let (_, c) = t.w.commission(b2, NODE);
    let mut t = T {
        w: t.w,
        a: b2,
        c,
        n: t.n,
    };
    assert_eq!(t.rd(tnd::ID, p), Value::Null);
    assert!(networks(t.rd(tnd::ID, tnd::attr::THREAD_NETWORKS)).is_empty());
    assert_eq!(get(&mut t, &XPAN), Err(Status::NOT_FOUND));
}

// ----- Device types (DEV 15) ------------------------------------------------

fn diagnostics() -> weft_node::app::thread_network_diagnostics::Config {
    weft_node::app::thread_network_diagnostics::Config::full()
}

fn expose_typed(
    w: &mut World,
    key: &[u8],
    device_type: u32,
    d: Device,
    extra: Vec<(u32, Cluster)>,
) -> Result<u16, ExposeError> {
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(device_type, 2)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    e.clusters.extend(extra);
    let now = w.now;
    w.node.expose(key, e, now)
}

fn missing(r: Result<u16, ExposeError>) -> Vec<u32> {
    match r {
        Err(ExposeError::DeviceType(v)) => v
            .into_iter()
            .filter_map(|v| match v {
                Violation::Cluster { cluster, .. } => Some(cluster),
                _ => None,
            })
            .collect(),
        Ok(_) => vec![],
        Err(e) => panic!("{e:?}"),
    }
}

// A Network Infrastructure Manager has Thread Network Diagnostics and
// the three network infrastructure clusters, and no Access Control of
// its own.
// The root's only Network Commissioning cluster is the Ethernet one:
// none stands for the access point or the border router.
// req: DEV-15.3.5-001, DEV-15.3.5-T001, DEV-15.3.5-T002, DEV-15.3.5-T003, DEV-15.3.5-T004, DEV-15.3.4.1-001, DEV-15.3.6.2-004, DEV-15.3.6.3-005, DEV-15.4.6-003
#[test]
fn network_infrastructure_manager_clusters() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    // Network Commissioning, Ethernet feature only.
    assert_eq!(w.read_at(a, c, 0, 0x0031, FEATURE_MAP).unwrap(), u(1 << 2));
    let full = || {
        Device::new()
            .with_wifi_network_management(wifi_config())
            .with_thread_border_router_management(tbr_config())
            .with_thread_network_directory(tnd_config(10))
            .with_thread_network_diagnostics(diagnostics())
    };
    assert_eq!(
        missing(expose_typed(
            &mut w,
            b"nim0",
            0x0090,
            Device::new().with_thread_network_directory(tnd_config(10)),
            vec![]
        )),
        vec![0x0035, 0x0451, 0x0452]
    );
    let no_dir = Device::new()
        .with_wifi_network_management(wifi_config())
        .with_thread_border_router_management(tbr_config())
        .with_thread_network_diagnostics(diagnostics());
    assert_eq!(
        missing(expose_typed(&mut w, b"nim1", 0x0090, no_dir, vec![])),
        vec![0x0453]
    );
    let acl = weft_im::clusters::access_control::DEF.id;
    let acl_cluster = (
        acl,
        Cluster {
            instance: ClusterInstance::new(
                &weft_im::clusters::access_control::DEF,
                &InstanceConfig::default(),
                0,
            )
            .unwrap(),
            server: None,
        },
    );
    match expose_typed(&mut w, b"nim2", 0x0090, full(), vec![acl_cluster]) {
        Err(ExposeError::DeviceType(v)) => assert!(v.iter().any(|v| matches!(
            v,
            Violation::DisallowedCluster { cluster, .. } if *cluster == acl
        ))),
        r => panic!("{r:?}"),
    }
    assert!(expose_typed(&mut w, b"nim3", 0x0090, full(), vec![]).is_ok());
}

// A Thread Border Router has Thread Network Diagnostics and Thread
// Border Router Management; the directory is optional.
// req: DEV-15.4.5-001, DEV-15.4.5-T001, DEV-15.4.5-T002, DEV-15.4.5-T003
#[test]
fn thread_border_router_clusters() {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    w.commission(a, NODE);
    assert_eq!(
        missing(expose_typed(
            &mut w,
            b"tbr0",
            0x0091,
            Device::new().with_thread_network_directory(tnd_config(10)),
            vec![]
        )),
        vec![0x0035, 0x0452]
    );
    let d = Device::new()
        .with_thread_border_router_management(tbr_config())
        .with_thread_network_diagnostics(diagnostics());
    assert!(expose_typed(&mut w, b"tbr1", 0x0091, d, vec![]).is_ok());
    // One at a time: two alike would need tags to tell them apart.
    let now = w.now;
    w.node.withdraw(b"tbr1", now).unwrap();
    let d = Device::new()
        .with_thread_border_router_management(tbr_config())
        .with_thread_network_directory(tnd_config(10))
        .with_thread_network_diagnostics(diagnostics());
    let r = expose_typed(&mut w, b"tbr2", 0x0091, d, vec![]);
    assert!(r.is_ok(), "{r:?}");
}
