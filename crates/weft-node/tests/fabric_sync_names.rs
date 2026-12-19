//! Names of Synchronized Devices (Core 12.6.5): a name the node shows in a
//! bridged device's Bridged Device Basic Information cluster is the name
//! its Ecosystem Information entries show, on every fabric.

mod support;

use support::wire::*;
use support::*;
use weft_im::engine::model::Endpoint;
use weft_message::SessionHandle;
use weft_node::clusters::bridged_device::{self as bd, BridgedInfo};
use weft_node::clusters::ecosystem_information::{
    self as eco, DirectoryError, EcosystemDevice, EcosystemDirectory, attr,
};
use weft_node::runtime::ExposeError;
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Tag, Value};

const AGGREGATOR: (u32, u16) = (0x000E, 2);
const BRIDGED_NODE: (u32, u16) = (0x0013, 3);

struct T {
    w: World,
    a: usize,
    c: SessionHandle,
    n: u16,
}

fn setup(label: Option<&str>) -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let now = w.now;
    let agg = w
        .node
        .expose(
            b"agg",
            Endpoint {
                device_types: vec![AGGREGATOR],
                full_family: true,
                ..Default::default()
            },
            now,
        )
        .unwrap();
    let mut e = Endpoint {
        device_types: vec![BRIDGED_NODE],
        parent: agg,
        ..Default::default()
    };
    let info = BridgedInfo {
        reachable: true,
        node_label: label.map(str::to_owned),
        ..Default::default()
    };
    e.clusters.insert(bd::ID, bd::cluster(info).unwrap());
    e.clusters.insert(eco::ID, eco::cluster().unwrap());
    let n = w.node.expose(b"node", e, now).unwrap();
    T { w, a, c, n }
}

fn device(endpoint: u16, name: Option<&str>) -> EcosystemDirectory {
    EcosystemDirectory {
        devices: vec![EcosystemDevice {
            device_name: name.map(str::to_owned),
            bridged_endpoint: Some(endpoint),
            ..Default::default()
        }],
        locations: Vec::new(),
    }
}

impl T {
    fn set(&mut self, dir: EcosystemDirectory) -> Result<(), ExposeError> {
        let now = self.w.now;
        self.w.node.set_ecosystem_directory(b"node", 1, dir, now)
    }

    /// The DeviceName of each entry the admin reads.
    fn names(&mut self) -> Vec<Option<String>> {
        let Value::Array(items) = self
            .w
            .read_at(self.a, self.c, self.n, eco::ID, attr::DEVICE_DIRECTORY)
            .unwrap()
        else {
            panic!("a list")
        };
        items
            .into_iter()
            .map(|e| match e.value {
                Value::Structure(m) => m.into_iter().find_map(|f| match (f.tag, f.value) {
                    (Tag::Context(0), Value::Utf8(s)) => Some(s),
                    _ => None,
                }),
                v => panic!("{v:?}"),
            })
            .collect()
    }

    fn label(&mut self) -> Value {
        self.w
            .read_at(self.a, self.c, self.n, bd::ID, bd::attr::NODE_LABEL)
            .unwrap()
    }
}

// req: CORE-12.6.5-002
#[test]
fn a_shown_name_is_the_same_in_ecosystem_information() {
    let mut t = setup(Some("Desk lamp"));
    let n = t.n;
    // An entry without a name takes the NodeLabel.
    t.set(device(n, None)).unwrap();
    assert_eq!(t.names(), vec![Some("Desk lamp".to_owned())]);
    // Another name for it is refused, the same one accepted.
    match t.set(device(n, Some("Lamp"))) {
        Err(ExposeError::Ecosystem(Some(DirectoryError::NameDiffers(e)))) => assert_eq!(e, n),
        r => panic!("{r:?}"),
    }
    t.set(device(n, Some("Desk lamp"))).unwrap();
    // The bridge learns a new name: both clusters show it.
    let now = t.w.now;
    t.w.node
        .set_bridged_node_label(b"node", "Reading lamp", now)
        .unwrap();
    assert_eq!(t.label(), Value::Utf8("Reading lamp".into()));
    assert_eq!(t.names(), vec![Some("Reading lamp".to_owned())]);
}

// Without a name in Bridged Device Basic Information, the ecosystem's own
// name stands.
// req: CORE-12.6.5-002
#[test]
fn no_shown_name_leaves_the_ecosystem_name() {
    let mut t = setup(None);
    let n = t.n;
    t.set(device(n, Some("Lamp"))).unwrap();
    assert_eq!(t.names(), vec![Some("Lamp".to_owned())]);
    let mut t = setup(Some(""));
    let n = t.n;
    t.set(device(n, Some("Lamp"))).unwrap();
    assert_eq!(t.names(), vec![Some("Lamp".to_owned())]);
}
